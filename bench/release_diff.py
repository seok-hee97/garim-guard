"""직전 릴리스와 이번 판을 같은 입력으로 돌려 견준다 — THREAT_MODEL §7 의 출시 기준 (c) ~ (e).

    python bench/release_diff.py --base v0.3.0 --out /tmp/garim-gates \\
        --exposure-dir <글 JSON 폴더> --files-list <파일 경로 목록> ... --max-load 6

| 게이트 | 무엇을 견주나 | 필요한 것 |
|---|---|---|
| l0 | (c) 평가 셋의 모든 행 — 판정 · 탐지 · 가린 자리 | `data/` |
| proxy | 요청 여섯 모양 × 정책 둘 — 상태 · 상류가 받은 것 · 답 | `data/` |
| custom | 사용자 패턴 × 임계 | 없음 |
| exposure | (e) 가린 글에 심은 값이 남는가 | `--exposure-dir` |
| files | (d) 실제 파일을 첨부로 | `--files-list` |
| l1 | l0 과 같은 행을 실제 모델까지 — `--gates` 에 적어야 돈다 | `--model-dir` |

l1 은 M1 에서 리비전마다 12 ~ 22분 걸린다. 나머지는 모두 합쳐 몇 분이다.

두 리비전을 저장소 밖에 꺼내 게이트마다 따로 프로세스를 띄운다. 달라진 항목은 약해짐 · 강해짐 ·
그 밖으로 나눈다(`bench/release_gates/compare.py`). 파일 게이트에서는 새로 막히는 파일도 약해짐이고,
따로 센다. 결과에는 원문 · 파일 내용 · 경로를 적지 않는다.

종료 코드 — 0 약해진 것이 없다 · 1 `--gates` 로 적은 게이트를 돌리지 못했거나, 돌던 게이트가
실패했다 · 2 약해진 것이 있다. 입력이 없어 건너뛴 게이트는 통과가 아니다.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, NoReturn

if __package__ in (None, ""):  # `python bench/release_diff.py` — 저장소 루트에서 찾게 한다
    sys.path[0] = str(Path(__file__).resolve().parents[1])

from bench.release_gates import dump, trees
from bench.release_gates.compare import REASONS, Diff, compare_items, exit_code, problems

GATES = {
    "l0": "(c) 평가 셋 행 — L1 없이",
    "proxy": "프록시 — 상류가 받은 것과 답",
    "custom": "사용자 패턴 × 임계",
    "exposure": "(e) 노출 검사",
    "files": "(d) 실제 파일",
    "l1": "(c) 평가 셋 행 — 실제 L1 모델",
}
DEFAULT_GATES = tuple(gate for gate in GATES if gate != "l1")
KINDS = {"identical": "같음", "weaker": "약해짐", "stronger": "강해짐", "other": "그 밖"}
TALLY = {"passed": "통과", "refused": "막힘", "error": "예외", "policy": "거부한 정책"}
SHOWN = 20


class Parser(argparse.ArgumentParser):
    """★ argparse 는 잘못 쓴 명령을 2 로 끝낸다 — 여기서 2 는 "약해졌다" 다. 1 로 끝낸다."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: {message}\n")


def gate_names(value: str) -> tuple[str, ...]:
    names = tuple(dict.fromkeys(name.strip() for name in value.split(",") if name.strip()))
    if unknown := [name for name in names if name not in GATES]:
        raise argparse.ArgumentTypeError(f"없는 게이트 {unknown} — {', '.join(GATES)}")
    if not names:
        raise argparse.ArgumentTypeError("게이트를 하나는 적는다")
    return tuple(gate for gate in GATES if gate in names)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = Parser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--base", required=True, help="기준 — 직전 릴리스의 태그")
    side = parser.add_mutually_exclusive_group()
    side.add_argument("--head", default="HEAD", help="견줄 리비전(기본 HEAD)")
    side.add_argument("--worktree", action="store_true", help="추적하는 파일을 디스크 그대로")
    parser.add_argument("--out", type=Path, required=True, help="덤프와 summary.json 을 둘 폴더")
    parser.add_argument("--gates", type=gate_names, help=f"쉼표로 — 기본 {','.join(DEFAULT_GATES)}")
    parser.add_argument("--data-dir", type=Path, default=trees.ROOT / "data")
    parser.add_argument("--exposure-dir", type=Path, help="심은 값이 든 글의 JSON 배열들")
    parser.add_argument("--files-list", type=Path, nargs="+", help="한 줄에 경로 하나인 목록")
    parser.add_argument("--model-dir", type=Path, help="예: train/artifacts/l1-onnx")
    parser.add_argument("--max-load", type=float, help="게이트마다 1분 부하가 이 이하일 때 시작")
    parser.add_argument("--limit", type=int, help="셋마다 앞의 N 개만 — 도구를 시험할 때만")
    return parser.parse_args(argv)


def missing_input(gate: str, args: argparse.Namespace) -> str | None:
    """이 게이트를 돌릴 입력이 없으면 그 까닭."""
    if gate in ("l0", "proxy", "l1"):
        names = dump.PROXY_SETS if gate == "proxy" else dump.EVAL_SETS
        wanted = [f"corpus/{name}.jsonl" for name in names]
        if gate != "proxy":
            wanted.append(dump.KO_GUARDRAIL)
        absent = [name for name in wanted if not (args.data_dir / name).is_file()]
        if absent:
            return f"평가 셋이 없다 — {absent[0]} 등 {len(absent)}개"
    if gate == "l1":
        if args.model_dir is None:
            return "--model-dir 이 없다"
        if not (args.model_dir / "garim_l1.int8.onnx").is_file():
            return "--model-dir 에 garim_l1.int8.onnx 가 없다"
    if gate == "exposure":
        if args.exposure_dir is None:
            return "--exposure-dir 이 없다"
        if next(dump.exposure_texts(args.exposure_dir), None) is None:
            return "--exposure-dir 에 글의 JSON 배열이 없다"
    if gate == "files":
        if not args.files_list:
            return "--files-list 가 없다"
        if absent := sum(not path.is_file() for path in args.files_list):
            return f"--files-list 의 목록 {absent}개를 찾을 수 없다"
        if not dump.listed_paths(args.files_list):
            return "--files-list 가 비어 있다"
    return None


def child_environment() -> dict[str, str]:
    """덤프의 환경 — 부르는 쪽 셸의 설정이 결과나 import 경로에 섞이지 않게 한다."""
    kept = {k: v for k, v in os.environ.items() if not k.startswith(("GARIM_", "PYTHON"))}
    return {
        **kept,
        "GARIM_L1_THREADS": "2",
        "TOKENIZERS_PARALLELISM": "false",
        "HF_HUB_OFFLINE": "1",
        "TRANSFORMERS_OFFLINE": "1",
    }


class DumpFailed(RuntimeError):
    pass


def run_dump(gate: str, tree: Path, base_tree: Path, out: Path, args: argparse.Namespace) -> Any:
    """게이트 하나를 리비전 하나에 돌린다. 실제 파일 게이트만 셋으로 나눠 함께 띄운다."""
    shards = range(dump.FILE_SHARDS) if gate == "files" else range(1)
    command = [sys.executable, "-I", dump.__file__, gate, "--tree", str(tree)]
    command += ["--rows-tree", str(base_tree), "--data-dir", str(args.data_dir.resolve())]
    if gate == "exposure":
        command += ["--exposure-dir", str(args.exposure_dir.resolve())]
    if gate == "files":
        command += ["--files-list", *(str(path.resolve()) for path in args.files_list)]
    if gate == "l1":
        command += ["--model-dir", str(args.model_dir.resolve())]
    if args.limit is not None:
        command += ["--limit", str(args.limit)]

    def one(shard: int) -> dict[str, Any]:
        part = out.with_suffix(f".{shard}.part")
        done = subprocess.run(
            [*command, "--shard", str(shard), "--out", str(part)],
            cwd=tree,
            env=child_environment(),
            stderr=subprocess.PIPE,
            check=False,
        )
        if done.returncode:
            # 덤프가 스스로 적은 줄만 옮긴다 — 다른 줄(트레이스백 · 경고)에는 입력이 섞일 수 있다.
            lines = done.stderr.decode("utf-8", "replace").splitlines()
            said = [line[6:] for line in lines if line.startswith("dump: ")]
            raise DumpFailed(said[-1] if said else f"덤프가 {done.returncode} 로 끝났다")
        loaded = json.loads(part.read_text("utf-8"))
        part.unlink()
        return loaded

    with ThreadPoolExecutor(len(shards)) as pool:
        parts = list(pool.map(one, shards))
    joined = parts[0]
    for part in parts[1:]:
        joined["items"].update(part["items"])
        for name in ("unreadable", "seconds"):
            joined["meta"][name] += part["meta"][name]
    out.write_text(json.dumps(joined), encoding="utf-8")
    return joined


def judge(gate: str, base: dict[str, Any], head: dict[str, Any]) -> tuple[Diff, dict[str, Any]]:
    """덤프 둘을 견줘 요약 한 칸을 만든다."""
    diff = compare_items(gate, base["items"], head["items"])
    found = problems(gate, base["meta"], head["meta"], diff)
    status = "weaker" if diff.counts["weaker"] else "error" if found else "ok"
    examples = {kind: diff.keys_of(kind)[:SHOWN] for kind in KINDS if kind != "identical"}
    return diff, {
        "status": status,
        "items": diff.items,
        "counts": {kind: diff.counts[kind] for kind in KINDS},
        "reasons": dict(diff.reasons.most_common()),
        "problems": found,
        "base": dict(sorted(diff.base.items())),
        "head": dict(sorted(diff.head.items())),
        "examples": {kind: keys for kind, keys in examples.items() if keys},
        "meta": {
            side: {key: value for key, value in dumped["meta"].items() if key != "inputs"}
            for side, dumped in (("base", base), ("head", head))
        },
    }


def _counted(counts: dict[str, int]) -> str:
    return " · ".join(f"{TALLY.get(name, name)} {count:,}" for name, count in counts.items())


def show(gate: str, result: dict[str, Any]) -> None:
    """게이트 하나의 요약을 찍는다."""
    print(f"\n[{gate}] {GATES[gate]}")
    if result["status"] == "skipped":
        print(f"   건너뜀 — {result['reason']}")
        return
    if "items" not in result:
        print(f"   돌지 못함 — {result['reason']}")
        return
    counts = " · ".join(f"{KINDS[kind]} {count:,}" for kind, count in result["counts"].items())
    print(f"   견줌 {result['items']:,} — {counts}")
    for side, name in (("base", "기준"), ("head", "이번")):
        seconds = result["meta"][side]["seconds"]
        print(f"   {name}: {_counted(result[side])} ({seconds:,.0f}초)")
    for reason, count in result["reasons"].items():
        print(f"   - {REASONS[reason]}({reason}): {count:,}")
    if weaker := result["examples"].get("weaker"):
        more = result["counts"]["weaker"] - len(weaker)
        print(f"   약해진 항목: {' '.join(weaker)}{f' … 외 {more:,}' if more else ''}")
    if unreadable := result["meta"]["head"].get("unreadable"):
        print(f"   읽지 못한 파일 {unreadable:,}개는 견주지 않았다")
    for problem in result["problems"]:
        print(f"   !! {problem}")


def run_gate(
    gate: str, args: argparse.Namespace, base_tree: Path, head_tree: Path
) -> dict[str, Any]:
    if reason := missing_input(gate, args):
        return {"status": "skipped", "reason": reason}
    if args.max_load is not None and not trees.wait_for_load(args.max_load):
        return {"status": "error", "reason": f"부하가 {args.max_load:g} 아래로 내려가지 않았다"}
    dumps = []
    for side, tree in (("base", base_tree), ("head", head_tree)):
        try:
            dumps.append(run_dump(gate, tree, base_tree, args.out / f"{gate}.{side}.json", args))
        except DumpFailed as exc:
            return {"status": "error", "reason": f"{side}: {exc}"}
    diff, result = judge(gate, *dumps)
    (args.out / f"{gate}.diff.json").write_text(
        json.dumps(diff.changed, indent=0) + "\n", encoding="utf-8"
    )
    return result


def prepare_out(out: Path) -> str | None:
    """결과 폴더를 만들고 지난 결과를 치운다. 커밋될 수 있는 자리면 그 까닭을 돌려준다."""
    target = out.resolve()
    if target.is_relative_to(trees.ROOT):
        ignored = subprocess.run(
            ["git", "check-ignore", "-q", str(target)], cwd=trees.ROOT, check=False
        )
        if ignored.returncode:
            return "--out 은 저장소 밖이거나 .gitignore 에 든 폴더여야 한다"
    out.mkdir(parents=True, exist_ok=True)
    for gate in GATES:
        for side in ("base", "head", "diff"):
            (out / f"{gate}.{side}.json").unlink(missing_ok=True)
    (out / "summary.json").unlink(missing_ok=True)
    return None


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    os.nice(10)
    if refused := prepare_out(args.out):
        print(refused, file=sys.stderr)
        return 1
    selected = args.gates or DEFAULT_GATES
    results: dict[str, dict[str, Any]] = {}
    with tempfile.TemporaryDirectory(prefix="garim-release-") as work:
        base_tree, head_tree = Path(work) / "base", Path(work) / "head"
        try:
            base_commit = trees.commit_of(args.base)
            trees.extract(base_commit, base_tree)
            if args.worktree:
                head_name, head_commit = "작업 트리", None
                if untracked := trees.copy_worktree(head_tree):
                    print(f"!! garim/ 의 추적하지 않는 파일 {untracked}개는 넣지 않았다")
            else:
                head_name, head_commit = args.head, trees.commit_of(args.head)
                trees.extract(head_commit, head_tree)
        except trees.TreeError as exc:
            print(exc, file=sys.stderr)
            return 1
        sides = {
            "base": {"revision": args.base, "commit": base_commit},
            "head": {"revision": head_name, "commit": head_commit},
        }
        for side, tree in (("base", base_tree), ("head", head_tree)):
            sides[side]["code"] = trees.code_digest(tree)
        shown = [f"{s['revision']}({(s['commit'] or s['code'])[:7]})" for s in sides.values()]
        print(" → ".join(shown), flush=True)
        if sides["base"]["code"] == sides["head"]["code"]:
            print("!! 두 쪽의 garim/ 이 같다 — 견줄 것이 없다")
        for gate in selected:
            results[gate] = run_gate(gate, args, base_tree, head_tree)
            show(gate, results[gate])
            sys.stdout.flush()

    code = exit_code(((g, r["status"]) for g, r in results.items()), args.gates or ())
    summary = {**sides, "limit": args.limit, "exit": code, "gates": results}
    (args.out / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    statuses = Counter(result["status"] for result in results.values())
    print(
        f"\n결과: 약해지지 않음 {statuses['ok']} · 약해짐 {statuses['weaker']} · "
        f"돌지 못함 {statuses['error']} · 건너뜀 {statuses['skipped']} → 종료 {code}"
    )
    if args.limit is not None:
        print("!! --limit 로 일부만 돌렸다 — 출시 기준을 통과한 것이 아니다")
    if statuses["skipped"]:
        print("!! 건너뛴 게이트는 통과가 아니다")
    if "l1" not in selected:
        print("참고: 실제 L1 모델 대조(l1)는 `--gates` 에 적어야 돈다")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
