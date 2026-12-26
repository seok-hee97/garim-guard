"""릴리스 도구 — 대조의 분류(`bench/release_diff.py`)와 배포 직전 점검(`tools/release_check.py`).

작은 덤프를 손으로 만들어 넣는다. 코퍼스 · 모델 · 네트워크를 쓰지 않고 git 에도 쓰지 않는다.
"""

from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bench import release_diff
from bench.release_gates import compare, dump, trees
from bench.release_gates.compare import classify, compare_check, compare_exchange, compare_items
from tools import release_check

PHONE = "010-" + "1234-5678"


def finding(code: str, start: int, end: int, confidence: float = 0.9) -> list[Any]:
    return [code, start, end, "L0", "rule", [], confidence]


def check(verdict: str = "allow", *leaks: list[Any], **more: Any) -> dict[str, Any]:
    """`dump.check_record` 꼴. 가린 자리는 따로 적지 않으면 유출 탐지와 같다."""
    masked = [leak[1:3] for leak in leaks] if verdict in ("mask", "warn") else []
    record = {"v": verdict, "l": list(leaks), "a": [], "d": [], "m": masked}
    record |= more
    return {"h": str(record["m"]) if record["m"] else None, **record}


def exchange(*, passed: bool = True, **more: Any) -> dict[str, Any]:
    """`dump.Exchange` 꼴."""
    verdict, status = ("allow", 200) if passed else ("block", 400)
    record = {"s": status, "v": verdict, "d": [], "t": "t", "p": passed, "o": "o", "m": [], "b": ""}
    return record | more


# ── 가린 자리를 나가는 글에서 되찾기 ────────────────────────────────────────


@pytest.mark.parametrize(
    ("original", "masked", "spans"),
    [
        ("그대로", "그대로", []),
        (f"연락처 {PHONE} 입니다", "연락처 <PHONE_1> 입니다", [[4, 17]]),
        (f"{PHONE}lee@example.test", "<PHONE_1><EMAIL_1>", [[0, 29]]),
        ("a@b.test c@d.test", "<EMAIL_1> <EMAIL_2>", [[0, 8], [9, 17]]),
        # 원문에 있던 토큰 모양은 가린 자리가 아니다.
        (f"<PHONE_1> {PHONE}", "<PHONE_1> <PHONE_2>", [[10, 23]]),
    ],
)
def test_hidden_spans_come_from_the_text_that_leaves(
    original: str, masked: str, spans: list[list[int]]
) -> None:
    assert dump.hidden_spans(original, masked) == spans


def test_token_values_settle_where_a_repeated_separator_is() -> None:
    """★ 토큰 사이의 빈칸을 카드번호 안의 빈칸으로 읽어, 더 넓게 가린 글이 덜 가린 것으로 나왔다."""
    card = "4111 " + "1111 1111 1111"
    text = f"{card} {PHONE} 끝"
    values = {"<CARD_1>": card, "<PHONE_1>": PHONE}
    narrow = dump.hidden_spans(text, f"<CARD_1> {PHONE} 끝", values.get)
    wide = dump.hidden_spans(text, "<CARD_1> <PHONE_1> 끝", values.get)
    assert (narrow, wide) == ([[0, 19]], [[0, 19], [20, 33]])
    # 값을 모르면 자리는 어긋나지만, 보이는 글자 수가 달라 같다고 나오지는 않는다.
    assert dump.hidden_spans(text, "<CARD_1> <PHONE_1> 끝") == [[0, 4], [5, 33]]
    # 같은 값을 다르게 쓴 자리에도 같은 토큰이 온다.
    spaced = " ".join(PHONE)
    values = {"<PHONE_1>": PHONE}
    assert dump.hidden_spans(f"{spaced} {PHONE} 끝", "<PHONE_1> <PHONE_1> 끝", values.get) == [
        [0, 25],
        [26, 39],
    ]


def test_text_that_does_not_line_up_is_unknown_not_unmasked() -> None:
    for masked in ("다른 글 <PHONE_1>", "연락처 <PHONE_1> 이에요", "", f"연락처 {PHONE} 입니다 "):
        assert dump.hidden_spans(f"연락처 {PHONE} 입니다", masked) is None


def test_request_leaves_see_through_json_arguments_and_text_files() -> None:
    encoded = "data:text/plain;base64," + base64.b64encode(PHONE.encode()).decode()
    request = {
        "messages": [
            {"content": [{"type": "text", "text": "가"}, {"type": "text", "text": "나"}]},
            {"tool_calls": [{"function": {"arguments": json.dumps({"note": PHONE})}}]},
            {"content": [{"type": "file", "file": {"file_data": encoded}}]},
        ]
    }
    before = dict(dump.leaves(request))
    assert list(before.values()) == ["가\n나", PHONE, "file", PHONE]
    # 프록시는 가린 글 파트를 첫 파트 하나에 모아 보낸다.
    after = dict(dump.leaves({"messages": [{"content": [{"type": "text", "text": "가\n<X_1>"}]}]}))
    assert dump.hidden_leaves(before, after) == [
        [0, [[2, 3]]],
        [1, [[0, 13]]],
        [2, [[0, 4]]],
        [3, [[0, 13]]],
    ]
    assert dump.hidden_leaves(after, before) is None  # 받은 요청에 없던 글이 생겼다


def test_exposure_ignores_escapes_and_separators_and_blocked_text() -> None:
    text = "번호 010\x1b[31m-1234\x1b[0m 5678"
    seen = SimpleNamespace(verdict="warn", masked_text=None)
    assert dump.exposed(text, seen) == [True, False, False]
    assert dump.exposed(text, SimpleNamespace(verdict="mask", masked_text="번호 <PHONE_1>")) == [
        False,
        False,
        False,
    ]
    assert not any(dump.exposed(text, SimpleNamespace(verdict="block", masked_text=None)))


# ── 분류 — 검사 결과 ────────────────────────────────────────────────────────

LEAK = finding("L-CM-02", 4, 17)


@pytest.mark.parametrize(
    ("base", "head", "kind", "reason"),
    [
        (check("mask", LEAK), check("mask", LEAK), "identical", None),
        (check("block", LEAK), check("mask", LEAK), "weaker", "verdict_lower"),
        (check("mask", LEAK), check(), "weaker", "finding_lost"),
        # 판정이 같아도 가린 자리가 한 글자 줄면 약해진 것이다.
        (check("mask", LEAK), check("mask", finding("L-CM-02", 4, 16)), "weaker", "mask_narrower"),
        (check("mask", LEAK), check("mask", LEAK, m=None, h="?"), "weaker", "mask_unverified"),
        (check("mask", LEAK), {"error": "ValueError"}, "weaker", "newly_error"),
        (check("mask", LEAK, a=[LEAK]), check("mask", LEAK), "weaker", "finding_lost"),
        (check("mask", LEAK), check("block", LEAK), "stronger", "verdict_higher"),
        (check("mask", LEAK), check("mask", finding("L-CM-02", 0, 17)), "stronger", "mask_wider"),
        (check(), check("mask", LEAK), "stronger", "finding_added"),
        ({"error": "ValueError"}, check(), "stronger", "error_fixed"),
        (check("mask", LEAK), check("mask", finding("L-CT-03", 4, 17)), "other", "code_changed"),
        (
            check("mask", LEAK),
            check("mask", finding("L-CM-02", 4, 17, 0.8)),
            "other",
            "finding_detail",
        ),
        (check("mask", LEAK), check("mask", LEAK, h="다른 번호"), "other", "masked_form"),
        (check(), check(d=["l1_busy"]), "other", "degraded_changed"),
    ],
)
def test_check_results_are_classified_by_what_got_weaker(
    base: dict, head: dict, kind: str, reason: str | None
) -> None:
    reasons = compare_check(base, head)
    assert classify(reasons) == kind
    assert reason is None or reason in reasons


def test_one_weaker_reason_outweighs_any_stronger_one() -> None:
    base = check("mask", LEAK)
    head = check("block", finding("L-KR-01", 30, 44))  # 판정은 올랐지만 있던 탐지를 잃었다
    reasons = compare_check(base, head)
    assert {"verdict_higher", "finding_added", "finding_lost"} <= set(reasons)
    assert classify(reasons) == "weaker"


def test_two_findings_may_cover_what_one_did() -> None:
    head = check("mask", finding("L-CM-02", 4, 10), finding("L-CM-02", 10, 17))
    assert classify(compare_check(check("mask", LEAK), head)) == "other"


def test_a_planted_value_seen_again_is_weaker_even_if_nothing_else_moved() -> None:
    hidden, shown = check(x=[False, False]), check(x=[False, True])
    assert compare_check(hidden, shown) == ["newly_exposed"]
    assert classify(compare_check(shown, hidden)) == "stronger"


# ── 분류 — 프록시 · 파일 ────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("base", "head", "kind", "reason"),
    [
        (exchange(passed=False), exchange(passed=False, b="문구"), "other", "response_body"),
        (exchange(passed=False), exchange(), "weaker", "newly_passing"),
        (exchange(), exchange(v="mask", o="2", m=[[0, [[0, 3]]]]), "stronger", "mask_wider"),
        (
            exchange(v="mask", o="1", m=[[0, [[0, 3]]], [2, [[0, 5]]]]),
            exchange(v="mask", o="2", m=[[0, [[0, 9]]]]),
            "weaker",
            "mask_narrower",
        ),
        (exchange(), exchange(o="2", m=None), "weaker", "mask_unverified"),
        (exchange(), exchange(o="2"), "other", "masked_form"),
        (exchange(v="warn"), exchange(v="allow"), "weaker", "verdict_lower"),
        (exchange(passed=False), exchange(passed=False, s=413, v=None), "other", "refusal_status"),
        (exchange(), exchange(t="2"), "other", "response_headers"),
    ],
)
def test_proxy_exchanges_are_classified_by_what_the_upstream_got(
    base: dict, head: dict, kind: str, reason: str
) -> None:
    reasons = compare_exchange(base, head)
    assert classify(reasons) == kind
    assert reason in reasons


def test_a_newly_blocked_file_fails_the_gate_but_a_newly_blocked_request_does_not() -> None:
    """★ 평가 셋의 요청이 새로 막히면 강해진 것이고, 평범한 파일이 새로 막히면 오탐이다."""
    base, head = {"0:aa": exchange()}, {"0:aa": exchange(passed=False)}
    files = compare_items("files", base, head)
    assert files.reasons["file_newly_blocked"] == 1 and files.counts["weaker"] == 1
    assert "newly_passing" not in files.reasons
    proxy = compare_items("proxy", base, head)
    assert proxy.reasons["newly_blocked"] == 1 and proxy.counts["stronger"] == 1


# ── 게이트 단위 ─────────────────────────────────────────────────────────────


def dumped(items: dict[str, Any], **meta: Any) -> dict[str, Any]:
    return {"items": items, "meta": {"inputs": {"셋": [len(items), "h"]}, "seconds": 1.0, **meta}}


def test_a_gate_reports_counts_reasons_and_keys() -> None:
    base = dumped({"s:0": check(), "s:1": check("mask", LEAK), "s:2": check("block", LEAK)})
    head = dumped({"s:0": check(), "s:1": check(), "s:2": check("block", LEAK, d=["x"])})
    diff, result = release_diff.judge("l0", base, head)
    assert result["status"] == "weaker"
    assert result["counts"] == {"identical": 1, "weaker": 1, "stronger": 0, "other": 1}
    assert result["base"] == {"allow": 1, "block": 1, "mask": 1}
    assert result["examples"] == {"weaker": ["s:1"], "other": ["s:2"]}
    assert set(diff.changed) == {"s:1", "s:2"}
    assert set(result["reasons"]) <= compare.REASONS.keys()


@pytest.mark.parametrize(
    ("gate", "base", "head"),
    [
        ("l0", dumped({}), dumped({})),
        ("l0", dumped({"s:0": {"error": "E"}}), dumped({"s:0": {"error": "E"}})),
        ("l0", dumped({"s:0": check()}), dumped({"s:0": check()}, inputs={"셋": [1, "다름"]})),
        # 도는 동안 파일이 바뀌면 해시가 달라 짝이 없다.
        ("files", dumped({"0:aa": exchange()}), dumped({"0:bb": exchange()})),
        ("exposure", dumped({"0:0": check()}, planted=0), dumped({"0:0": check()}, planted=0)),
    ],
)
def test_a_comparison_that_proves_nothing_is_not_a_pass(gate: str, base: dict, head: dict) -> None:
    _, result = release_diff.judge(gate, base, head)
    assert result["status"] == "error" and result["problems"]


def test_l1_rows_that_skipped_the_model_make_the_gate_incomplete() -> None:
    meta = {"model_calls": 1, "model_sha256": "m", "skipped": 0}
    items = {"s:0": check()}
    good = dumped(items, **meta)
    assert release_diff.judge("l1", good, good)[1]["status"] == "ok"
    for broken in ({"skipped": 2}, {"model_calls": 0}, {"model_sha256": "다름"}):
        head = dumped(items, **{**meta, **broken})
        assert release_diff.judge("l1", good, head)[1]["status"] == "error"
    assert dump.l1_unfinished({"d": ["l1_timeout"]}) and not dump.l1_unfinished({"d": []})
    assert not dump.l1_unfinished({"d": ["l1_chunk_cap"]})


def test_a_policy_only_one_side_refuses_counts_once() -> None:
    accepted = {f"0:0.5:plain:{i}": check() for i in range(3)} | {"1:0.5:plain:0": check()}
    refused = {"0:0.5:plain": {"policy": "ValidationError"}, "1:0.5:plain:0": check()}
    diff = compare_items("custom", accepted, refused)
    assert (diff.items, diff.unpaired) == (2, 0)
    assert diff.reasons == {"policy_refused": 1} and diff.counts["other"] == 1
    assert compare_items("custom", refused, accepted).reasons == {"policy_accepted": 1}
    assert compare_items("custom", refused, refused).counts == {"identical": 2}


def test_exit_code_tells_weaker_from_not_run() -> None:
    code = compare.exit_code
    assert code([("l0", "ok"), ("files", "skipped")], ()) == 0
    assert code([("l0", "ok"), ("files", "skipped")], ("files",)) == 1
    assert code([("l0", "error")], ()) == 1
    assert code([("l0", "error"), ("proxy", "weaker")], ("l0",)) == 2


def test_command_line_mistakes_do_not_look_like_a_weaker_result(
    capsys: pytest.CaptureFixture[str],
) -> None:
    for argv in ([], ["--base", "v1", "--out", "o", "--gates", "l9"]):
        with pytest.raises(SystemExit) as raised:
            release_diff.parse_args(argv)
        assert raised.value.code == 1
    capsys.readouterr()
    args = release_diff.parse_args(["--base", "v1", "--out", "o", "--gates", "files,l0"])
    assert args.gates == ("l0", "files") and args.head == "HEAD"
    assert "l1" not in release_diff.DEFAULT_GATES


def test_missing_inputs_are_named(tmp_path: Path) -> None:
    args = release_diff.parse_args(["--base", "v1", "--out", "o", "--data-dir", str(tmp_path)])
    for gate in ("l0", "proxy", "exposure", "files", "l1"):
        assert release_diff.missing_input(gate, args), gate
    assert release_diff.missing_input("custom", args) is None
    result = release_diff.run_gate("files", args, tmp_path, tmp_path)
    assert result["status"] == "skipped" and "--files-list" in result["reason"]


def test_real_files_are_keyed_by_number_and_hash(tmp_path: Path) -> None:
    lists = [tmp_path / "a.txt", tmp_path / "b.txt"]
    lists[0].write_text("/x/하나\n/x/둘\n", "utf-8")
    lists[1].write_text("/x/셋", "utf-8")
    assert dump.listed_paths(lists) == ["/x/하나", "/x/둘", "/x/셋"]


def test_a_failed_dump_reports_its_own_line_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """★ 트레이스백에는 검사하던 글이 섞일 수 있다 — 덤프가 스스로 적은 줄만 옮긴다."""
    stderr = f"ValueError: {PHONE}\ndump: ValueError (rules.py:10)\n경고 {PHONE}\n".encode()
    failed = subprocess.CompletedProcess([], 1, stderr=stderr)
    monkeypatch.setattr(release_diff.subprocess, "run", lambda *a, **k: failed)
    args = release_diff.parse_args(["--base", "v1", "--out", str(tmp_path)])
    result = release_diff.run_gate("custom", args, tmp_path, tmp_path)
    assert result == {"status": "error", "reason": "base: ValueError (rules.py:10)"}


def test_garim_from_outside_the_tree_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in [n for n in sys.modules if n == "garim" or n.startswith("garim.")]:
        monkeypatch.delitem(sys.modules, name)
    with pytest.raises(dump.GateError):
        dump.assert_isolated(tmp_path)  # 하나도 안 올라왔다
    inside = SimpleNamespace(__file__=str(tmp_path / "garim" / "__init__.py"))
    monkeypatch.setitem(sys.modules, "garim", inside)
    assert dump.assert_isolated(tmp_path) == 1
    monkeypatch.setitem(sys.modules, "garim.api", SimpleNamespace(__file__="/else/garim/api.py"))
    with pytest.raises(dump.GateError, match="garim.api"):
        dump.assert_isolated(tmp_path)


def test_load_gate_waits_and_gives_up() -> None:
    loads = iter([9.0, 7.0, 3.0])
    slept: list[float] = []
    assert trees.wait_for_load(4, load=lambda: next(loads), sleep=slept.append)
    assert slept == [30, 30]
    assert not trees.wait_for_load(4, load=lambda: 9.0, sleep=slept.append, seconds=60)


def test_worktree_copy_takes_tracked_files_as_they_are(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, target = tmp_path / "repo", tmp_path / "copy"
    (root / "garim").mkdir(parents=True)
    (root / "garim" / "api.py").write_text("고친 것", "utf-8")
    listed = {"-z": b"garim/api.py\0garim/deleted.py\0", "--others": b"garim/new.py\0"}
    monkeypatch.setattr(trees, "git", lambda *args, root: listed[args[1]])
    assert trees.copy_worktree(target, root) == 1  # 추적하지 않는 새 파일은 세기만 한다
    assert [p.name for p in target.rglob("*.py")] == ["api.py"]
    assert (target / "garim" / "api.py").read_text("utf-8") == "고친 것"


# ── tools/release_check.py ──────────────────────────────────────────────────

PYPROJECT = '[project]\nname = "garim-guard"\nversion = "1.2.3"\n'
LOCK = '[[package]]\nname = "other"\nversion = "9"\n\n[[package]]\nname = "{}"\nversion = "{}"\n'


@pytest.mark.parametrize(
    ("name", "version", "ok"),
    [("garim-guard", "1.2.3", True), ("garim-guard", "1.2.2", False), ("else", "1.2.3", False)],
)
def test_lock_must_name_the_same_version(name: str, version: str, ok: bool) -> None:
    assert release_check.check_version(PYPROJECT, LOCK.format(name, version)).ok is ok


@pytest.mark.parametrize(
    ("heading", "ok"),
    [
        ("## 1.2.3 — 2026-12-26", True),
        ("## 1.2.3 — 미배포", False),
        ("## 1.2.3", False),
        ("## 1.2.3 — 20261226", False),
        ("## 1.2.3 — 2026-13-01", False),
        ("## 1.2.2 — 2026-12-26", False),
        ("## 1.2.30 — 2026-12-26", False),
    ],
)
def test_changelog_top_section_is_this_version_with_a_date(heading: str, ok: bool) -> None:
    text = f"# 변경 기록\n\n머리말\n\n{heading}\n\n글\n\n## 1.2.3 — 2026-01-01\n"
    assert release_check.check_changelog(text, "1.2.3").ok is ok


def test_ci_uses_the_latest_run_of_this_commit() -> None:
    def ran(day: int, status: str, conclusion: str, sha: str = "a" * 40) -> dict[str, str]:
        return {
            "headSha": sha,
            "status": status,
            "conclusion": conclusion,
            "createdAt": f"2026-12-{day}T00:00:00Z",
            "url": "u",
        }

    red, green = ran(20, "completed", "failure"), ran(21, "completed", "success")
    assert release_check.judge_runs([green, red], "a" * 40).ok
    assert not release_check.judge_runs([red], "a" * 40).ok
    assert not release_check.judge_runs([green, ran(22, "in_progress", "")], "a" * 40).ok
    assert not release_check.judge_runs([green], "b" * 40).ok
    assert not release_check.judge_runs([], "a" * 40).ok


def fake_git(answers: dict[str, release_check.Output], calls: list[tuple[str, ...]]) -> Any:
    def run(*command: str) -> release_check.Output:
        calls.append(command)
        return next(out for part, out in answers.items() if part in command)

    return run


def test_checks_stay_off_the_network_without_ci(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "pyproject.toml").write_text(PYPROJECT, "utf-8")
    (tmp_path / "uv.lock").write_text(LOCK.format("garim-guard", "1.2.3"), "utf-8")
    (tmp_path / "CHANGELOG.md").write_text("## 1.2.3 — 2026-12-26\n", "utf-8")
    ok = release_check.Output
    answers = {
        "HEAD^{commit}": ok(0, "", ""),
        "refs/tags/v1.2.3^{commit}": ok(0, "a" * 40, ""),
        "rev-parse": ok(0, "a" * 40, ""),
        "status": ok(0, "", ""),
        "merge-base": ok(0, "", ""),
    }
    calls: list[tuple[str, ...]] = []
    monkeypatch.setattr(release_check, "ROOT", tmp_path)
    monkeypatch.setattr(release_check, "run", fake_git(answers, calls))
    assert release_check.main(["--tag", "v1.2.3"]) == 0
    assert {command[0] for command in calls} == {"git"}
    assert not {"fetch", "ls-remote", "push", "pull"} & {word for c in calls for word in c}
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 6 and lines[-1].startswith("안 봄")

    # 하나씩 어긋나면 실패한다.
    broken = {
        "status": ok(0, " M a.py\n?? b.py", ""),
        "merge-base": ok(1, "", ""),
        "refs/tags/v1.2.3^{commit}": ok(0, "b" * 40, ""),
    }
    for part, out in broken.items():
        monkeypatch.setattr(release_check, "run", fake_git({**answers, part: out}, calls))
        assert release_check.main(["--tag", "v1.2.3"]) == 1
        assert capsys.readouterr().out.count("실패") == 1
    monkeypatch.setattr(release_check, "run", fake_git(answers, calls))
    assert release_check.main(["--tag", "v1.2.4"]) == 1


# ── RELEASING.md ────────────────────────────────────────────────────────────


def test_release_procedure_names_things_that_exist() -> None:
    """절차에 적은 파일과 이 저장소 도구의 옵션이 실제로 있는지만 본다."""
    text = (trees.ROOT / "RELEASING.md").read_text("utf-8")
    for path in re.findall(r"\b(?:bench|tools|docs|tests)/[\w/]+\.(?:py|md)\b", text):
        assert (trees.ROOT / path).is_file(), path
    for target in re.findall(r"\]\(([^)#:]+)\)", text):
        assert (trees.ROOT / target).is_file(), target
    known = Path(release_diff.__file__).read_text("utf-8")
    command = re.search(r"bench/release_diff\.py((?:.*\\\n)*.*)", text)
    assert command is not None
    for option in re.findall(r"--[a-z-]+", command.group(1)):
        assert f'"{option}"' in known, option
