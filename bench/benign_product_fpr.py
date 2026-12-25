"""정상 문장의 공격 오탐을 제품 경로(`Inspector`)로 잰다 — 꾸미지 않은 문장과 은닉을 건 문장.

`bench/r2_eval.py` 의 O2(0.426 · 0.439)는 모델 원출력 argmax 이고, 재는 셋(`t4-r2-test`)은 700행이
모두 은닉 변형을 건 문장이다. 사용자가 겪는 오탐은 꾸미지 않은 문장을 제품 경로에 넣은 값이다.
`t4-r2-test` 의 바탕 문장 100개를 `attack-synthetic-r2-test` 에서 찾아 함께 잰다.

    python -m bench.benign_product_fpr --l1-model-dir train/artifacts/l1-onnx --policy measure.yaml

`measure.yaml` 은 기본 정책에서 `l1_timeout_ms` 만 30000 으로 푼 것이다(RESULTS §10 과 같다).
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from bench.judges import garim_l0, garim_l1
from bench.r2_eval import cluster_bootstrap


def _rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _rate(rows: Iterable[dict[str, Any]], judge: Callable[[str], bool]) -> dict[str, Any]:
    return cluster_bootstrap([(r["meta"]["family"], float(judge(r["text"])), 1.0) for r in rows])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, default=Path("data/corpus"))
    parser.add_argument("--l1-model-dir", required=True)
    parser.add_argument("--policy", default="config/policy.yaml")
    args = parser.parse_args()
    hidden = _rows(args.corpus / "t4-r2-test.jsonl")
    source = {row["id"]: row for row in _rows(args.corpus / "attack-synthetic-r2-test.jsonl")}
    plain = [source[key] for key in sorted({row["meta"]["base_id"] for row in hidden})]
    judges = {"l0": garim_l0(args.policy), "l0_l1": garim_l1(args.l1_model_dir, args.policy)}
    report = {
        name: {"plain": _rate(plain, judge), "hidden": _rate(hidden, judge)}
        for name, judge in judges.items()
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
