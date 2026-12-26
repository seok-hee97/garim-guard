"""두 리비전의 덤프를 견줘, 달라진 항목마다 까닭을 붙이고 네 갈래로 나눈다.

기준은 하나다 — 달라진 결과가 직전 릴리스보다 **약하면** 안 된다. 판정이 내려가거나, 있던 탐지와
가린 자리가 더는 덮이지 않거나, 심은 값이 새로 보이는 것이다. 맞춰 볼 수 없는 변화도 약한 쪽으로
센다 — 약해지지 않았다고 말할 근거가 없다. 여기는 순수 함수뿐이고 `garim` 을 쓰지 않는다.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from bench.release_gates.dump import merged

# garim.policy.codes.SEVERITY 와 같다. 덤프를 견주는 쪽은 어느 리비전의 garim 도 import 하지 않는다.
RANK = {"allow": 0, "mask": 1, "warn": 2, "block": 3}

WEAKER = {
    "verdict_lower": "판정이 내려갔다",
    "finding_lost": "기준의 탐지가 덮이지 않는다",
    "mask_narrower": "가린 자리가 줄었다",
    "mask_unverified": "나가는 글이 바뀌었는데 가린 자리를 맞춰 볼 수 없다",
    "newly_exposed": "심은 값이 새로 보인다",
    "newly_passing": "막히던 것이 나간다",
    "newly_error": "예외가 새로 난다",
    "file_newly_blocked": "지나가던 파일이 막힌다",
}
STRONGER = {
    "verdict_higher": "판정이 올라갔다",
    "finding_added": "새 자리를 잡았다",
    "mask_wider": "더 넓게 가렸다",
    "no_longer_exposed": "보이던 값이 가려졌다",
    "newly_blocked": "나가던 요청이 막힌다",
    "error_fixed": "나던 예외가 없어졌다",
}
OTHER = {
    "code_changed": "같은 자리의 코드가 바뀌었다",
    "finding_detail": "층 · 규칙 이름 · 신뢰도가 바뀌었다",
    "degraded_changed": "강등 사유가 바뀌었다",
    "masked_form": "가린 자리는 같고 나가는 글의 모양이 바뀌었다",
    "response_body": "응답 본문 · 거절 문구가 바뀌었다",
    "response_headers": "응답 헤더가 바뀌었다",
    "refusal_status": "거절의 상태 코드 · 판정이 바뀌었다",
    "policy_refused": "받던 정책을 거부한다",
    "policy_accepted": "거부하던 정책을 받는다",
    "record_changed": "그 밖의 기록이 바뀌었다",
}
REASONS = {**WEAKER, **STRONGER, **OTHER}
Record = dict[str, Any]


def uncovered(spans: Iterable[Any], cover: Iterable[Any]) -> int:
    """`spans` 의 글자 가운데 `cover` 가 덮지 않는 수."""
    left = 0
    walls = merged(cover)
    for start, end in merged(spans):
        left += end - start
        left -= sum(max(0, min(end, e) - max(start, s)) for s, e in walls)
    return left


def classify(reasons: Iterable[str]) -> str:
    """약한 까닭이 하나라도 있으면 약해진 것이다."""
    found = set(reasons)
    if found & WEAKER.keys():
        return "weaker"
    if found & STRONGER.keys():
        return "stronger"
    return "other" if found else "identical"


def _error_reasons(base: Record, head: Record) -> list[str]:
    if "error" in base and "error" in head:
        return ["record_changed"]  # 둘 다 예외인데 종류가 다르다
    return ["newly_error"] if "error" in head else ["error_fixed"]


def _rank_reasons(base: str | None, head: str | None) -> list[str]:
    if base == head:
        return []
    if base not in RANK or head not in RANK:
        return ["verdict_lower"] if base in RANK and base != "allow" else ["record_changed"]
    return ["verdict_higher" if RANK[head] > RANK[base] else "verdict_lower"]


def _finding_reasons(base: Record, head: Record) -> list[str]:
    reasons = []
    for kind in ("l", "a"):  # 유출과 공격은 서로를 대신하지 못한다
        ours, theirs = base[kind], head[kind]
        if ours == theirs:
            continue
        old, new = [f[1:3] for f in ours], [f[1:3] for f in theirs]
        lost, added = uncovered(old, new) > 0, uncovered(new, old) > 0
        if lost:
            reasons.append("finding_lost")
        if added:
            reasons.append("finding_added")
        if not lost and not added:
            same = {tuple(f[:3]) for f in ours} == {tuple(f[:3]) for f in theirs}
            reasons.append("finding_detail" if same else "code_changed")
    return reasons


def _mask_reasons(base: Iterable[Any] | None, head: Iterable[Any] | None) -> list[str]:
    """나가는 글이 바뀌었을 때 — 가린 자리가 줄었나, 늘었나, 모양만 바뀌었나."""
    if base is None or head is None:
        return ["mask_unverified"]
    base, head = list(base), list(head)
    reasons = []
    if uncovered(base, head):
        reasons.append("mask_narrower")
    if uncovered(head, base):
        reasons.append("mask_wider")
    return reasons or ["masked_form"]


def compare_check(base: Record, head: Record) -> list[str]:
    """검사 결과 하나(`dump.check_record`)."""
    if base == head:
        return []
    if "error" in base or "error" in head:
        return _error_reasons(base, head)
    reasons = _rank_reasons(base["v"], head["v"]) + _finding_reasons(base, head)
    # 막힌 글은 나가지 않는다 — 가린 자리는 둘 다 나갈 때만 견준다(막히던 것은 판정이 잡는다).
    if "block" not in (base["v"], head["v"]) and base["h"] != head["h"]:
        reasons += _mask_reasons(base["m"], head["m"])
    seen = list(zip(base.get("x", ()), head.get("x", ()), strict=True))
    if any(new and not old for old, new in seen):
        reasons.append("newly_exposed")
    if any(old and not new for old, new in seen):
        reasons.append("no_longer_exposed")
    if base["d"] != head["d"]:
        reasons.append("degraded_changed")
    return list(dict.fromkeys(reasons)) or ["record_changed"]


def _leaf_mask_reasons(base: Record, head: Record) -> list[str]:
    if base["m"] is None or head["m"] is None:
        return ["mask_unverified"]
    old, new = dict(base["m"]), dict(head["m"])  # 글 번호 → 가린 구간
    reasons: list[str] = []
    for leaf in old.keys() | new.keys():
        reasons += _mask_reasons(old.get(leaf, []), new.get(leaf, []))
    found = [reason for reason in dict.fromkeys(reasons) if reason != "masked_form"]
    return found or ["masked_form"]


def compare_exchange(base: Record, head: Record, *, files: bool = False) -> list[str]:
    """프록시 요청 하나(`dump.Exchange`). `files` 면 새로 막히는 것도 약해진 것으로 센다."""
    if base == head:
        return []
    if "error" in base or "error" in head:
        return _error_reasons(base, head)
    reasons: list[str] = []
    if base["p"] and head["p"]:
        reasons += _rank_reasons(base["v"], head["v"])
        if base["o"] != head["o"]:
            reasons += _leaf_mask_reasons(base, head)
    elif head["p"]:
        reasons.append("newly_passing")
    elif base["p"]:
        reasons.append("file_newly_blocked" if files else "newly_blocked")
    elif (base["s"], base["v"]) != (head["s"], head["v"]):
        reasons.append("refusal_status")
    if base["d"] != head["d"]:
        reasons.append("degraded_changed")
    if base["b"] != head["b"]:
        reasons.append("response_body")
    if base["t"] != head["t"]:
        reasons.append("response_headers")
    return list(dict.fromkeys(reasons)) or ["record_changed"]


@dataclass
class Diff:
    """게이트 하나의 대조 결과."""

    items: int = 0
    counts: Counter[str] = field(default_factory=Counter)
    reasons: Counter[str] = field(default_factory=Counter)
    # 달라진 항목만 — 열쇠 → 까닭들. 갈래는 까닭에서 나온다(`classify`).
    changed: dict[str, list[str]] = field(default_factory=dict)
    unpaired: int = 0
    base: Counter[str] = field(default_factory=Counter)
    head: Counter[str] = field(default_factory=Counter)

    def keys_of(self, kind: str) -> list[str]:
        return [key for key, reasons in self.changed.items() if classify(reasons) == kind]


def tally(record: Record) -> str:
    """한쪽 결과의 이름 — 요약에서 세는 것."""
    if "policy" in record:
        return "policy"
    if "error" in record:
        return "error"
    if "p" in record:
        return "passed" if record["p"] else "refused"
    return str(record["v"])


def _settle_policies(
    base: dict[str, Record], head: dict[str, Record]
) -> tuple[dict[str, Record], dict[str, Record]]:
    """한쪽만 거부한 정책 조합은 글마다가 아니라 조합 하나로 견준다."""
    refused = {key for side in (base, head) for key, record in side.items() if "policy" in record}
    if not refused:
        return base, head
    settled = []
    for side in (base, head):
        kept = {k: v for k, v in side.items() if k.rsplit(":", 1)[0] not in refused}
        settled.append({**{key: side.get(key, {"policy": None}) for key in refused}, **kept})
    return settled[0], settled[1]


def compare_policy(base: Record, head: Record) -> list[str]:
    if base["policy"] is None:
        return ["policy_refused"]
    if head["policy"] is None:
        return ["policy_accepted"]
    return [] if base == head else ["record_changed"]


def compare_items(gate: str, base: dict[str, Record], head: dict[str, Record]) -> Diff:
    if gate == "custom":
        base, head = _settle_policies(base, head)
    diff = Diff(unpaired=len(base.keys() ^ head.keys()))
    for key, old in base.items():
        if key not in head:
            continue
        new = head[key]
        if "policy" in old:
            reasons = compare_policy(old, new)
        elif gate in ("proxy", "files"):
            reasons = compare_exchange(old, new, files=gate == "files")
        else:
            reasons = compare_check(old, new)
        diff.items += 1
        diff.counts[classify(reasons)] += 1
        diff.base[tally(old)] += 1
        diff.head[tally(new)] += 1
        if reasons:
            diff.changed[key] = reasons
            diff.reasons.update(reasons)
    return diff


def problems(gate: str, base: dict[str, Any], head: dict[str, Any], diff: Diff) -> list[str]:
    """대조가 성립하지 않는 까닭 — 하나라도 있으면 "같다" 를 통과로 읽을 수 없다."""
    found = []
    if base["inputs"] != head["inputs"]:
        found.append("두 쪽에 들어간 입력이 다르다")
    if diff.unpaired:
        found.append(f"한쪽에만 있는 항목 {diff.unpaired:,}개(도는 동안 입력이 바뀌었다)")
    if not diff.items:
        found.append("견준 항목이 없다")
    elif {"error"} in (set(diff.base), set(diff.head)):
        found.append("한쪽의 모든 항목이 예외로 끝났다")
    if gate == "exposure" and not head["planted"]:
        found.append("심은 값이 든 글이 하나도 없다")
    if gate == "l1":
        if not (base["model_calls"] and head["model_calls"]):
            found.append("모델이 한 번도 불리지 않았다")
        if base["model_sha256"] != head["model_sha256"]:
            found.append("두 쪽의 모델 파일이 다르다")
        if skipped := base["skipped"] + head["skipped"]:
            found.append(f"L1 을 다 돌지 못한 행 {skipped:,}개 — 한가할 때 다시 돌린다")
    return found


def exit_code(results: Iterable[tuple[str, str]], explicit: Iterable[str]) -> int:
    """`(게이트, 상태)` 들의 종료 코드. 약해짐 2 > 돌지 못함 1 > 0."""
    results, explicit = list(results), set(explicit)
    if any(status == "weaker" for _, status in results):
        return 2
    if any(s == "error" or (s == "skipped" and gate in explicit) for gate, s in results):
        return 1
    return 0
