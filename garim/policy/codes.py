"""탐지 코드와 기본 판정 — 정책 검증(`schema`)과 판정(`engine`)이 같은 목록을 쓴다."""

from __future__ import annotations

SEVERITY = {"allow": 0, "mask": 1, "warn": 2, "block": 3}

DEFAULT_CODE_MODES: dict[str, str] = {
    "L-KR-01": "block",
    "L-KR-02": "block",
    "L-KR-03": "mask",
    "L-KR-04": "mask",
    "L-KR-05": "mask",
    "L-KR-06": "mask",
    "L-KR-07": "mask",
    "L-KR-08": "mask",
    "L-CM-01": "mask",
    "L-CM-02": "mask",
    "L-CM-03": "mask",
    "L-CM-04": "mask",
    "L-CT-01": "mask",
    "L-CT-02": "mask",
    "L-CT-03": "mask",
    "L-SEC-01": "block",
    "L-SEC-02": "block",
    "L-SEC-03": "block",
    "L-SEC-04": "block",
    "L-SEC-05": "warn",
    "L-DOC-01": "warn",
}

# 공격 탐지 코드 — 기본 판정은 warn 이다(`PolicyEngine.mode_for`). `A-ENC-*` · `A-KO-*` · `A-MISC-*`
# 는 탐지의 `evasion` 에 붙는 은닉 표시라 판정 코드가 아니다.
ATTACK_CODES = frozenset({"A-INJ-01", "A-INJ-02", "A-JB-01", "A-JB-02", "A-LEAK-01"})
ATTACK_DEFAULT_MODE = "warn"

BUILTIN_CODES = frozenset(DEFAULT_CODE_MODES) | ATTACK_CODES


def builtin_mode(code: str) -> str | None:
    """내장 코드의 기본 판정. 내장 코드가 아니면 None."""
    if code in ATTACK_CODES:
        return ATTACK_DEFAULT_MODE
    return DEFAULT_CODE_MODES.get(code)
