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

# 사람에게 보이는 이름 — 막은 까닭을 알릴 때 코드 옆에 쓴다(DESIGN §2).
CODE_NAMES: dict[str, str] = {
    "L-KR-01": "주민등록번호",
    "L-KR-02": "외국인등록번호",
    "L-KR-03": "여권번호",
    "L-KR-04": "운전면허번호",
    "L-KR-05": "사업자등록번호",
    "L-KR-06": "법인등록번호",
    "L-KR-07": "건강보험증번호",
    "L-KR-08": "계좌번호",
    "L-CM-01": "카드번호",
    "L-CM-02": "전화번호",
    "L-CM-03": "이메일",
    "L-CM-04": "IP · MAC 주소",
    "L-CT-01": "성명",
    "L-CT-02": "주소",
    "L-CT-03": "내부 식별자",
    "L-SEC-01": "API 키 · 토큰",
    "L-SEC-02": "국내 서비스 키",
    "L-SEC-03": "개인키 · 인증 토큰",
    "L-SEC-04": "DB 접속 정보",
    "L-SEC-05": "키로 보이는 문자열",
    "L-DOC-01": "기밀 표식",
    "A-INJ-01": "프롬프트 인젝션",
    "A-INJ-02": "프롬프트 인젝션(외부 자료)",
    "A-JB-01": "탈옥 시도",
    "A-JB-02": "탈옥 시도",
    "A-LEAK-01": "시스템 프롬프트 유출 시도",
}

BUILTIN_CODES = frozenset(DEFAULT_CODE_MODES) | ATTACK_CODES

# L0 규칙이 코드마다 낼 수 있는 가장 높은 신뢰도 — `thresholds.l0` 가 이보다 높으면 그 코드는
# 규칙으로 잡히지 않는다. 값은 `garim/detect/rules/` 에 있고, 어긋나면 `tests/test_policy.py` 가
# 실패한다.
L0_MAX_CONFIDENCE: dict[str, float] = {
    "L-KR-01": 1.0,
    "L-KR-02": 0.6,
    "L-KR-03": 0.8,
    "L-KR-04": 0.8,
    "L-KR-05": 1.0,
    "L-KR-06": 1.0,
    "L-KR-07": 0.8,
    "L-KR-08": 0.8,
    "L-CM-01": 1.0,
    "L-CM-02": 0.8,
    "L-CM-03": 0.8,
    "L-CM-04": 0.8,
    "L-SEC-01": 1.0,
    "L-SEC-02": 0.95,
    "L-SEC-03": 1.0,
    "L-SEC-04": 0.95,
    "L-SEC-05": 0.7,
    "L-DOC-01": 0.85,
    "A-INJ-01": 0.85,
    "A-INJ-02": 0.85,
    "A-JB-01": 0.8,
    "A-JB-02": 0.8,
    "A-LEAK-01": 0.85,
}

# L1 개체의 점수(0 ~ 1)에 곱하는 값(`pipeline._l1_findings`). 점수가 1 을 넘지 않으므로 그 코드의 L1
# 탐지가 낼 수 있는 가장 높은 신뢰도이기도 하다. 공격 점수에는 곱하지 않는다(가장 높으면 1.0).
L1_PII_SCALE: dict[str, float] = {
    "L-KR-01": 0.7,
    "L-KR-02": 0.7,
    "L-KR-03": 0.9,
    "L-KR-04": 0.9,
    "L-KR-05": 0.9,
    "L-KR-06": 0.9,
    "L-KR-07": 0.9,
    "L-KR-08": 0.9,
    "L-CM-01": 0.9,
    "L-CM-02": 0.9,
    "L-CM-03": 0.9,
    "L-CT-01": 0.9,
    "L-CT-02": 0.9,
    "L-CT-03": 0.9,
}


def builtin_mode(code: str) -> str | None:
    """내장 코드의 기본 판정. 내장 코드가 아니면 None."""
    if code in ATTACK_CODES:
        return ATTACK_DEFAULT_MODE
    return DEFAULT_CODE_MODES.get(code)
