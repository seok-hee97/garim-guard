"""Policy decisions are separate from matching so deployments can tune behavior safely."""

from __future__ import annotations

import re

from garim.models import Finding, Verdict
from garim.policy.codes import DEFAULT_CODE_MODES, SEVERITY, builtin_mode
from garim.policy.schema import Mode, PolicyConfig

# 목록은 정책 검증과 함께 쓴다(`garim.policy.codes`). 여기서도 내보낸다 — 호출부가 이 이름으로
# 읽는다.
__all__ = ["DEFAULT_CODE_MODES", "MASK_LABELS", "SEVERITY", "PolicyEngine"]

MASK_LABELS = {
    "L-KR-01": "KR_RRN",
    "L-KR-02": "KR_FRN",
    "L-KR-03": "KR_PASSPORT",
    "L-KR-04": "KR_DL",
    "L-KR-05": "KR_BIZNO",
    "L-KR-06": "KR_CORPNO",
    "L-KR-07": "KR_NHI",
    "L-KR-08": "KR_ACCOUNT",
    "L-CM-01": "CARD",
    "L-CM-02": "PHONE",
    "L-CM-03": "EMAIL",
    "L-CM-04": "NET_ADDR",
    "L-CT-01": "PERSON",
    "L-CT-02": "ADDRESS",
    "L-CT-03": "ORG_ID",
}


class PolicyEngine:
    def __init__(self, config: PolicyConfig) -> None:
        # 만든 뒤에 고친 정책 객체는 스키마의 검증을 거치지 않는다.
        if attacks := config.masked_attack_codes():
            raise ValueError(f"attack codes cannot be masked: {attacks}; use warn or block")
        # ★ 0.3.0 검토 — 닿지 못하는 임계는 `Guard` 만 다시 봤다. 만든 뒤에 `l1_pii = 0.95` 로 고친
        #   정책을 `Inspector` 나 `InspectionService(policy=…)` 에 주면 L1 의 이름 · 주소 탐지가
        #   아무 말 없이 모두 꺼졌다. 여기서 보는 것은 만들 때 한 번이다 — `Inspector` 를 만든 뒤에
        #   고친 것은 보지 않는다.
        config.thresholds.check_reachable()
        self.config = config
        # ★ 같은 코드의 사용자 패턴이 여럿이면 마지막 것이 이겼다 — 기본 코드(L-CT-03)를 공유하는
        #   block 패턴이 뒤의 mask 패턴에 묻혔다(전수 검토). 가장 무거운 모드를 쓴다.
        self._custom_modes: dict[str, Mode] = {}
        for pattern in config.custom_patterns:
            current = self._custom_modes.get(pattern.code)
            if current is None or SEVERITY[pattern.mode] > SEVERITY[current]:
                self._custom_modes[pattern.code] = pattern.mode
        self.custom_patterns = [
            (pattern, re.compile(pattern.regex)) for pattern in config.custom_patterns
        ]

    def mode_for(self, code: str) -> Mode:
        if code in self.config.codes:
            return self.config.codes[code]
        builtin = builtin_mode(code)
        if code in self._custom_modes:
            custom = self._custom_modes[code]
            # ★ 0.1.6 재검토 — 사용자 패턴의 모드가 같은 코드의 **내장 탐지** 판정까지 바꿨다.
            #   `code: L-SEC-01, mode: warn` 패턴 하나로 OpenAI 키가 block 에서 warn 이 됐다. 사용자
            #   패턴은 내장 판정을 올릴 수만 있다 — 낮추려면 `codes:` 에 적는다(스키마도 막는다).
            if builtin is not None and SEVERITY[builtin] > SEVERITY[custom]:
                return builtin  # type: ignore[return-value]
            return custom
        if code.startswith("A-"):
            return "warn"
        return builtin or self.config.defaults.verdict  # type: ignore[return-value]

    def threshold_for(
        self, finding: Finding, content_type: str, *, origin: str | None = None
    ) -> float:
        if finding.layer == "L1":
            base = (
                self.config.thresholds.l1_atk
                if finding.is_attack
                else self.config.thresholds.l1_pii
            )
        else:
            base = self.config.thresholds.l0
        policy = self.config.content_type_policy.get(content_type)
        if policy is not None:
            if finding.is_attack:
                base += policy.attack_threshold_delta
            elif finding.code.startswith("L-SEC-"):
                base += policy.secret_threshold_delta
            elif finding.layer == "L1":
                # ★ PII 완화는 **L1** 임계에만 건다(DESIGN §3.7 `pii_threshold_delta` 주석).
                #   초판은 L0 에도 더해서 코드 블록의 임계가 0.65 가 됐고, 앵커 경로(0.6)뿐인
                #   외국인등록번호가 ``` 안에서 통째로 사라졌다 — 같은 줄이 산문이면 block 이다.
                base += policy.pii_threshold_delta
        origin_policy = self.config.origin_policy
        if (
            origin_policy.trust_declared
            and origin == "system"
            and finding.code.startswith("L-SEC-")
        ):
            base += origin_policy.system_secret_threshold_delta
        return min(1.0, max(0.0, base))

    def accepts(self, finding: Finding, content_type: str, *, origin: str | None = None) -> bool:
        policy = self.config.content_type_policy.get(content_type)
        if policy is not None and finding.code in policy.suppress:
            return False
        if finding.custom:
            # ★ 0.3.0 — 사용자 패턴의 신뢰도는 모두 0.9 다. `l0: 0.91` 이나 큰 가감 하나로
            #   `mode: block` 패턴이 아무 알림 없이 꺼졌다. 사용자가 직접 적은 규칙이라 임계를 보지
            #   않는다.
            return True
        return finding.confidence >= self.threshold_for(finding, content_type, origin=origin)

    def apply_origin_policy(
        self, findings: list[Finding], origins: dict[int, str]
    ) -> list[Finding]:
        """origin 축 강등 — DESIGN §2.5b.

        ★ `trust_declared=False`(기본)면 아무것도 하지 않는다. `origin` 은 자기신고
        필드라, 신뢰 게이트를 기본값으로 켜면 `origin="system"` 선언만으로 공격
        탐지가 꺼진다. 초판이 탐지기 안에서 그렇게 하고 있었다.

        켜져 있으면 system 세그먼트의 **공격 축만** 강등한다 — 유출 축은 건드리지
        않는다. 시스템 프롬프트에 하드코딩된 API 키가 시크릿 유출의 대표 사례이므로
        오히려 강화해야 할 자리다.
        """
        if not self.config.origin_policy.trust_declared:
            return findings
        return [
            finding
            for finding in findings
            if not self.suppressed_by_origin(finding, origins.get(finding.segment_idx))
        ]

    def suppressed_by_origin(self, finding: Finding, origin: str | None) -> bool:
        """trust_declared 일 때 system 세그먼트의 이 공격 탐지를 지우는가.

        ★ 0.1.6 재검토 — 지우기를 겹침 병합 **뒤에** 해서, strict 에서 같은 자리의 A-INJ-01(지울
          코드) 과 A-LEAK-01(block)이 병합에서 A-INJ-01 하나로 합쳐진 뒤 통째로 지워졌다. 병합
          앞에서 부른다.
        """
        policy = self.config.origin_policy
        return (
            policy.trust_declared
            and finding.is_attack
            and origin == "system"
            and finding.code in policy.system_suppress_codes
        )

    def origin_verdict_cap(
        self, findings: list[Finding], origins: dict[int, str]
    ) -> Verdict | None:
        """system 세그먼트의 공격 판정 상한. trust_declared 일 때만."""
        policy = self.config.origin_policy
        if not policy.trust_declared:
            return None
        attack_segments = {f.segment_idx for f in findings if f.is_attack}
        if attack_segments and all(origins.get(idx) == "system" for idx in attack_segments):
            return policy.system_attack_verdict_cap
        return None

    def aggregate(self, findings: list[Finding]) -> Verdict:
        if not findings:
            return "allow"
        return max((self.mode_for(finding.code) for finding in findings), key=SEVERITY.__getitem__)

    def aggregate_with_origin(self, findings: list[Finding], origins: dict[int, str]) -> Verdict:
        """판정 합산. origin 상한은 **공격 축에만** 건다 — §2.5b.

        ★ 회귀 — 초판은 `aggregate(findings)` 전체 결과에 상한을 걸었다.
        `origin_verdict_cap` 은 공격 finding 의 세그먼트만 보고 상한을 정하는데,
        그 상한이 유출 축까지 함께 내렸다. 실행으로 확인한 결과:

            system 세그먼트에 A-LEAK-01, user 세그먼트에 주민등록번호(L-KR-01, block)
            → trust_declared=False: block / trust_declared=True: **warn**

        프록시가 `trust_declared` 를 켜는 순간, 시스템 프롬프트에 공격 문구 한 줄만
        있으면 사용자 메시지의 주민등록번호·API 키 block 이 전부 warn 으로 내려갔다.
        §2.5b 가 "system 을 검사에서 빼는 것은 틀린 처방" 이라며 막으려던 우회를
        다른 경로로 열어 준 셈이다.

        두 축을 따로 합산하고 상한을 공격 쪽에만 먹인 뒤 다시 최댓값을 취한다.
        """
        leak_verdict = self.aggregate([f for f in findings if not f.is_attack])
        attack_verdict = self.aggregate([f for f in findings if f.is_attack])
        cap = self.origin_verdict_cap(findings, origins)
        if cap is not None and SEVERITY[attack_verdict] > SEVERITY[cap]:
            attack_verdict = cap
        return max((leak_verdict, attack_verdict), key=SEVERITY.__getitem__)

    def mask_label(self, code: str) -> str:
        return MASK_LABELS.get(code, "SENSITIVE")
