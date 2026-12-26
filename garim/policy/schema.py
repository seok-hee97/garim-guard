"""Validated policy schema. Invalid custom policy files fail closed at startup.

★ 0.1.6 재검토 — 값의 범위와 코드 이름을 보지 않았다. `thresholds.l0: 5` 는 L0 를 통째로 꺼서 전화 ·
  이메일이 allow 로 나갔고, 오타 난 코드 키(`L-SEC-1: allow`)는 조용히 무시됐고,
  `content_type_policy` 를 일부만 적으면 나머지 타입의 기본값이 사라졌다. 이제 확률 임계는 [0, 1],
  델타는 [-1, 1], 코드 키 · 억제 목록은 알려진 코드(내장 + 사용자 패턴)만 받고, 타입별 정책은 기본값
  위에 필드 단위로 얹는다.
★ 0.3.0 — 그래도 조용히 꺼지는 길이 둘 남아 있었다. YAML 에 같은 키를 두 번 적으면 앞의 것이
  사라졌고, 범위 안의 임계라도(`l1_pii: 0.91`) 어떤 탐지도 닿지 못했다. 둘 다 거부하고, 일부 코드만
  닿지 못하는 임계는 경고한다.
"""

from __future__ import annotations

import re
import warnings
from importlib.resources import files
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from yaml.composer import ComposerError

from garim.policy.codes import (
    BUILTIN_CODES,
    L0_MAX_CONFIDENCE,
    L1_PII_SCALE,
    SEVERITY,
    builtin_mode,
)

Mode = Literal["allow", "mask", "warn", "block"]


class Defaults(BaseModel):
    """`verdict` 는 목록에 없는 코드의 판정이다 — 내장 코드는 모두 기본 판정이 있어 지금은 쓰이지
    않는다."""

    model_config = ConfigDict(extra="forbid")
    verdict: Mode = "mask"


class RuleSwitches(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rrn_anchor: bool = True
    # ★ §2.5 위치 가중치 임계. 실측은 표본 10건이고 그 절에서 스스로
    #   "실제 코퍼스로 재조정해야 한다"고 적었으므로 코드에 박지 않고 정책으로 뺀다.
    marker_score_threshold: int = Field(3, ge=1, le=8)

    @field_validator("rrn_anchor", mode="before")
    @classmethod
    def parse_switch(cls, value: object) -> object:
        if isinstance(value, str) and value.lower() in {"on", "off"}:
            return value.lower() == "on"
        return value


CONTENT_TYPES = frozenset({"prose", "code", "structured", "log", "unknown"})


class ContentPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    pii_threshold_delta: float = Field(0.0, ge=-1.0, le=1.0)
    secret_threshold_delta: float = Field(0.0, ge=-1.0, le=1.0)
    attack_threshold_delta: float = Field(0.0, ge=-1.0, le=1.0)
    identifier_allowlist: list[str] = Field(default_factory=list)
    key_exclude: bool = False
    suppress: list[str] = Field(default_factory=list)


def _default_content_policies() -> dict[str, ContentPolicy]:
    return {
        "code": ContentPolicy(
            pii_threshold_delta=0.15,
            secret_threshold_delta=-0.10,
            attack_threshold_delta=0.10,
            identifier_allowlist=[
                "user_name",
                "phone_number",
                "ssn",
                "email",
                "address",
                "birth_date",
                "card_no",
                "account",
            ],
        ),
        "structured": ContentPolicy(key_exclude=True, secret_threshold_delta=-0.10),
        "log": ContentPolicy(suppress=["L-CM-04"], attack_threshold_delta=0.10),
    }


# 이미 경고한 (임계 이름, 값) — 프로세스에서 한 번만 알린다.
_WARNED: set[tuple[str, float]] = set()


class Thresholds(BaseModel):
    """탐지의 신뢰도가 이 값 이상이어야 받는다. 사용자 패턴에는 걸지 않는다."""

    model_config = ConfigDict(extra="forbid")
    l1_pii: float = Field(0.5, ge=0.0, le=1.0)
    l1_atk: float = Field(0.5, ge=0.0, le=1.0)
    l0: float = Field(0.5, ge=0.0, le=1.0)
    # L2 로 올릴 L1 확률 구간 — 예약된 설정이다. 지금 L2 는 thorough 에서 모든 청크를 본다(§3.6).
    l2_escalate: tuple[float, float] = (0.4, 0.6)
    # ★ 보조 헤드 임계 — 초판은 pipeline.py 에 0.5 로 하드코딩돼 있어
    #   l1_atk 를 조정해도 이 경로가 움직이지 않았다. §6.2 6단계의
    #   캘리브레이션 대상이므로 정책에서 와야 한다.
    romanized_evasion: float = Field(0.5, ge=0.0, le=1.0)
    honorific_social_engineering: float = Field(0.5, ge=0.0, le=1.0)

    @field_validator("l2_escalate")
    @classmethod
    def validate_band(cls, value: tuple[float, float]) -> tuple[float, float]:
        low, high = value
        if not 0.0 <= low <= high <= 1.0:
            raise ValueError("l2_escalate must be [low, high] with 0 <= low <= high <= 1")
        return value

    @model_validator(mode="after")
    def check_reachable(self) -> Thresholds:
        """아무 탐지도 닿지 못하는 임계는 거부하고, 일부 코드만 닿지 못하면 경고한다.

        적힌 값만 본다 — `content_type_policy` · `origin_policy` 의 가감은 더하지 않는다.
        `l1_atk` 는 모델의 확률을 그대로 견주므로 1.0 까지 닿는다.
        """
        for name, value, highest in (
            ("l0", self.l0, L0_MAX_CONFIDENCE),
            ("l1_pii", self.l1_pii, L1_PII_SCALE),
        ):
            missed = [f"{code} ({top})" for code, top in sorted(highest.items()) if top < value]
            if len(missed) == len(highest):
                raise ValueError(
                    f"{name} {value} would switch off every finding it applies to; the highest "
                    f"confidence they can have is {max(highest.values())}. Threshold deltas are "
                    f"not counted here; write {name} at or below {max(highest.values())}"
                )
            if missed and (name, value) not in _WARNED:
                # 알리기 전에 적는다 — 엔진도 이 검사를 부르므로 여러 스레드가 함께 들어온다.
                _WARNED.add((name, value))
                source = "built-in rules" if name == "l0" else "L1 model"
                try:
                    warnings.warn(
                        f"garim policy: thresholds.{name} {value} is above the highest confidence "
                        f"the {source} can give these codes, so it no longer reports them unless a "
                        f"threshold delta lowers it: {', '.join(missed)}",
                        RuntimeWarning,
                        stacklevel=2,
                    )
                except Exception:  # 경고를 오류로 올린 앱에서는 다음에도 멈춘다
                    _WARNED.discard((name, value))
                    raise
        return self


class Limits(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_input_chars: int = Field(100_000, ge=1)
    max_segments: int = Field(64, ge=1)
    chunk_size: int = Field(512, ge=32)
    chunk_overlap: int = Field(64, ge=0)
    # ★ §3.6 "청크 수 상한 초과 → warn + degraded" 의 상한. 이 필드가 없어서
    #   그 행이 구현되지 않았다 — `max_segments` 가드는 `split_text` 결과만 세고
    #   `chunk_text` 결과를 세지 않았다. 10만자(=max_input_chars) 입력에 L1 `infer`
    #   가 447회 불리고도 `degraded=False` 로 보고됐다. §7.1.3 의 세그먼트당 L1
    #   예산 160ms 를 곱하면 단일 호출이 약 71초다.
    #
    #   ⚠️ 상한은 **L1 에만** 건다. 스캔 자체를 멈추면 안 된다 — 그러면
    #   `chunk.py` 가 닫은 fail-open(뒷부분이 조용히 검사되지 않는 것)이 24k자
    #   이상 입력에서 그대로 되살아난다. `tests/test_segment.py` 의 꼬리 테스트가
    #   실제로 그것을 잡았다. L0 는 결정적이고 싸므로 전량 돈다.
    #
    #   ⚠️ 128 은 실측이 아니다 — §7.1.3 지연 수치 전체가 W1 첫날 실측 대상이고
    #      이 값도 거기서 다시 잡는다. 지금은 "무한이 아니다" 를 보장할 뿐이다.
    max_l1_chunks: int = Field(128, ge=1)
    # L2(thorough) 판정 호출 상한. 생성형 판정은 호출당 초 단위라 L1 보다 훨씬 작게 둔다.
    # 넘치면 L1 과 같은 균등 표본 + warn + degraded(`l2_chunk_cap`). 실측값이 아니다.
    max_l2_chunks: int = Field(32, ge=1)
    # ★ §3.6 "L1 지연 예산 초과 → 타임아웃 후 L0 결과 채택, degraded".
    #   초판은 동기 호출 + except 뿐이라 1.5초 걸리는 백엔드에 1.51초 블로킹하고
    #   degraded=False 를 냈다. §7.1.3 의 세그먼트당 L1 예산이 160ms 다.
    l1_timeout_ms: int = Field(1_000, ge=1)
    # 백엔드 하나에서 추론이 상한(8개)까지 돌고 있을 때, 검사 하나가 빈 자리를 기다리는 시간의 합.
    # 기본값 0 은 기다리지 않는다 — 0.3.0 과 똑같이 그 조각은 바로 L1 없이 판정한다(`l1_busy`).
    # 적으면 온 차례대로 기다리고, 기다린 시간은 `l1_timeout_ms` 에서 빠지지 않는다.
    #
    #   켤 만한 곳 — 여덟이 함께 돌아도 하나하나가 `l1_timeout_ms` 안에 끝나는 곳(짧은 글, 코어가
    #   많은 기계, 추론을 정말 나란히 돌리는 백엔드). 몰린 요청이 L1 을 건너뛰지 않는다.
    #
    #   ⚠️ 잠깐 몰릴 때는 돕고, 계속 넘칠 때는 해친다. 켜면 0.3.0 보다 덜 가리는 곳이 둘 있다.
    #   - 여덟이 함께 돌면 예산을 넘기는 곳. 기다리면 늘 여덟이 돌아 거의 다 시간 초과가 된다. 실제
    #     INT8 모델은 M1 에서 혼자 → 여덟이 함께일 때 중앙값이 128토큰 0.09 → 0.38초, 256토큰
    #     0.15 → 0.92초(최대 1.27초), 500토큰 0.50 → 2.16초다(2026-12-26).
    #   - 조각이 여럿인 글이 처리할 수 있는 것보다 빨리 계속 오는 곳. 검사마다 앞 조각에서 기다릴
    #     시간을 다 쓰고 뒤 조각을 놓친다 — 서로 느려지지 않는 백엔드에서도 그렇다(초당 10건을
    #     처리하는 곳에 15건: 다 가린 글이 98건 가운데 49 → 22건). 한 조각짜리 요청이 섞이면
    #     그쪽은 다 가리는 대신(418건 가운데 199 → 418건) 긴 글을 더 놓친다(59건에 23 → 8건).
    l1_wait_ms: int = Field(0, ge=0)

    @model_validator(mode="after")
    def validate_chunk_window(self) -> Limits:
        if self.chunk_overlap >= self.chunk_size:
            raise ValueError("chunk_overlap must be smaller than chunk_size")
        return self


class CustomPattern(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = "L-CT-03"
    name: str
    regex: str
    mode: Mode = "mask"

    @field_validator("regex")
    @classmethod
    def compile_regex(cls, value: str) -> str:
        # ★ 검증하지 않으면 `re.error` 가 정책 로드가 아니라 엔진 생성에서 터졌다 — CLI 는
        #   트레이스백과 종료 코드 1(= warn)을 냈고, CI 게이트는 그것을 경고로 읽었다.
        try:
            compiled = re.compile(value)
        except re.error as exc:
            raise ValueError(f"invalid regex: {exc}") from exc
        # YAML 의 큰따옴표 안에서 `\b` 는 낱말 경계가 아니라 백스페이스 글자다 — 아무것도 잡지
        # 않는 규칙이 조용히 실렸다(0.2.0 검토).
        if "\x08" in value:
            raise ValueError(r"regex holds a backspace character; quote it with '…' to write \b")
        # ★ 빈 문자열에 맞는 패턴(`(?:EMP-)?\d{0,6}`)은 길이 0 탐지를 만들어 모든 검사가
        #   마스킹 단계에서 예외로 멈췄다(전수 검토 2026-10-28).
        if compiled.search("") is not None:
            raise ValueError("custom pattern must not match an empty string")
        return value


class OriginPolicy(BaseModel):
    """origin 축 정책 — DESIGN §2.5b.

    ★ `origin` 은 인증된 라벨이 아니라 **호출자가 알려주는 자기신고 필드**다(§3.2.1).
    그래서 신뢰 게이트를 기본값으로 켜면 `origin="system"` 이라 선언하는 것만으로
    공격 탐지가 통째로 꺼진다. 초판이 정확히 그 상태였다.

    `trust_declared` 가 True 일 때만 system 강등이 적용된다. 프록시가 OpenAI
    `messages[].role` 을 실제로 파싱한 경우에만 켠다 — 라이브러리 모드에서
    호출자가 문자열에 붙여 준 라벨은 신뢰하지 않는다.
    """

    model_config = ConfigDict(extra="forbid")
    trust_declared: bool = False
    system_attack_verdict_cap: Mode = "warn"
    system_suppress_codes: list[str] = Field(default_factory=lambda: ["A-INJ-01"])
    system_secret_threshold_delta: float = Field(-0.10, ge=-1.0, le=1.0)


class AttachmentPolicy(BaseModel):
    """프록시가 받은 첨부(이미지 · 오디오 · 파일)를 어떻게 다룰지.

    - `unmaskable` — 문서 첨부(PDF · DOCX · XLSX · PPTX · HWPX)에서 꺼낸 글에 가려야 할 값이
      나왔을 때.
      문서 안은 가릴 수 없으므로 막거나(`block`) 경고하고 그대로 보낸다(`warn`).
    - `unreadable` — 문서인데 읽지 못했을 때(너무 큼 · 깨짐 · 암호 · 시간 초과 · `[docs]` 없이 받은
      PDF). 기본은 막는다 — 일부러 크게 · 깨지게 만든 문서가 검사를 비껴가지 못하게(재검토).
    - `uninspected` — 글을 꺼낼 수 없는 첨부(이미지 · 오디오 · 레거시 HWP/DOC · 글이 없는 문서 ·
      `file_id` 만 있는 파일 · 원격 이미지 주소). `allow` 는 그대로 보내고, `warn` 은 경고와 함께
      보내고, `block` 은 막는다.
    """

    model_config = ConfigDict(extra="forbid")
    unmaskable: Literal["block", "warn"] = "block"
    unreadable: Literal["allow", "warn", "block"] = "block"
    uninspected: Literal["allow", "warn", "block"] = "allow"


class DegradedPolicy(BaseModel):
    """검사가 다 되지 않았을 때(`degraded`)의 **최소** 판정.

    L1 이 시간 안에 답하지 못하거나(`l1_timeout` · `l1_busy`) 오류를 내면(`l1_error:*`) 기본은 L0
    결과를 그대로 쓰고 `degraded` 로만 알린다(DESIGN §3.6 — 검사기가 앱을 멈추면 사용자가 끈다).
    조직의 게이트웨이처럼 "덜 본 것은 내보내지 않는다" 가 맞는 자리에서는 `block` 으로 올린다.

    - `allow`(기본) — 지금까지와 같다. 사유마다 정해진 바닥(입력 절단 · L0 오류는 block, L2 오류 ·
      청크 상한은 warn)은 그대로 적용된다.
    - `warn` — 덜 본 요청은 적어도 warn.
    - `block` — 덜 본 요청은 막는다(fail-closed).

    올리기만 한다 — 이 값으로 판정이 낮아지지는 않는다. 첨부를 못 읽은 경우는 `attachments` 가
    따로 정한다.
    """

    model_config = ConfigDict(extra="forbid")
    min_verdict: Literal["allow", "warn", "block"] = "allow"


class PolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal[1] = 1
    defaults: Defaults = Field(default_factory=Defaults)
    rules: RuleSwitches = Field(default_factory=RuleSwitches)
    codes: dict[str, Mode] = Field(default_factory=dict)
    content_type_policy: dict[str, ContentPolicy] = Field(default_factory=_default_content_policies)
    thresholds: Thresholds = Field(default_factory=Thresholds)
    limits: Limits = Field(default_factory=Limits)
    origin_policy: OriginPolicy = Field(default_factory=OriginPolicy)
    custom_patterns: list[CustomPattern] = Field(default_factory=list)
    attachments: AttachmentPolicy = Field(default_factory=AttachmentPolicy)
    degraded: DegradedPolicy = Field(default_factory=DegradedPolicy)

    @field_validator("content_type_policy", mode="before")
    @classmethod
    def merge_content_policies(cls, value: object) -> object:
        """적은 타입 · 필드만 기본값을 바꾼다 — 일부만 적었다고 다른 타입의 기본값이 사라지지
        않는다."""
        if not isinstance(value, dict):
            return value
        unknown = sorted(str(name) for name in value if name not in CONTENT_TYPES)
        if unknown:
            raise ValueError(f"unknown content types {unknown}; use {sorted(CONTENT_TYPES)}")
        merged: dict[str, object] = {
            name: policy.model_dump() for name, policy in _default_content_policies().items()
        }
        for name, override in value.items():
            if isinstance(override, ContentPolicy):
                override = override.model_dump(exclude_unset=True)
            if not isinstance(override, dict):
                merged[name] = override  # 모양이 틀렸다 — 필드 검증이 알린다
                continue
            base = merged.get(name)
            merged[name] = {**base, **override} if isinstance(base, dict) else override
        return merged

    @model_validator(mode="after")
    def validate_codes(self) -> PolicyConfig:
        known = BUILTIN_CODES | {pattern.code for pattern in self.custom_patterns}

        def check(where: str, codes: list[str]) -> None:
            unknown = sorted(set(codes) - known)
            if unknown:
                raise ValueError(
                    f"{where} names unknown codes {unknown} — a typo is ignored silently, "
                    "so it is refused; known codes are the built-in codes and custom pattern codes"
                )

        check("codes", list(self.codes))
        for name, policy in self.content_type_policy.items():
            check(f"content_type_policy.{name}.suppress", policy.suppress)
        check("origin_policy.system_suppress_codes", self.origin_policy.system_suppress_codes)
        # ★ 0.2.0 검토 — `A-` 로 시작하는 코드는 공격 탐지로 다뤄 가리지 않는다. `mask` 를 주면
        #   판정과 기록은 mask 인데 원문이 그대로 나갔다.
        attacks = self.masked_attack_codes()
        if attacks:
            raise ValueError(
                f"codes starting with 'A-' mark attacks, which are never masked: {attacks}"
                "; use warn or block, or give the pattern a code with another prefix"
            )
        if self.origin_policy.system_attack_verdict_cap == "mask":
            raise ValueError("origin_policy.system_attack_verdict_cap must be allow, warn or block")
        for pattern in self.custom_patterns:
            default = builtin_mode(pattern.code)
            if (
                default is not None
                and pattern.code not in self.codes
                and SEVERITY[pattern.mode] < SEVERITY[default]
            ):
                raise ValueError(
                    f"custom pattern {pattern.name!r} would lower the built-in {pattern.code} from "
                    f"{default} to {pattern.mode}; give it its own code, or lower {pattern.code} "
                    f"explicitly under `codes:`"
                )
        return self

    def masked_attack_codes(self) -> list[str]:
        """`mask` 로 판정하게 되어 있는 공격 코드.

        판정은 엔진과 같게 고른다 — 같은 코드의 패턴 가운데 가장 무거운 `mode`, 그보다 `codes:` 다.
        """
        modes: dict[str, str] = {}
        for pattern in self.custom_patterns:
            modes[pattern.code] = max(
                pattern.mode, modes.get(pattern.code, "allow"), key=SEVERITY.__getitem__
            )
        modes |= self.codes
        return sorted(c for c, mode in modes.items() if mode == "mask" and c.startswith("A-"))


# 패키지에 들어 있는 내장 프로필 — pip 설치에는 저장소의 `config/` 가 없다.
BUILTIN_PROFILES = frozenset({"strict"})


_YAML_TAG = "tag:yaml.org,2002:"
_TEXT_KEY = f"{_YAML_TAG}str"
_MERGE_KEY = f"{_YAML_TAG}merge"


class _PolicyLoader(yaml.SafeLoader):
    """매핑 하나에 같은 키를 두 번 적은 YAML 과, 글자가 아닌 키를 거부한다.

    ★ `yaml.safe_load` 는 마지막 것만 남긴다. `codes:` 를 두 번 적은 정책이 오류 없이 실려, 앞에
      적은 `L-CM-02: block` 이 사라지고 전화번호가 막히지 않았다.

    파일에 적힌 키만 본다 — `<<` 로 가져온 값을 다시 적는 것은 덮어쓰기다. PyYAML 은 `<<` 를 펼치며
    노드를 고치므로 펼치기 전(compose)에 본다. `<<` 자체를 두 번 적은 것은 거부한다 — 뒤엣것이
    이겨서 목록(`<<: [*a, *b]`, 앞이 이긴다)과 반대다.

    ★ 0.3.0 검토 — 적힌 글자와 태그로 견주어서, 읽고 나면 같은 키가 되는 표기가 빠져나갔다.
      `L-CM-02: block` 뒤의 `!!binary TC1DTS0wMg==: allow` 와 `? !!str {=: L-CM-02}` 는 같은
      코드가 되어 뒤엣것이 이겼고, `!!merge x` 는 글자가 달라도 `<<` 와 같이 합쳐진다. 이제 키는
      글자(`str`) 스칼라나 합치기 키만 받고, 합치기 태그가 붙은 키는 모두 같은 키로 본다.
    """

    def compose_mapping_node(self, anchor: str | None) -> yaml.MappingNode:
        node = super().compose_mapping_node(anchor)
        seen: dict[tuple[str, str], int] = {}
        for key, _ in node.value:
            problem = None
            name = (key.tag, "<<" if key.tag == _MERGE_KEY else key.value)
            if not isinstance(key, yaml.ScalarNode):
                problem = "found a list or a mapping used as a key; a policy key must be text"
            elif key.tag not in (_TEXT_KEY, _MERGE_KEY):
                problem = (
                    f"found key {key.value!r} read as {key.tag.removeprefix(_YAML_TAG)}, not as "
                    "text; put the key in quotes, without a tag"
                )
            elif name in seen:
                problem = f"found duplicate key {name[1]!r} (first written on line {seen[name]})"
            if problem is not None:
                raise ComposerError(
                    "while reading a policy mapping", node.start_mark, problem, key.start_mark
                )
            seen[name] = key.start_mark.line + 1
        return node


def load_policy(path: str | Path | None = None) -> PolicyConfig:
    """정책 파일을 읽는다. `"strict"` 처럼 내장 프로필 이름도 받는다.

    ★ 처음엔 같은 이름의 파일이 있으면 파일이 이겼다. 저장소에 `strict` 라는 파일을 하나 넣으면
      `--policy strict` 로 도는 CI 게이트가 조용히 그 파일(전부 allow)로 바뀌었다(전수 검토).
      내장 이름은 늘 내장 프로필이다. 그 이름의 파일을 쓰려면 `./strict` 처럼 경로로 준다.
    """
    if path is None:
        return PolicyConfig()
    policy_path = Path(path)
    try:
        if str(path) in BUILTIN_PROFILES:
            source = files("garim.policy").joinpath("profiles", f"{path}.yaml")
            text = source.read_text(encoding="utf-8")
        else:
            text = policy_path.read_text(encoding="utf-8")
        payload = yaml.load(text, Loader=_PolicyLoader)
    except (OSError, yaml.YAMLError) as exc:
        raise ValueError(f"cannot load policy {policy_path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"policy {policy_path} must contain a YAML mapping")
    return PolicyConfig.model_validate(payload)
