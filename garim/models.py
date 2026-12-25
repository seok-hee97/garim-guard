"""Stable input/output contracts shared by all layers."""

from __future__ import annotations

from dataclasses import InitVar, asdict, dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from garim._version import __version__
from garim.errors import BlockedError

if TYPE_CHECKING:
    from garim.mask.vault import Vault

Origin = Literal["system", "user", "retrieved", "tool"]
ContentType = Literal["prose", "code", "structured", "log", "unknown"]
Verdict = Literal["allow", "mask", "warn", "block"]


@dataclass(slots=True)
class Segment:
    text: str
    origin: Origin = "user"
    content_type: ContentType = "unknown"

    def __post_init__(self) -> None:
        if self.origin not in {"system", "user", "retrieved", "tool"}:
            raise ValueError(f"unsupported origin: {self.origin}")
        if self.content_type not in {"prose", "code", "structured", "log", "unknown"}:
            raise ValueError(f"unsupported content_type: {self.content_type}")


@dataclass(slots=True)
class Finding:
    code: str
    span: tuple[int, int]
    confidence: float
    layer: str
    rule: str
    segment_idx: int = 0
    evasion: list[str] = field(default_factory=list)
    normalized_only: bool = False
    decoded_from: tuple[int, int] | None = None
    # 규칙은 패키지와 함께 배포된다 — 규칙셋 버전 = 배포 버전.
    rule_version: str = __version__
    stream: str = field(default="raw", repr=False, compare=False)
    # 겹침 병합에서 mask 모드 탐지를 흡수했다 — 채택된 코드가 warn 이어도 이 스팬은 가린다.
    mask_required: bool = field(default=False, repr=False, compare=False)
    # 정책의 `custom_patterns` 가 낸 탐지 — 임계로 지우지 않는다(`PolicyEngine.accepts`). 규칙
    # 이름은 사용자가 짓고 코드는 내장과 같을 수 있어서, 그 둘로는 가를 수 없다.
    custom: bool = field(default=False, repr=False, compare=False)

    @property
    def is_attack(self) -> bool:
        return self.code.startswith("A-")

    def public_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("stream", None)
        data.pop("mask_required", None)
        data.pop("custom", None)
        return data


class Held:
    """보내도 되는 글과, 그 검사에서 만든 토큰. 원문이 들었으므로 `repr` · `public_dict` ·
    `dataclasses.asdict` 에 싣지 않는다(`pickle` 에는 볼트처럼 들어간다)."""

    __slots__ = ("texts", "single", "tokens")

    def __init__(self, texts: list[str], *, single: bool, tokens: frozenset[str]) -> None:
        self.texts = texts
        self.single = single
        self.tokens = tokens

    def __repr__(self) -> str:
        return f"Held(texts=<redacted:{len(self.texts)}>, tokens={len(self.tokens)})"


class _Holding:
    __slots__ = ("_held",)
    _held: Held | None


@dataclass(slots=True)
class CheckResult(_Holding):
    verdict: Verdict
    leaks: list[Finding]
    attacks: list[Finding]
    masked_text: str | None
    masked_segments: list[str] | None
    vault: Vault | None
    normalization_delta: dict[str, int]
    content_types: list[str]
    degraded: bool
    latency_ms: dict[str, float]
    # ★ §3.6 — bool 하나로는 무엇이 degraded 인지 호출자가 알 수 없다.
    degraded_reasons: list[str] = field(default_factory=list)
    # 필드가 아니다 — 필드로 두면 `json.dumps(asdict(result))` 가 깨진다(독립 검토 0.3.0).
    held: InitVar[Held | None] = None

    def __post_init__(self, held: Held | None) -> None:
        self._held = held

    @property
    def outbound_text(self) -> str:
        """외부로 보낼 글 — 가릴 것이 있으면 가린 글, 없으면 검사한 글. 막혔으면 `BlockedError`.

        `masked_text` 는 가린 것이 없을 때도 막혔을 때도 None 이라, `masked_text or 원문` 으로 쓰면
        막힌 원문이 나간다. `warn` 으로 알린 값은 여기에도 그대로 남아 있다.
        """
        held = self._sendable()
        if not held.single:
            raise TypeError("this result came from segments; use outbound_segments")
        return held.texts[0]

    @property
    def outbound_segments(self) -> list[str]:
        """`outbound_text` 와 같다 — 세그먼트로 검사했을 때, 넘긴 순서대로."""
        held = self._sendable()
        if held.single:
            raise TypeError("this result came from a single text; use outbound_text")
        return list(held.texts)

    def _sendable(self) -> Held:
        if self.verdict == "block":
            codes = (finding.code for finding in (*self.leaks, *self.attacks))
            raise BlockedError(codes, self.degraded_reasons)
        if self._held is None:
            raise ValueError("this result does not hold the checked text")
        return self._held

    def restore(self, text: str) -> str:
        """모델의 답에서 **이 검사가 만든 토큰만** 원문으로 되돌린다.

        `Inspector` 하나를 여러 대화가 나눠 쓰더라도 다른 검사의 값이 나오지 않는다. 앞 차례에서
        받은 토큰까지 되돌리려면 그 대화의 볼트(`result.vault.restore`)를 쓴다.
        """
        if self.vault is None or self._held is None:
            return text
        return self.vault.restore_with_status(text, only=self._held.tokens)[0]

    def public_dict(self) -> dict[str, Any]:
        """Return a JSON-safe view that deliberately excludes vault contents."""
        return {
            "verdict": self.verdict,
            "leaks": [finding.public_dict() for finding in self.leaks],
            "attacks": [finding.public_dict() for finding in self.attacks],
            "masked_text": self.masked_text,
            "masked_segments": self.masked_segments,
            "vault": None if self.vault is None else {"scope": self.vault.scope},
            "normalization_delta": dict(self.normalization_delta),
            "content_types": list(self.content_types),
            "degraded": self.degraded,
            "degraded_reasons": list(self.degraded_reasons),
            "latency_ms": dict(self.latency_ms),
        }


# `dataclasses.replace` 가 읽는 이름 — 바꾼 사본도 보낼 글을 쥔다.
CheckResult.held = property(lambda self: self._held)  # type: ignore[assignment]
