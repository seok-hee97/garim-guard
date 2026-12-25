"""공개 예외 — 메시지에는 탐지 코드와 사유 이름만 싣는다. 걸린 값은 싣지 않는다."""

from __future__ import annotations

from collections.abc import Iterable


class GarimError(Exception):
    """가림이 올리는 예외의 바탕."""


class BlockedError(GarimError):
    """막힌 글 · 요청에서 "보낼 것" 을 꺼내려 했다."""

    def __init__(self, codes: Iterable[str] = (), degraded_reasons: Iterable[str] = ()) -> None:
        self.codes = tuple(sorted(set(codes)))
        self.degraded_reasons = tuple(sorted(set(degraded_reasons)))
        why = ", ".join((*self.codes, *self.degraded_reasons)) or "policy"
        super().__init__(f"garim blocked this input ({why}); it must not be sent")

    def __reduce__(self) -> tuple[object, ...]:  # 프로세스 풀을 건너도 필드가 남게
        return type(self), (self.codes, self.degraded_reasons)


class InvalidRequestError(GarimError, ValueError):
    """요청의 모양을 읽을 수 없어 검사하지 못했다 — 보내면 안 된다."""
