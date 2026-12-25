"""여러 사용자의 글과 요청을 한 객체로 검사한다 — 서버 · 에이전트에 넣는 입구.

`Inspector` 는 대화 하나의 것이다(볼트를 계속 쥔다). `Guard` 는 정책과 모델만 쥐고 볼트는 검사마다
새로 만든다. 그래서 한 사용자의 값이 다른 사용자의 답에 복원될 길이 없고, 값이 쌓이지도 않는다.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from functools import cached_property
from pathlib import Path
from typing import TYPE_CHECKING, Any

from garim.api import Inspector
from garim.detect.l1 import L1Backend
from garim.detect.l2 import L2Backend
from garim.errors import BlockedError, InvalidRequestError
from garim.models import CheckResult, Segment, Verdict
from garim.policy.schema import PolicyConfig, load_policy

if TYPE_CHECKING:
    from garim.proxy import InspectionService, _Inspected


class RequestCheck:
    """Chat Completions 요청 하나를 검사한 결과 — 보낼 사본과, 그 요청의 답을 되돌리는 길."""

    __slots__ = ("_inspected",)

    def __init__(self, inspected: _Inspected) -> None:
        self._inspected = inspected

    def __repr__(self) -> str:
        return f"RequestCheck(verdict={self.verdict!r}, degraded={self.degraded})"

    @property
    def verdict(self) -> Verdict:
        return self._inspected.verdict

    @property
    def degraded(self) -> bool:
        return self._inspected.degraded

    @property
    def degraded_reasons(self) -> list[str]:
        return list(self._inspected.reasons)

    @property
    def masked(self) -> bool:
        """본문이나 필드에서 가린 값이 있는가."""
        return self._inspected.masked

    @property
    def findings(self) -> list[dict[str, Any]]:
        """어디서(`message` · `field` · `document`) 무엇이 몇 건 나왔는가. 값과 위치는 없다."""
        return [dict(item) for item in self._inspected.findings]

    @property
    def outbound(self) -> dict[str, Any]:
        """상류로 보낼 요청. 막혔으면 `BlockedError` 다."""
        outbound = self._inspected.outbound
        if self.verdict == "block" or outbound is None:
            codes = (item["code"] for item in self._inspected.findings)
            raise BlockedError(codes, self._inspected.reasons)
        return outbound

    def restore(self, response: dict[str, Any]) -> dict[str, Any]:
        """상류의 답(`chat.completion` 의 dict)에서 이 요청의 토큰을 원문으로 되돌린다."""
        return self.restore_with_status(response)[0]

    def restore_with_status(self, response: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        """`restore` 와, 되돌리지 못한 토큰이 있었는지."""
        if not isinstance(response, dict):
            raise TypeError("response must be a dict; call .model_dump() on an SDK object")
        if not self.masked:
            return response, False
        from garim.proxy import _restore_choices, wants_json

        as_json = wants_json(self._inspected.outbound or {})
        return _restore_choices(response, self._inspected.inspector.vault, as_json)

    def restore_text(self, text: str) -> str:
        """답에서 꺼낸 글 하나를 되돌린다."""
        return self._inspected.inspector.vault.restore(text) if self.masked else text

    def public_dict(self) -> dict[str, Any]:
        """기록해도 되는 요약 — 원문 · 가린 글 · 토큰 값이 없다."""
        return {
            "verdict": self.verdict,
            "degraded": self.degraded,
            "degraded_reasons": self.degraded_reasons,
            "masked": self.masked,
            "findings": self.findings,
        }


class Guard:
    """정책과 모델을 쥔 검사기. 스레드 · 사용자 사이에서 나눠 써도 된다.

    정책은 만들 때 한 번 읽는다 — 넘긴 `PolicyConfig` 를 나중에 고쳐도 바뀌지 않는다.
    """

    def __init__(
        self,
        policy: PolicyConfig | str | Path | None = None,
        *,
        mode: str = "interactive",
        l1_backend: L1Backend | None = None,
        l2_backend: L2Backend | None = None,
    ) -> None:
        if mode not in {"interactive", "thorough"}:
            raise ValueError("mode must be 'interactive' or 'thorough'")
        self.mode = mode
        if isinstance(policy, PolicyConfig):
            # 만든 뒤에 고친 값은 검증을 거치지 않았으므로 다시 검증한다. 검증한 결과를 쓰지는
            # 않는다 — ★ 0.3.0 2차 검토: 앱이 지운 `content_type_policy` 규칙을 기본값으로
            # 되채워서, 같은 정책이 `Inspector` 에서는 mask 인데 `Guard` 에서는 allow 였다.
            self._policy = policy.model_copy(deep=True)
            type(policy).model_validate(self._policy.model_dump(warnings="error"), strict=True)
        else:
            self._policy = load_policy(policy)
        self._l1_backend = l1_backend
        self._l2_backend = l2_backend
        self.conversation()  # 정책과 모델이 맞지 않으면 여기서 알린다

    def conversation(self) -> Inspector:
        """대화 하나를 맡을 `Inspector` — 정책과 모델은 나눠 쓰고 볼트는 따로 쥔다."""
        return Inspector(self._policy, l1_backend=self._l1_backend, l2_backend=self._l2_backend)

    def check(self, text_or_segments: str | Sequence[Segment]) -> CheckResult:
        """글이나 세그먼트를 검사한다. 결과마다 볼트가 따로다."""
        return self.conversation().check(text_or_segments, mode=self.mode)

    async def acheck(self, text_or_segments: str | Sequence[Segment]) -> CheckResult:
        """`check` 를 스레드에서 돌린다 — 검사하는 동안 이벤트 루프가 멈추지 않는다."""
        return await asyncio.to_thread(self.check, text_or_segments)

    def check_request(self, request: dict[str, Any]) -> RequestCheck:
        """Chat Completions 요청 전체를 검사한다 — 본문 · 도구 정의와 인자 · 첨부.

        프록시와 같은 코드다. 받은 `request` 는 고치지 않는다. 모양을 읽을 수 없는 요청은
        `InvalidRequestError` 다.
        """
        from garim.proxy import ProxyError

        if not isinstance(request, dict):
            raise InvalidRequestError("request must be a dict with a 'messages' list")
        try:
            return RequestCheck(self._service.inspect(request))
        except ProxyError as exc:
            raise InvalidRequestError(exc.message) from exc

    async def acheck_request(self, request: dict[str, Any]) -> RequestCheck:
        """`check_request` 를 스레드에서 돌린다."""
        return await asyncio.to_thread(self.check_request, request)

    @cached_property
    def _service(self) -> InspectionService:
        # 글만 검사하는 앱은 프록시 모듈을 올리지 않는다.
        from garim.proxy import InspectionService

        return InspectionService(
            policy=self._policy,
            mode=self.mode,
            l1_backend=self._l1_backend,
            l2_backend=self._l2_backend,
        )
