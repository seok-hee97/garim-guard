"""OpenAI SDK 의 HTTP 클라이언트 자리에 끼우는 검사 — 프록시를 띄우지 않고 같은 일을 한다.

    from openai import OpenAI
    from garim import Guard
    from garim.integrations.openai import guarded_client

    client = OpenAI(http_client=guarded_client(Guard()))

SDK 가 만든 요청을 보내기 직전에 검사하고(`Guard.check_request`), 가린 사본을 보내고, 답의 토큰을
되돌린다. `http_client` 를 받는 라이브러리(LangChain 의 `ChatOpenAI` 등)에도 그대로 넣는다.

- 검사하는 경로는 `/chat/completions` 하나다. 본문이 있는 다른 요청(Responses API · 임베딩 · 파일)은
  **보내지 않고** 400 으로 답한다. 검사 없이 보내도 되는 경로는 `unchecked_paths` 로 밝힌다.
- 막은 요청은 예외가 아니라 400 응답이다 — SDK 가 `BadRequestError` 로 바꾼다. 전송 자리에서 예외를
  올리면 SDK 가 연결 오류로 보고 되풀이한다.
- 가린 것이 있는 스트리밍 요청은 전문을 받아 되돌린 뒤 SSE 로 낸다(프록시와 같다). 가린 것이 없으면
  상류의 스트림을 그대로 흘린다.
- 웹소켓(Realtime · `responses.connect()` · `live`)은 이 클라이언트를 거치지 않는다.
- `send` 를 거치지 않고 전송 계층으로 바로 가는 요청(`auth=` 가 토큰을 받는 요청, SDK 3.x 의 X.509
  인증)도 본문이 있으면 보내지 않고 거절한다. `unchecked_paths` 에 적은 경로만 보낸다.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import timedelta
from functools import lru_cache
from importlib.metadata import PackageNotFoundError, requires
from typing import Any

from garim.errors import InvalidRequestError
from garim.guard import Guard, RequestCheck
from garim.json_depth import within_depth
from garim.proxy import _blocked_body, _completion_shaped, note_failure, to_sse

_CHECKED_PATH = "/chat/completions"
_JSON = {"Content-Type": "application/json"}
# `send` 가 검사한 요청에 남기는 표시 — `request.extensions` 의 이 자리에 클라이언트마다 다른 객체를
# 둔다.
_MARK = "garim"
_BYPASSED: tuple[int, dict[str, Any], dict[str, str]] = (
    400,
    {
        "error": {
            "type": "garim_unsupported",
            "code": "garim_unsupported",
            "message": "this request (from an auth= flow or X.509 workload identity) did not pass "
            "garim's check; it was not sent. List the path in unchecked_paths to send it without "
            "inspection.",
        }
    },
    {},
)
# 새로 만든 본문과 맞지 않는 응답 헤더.
_BODY_HEADERS = frozenset({"content-length", "content-encoding", "transfer-encoding"})


@dataclass(slots=True)
class _Plan:
    """요청 하나를 어떻게 할지 — 셋 가운데 하나다: 그대로 보냄 · 답을 지어냄 · 가린 본문을 보냄."""

    refusal: tuple[int, dict[str, Any], dict[str, str]] | None = None
    body: bytes | None = None
    check: RequestCheck | None = None
    # 앱은 스트림을 원했지만 가린 것이 있어 전문으로 받는다.
    buffered: bool = False
    include_usage: bool = False

    def headers(self) -> dict[str, str]:
        return _ascii(self.check._inspected.headers()) if self.check is not None else {}


def _ascii(headers: dict[str, str]) -> dict[str, str]:
    """사유에 한글 예외 이름(`l1_error:모델오류`)이 들 수 있다 — 프록시와 같이 바꾼다."""
    return {k: v.encode("ascii", "backslashreplace").decode("ascii") for k, v in headers.items()}


def _refuse(status: int, kind: str, message: str) -> _Plan:
    return _Plan(refusal=(status, {"error": {"type": kind, "code": kind, "message": message}}, {}))


def _is_checked(path: str) -> bool:
    return re.sub(r"/{2,}", "/", path).rstrip("/").endswith(_CHECKED_PATH)


def _is_unchecked(path: str, unchecked: tuple[str, ...]) -> bool:
    """앱이 검사 없이 보내도 된다고 적은 경로인가. `/completions` 를 적어도 검사할 경로는 남는다."""
    path = re.sub(r"/{2,}", "/", path).rstrip("/")
    return not _is_checked(path) and any(path.endswith(allowed) for allowed in unchecked)


def _plan(guard: Guard, unchecked: tuple[str, ...], path: str, body: bytes) -> _Plan:
    """보내기 전에 정한다. 예외를 올리지 않는다 — 모르는 것은 보내지 않는 쪽으로 답한다."""
    if not body or _is_unchecked(path, unchecked):
        return _Plan()
    if not _is_checked(path):
        return _refuse(
            400,
            "garim_unsupported",
            f"garim checks {_CHECKED_PATH} only; this request was not sent. List the path in "
            "unchecked_paths to send it without inspection.",
        )
    try:
        payload = within_depth(json.loads(body))
    except (ValueError, RecursionError):
        return _refuse(400, "garim_invalid_request", "request body is not JSON; it was not sent")
    try:
        check = guard.check_request(payload)
        inspected = check._inspected
        if check.verdict == "block":
            blocked = _blocked_body(
                inspected.checked, inspected.verdict, inspected.extra_reasons, inspected.flagged
            )
            return _Plan(refusal=(400, blocked, _ascii(inspected.headers())))
        outbound = check.outbound
        plan = _Plan(check=check)
        if check.masked and payload.get("stream"):
            options = payload.get("stream_options")
            plan.buffered = True
            plan.include_usage = isinstance(options, dict) and bool(options.get("include_usage"))
            outbound = {**outbound, "stream": False}
            outbound.pop("stream_options", None)
        plan.body = json.dumps(outbound).encode("utf-8")
        return plan
    except InvalidRequestError as exc:
        return _refuse(400, "garim_invalid_request", f"{exc}; it was not sent")
    except Exception as exc:  # 검사 실패를 조용히 통과시키지 않는다
        note_failure("inspection", exc)
        kind = type(exc).__name__
        return _refuse(500, "garim_error", f"garim inspection failed ({kind}); nothing was sent")


def _settle(plan: _Plan, status: int, body: bytes) -> tuple[int, bytes, dict[str, str]]:
    """받은 답 → 앱에 줄 (상태, 본문, 더할 헤더). 가린 것이 있던 요청에만 부른다."""
    assert plan.check is not None
    headers = plan.headers()
    if not 200 <= status < 300:
        return status, body, headers
    try:
        answer = within_depth(json.loads(body))
        if plan.buffered and not _completion_shaped(answer):
            if isinstance(answer, dict) and isinstance(answer.get("error"), dict):
                # 200 에 실은 상류의 오류 — 내용을 살린다. SDK 는 스트림에 실린 오류를 되풀이하지
                # 않으므로 여기서도 막는다.
                return 502, body, headers | _JSON | {"x-should-retry": "false"}
            raise ValueError("not a chat completion")
        if not isinstance(answer, dict):
            raise ValueError("not an object")
        answer, missing = plan.check.restore_with_status(answer)
        if missing:
            reasons = [*plan.check.degraded_reasons, "vault_restore_miss"]
            headers |= {
                "X-Garim-Verdict": "warn",
                "X-Garim-Degraded": "true",
                "X-Garim-Degraded-Reasons": ",".join(reasons),
            }
        if plan.buffered:
            text = to_sse(answer, include_usage=plan.include_usage)
            return 200, _utf8(text), headers | {"Content-Type": "text/event-stream"}
        return 200, _utf8(json.dumps(answer, ensure_ascii=False)), headers | _JSON
    except (ValueError, RecursionError, AttributeError, TypeError):
        message = "upstream returned a body that is not a chat completion"
        error = {"error": {"type": "garim_error", "code": "garim_error", "message": message}}
        # 상류는 이미 답했다 — SDK 가 같은 요청을 되풀이해 또 과금되지 않게 한다.
        return 502, json.dumps(error).encode(), headers | _JSON | {"x-should-retry": "false"}


def _utf8(text: str) -> bytes:
    from garim.proxy import _utf8 as encode  # 짝 없는 서로게이트를 이스케이프로 되돌린다

    return encode(text)


def _masked_request(http: Any, request: Any, body: bytes, mark: object) -> Any:
    """보낼 사본. 검사했다는 표시는 여기에만 남긴다 — 앱이 쥔 원래 요청은 가리기 전의 글이다."""
    # 헤더는 바이트로 옮긴다 — 글자로 풀었다가 다시 쓰면 ASCII 가 아닌 값에서 예외가 난다.
    headers = [
        (key, value)
        for key, value in request.headers.raw
        if key.lower() not in {b"content-length", b"transfer-encoding"}
    ]
    extensions = {**request.extensions, _MARK: mark}
    return http.Request(
        request.method, request.url, headers=headers, content=body, extensions=extensions
    )


def _refused(http: Any, request: Any, refusal: tuple[int, dict[str, Any], dict[str, str]]) -> Any:
    status, body, headers = refusal
    # 되풀이해도 같은 답이다. 오류 객체가 쥐는 요청에는 막은 본문을 싣지 않는다.
    response = http.Response(
        status,
        headers={**headers, **_JSON, "x-should-retry": "false"},
        content=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        request=http.Request(request.method, request.url),
    )
    response.elapsed = timedelta(0)
    return response


def _rebuilt(http: Any, response: Any, settled: tuple[int, bytes, dict[str, str]]) -> Any:
    status, body, extra = settled
    replaced = {key.lower().encode() for key in (*_BODY_HEADERS, *extra)}
    headers = [(k, v) for k, v in response.headers.raw if k.lower() not in replaced]
    kept = ("http_version", "reason_phrase") if status == response.status_code else ()
    rebuilt = http.Response(
        status,
        headers=[*headers, *((k.encode(), v.encode()) for k, v in extra.items())],
        content=body,
        request=response.request,
        extensions={k: v for k, v in response.extensions.items() if k in kept},
        history=response.history,
    )
    try:
        rebuilt.elapsed = response.elapsed
    except (
        RuntimeError
    ):  # 이미 읽은 답을 돌려주는 전송(`MockTransport` · 캐시)은 시간을 재지 않는다
        rebuilt.elapsed = timedelta(0)
    return rebuilt


@lru_cache(maxsize=2)
def _clients(library: str) -> tuple[type[Any], type[Any]]:
    """`httpx` · `httpx2` 의 클라이언트에 검사를 씌운 클래스 둘(동기 · 비동기).

    ★ 전송 계층(`transport=`)이 아니라 `send` 를 덮는다. 전송 계층에 끼우면 `proxy=` · `mounts=` ·
      환경 변수의 프록시로 가는 요청이 다른 전송을 타서 검사를 비켜 간다. `send` 는
      `request()` · `stream()` 이 모두 지나고, 리다이렉트도 가린 본문을 다시 보낸다.
    ★ 독립 검토(0.3.0) — SDK 3.x 의 X.509 인증은 `send` 를 부르지 않고 `_transport_for_url` 로
      전송만 빌려 써서 원문이 그대로 나갔다. `send` 가 표시한 요청과 `unchecked_paths` 의 경로만
      전송에 넘기고, 나머지는 거절한다.
    """
    http: Any = importlib.import_module(library)

    def allowed(request: Any, mark: object, unchecked: tuple[str, ...]) -> bool:
        return request.extensions.get(_MARK) is mark or _is_unchecked(request.url.path, unchecked)

    class MarkedOnly(http.BaseTransport):  # type: ignore[misc]
        def __init__(self, inner: Any, *permit: Any) -> None:
            self._inner, self._permit = inner, permit

        def handle_request(self, request: Any) -> Any:
            if not allowed(request, *self._permit) and request.read():
                return _refused(http, request, _BYPASSED)
            return self._inner.handle_request(request)

    class AsyncMarkedOnly(http.AsyncBaseTransport):  # type: ignore[misc]
        def __init__(self, inner: Any, *permit: Any) -> None:
            self._inner, self._permit = inner, permit

        async def handle_async_request(self, request: Any) -> Any:
            if not allowed(request, *self._permit) and await request.aread():
                return _refused(http, request, _BYPASSED)
            return await self._inner.handle_async_request(request)

    class GuardedClient(http.Client):  # type: ignore[misc]
        def __init__(self, guard: Guard, unchecked: tuple[str, ...], **options: Any) -> None:
            super().__init__(**options)
            self._garim = (guard, unchecked)
            self._garim_mark = object()

        def _transport_for_url(self, url: Any) -> Any:
            inner = super()._transport_for_url(url)
            return MarkedOnly(inner, self._garim_mark, self._garim[1])

        def send(self, request: Any, *, stream: bool = False, **options: Any) -> Any:
            plan = _plan(*self._garim, request.url.path, request.read())
            if plan.refusal is not None:
                return _refused(http, request, plan.refusal)
            if plan.body is None:  # 그대로 보내도 되는 요청 — 다른 경로로 리다이렉트돼도 보낸다
                request.extensions = {**request.extensions, _MARK: self._garim_mark}
                return super().send(request, stream=stream, **options)
            masked = _masked_request(http, request, plan.body, self._garim_mark)
            if plan.check is None or not plan.check.masked:
                response = super().send(masked, stream=stream, **options)
                response.headers.update(plan.headers())
                return response
            response = super().send(masked, **options)
            return _rebuilt(http, response, _settle(plan, response.status_code, response.content))

    class GuardedAsyncClient(http.AsyncClient):  # type: ignore[misc]
        def __init__(self, guard: Guard, unchecked: tuple[str, ...], **options: Any) -> None:
            super().__init__(**options)
            self._garim = (guard, unchecked)
            self._garim_mark = object()

        def _transport_for_url(self, url: Any) -> Any:
            inner = super()._transport_for_url(url)
            return AsyncMarkedOnly(inner, self._garim_mark, self._garim[1])

        async def send(self, request: Any, *, stream: bool = False, **options: Any) -> Any:
            body = await request.aread()
            plan = await asyncio.to_thread(_plan, *self._garim, request.url.path, body)
            if plan.refusal is not None:
                return _refused(http, request, plan.refusal)
            if plan.body is None:
                request.extensions = {**request.extensions, _MARK: self._garim_mark}
                return await super().send(request, stream=stream, **options)
            masked = _masked_request(http, request, plan.body, self._garim_mark)
            if plan.check is None or not plan.check.masked:
                response = await super().send(masked, stream=stream, **options)
                response.headers.update(plan.headers())
                return response
            response = await super().send(masked, **options)
            settled = await asyncio.to_thread(_settle, plan, response.status_code, response.content)
            return _rebuilt(http, response, settled)

    return GuardedClient, GuardedAsyncClient


def _library() -> str:
    """설치된 OpenAI SDK 가 쓰는 HTTP 라이브러리 — 3.x 는 `httpx2`, 그 앞은 `httpx` 다.

    2.x 는 `httpx2` 를 선택 의존성(`extra == …`)으로만 적는다. 기본은 `httpx` 다.
    """
    try:
        needs = requires("openai") or []
    except PackageNotFoundError:
        needs = []
    required = (need for need in needs if "extra ==" not in need)
    return "httpx2" if any(re.match(r"httpx2\b", need) for need in required) else "httpx"


def _build(
    index: int,
    guard: Guard,
    unchecked_paths: Iterable[str],
    library: str | None,
    options: dict[str, Any],
) -> Any:
    if not isinstance(guard, Guard):
        raise TypeError("the first argument must be a garim.Guard")
    if isinstance(unchecked_paths, str):
        raise TypeError("unchecked_paths must be a list of paths, not a string")
    unchecked = tuple(path.rstrip("/") for path in unchecked_paths)
    if any(not re.fullmatch(r"(?:/[^/?#]+)+", path) for path in unchecked):
        raise ValueError("each unchecked path must look like '/embeddings'")
    if any(path.endswith(_CHECKED_PATH) for path in unchecked):
        raise ValueError(f"{_CHECKED_PATH} is always checked; do not list it")
    name = library or _library()
    if name not in {"httpx", "httpx2"}:
        raise ValueError("library must be 'httpx' or 'httpx2'")
    try:
        classes = _clients(name)
    except ModuleNotFoundError as exc:
        raise ModuleNotFoundError(
            f"garim.integrations.openai needs {name}; it comes with the openai package", name=name
        ) from exc
    options.setdefault("follow_redirects", True)  # SDK 의 기본 클라이언트와 같다
    return classes[index](guard, unchecked, **options)


def guarded_client(
    guard: Guard,
    *,
    unchecked_paths: Iterable[str] = (),
    library: str | None = None,
    **options: Any,
) -> Any:
    """`OpenAI(http_client=…)` 에 넣을 동기 클라이언트. `options` 는 `httpx.Client` 의 인자다.

    `library` 는 `httpx` · `httpx2` 가운데 하나다. 주지 않으면 설치된 SDK 가 쓰는 쪽을 고른다.
    """
    return _build(0, guard, unchecked_paths, library, options)


def guarded_async_client(
    guard: Guard,
    *,
    unchecked_paths: Iterable[str] = (),
    library: str | None = None,
    **options: Any,
) -> Any:
    """`AsyncOpenAI(http_client=…)` 에 넣을 비동기 클라이언트. 검사는 스레드에서 돈다."""
    return _build(1, guard, unchecked_paths, library, options)
