"""`garim.integrations.openai` — 실제 OpenAI SDK 와 루프백의 가짜 상류로 돌린다."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from garim import Guard
from garim.integrations import openai as adapter
from garim.integrations.openai import guarded_async_client, guarded_client

openai = pytest.importorskip("openai")
PHONE = "010-1234-5678"
AWS_KEY = "AKIA" + "2E0A8F3B244C9986"
# ★ 0.3.0 의 첫 CI — SDK 3.x 만 깐 환경에는 `httpx` 가 없다(3.x 는 httpx2 를 쓴다). 늘 `httpx` 로도
#   돌려서 깨끗한 환경에서 두 테스트가 실패했다. 깔려 있는 것으로만 돌린다.
LIBRARIES = [
    *(["httpx"] if importlib.util.find_spec("httpx") is not None else []),
    *(["httpx2"] if adapter._library() == "httpx2" else []),
]


class Upstream:
    def __init__(self) -> None:
        self.seen: list[tuple[str, dict[str, str], Any]] = []
        self.content: Any = "확인: <PHONE_1>으로 연락"
        self.status = 200
        self.success = 200
        self.raw: bytes | None = None
        self.redirect: str | None = None
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def do_GET(self) -> None:  # noqa: N802
                outer.seen.append(
                    (self.path, {k.lower(): v for k, v in self.headers.items()}, None)
                )
                self._answer(b'{"object": "list", "data": []}', "application/json")

            def do_POST(self) -> None:  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.seen.append(
                    (self.path, {k.lower(): v for k, v in self.headers.items()}, body)
                )
                if outer.redirect is not None and not self.path.startswith(outer.redirect):
                    self.send_response(307)
                    self.send_header("Location", outer.redirect + self.path)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if outer.raw is not None:
                    self._answer(outer.raw, "application/json")
                elif outer.status != 200:
                    self._answer(b'{"error": {"message": "slow down"}}', "application/json")
                elif isinstance(body, dict) and body.get("stream"):
                    pieces = [{"role": "assistant"}, {"content": "안"}, {"content": "녕"}]
                    events = [json.dumps(self._body("delta", piece)) for piece in pieces]
                    text = "".join(f"data: {event}\n\n" for event in [*events, "[DONE]"])
                    self._answer(text.encode(), "text/event-stream")
                else:
                    message = {"role": "assistant", "content": outer.content}
                    self._answer(json.dumps(self._body("message", message)).encode(), None)

            @staticmethod
            def _body(key: str, value: Any) -> dict[str, Any]:
                choice = {"index": 0, key: value, "finish_reason": "stop"}
                return {"id": "x", "object": "o", "created": 1, "model": "m", "choices": [choice]}

            def _answer(self, body: bytes, kind: str | None) -> None:
                self.send_response(outer.success if outer.status == 200 else outer.status)
                self.send_header("Content-Type", kind or "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("x-request-id", "req_1")
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/v1"


@pytest.fixture
def upstream() -> Iterator[Upstream]:
    server = Upstream()
    yield server
    server.server.shutdown()
    server.server.server_close()


def _sdk(upstream: Upstream, library: str | None = None, **options: Any) -> Any:
    http = guarded_client(Guard(), library=library, **options)
    return openai.OpenAI(api_key="k", base_url=upstream.url, http_client=http, max_retries=2)


def _say(text: str, **extra: Any) -> dict[str, Any]:
    return {"model": "m", "messages": [{"role": "user", "content": text}], **extra}


@pytest.mark.parametrize("library", LIBRARIES)
def test_the_sdk_sends_masked_text_and_gets_the_values_back(
    upstream: Upstream, library: str
) -> None:
    raw = _sdk(upstream, library).chat.completions.with_raw_response.create(**_say(f"번호 {PHONE}"))
    path, headers, body = upstream.seen[0]
    assert path == "/v1/chat/completions"
    assert body["messages"][0]["content"] == "번호 <PHONE_1>"
    assert headers["authorization"] == "Bearer k"
    assert raw.parse().choices[0].message.content == f"확인: {PHONE}로 연락"
    assert raw.headers["X-Garim-Verdict"] == "mask"
    assert raw.headers["x-request-id"] == "req_1"
    assert PHONE.encode() not in raw.http_response.request.content


def test_a_blocked_request_is_a_bad_request_and_is_not_retried(upstream: Upstream) -> None:
    with pytest.raises(openai.BadRequestError) as caught:
        _sdk(upstream).chat.completions.create(**_say(f"키 {AWS_KEY}"))
    assert caught.value.code == "garim_blocked"
    assert upstream.seen == []
    assert AWS_KEY not in str(caught.value)
    assert caught.value.request.content == b""  # 오류 수집기에 막은 본문이 실리지 않게


def test_streaming_restores_when_masked_and_flows_through_when_not(upstream: Upstream) -> None:
    client = _sdk(upstream)
    options = {"stream": True, "stream_options": {"include_usage": True}}
    text = "".join(
        chunk.choices[0].delta.content or ""
        for chunk in client.chat.completions.create(**_say(f"번호 {PHONE}", **options))
        if chunk.choices
    )
    assert text == f"확인: {PHONE}로 연락"
    assert upstream.seen[0][2]["stream"] is False and "stream_options" not in upstream.seen[0][2]
    pieces = [
        chunk.choices[0].delta.content
        for chunk in client.chat.completions.create(**_say("안녕", **options))
    ]
    assert pieces == [None, "안", "녕"]
    assert upstream.seen[1][2]["stream"] is True


def test_the_async_sdk_works_the_same(upstream: Upstream) -> None:
    async def main() -> tuple[Any, str, str]:
        http = guarded_async_client(Guard())
        async with openai.AsyncOpenAI(
            api_key="k", base_url=upstream.url, http_client=http, max_retries=0
        ) as client:
            many = await asyncio.gather(
                *(
                    client.chat.completions.create(**_say(f"번호 010-{n}-5678"))
                    for n in (1111, 2222)
                )
            )
            stream = await client.chat.completions.create(**_say(f"번호 {PHONE}", stream=True))
            text = "".join([chunk.choices[0].delta.content or "" async for chunk in stream])
            with pytest.raises(openai.BadRequestError) as caught:
                await client.chat.completions.create(**_say(f"키 {AWS_KEY}"))
            return [m.choices[0].message.content for m in many], text, str(caught.value.code)

    answers, text, code = asyncio.run(main())
    assert answers == ["확인: 010-1111-5678로 연락", "확인: 010-2222-5678로 연락"]
    assert text == f"확인: {PHONE}로 연락"
    assert code == "garim_blocked"
    assert PHONE not in json.dumps([body for _, _, body in upstream.seen], ensure_ascii=False)


def test_paths_garim_does_not_read_are_refused_unless_listed(upstream: Upstream) -> None:
    call = {"model": "m", "input": f"번호 {PHONE}"}
    with pytest.raises(openai.BadRequestError) as caught:
        _sdk(upstream).embeddings.create(encoding_format="float", **call)
    assert caught.value.code == "garim_unsupported"
    assert upstream.seen == []
    assert list(_sdk(upstream).models.list()) == []  # 본문이 없는 요청은 지난다
    open_ = _sdk(upstream, unchecked_paths=["/embeddings", "/completions"])
    upstream.raw = b'{"object": "list", "data": [], "model": "m", "usage": {}}'
    open_.embeddings.create(encoding_format="float", **call)
    assert upstream.seen[-1][2]["input"] == call["input"]
    # `/completions` 를 허용해도 `/chat/completions` 는 검사한다.
    upstream.raw = None
    open_.chat.completions.create(**_say(f"번호 {PHONE}"))
    assert upstream.seen[-1][2]["messages"][0]["content"] == "번호 <PHONE_1>"


@pytest.mark.parametrize(
    "paths", ["/embeddings", ["embeddings"], ["/"], [""], ["/chat/completions"]]
)
def test_a_careless_unchecked_path_is_refused(paths: Any) -> None:
    with pytest.raises((TypeError, ValueError)):
        guarded_client(Guard(), unchecked_paths=paths)


def test_a_redirect_carries_the_masked_body(upstream: Upstream) -> None:
    upstream.redirect = "/elsewhere"
    _sdk(upstream).chat.completions.create(**_say(f"번호 {PHONE}"))
    assert [path for path, _, _ in upstream.seen] == [
        "/v1/chat/completions",
        "/elsewhere/v1/chat/completions",
    ]
    assert all(PHONE not in json.dumps(b, ensure_ascii=False) for _, _, b in upstream.seen)


@pytest.mark.parametrize("library", LIBRARIES)
def test_proxies_and_mounts_do_not_skip_the_check(
    upstream: Upstream, library: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    http = pytest.importorskip(library)
    client = _sdk(upstream, library, mounts={"http://": http.HTTPTransport()})
    client.chat.completions.create(**_say(f"번호 {PHONE}"))
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.setenv("http_proxy", upstream.url.removesuffix("/v1"))  # 프록시 노릇도 시킨다
    client = openai.OpenAI(
        api_key="k",
        base_url="http://upstream.test/v1",
        http_client=guarded_client(Guard(), library=library),
        max_retries=0,
    )
    client.chat.completions.create(**_say(f"번호 {PHONE}"))
    assert upstream.seen[-1][0] == "http://upstream.test/v1/chat/completions"
    assert [b["messages"][0]["content"] for _, _, b in upstream.seen] == ["번호 <PHONE_1>"] * 2


def test_a_request_that_borrows_only_the_transport_is_refused(upstream: Upstream) -> None:
    # SDK 3.x 의 X.509 인증이 하는 일 — `send` 를 부르지 않고 전송만 빌려 쓴다.
    for library in LIBRARIES:
        http = pytest.importorskip(library)
        with guarded_client(Guard(), library=library) as guarded:
            url = http.URL(upstream.url + "/chat/completions")
            request = http.Request("POST", url, json=_say(f"번호 {PHONE}"))
            response = guarded._transport_for_url(url).handle_request(request)
            assert response.status_code == 400
            assert json.loads(response.read())["error"]["code"] == "garim_unsupported"
    assert upstream.seen == []


@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("library", LIBRARIES)
def test_an_auth_flow_may_fetch_its_token_from_a_listed_path(
    library: str, asynchronous: bool
) -> None:
    http = pytest.importorskip(library)
    seen: list[tuple[str, str | None, bytes]] = []

    def handler(request: Any) -> Any:
        seen.append((request.url.path, request.headers.get("Authorization"), request.content))
        if request.url.path == "/moved":
            return http.Response(200, json={"access_token": "t"})
        if request.url.path == "/oauth/token":
            return http.Response(307, headers={"Location": "/moved"})
        return http.Response(200, json={"choices": []})

    class TokenAuth(http.Auth):
        requires_response_body = True
        path = "/moved"

        def auth_flow(self, request: Any) -> Any:
            answer = yield http.Request("POST", "http://a.test" + self.path, data={"id": PHONE})
            request.headers["Authorization"] = f"Bearer {answer.json().get('access_token')}"
            yield request

    def ask(path: str, auth: Any = None, **options: Any) -> Any:
        make = guarded_async_client if asynchronous else guarded_client
        transport = http.MockTransport(handler)
        client = make(Guard(), library=library, transport=transport, auth=auth, **options)
        answer = client.post("http://a.test" + path, json=_say(f"번호 {PHONE}"))
        return asyncio.run(answer) if asynchronous else answer

    chat = "/v1/chat/completions"
    assert ask(chat, TokenAuth(), unchecked_paths=["/moved"]).status_code == 200
    assert [(path, token) for path, token, _ in seen] == [("/moved", None), (chat, "Bearer t")]
    assert PHONE.encode() not in seen[-1][2]
    # 적지 않은 경로로는 보내지 않는다. 검사하는 경로는 인증 흐름에서도 원문을 보내지 않는다.
    seen.clear()
    ask(chat, TokenAuth())
    TokenAuth.path = chat
    ask(chat, TokenAuth(), unchecked_paths=["/completions"])
    assert [path for path, _, _ in seen] == [chat, chat]
    assert all(PHONE.encode() not in body for _, _, body in seen)
    # 적은 경로가 다른 데로 리다이렉트돼도 따라간다.
    seen.clear()
    assert ask("/oauth/token", unchecked_paths=["/oauth/token"]).status_code == 200
    assert [path for path, _, _ in seen] == ["/oauth/token", "/moved"]


def test_the_original_request_is_never_marked_as_checked(upstream: Upstream) -> None:
    # 연결 오류의 예외가 쥐는 요청은 가리기 전의 글이다. 전송에 바로 넘겨도 나가지 않는다.
    for library in LIBRARIES:
        with guarded_client(Guard(), library=library) as guarded:
            url = upstream.url + "/chat/completions"
            request = guarded.build_request("POST", url, json=_say(f"번호 {PHONE}"))
            assert guarded.send(request).status_code == 200
            again = guarded._transport_for_url(request.url).handle_request(request)
            assert again.status_code == 400
    assert len(upstream.seen) == len(LIBRARIES)


@pytest.mark.parametrize("asynchronous", [False, True])
def test_x509_workload_identity_sends_nothing(asynchronous: bool) -> None:
    auth = pytest.importorskip("openai.auth")
    if not hasattr(auth, "x509_workload_identity"):
        pytest.skip("이 SDK 에는 X.509 인증이 없다")
    http = pytest.importorskip("httpx2")
    seen: list[Any] = []

    def handler(request: Any) -> Any:
        seen.append(request.content)
        return http.Response(200, json={"access_token": "t", "token_type": "B", "expires_in": 9})

    identity = auth.x509_workload_identity(identity_provider_id="i", service_account_id="s")
    make = guarded_async_client if asynchronous else guarded_client
    kind = openai.AsyncOpenAI if asynchronous else openai.OpenAI
    client = kind(
        workload_identity=identity,
        http_client=make(Guard(), transport=http.MockTransport(handler)),
        max_retries=0,
    )
    with pytest.raises(openai.OpenAIError):
        answer = client.chat.completions.create(**_say(f"번호 {PHONE}"))
        if asynchronous:
            asyncio.run(answer)
    assert seen == []


@pytest.mark.parametrize("kind", ["json_object", "json_schema"])
def test_structured_output_stays_valid_json(upstream: Upstream, kind: str) -> None:
    value = "010-1234-\n5678"  # 줄바꿈이 낀 번호도 한 값으로 가린다
    upstream.content = '{"phone": "<PHONE_1>"}'
    schema = {"name": "s", "schema": {"type": "object"}}
    wanted = {"type": kind, **({"json_schema": schema} if kind == "json_schema" else {})}
    client = _sdk(upstream)
    request = _say(f"번호 {value}", response_format=wanted)
    answer = client.chat.completions.create(**request)
    assert json.loads(answer.choices[0].message.content) == {"phone": value}
    # 구조화 출력을 청하지 않았으면 글이다 — 보이는 대로 되돌린다.
    plain = client.chat.completions.create(**_say(f"번호 {value}"))
    assert plain.choices[0].message.content == f'{{"phone": "{value}"}}'


@pytest.mark.parametrize("library", LIBRARIES)
def test_headers_that_are_not_ascii_do_not_lose_the_answer(library: str) -> None:
    http = pytest.importorskip(library)
    answer = {"choices": [{"index": 0, "message": {"role": "assistant", "content": "<PHONE_1>"}}]}
    notes = [(b"X-Note", "한글".encode()), (b"X-Note", "café".encode("latin-1"))]

    def handler(request: Any) -> Any:
        return http.Response(200, headers=notes, json=answer)

    class 모델오류(Exception):
        pass

    class Broken:
        name = "broken"

        def infer(self, text: str, **_: Any) -> Any:
            raise 모델오류

    for guard in (Guard(), Guard(l1_backend=Broken())):
        options = {"library": library, "transport": http.MockTransport(handler)}
        with guarded_client(guard, **options) as client:
            url = "http://upstream.test/v1/chat/completions"
            sent = [(b"X-Memo", "값".encode())]
            response = client.post(url, json=_say(f"번호 {PHONE}"), headers=sent)
            assert response.json()["choices"][0]["message"]["content"] == PHONE
            assert [value for key, value in response.headers.raw if key.lower() == b"x-note"] == [
                value for _, value in notes
            ]
            blocked = client.post(url, json=_say(f"키 {AWS_KEY}"))
            assert blocked.json()["error"]["code"] == "garim_blocked"


def test_other_success_codes_are_restored_too(upstream: Upstream) -> None:
    upstream.success = 201
    client = _sdk(upstream)
    answer = client.chat.completions.create(**_say(f"번호 {PHONE}"))
    assert answer.choices[0].message.content == f"확인: {PHONE}로 연락"
    chunks = client.chat.completions.create(**_say(f"번호 {PHONE}", stream=True))
    assert "".join(c.choices[0].delta.content or "" for c in chunks) == f"확인: {PHONE}로 연락"


def test_a_doubled_slash_is_the_same_path(upstream: Upstream) -> None:
    with guarded_client(Guard(), unchecked_paths=["/completions"]) as http:
        http.post(upstream.url + "/chat//completions/", json=_say(f"번호 {PHONE}"))
    assert upstream.seen[0][2]["messages"][0]["content"] == "번호 <PHONE_1>"


def test_an_unreadable_answer_is_asked_for_only_once(upstream: Upstream) -> None:
    upstream.raw = b"data: x\n\n"
    with pytest.raises(openai.InternalServerError):
        _sdk(upstream).chat.completions.create(**_say(f"번호 {PHONE}"))
    assert len(upstream.seen) == 1
    upstream.raw = b'{"error": {"message": "quota is gone", "code": "quota"}}'
    with pytest.raises(openai.InternalServerError, match="quota is gone"):
        _sdk(upstream).chat.completions.create(**_say(f"번호 {PHONE}", stream=True))
    assert len(upstream.seen) == 2


def test_upstream_errors_keep_their_status(upstream: Upstream) -> None:
    upstream.status = 429
    client = _sdk(upstream).with_options(max_retries=0)
    for text in ("안녕", f"번호 {PHONE}"):
        with pytest.raises(openai.RateLimitError):
            client.chat.completions.create(**_say(text))


@pytest.mark.parametrize("raw", [b"<html>", b"[1]", b'{"choices": 3}'])
def test_a_reply_that_cannot_be_restored_is_an_error(upstream: Upstream, raw: bytes) -> None:
    upstream.raw = raw
    client = _sdk(upstream).with_options(max_retries=0)
    with pytest.raises(openai.InternalServerError):
        client.chat.completions.create(**_say(f"번호 {PHONE}", stream=True))


def test_a_token_that_cannot_be_restored_is_reported(upstream: Upstream) -> None:
    upstream.content = "<PHONE_9>"
    raw = _sdk(upstream).chat.completions.with_raw_response.create(**_say(f"번호 {PHONE}"))
    assert raw.headers["X-Garim-Degraded-Reasons"] == "vault_restore_miss"
    assert raw.headers["X-Garim-Verdict"] == "warn"


def test_a_failing_inspection_sends_nothing(
    upstream: Upstream, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(self: Guard, request: Any) -> Any:
        raise KeyError(PHONE)

    monkeypatch.setattr(Guard, "check_request", broken)
    with pytest.raises(openai.InternalServerError) as caught:
        _sdk(upstream).chat.completions.create(**_say(f"번호 {PHONE}"))
    assert "KeyError" in str(caught.value) and PHONE not in str(caught.value)
    assert upstream.seen == []


@pytest.mark.parametrize("body", [b"not json", b"[1]", b'{"messages": []}', b"{}"])
def test_an_unreadable_body_is_not_sent(upstream: Upstream, body: bytes) -> None:
    with guarded_client(Guard()) as http:
        response = http.post(upstream.url + "/chat/completions", content=body)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "garim_invalid_request"
    assert upstream.seen == []


@pytest.mark.parametrize(
    ("needs", "library"),
    [
        (["httpx<1,>=0.23.0"], "httpx"),
        (["httpx<1,>=0.23.0", "httpx2<3,>=2.7.0; extra == 'httpx2'"], "httpx"),
        (["httpx2<3,>=2.12.0"], "httpx2"),
    ],
)
def test_the_library_follows_the_installed_sdk(
    needs: list[str], library: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(adapter, "requires", lambda name: needs)
    assert adapter._library() == library


def test_the_first_argument_is_a_guard() -> None:
    with pytest.raises(TypeError):
        guarded_client("strict")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        guarded_client(Guard(), library="requests")
