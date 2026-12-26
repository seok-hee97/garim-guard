"""밖에서 온 JSON 의 깊이 제한 — 어느 파이썬에서나 같은 깊이에서 "읽을 수 없는 JSON" 이 된다.

기대값을 버전으로 가르지 않는다. 3.14 는 스택이 넉넉하면 10만 겹도 읽으므로, 모든 경우를 스택이 큰
스레드에서 돌려 리눅스 CI 와 macOS 가 같은 길을 가게 한다(`_big_stack`).
"""

from __future__ import annotations

import asyncio
import functools
import http.client
import json
import sys
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from garim import Guard
from garim.audit import AuditLog
from garim.detect.l1 import L1Entity, L1Output
from garim.errors import InvalidRequestError
from garim.guardrail import GUARDRAIL_PATH, GuardrailConfig, GuardrailService
from garim.integrations.openai import _plan, _settle
from garim.proxy import ProxyConfig, ProxyError, ProxyService, serve
from garim.segment.content_type import detect_content_type

LIMIT = 128
DEPTHS = (1, 64, 128, 129, 500, 2_000, 40_000, 100_000)
KINDS = ("array", "object", "mixed")
PHONE = "010-" + "1234-5678"
TOKEN = "<PHONE_1>"
MIB = 1 << 20

every_depth = pytest.mark.parametrize("depth", DEPTHS)
every_kind = pytest.mark.parametrize("kind", KINDS)


# ── 도구 ──────────────────────────────────────────────────────────────────────────────────


def _run_on_stack(call: Callable[[], Any], size: int) -> Any:
    """`call` 을 스택이 `size` 인 스레드에서 부른다. 그동안 서버가 띄우는 스레드도 같은 크기다."""
    box: dict[str, Any] = {}

    def run() -> None:
        try:
            box["value"] = call()
        except BaseException as exc:  # 스레드에서 난 실패를 테스트로 옮긴다
            box["error"] = exc

    before = threading.stack_size(size)
    try:
        thread = threading.Thread(target=run)
        thread.start()
        thread.join()
    finally:
        threading.stack_size(before)
    if "error" in box:
        raise box["error"]
    return box["value"]


def _big_stack(test: Callable[..., None]) -> Callable[..., None]:
    @functools.wraps(test)
    def wrapped(*args: Any, **kwargs: Any) -> None:
        _run_on_stack(lambda: test(*args, **kwargs), 64 * MIB)

    return wrapped


def _nest(levels: int, kind: str, leaf: str) -> str:
    if kind == "array":
        return "[" * levels + leaf + "]" * levels
    if kind == "object":
        return '{"a": ' * levels + leaf + "}" * levels
    pairs, odd = divmod(levels, 2)
    return '[{"a": ' * pairs + "[" * odd + leaf + "]" * odd + "}]" * pairs


def _fill(template: str, depth: int, kind: str, leaf: str = PHONE) -> str:
    """`@@` 자리를 채워 JSON 전체가 `depth` 겹이 되게 한다(틀이 더 깊으면 그 자리에 한 겹).

    `##` 는 번호가 된다.
    """
    head = template.split("@@")[0]
    outside = sum(head.count(c) for c in "[{") - sum(head.count(c) for c in "]}")
    text = template.replace("@@", _nest(max(depth - outside, 1), kind, json.dumps(leaf)))
    return text.replace("##", PHONE)


def _tree(levels: int, kind: str, leaf: Any) -> Any:
    """`_nest` 의 파이썬 값 — 파서를 거치지 않고 만든다."""
    for level in range(levels):
        array = kind == "array" or (kind == "mixed" and level % 2)
        leaf = [leaf] if array else {"a": leaf}
    return leaf


class _Upstream:
    """받은 바이트를 적고 정해 둔 답을 주는 루프백 상류."""

    plain = (
        b'{"id": "x", "object": "chat.completion", "created": 1, "model": "m", "choices": '
        b'[{"index": 0, "message": {"role": "assistant", "content": "ok"}, '
        b'"finish_reason": "stop"}]}'
    )

    def __init__(self) -> None:
        self.reset()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def do_POST(self) -> None:  # noqa: N802
                outer.got.append(self.rfile.read(int(self.headers["Content-Length"])))
                self.send_response(outer.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(outer.answer)))
                self.end_headers()
                self.wfile.write(outer.answer)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)

    def reset(self) -> None:
        self.got: list[bytes] = []
        self.status, self.answer = 200, self.plain


def _start(server: Any) -> int:
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    return server.server_address[1]


class _Wire:
    """상류 하나, 프록시 둘(막는 것 · 관찰), 가드레일 하나 — 파일 전체가 나눠 쓴다."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.upstream = _Upstream()
        url = f"http://127.0.0.1:{_start(self.upstream.server)}/v1"
        self.audit = AuditLog(directory)
        self.direct = GuardrailService()
        self.servers = [
            serve(ProxyService(ProxyConfig(url), audit=self.audit), "127.0.0.1", 0),
            serve(ProxyService(ProxyConfig(url, observe=True)), "127.0.0.1", 0),
            *(
                serve(
                    GuardrailService(GuardrailConfig(observe=observe), audit=audit),
                    "127.0.0.1",
                    0,
                    post_paths=frozenset({GUARDRAIL_PATH}),
                )
                for observe, audit in ((False, self.audit), (True, None))
            ),
        ]
        self.proxy, self.observing, self.guardrail, self.watching = map(_start, self.servers)

    def close(self) -> None:
        for server in (*self.servers, self.upstream.server):
            server.shutdown()
            server.server_close()
        self.audit.close()

    def chat(self, text: str, port: int | None = None) -> tuple[int, dict[str, str], bytes]:
        return _post(port or self.proxy, "/v1/chat/completions", text)

    def guard(self, text: str, port: int | None = None) -> tuple[int, dict[str, str], Any]:
        status, headers, body = _post(port or self.guardrail, GUARDRAIL_PATH, text)
        return status, headers, json.loads(body)

    def event(self, headers: dict[str, str]) -> dict[str, Any]:
        return _event(self.directory, headers["X-Garim-Request-Id"])


def _post(port: int, path: str, text: str) -> tuple[int, dict[str, str], bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        connection.request("POST", path, text.encode(), {"Content-Type": "application/json"})
        response = connection.getresponse()  # 연결이 끊겼으면 `RemoteDisconnected` 다
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def _event(directory: Path, request_id: str) -> dict[str, Any]:
    """이 요청의 감사 이벤트. 답을 보낸 뒤에 적으므로 조금 기다린다."""
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        for path in directory.glob("garim-audit-*.jsonl"):
            for line in reversed(path.read_text(encoding="utf-8").splitlines()):
                if request_id in line:
                    return json.loads(line)
        time.sleep(0.01)
    raise AssertionError("감사 이벤트가 없다")


@pytest.fixture(scope="module")
def _servers(tmp_path_factory: pytest.TempPathFactory) -> Iterator[_Wire]:
    wire = _Wire(tmp_path_factory.mktemp("audit"))
    yield wire
    wire.close()


@pytest.fixture
def wire(_servers: _Wire) -> _Wire:
    _servers.upstream.reset()
    return _servers


@pytest.fixture(scope="module")
def guard() -> Guard:
    return Guard()


def test_the_harness_reaches_what_a_large_stack_reaches() -> None:
    before = threading.stack_size()

    def deepest() -> bool:
        try:
            json.loads(_nest(100_000, "object", "1"))
        except RecursionError:
            return False
        return True

    assert _run_on_stack(deepest, 64 * MIB) is (sys.version_info >= (3, 14))
    assert threading.stack_size() == before


# ── 재는 함수 ──────────────────────────────────────────────────────────────────────────────


@every_kind
def test_the_limit_is_exact(kind: str) -> None:
    from garim.json_depth import MAX_JSON_DEPTH, within_depth

    assert MAX_JSON_DEPTH == LIMIT
    allowed = _tree(LIMIT, kind, "x")
    assert within_depth(allowed) is allowed
    with pytest.raises(RecursionError):
        within_depth(_tree(LIMIT + 1, kind, "x"))
    # 얕은 형제 뒤에 있어도, 맨 안쪽이 비어 있어도 센다.
    with pytest.raises(RecursionError):
        within_depth({"a": [1, {}, []], "b": [[], _tree(LIMIT - 1, kind, "x")]})
    with pytest.raises(RecursionError):
        within_depth(_tree(LIMIT, kind, []))


def test_values_that_are_not_a_plain_tree_end_too() -> None:
    from garim.json_depth import within_depth

    for flat in ("[[[[", 1, None, [], {}):
        assert within_depth(flat) == flat
    loop: list[Any] = []
    loop.extend((loop, loop))  # 자기를 두 번 담았다 — 넓이로 걸으면 끝나지 않는다
    with pytest.raises(RecursionError):
        within_depth(loop)
    pair: Any = "x"
    for _ in range(LIMIT + 1):
        pair = (pair,)  # JSON 으로 쓰면 배열이다
    with pytest.raises(RecursionError):
        within_depth(pair)


# ── 글의 종류 ──────────────────────────────────────────────────────────────────────────────

NAME = "홍길동"


class _UnsureOfTheName:
    """이름을 0.6 으로 보는 L1 — JSON 글의 임계(0.50)는 넘고 코드의 임계(0.65)는 넘지 못한다."""

    name = "stub"

    def infer(self, text: str, **_: Any) -> L1Output:
        start = text.find(NAME)
        found = [L1Entity("PERSON", (start, start + len(NAME)), 0.6)] if start >= 0 else []
        return L1Output(entities=found)


@pytest.mark.parametrize("depth", [127, 128, 129, 151, 191, 200])
@every_kind
def test_json_in_a_message_is_typed_and_masked_past_the_limit(kind: str, depth: int) -> None:
    """메시지의 글은 깊어도 거절하지 않는다 — 그러니 종류를 가를 때 깊이 제한을 걸지 않는다.

    걸었더니 깊은 JSON 이 `structured` 가 아니게 되고 들여 쓴 줄은 코드로 읽혀 L1 임계가 올라갔다.
    0.3.0 이 가리던 이름이 그대로 나갔다(배포 전 검토에서 찾았다).
    """
    text = f'{{\n  "r": {{\n    "name": "{NAME}"\n  }},\n  "z": {_nest(depth - 1, kind, "0")}\n}}'
    check = Guard(l1_backend=_UnsureOfTheName()).check_request(
        {"messages": [{"role": "user", "content": text}]}
    )
    sent = check.outbound["messages"][0]["content"]
    assert (check.verdict, sent) == ("mask", text.replace(NAME, "<PERSON_1>"))
    assert detect_content_type(text) == "structured"


# ── 프록시: 요청 ───────────────────────────────────────────────────────────────────────────

_USER = '{"role": "user", "content": "tel ##"}'
# 번호가 셋 — 깊은 값의 맨 안쪽, 그 옆, 그 위(메시지 본문)에 있다.
_REQUESTS = {
    "content part": '{"model": "m", "messages": [{"role": "user", "content": '
    '[{"type": "text", "text": "tel ##", "x": [@@, "##"]}]}]}',
    "unknown field": '{"model": "m", "messages": [' + _USER + '], "zzz": [@@, "##"]}',
    "tool parameters": '{"model": "m", "messages": [' + _USER + '], "tools": [{"type": '
    '"function", "function": {"name": "f", "parameters": {"x": @@, "to": "##"}}}]}',
    "json schema": '{"model": "m", "messages": [' + _USER + '], "response_format": {"type": '
    '"json_schema", "json_schema": {"name": "n", "schema": {"x": @@, "to": "##"}}}}',
    "tool choice": '{"model": "m", "messages": [' + _USER + '], "tool_choice": '
    '{"x": @@, "to": "##"}}',
}
_NOT_READ = {"error": {"message": "body is not valid JSON"}}


@pytest.mark.parametrize("place", _REQUESTS)
@every_depth
@every_kind
@_big_stack
def test_a_request_is_inspected_or_refused(wire: _Wire, place: str, kind: str, depth: int) -> None:
    text = _fill(_REQUESTS[place], depth, kind)
    assert text.count(PHONE) == 3
    status, headers, body = wire.chat(text)
    if depth <= LIMIT:
        assert (status, headers["X-Garim-Verdict"]) == (200, "mask")
        (sent,) = wire.upstream.got
        assert PHONE.encode() not in sent
        assert json.loads(sent) == json.loads(text.replace(PHONE, TOKEN))
    else:
        assert (status, json.loads(body)) == (400, _NOT_READ)
        assert "X-Garim-Verdict" not in headers
        assert wire.upstream.got == []


@every_kind
def test_a_deep_value_hidden_by_a_repeated_key_is_not_sent(wire: _Wire, kind: str) -> None:
    """`{"zzz": <200겹>, "zzz": 1}` — 읽으면 뒤의 값만 남고, 재는 것도 보내는 것도 그 값이다."""
    hidden = f'"zzz": {_nest(200, kind, json.dumps(PHONE))}, "zzz": 1'
    text = f'{{{hidden}, "messages": [{{"role": "user", "content": "tel {PHONE}"}}]}}'
    status, headers, _ = wire.chat(text)
    assert (status, headers["X-Garim-Verdict"]) == (200, "mask")
    (sent,) = wire.upstream.got
    message = {"role": "user", "content": f"tel {TOKEN}"}
    assert json.loads(sent, object_pairs_hook=list) == [
        ("zzz", 1),
        ("messages", [list(message.items())]),
    ]

    status, _, answer = wire.guard(
        _guardrail_body("request", f'{hidden}, "texts": ["tel {PHONE}"]')
    )
    assert (status, answer) == (200, {"action": "GUARDRAIL_INTERVENED", "texts": [f"tel {TOKEN}"]})


@every_depth
@every_kind
@_big_stack
def test_a_nested_role_is_a_client_error(wire: _Wire, guard: Guard, kind: str, depth: int) -> None:
    # `role` 을 글자로 바꾸는 줄이 `try` 밖에 있어서 프록시는 500, `Guard` 는 `RecursionError` 였다.
    text = _fill('{"messages": [{"role": @@, "content": "tel ##"}]}', depth, kind)
    status, _, body = wire.chat(text)
    message = json.loads(body)["error"]["message"]
    assert (status, wire.upstream.got) == (400, [])
    expected = "messages[0] has an unsupported role" if depth <= LIMIT else "body is not valid JSON"
    assert message.startswith(expected)

    role = _tree(max(depth - 3, 1), kind, PHONE)
    expected = "unsupported role" if depth <= LIMIT else "nested too deeply"
    with pytest.raises(InvalidRequestError, match=expected):
        guard.check_request({"messages": [{"role": role, "content": "hi"}]})


_ARGUMENTS = '{"to": "##", "x": @@}'


def _calling(arguments: str) -> dict[str, Any]:
    call = {"id": "c1", "type": "function", "function": {"name": "f", "arguments": arguments}}
    return {"role": "assistant", "content": None, "tool_calls": [call]}


@every_depth
@every_kind
@_big_stack
def test_arguments_in_a_request_are_inspected_or_refused(
    wire: _Wire, kind: str, depth: int
) -> None:
    arguments = _fill(_ARGUMENTS, depth, kind)
    payload = {"messages": [{"role": "user", "content": PHONE}, _calling(arguments)]}
    status, headers, body = wire.chat(json.dumps(payload))
    if depth <= LIMIT:
        assert (status, headers["X-Garim-Verdict"]) == (200, "mask")
        (sent,) = wire.upstream.got
        assert json.loads(sent)["messages"] == [
            {"role": "user", "content": TOKEN},
            _calling(arguments.replace(PHONE, TOKEN)),
        ]
    else:
        refused = {"error": {"message": "request is nested too deeply", "detail": None}}
        assert (status, json.loads(body)) == (400, refused)
        assert wire.upstream.got == []
        assert wire.event(headers)["outcome"] == "refused"


@pytest.mark.parametrize(
    ("kind", "depth"),
    [*((kind, depth) for kind in KINDS for depth in (128, 129, 2_000)), ("array", 40_000)],
)
@_big_stack
def test_deep_json_written_as_message_text_is_still_text(
    wire: _Wire, kind: str, depth: int
) -> None:
    text = _nest(depth, kind, json.dumps(PHONE))
    status, headers, _ = wire.chat(json.dumps({"messages": [{"role": "user", "content": text}]}))
    assert (status, headers["X-Garim-Verdict"]) == (200, "mask")
    (sent,) = wire.upstream.got
    assert json.loads(sent)["messages"][0]["content"] == text.replace(PHONE, TOKEN)


@pytest.mark.parametrize("depth", [128, 129, 2_000])
@_big_stack
def test_observe_mode_cannot_forward_what_it_does_not_read(wire: _Wire, depth: int) -> None:
    text = _fill(_REQUESTS["unknown field"], depth, "object")
    status, _, body = wire.chat(text, wire.observing)
    if depth <= LIMIT:
        assert status == 200
        assert json.loads(wire.upstream.got[0]) == json.loads(text)
    else:
        assert (status, json.loads(body), wire.upstream.got) == (400, _NOT_READ, [])


# ── 프록시: 상류의 답 ──────────────────────────────────────────────────────────────────────

_ASKED = {"messages": [{"role": "user", "content": f"tel {PHONE}"}]}
_ANSWERS = {
    "message field": '{"id": "x", "choices": [{"index": 0, "message": {"role": "assistant", '
    '"content": "call <PHONE_1>", "x": @@}, "finish_reason": "stop"}]}',
    "top-level field": '{"id": "x", "zzz": @@, "choices": [{"index": 0, "message": {"role": '
    '"assistant", "content": "call <PHONE_1>"}, "finish_reason": "stop"}]}',
}
_NOT_JSON = "upstream returned a body that is not JSON"


@pytest.mark.parametrize("place", _ANSWERS)
@every_depth
@every_kind
@_big_stack
def test_an_answer_is_restored_or_unusable(wire: _Wire, place: str, kind: str, depth: int) -> None:
    text = _fill(_ANSWERS[place], depth, kind, TOKEN if place == "message field" else "x")
    assert text.count(TOKEN) == (2 if place == "message field" else 1)
    wire.upstream.answer = text.encode()
    clean = {"messages": [{"role": "user", "content": "hi"}]}
    for request, restored in ((_ASKED, text.replace(TOKEN, PHONE)), (clean, text)):
        status, headers, body = wire.chat(json.dumps(request))
        event = wire.event(headers)
        if depth <= LIMIT:
            assert (status, json.loads(body)) == (200, json.loads(restored))
            assert (event["outcome"], event["status"]) == ("forwarded", 200)
        else:
            assert (status, json.loads(body)["error"]["message"]) == (502, _NOT_JSON)
            assert (event["outcome"], event["status"]) == ("upstream_error", 502)
    status, headers, body = wire.chat(json.dumps({**_ASKED, "stream": True}))
    assert status == (200 if depth <= LIMIT else 502)
    assert headers["Content-Type"].startswith("text/event-stream") is (depth <= LIMIT)


@pytest.mark.skipif(sys.version_info < (3, 14), reason="그 앞 버전은 이 깊이를 읽지 못한다")
def test_no_depth_drops_the_connection(wire: _Wire, capfd: pytest.CaptureFixture[str]) -> None:
    """8MiB 스택(리눅스 스레드의 기본값)에서 읽히지만 다시 쓸 수 없는 띠를 훑는다.

    그 깊이의 답에 앱은 응답을 받지 못했고, 기록은 `forwarded` · 200 이었다.
    """

    seen: dict[Any, list[int]] = {}

    def sweep() -> None:
        for depth in range(30_000, 42_000, 500):
            wire.upstream.answer = _fill(_ANSWERS["message field"], depth, "object").encode()
            try:
                status, headers, _ = wire.chat(json.dumps(_ASKED))
                outcome: Any = (status, wire.event(headers)["outcome"])
            except http.client.RemoteDisconnected:
                outcome = "dropped"
            seen.setdefault(outcome, []).append(depth)

    _run_on_stack(sweep, 8 * MIB)
    assert seen == {(502, "upstream_error"): list(range(30_000, 42_000, 500))}
    assert "Traceback" not in capfd.readouterr().err


@pytest.mark.parametrize("carrier", ["arguments", "structured output"])
@every_depth
@every_kind
@_big_stack
def test_json_text_in_an_answer_is_restored_or_left_alone(
    wire: _Wire, carrier: str, kind: str, depth: int
) -> None:
    text = _fill('{"to": "<PHONE_1>", "x": @@}', depth, kind, TOKEN)

    def message(inner: str, content: str) -> dict[str, Any]:
        if carrier == "arguments":
            return {**_calling(inner), "content": content}
        return {"role": "assistant", "content": inner, "refusal": content}

    structured = {**_ASKED, "response_format": {"type": "json_object"}}
    request = _ASKED if carrier == "arguments" else structured
    answer = {"choices": [{"index": 0, "message": message(text, f"call {TOKEN}")}]}
    wire.upstream.answer = json.dumps(answer).encode()
    status, headers, body = wire.chat(json.dumps(request))
    assert status == 200
    read = depth <= LIMIT
    assert text.count(TOKEN) == 2
    expected = message(text.replace(TOKEN, PHONE) if read else text, f"call {PHONE}")
    assert json.loads(body)["choices"][0]["message"] == expected
    assert headers["X-Garim-Verdict"] == ("mask" if read else "warn")
    assert headers.get("X-Garim-Degraded-Reasons") == (None if read else "vault_restore_miss")


@every_depth
@every_kind
@_big_stack
def test_an_upstream_error_is_passed_on(wire: _Wire, kind: str, depth: int) -> None:
    text = _fill('{"error": {"message": "slow down", "x": @@}}', depth, kind, "x")
    wire.upstream.status, wire.upstream.answer = 429, text.encode()
    status, headers, body = wire.chat(json.dumps(_ASKED))
    assert status == 429
    if depth <= LIMIT:
        assert json.loads(body) == json.loads(text)
    else:  # JSON 이 아닌 오류 본문과 같다 — 앞부분을 글자로 싣는다
        rejected = {"message": "upstream rejected the request", "detail": text[:1000]}
        assert json.loads(body) == {"error": rejected}
    assert wire.event(headers)["status"] == 429


# ── 가드레일 ──────────────────────────────────────────────────────────────────────────────

_CALL_KEY = (
    '{"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}, "x": @@}'
)
# 자리 → (본문, 맨 안쪽 값, 읽었을 때의 판정, 그 사유).
_GUARDRAIL_REQUESTS = {
    "tools": (
        '"tools": [{"type": "function", "function": {"name": "f", "parameters": @@}}]',
        PHONE,
        ("GUARDRAIL_INTERVENED", None),
    ),
    # 도구 호출은 메시지로 옮겨 담으며 두 겹 깊어진다 — 그래도 상한은 받은 본문에 건다.
    "tool call key": (f'"tool_calls": [{_CALL_KEY}]', "x", ("GUARDRAIL_INTERVENED", None)),
    "message key": (
        '"structured_messages": [{"role": "user", "content": "tel ##", "x": @@}]',
        PHONE,
        ("BLOCKED", "guardrail_unreturnable"),
    ),
    "message role": (
        '"structured_messages": [{"role": @@, "content": "tel ##"}]',
        PHONE,
        ("BLOCKED", "guardrail_unreturnable"),
    ),
    "request data": ('"request_data": {"x": @@}', "x", ("GUARDRAIL_INTERVENED", None)),
}


def _guardrail_body(direction: str, rest: str, call: str | None = None) -> str:
    call = call or str(uuid.uuid4())
    return f'{{"input_type": "{direction}", "litellm_call_id": "{call}", {rest}}}'


@pytest.mark.parametrize("place", _GUARDRAIL_REQUESTS)
@every_depth
@every_kind
@_big_stack
def test_the_guardrail_answers_a_deep_body_with_a_verdict(
    wire: _Wire, place: str, kind: str, depth: int
) -> None:
    # HTTP 400 이었다 — LiteLLM 의 `fail_on_error: false` 는 오류로 답한 요청을 그대로 보낸다.
    rest, leaf, read = _GUARDRAIL_REQUESTS[place]
    text = _fill(_guardrail_body("request", '"texts": ["tel ##"], ' + rest), depth, kind, leaf)
    status, headers, body = wire.guard(text)
    assert status == 200
    expected = read if depth <= LIMIT else ("BLOCKED", "request_uninspectable")
    assert (body["action"], headers.get("X-Garim-Degraded-Reasons")) == expected
    assert PHONE not in json.dumps(body)
    if expected[0] == "GUARDRAIL_INTERVENED":
        assert body["texts"] == [f"tel {TOKEN}"]
    if depth > LIMIT:
        assert headers["X-Garim-Verdict"] == "block"
        event = wire.event(headers)
        assert (event["outcome"], event["verdict"], event["status"]) == ("answered", "block", 200)
        # 서버를 거치지 않고 읽은 값을 바로 넘겨도 같다.
        parsed = {"input_type": "request", "texts": [], "zzz": _tree(depth - 1, kind, leaf)}
        assert wire.direct.handle(parsed)[:2] == (200, body)


@every_depth
@every_kind
@_big_stack
def test_guardrail_arguments_follow_the_same_limit(wire: _Wire, kind: str, depth: int) -> None:
    call = str(uuid.uuid4())

    def body(direction: str, value: str) -> str:
        arguments = _fill(_ARGUMENTS.replace("##", value), depth, kind, value)
        calls = json.dumps(_calling(arguments)["tool_calls"])
        carried = f'"texts": ["tel {value}"], "tool_calls": {calls}'
        return _guardrail_body(direction, carried, call)

    status, headers, answer = wire.guard(body("request", PHONE))
    assert status == 200
    if depth <= LIMIT:
        assert answer["action"] == "GUARDRAIL_INTERVENED"
        assert answer["tool_calls"] == json.loads(body("request", TOKEN))["tool_calls"]
    else:
        assert answer["action"] == "BLOCKED"
        assert headers["X-Garim-Degraded-Reasons"] == "request_uninspectable"
        wire.guard(_guardrail_body("request", f'"texts": ["tel {PHONE}"]', call))

    status, headers, answer = wire.guard(body("response", TOKEN))
    assert (status, answer["action"]) == (200, "GUARDRAIL_INTERVENED")
    assert answer["texts"] == [f"tel {PHONE}"]
    if depth <= LIMIT:
        assert answer["tool_calls"] == json.loads(body("response", PHONE))["tool_calls"]
        assert "X-Garim-Degraded-Reasons" not in headers
    else:
        assert "tool_calls" not in answer
        assert headers["X-Garim-Degraded-Reasons"] == "vault_restore_miss"


@every_depth
@every_kind
@_big_stack
def test_a_deep_response_body_is_blocked_too(wire: _Wire, kind: str, depth: int) -> None:
    # 읽지 않은 본문은 어느 쪽 호출인지 알 수 없다.
    body = _guardrail_body("response", f'"texts": ["tel {TOKEN}"], "zzz": @@')
    status, headers, answer = wire.guard(_fill(body, depth, kind, "x"))
    expected = ("NONE", None) if depth <= LIMIT else ("BLOCKED", "request_uninspectable")
    assert status == 200
    assert (answer["action"], headers.get("X-Garim-Degraded-Reasons")) == expected


@_big_stack
def test_an_observing_guardrail_never_blocks(wire: _Wire) -> None:
    body = _fill(_guardrail_body("request", '"texts": ["hi"], "zzz": @@'), 2_000, "object")
    status, headers, answer = wire.guard(body, wire.watching)
    assert (status, answer, headers["X-Garim-Observe"]) == (200, {"action": "NONE"}, "true")
    assert headers["X-Garim-Degraded-Reasons"] == "request_uninspectable"


# ── 라이브러리 · SDK ───────────────────────────────────────────────────────────────────────


@every_depth
@every_kind
@_big_stack
def test_a_parsed_request_follows_the_same_limit(guard: Guard, kind: str, depth: int) -> None:

    def requests(leaf: str) -> list[dict[str, Any]]:
        user = {"role": "user", "content": leaf}
        function = {"name": "f", "parameters": _tree(max(depth - 4, 1), kind, leaf)}
        return [
            {"messages": [user], "zzz": _tree(max(depth - 1, 1), kind, leaf)},
            {"messages": [user], "tool_choice": _tree(max(depth - 1, 1), kind, leaf)},
            {"messages": [user], "tools": [{"type": "function", "function": function}]},
        ]

    for index, request in enumerate(requests(PHONE)):
        if depth <= LIMIT:
            assert guard.check_request(request).outbound == requests(TOKEN)[index]
            assert asyncio.run(guard.acheck_request(request)).outbound == requests(TOKEN)[index]
        else:
            with pytest.raises(InvalidRequestError, match="nested too deeply"):
                guard.check_request(request)
            with pytest.raises(InvalidRequestError, match="nested too deeply"):
                asyncio.run(guard.acheck_request(request))


@every_depth
@every_kind
@_big_stack
def test_a_parsed_answer_is_restored_field_by_field(guard: Guard, kind: str, depth: int) -> None:
    check = guard.check_request(_ASKED)
    message = {"content": TOKEN, "x": _tree(depth, kind, TOKEN)}
    answer, missing = check.restore_with_status({"choices": [{"message": message}]})
    restored = answer["choices"][0]["message"]
    assert (restored["content"], missing) == (PHONE, depth > LIMIT)
    if depth <= LIMIT:
        assert restored["x"] == _tree(depth, kind, PHONE)
    else:
        assert restored["x"] is message["x"]


@every_depth
@every_kind
@_big_stack
def test_the_sdk_client_follows_the_same_limit(guard: Guard, kind: str, depth: int) -> None:
    text = _fill(_REQUESTS["unknown field"], depth, kind)
    plan = _plan(guard, (), "/v1/chat/completions", text.encode())
    if depth <= LIMIT:
        assert plan.refusal is None and plan.body is not None
        assert json.loads(plan.body) == json.loads(text.replace(PHONE, TOKEN))
    else:
        assert plan.body is None and plan.refusal is not None
        status, body, _ = plan.refusal
        assert status == 400
        assert body["error"]["message"] == "request body is not JSON; it was not sent"

    asked = _plan(guard, (), "/v1/chat/completions", json.dumps(_ASKED).encode())
    answer = _fill(_ANSWERS["message field"], depth, kind, TOKEN)
    status, settled, _ = _settle(asked, 200, answer.encode())
    if depth <= LIMIT:
        assert (status, json.loads(settled)) == (200, json.loads(answer.replace(TOKEN, PHONE)))
    else:
        assert (status, json.loads(settled)["error"]["code"]) == (502, "garim_error")


# ── 안전망: 쓸 수 없는 답 ──────────────────────────────────────────────────────────────────


def _unwritable() -> dict[str, Any]:
    """어느 버전에서도 `json.dumps` 가 쓰지 못하는 답 — 자기를 담았다."""
    answer: dict[str, Any] = {"choices": [], "customer_key": "x"}
    answer["again"] = answer
    return answer


def test_an_answer_that_cannot_be_written_is_a_502(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    audit = AuditLog(tmp_path)
    service = ProxyService(
        ProxyConfig("http://127.0.0.1:9/v1"), sender=lambda *_: _unwritable(), audit=audit
    )
    server = serve(service, "127.0.0.1", 0)
    port = _start(server)
    try:
        status, headers, body = _post(port, "/v1/chat/completions", json.dumps(_ASKED))
        assert (status, json.loads(body)) == (502, {"error": {"message": _NOT_JSON}})
        assert "X-Garim-Verdict" not in headers
        event = _event(tmp_path, headers["X-Garim-Request-Id"])
        assert (event["outcome"], event["status"]) == ("upstream_error", 502)
        assert 'garim_http_responses_total{status="502"} 1' in service.recorder.metrics.render()
    finally:
        server.shutdown()
        server.server_close()
        audit.close()
    assert "customer_key" not in capfd.readouterr().err


def test_an_error_that_cannot_be_written_is_recorded_as_it_was_sent(tmp_path: Path) -> None:
    def reject(*_: Any) -> Any:
        raise ProxyError(429, "upstream rejected the request", _unwritable())

    audit = AuditLog(tmp_path)
    server = serve(
        ProxyService(ProxyConfig("http://127.0.0.1:9/v1"), sender=reject, audit=audit),
        "127.0.0.1",
        0,
    )
    port = _start(server)
    try:
        status, headers, body = _post(port, "/v1/chat/completions", json.dumps(_ASKED))
        event = _event(tmp_path, headers["X-Garim-Request-Id"])
    finally:
        server.shutdown()
        server.server_close()
        audit.close()
    assert (status, json.loads(body)) == (502, {"error": {"message": _NOT_JSON}})
    assert (event["outcome"], event["status"]) == ("upstream_error", status)


@pytest.mark.parametrize(
    ("direction", "action", "reason"),
    [("request", "BLOCKED", "inspection_failed"), ("response", "NONE", "restore_failed")],
)
def test_a_guardrail_answer_that_cannot_be_written_is_a_verdict(
    direction: str, action: str, reason: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = GuardrailService()
    monkeypatch.setattr(service, "_answer", lambda *_: (200, _unwritable(), {}))
    server = serve(service, "127.0.0.1", 0, post_paths=frozenset({GUARDRAIL_PATH}))
    port = _start(server)
    try:
        body = _guardrail_body(direction, '"texts": ["hi"]')
        status, headers, answer = _post(port, GUARDRAIL_PATH, body)
    finally:
        server.shutdown()
        server.server_close()
    assert (status, json.loads(answer)["action"]) == (200, action)
    assert headers["X-Garim-Degraded-Reasons"] == reason


def test_a_masked_answer_that_was_not_returned_is_not_recorded_as_masked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit = AuditLog(tmp_path)
    service = GuardrailService(audit=audit)
    judge = service._judge

    def spoiled(*args: Any, **kwargs: Any) -> Any:
        body, headers, returned = judge(*args, **kwargs)
        assert body["action"] == "GUARDRAIL_INTERVENED"
        body["again"] = body
        return body, headers, returned

    monkeypatch.setattr(service, "_judge", spoiled)
    server = serve(service, "127.0.0.1", 0, post_paths=frozenset({GUARDRAIL_PATH}))
    port = _start(server)
    try:
        body = _guardrail_body("request", f'"texts": ["tel {PHONE}"]')
        status, headers, answer = _post(port, GUARDRAIL_PATH, body)
        event = _event(tmp_path, headers["X-Garim-Request-Id"])
    finally:
        server.shutdown()
        server.server_close()
        audit.close()
    assert (status, json.loads(answer)["action"]) == (200, "BLOCKED")
    assert (event["verdict"], event["masked"]) == ("block", {}), "가린 글을 돌려주지 못했다"


@pytest.mark.parametrize("direction", ["request", "response"])
def test_known_limitation_a_too_deep_guardrail_call_is_recorded_without_its_direction(
    tmp_path: Path, direction: str
) -> None:
    """너무 깊은 본문은 읽지 않은 것으로 다룬다 — 기록에 방향도 호출 ID 도 실리지 않는다.

    ★ 독립 검토(2026-12-26, 셋째 차례) — 응답 쪽 호출도 `direction: request` 로, `call_id` 없이
      `block` 으로 남는다. 상한 뒤라 고치지 않고 문서(OPERATIONS 5절 · CHANGELOG)에 적었다. 읽힌
      본문에서 방향과 호출 ID 를 꺼내 적도록 고치면 이 테스트를 바꾼다.
    """
    audit = AuditLog(tmp_path)
    service = GuardrailService(audit=audit)
    server = serve(service, "127.0.0.1", 0, post_paths=frozenset({GUARDRAIL_PATH}))
    port = _start(server)
    try:
        body = _guardrail_body(direction, '"texts": ["hi"], "zzz": @@')
        status, headers, answer = _post(port, GUARDRAIL_PATH, _fill(body, LIMIT + 1, "array", "x"))
        event = _event(tmp_path, headers["X-Garim-Request-Id"])
    finally:
        server.shutdown()
        server.server_close()
        audit.close()
    assert (status, json.loads(answer)["action"]) == (200, "BLOCKED")
    assert (event["direction"], event.get("call_id")) == ("request", None)
    assert event["verdict"] == "block"
    assert event["degraded_reasons"] == ["request_uninspectable"]
