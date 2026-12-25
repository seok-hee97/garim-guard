"""0.2.0 런타임 독립 검토(2026-12-25)와 그 수정분의 재검토에서 나온 결함의 회귀 시험.

대조군(`ordinary` · `still` · 이미 맞던 상태 코드)은 고치기 전 코드에서도 통과한다.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from collections.abc import Callable
from typing import Any

import pytest

from garim import Inspector
from garim.detect.rules import detect_kr_pii
from garim.detect.rules.checksum import rrn_checksum_valid
from garim.mask.vault import Vault
from garim.proxy import ProxyConfig, ProxyError, ProxyService, _loopback_url, to_sse

PHONE = "010-1234-5678"
AWS_KEY = "AKIA" + "2E0A8F3B244C9986"
OK = {"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}


def _rrn(prefix: str) -> str:
    return next(prefix + str(d) for d in range(10) if rrn_checksum_valid(prefix + str(d)))


def _ask(messages: Any, message: Any = None, **extra: Any) -> tuple[Any, dict[str, Any], Any]:
    sent: list[Any] = []

    def sender(path: str, payload: Any, headers: Any) -> Any:
        sent.append(payload)
        return {"choices": [{**OK, "message": message} if message else OK]}

    service = ProxyService(ProxyConfig("http://127.0.0.1:9/v1"), sender=sender)
    _, body, headers = service.handle_chat_completions(
        {"model": "m", "messages": messages, **extra}, {}
    )
    return (sent[0] if sent else None), body, headers


# ── 상류 기한 · 오류 코드 ───────────────────────────────────────────────


def _upstream(answer: Callable[[socket.socket], None]) -> tuple[ProxyService, socket.socket]:
    listener = socket.create_server(("127.0.0.1", 0))

    def run() -> None:
        connection, _ = listener.accept()
        with connection:
            try:
                received = b""
                while b'"hi"' not in received:
                    received += connection.recv(65536)
                answer(connection)
            except OSError:
                pass

    threading.Thread(target=run, daemon=True).start()
    url = f"http://127.0.0.1:{listener.getsockname()[1]}/v1"
    return ProxyService(ProxyConfig(url, timeout_seconds=0.6)), listener


def _call(answer: Callable[[socket.socket], None]) -> tuple[Any, float]:
    service, listener = _upstream(answer)
    started = time.monotonic()
    with listener:
        try:
            result: Any = service.handle_chat_completions(
                {"model": "m", "messages": [{"role": "user", "content": "hi"}]}, {}
            )[0]
        except ProxyError as exc:
            result = exc.status
    return result, time.monotonic() - started


def _drip(head: bytes, piece: bytes) -> Callable[[socket.socket], None]:
    def answer(connection: socket.socket) -> None:
        connection.sendall(head)
        for _ in range(80):  # 끊지 않으면 8초
            connection.sendall(piece)
            time.sleep(0.1)

    return answer


@pytest.mark.parametrize(
    ("head", "piece", "status"),
    [
        (b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4000\r\n\r\n", b"x", 429),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", b"0", 504),
        (b"HTTP/1.1 200 OK\r\nX-A: ", b"a", 504),
        (b"", b"HTTP/1.1 100 Continue\r\n\r\n", 504),
        (b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", b" ", 504),
    ],
    ids=["error-body", "chunk-size", "header", "continue", "no-length"],
)
def test_a_dripping_upstream_is_cut_at_the_deadline(head: bytes, piece: bytes, status: int) -> None:
    result, seconds = _call(_drip(head, piece))
    assert result == status
    assert seconds < 5  # 기한 0.6초가 단계마다 — 고치기 전에는 상류가 멈출 때까지였다


@pytest.mark.parametrize(
    ("answer", "status"),
    [
        (b"hello world\r\n\r\n", 502),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", 502),
        (b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4000\r\n\r\n{", 429),
        (b'HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{"choices": []}', 200),
    ],
)
def test_a_broken_upstream_answer_keeps_a_useful_status(answer: bytes, status: int) -> None:
    assert _call(lambda connection: connection.sendall(answer))[0] == status


def test_an_upstream_that_never_reads_the_request_is_a_timeout() -> None:
    with socket.create_server(("127.0.0.1", 0)) as listener:  # 받지 않는다 — 버퍼가 차면 멈춘다
        url = f"http://127.0.0.1:{listener.getsockname()[1]}/v1"
        service = ProxyService(ProxyConfig(url, timeout_seconds=0.6))
        with pytest.raises(ProxyError) as caught:
            service._send_upstream("/chat/completions", {"x": "a" * 20_000_000}, {})
    assert caught.value.status == 504


def test_an_error_body_that_stalls_keeps_its_status() -> None:
    def answer(connection: socket.socket) -> None:
        connection.sendall(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4000\r\n\r\n{")
        time.sleep(2)

    assert _call(answer)[0] == 429


def test_a_loopback_upstream_never_goes_through_an_environment_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")  # 아무도 듣지 않는다
    body = b'HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{"choices": []}'
    assert _call(lambda connection: connection.sendall(body))[0] == 200


def test_only_loopback_names_skip_the_environment_proxy() -> None:
    here = ("127.0.0.1:1", "localhost", "[::1]", "0.0.0.0:80", "localhost.", "[::ffff:127.0.0.1]")
    assert all(_loopback_url(f"http://{host}/v1") for host in here)
    outside = ("https://api.example.test/v1", "http://127.0.0.1.example.test/", "http://10.0.0.1/")
    assert not any(map(_loopback_url, outside))


# ── 복원 ────────────────────────────────────────────────────────────────


def test_addresses_that_differ_only_in_digit_grouping_get_their_own_tokens() -> None:
    vault = Vault()
    first, second = "역삼로 1 23", "역삼로 12 3"
    tokens = [vault.token_for(value, "ADDRESS") for value in (first, second)]
    assert tokens[0] != tokens[1]
    assert [vault.restore(token) for token in tokens] == [first, second]
    # 이름 속 공백과, 숫자 사이 공백의 개수는 지금처럼 같은 값으로 본다.
    assert vault.token_for("김 철수", "PERSON") == vault.token_for("김철수", "PERSON")
    assert vault.token_for("역삼로  1  23", "ADDRESS") == tokens[0]


@pytest.mark.parametrize(
    "message",
    [
        {"tool_calls": [{"id": "c", "type": "custom", "custom": {"name": "q", "input": "@"}}]},
        {"content": "ok", "reasoning": "@"},
        {"content": "ok", "reasoning_details": [{"type": "x", "text": "@"}]},
        {"content": None, "audio": {"id": "a", "transcript": "@"}},
        {"content": [{"type": "text", "text": "@"}]},
    ],
)
def test_every_string_of_the_reply_is_restored(message: dict[str, Any]) -> None:
    def fill(value: str) -> Any:
        return json.loads(json.dumps({"role": "assistant", **message}).replace("@", value))

    asked = [{"role": "user", "content": f"번호 {PHONE}"}]
    _, body, headers = _ask(asked, fill("call <PHONE_1>"))
    assert body["choices"][0]["message"] == fill(f"call {PHONE}")
    assert "X-Garim-Degraded-Reasons" not in headers
    _, _, headers = _ask(asked, fill("call <PHONE_7>"))
    assert headers["X-Garim-Degraded-Reasons"] == "vault_restore_miss"


def test_a_reply_nested_too_deep_is_returned_and_reported() -> None:
    deep: Any = "<PHONE_1>"
    for _ in range(5_000):
        deep = [deep]
    message = {"role": "assistant", "content": "call <PHONE_1>", "x": deep}
    _, body, headers = _ask([{"role": "user", "content": f"번호 {PHONE}"}], message)
    assert body["choices"][0]["message"]["content"] == f"call {PHONE}"
    assert headers["X-Garim-Degraded-Reasons"] == "vault_restore_miss"


def test_a_custom_tool_input_that_is_json_stays_json() -> None:
    def call(text: str) -> dict[str, Any]:
        custom = {"name": "q", "input": text}
        return {
            "role": "assistant",
            "tool_calls": [{"id": "c", "type": "custom", "custom": custom}],
        }

    asked = [{"role": "user", "content": "전화 010-1234\n-5678"}]
    sent, body, _ = _ask(asked, call('{"to": "<PHONE_1>"}'))
    assert "<PHONE_1>" in sent["messages"][0]["content"]
    restored = body["choices"][0]["message"]["tool_calls"][0]["custom"]["input"]
    assert json.loads(restored) == {"to": "010-1234\n-5678"}


@pytest.mark.parametrize(
    "example",
    [
        '{"e":"\\u003cPHONE_1\\u003e"}',
        '{"e":"\\\\u003cPHONE_1\\\\u003e"}',
        "&lt;PHONE_1&gt;",
        "&amp;lt;PHONE_1&amp;gt;",
        "&#060;PHONE_1&#062;",
        "?q=%3CPHONE_1%3E",
        "＜PHONE_1＞",
    ],
)
def test_an_escaped_token_shape_in_the_input_is_not_reused(example: str) -> None:
    messages = [
        {"role": "user", "content": f"번호 {PHONE}"},
        {"role": "tool", "tool_call_id": "c1", "content": example},
    ]
    reply = {"role": "assistant", "content": "예시는 <PHONE_1>, 번호는 <PHONE_2>"}
    sent, body, _ = _ask(messages, reply)
    assert sent["messages"][0]["content"] == "번호 <PHONE_2>"
    assert body["choices"][0]["message"]["content"] == f"예시는 <PHONE_1>, 번호는 {PHONE}"


# ── SSE ─────────────────────────────────────────────────────────────────


def _deltas(message: dict[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for line in to_sse({"choices": [{"message": message}]}).splitlines():
        if line.startswith("data: {"):
            merged.update(json.loads(line[6:])["choices"][0]["delta"])
    return merged


def test_streaming_carries_every_field_of_the_reply() -> None:
    text = [{"type": "text", "text": "안녕"}, {"type": "text", "text": "하세요"}]
    assert _deltas({"role": "assistant", "content": text})["content"] == "안녕하세요"
    mixed = [{"type": "text", "text": "a"}, {"type": "image", "url": "u"}]
    message = {"role": "assistant", "content": mixed, "reasoning": "r", "audio": {"id": "a"}}
    assert _deltas(message) == message
    assert "refusal" not in _deltas({"role": "assistant", "content": "a", "refusal": None})


# ── 보내는 요청 ─────────────────────────────────────────────────────────


def test_masking_one_message_leaves_the_others_as_they_were() -> None:
    image = {"type": "image_url", "image_url": {"url": "https://example.test/a.png"}}
    first = {
        "role": "user",
        "content": [
            {"type": "text", "text": "그림 1(어제):"},
            image,
            {"type": "text", "text": "그림 2(오늘):", "cache_control": {"type": "ephemeral"}},
            image,
        ],
    }
    sent, _, _ = _ask([first, {"role": "user", "content": f"번호 {PHONE}"}])
    assert sent["messages"][0] == first
    assert sent["messages"][1]["content"] == "번호 <PHONE_1>"


@pytest.mark.parametrize(
    "value", [AWS_KEY, "id_" + _rrn("900101123456"), "hf_" + "aB3dE5gH7j" * 3 + "kLmN"]
)
@pytest.mark.parametrize("place", ["model", "service_tier", "tool_choice", "result", "call"])
def test_a_value_the_policy_blocks_is_not_exempt_as_a_name_or_id(place: str, value: str) -> None:
    messages: list[dict[str, Any]] = [{"role": "user", "content": "안녕"}]
    extra: dict[str, Any] = {}
    if place == "result":
        messages.append({"role": "tool", "tool_call_id": value, "content": "ok"})
    elif place == "call":
        call = {"id": value, "type": "function", "function": {"name": "f", "arguments": "{}"}}
        messages.append({"role": "assistant", "content": None, "tool_calls": [call]})
    elif place == "tool_choice":
        extra["tool_choice"] = {"type": "function", "function": {"name": value}}
    else:
        extra[place] = value
    sent, body, _ = _ask(messages, **extra)
    assert sent is None
    assert body["error"]["type"] == "garim_blocked"


def test_ordinary_names_and_ids_still_pass_untouched() -> None:
    ids = ["call_9XkQ2mZ", "toolu_01A09q90qw90lq917835lq9", "chatcmpl-tool-4111111111111111"]
    ids += ["hf_Meta-Llama-3-8B-Instruct", "rotate_secret:9f86d081884c7d659a2feaa0"]
    for name in ids:
        messages = [
            {"role": "user", "content": f"번호 {PHONE}"},
            {"role": "tool", "tool_call_id": name, "content": "ok"},
        ]
        sent, _, _ = _ask(messages, model="claude-sonnet-4-5-20250929")
        assert sent["model"] == "claude-sonnet-4-5-20250929"
        assert sent["messages"][1]["tool_call_id"] == name


# ── 밀리초 시각과 주민등록번호 ──────────────────────────────────────────


CHILD = _rrn("180128312345")  # 2027-01-29 의 밀리초 값이면서 체크섬이 맞는다


@pytest.mark.parametrize(
    "text",
    [
        '{"event":"click","ts":@}',
        '{"createdAt": "@"}',
        '{\\"updated_at\\":\\"@\\"}',
        "timestamp=@ level=info",
        "GET /p?startTimeMs=@",
        "발생 시각: @",
    ],
)
def test_a_millisecond_timestamp_is_not_a_resident_number(text: str) -> None:
    assert Inspector().check(text.replace("@", CHILD)).verdict == "allow"


@pytest.mark.parametrize(
    "text",
    [
        CHILD,
        f"아이 번호\n{CHILD[:6]}\n{CHILD[6:]}",
        " ".join(CHILD),
        "\u200b".join((CHILD[:4], CHILD[4:])),
        f"주민번호(주문자) {CHILD}",
        f"주민: {CHILD}",
        f'{{"child_rrn": "{CHILD}"}}',
        f'{{"contacts": "{CHILD}"}}',
        f"이름,주민등록번호,주소,보호자 성함,보호자 연락처,비고\n김가림,{CHILD},서울",
        f'{{"주민번호": "x", "ts": {CHILD}}}',
    ],
)
def test_a_resident_number_that_looks_like_a_timestamp_is_still_blocked(text: str) -> None:
    assert Inspector().check(text).verdict == "block"


def test_a_resident_number_split_over_parts_or_in_arguments_is_still_blocked() -> None:
    parts = [{"type": "text", "text": piece} for piece in (CHILD[:6], CHILD[6:])]
    assert _ask([{"role": "user", "content": parts}])[0] is None
    function = {"name": "f", "arguments": json.dumps({"child_rrn": CHILD})}
    call = {"id": "c1", "type": "function", "function": function}
    asked = [{"role": "user", "content": "q"}, {"role": "assistant", "tool_calls": [call]}]
    assert _ask(asked)[0] is None


@pytest.mark.parametrize(
    "text",
    [
        "주민번호 " + _rrn("180128312345"),
        "아이 " + _rrn("180128312345")[:6] + "-" + _rrn("180128312345")[6:],
        "고객 " + _rrn("900101123456"),
        "고객 " + _rrn("190301312345"),
    ],
    ids=["anchored", "hyphen", "other-year", "after-the-window"],
)
def test_resident_numbers_around_the_timestamp_rule_are_still_found(text: str) -> None:
    assert [item.code for item in detect_kr_pii(text)] == ["L-KR-01"]
