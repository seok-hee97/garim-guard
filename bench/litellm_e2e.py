"""LiteLLM 게이트웨이 전 구간 — 가드레일로 꽂은 가림이 실제 LiteLLM 과 맞물리는가.

`tests/test_guardrail.py` 는 가림 쪽 계약만 본다. LiteLLM 이 무엇을 넘겨주고, 돌려준 것을 어떻게
쓰는지는 LiteLLM 을 띄워야 보인다. 0.2.0 을 만들 때 이 시험으로 결함 하나(도구 결과 메시지가 있는
요청을 막음)와 설정에 따른 빈틈 하나(메시지 `name` 이 검사 없이 나감)를 찾았다.

    흉내 상류(이 프로세스) ◀── LiteLLM 프록시(자식 프로세스) ◀── 이 스크립트
                                   │ ▲
                                   ▼ │
                          가림 가드레일 서버(이 프로세스)

LiteLLM 은 가림의 의존성이 아니다. 따로 설치한 실행 파일을 준다.

    uv venv /tmp/litellm-venv
    uv pip install --python /tmp/litellm-venv/bin/python 'litellm[proxy]'
    python -m bench.litellm_e2e --litellm /tmp/litellm-venv/bin/litellm

흉내 상류는 받은 요청을 메모리에 적고, 토큰(`<PHONE_1>`)이 든 답을 돌려준다. 값은 전부 합성이고 기기
밖으로 나가는 요청은 없다(LiteLLM 의 비용표 내려받기도 끈다). 확인한 LiteLLM 버전은
`docs/OPERATIONS.md` 에 적는다.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import random
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from garim.guardrail import GuardrailConfig, build_guardrail_server
from garim.mask.vault import Vault

PHONE = "010-1234-5678"
EMAIL = "hong@example.test"
RRN = "900101-1234567"
ANSWER = "확인했습니다. 번호는 <PHONE_1>으로 저장하고 <EMAIL_1>로 보내겠습니다. 끝."
TOOL_ARGUMENTS = json.dumps({"to": "<PHONE_1>", "body": "확인했습니다"}, ensure_ascii=False)
TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "send_sms",
            "description": f"문자를 보낸다. 문의는 {EMAIL}",
            "parameters": {"type": "object", "properties": {"to": {"type": "string"}}},
        },
    }
]
# 스트리밍 무작위 시험의 조각 — 토큰 · 덜 온 토큰 · 조사 · 꺾쇠가 조각 경계에 걸리게 한다.
_PIECES = [
    *("<PHONE_1>", "<EMAIL_1>", "<PHONE_1>", "<EMAIL_1>", "<PHONE_2>", "< phone_1 >", "<email_1>"),
    *"이가을를은는과와으로의도만요서장님에고다 .,\n",
    *("으로", "로 ", "과장님", "은행", "이에요", "a < b", "x > y", "<", "<P", "번호는 ", "메일은 "),
    *("입니다. ", "확인했습니다. ", "<b>굵게</b>", "1 < 2 그리고 ", "끝"),
]


def seeded_answer(seed: int) -> tuple[str, list[str]]:
    """씨앗 하나에 답 하나와 그 조각들 — 상류와 시험이 같은 것을 만든다."""
    rng = random.Random(seed)
    text = "".join(rng.choice(_PIECES) for _ in range(rng.randint(8, 40)))
    chunks: list[str] = []
    start = 0
    while start < len(text):
        size = rng.choice((1, 1, 2, 3, 5, 8))
        chunks.append(text[start : start + size])
        start += size
    return text, chunks


def _last_user_text(messages: list[dict[str, Any]]) -> str:
    for message in reversed(messages):
        if message.get("role") == "user":
            content = message.get("content")
            if isinstance(content, str):
                return content
            if isinstance(content, list):
                return " ".join(p.get("text", "") for p in content if isinstance(p, dict))
    return ""


class _Upstream(BaseHTTPRequestHandler):
    """OpenAI 호환 흉내 상류 — Chat Completions(스트리밍 포함) · Responses(스트리밍 아님)와,
    받은 것만 보면 되는 경로들(임베딩 · 이미지 생성 · 음성 합성 · 검열)."""

    protocol_version = "HTTP/1.1"
    received: list[dict[str, Any]] = []

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass

    def _json(self, body: dict[str, Any]) -> None:
        encoded = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_POST(self) -> None:  # noqa: N802
        payload = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        self.received.append({"path": self.path, "body": payload})
        model = payload.get("model", "mock")
        if self.path.endswith("/embeddings"):
            inputs = payload.get("input")
            count = len(inputs) if isinstance(inputs, list) else 1
            rows = [
                {"object": "embedding", "index": n, "embedding": [0.0, 0.1]} for n in range(count)
            ]
            usage = {"prompt_tokens": 1, "total_tokens": 1}
            self._json({"object": "list", "model": model, "data": rows, "usage": usage})
            return
        if self.path.endswith("/images/generations"):
            self._json(
                {"created": int(time.time()), "data": [{"url": "https://example.test/a.png"}]}
            )
            return
        if self.path.endswith("/moderations"):
            result = {"flagged": False, "categories": {}, "category_scores": {}}
            self._json({"id": "modr-mock", "model": model, "results": [result]})
            return
        if self.path.endswith("/audio/speech"):
            self.send_response(200)
            self.send_header("Content-Type", "audio/mpeg")
            self.send_header("Content-Length", "4")
            self.end_headers()
            self.wfile.write(b"\x00\x00\x00\x00")
            return
        if self.path.endswith("/responses"):
            text = {"type": "output_text", "text": ANSWER, "annotations": []}
            message = {"type": "message", "id": "msg_mock", "status": "completed"}
            usage = {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}
            self._json(
                {
                    "id": "resp_mock",
                    "object": "response",
                    "created_at": int(time.time()),
                    "status": "completed",
                    "model": model,
                    "output": [{**message, "role": "assistant", "content": [text]}],
                    "usage": usage,
                }
            )
            return
        last = _last_user_text(payload.get("messages", []))
        wants_tool = bool(payload.get("tools")) and "문자" in last
        text, chunks = ANSWER, [ANSWER[i : i + 3] for i in range(0, len(ANSWER), 3)]
        seeded = re.search(r"\[seed=(\d+)\]", last)
        if seeded:
            text, chunks = seeded_answer(int(seeded.group(1)))
        call = {"id": "call_mock1", "type": "function"}
        if not payload.get("stream"):
            message: dict[str, Any] = {"role": "assistant", "content": None if wants_tool else text}
            if wants_tool:
                function = {"name": "send_sms", "arguments": TOOL_ARGUMENTS}
                message["tool_calls"] = [{**call, "function": function}]
            finish = "tool_calls" if wants_tool else "stop"
            self._json(
                {
                    "id": "chatcmpl-mock",
                    "object": "chat.completion",
                    "created": int(time.time()),
                    "model": model,
                    "choices": [{"index": 0, "message": message, "finish_reason": finish}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                }
            )
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

        def emit(delta: dict[str, Any], finish: str | None = None) -> None:
            chunk = {
                "id": "chatcmpl-mock",
                "object": "chat.completion.chunk",
                "created": int(time.time()),
                "model": model,
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
            }
            self.wfile.write(f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n".encode())
            self.wfile.flush()

        if wants_tool:
            opened = {**call, "index": 0, "function": {"name": "send_sms", "arguments": ""}}
            emit({"role": "assistant", "content": None, "tool_calls": [opened]})
            for start in range(0, len(TOOL_ARGUMENTS), 3):
                piece = {"index": 0, "function": {"arguments": TOOL_ARGUMENTS[start : start + 3]}}
                emit({"tool_calls": [piece]})
            emit({}, "tool_calls")
        else:
            emit({"role": "assistant", "content": ""})
            for piece_text in chunks:
                emit({"content": piece_text})
            emit({}, "stop")
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()


_CONFIG = """\
model_list:
  - model_name: mock
    litellm_params:
      model: openai/mock
      api_base: http://127.0.0.1:{upstream}/v1
      api_key: sk-mock

guardrails:
  - guardrail_name: garim
    litellm_params: &garim
      guardrail: generic_guardrail_api
      mode: [pre_call, post_call]
      api_base: http://127.0.0.1:{guardrail}
      api_key: os.environ/GARIM_GUARDRAIL_API_KEY
      default_on: false
      forward_messages_as_sent: true
      streaming_transform_mode: incremental_diff
  - guardrail_name: garim-defaults
    litellm_params:
      guardrail: generic_guardrail_api
      mode: [pre_call, post_call]
      api_base: http://127.0.0.1:{guardrail}
      api_key: os.environ/GARIM_GUARDRAIL_API_KEY
      default_on: false

litellm_settings:
  telemetry: false
"""


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


class _Gateway:
    def __init__(self, port: int, key: str) -> None:
        self._base = f"http://127.0.0.1:{port}"
        self._key = key
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def alive(self) -> bool:
        try:
            with self._opener.open(f"{self._base}/health/liveliness", timeout=2) as response:
                return bool(response.status == 200)
        except OSError:
            return False

    def post(
        self,
        path: str,
        body: dict[str, Any],
        headers: dict[str, str] | None = None,
        seen: dict[str, str] | None = None,
    ) -> tuple[int, str]:
        """`headers` 를 더해 보내고, `seen` 을 주면 응답 헤더를 거기에 담는다(이름은 소문자)."""
        request = urllib.request.Request(  # noqa: S310 - 루프백의 LiteLLM
            self._base + path,
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._key}",
                **(headers or {}),
            },
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=120) as response:
                if seen is not None:
                    seen.update({name.lower(): value for name, value in response.headers.items()})
                return int(response.status), response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return int(exc.code), exc.read().decode("utf-8")


def _stream(raw: str) -> tuple[str, str, list[Any]]:
    text, arguments, errors = "", "", []
    for line in raw.splitlines():
        if not line.startswith("data: ") or line == "data: [DONE]":
            continue
        event = json.loads(line[6:])
        if "error" in event:
            errors.append(event["error"])
            continue
        for choice in event.get("choices", []):
            delta = choice.get("delta") or {}
            text += delta.get("content") or ""
            for call in delta.get("tool_calls") or []:
                arguments += (call.get("function") or {}).get("arguments") or ""
    return text, arguments, errors


def run(gateway: _Gateway, seeds: int) -> list[tuple[str, bool, str]]:
    """시나리오마다 (이름, 기대대로인가, 본 것)."""
    received = _Upstream.received
    results: list[tuple[str, bool, str]] = []
    vault = Vault()
    vault.token_for(PHONE, "PHONE")
    vault.token_for(EMAIL, "EMAIL")
    restored_answer = vault.restore(ANSWER)
    # 전화번호만 보낸 요청의 답 — 그 호출이 모르는 `<EMAIL_1>` 은 되돌리지 않고 그대로 둔다.
    phone_only = Vault()
    phone_only.token_for(PHONE, "PHONE")
    phone_only_answer = phone_only.restore(ANSWER)

    def chat(messages: list[dict[str, Any]], guardrail: str = "garim", **extra: Any) -> Any:
        before = len(received)
        body = {"model": "mock", "messages": messages, "guardrails": [guardrail], **extra}
        status, raw = gateway.post("/v1/chat/completions", body)
        sent = received[-1]["body"] if len(received) > before else None
        return status, raw, sent

    def record(name: str, ok: bool, seen: Any) -> None:
        results.append((name, bool(ok), json.dumps(seen, ensure_ascii=False)[:300]))

    user = {"role": "user", "content": f"제 번호는 {PHONE} 이고 메일은 {EMAIL} 입니다."}

    status, raw, sent = chat([{"role": "system", "content": "상담 도우미입니다."}, user])
    saw = sent["messages"][-1]["content"] if sent else None
    got = json.loads(raw)["choices"][0]["message"]["content"] if status == 200 else raw
    record(
        "가려 보내고 되돌린다",
        saw == "제 번호는 <PHONE_1> 이고 메일은 <EMAIL_1> 입니다." and got == restored_answer,
        {"upstream": saw, "client": got},
    )

    status, raw, sent = chat([{"role": "user", "content": f"주민번호 {RRN} 확인해줘"}])
    record(
        "막으면 상류를 부르지 않는다",
        status == 400 and sent is None and RRN not in raw and "L-KR-01" in raw,
        {"status": status, "upstream_called": sent is not None, "body": raw[:160]},
    )

    parts = [{"type": "text", "text": "안녕하세요"}, {"type": "text", "text": f"번호는 {PHONE}"}]
    status, raw, sent = chat([{"role": "user", "content": parts}], tools=TOOLS)
    description = sent["tools"][0]["function"]["description"] if sent else None
    texts = [part["text"] for part in sent["messages"][0]["content"]] if sent else None
    record(
        "파트 배열과 도구 정의를 가린다",
        texts == ["안녕하세요", "번호는 <PHONE_1>"]
        and description == "문자를 보낸다. 문의는 <EMAIL_1>",
        {"texts": texts, "tool_description": description},
    )

    status, raw, sent = chat([{"role": "user", "content": f"{PHONE} 로 문자 보내줘"}], tools=TOOLS)
    calls = json.loads(raw)["choices"][0]["message"].get("tool_calls") if status == 200 else None
    arguments = json.loads(calls[0]["function"]["arguments"]) if calls else None
    record(
        "답의 도구 호출 인자를 되돌린다",
        arguments == {"to": PHONE, "body": "확인했습니다"},
        {"arguments": arguments},
    )

    call = {"id": "call_abc123", "type": "function"}
    function = {"name": "lookup", "arguments": json.dumps({"q": PHONE})}
    history = [
        {"role": "user", "content": "조회해줘"},
        {"role": "assistant", "content": None, "tool_calls": [{**call, "function": function}]},
        {"role": "tool", "tool_call_id": "call_abc123", "content": f"고객 메일 {EMAIL}"},
    ]
    status, raw, sent = chat(history)
    leaked = None if sent is None else [v for v in (PHONE, EMAIL) if v in json.dumps(sent)]
    record(
        "도구 호출 · 도구 결과가 든 대화를 막지 않고 가린다",
        status == 200 and leaked == [],
        {"status": status, "raw_values_upstream": leaked},
    )

    named = [{"role": "user", "name": f"tel{PHONE}", "content": "안녕하세요"}]
    status, raw, sent = chat(named)
    record(
        "메시지의 다른 필드에 값이 있으면 막는다(forward_messages_as_sent)",
        status == 400 and sent is None,
        {"status": status, "upstream_called": sent is not None},
    )
    status, raw, sent = chat(named, guardrail="garim-defaults")
    leaked = None if sent is None else PHONE in json.dumps(sent)
    record(
        "[알려진 빈틈] 그 설정이 없으면 name 이 검사 없이 나간다",
        status == 200 and leaked is True,
        {"status": status, "raw_value_upstream": leaked},
    )

    legacy = [
        {"role": "user", "content": "문자 보내줘"},
        {
            "role": "assistant",
            "content": None,
            "function_call": {"name": "send_sms", "arguments": json.dumps({"to": PHONE})},
        },
        {"role": "function", "name": "send_sms", "content": "보냈습니다"},
    ]
    status, raw, sent = chat(legacy)
    record(
        "옛 function_call 의 값은 게이트웨이가 옮겨 주지 않는다 — 가림이 찾아 막는다",
        status == 400 and sent is None and PHONE not in raw,
        {"status": status, "upstream_called": sent is not None, "body": raw[:160]},
    )

    doubled = {"name": "lookup", "arguments": '{"q": "a", "q": "b"}'}
    history = [
        {"role": "user", "content": "조회해줘"},
        {"role": "assistant", "content": None, "tool_calls": [{**call, "function": doubled}]},
        {"role": "tool", "tool_call_id": "call_abc123", "content": "없음"},
    ]
    status, raw, sent = chat(history)
    record(
        "검사할 수 없는 내용은 오류가 아니라 판정으로 막는다",
        status == 400 and sent is None and "request_uninspectable" in raw,
        {"status": status, "upstream_called": sent is not None, "body": raw[:200]},
    )

    # 호출 ID 는 클라이언트가 정할 수 있다 — 그래서 가림은 볼트를 ID 만으로 묶지 않는다.
    chosen = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
    echoed: dict[str, str] = {}
    body = {"model": "mock", "messages": [user], "guardrails": ["garim"]}
    status, raw = gateway.post(
        "/v1/chat/completions", body, headers={"x-litellm-call-id": chosen}, seen=echoed
    )
    got = json.loads(raw)["choices"][0]["message"]["content"] if status == 200 else raw
    record(
        "클라이언트가 정한 호출 ID 를 게이트웨이가 그대로 쓴다(그래도 되돌린다)",
        echoed.get("x-litellm-call-id") == chosen and got == restored_answer,
        {"sent": chosen, "echoed": echoed.get("x-litellm-call-id"), "client": got},
    )

    status, raw, sent = chat([user], stream=True)
    text, _, errors = _stream(raw)
    record(
        "스트리밍 답을 되돌린다(incremental_diff)",
        status == 200 and not errors and text == restored_answer,
        {"client": text, "errors": errors},
    )
    status, raw, sent = chat([user], guardrail="garim-defaults", stream=True)
    text, _, errors = _stream(raw)
    saw = sent["messages"][-1]["content"] if sent else ""
    record(
        "[알려진 한계] LiteLLM 기본 설정은 스트리밍 답의 토큰을 되돌리지 않는다",
        PHONE not in saw and text == ANSWER,
        {"upstream": saw, "client": text},
    )
    status, raw, sent = chat(
        [{"role": "user", "content": f"{PHONE} 로 문자 보내줘"}], tools=TOOLS, stream=True
    )
    _, arguments_text, errors = _stream(raw)
    record(
        "[알려진 한계] 스트리밍의 도구 호출 인자는 토큰 그대로다",
        arguments_text == TOOL_ARGUMENTS,
        {"arguments": arguments_text, "errors": errors},
    )

    before = len(received)
    request = {"model": "mock", "input": f"제 번호는 {PHONE} 입니다.", "guardrails": ["garim"]}
    status, raw = gateway.post("/v1/responses", request)
    output = json.loads(raw).get("output", []) if status == 200 else []
    texts = [part.get("text") for item in output for part in item.get("content", [])]
    saw = json.dumps(received[-1]["body"], ensure_ascii=False) if len(received) > before else ""
    record(
        "Responses API(스트리밍 아님)",
        "<PHONE_1>" in saw and PHONE not in saw and texts == [phone_only_answer],
        {"upstream": saw[:120], "client": texts},
    )

    before = len(received)
    request = {
        "model": "mock",
        "max_tokens": 64,
        "guardrails": ["garim"],
        "messages": [{"role": "user", "content": f"제 번호는 {PHONE} 입니다."}],
    }
    status, raw = gateway.post("/v1/messages", request)
    content = json.loads(raw).get("content", []) if status == 200 else []
    texts = [part.get("text") for part in content]
    saw = json.dumps(received[-1]["body"], ensure_ascii=False) if len(received) > before else ""
    record(
        "Anthropic Messages(스트리밍 아님)",
        "<PHONE_1>" in saw and PHONE not in saw and texts == [phone_only_answer],
        {"upstream": saw[:120], "client": texts},
    )

    # ── 독립 검토(2차)에서 나온 것 ─────────────────────────────────────────────────────────

    def route(path: str, body: dict[str, Any], guardrail: str = "garim") -> Any:
        """Chat Completions 밖의 경로 — (상태, 본문, 상류가 받은 것 전부 또는 None)."""
        before = len(received)
        status, raw = gateway.post(path, {"model": "mock", **body, "guardrails": [guardrail]})
        got = [item["body"] for item in received[before:]]
        return status, raw, json.dumps(got, ensure_ascii=False) if got else None

    def masked(sent: str | None) -> bool:
        return sent is not None and "<PHONE_1>" in sent and PHONE not in sent

    said = f"제 번호는 {PHONE} 입니다."
    status, raw, sent = route("/v1/completions", {"prompt": said})
    record(
        "텍스트 완성(/v1/completions) — 가려 보낸다",
        status == 200 and masked(sent),
        {"status": status, "upstream": (sent or "")[:120]},
    )
    status, raw, sent = route("/v1/embeddings", {"input": [said, "안녕하세요"]})
    record(
        "임베딩(/v1/embeddings) — 가려 보낸다",
        status == 200 and masked(sent),
        {"status": status, "upstream": (sent or "")[:120]},
    )
    # LiteLLM 1.115.0 은 이미지 생성에서 가린 글을 받고도 원문을 보낸다 — 그 경로는 호출 ID 도 주지
    # 않는다. 가림은 호출 ID 가 없으면 가려서 돌려주지 않고 막는다.
    status, raw, sent = route("/v1/images/generations", {"prompt": said})
    record(
        "이미지 생성 — 가릴 값이 있으면 막는다(호출 ID 가 오지 않는 경로)",
        status == 400 and sent is None and "no_call_id" in raw and PHONE not in raw,
        {"status": status, "upstream_called": sent is not None, "body": raw[:200]},
    )
    status, raw, sent = route("/v1/images/generations", {"prompt": "노을 지는 바다"})
    record(
        "이미지 생성 — 가릴 값이 없으면 지나간다",
        status == 200 and sent is not None,
        {"status": status, "upstream_called": sent is not None},
    )
    status, raw, sent = route("/v1/audio/speech", {"input": said, "voice": "alloy"})
    record(
        "음성 합성 — 가릴 값이 있으면 막는다(호출 ID 가 오지 않는 경로)",
        status == 400 and sent is None and "no_call_id" in raw,
        {"status": status, "upstream_called": sent is not None, "body": raw[:200]},
    )
    status, raw, sent = route("/v1/moderations", {"input": said})
    record(
        "[알려진 빈틈] 검열(/v1/moderations) 경로에서는 LiteLLM 이 가드레일을 부르지 않는다",
        status == 200 and sent is not None and PHONE in sent,
        {"status": status, "raw_value_upstream": sent is not None and PHONE in sent},
    )

    # 도구 왕복 — LiteLLM 이 주는 두 사본(`tool_calls` 와 메시지 행)이 조금 다르다.
    signed = {
        **call,
        "function": {"name": "lookup", "arguments": json.dumps({"q": PHONE})},
        "extra_content": {"google": {"thought_signature": "abcDEF123"}},
    }
    history = [
        {"role": "user", "content": "조회해줘"},
        {"role": "assistant", "content": None, "tool_calls": [signed]},
        {"role": "tool", "tool_call_id": "call_abc123", "content": f"고객 메일 {EMAIL}"},
    ]
    for label, guardrail in (("", "garim"), (", LiteLLM 기본 설정", "garim-defaults")):
        status, raw, sent = chat(history, guardrail=guardrail)
        leaked = None if sent is None else [v for v in (PHONE, EMAIL) if v in json.dumps(sent)]
        record(
            f"도구 호출에 다른 키(extra_content)가 있어도 막지 않고 가린다{label}",
            status == 200 and leaked == [],
            {"status": status, "raw_values_upstream": leaked, "body": raw[:120]},
        )
    tool_use = {"type": "tool_use", "id": "toolu_01", "name": "send_sms", "input": {"to": PHONE}}
    result = {"type": "tool_result", "tool_use_id": "toolu_01", "content": "보냈습니다"}
    anthropic = {
        "max_tokens": 64,
        "messages": [
            {"role": "user", "content": "홍길동에게 문자 보내줘"},
            {"role": "assistant", "content": [tool_use]},
            {"role": "user", "content": [result]},
        ],
        "tools": [{"name": "send_sms", "input_schema": {"type": "object"}}],
    }
    status, raw, sent = route("/v1/messages", anthropic)
    record(
        "Anthropic Messages 의 도구 왕복 — 막지 않고 가린다",
        status == 200 and masked(sent),
        {"status": status, "upstream": (sent or "")[:160], "body": raw[:120]},
    )
    items = [
        {"role": "user", "content": "홍길동에게 문자 보내줘"},
        {
            "type": "function_call",
            "call_id": "call_1",
            "name": "send_sms",
            "arguments": json.dumps({"to": PHONE}),
        },
        {"type": "function_call_output", "call_id": "call_1", "output": "보냈습니다"},
    ]
    status, raw, sent = route("/v1/responses", {"input": items})
    record(
        "Responses API 의 도구 왕복 — 게이트웨이가 인자를 옮겨 주지 않는다. 가릴 값이면 막는다",
        status == 400 and sent is None and PHONE not in raw,
        {"status": status, "upstream_called": sent is not None, "body": raw[:160]},
    )

    long_number = {"name": "lookup", "arguments": '{"n": ' + "9" * 5_000 + ', "q": "a"}'}
    history = [
        {"role": "user", "content": "조회해줘"},
        {"role": "assistant", "content": None, "tool_calls": [{**call, "function": long_number}]},
        {"role": "tool", "tool_call_id": "call_abc123", "content": "없음"},
    ]
    status, raw, sent = chat(history)
    record(
        "읽을 수 없는 수가 든 도구 호출 인자 — 오류가 아니라 판정으로 막는다",
        status == 400 and sent is None and "request_uninspectable" in raw,
        {"status": status, "upstream_called": sent is not None, "body": raw[:200]},
    )

    # ★ 독립 검토(3차) — 역할 이름은 게이트웨이가 받은 그대로 보낸다. 값이 있으면 막는다.
    status, raw, sent = chat([{"role": f"user {PHONE}", "content": "안녕하세요"}])
    record(
        "역할 이름에 값이 있으면 막는다(돌려줄 자리가 아니다)",
        status == 400 and sent is None and PHONE not in raw and "guardrail_unreturnable" in raw,
        {"status": status, "upstream_called": sent is not None, "body": raw[:200]},
    )

    # 글 파트도 도구 호출도 없으면 LiteLLM 1.115.0 은 가드레일을 부르지 않는다 — 가림은 보지
    # 못한다.
    image = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) + b"\x00"
    payload = base64.b64encode(image).decode("ascii")
    assert payload.endswith("=")  # 패딩을 떼어 볼 수 있는 길이여야 한다
    picture = {"type": "image_url", "image_url": {"url": "data:image/png;base64," + payload}}
    status, raw, sent = chat([{"role": "user", "content": [picture]}], tools=TOOLS)
    leaked = sent is not None and EMAIL in json.dumps(sent)
    record(
        "[알려진 빈틈] 글 파트도 도구 호출도 없는 요청 — LiteLLM 이 가드레일을 부르지 않는다",
        status == 200 and leaked,
        {"status": status, "tool_description_raw_upstream": leaked},
    )

    # 정규 꼴이 아닌 data URL — 프록시는 고쳐서 보내지만 여기서는 고친 첨부를 돌려줄 자리가 없다.
    ask = {"type": "text", "text": "이 그림 설명해 줘"}
    status, raw, sent = chat([{"role": "user", "content": [ask, picture]}])
    bare = {"type": "image_url", "image_url": {"url": picture["image_url"]["url"].rstrip("=")}}
    bare_status, bare_raw, bare_sent = chat([{"role": "user", "content": [ask, bare]}])
    record(
        "[알려진 한계] 정규 꼴이 아닌 data URL 이미지는 값이 없어도 막힌다(정규 꼴은 지나간다)",
        status == 200
        and sent is not None
        and bare_status == 400
        and bare_sent is None
        and "guardrail_unreturnable" in bare_raw,
        {"canonical": status, "padding_stripped": bare_status, "body": bare_raw[:200]},
    )

    # Chat Completions 밖의 경로에서는 메시지 행이 실제 요청과 다르다 — 가림이 맞춰 볼 수 없다.
    hidden = [
        {
            "role": "user",
            "content": [
                {"type": "input_image", "image_url": "https://example.test/a.png", "text": said}
            ],
        },
        {"type": "reasoning", "id": "rs_1", "summary": [{"type": "summary_text", "text": said}]},
    ]
    status, raw, sent = route("/v1/responses", {"input": hidden})
    record(
        "[알려진 빈틈] Responses API — 게이트웨이가 옮기지 않는 자리(추론 요약)의 값이 나간다",
        status == 200 and sent is not None and PHONE in sent,
        {"status": status, "raw_value_upstream": sent is not None and PHONE in sent},
    )

    mismatches: list[int] = []
    for seed in range(seeds):
        answer, _ = seeded_answer(seed)
        seeded = {"role": "user", "content": f"[seed={seed}] 번호 {PHONE} 메일 {EMAIL}"}
        status, raw, _ = chat([seeded], stream=True)
        text, _, errors = _stream(raw)
        if status != 200 or errors or text != vault.restore(answer):
            mismatches.append(seed)
    record(
        f"스트리밍 무작위 {seeds}건 — 조각으로 되돌린 글이 전문 복원과 같다",
        not mismatches,
        {"mismatched_seeds": mismatches[:10], "count": len(mismatches)},
    )
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--litellm", required=True, help="따로 설치한 litellm 실행 파일 경로")
    parser.add_argument("--seeds", type=int, default=100, help="스트리밍 무작위 시험 건수")
    parser.add_argument("--policy", help="가림 정책(기본 정책이 기본값)")
    args = parser.parse_args(argv)

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
    guardrail_key = secrets.token_hex(16)
    guardrail = build_guardrail_server(
        GuardrailConfig(api_key=guardrail_key, policy_path=args.policy), port=0
    )
    for server in (upstream, guardrail):
        threading.Thread(target=server.serve_forever, daemon=True).start()

    port = _free_port()
    master_key = "sk-" + secrets.token_hex(24)
    with tempfile.TemporaryDirectory() as directory:
        config = Path(directory) / "config.yaml"
        config.write_text(
            _CONFIG.format(
                upstream=upstream.server_address[1], guardrail=guardrail.server_address[1]
            ),
            encoding="utf-8",
        )
        log = (Path(directory) / "litellm.log").open("wb")
        environment = {
            **os.environ,
            "GARIM_GUARDRAIL_API_KEY": guardrail_key,
            "LITELLM_MASTER_KEY": master_key,
            "LITELLM_LOCAL_MODEL_COST_MAP": "True",  # 비용표를 내려받지 않는다
        }
        command = [
            args.litellm,
            "--config",
            str(config),
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ]
        process = subprocess.Popen(command, env=environment, stdout=log, stderr=log)  # noqa: S603
        try:
            gateway = _Gateway(port, master_key)
            deadline = time.monotonic() + 120
            while not gateway.alive():
                if process.poll() is not None or time.monotonic() > deadline:
                    log.flush()
                    tail = (Path(directory) / "litellm.log").read_text(errors="replace")[-2000:]
                    print(f"LiteLLM 이 뜨지 않았다:\n{tail}", file=sys.stderr)
                    return 2
                time.sleep(1)
            results = run(gateway, args.seeds)
        finally:
            process.terminate()
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
            log.close()
            upstream.shutdown()
            guardrail.shutdown()

    failed = 0
    for name, ok, seen in results:
        failed += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}\n       {seen}")
    print(f"\n{len(results) - failed}/{len(results)} 기대대로")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
