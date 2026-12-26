"""OpenAI 호환 로컬 프록시 — §1.1 세 번째 사용 방식.

앱 코드를 고치지 않고 `base_url` 만 바꿔 검사를 끼워 넣는다. §8.4-2 가 절삭 목록에서
이것을 뺀 이유는 편의가 아니라 **데이터 구조의 근거**다 — `CheckResult.masked_segments`
가 존재하는 이유가 OpenAI `messages` 배열이고, 프록시를 자르면 그 필드가 왜 있는지
설명할 수 없게 된다(§1.1).

## 못박은 것 넷

1. **차단은 상류로 보내지 않는다.** `verdict == "block"` 이면 요청 자체를 만들지 않고
   400 을 돌려준다. 검사기가 통과시키지 않은 것이 밖으로 나가는 경로를 두지 않는다.
2. **복원은 돌아오는 길에서만 한다.** 마스킹된 프롬프트를 보내고, 응답 본문을 같은
   볼트로 되돌려 앱에 준다(§3.3). 볼트는 요청 하나의 수명이다.
3. **스트리밍은 모아서 복원한 뒤 돌려준다(buffered SSE).** 조각난 응답을 조각째 복원하면
   `<PHONE_1>` 같은 토큰이 청크 경계에 걸려 깨진다. 그래서 상류에는 스트리밍 없이 요청하고,
   전문을 복원한 다음 OpenAI `chat.completion.chunk` 형식의 SSE 로 돌려준다. 앱은
   `stream=True` 그대로 동작하고, 대가는 첫 글자가 응답 전체만큼 늦게 오는 것이다.
   ★ 초판은 스트리밍을 거부했다. 채팅 앱 대부분이 `stream=True` 라 그대로면 앱이 깨지고,
   §1.1 이 경고한 대로 도구를 끄게 된다. 거부가 필요하면 `streaming="refuse"`.
4. **상류 주소는 설정으로만 받는다.** 코드에 박힌 기본 상류가 없다 — 사용자가 명시하지
   않으면 프록시가 뜨지 않는다. §1 의 "검사기 자체는 아무 데도 보내지 않는다" 를
   프록시에서도 깨지 않으려면 목적지가 항상 사용자의 선언이어야 한다.

⚠️ 프록시는 **상류로 보낸다** — 그것이 존재 이유다. §1 의 "외부 통신 0" 은 검사
경로에 대한 주장이고, `tools/no_external_calls.py` 가 그 경계를 검증한다.
"""

from __future__ import annotations

import base64
import contextlib
import functools
import hashlib
import http.client
import ipaddress
import json
import math
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from garim._version import __version__
from garim.api import Inspector
from garim.attachments import (
    MAX_DOCUMENTS_PER_REQUEST,
    UNREADABLE_REASONS,
    Extraction,
    document_kind,
    extract_document,
    pdf_candidate,
    text_views,
)
from garim.audit import AuditLog, Recorder, finding_counts
from garim.detect.l1 import L1Backend
from garim.detect.l2 import L2Backend
from garim.detect.rules import detect_kr_pii, detect_secrets
from garim.errors import GarimError
from garim.json_depth import within_depth
from garim.mask.vault import Vault
from garim.models import CheckResult, Origin, Segment, Verdict
from garim.policy.codes import CODE_NAMES
from garim.policy.engine import SEVERITY
from garim.policy.schema import BUILTIN_PROFILES, PolicyConfig, load_policy
from garim.tls import https_context

# OpenAI 역할 → §3.2.1 origin. `tool` 과 `function` 은 모델이 아니라 외부가 채운
# 내용이라 간접 인젝션 경로다(§2.5b) — `user` 로 접지 않는다.
ROLE_TO_ORIGIN: dict[str, Origin] = {
    "system": "system",
    "developer": "system",
    "user": "user",
    "assistant": "retrieved",
    "tool": "tool",
    "function": "tool",
}
MAX_BODY_BYTES = 8 * 1024 * 1024
# 상류 응답 본문 상한 — ★ 0.1.6 재검토: 상한 없이 통째로 읽어, 잘못된 상류 하나가 프록시 메모리를
# 끝없이 채울 수 있었다.
MAX_UPSTREAM_BYTES = 32 * 1024 * 1024
# 동시에 처리하는 연결 수 — ★ 0.1.6 재검토: 연결마다 스레드를 끝없이 띄웠다. 넘치면 503 이다.
MAX_CONNECTIONS = 64
# 요청 본문을 다 받을 때까지의 시간 — 소켓 읽기마다의 제한(60초)만 있어서, 바이트를 조금씩 흘리는
# 연결이 스레드를 한없이 붙잡았다.
BODY_DEADLINE_SECONDS = 60.0
# 요청 줄과 헤더를 다 받을 때까지의 시간(유지 연결에서 다음 요청을 기다리는 시간 포함). ★ 0.1.6 2차
# 재검토 — 헤더를 1바이트씩 흘리는 연결 64개가 연결 상한을 다 차지해 다른 요청을 모두 503 으로
# 막았다.
HEADER_DEADLINE_SECONDS = 30.0


class ProxyError(GarimError):
    """Carries the HTTP status the client should see."""

    def __init__(self, status: int, message: str, detail: Any = None) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.detail = detail
        self.headers: dict[str, str] = {}

    def body(self) -> dict[str, Any]:
        return {"error": {"message": self.message, "detail": self.detail}}


@dataclass(frozen=True, slots=True)
class ProxyConfig:
    upstream_base_url: str
    policy_path: str | None = None
    mode: str = "interactive"
    timeout_seconds: float = 60.0
    forward_authorization: bool = True
    l1_model_dir: str | None = None
    l1_model_file: str = "garim_l1.int8.onnx"
    streaming: str = "buffered"
    # 관찰 모드 — 판정을 기록만 하고 가리지도 막지도 않는다. 정책을 켜기 전에 실제 트래픽에서
    # 무엇이 걸리는지 재려는 것이고, 그동안에는 원문이 그대로 상류로 나간다.
    observe: bool = False

    def __post_init__(self) -> None:
        if not self.upstream_base_url.startswith(("http://", "https://")):
            raise ValueError("upstream_base_url must be an absolute http(s) URL")
        if self.streaming not in {"buffered", "refuse"}:
            raise ValueError("streaming must be 'buffered' or 'refuse'")
        if self.mode not in {"interactive", "thorough"}:
            raise ValueError("mode must be 'interactive' or 'thorough'")
        if not (math.isfinite(self.timeout_seconds) and self.timeout_seconds > 0):
            # ★ `-1` · `nan` 도 받고 떠서, 모든 요청이 상류 호출에서 실패했다.
            raise ValueError("timeout_seconds must be a positive number")


def _is_text_part(item: Any) -> bool:
    """`text` 문자열을 가진 파트는 타입 이름과 상관없이 텍스트로 본다.

    `type == "text"` 만 보면 `input_text` 처럼 이름만 다른 파트가 검사 없이 나간다.
    """
    return isinstance(item, dict) and isinstance(item.get("text"), str)


def _text_of(content: Any) -> str:
    """OpenAI 는 문자열과 파트 배열 둘 다 허용한다. 텍스트 파트만 검사 대상이다."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = [item["text"] for item in content if _is_text_part(item)]
        return "\n".join(part for part in parts if part)
    return ""


def _with_text(content: Any, replacement: str) -> Any:
    """마스킹 결과를 원래 모양으로 되돌려 넣는다.

    ★ **원문 유출이 있었다.** `_text_of` 는 텍스트 파트를 **전부** 합쳐 검사에 넘기는데,
      이 함수는 첫 파트만 교체하고 나머지를 **원문 그대로 남겼다.** 그래서 두 번째
      파트에 이메일이 있으면 마스킹본과 원본이 **함께** 상류로 나갔다.

          입력  [{"text": "안녕하세요"}, {"text": "메일은 hong@example.test 입니다"}]
          출력  [{"text": "안녕하세요\n메일은 <EMAIL_1> 입니다"},
                 {"text": "메일은 hong@example.test 입니다"}]   ← 원문

      §1 이 "외부로 아무것도 내보내지 않는다" 를 이 프로젝트의 **유일한 이유이자 가장
      중요한 성질** 이라고 선언했다. 프록시는 그 성질이 사용자 대신 상류를 부를 때도
      유지되는지를 책임지는 자리다.

    ## 합친 것을 다시 쪼개지 않는다

    검사에 넘긴 것은 `"\n"` 으로 합친 **한 덩어리**이고 마스킹도 그 위에서 일어났다.
    되돌릴 때 개행으로 다시 쪼개는 방법이 있지만, 스팬이 파트 경계를 넘으면 조각 수가
    안 맞고 그때 조용히 어긋난다. **첫 텍스트 파트에 전문을 넣고 나머지 텍스트 파트는
    지운다** — 뜻은 그대로이고 원문이 남을 자리가 없다.

    텍스트가 아닌 파트(이미지 등)는 순서대로 보존한다. 그 안의 문자열(파일 이름 · URL)은
    필드 검사(`_field_leaves`)가 이미 가렸다.
    """
    if isinstance(content, str):
        return replacement
    if not isinstance(content, list):
        # `tool_calls` 만 있는 assistant 메시지의 null, 또는 객체 — 본문 검사 대상이 아니었다.
        # 다른 메시지가 마스킹됐다는 이유로 모양을 "" 로 바꿀 이유가 없다. 객체 안의 문자열은
        # 필드 검사(`_field_leaves`)가 이미 가렸다.
        return content
    updated: list[Any] = []
    injected = False
    for item in content:
        if _is_text_part(item):
            if injected:
                # 이미 전문을 넣었다. 남겨 두면 그것이 곧 원문 유출이다.
                continue
            updated.append({**item, "text": replacement})
            injected = True
        else:
            updated.append(item)
    # 텍스트 파트가 없던 배열(이미지만 있는 메시지)은 검사한 글자도 없다 — 그대로 둔다.
    # ★ 초판은 `replacement`("")를 돌려줘서, 다른 메시지가 마스킹되면 이미지가 지워졌다.
    return updated if injected else content


def segments_from_messages(messages: list[dict[str, Any]]) -> list[Segment]:
    """`messages` 배열을 검사 단위로 옮긴다. 순서와 개수는 1:1 로 보존한다.

    JSON 으로 된 본문(도구 결과)도 원문 그대로 검사한다 — `\\uXXXX` 이스케이프는 정규화가 푼다
    (`garim/normalize/chain.py`). ★ 재검토: 본문을 파싱해 값 단위로 검사하던 판은 소수 표기 숫자를
    놓쳤고, 필드 검사의 크기 예산을 `tools` 와 나눠 써서 큰 에이전트 요청을 막았다.
    """
    if not isinstance(messages, list) or not messages:
        raise ProxyError(400, "messages must be a non-empty array")
    segments: list[Segment] = []
    for index, message in enumerate(messages):
        if not isinstance(message, dict):
            raise ProxyError(400, f"messages[{index}] is not an object")
        role = str(message.get("role", ""))
        origin = ROLE_TO_ORIGIN.get(role)
        if origin is None:
            # 모르는 역할을 `user` 로 접으면 신뢰 등급을 임의로 올리는 셈이다.
            # 역할 자리에 온 값은 싣지 않는다 — 이 문장은 앱의 예외와 로그로 간다.
            raise ProxyError(
                400,
                f"messages[{index}] has an unsupported role; use one of {sorted(ROLE_TO_ORIGIN)}",
            )
        segments.append(Segment(_text_of(message.get("content")), origin=origin))
    return segments


# 검사하지 않는 요청 최상위 키 — 값이 숫자 · 불리언 · 열거값 · 모델 이름뿐인 것만 둔다. 모르는
# 키는 검사한다(fail-closed): 새 필드가 생겨도 검사 없이 나가는 자리가 생기지 않는다.
_UNSCANNED_REQUEST_KEYS = frozenset(
    {
        "messages",  # 아래에서 메시지 단위로 따로 다룬다
        "model",
        "stream",
        "stream_options",
        "n",
        "temperature",
        "top_p",
        "max_tokens",
        "max_completion_tokens",
        "presence_penalty",
        "frequency_penalty",
        "logit_bias",
        "logprobs",
        "top_logprobs",
        "seed",
        "tool_choice",
        "parallel_tool_calls",
        "reasoning_effort",
        "service_tier",
        "store",
        "modalities",
    }
)
# 내용 파트의 이진 본문 — 이미지 · 오디오 · 문서 파싱은 범위 밖이다(§1.3). **이 자리에서만**,
# 그리고 값 전체가 base64 일 때만 건너뛴다. ★ 3차 검토: 어느 깊이에서든 `data:` 로 시작하는
# 문자열과 `file_data` 키를 건너뛰었더니 도구 인자 `{"note": "data:;base64, 주민번호 …"}` 가
# 그대로 나갔다.
#   ★ 전수 검토(2026-10-28) — 글자 집합만 봐서 공백 섞인 영숫자 평문(`card 4111 1111 …`)도
#   "base64" 였고, `data:text/plain;base64,…` 처럼 텍스트 파일도 이진으로 건너뛰었다. 이제 base64
#   로 풀어(줄바꿈 · URL-safe 허용) **텍스트로 읽히면** 푼 글을 검사하고, 가렸으면 다시 인코딩한다.
#   텍스트가 아니면 이진으로 건너뛴다. 짧은 값은 원문도 검사한다 — base64 글자만으로 된 평문
#   (`4111111111111111`)이 이진처럼 보일 수 있다. ★ 재검토: 파일 서명 목록으로 가르던 판은 `BM`
#   으로 시작하는 텍스트를 건너뛰었고, 서명이 목록에 없는 큰 첨부(HWP · 줄바꿈 base64)를 막았다.
_BINARY_PARTS = (("image_url", "url"), ("input_audio", "data"), ("file", "file_data"))
_SHORT_PAYLOAD = 256


def _data_url(value: str) -> tuple[str, str] | None:
    """base64 data URL 이면 (쉼표까지의 머리, 본문). 아니면 None.

    대소문자를 가리지 않는다 — `DATA:` · `;BASE64,` 도 data URL 이다(재검토). `; base64` 처럼
    매개변수 앞뒤 공백도 받는다.

    ★ 0.1.6 재검토 — 정규식(`data:[^,]*?(?:;[^,;]*)*?;\\s*base64,`)이 쉼표 없는 `;` 열에서 되짚기를
      거듭해, 24KB 요청 하나가 14초 동안 GIL 을 잡고 다른 요청까지 멈췄다. 첫 쉼표까지 잘라 본다.
    """
    if value[:5].lower() != "data:":
        return None
    comma = value.find(",")
    if comma < 0:
        return None
    # URL 파서(WHATWG)는 탭 · 줄바꿈을 먼저 지운다 — `;ba\tse64` 도 base64 다.
    parameters = value[5:comma].translate(_URL_DROPPED).split(";")
    if len(parameters) < 2 or parameters[-1].strip().lower() != "base64":
        return None
    return value[: comma + 1], value[comma + 1 :]


_URL_DROPPED = str.maketrans("", "", "\t\n\r")
# 앞뒤에서 걷는 글자 — C0 제어 문자 · 공백과 유니코드 공백(가장 큰 것이 U+3000).
_URL_EDGE = "".join(chr(code) for code in range(0x3001) if code < 0x21 or chr(code).isspace())
# 탭 · 줄바꿈이 낀 `data:` 스킴(`da\tta:`) — URL 파서는 그 글자를 먼저 지운다.
_DATA_SCHEME = re.compile(r"[\t\n\r]*+d[\t\n\r]*+a[\t\n\r]*+t[\t\n\r]*+a[\t\n\r]*+:", re.I)


def _url_trimmed(value: str) -> str:
    """앞뒤 공백과 C0 제어 문자를 걷은 값 — URL 파서(WHATWG)는 `\x01data:…` 도 data URL 로
    읽는다. 스킴에 낀 탭 · 줄바꿈(`da\tta:`)도 URL 파서는 지운다.

    ★ 0.1.6 6차 — 두 글자 집합을 번갈아 걷느라 고리마다 두 글자만 벗기고 문자열을 복사해,
      `\xa0\x01` 32만 쌍에 6.3초였다(4차 0.32초). 한 번에 걷는다.
    """
    trimmed = value.strip(_URL_EDGE)
    if trimmed[:5].lower() != "data:" and _DATA_SCHEME.match(trimmed):
        trimmed = trimmed.translate(_URL_DROPPED)
    return trimmed


_HEADER_JUNK = re.compile(r"[\s\x00-\x1f\x7f]+")
_HEADER_EDGE = _URL_EDGE + "\x7f"


def _canonical_header(prefix: str) -> str:
    """data URL 머리를 해석기마다 같게 읽히는 꼴로 — 소문자 `data:` · `;base64,`, 공백 · 제어
    문자 없이.

    ★ 0.1.6 5차 재검토 — 가림은 `;\u00a0base64` · `;\x0bBASE64` 를 base64 로 읽고 그대로 보냈는데,
      브라우저 · fetch 는 `;` 와 `base64` 사이에 공백(U+0020)만, urllib 은 `;base64` 만 받는다. 그런
      URL 을 본문 그대로 읽는 상류는 base64 글자로만 쓴 평문(카드 · 전화 · AWS 키)을 보았다.
    ★ 0.1.6 6차 — 매개변수 안의 공백까지 지워 `;filename="회의록 2024.txt"` 가 `"회의록2024.txt"` 로
      바뀌어 나갔다. 매개변수 끝과 `=` 둘레만 걷는다.
    """
    parameters = prefix[5:-1].split(";")[:-1]
    return "data:" + ";".join(_parameter(item) for item in parameters) + ";base64,"


def _parameter(item: str) -> str:
    name, equals, value = item.partition("=")
    name = _HEADER_JUNK.sub("", name)
    return name + equals + value.strip(_HEADER_EDGE) if equals else name


def _plain_data_url(value: str) -> tuple[str, bytes] | None:
    """base64 가 아닌 data URL(`data:text/plain,%EA%B3%A0…`)이면 (base64 data URL 로 바꾼 머리,
    퍼센트 인코딩을 푼 본문 바이트). 아니면 None.

    ★ 0.1.6 4차 — base64 data URL 만 풀어서, `encodeURIComponent` 로 적은 data URL 의 전자우편
      (`%40`) · 카드 번호(`%20`)를 검사하지 못하고 그대로 보냈다. urllib · fetch 는 본문을 푼다.
    """
    if value[:5].lower() != "data:" or _data_url(value) is not None:
        return None
    comma = value.find(",")
    if comma < 0:
        return None
    return value[:comma] + ";base64,", _percent_decoded(value[comma + 1 :])


def _percent_decoded(body: str) -> bytes:
    """퍼센트 인코딩을 푼 바이트. ★ 0.1.6 5차 재검토 — 짝 없는 서로게이트(JSON `\\ud800`)가 든
    본문은 `unquote_to_bytes` 가 UTF-8 로 인코딩하다 오류를 내서 요청이 500 이 되었다."""
    return urllib.parse.unquote_to_bytes(body.encode("utf-8", "surrogatepass"))


def _node_view(text: str) -> str:
    """Node 가 base64 로 읽는 글자 — 두 바이트 글자가 하나라도 있으면 글자마다 아래 바이트다.

    ★ 0.1.6 4차 — Node 는 `U+202F` 를 `/`(0x2F), `U+0141` 을 `A`(0x41)로 읽는다. 가림은 앞의 것을
      공백으로 지우고 뒤의 것을 base64 밖 글자로 버려, Node 상류가 푼 원문(전화 · 키)을 보지 못했다.
    """
    if max(text, default="\x00") <= "\xff":
        return text
    # JS 문자열의 코드 단위(UTF-16)마다다. ★ 0.1.6 5차 재검토 — 코드 포인트마다 아래 바이트를
    # 써서, 보조 평면 글자(서로게이트 둘)의 높은 서로게이트가 내는 글자 하나를 놓쳤다(한 글자 밀려
    # 풀었다).
    return text.encode("utf-16-le", "surrogatepass")[0::2].decode("latin-1")


@dataclass(slots=True)
class _EncodedText:
    """base64 로 감싼 텍스트 첨부 — 검사하는 동안 푼 글이 문자열 자리를 대신한다."""

    original: str
    prefix: str
    text: str
    encoding: str
    urlsafe: bool
    changed: bool = False

    def render(self) -> str:
        if not self.changed:
            return self.original
        # 깨진 바이트를 U+FFFD 로 읽은 글 — CP949 는 U+FFFD 가 없어 `?` 가 된다.
        raw = self.text.encode(self.encoding, errors="replace")
        body = base64.urlsafe_b64encode(raw) if self.urlsafe else base64.b64encode(raw)
        return self.prefix + body.decode("ascii")


_BASE64_ALPHABET = re.compile(r"[^A-Za-z0-9+/=_-]")
# CPython 이 읽는 글자(`=` 포함) 밖 — 버린다. URL-safe 해석은 먼저 `-` · `_` 를 `+` · `/` 로 바꾼다.
_NOT_BASE64 = re.compile(r"[^A-Za-z0-9+/=]")
_URLSAFE_TO_STANDARD = str.maketrans("-_", "+/")
_B64 = "[A-Za-z0-9+/]"
# CPython 3.13 이하 — 네 글자 묶음을 채우는 패딩에서 멈춘다. 묶음의 1 · 2번째 자리 `=` 와
# 3번째 자리의 `=` 하나(뒤에 글자가 오면)는 건너뛴다. 다 채운 묶음은 C 에서 한 번에 지나간다(선형).
_LEGACY_QUADS = re.compile(f"(?>(?:=*+{_B64}=*+{_B64}=?{_B64}{_B64})*)")
_LEGACY_STOP = re.compile(f"=*+({_B64})=*+({_B64})(?:==|=?({_B64})=)")


def _base64_like(value: str) -> bool:
    """맨 base64 자리의 값이 base64 처럼 보이는가 — 공백이 없고 거의 다 base64 글자."""
    compact = re.sub(r"\s+", "", value)
    return " " not in value.strip() and len(_BASE64_ALPHABET.sub("", compact)) >= 0.95 * max(
        len(compact), 1
    )


def _b64(data: str) -> bytes | None:
    """`=` 없는 base64 글자열(길이 % 4 가 1 이 아닌 것)을 푼다."""
    if len(data) % 4 == 1:
        return None
    return base64.b64decode(data + "=" * (-len(data) % 4))


def _node_b64decode(compact: str) -> bytes | None:
    """Node `Buffer.from(…, "base64")` 처럼 푼다 — base64 글자가 아닌 것은 버리고, `-` · `_` 는
    URL-safe 글자로 읽고, 첫 패딩(`=`)에서 멈춘다.

    ★ 재검토 — 패딩을 지우고 이어 풀던 판은 조각을 이어 붙인 base64(`b64(c1)+b64(c2)`)에서 해석기가
    보는 c1 을 놓쳤다.
    """
    filtered = _BASE64_ALPHABET.sub("", _node_view(compact)).translate(_URLSAFE_TO_STANDARD)
    body = filtered.split("=", 1)[0]
    return _b64(body[:-1] if len(body) % 4 == 1 else body)


def _python_b64decode(
    compact: str, *, urlsafe: bool, legacy: bool, padded: bool = True
) -> bytes | None:
    """CPython 의 `b64decode`(`urlsafe=False`) · `urlsafe_b64decode`(`urlsafe=True`)가 푸는 바이트.
    풀지 못하면(오류) None.

    - `legacy` — 3.13 이하: 네 글자 묶음을 채우는 패딩에서 멈추고 그 앞의 `=` 는 건너뛴다.
    - 아니면 3.14 이후: `=` 를 다 건너뛰고, 남은 글자가 묶음을 채우지 못하면 끝의 `=` 로 채워야
      한다. 3.15 의 `urlsafe_b64decode` 는 끝의 `=` 도 요구하지 않는다(`padded=False`).

    ASCII 가 아닌 글자가 있으면 CPython 은 풀지 않는다. ★ 0.1.6 3차 재검토 — 3.14 를 "`=` 마다
    새로 푼다" 로 잘못 흉내 내서, `T[:2] + "==" + T[2:]` 을 3.14 상류는 원문으로 풀고 가림은
    탐지하지 못했다. 3.11~3.15 실제 해석기와 무작위 9,000개를 맞춰 보았다.
    """
    if not compact.isascii():
        return None
    kept = _NOT_BASE64.sub("", compact.translate(_URLSAFE_TO_STANDARD) if urlsafe else compact)
    if legacy:
        quads = _LEGACY_QUADS.match(kept)
        position = quads.end() if quads is not None else 0
        body = kept[:position].replace("=", "")
        stop = _LEGACY_STOP.match(kept, position)
        if stop is not None:
            return _b64(body + "".join(group for group in stop.groups() if group))
        if kept[position:].strip("="):
            return None  # 덜 찬 묶음이 패딩 없이 끝났다
        return _b64(body)
    body = kept.replace("=", "")
    missing = -len(body) % 4
    if len(body) % 4 == 1:
        return None
    if missing and padded and len(kept) - len(kept.rstrip("=")) < missing:
        return None
    return _b64(body)


def _strict_b64decode(compact: str, urlsafe: bool) -> bytes | None:
    """정규 base64(줄바꿈 · 빠진 패딩 · URL-safe 글자만 허용)면 푼 바이트."""
    try:
        return base64.b64decode(
            compact + "=" * (-len(compact) % 4),
            altchars=b"-_" if urlsafe else None,
            validate=True,
        )
    except ValueError:
        return None


def _base64_readings(compact: str) -> list[bytes]:
    """해석기마다 풀어 내는 바이트 — 정규 해석, CPython 3.13 이하 · 3.14 · 3.15 의 `b64decode` ·
    `urlsafe_b64decode`, Node.

    빈 결과와 중복은 뺀다. 정규 base64 는 어느 해석기로 풀어도 같아 하나만 남는다. 가림이 도는
    파이썬의 `base64` 를 부르지 않고 흉내 낸다 — 상류는 다른 버전일 수 있다.

    ★ 0.1.6 재검토 — 가림은 Node 처럼 첫 `=` 에서 멈추고 `-` 를 URL-safe 글자로 읽었는데, CPython 의
      기본 `b64decode` 는 네 글자 묶음 앞의 `=` 를 건너뛰고 `-` · `_` 를 버린다. `"QUJD=" +
      b64(원문)` · `"=" + b64(원문)` · `"QUJD-" + b64(원문)` 은 가림에게 `ABC` · 빈 값 · 이진이었고
      Python 상류에게는 원문이었다 — 기본 정책에서 allow 로 나갔다.
    """
    urlsafe = "-" in compact or "_" in compact
    candidates = [
        _strict_b64decode(compact, urlsafe),
        _python_b64decode(compact, urlsafe=False, legacy=True),
        _python_b64decode(compact, urlsafe=False, legacy=False),
        _python_b64decode(compact, urlsafe=True, legacy=True),
        _python_b64decode(compact, urlsafe=True, legacy=False),
        _python_b64decode(compact, urlsafe=True, legacy=False, padded=False),
        _node_b64decode(compact),
    ]
    readings: list[bytes] = []
    for raw in candidates:
        if raw and raw not in readings:
            readings.append(raw)
    return readings


def _document(raw: bytes, budget: list[int] | None) -> Extraction | None:
    """문서면 꺼낸 글(또는 읽지 못한 사유). `budget` 은 요청 하나의 남은 [글자 수, 문서 수] 다."""
    if budget is None:
        return extract_document(raw)
    if budget[1] <= 0:
        # ★ 0.1.6 2차 재검토 — 문서 16개를 다 쓴 뒤의 머리 없는 PDF 를 문서로 세지 않아 그대로
        #   나갔다(`document_kind` 가 후보를 보지 않았다).
        kind = document_kind(raw)
        return Extraction(kind, None, "too_many") if kind is not None else None
    document = extract_document(raw, max_chars=max(budget[0], 0) + 1)
    if document is not None:
        budget[1] -= 1
        if document.text is not None:
            budget[0] -= len(document.text)
    elif pdf_candidate(raw):
        budget[1] -= 1  # PDF 인지 확인하느라 자식 프로세스를 띄웠다
    return document


def _other_readings(readings: list[bytes], budget: list[int] | None) -> list[Extraction]:
    """보내는 값을 다른 해석기가 다르게 풀 때, 그 해석에서 꺼낸 글 — 가릴 수 없으므로 탐지에만 쓴다.

    문서 첨부와 같은 길이다 — 가려야 할 값이 나오면 `attachments.unmaskable` 을, 읽지 못한 문서면
    `attachments.unreadable` 을 따른다. 글도 문서도 아닌 해석(이진)은 버린다.
    """
    found: list[Extraction] = []
    for raw in readings:
        document = _document(raw, budget)
        if document is not None:
            found.append(document)
            continue
        decoded, views = text_views(raw)
        for text in [decoded[0], *views] if decoded is not None else views:
            found.append(Extraction("base64", text))
    return found


_Kind = str | _EncodedText | Extraction
_SEPARATED = re.compile(r"[\s.,]")
# 맨 base64 자리에 흔히 오는 그림 · 소리 · 영상 · 문서 · 압축 · 이진 형식의 서명.
_MEDIA_SIGNATURES = (
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"RIFF",
    b"FORM",
    b"ID3",
    b"OggS",
    b"fLaC",
    b"\x1aE\xdf\xa3",
    b"II*\x00",
    b"MM\x00*",
    b"caff",
    b"%PDF-",
    b"PK\x03\x04",
    b"#!AMR",
    # ★ 0.1.6 7차 — 서명 목록 밖의 이진(아래)을 URL-safe · 패딩 없는 base64 로 보내면 쓰인 그대로
    #   검사해 글자 상한(`input_truncated`)에 걸려 막혔다(5차본은 보냈다).
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",  # OLE(HWP · DOC · XLS · PPT · MSG)
    b"\x1f\x8b\x08",  # gzip
    b"7z\xbc\xaf\x27\x1c",
    b"BZh",
    b"\xfd7zXZ\x00",
    b"\x28\xb5\x2f\xfd",  # zstd
    b"8BPS",  # Photoshop
    b"\x00\x00\x01\x00",  # ICO
    b"icns",
    b"\x00asm",
)


def _known_media(data: bytes) -> bool:
    """그림 · 소리 · 영상 · 문서 · 압축 · 이진 형식의 서명으로 시작하는가(MP3 프레임 · MP4 `ftyp` ·
    머리의 크기가 맞는 BMP 포함).

    서명만 본다 — 서명을 앞에 붙여 짜 맞춘 base64 글은 놓친다(README 알려진 한계, DESIGN §7.7 F3).
    """
    return (
        data.startswith(_MEDIA_SIGNATURES)
        or data[4:8] == b"ftyp"
        or (len(data) > 1 and data[0] == 0xFF and data[1] & 0xE0 == 0xE0)
        or (data[:2] == b"BM" and int.from_bytes(data[2:6], "little") == len(data))
    )


def _classify_payload(
    value: str, *, require_data_url: bool, budget: list[int] | None = None
) -> tuple[_Kind, list[Extraction], str | None]:
    """(분류, 탐지에만 쓸 다른 해석의 글, 대신 보낼 값). 분류는 `"plain"`(문자열로 검사) ·
    `"binary"`(글을 꺼내지 못한 이진) · `_EncodedText`(푼 글을 검사해 가린다) ·
    `Extraction`(문서에서 꺼낸 글 — 탐지에만 쓴다).

    문서를 텍스트보다 먼저 본다 — ASCII 로만 된 PDF 를 텍스트로 보고 다시 인코딩하면 파일이 깨진다.
    `budget` 은 요청 하나에서 문서로부터 꺼낼 남은 [글자 수, 문서 수] 다.

    ★ 0.1.6 2차 재검토 — 해석기마다 다르게 푸는 base64 를 그대로 보내고 다른 해석을 탐지로 쫓았는데,
      해석기는 버전마다 바뀐다(CPython 3.14 는 `=` 를 건너뛰고 이어 푼다). 이제 정규 base64 가
      아니면 가림이 검사한 바이트를 정규 base64 로 다시 인코딩해 보낸다 — 상류가 무엇으로 풀든
      가림이 본 그대로다. URL-safe 글자 · 빠진 패딩 · 퍼센트 인코딩도 표준으로 고친다. 평문으로
      검사하는 맨 자리 값만 그대로 보내므로 그때만 다른 해석을 탐지한다.
    """
    trimmed = _url_trimmed(value)
    match = _data_url(trimmed)
    # 스킴의 탭 · 줄바꿈을 지웠으면 지운 꼴로 보낸다(6차).
    rewritten = trimmed[:5].lower() == "data:" and value.strip(_URL_EDGE)[:5].lower() != "data:"
    plain = _plain_data_url(trimmed)
    if plain is not None:
        # 퍼센트 인코딩한 본문 — base64 data URL 로 바꿔 보낸다(가림이 검사한 바이트 그대로).
        match = (plain[0], base64.b64encode(plain[1]).decode("ascii"))
        rewritten = True
    if match is not None:
        prefix, body = match
        if "%" in body:
            # ★ 0.1.6 3차 재검토 — 브라우저 · fetch 는 data URL 본문의 퍼센트 인코딩(`%3D`)을 먼저
            #   푼다. 가림은 `%` 를 base64 밖 글자로 버리고 남은 글자를 풀어, 원문을 깨뜨려 보냈다.
            body = _percent_decoded(body).decode("latin-1")
            rewritten = True
        if _canonical_header(prefix) != prefix:
            prefix, rewritten = _canonical_header(prefix), True
    elif require_data_url:
        return "plain", [], None  # `image_url.url` 의 http(s) 주소
    else:
        prefix, body = "", value
    # ASCII 공백만 지운다 — 해석기가 건너뛰는 것이다. ★ 0.1.6 4차: `\s` 로 U+202F 까지 지워서, Node
    # 가 `/` 로 읽는 그 글자를 빼고 푼 바이트를 "정규 base64" 로 보아 원본을 그대로 보냈다.
    compact = re.sub(r"[\t\n\f\r ]+", "", body)
    if match is None and (len(compact) <= _SHORT_PAYLOAD or not _base64_like(body)):
        # 맨 base64 자리(`file_data` 등)의 짧은 값 · 평문은 문자열로 검사하고 그대로 보낸다 — 풀어서
        # 그 자리를 바꾸면 평문(`hong@example.test`)이 검사되지 않는다. 상류가 이 값을 base64 로 풀
        # 수도 있으므로 해석마다 탐지한다. ★ 재검토: 공백을 지우면 글자 · 숫자 · `-` 만 남는 영어
        # 문장이 URL-safe base64 로 풀려 이진이 되고 전화번호가 그대로 나갔다. ★ 0.1.6 3차 재검토:
        # 정규 base64 로 풀리는 짧은 값을 풀어 다시 인코딩해서, `ghp_…` · `sk-proj-…` 가 `ghp/…` ·
        # `sk+proj…` 로 바뀌어 검사되지 않고 나갔고, CP949 "글" 로 풀리는 카드 번호(16자리 중
        # 1.9%)는 원문을 검사하지 않았다.
        return "plain", _other_readings(_base64_readings(compact), budget), None
    urlsafe = "-" in compact or "_" in compact
    strict = _strict_b64decode(compact, urlsafe)
    others: list[Extraction] = []
    if strict is not None:
        raw = strict
    else:
        # ★ 최종 검토 — 문자 하나를 끼운 data URL 을 평문으로 봐서 관대한 해석기가 푸는 원본이
        #   첨부로 세지지 않았다. 해석 하나(정규 → CPython → Node 순)를 골라 검사하고 그것을 보낸다.
        readings = _base64_readings(compact)
        raw = readings[0] if readings else b""
    # 어느 해석기로 풀어도 같은 바이트인 값(표준 글자 · 맞는 패딩, 줄바꿈은 상관없다)만 그대로 둔다.
    canonical = (
        None
        if strict is not None and not urlsafe and len(compact) % 4 == 0 and not rewritten
        else prefix + base64.b64encode(raw).decode("ascii")
    )
    if (
        match is None
        and canonical is not None
        and (_SEPARATED.search(value) or not _known_media(raw))
    ):
        # 다시 쓰는 긴 맨 값은 평문(`.` 이 든 JWT, 줄마다 `ghp_…` 토큰)일 수도 있다 — 쓰인 그대로를
        # 탐지에만 쓴다. ★ 0.1.6 4차: URL-safe 로 풀리는 토큰 목록은 정규 해석이 있어 이 검사를
        # 건너뛰었고, `ghp/…` 로 바뀌어 검사 없이 나갔다. ★ 5차 재검토: 패딩을 뺀 URL-safe 오디오 ·
        # 그림까지 보아서, 큰 값은 글자 상한(`input_truncated`)에 걸리고 무작위 글자 속 `hf_…` 가
        # 토큰으로 잡혀 막혔다. ★ 6차: 그래서 나눔 글자(공백 · `.` · `,`)가 있을 때만 보았더니
        # `/` 로 이은 전화 목록이 `010+1000+5000/…` 로 거의 그대로 다시 써져 나갔다. 이제 그림 ·
        # 소리 · 문서 서명으로 시작하는 값만 건너뛴다.
        others.append(Extraction("base64", value))
    if match is not None:
        # 머리(MIME 형식 · 매개변수 `;name=hong@example.test`)도 상류로 간다 — 탐지에만 쓴다(5차
        # 재검토). ★ 7차: `type/subtype` 모양이면 건너뛰어서 `data:tel/010-1234-5678;base64,` 가
        # 나갔다. 머리는 짧다 — 늘 검사한다.
        others.append(Extraction("data_url", prefix))
    if not raw:
        return "plain", others, canonical
    document = _document(raw, budget)
    if document is not None:
        return document, others, canonical
    # 탐지에만 쓸 다른 보기 — UTF-16 으로 읽은 바이트 속의 ASCII 덩어리, 가림이 모르는 인코딩의
    # 글(Shift_JIS · CP1251)의 ASCII 부분(`text_views`).
    decoded, views = text_views(raw)
    others.extend(Extraction("text", view) for view in views)
    if decoded is not None:
        # ★ 최종 검토 — 읽지 못한 PDF 의 바이트가 텍스트로 읽히면 그 텍스트를 대신 검사했는데,
        #   `[docs]` 없이 받은 ASCII85 · Flate PDF 는 순수 ASCII 라 "검사함 → 허용" 으로 나갔다.
        #   그래서 문서를 먼저 본다(`_document` 가 PDF 를 언급할 뿐인 텍스트는 문서로 보지 않는다).
        encoded = _EncodedText(canonical or value, prefix, decoded[0], decoded[1], False)
        return encoded, others, None
    return "binary", others, canonical


# 메시지의 프로토콜 키 — 이 키 이름은 검사하지 않는다.
_HANDLED_MESSAGE_KEYS = frozenset(
    {"role", "content", "tool_calls", "function_call", "tool_call_id"}
)
# 대화를 잇는 ID 는 이 모양의 문자열일 때만 건너뛴다 — dict · 긴 문자열이면 검사한다(전수 검토).
# ★ 재검토 — `\w` 가 유니코드라 `홍길동` · `010-1234-5678` 도 ID 모양이었다. ASCII 로 묶고,
# 숫자 · 구분자로만 된 값(번호)은 ID 가 아니다.
_PROTOCOL_ID = re.compile(r"(?=.*[A-Za-z_])[A-Za-z0-9_\-:.]{1,128}", re.ASCII)
_SETTING_NAME = re.compile(r"(?=.*[A-Za-z_])[A-Za-z0-9_\-:./]{1,128}", re.ASCII)
_STREAM_OPTIONS = frozenset({"include_usage", "include_obfuscation"})


# 이름 · ID 모양이어도 검사에서 빼지 않는 값 — 내장 정책이 막는 것뿐이다. 가리는 것(전화 · 카드)까지
# 보면 무작위 ID 가 우연히 걸려 상류가 받지 않는 `<CARD_1>` 이 된다.
# 외국인등록번호는 한글 앵커가 있어야 잡으므로 ASCII 뿐인 이 자리에서는 볼 수 없다.
_NEVER_EXEMPT = frozenset({"L-KR-01", "L-SEC-01", "L-SEC-02", "L-SEC-03", "L-SEC-04"})
# 밀리초 시각으로 만든 ID(`call_1801…`, 2023-11 ~ 2030-03) — 날짜와 체크섬이 우연히 맞으면
# 주민등록번호로 읽히고, ID 는 대화에 남아 그 대화가 계속 막힌다.
_EPOCH_MS = re.compile(r"1[78]\d{11}")
_REAL_DEVELOPER_TOKEN = re.compile(r"glpat-|hf_[A-Za-z0-9]{30}")


def _exempt(shape: re.Pattern[str], value: str) -> bool:
    """검사하지 않아도 되는 설정 이름 · 대화 ID 인가.

    ★ 독립 검토(2026-12-25) — 모양만 봐서, `model` 칸에 잘못 붙여 넣은 API 키나 `tool_call_id` 의
      주민등록번호가 원문으로 나갔다.
    """
    if shape.fullmatch(value) is None:
        return False
    for item in [*detect_kr_pii(value), *detect_secrets(value)]:
        if item.code not in _NEVER_EXEMPT or item.confidence < 0.5:
            continue
        # ★ 재검토(같은 날) — `rotate_secret:<hex>` 같은 도구 호출 ID 와 `hf_Meta-Llama-3-…` 같은
        #   모델 이름이 막혔다. 이름 자리에서는 형식이 분명한 키만 본다.
        if item.rule == "secret_assignment":
            continue
        if item.code == "L-KR-01" and _EPOCH_MS.fullmatch(value[slice(*item.span)]):
            continue
        if item.rule == "developer_token" and _REAL_DEVELOPER_TOKEN.search(value) is None:
            continue
        return False
    return True


def _expected_setting(key: str, value: Any) -> bool:
    """검사하지 않는 최상위 설정 키가 정말 설정 모양인가. 아니면 문자열 리프를 검사한다."""
    if value is None or isinstance(value, bool | int | float):
        return True
    if isinstance(value, str):
        return _exempt(_SETTING_NAME, value)
    if key == "stream_options" and isinstance(value, dict):
        return all(
            name in _STREAM_OPTIONS and isinstance(item, bool) for name, item in value.items()
        )
    if key == "logit_bias" and isinstance(value, dict):
        return all(
            str(name).isdigit() and isinstance(item, int | float) for name, item in value.items()
        )
    if key == "modalities" and isinstance(value, list):
        return all(isinstance(item, str) and _exempt(_SETTING_NAME, item) for item in value)
    if key == "tool_choice" and isinstance(value, dict):

        def names(node: Any) -> bool:
            if isinstance(node, dict):
                return all(_exempt(_SETTING_NAME, str(k)) and names(v) for k, v in node.items())
            if isinstance(node, list):
                return all(names(item) for item in node)
            return not isinstance(node, str) or _exempt(_SETTING_NAME, node)

        return names(value)
    return False


# 필드 값을 한 세그먼트로 이을 때의 경계. 규칙이 잡는 문자 집합 밖이라 스팬이 넘지 않는다.
_FIELD_SEPARATOR = "\n\ue000\n"


@dataclass(slots=True)
class _Arguments:
    """JSON 으로 읽힌 도구 인자 — 검사하는 동안 문자열 자리를 대신한다."""

    original: str
    value: Any
    changed: bool = False


class _RepeatedKeyError(ValueError):
    pass


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """★ 3차 검토: `{"to": 원문, "to": "x"}` 는 `json.loads` 가 뒤 값만 남겨 앞 값을 검사하지
    않았고, 바뀐 것이 없으니 원래 바이트가 그대로 나갔다. 검사한 것과 보내는 것이 갈린다."""
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise _RepeatedKeyError
    return dict(pairs)


@dataclass(frozen=True, slots=True)
class _KeyName:
    """경로의 마지막 칸 — 값이 아니라 그 dict 의 키 이름을 가리킨다."""

    name: str


@dataclass(frozen=True, slots=True)
class _Leaf:
    """본문 밖에서 상류로 가는 문자열 하나와 그 위치."""

    path: tuple[Any, ...]
    text: str
    origin: Origin


def _parse_arguments(index: int, arguments: Any) -> Any:
    if not isinstance(arguments, str):
        # OpenAI 계약은 JSON 문자열이다. 다른 모양을 추측해 직렬화하면 상류가 받는
        # 바이트와 우리가 검사한 바이트가 갈린다.
        raise ProxyError(400, f"messages[{index}] tool call arguments must be a JSON string")
    try:
        parsed = within_depth(json.loads(arguments, object_pairs_hook=_unique_object))
    except _RepeatedKeyError as exc:
        raise ProxyError(
            400, f"messages[{index}] tool call arguments repeat a key; request was not forwarded"
        ) from exc
    except json.JSONDecodeError:
        return arguments  # JSON 이 아니면 문자열 하나로 검사한다
    except ValueError as exc:
        # ★ 독립 검토(0.2.0) — 4,300자리 넘는 정수는 파이썬이 읽지 않는다(`ValueError`). 500 으로
        #   답했고, 게이트웨이의 `fail_on_error: false` 는 그 요청을 검사 없이 통과시켰다. 문자열
        #   하나로 검사하지도 않는다 — 상류의 파서는 읽을 수 있고, `\uXXXX` 로 적은 값이 풀린다.
        raise ProxyError(
            400,
            f"messages[{index}] tool call arguments hold a number too long to read; "
            "request was not forwarded",
        ) from exc
    # `\uXXXX` 이스케이프를 푼 값을 검사한다 — 기본 `json.dumps` 는 한글을 전부 이스케이프하고
    # 규칙은 이스케이프된 바이트를 읽지 못한다. JSON 문자열 하나(`"…\nkim@…"`)도 푼 값으로
    # 검사해야 마스킹이 이스케이프를 먹지 않는다(3차 검토).
    return _Arguments(arguments, parsed)


def _detached(node: Any) -> Any:
    """자리마다 따로인 사본. JSON 의 모양(dict · list · 문자열 · 수)이 아닌 것은 거절한다.

    ★ 0.3.0 2차 검토 — `deepcopy` 는 공유 관계까지 옮긴다. 앱이 같은 메시지 dict 를 두 번 넣으면
      한쪽을 고친 것이 다른 쪽에도 보여, 멀쩡한 요청을 거절했다.
    ★ 0.3.0 3차 검토 — 튜플과 SDK 객체는 검사가 들여다보지 않는데 그대로 `outbound` 에 실려, 안에 든
      값이 `allow` 로 나갔다(`json.dumps` 와 SDK 는 둘 다 직렬화한다).
    """
    if isinstance(node, dict):
        return {key: _detached(value) for key, value in node.items()}
    if isinstance(node, list):
        return [_detached(item) for item in node]
    if node is None or isinstance(node, (str, int, float)):
        return node
    raise ProxyError(
        400,
        f"request holds a {type(node).__name__}, which garim cannot read; "
        "use dict, list, str and numbers (SDK objects: model_dump())",
    )


def _working_copy(payload: dict[str, Any]) -> dict[str, Any]:
    """상류로 보낼 사본. 도구 인자는 검사하는 동안 파싱된 값으로 둔다."""
    working = _detached(payload)
    for index, message in enumerate(working["messages"]):
        calls = message.get("tool_calls")
        if calls is not None and not isinstance(calls, list):
            raise ProxyError(400, f"messages[{index}].tool_calls must be an array")
        functions = [call.get("function") for call in calls or [] if isinstance(call, dict)]
        functions.append(message.get("function_call"))  # 구식 `function_call`
        for function in functions:
            if isinstance(function, dict) and "arguments" in function:
                function["arguments"] = _parse_arguments(index, function["arguments"])
    return working


@dataclass(frozen=True, slots=True)
class _Attachment:
    """가리지 못하는 첨부 — 문서(꺼낸 글이 `text`)이거나 글을 꺼내지 못한 것(`text` 가 None)."""

    message: int
    origin: Origin
    kind: str
    text: str | None
    reason: str | None = None


def _prepare_part(
    part: Any,
    attachments: list[_Attachment],
    message: int,
    origin: Origin,
    budget: list[int] | None = None,
) -> Any:
    """내용 파트의 첨부를 검사할 꼴로 바꾼다. 경로는 원래 파트와 같다.

    - 텍스트 첨부는 제자리에서 `_EncodedText` 가 되어 다른 값처럼 가린다.
    - 문서는 꺼낸 글을 `attachments` 에 담고, 보기에서 본문을 뺀다 — 탐지만 하고 가리지 않는다.
    - 글을 꺼내지 못한 큰 이진은 `attachments` 에 담는다. 짧은 값은 원문으로 검사하고 첨부로 세지
      않는다(base64 글자만으로 된 평문이 이진처럼 보일 수 있다). 원격 이미지 주소 · `file_id` 만
      있는 파일도 내용을 못 본 첨부다.

    ★ 재검토 — 고정된 세 자리만 봐서 `input_file` · 문자열 `image_url` · 대문자 `DATA:` 가
      추출도 첨부 정책도 비껴갔다.
    """
    if not isinstance(part, dict):
        return part
    # (값을 든 dict, 키, 보기에서 지울 바깥 키 또는 None, http(s) 주소가 올 수 있는 자리인가)
    slots: list[tuple[dict[str, Any], str, str | None, bool]] = []
    for outer, inner in _BINARY_PARTS:
        holder = part.get(outer)
        if isinstance(holder, dict) and isinstance(holder.get(inner), str):
            slots.append((holder, inner, outer, inner == "url"))
        elif outer == "image_url" and isinstance(holder, str):
            slots.append((part, outer, None, True))
    if part.get("type") == "input_file" and isinstance(part.get("file_data"), str):
        slots.append((part, "file_data", None, False))
    reference = part.get("file") if isinstance(part.get("file"), dict) else part
    if (
        (reference is not part or part.get("type") == "input_file")
        and not isinstance(reference.get("file_data"), str)
        and (reference.get("file_id") or reference.get("file_url"))
    ):
        attachments.append(_Attachment(message, origin, "file", None, "file_reference"))
    hidden: list[tuple[str | None, str]] = []
    for container, key, outer, url_slot in slots:
        value = container[key]
        kind, others, canonical = _classify_payload(value, require_data_url=url_slot, budget=budget)
        if canonical is not None:
            container[key] = value = canonical  # 가림이 검사한 바이트 그대로를 보낸다
        for item in others:
            attachments.append(_Attachment(message, origin, item.kind, item.text, item.reason))
        if isinstance(kind, _EncodedText):
            container[key] = kind
        elif isinstance(kind, Extraction):
            attachments.append(_Attachment(message, origin, kind.kind, kind.text, kind.reason))
            hidden.append((outer, key))
        elif kind == "binary":
            if len(value) > _SHORT_PAYLOAD:
                attachments.append(_Attachment(message, origin, outer or key, None, "binary"))
                hidden.append((outer, key))
        elif url_slot and value.strip():
            # data URL 이 아닌 주소는 다 원격이다. ★ 0.1.6 5차 재검토 — `http(s)://` 로 시작하는
            # 것만 세어서, URL 파서가 원격으로 읽는 `\x01https://…` · `ht\ttps://…` ·
            # `https:img…` 는 엄격 프로필에서도 경고 없이 나갔다.
            attachments.append(_Attachment(message, origin, outer or key, None, "remote"))
    view = dict(part)  # 텍스트 첨부가 `_EncodedText` 로 바뀐 뒤에 만든다
    for outer, key in hidden:
        if outer is None:
            view.pop(key, None)
        else:
            view[outer] = {k: v for k, v in part[outer].items() if k != key}
    return view


def _collect(node: Any, path: tuple[Any, ...], origin: Origin, out: list[_Leaf]) -> None:
    if isinstance(node, _Arguments):
        _collect(node.value, path, origin, out)
    elif isinstance(node, str):
        if node:
            out.append(_Leaf(path, node, origin))
    elif isinstance(node, _EncodedText):
        if node.text:
            out.append(_Leaf(path, node.text, origin))
    elif isinstance(node, dict):
        for key, value in node.items():
            # 키도 상류로 가는 문자열이다 — `{"contacts": {"010-…": "김철수"}}` 의 번호는
            # 키 자리에 있다.
            if isinstance(key, str) and key:
                out.append(_Leaf((*path, _KeyName(key)), key, origin))
            _collect(value, (*path, key), origin, out)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            _collect(value, (*path, index), origin, out)


def _field_leaves(
    working: dict[str, Any],
    attachments: list[_Attachment] | None = None,
    budget: list[int] | None = None,
) -> list[_Leaf]:
    """본문(`content` 의 텍스트) 밖에서 상류로 가는 문자열을 전부 모은다.

    ★ **원문 유출이 있었다.** 초판은 `content` 만 읽었고, 다음에 도구 인자를 더했지만
      나머지는 그대로 보냈다 — `prediction.content` · `tools[].function.description` ·
      메시지 `name` · `refusal` 파트 · custom 도구 입력 · 파일 이름 · URL 쿼리의 이메일이
      원문으로 나갔다. 그래서 목록을 늘리는 대신 **빼는 것만** 적는다: 모델 설정 키,
      대화를 잇는 무작위 ID(`tool_call_id` · `tool_calls[].id`), 내용 파트의 base64 본문.

    값은 JSON 텍스트가 아니라 **문자열 그대로** 검사한다. 직렬화한 채 검사하면 `\\n` 의
    `n` 이 이메일 앞에 붙어 마스킹이 이스케이프를 반쯤 먹었다. 값 안의 dict 키도 검사한다
    (요청 최상위 · 메시지의 프로토콜 키는 빼고).
    """
    leaves: list[_Leaf] = []
    for key, value in working.items():
        if key == "messages":
            continue
        if key not in _UNSCANNED_REQUEST_KEYS or not _expected_setting(key, value):
            # 요청 최상위 필드는 개발자가 채우는 설정이다. 모르는 키는 이름도 검사한다.
            leaves.append(_Leaf((_KeyName(key),), key, "system"))
            _collect(value, (key,), "system", leaves)
    for index, message in enumerate(working["messages"]):
        origin = ROLE_TO_ORIGIN[str(message.get("role", ""))]
        for key, value in message.items():
            path: tuple[Any, ...] = ("messages", index, key)
            if key not in _HANDLED_MESSAGE_KEYS:
                leaves.append(_Leaf(("messages", index, _KeyName(key)), key, origin))
            if key == "role" or (key == "content" and isinstance(value, str)):
                continue  # 본문 문자열은 메시지 세그먼트가 검사한다
            if key == "tool_call_id" and isinstance(value, str) and _exempt(_PROTOCOL_ID, value):
                continue
            if key == "content" and isinstance(value, list):
                for part_index, part in enumerate(value):
                    prepared = _prepare_part(
                        part, attachments if attachments is not None else [], index, origin, budget
                    )
                    if _is_text_part(part):
                        # 본문은 메시지 세그먼트가 검사한다. ★ 최종 검토: 사본을 넘겨서, 같은 파트의
                        #   텍스트 첨부가 사본에서만 풀려 가린 평문이 data URL 자리에 그대로 쓰였다.
                        prepared = {k: v for k, v in prepared.items() if k != "text"}
                    _collect(prepared, (*path, part_index), origin, leaves)
            elif key == "tool_calls" and isinstance(value, list):
                for call_index, call in enumerate(value):
                    call_id = call.get("id") if isinstance(call, dict) else None
                    if isinstance(call_id, str) and _exempt(_PROTOCOL_ID, call_id):
                        call = {k: v for k, v in call.items() if k != "id"}
                    _collect(call, (*path, call_index), origin, leaves)
            else:
                _collect(value, path, origin, leaves)
    return leaves


def _assign(root: Any, path: tuple[Any, ...], value: str) -> None:
    """가린 값을 제자리에 쓴다. 키 이름이 가려졌으면 순서를 지킨 채 키를 바꾼다.

    키를 바꾸면 그 아래 경로가 옛 이름을 가리키므로, 호출부는 모은 순서의 **역순**으로 쓴다.
    """
    node, owner = root, None
    for key in path[:-1]:
        node = node[key]
        if isinstance(node, _Arguments):
            owner, node = node, node.value
    if isinstance(path[-1], _KeyName):
        old = path[-1].name
        if value in node:
            raise ProxyError(400, "masking would merge two request keys; request was not forwarded")
        items = list(node.items())
        node.clear()
        node.update((value if key == old else key, item) for key, item in items)
        if owner is not None:
            owner.changed = True
        return
    target = node[path[-1]]
    if isinstance(target, _Arguments):  # 인자 전체가 JSON 문자열 하나였다
        target.value, target.changed = value, True
        return
    if isinstance(target, _EncodedText):  # 텍스트 첨부 — 보낼 때 다시 인코딩한다
        target.text, target.changed = value, True
        return
    node[path[-1]] = value
    if owner is not None:
        owner.changed = True


def _restore_argument_strings(working: dict[str, Any]) -> None:
    """파싱해 둔 인자 · 텍스트 첨부를 문자열로 되돌린다. 가린 것이 없으면 원래 바이트 그대로다."""
    for message in working["messages"]:
        content = message.get("content")
        for part in content if isinstance(content, list) else []:
            if not isinstance(part, dict):
                continue
            for key, value in list(part.items()):
                if isinstance(value, _EncodedText):
                    part[key] = value.render()
                elif isinstance(value, dict):
                    for inner, item in list(value.items()):
                        if isinstance(item, _EncodedText):
                            value[inner] = item.render()
        calls = message.get("tool_calls") or []
        functions = [call.get("function") for call in calls if isinstance(call, dict)]
        functions.append(message.get("function_call"))
        for function in functions:
            arguments = function.get("arguments") if isinstance(function, dict) else None
            if isinstance(arguments, _Arguments):
                function["arguments"] = (
                    json.dumps(arguments.value, ensure_ascii=False)
                    if arguments.changed
                    else arguments.original
                )


def _field_groups(leaves: list[_Leaf]) -> list[tuple[Origin, list[_Leaf]]]:
    """origin 별로 묶어 세그먼트 몇 개로 만든다 — 값마다 세그먼트를 만들면 상한을 넘는다."""
    groups: dict[Origin, list[_Leaf]] = {}
    for leaf in leaves:
        if "\ue000" in leaf.text:
            raise ProxyError(400, "request contains U+E000, which the proxy reserves")
        groups.setdefault(leaf.origin, []).append(leaf)
    return list(groups.items())


def _leaf_message(group: list[_Leaf], offset: int) -> int | None:
    """필드 세그먼트 안의 오프셋 → 그 값이 속한 메시지 번호(최상위 필드면 None)."""
    start = 0
    for leaf in group:
        end = start + len(leaf.text)
        if offset < end + len(_FIELD_SEPARATOR):
            return leaf.path[1] if leaf.path[0] == "messages" else None  # type: ignore[return-value]
        start = end + len(_FIELD_SEPARATOR)
    return None


def _blocked_message(found: list[dict[str, Any]], reasons: list[str]) -> str:
    """막은 까닭을 한 문장으로 — SDK 는 이 문장만 예외에 싣는다. 값은 싣지 않는다.

    ★ 0.2.0 검토 — 어느 메시지의 무엇인지가 본문의 `findings` 에만 있어, 앱의 사용자는 무엇을 지워야
      하는지 알 수 없었다. 막힌 값이 대화 이력에 남으면 그 뒤의 차례도 모두 막힌다.
    """
    places: dict[str, set[int]] = {}
    for item in found:
        numbers = places.setdefault(item["code"], set())
        if isinstance(item["message"], int):
            numbers.add(item["message"] + 1)
    parts = ["가림이 이 요청을 차단했습니다. 상류로 전달하지 않았습니다."]
    if places:
        named = []
        for code, numbers in sorted(places.items()):
            shown = sorted(numbers)
            where = ", ".join(map(str, shown[:5])) + (" …" if len(shown) > 5 else "")
            name = f"{CODE_NAMES[code]} {code}" if code in CODE_NAMES else code
            named.append(f"{name}({where}번째 메시지)" if shown else name)
        parts.append("찾은 것: " + ", ".join(named) + ".")
    if reasons:
        parts.append("사유: " + ", ".join(reasons) + ".")
    return " ".join(parts)


def _blocked_body(
    results: list[tuple[CheckResult, Any]],
    verdict: str,
    extra_reasons: set[str] = frozenset(),
    attachments: list[_Attachment] = (),
) -> dict[str, Any]:
    """`results` 는 (검사 결과, 세그먼트 · 오프셋 → (메시지 세그먼트 번호, 메시지 번호)) 쌍이다.

    필드 묶음의 세그먼트 번호는 메시지 번호와 겹치므로 내보내지 않는다(null).
    """
    reasons = sorted(
        {reason for result, _ in results for reason in result.degraded_reasons} | set(extra_reasons)
    )
    findings = [
        {"code": finding.code, "segment": segment, "message": message, "rule": finding.rule}
        for result, locate in results
        for finding in (*result.leaks, *result.attacks)
        for segment, message in [locate(finding.segment_idx, finding.span[0])]
    ]
    return {
        "error": {
            "type": "garim_blocked",
            "code": "garim_blocked",
            "message": _blocked_message(findings, reasons),
            "verdict": verdict,
            "degraded": any(result.degraded for result, _ in results)
            or bool({"attachment_unreadable", "attachment_not_inspected"} & set(extra_reasons)),
            "degraded_reasons": reasons,
            "findings": findings,
            # 막은 까닭이 된 첨부 — 어느 메시지의 무엇인지(값은 싣지 않는다).
            "attachments": [
                {"message": item.message, "kind": item.kind, "reason": item.reason or "unmaskable"}
                for item in attachments
            ],
        }
    }


class UpstreamRejected(ProxyError):
    """상류가 4xx · 5xx 로 답했다. 오류 본문과 되풀이 안내 헤더를 그대로 넘긴다."""

    def __init__(self, status: int, detail: Any, headers: Any) -> None:
        super().__init__(status, "upstream rejected the request", detail)
        self.headers = {
            name: value
            for name in ("Retry-After", "Retry-After-Ms", "X-Should-Retry")
            if (value := (headers.get(name) if headers is not None else None)) is not None
            and re.fullmatch(r"[A-Za-z0-9 ,:.+-]{1,64}", value)
        }

    def body(self) -> dict[str, Any]:
        # ★ 0.2.0 검토 — 상류의 오류를 `detail` 로 감싸서 SDK 의 `e.code` 가 비었고, `Retry-After`
        #   를 버려서 7초를 기다리라는 429 를 1초 만에 되풀이했다.
        if isinstance(self.detail, dict) and isinstance(self.detail.get("error"), dict):
            return self.detail
        return super().body()


def _read_bounded(response: Any, timeout: float) -> bytes:
    """상류 응답 본문을 상한(`MAX_UPSTREAM_BYTES`)과 기한(헤더를 받은 뒤 `timeout` 초) 안에서
    읽는다.

    소켓 제한은 읽기 한 번마다라, 바이트를 조금씩 흘리는 상류는 요청을 끝없이 붙잡을 수 있었다.
    """
    deadline = time.monotonic() + timeout
    chunks: list[bytes] = []
    size = 0
    while True:
        if time.monotonic() > deadline:
            raise ProxyError(504, "upstream response took too long")
        chunk = response.read1(65536)
        if not chunk:
            return b"".join(chunks)
        size += len(chunk)
        if size > MAX_UPSTREAM_BYTES:
            raise ProxyError(502, "upstream response is too large")
        chunks.append(chunk)


class _Deadline:
    """상류 호출의 단계(보내기 · 응답 머리 · 본문) 하나에 거는 기한. 넘기면 소켓을 끊는다.

    ★ 독립 검토(2026-12-25) — 소켓 제한은 읽기 한 번마다라, 응답 머리 · 오류 본문 · 청크 크기 줄을
      한 바이트씩 흘리거나 `100 Continue` 를 되풀이하는 상류가 스레드를 끝없이 붙잡았다.
    """

    def __init__(self, seconds: float) -> None:
        self._seconds = seconds
        self._timer: threading.Timer | None = None
        self.expired = False

    def arm(self, sock: Any) -> None:
        self.cancel()
        self._timer = threading.Timer(self._seconds, self._expire, (sock,))
        self._timer.daemon = True
        self._timer.start()

    def cancel(self) -> None:
        if self._timer is not None:
            self._timer.cancel()

    def _expire(self, sock: Any) -> None:
        self.expired = True
        # `SSLSocket.shutdown` 은 읽는 중인 스레드 밑에서 TLS 상태를 지운다 — 아래 소켓만 닫는다.
        with contextlib.suppress(OSError):
            socket.socket.shutdown(sock, socket.SHUT_RDWR)


class _Watched:
    """단계마다 `_Deadline` 을 다시 거는 연결."""

    def __init__(self, *args: Any, deadline: _Deadline, **kwargs: Any) -> None:
        self._deadline = deadline
        super().__init__(*args, **kwargs)

    def _tunnel(self) -> None:  # 환경 변수 프록시의 CONNECT 응답도 상대가 보내는 것이다
        self._deadline.arm(self.sock)  # type: ignore[attr-defined]
        super()._tunnel()  # type: ignore[misc]
        self._deadline.cancel()

    def connect(self) -> None:
        super().connect()  # type: ignore[misc]
        self._deadline.arm(self.sock)  # type: ignore[attr-defined]

    def getresponse(self) -> Any:
        # `Connection: close` 면 응답 머리를 읽은 뒤 `self.sock` 이 비므로 먼저 잡아 둔다.
        sock = self.sock  # type: ignore[attr-defined]
        self._deadline.arm(sock)
        response = super().getresponse()  # type: ignore[misc]
        self._deadline.arm(sock)
        return response


class _WatchedHTTP(_Watched, http.client.HTTPConnection):
    pass


class _WatchedHTTPS(_Watched, http.client.HTTPSConnection):
    pass


class _HTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, deadline: _Deadline) -> None:
        super().__init__()
        self._deadline = deadline

    def http_open(self, req: Any) -> Any:
        return self.do_open(functools.partial(_WatchedHTTP, deadline=self._deadline), req)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, deadline: _Deadline, *, context: Any) -> None:
        super().__init__(context=context)
        self._deadline, self._tls = deadline, context

    def https_open(self, req: Any) -> Any:
        opened = functools.partial(_WatchedHTTPS, deadline=self._deadline)
        return self.do_open(opened, req, context=self._tls)


def _loopback_url(url: str) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").lower().removesuffix(".")
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    address = getattr(address, "ipv4_mapped", None) or address
    return address.is_loopback or address.is_unspecified  # `0.0.0.0` 으로 거는 연결도 이 기기다


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


@dataclass(slots=True)
class _Inspected:
    """요청 하나를 검사한 결과 — 판정과, 막지 않았다면 상류로 보낼 가린 사본."""

    verdict: Verdict
    degraded: bool
    reasons: list[str]
    checked: list[tuple[CheckResult, Any]]
    extra_reasons: set[str]
    flagged: list[_Attachment]
    # 가린 사본. 판정이 block 이면 만들지 않는다(None) — 막은 요청을 보낼 꼴로 두지 않는다.
    outbound: dict[str, Any] | None
    masked: bool
    inspector: Inspector
    # 기록용 — 건수뿐이다(값 · 위치 없음).
    findings: list[dict[str, Any]]
    masked_counts: dict[str, int]
    seconds: float

    def headers(self) -> dict[str, str]:
        headers = {
            "X-Garim-Verdict": self.verdict,
            "X-Garim-Degraded": "true" if self.degraded else "false",
        }
        if self.reasons:
            headers["X-Garim-Degraded-Reasons"] = ",".join(self.reasons)
        return headers

    def trace(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "degraded": self.degraded,
            "degraded_reasons": list(self.reasons),
            "findings": self.findings,
            "attachments": [
                {"kind": item.kind, "reason": item.reason or "unmaskable"} for item in self.flagged
            ],
            "inspect_seconds": self.seconds,
        }


# 상류의 답을 쓸 수 없을 때의 문장.
_NOT_JSON = "upstream returned a body that is not JSON"
# 검사할 수 없어 거절하는(관찰 모드에서는 "거절했을") 요청의 사유 이름.
UNINSPECTABLE = "request_uninspectable"
# 검사하다가 예상하지 못한 예외가 났다 — 가림의 결함이거나 자원이 모자란 것이다.
INSPECTION_FAILED = "inspection_failed"


_FAILURES_SEEN: set[tuple[str, str]] = set()


def note_failure(where: str, exc: Exception) -> None:
    """예상하지 못한 예외를 종류마다 한 번 stderr 에 알린다 — 예외의 이름만 싣는다(값은 없다).

    요청마다 찍지 않는다 — 같은 요청을 되풀이해 로그를 채울 수 있다. 횟수는 계측에 있다.
    """
    seen = (where, type(exc).__name__)
    if seen not in _FAILURES_SEEN:
        _FAILURES_SEEN.add(seen)
        print(
            f"garim: warning — {where} failed ({seen[1]}); see garim_degraded_total",
            file=sys.stderr,
        )


def inspection_failure(exc: Exception) -> str | None:
    """`inspect` 가 낸 예외를 사유 이름으로 — 검사 실패가 아니면(5xx `ProxyError`) `None`."""
    if isinstance(exc, ProxyError):
        return UNINSPECTABLE if 400 <= exc.status < 500 else None
    note_failure("inspection", exc)
    return INSPECTION_FAILED


def _policy_label(path: str | None) -> str:
    """기록에 남길 정책 이름 — 내장 프로필 이름, 또는 파일 내용의 해시 앞 12자."""
    if path is None:
        return "default"
    if str(path) in BUILTIN_PROFILES:
        return str(path)
    try:
        return "custom:" + hashlib.sha256(Path(path).read_bytes()).hexdigest()[:12]
    except OSError:
        return "custom"


class InspectionService:
    """요청을 검사해 판정과 가린 사본을 만든다 — 프록시와 가드레일 서버가 같이 쓴다.

    검사 경로는 하나다. 들어오는 길(Chat Completions · 가드레일 API)이 달라도 같은 `inspect` 를
    거치므로, 한쪽에서 고친 우회가 다른 쪽에 남지 않는다.
    """

    endpoint = "chat.completions"

    def __init__(
        self,
        *,
        policy_path: str | None = None,
        policy: PolicyConfig | None = None,
        mode: str = "interactive",
        l1_model_dir: str | None = None,
        l1_model_file: str = "garim_l1.int8.onnx",
        l1_backend: L1Backend | None = None,
        l2_backend: L2Backend | None = None,
        observe: bool = False,
        audit: AuditLog | None = None,
    ) -> None:
        if mode not in {"interactive", "thorough"}:
            raise ValueError("mode must be 'interactive' or 'thorough'")
        self.mode = mode
        self.observe = bool(observe)
        # 모델은 프로세스에 한 번만 올린다. 볼트는 요청마다 새로 만들어야 하므로
        # (다른 요청의 원문이 이 응답에 복원되면 안 된다) Inspector 는 요청마다,
        # 백엔드는 공유다. 공유를 견디는 조건은 `OnnxL1Backend` 가 진다.
        # ★ 전수 검토 — `inspector=` 인자로 Inspector 하나를 넘기면 모든 요청이 볼트 하나를 나눠
        #   써서 앞 요청의 번호가 뒤 요청 응답에 복원됐다. 그 인자를 없앴다.
        if l1_backend is None and l1_model_dir is not None:
            from garim.detect.l1 import OnnxL1Backend

            l1_backend = OnnxL1Backend(l1_model_dir, model_filename=l1_model_file)

        # ★ 0.1.6 재검토 — 요청마다 정책 YAML 을 다시 읽어서, 도는 중에 파일을 고치면 검증 없이 바로
        #   반영되고 잘못 고치면 모든 요청이 500 이 됐다. 시작할 때 한 번 읽고 검증한다(잘못된
        #   정책이면 뜨지 않는다). 바꾸려면 프록시를 다시 띄운다.
        # 이미 읽은 정책(`policy`)은 사본을 쓴다 — 아래에서 고치는 값이 호출자의 것에 남지 않게.
        policy = load_policy(policy_path) if policy is None else policy.model_copy(deep=True)
        # Unlike the library API, the proxy parsed the protocol-level role itself.
        # This is the one place where DESIGN §2.5b allows origin trust.
        policy.origin_policy.trust_declared = True

        def trusted_inspector(vault: Vault | None = None) -> Inspector:
            return Inspector(policy, l1_backend=l1_backend, l2_backend=l2_backend, vault=vault)

        trusted_inspector()  # chunk_size 와 L1 max_length 같은 조합 오류도 시작할 때 낸다
        self._inspector_factory = trusted_inspector
        self.layers = tuple(
            name
            for name, present in (
                ("L0", True),
                ("L1", l1_backend is not None),
                ("L2", l2_backend is not None and mode == "thorough"),
            )
            if present
        )
        self.policy_label = _policy_label(policy_path)
        self.recorder = Recorder(
            audit=audit,
            mode=mode,
            policy=self.policy_label,
            layers=self.layers,
            observe=self.observe,
        )

    def ready(self) -> dict[str, Any]:
        """`GET /ready` 의 본문 — 무엇이 떠 있는지. 요청의 내용은 없다."""
        return {
            "status": "ready",
            "version": __version__,
            "endpoint": self.endpoint,
            "mode": self.mode,
            "layers": list(self.layers),
            "policy": self.policy_label,
            "observe": self.observe,
            "audit": self.recorder.audit is not None,
        }

    def inspect(
        self, payload: dict[str, Any], *, vault: Vault | None = None, measured: bool = False
    ) -> _Inspected:
        """`messages` 와 그 밖의 필드 · 첨부를 검사한다. 보내지도 복원하지도 않는다.

        `measured` 는 받은 본문의 깊이를 부른 쪽이 이미 쟀다는 뜻이다 — 가드레일은 본문을 옮겨
        담으며 두 겹을 더하므로, 여기서 다시 재면 상한 바로 아래의 본문을 거절한다.
        """
        started = time.perf_counter()
        # ★ 독립 검토(0.3.0) — 검사할 글을 받은 dict 에서 뽑고 보낼 사본은 그 뒤에 떠서, 검사하는
        #   동안 앱이 `messages` 에 더한 글이 검사 없이 `outbound` 에 실렸다. 사본에서 뽑는다.
        try:
            # ★ 독립 검토(2026-12-26) — 모양을 보는 줄이 이 `try` 밖에 있어서, 깊은 `role` 에 부른
            #   `str()` 의 예외가 샜다(프록시 500, `Guard.check_request` 는 `RecursionError`).
            if not measured:
                within_depth(payload)
            segments_from_messages(payload.get("messages"))  # 모양부터 본다
            working = _working_copy(payload)
        except RecursionError as exc:
            raise ProxyError(400, "request is nested too deeply") from exc
        segments = segments_from_messages(working["messages"])
        inspector = self._inspector_factory(vault)
        attachments: list[_Attachment] = []
        # 요청 하나에서 문서로부터 꺼낼 [글자 수, 문서 수] — 검사 상한을 넘기면 어차피 막는다
        # (재검토: 작은 첨부 여러 개가 수 GB 의 글을 메모리에 쌓을 수 있었다).
        budget = [inspector.policy.config.limits.max_input_chars + 1, MAX_DOCUMENTS_PER_REQUEST]
        try:
            groups = _field_groups(_field_leaves(working, attachments, budget))
        except RecursionError as exc:
            raise ProxyError(400, "request is nested too deeply") from exc
        # 두 검사가 볼트를 나눠 쓴다 — 본문 · 필드에 있는 `<PHONE_1>` 같은 글자를 어느 검사보다
        # 먼저 피한다. ★ 전수 검토: 필드 쪽만 미리 피해서, 본문의 `<PHONE_1>` 과 필드 번호의
        # 토큰이 같아졌다. ★ 0.1.6 재검토: 문서에서 꺼낸 글도 상류가 읽는다 — 문서의 `<PHONE_1>` 을
        # 피하지 않아서, 상류가 그 글자를 인용하면 본문의 실제 번호로 복원됐다.
        for segment in segments:
            inspector.vault.reserve_literals(segment.text)
        for _, group in groups:
            for leaf in group:
                inspector.vault.reserve_literals(leaf.text)
        for item in attachments:
            if item.text:
                inspector.vault.reserve_literals(item.text)
        result = inspector.check(segments, mode=self.mode)
        # 본문 밖 필드는 따로 검사한다 — 큰 `tools` 정의가 본문과 `max_input_chars` 를 나눠
        # 쓰면 PII 하나 없는 에이전트 요청이 `input_truncated` 로 차단됐다. 같은 Inspector 라
        # 볼트를 공유하고 토큰 번호가 겹치지 않는다.
        fields = (
            inspector.check(
                [
                    Segment(_FIELD_SEPARATOR.join(leaf.text for leaf in group), origin=origin)
                    for origin, group in groups
                ],
                mode=self.mode,
            )
            if groups
            else None
        )
        checked = [(result, lambda segment, offset: (segment, segment))]
        sources = [("message", result)]
        if fields is not None:
            checked.append(
                (fields, lambda segment, offset: (None, _leaf_message(groups[segment][1], offset)))
            )
            sources.append(("field", fields))
        verdicts = [item.verdict for item, _ in checked]
        extra_reasons: set[str] = set()
        # 첨부 — 문서는 꺼낸 글을 따로 검사하고(가릴 수는 없다), 읽지 못한 문서 · 글을 꺼낼 수 없는
        # 첨부는 정책을 따른다.
        attachment_policy = inspector.policy.config.attachments
        flagged: list[_Attachment] = []
        attachment_degraded = False
        documents = [item for item in attachments if item.text]
        if documents:
            documents_result = inspector.check(
                [Segment(item.text or "", origin=item.origin) for item in documents],
                mode=self.mode,
            )
            checked.append(
                (
                    documents_result,
                    lambda segment, offset: (None, documents[segment].message),
                )
            )
            sources.append(("document", documents_result))
            # 문서는 가리지 않으므로 요청의 판정이 `mask` 가 되지는 않는다. 대신 가려야 할 값이
            # 하나라도 있으면 정책을 건다 — ★ 재검토: 판정이 정확히 mask 일 때만 걸어서, 같은 문서의
            # 기밀 표식(warn) 하나가 연락처를 그대로 보내게 했다.
            document_verdict = (
                "allow" if documents_result.verdict == "mask" else documents_result.verdict
            )
            masked = documents_result.masked_segments
            if masked is not None:
                document_verdict = max(
                    document_verdict, attachment_policy.unmaskable, key=SEVERITY.__getitem__
                )
                extra_reasons.add("attachment_unmaskable")
                flagged.extend(
                    item for item, text in zip(documents, masked, strict=True) if text != item.text
                )
            verdicts.append(document_verdict)
        unreadable = [i for i in attachments if i.text is None and i.reason in UNREADABLE_REASONS]
        # 글이 있어도 사유가 있으면 일부를 검사하지 못했다(글이 없는 PDF 의 바깥 글만 읽은 것).
        uninspected = [
            i
            for i in attachments
            if (i.text is None or i.reason is not None) and i.reason not in UNREADABLE_REASONS
        ]
        for items, setting, reason in (
            (unreadable, attachment_policy.unreadable, "attachment_unreadable"),
            (uninspected, attachment_policy.uninspected, "attachment_not_inspected"),
        ):
            if items and setting != "allow":
                verdicts.append(setting)
                extra_reasons.add(reason)
                attachment_degraded = True  # 검사가 다 되지 않았다
                flagged.extend(items)
        verdict = max(verdicts, key=SEVERITY.__getitem__)
        degraded = any(item.degraded for item, _ in checked) or attachment_degraded
        reasons = sorted(
            {reason for item, _ in checked for reason in item.degraded_reasons} | extra_reasons
        )

        outbound: dict[str, Any] | None = None
        masked_counts: dict[str, int] = {}
        was_masked = False
        if verdict != "block":
            outbound = working
            if fields is not None and fields.masked_segments is not None:
                for (_, group), text in zip(groups, fields.masked_segments, strict=True):
                    pieces = text.split(_FIELD_SEPARATOR)
                    if len(pieces) != len(group):
                        raise ProxyError(
                            400, "masking crossed a field boundary; request was not forwarded"
                        )
                    # 역순 — 키 이름을 바꾸기 전에 그 아래 값부터 쓴다(`_assign`).
                    for leaf, piece in reversed(list(zip(group, pieces, strict=True))):
                        if piece != leaf.text:
                            _assign(outbound, leaf.path, piece)
            _restore_argument_strings(outbound)
            if result.masked_segments is not None:
                # ★ 독립 검토(2026-12-25) — 글이 바뀌지 않은 메시지도 다시 써서, 다른 메시지를
                #   가리면 글과 그림의 순서가 섞이고 뒤 글 파트의 `cache_control` 이 사라졌다. 바뀐
                #   것만 다시 쓴다.
                outbound["messages"] = [
                    message
                    if text == segment.text
                    else {**message, "content": _with_text(message.get("content"), text)}
                    for message, segment, text in zip(
                        outbound["messages"], segments, result.masked_segments, strict=True
                    )
                ]
            for item in (result, fields):
                if item is None or item.masked_segments is None:
                    continue
                was_masked = True
                for finding in item.leaks:
                    if finding.mask_required or inspector.policy.mode_for(finding.code) == "mask":
                        masked_counts[finding.code] = masked_counts.get(finding.code, 0) + 1
        return _Inspected(
            verdict=verdict,
            degraded=degraded,
            reasons=reasons,
            checked=checked,
            extra_reasons=extra_reasons,
            flagged=flagged,
            outbound=outbound,
            masked=was_masked,
            inspector=inspector,
            findings=finding_counts(sources),
            masked_counts=masked_counts,
            seconds=time.perf_counter() - started,
        )

    def authorize(self, request_headers: Any) -> None:
        """본문을 읽기 전에 보낸 쪽을 확인한다 — 받지 않을 요청이면 `ProxyError` 를 올린다.

        프록시는 확인하지 않는다(루프백에서 쓰고, 인증은 상류가 한다).
        """

    def dispatch(
        self, payload: dict[str, Any], request_headers: Any, trace: dict[str, Any]
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        raise NotImplementedError

    # 너무 깊어 읽지 않은 본문에 판정으로 답하는 길 — `dispatch` 와 같은 모양이고 `payload` 는 빈
    # dict 다. 없으면 JSON 이 아닌 본문과 같이 400 이다.
    dispatch_too_deep: Any = None

    def unwritable(self, trace: dict[str, Any]) -> tuple[int, dict[str, Any], dict[str, str]]:
        """만든 답을 JSON 으로 쓰지 못했을 때 대신 보낼 답 — 상류의 답이 JSON 이 아닌 때와 같다."""
        trace["outcome"] = "upstream_error"
        return 502, {"error": {"message": _NOT_JSON}}, {}


class ProxyService(InspectionService):
    """검사 → (허용 시) 상류 전달 → 복원. 전송은 `sender` 로 주입해 테스트한다."""

    def __init__(
        self,
        config: ProxyConfig,
        *,
        sender: Any = None,
        l1_backend: L1Backend | None = None,
        l2_backend: L2Backend | None = None,
        audit: AuditLog | None = None,
    ) -> None:
        self.config = config
        super().__init__(
            policy_path=config.policy_path,
            mode=config.mode,
            l1_model_dir=config.l1_model_dir,
            l1_model_file=config.l1_model_file,
            l1_backend=l1_backend,
            l2_backend=l2_backend,
            observe=config.observe,
            audit=audit,
        )
        self._sender = sender or self._send_upstream

    def dispatch(
        self, payload: dict[str, Any], request_headers: Any, trace: dict[str, Any]
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        forwarded: dict[str, str] = {}
        authorization = request_headers.get("Authorization")
        if authorization and self.config.forward_authorization:
            forwarded["Authorization"] = authorization
        return self.handle_chat_completions(payload, forwarded, trace)

    def _send_upstream(self, path: str, payload: dict[str, Any], headers: dict[str, str]) -> Any:
        url = self.config.upstream_base_url.rstrip("/") + path
        request = urllib.request.Request(  # noqa: S310 - 사용자가 선언한 상류다
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", **headers},
            method="POST",
        )
        # ★ 전수 검토 — 기본 opener 는 3xx 를 따라가며 사용자의 Authorization 을 다른 호스트
        #   (https → http 포함)로 그대로 보냈다. 리다이렉트는 따라가지 않는다.
        deadline = _Deadline(self.config.timeout_seconds)
        handlers: list[Any] = [_NoRedirect, _HTTPHandler(deadline)]
        if _loopback_url(url):
            # ★ 독립 검토(2026-12-25) — `http_proxy` 가 있으면 같은 기기의 상류로 가는 요청과
            #   `Authorization` 이 그 프록시로 나갔다. L2 판정기와 같이 끈다.
            handlers.append(urllib.request.ProxyHandler({}))
        opener = urllib.request.build_opener(
            *handlers, _HTTPSHandler(deadline, context=https_context())
        )
        try:
            with opener.open(request, timeout=self.config.timeout_seconds) as response:
                raw = _read_bounded(response, self.config.timeout_seconds)
            if deadline.expired:  # 길이를 적지 않은 본문은 끊긴 곳이 끝처럼 보인다
                raise ProxyError(504, "upstream response took too long")
            return within_depth(json.loads(raw))
        except urllib.error.HTTPError as exc:
            if not 400 <= exc.code < 600:
                raise ProxyError(
                    502, f"upstream answered {exc.code}; redirects are not followed"
                ) from exc
            # 상류의 오류 본문을 넘긴다 — 없으면 할당량 초과(429)·과부하(503)·키 오류를
            # 앱에서 구분할 수 없다. 상류가 받은 것은 이미 마스킹된 요청이므로 그 응답에
            # 원문이 실릴 자리는 없다.
            try:
                raw = exc.read(65536)
            except (OSError, http.client.HTTPException):
                raw = b""  # 본문을 못 읽어도 상태 코드는 안다 — 500 으로 덮지 않는다
            try:
                detail: Any = within_depth(json.loads(raw.decode("utf-8")))
            except (ValueError, RecursionError):
                # UnicodeDecodeError · JSONDecodeError · 깊게 겹친 오류 본문(`[[[[…`).
                detail = raw.decode("utf-8", errors="replace")[:1000]
            raise UpstreamRejected(exc.code, detail, exc.headers) from exc
        except (OSError, http.client.HTTPException) as exc:
            # 보내기 · TLS 악수의 시간 초과는 `URLError` 가 감싸고 온다.
            if deadline.expired or isinstance(getattr(exc, "reason", exc), TimeoutError):
                raise ProxyError(504, "upstream response took too long") from exc
            if isinstance(exc, http.client.HTTPException) and not isinstance(exc, OSError):
                kind = type(exc).__name__
                raise ProxyError(502, f"upstream sent a broken HTTP response: {kind}") from exc
            raise ProxyError(502, f"upstream is unreachable: {exc}") from exc
        except (ValueError, RecursionError) as exc:
            # UnicodeDecodeError · JSONDecodeError · 4,300자리 넘는 정수(ValueError) · 깊은 중첩.
            raise ProxyError(502, _NOT_JSON) from exc
        finally:
            deadline.cancel()

    def handle_chat_completions(
        self,
        payload: dict[str, Any],
        headers: dict[str, str],
        trace: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        """`trace` 를 주면 기록에 쓸 것(판정 · 건수 · 걸린 시간)을 채운다 — 값은 넣지 않는다."""
        trace = {} if trace is None else trace
        stream = bool(payload.get("stream"))
        trace["stream"] = stream
        trace["outcome"] = "refused"
        if stream and self.config.streaming == "refuse":
            # 조각난 응답에서 볼트 토큰이 청크 경계에 걸리면 복원이 조용히 깨진다.
            raise ProxyError(400, "streaming is not supported: masked tokens cannot be restored")

        inspected: _Inspected | None
        try:
            inspected = self.inspect(payload)
        except Exception as exc:
            reason = inspection_failure(exc) if self.observe else None
            if reason is None:
                raise
            # ★ 독립 검토 — 관찰 모드인데도 검사할 수 없는 요청(도구 호출 인자의 겹친 키, 가림이
            #   예약한 글자, 가리면 키 둘이 합쳐지는 요청)은 400 으로 거절했다. 관찰 모드는 받은
            #   것을 그대로 보낸다 — "거절했을 것" 이라고만 적는다. 검사 중의 다른 예외(500 이었다)
            #   도 같다(2차).
            inspected = None
            trace.update(degraded=True, degraded_reasons=[reason])
            response_headers = {"X-Garim-Degraded": "true", "X-Garim-Degraded-Reasons": reason}
        else:
            trace.update(inspected.trace())
            response_headers = inspected.headers()
        if self.observe:
            response_headers["X-Garim-Observe"] = "true"

        if inspected is not None and inspected.verdict == "block" and not self.observe:
            trace["outcome"] = "blocked"
            body = _blocked_body(
                inspected.checked, inspected.verdict, inspected.extra_reasons, inspected.flagged
            )
            return 400, body, response_headers

        vault: Vault | None = None
        if inspected is None or self.observe or inspected.outbound is None:
            # 관찰 모드 — 판정은 기록만 하고, 받은 요청을 가리지도 막지도 않고 그대로 보낸다.
            outbound = dict(payload)
        else:
            outbound = inspected.outbound
            if inspected.masked:
                vault = inspected.inspector.vault
            trace["masked"] = inspected.masked_counts

        if stream:
            # 상류에는 스트리밍 없이 묻는다 — 전문을 복원한 뒤 SSE 로 다시 쪼갠다(`to_sse`).
            outbound["stream"] = False
            outbound.pop("stream_options", None)
        trace["outcome"] = "upstream_error"
        sent = time.perf_counter()
        try:
            upstream = self._sender("/chat/completions", outbound, headers)
        finally:
            trace["upstream_seconds"] = time.perf_counter() - sent
        if stream and not _completion_shaped(upstream):
            # SSE 로 다시 쪼갤 수 없다 — 연결을 끊는 대신 502 로 알린다(전수 검토).
            raise ProxyError(502, "upstream returned a body that is not a chat completion")
        if vault is not None:
            upstream, restore_missing = _restore_choices(upstream, vault, wants_json(outbound))
            if restore_missing:
                response_headers["X-Garim-Verdict"] = "warn"
                response_headers["X-Garim-Degraded"] = "true"
                existing = response_headers.get("X-Garim-Degraded-Reasons")
                reasons = [reason for reason in (existing or "").split(",") if reason]
                if "vault_restore_miss" not in reasons:
                    reasons.append("vault_restore_miss")
                response_headers["X-Garim-Degraded-Reasons"] = ",".join(reasons)
                trace["degraded_reasons"] = [*trace["degraded_reasons"], "vault_restore_miss"]
        trace["outcome"] = "forwarded"
        return 200, upstream, response_headers


def _completion_shaped(response: Any) -> bool:
    choices = response.get("choices") if isinstance(response, dict) else None
    return isinstance(choices, list) and all(isinstance(choice, dict) for choice in choices)


def _restore_node(node: Any, vault: Any) -> tuple[Any, bool]:
    """메시지 안의 문자열을 모두 복원한다. 도구의 인자 · 입력은 JSON 이면 값 단위로 되돌린다.

    ★ 전수 검토 — `content` 문자열만 복원해서 `refusal` · 추론 본문 · 파트 배열의 토큰이 남았고,
      없는 토큰으로도 보고되지 않았다.
    ★ 독립 검토(2026-12-25) — 필드를 하나씩 더하는 목록이라 custom 도구의 `input` · `reasoning` ·
      `audio.transcript` 가 또 빠졌다. 요청 쪽(`_field_leaves`)처럼 목록을 두지 않는다.
    """
    if isinstance(node, str):
        return vault.restore_with_status(node)
    missing = False
    if isinstance(node, list):
        items = []
        for item in node:
            value, lost = _restore_node(item, vault)
            missing = missing or lost
            items.append(value)
        return items, missing
    if isinstance(node, dict):
        restored = {}
        for key, item in node.items():
            if key in {"arguments", "input"} and isinstance(item, str):
                value, lost = _restore_arguments(item, vault)
            else:
                value, lost = _restore_node(item, vault)
            missing = missing or lost
            restored[key] = value
        return restored, missing
    return node, False


def wants_json(request: dict[str, Any]) -> bool:
    """답의 `content` 가 JSON 글이어야 하는 요청인가(구조화 출력)."""
    wanted = request.get("response_format")
    return isinstance(wanted, dict) and wanted.get("type") in ("json_object", "json_schema")


def _restore_choices(response: Any, vault: Any, json_content: bool = False) -> tuple[Any, bool]:
    """응답 본문의 볼트 토큰을 원문으로 되돌린다 — §3.3 의 돌아오는 길.

    `json_content` 면 `content` 도 도구 인자처럼 값 단위로 되돌린다. ★ 독립 검토(0.3.0) — 글자로
    끼워 넣어서, 줄바꿈이나 따옴표가 든 원문이 구조화 출력의 JSON 을 깨뜨렸다.
    """
    if not isinstance(response, dict):
        return response, False
    choices = response.get("choices")
    if not isinstance(choices, list):
        return response, False
    restored = []
    missing = False
    for choice in choices:
        message = choice.get("message") if isinstance(choice, dict) else None
        if not isinstance(message, dict):
            restored.append(choice)
            continue
        # ★ 인자도 돌아오는 길이다. 초판은 `content` 만 복원해서, 모델이 마스킹된 번호로
        #   함수를 부르면 앱의 도구가 `{"to": "<PHONE_1>"}` 을 받았다.
        fields = {}
        for key, item in message.items():
            try:
                within_depth(item)
                if json_content and key == "content" and isinstance(item, str):
                    text, lost = _restore_arguments(item, vault)
                    value: Any = {key: text}
                else:
                    value, lost = _restore_node({key: item}, vault)
            except RecursionError:
                # 아주 깊은 필드 — 그 필드만 그대로 돌려주고, 토큰이 남았을 수 있다고 알린다.
                value, lost = {key: item}, True
            missing = missing or lost
            fields.update(value)
        restored.append({**choice, "message": fields})
    return {**response, "choices": restored}, missing


def to_sse(response: dict[str, Any], *, include_usage: bool = False) -> str:
    """복원이 끝난 `chat.completion` 하나를 OpenAI `chat.completion.chunk` SSE 로 바꾼다.

    선택지마다 역할 → 본문·함수 호출 → 종료 사유 순서의 청크를 내고 `[DONE]` 으로 끝낸다.
    본문은 한 청크다 — 이미 전문이 손에 있고, 쪼개는 것은 모양만 흉내 낼 뿐이다.
    """
    base = {
        "id": response.get("id", "chatcmpl-garim"),
        "object": "chat.completion.chunk",
        "created": response.get("created", 0),
        "model": response.get("model", ""),
    }
    if response.get("system_fingerprint") is not None:
        base["system_fingerprint"] = response["system_fingerprint"]
    events: list[dict[str, Any]] = []
    for position, choice in enumerate(response.get("choices") or []):
        index = choice.get("index", position) if isinstance(choice, dict) else position
        message = choice.get("message") if isinstance(choice, dict) else None
        message = message if isinstance(message, dict) else {}
        events.append(
            {
                "index": index,
                "delta": {"role": message.get("role", "assistant")},
                "finish_reason": None,
            }
        )
        # ★ 독립 검토(2026-12-25) — 아는 필드의 문자열만 옮겨서, 본문이 파트 배열인 답은 통째로
        #   사라지고 `reasoning` · `audio` 도 빠졌다. 메시지의 필드를 모두 옮긴다.
        delta = {k: v for k, v in message.items() if k != "role" and v is not None}
        content = delta.get("content")
        if isinstance(content, list) and all(_is_text_part(part) for part in content):
            # 스트리밍 클라이언트는 글자를 이어 붙인다 — 글만 든 배열은 문자열로 편다.
            delta["content"] = "".join(part["text"] for part in content)
        if isinstance(delta.get("tool_calls"), list):
            delta["tool_calls"] = [
                {"index": call_index, **call} if isinstance(call, dict) else call
                for call_index, call in enumerate(delta["tool_calls"])
            ]
        if delta:
            events.append({"index": index, "delta": delta, "finish_reason": None})
        events.append(
            {"index": index, "delta": {}, "finish_reason": choice.get("finish_reason", "stop")}
        )
    lines = [
        "data: " + json.dumps({**base, "choices": [event]}, ensure_ascii=False) + "\n\n"
        for event in events
    ]
    if include_usage and response.get("usage") is not None:
        lines.append(
            "data: "
            + json.dumps({**base, "choices": [], "usage": response["usage"]}, ensure_ascii=False)
            + "\n\n"
        )
    lines.append("data: [DONE]\n\n")
    return "".join(lines)


_JSON = json.JSONDecoder()


def _restore_arguments(arguments: str, vault: Any) -> tuple[str, bool]:
    """JSON 글이면 토큰이 든 문자열만 바꿔 쓰고 나머지 글자는 그대로 둔다.

    원문을 JSON 텍스트에 그대로 끼워 넣으면 따옴표·역슬래시가 든 값이 인자를 깨뜨린다.
    ★ 0.3.0 2차 검토 — 전체를 읽어 다시 쓰니 숫자가 바뀌었다(`12345678901234567890.12`,
      `1e400` → `Infinity`).
    """

    def untouched() -> tuple[str, bool]:
        # 읽을 수 없는 JSON 이다 — 글자로 끼워 넣지 않는다(따옴표가 든 값이 구조를 바꾼다).
        # 토큰이 들어 있으면 남고, 남았다고 알린다.
        value, lost = vault.restore_with_status(arguments)
        return arguments, lost or value != arguments

    try:
        within_depth(json.loads(arguments))
    except json.JSONDecodeError:
        return vault.restore_with_status(arguments)
    except (ValueError, RecursionError):
        # ★ 독립 검토(0.2.0) — 4,300자리 넘는 정수 · 깊은 중첩이 예외로 새어 500 이 됐다.
        return untouched()
    # 읽히는 JSON 이므로 문자열 밖의 `"` 는 언제나 문자열의 시작이다. 정규식으로 찾지 않는다 —
    # 되돌아갈 자리를 쌓아 이스케이프 400만 자에 300MB 를 썼다(3차 검토).
    pieces: list[str] = []
    missing = False
    done, start = 0, arguments.find('"')
    while start != -1:
        text, end = _JSON.raw_decode(arguments, start)
        value, lost = vault.restore_with_status(text)
        missing = missing or lost
        if value != text:
            pieces += (arguments[done:start], json.dumps(value, ensure_ascii=False))
            done = end
        start = arguments.find('"', end)
    return "".join(pieces) + arguments[done:], missing


_LONE_SURROGATE = re.compile("[\ud800-\udfff]")
# 브라우저가 보낸 요청은 이 출처에서 온 것만 받는다 — 루프백 웹 페이지(`*.localhost` 포함), 그리고
# 웹 사이트가 가질 수 없는 앱 출처(확장 · 웹뷰 · 데스크톱 앱 스킴). `null`(샌드박스 iframe ·
# `file://`)은 아무 사이트나 만들 수 있으므로 받지 않는다.
# ★ 0.1.6 2차 재검토 — 루프백만 받아서 Electron · Tauri · 브라우저 확장 · VS Code 웹뷰 · `0.0.0.0`
#   으로 연 로컬 웹 UI 가 403 이었다.
_LOOPBACK_ORIGIN = re.compile(
    r"https?://(?:(?:[a-z0-9-]+\.)*localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0)"
    r"(?::\d{1,5})?/?",
    re.I,
)
_APP_ORIGIN = re.compile(r"(?!https?://)[a-z][a-z0-9+.-]*://\S+", re.I)


def _local_origin(origin: str) -> bool:
    origin = origin.strip()
    return bool(_LOOPBACK_ORIGIN.fullmatch(origin) or _APP_ORIGIN.fullmatch(origin))


def _utf8(text: str) -> bytes:
    """JSON 텍스트를 UTF-8 로. 짝 없는 서로게이트는 JSON 이스케이프(`\\ud800`)로 되돌린다.

    ★ 0.1.6 재검토 — 상류 응답의 `"\\ud800"` 를 `json.loads` 가 짝 없는 서로게이트로 풀고, 앱에
      돌려줄 때 `encode("utf-8")` 이 터져 응답 없이 연결이 끊겼다. 서로게이트는 JSON 문자열 안에만
      있으므로 이스케이프로 되돌리면 상류가 보낸 것과 같은 JSON 이다.
    """
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:
        return _LONE_SURROGATE.sub(lambda m: f"\\u{ord(m.group()):04x}", text).encode("utf-8")


# 루프백에 묶인 서버가 GET 에서 받는 `Host` — 이름이 다르면 DNS 리바인딩으로 온 브라우저다.
_LOOPBACK_HOST = re.compile(r"(?:localhost|127(?:\.\d{1,3}){3}|\[::1\])(?::\d{1,5})?", re.I)
_GET_PATHS = frozenset({"/health", "/ready", "/metrics"})
_REQUEST_ID = "X-Garim-Request-Id"


def _loopback_address(address: Any) -> bool:
    host = str(address[0]) if isinstance(address, tuple) and address else ""
    return host == "::1" or host.startswith("127.")


class _Handler(BaseHTTPRequestHandler):
    service: InspectionService
    # 이 서버가 받는 POST 경로와, 그 밖의 경로에 돌려줄 안내.
    post_paths: frozenset[str] = frozenset({"/v1/chat/completions", "/chat/completions"})
    not_found = "garim proxy serves POST /v1/chat/completions only"
    protocol_version = "HTTP/1.1"
    # 본문을 보내지 않고 붙잡고 있는 연결이 스레드를 계속 묶어 두지 못하게 한다. 상류를
    # 기다리는 동안에는 이 소켓을 읽지 않으므로 `--upstream-timeout` 과는 무관하다.
    timeout = 60

    def handle_one_request(self) -> None:
        # 헤더까지의 시간은 소켓 읽기마다가 아니라 요청 하나에 건다 — 넘기면 연결을 닫는다.
        timer = threading.Timer(HEADER_DEADLINE_SECONDS, self._expire)
        timer.daemon = True
        self._header_timer = timer
        self._expired = False
        timer.start()
        try:
            super().handle_one_request()
        finally:
            timer.cancel()

    def _expire(self) -> None:
        self._expired = True  # 끊긴 뒤 읽힌 반쪽 헤더로 요청을 처리하지 않는다
        self.close_connection = True
        with contextlib.suppress(OSError):
            self.connection.shutdown(socket.SHUT_RDWR)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        """★ 프롬프트 원문이 접근 로그로 새지 않게 기본 로깅을 끈다(§3.2)."""

    def _send_headers(self, headers: dict[str, str]) -> None:
        # ★ 전수 검토 — 사유에 한글 예외 이름(`l1_error:모델오류`)이 들어가면 `send_header` 가
        #   UnicodeEncodeError 로 죽어, 상류에 이미 보낸 요청의 응답이 사라졌다.
        for key, value in headers.items():
            self.send_header(key, value.encode("ascii", "backslashreplace").decode("ascii"))

    def _reply_sse(self, body: str, headers: dict[str, str]) -> None:
        encoded = _utf8(body)
        self.service.recorder.http(200)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(encoded)))
        self._send_headers(headers)
        self.end_headers()
        self.wfile.write(encoded)

    def _reply(
        self,
        status: int,
        body: dict[str, Any],
        headers: dict[str, str],
        trace: dict[str, Any] | None = None,
    ) -> int:
        """답을 쓰고, 실제로 보낸 상태를 돌려준다.

        ★ 독립 검토(2026-12-26) — 읽히지만 다시 쓸 수 없는 상류의 답(3.14 에서 약 35,000~37,200겹)
          에 `json.dumps` 의 예외가 새어, 앱은 응답을 받지 못했는데 기록에는 `forwarded` · 200 이
          남았고 답의 키 이름이 트레이스백으로 stderr 에 찍혔다. 이제 그런 답은 읽을 때 거른다
          (`within_depth`). 이것은 그 규칙과 따로 두는 안전망이다.
        """
        try:
            encoded = _utf8(json.dumps(body, ensure_ascii=False))
        except Exception:
            status, body, extra = self.service.unwritable({} if trace is None else trace)
            encoded = _utf8(json.dumps(body, ensure_ascii=False))
            # 못 쓴 답의 헤더(판정 · 사유)는 버린다 — 요청 ID 만 남긴다.
            headers = extra | {k: v for k, v in headers.items() if k == _REQUEST_ID}
        self.service.recorder.http(status)
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self._send_headers(headers)
        self.end_headers()
        self.wfile.write(encoded)
        return status

    def _refuse_unread(self, status: int, message: str) -> None:
        """본문을 읽지 않고 거절한다 — 연결을 닫는다.

        ★ keep-alive 로 두면 읽지 않은 본문 바이트가 같은 연결의 다음 요청으로 해석됐다.
        """
        self.close_connection = True
        self._reply(status, {"error": {"message": message}}, {})

    def _local_reader(self) -> bool:
        """`GET` 을 보낸 쪽이 이 기계의 도구인가 — 다른 출처의 웹 페이지가 읽지 못하게 한다.

        브라우저는 같은 출처의 GET 에 `Origin` 을 붙이지 않으므로, DNS 리바인딩(공격자 이름이
        127.0.0.1 로 풀린다)은 `Host` 로만 가려낸다. 루프백에 묶인 서버는 루프백 이름의 `Host` 만
        받는다. 다른 주소에 묶었으면(사용자가 고른 것이다) 이름을 알 수 없어 `Origin` 만 본다.
        """
        origin = self.headers.get("Origin")
        if origin is not None and not _local_origin(origin):
            return False
        host = self.headers.get("Host")
        if host is None or not _loopback_address(self.server.server_address):
            return True
        return bool(_LOOPBACK_HOST.fullmatch(host.strip()))

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        """`/health` · `/ready` · `/metrics` — 떠 있는지와 건수만 답한다. 요청의 내용은 없다."""
        self._header_timer.cancel()
        if self._expired:
            return
        path = self.path.split("?", 1)[0].rstrip("/")
        if path not in _GET_PATHS:
            self._refuse_unread(404, self.not_found)
            return
        if not self._local_reader():
            self._refuse_unread(403, "requests from a browser page on another origin are refused")
            return
        self.close_connection = True  # 본문이 딸려 왔어도 다음 요청으로 읽지 않는다
        if path == "/metrics":
            encoded = self.service.recorder.metrics.render().encode("utf-8")
            self.service.recorder.http(200)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            return
        self._reply(200, {"status": "ok"} if path == "/health" else self.service.ready(), {})

    def _read_body(self, length: int) -> bytes | None:
        """본문을 `BODY_DEADLINE_SECONDS` 안에 다 받는다. 못 받으면 None."""
        deadline = time.monotonic() + BODY_DEADLINE_SECONDS
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            if time.monotonic() > deadline:
                return None
            chunk = self.rfile.read1(min(remaining, 65536))
            if not chunk:
                return None
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        self._header_timer.cancel()  # 헤더를 다 받았다 — 본문은 `BODY_DEADLINE_SECONDS` 를 따른다
        if self._expired:
            return
        if self.path.rstrip("/") not in self.post_paths:
            self._refuse_unread(404, self.not_found)
            return
        origin = self.headers.get("Origin")
        if origin is not None and not _local_origin(origin):
            # ★ 0.1.6 재검토 — 사용자가 연 웹 페이지가 루프백 프록시로 요청을 보내거나(CSRF), DNS
            #   리바인딩으로 응답까지 읽을 수 있었다. 브라우저는 POST 에 늘 `Origin` 을 붙이고 SDK ·
            #   curl 은 붙이지 않는다. 루프백 출처(로컬 웹 UI)만 받는다.
            self._refuse_unread(403, "requests from a browser page on another origin are refused")
            return
        try:
            self.service.authorize(self.headers)
        except ProxyError as exc:
            self._refuse_unread(exc.status, exc.message)
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._refuse_unread(400, "invalid Content-Length")
            return
        if length <= 0 or length > MAX_BODY_BYTES:
            self._refuse_unread(413, "request body is missing or too large")
            return
        raw = self._read_body(length)
        if raw is None:
            self.close_connection = True
            self._reply(408, {"error": {"message": "request body did not arrive in time"}}, {})
            return
        service = self.service
        dispatch = service.dispatch
        try:
            payload = within_depth(json.loads(raw.decode("utf-8")))
        except (ValueError, RecursionError) as exc:
            # UnicodeDecodeError · JSONDecodeError · 4,300자리 넘는 정수(ValueError) · 깊은 중첩.
            # ★ 전수 검토 — 뒤의 둘은 응답 없이 연결이 끊겼다.
            if not isinstance(exc, RecursionError) or service.dispatch_too_deep is None:
                self._reply(400, {"error": {"message": "body is not valid JSON"}}, {})
                return
            payload, dispatch = {}, service.dispatch_too_deep
        if not isinstance(payload, dict):
            self._reply(400, {"error": {"message": "body must be a JSON object"}}, {})
            return

        # 여기부터는 검사에 들어간 요청이다 — 어떻게 끝나든 기록 하나를 남긴다(값은 싣지 않는다).
        trace: dict[str, Any] = {"request_id": uuid.uuid4().hex, "outcome": "refused"}
        identity = {_REQUEST_ID: trace["request_id"]}
        started = time.perf_counter()
        status = 500
        if not service.recorder.begin(service.endpoint, trace):
            self.close_connection = True
            self._reply(503, {"error": {"message": "garim is shutting down"}}, identity)
            return
        try:
            try:
                status, body, headers = dispatch(payload, self.headers, trace)
            except ProxyError as exc:
                status = exc.status
                status = self._reply(status, exc.body(), {**exc.headers, **identity}, trace)
                return
            except Exception as exc:  # 검사 실패를 조용히 통과시키지 않는다(§3.6)
                status = 500
                trace["outcome"] = "error"
                error = {"error": {"message": f"garim proxy failed: {type(exc).__name__}"}}
                self._reply(status, error, identity)
                return
            headers = {**headers, **identity}
            if status == 200 and service.endpoint == "chat.completions" and payload.get("stream"):
                options = payload.get("stream_options")
                include_usage = isinstance(options, dict) and bool(options.get("include_usage"))
                try:
                    rendered = to_sse(body, include_usage=include_usage)
                except Exception as exc:  # 끊지 말고 알린다
                    status = 502
                    trace["outcome"] = "error"
                    error = {"error": {"message": f"cannot stream: {type(exc).__name__}"}}
                    self._reply(status, error, identity)
                    return
                self._reply_sse(rendered, headers)
                return
            status = self._reply(status, body, headers, trace)
        finally:
            service.recorder.finish(trace, status, time.perf_counter() - started)


def serve(service: InspectionService, host: str, port: int, **handler: Any) -> Any:
    """`service` 하나를 받는 서버를 만든다. `handler` 로 받는 경로와 안내를 바꾼다."""
    handler_class = type("GarimHandler", (_Handler,), {"service": service, **handler})
    # ★ 전수 검토 — `::1` 을 루프백으로 받으면서 IPv4 전용 서버로 열어 시작하지 못했다.
    server_class = _IPv6Server if ":" in host else _Server
    return server_class((host, port), handler_class)


def build_server(
    config: ProxyConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 8080,
    l1_backend: L1Backend | None = None,
    l2_backend: L2Backend | None = None,
    audit: AuditLog | None = None,
) -> Any:
    """기본값은 `127.0.0.1` 이다 — 다른 `host` 를 넘기면 그 주소에 그대로 바인드한다."""
    service = ProxyService(config, l1_backend=l1_backend, l2_backend=l2_backend, audit=audit)
    return serve(service, host, port)


_BUSY = (
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n"
    b"Connection: close\r\nContent-Length: 52\r\n\r\n"
    b'{"error": {"message": "garim proxy is at capacity"}}'
)


class _Server(ThreadingHTTPServer):
    """연결마다 스레드 하나 — 동시에 `MAX_CONNECTIONS` 개까지. 넘치면 503 을 쓰고 닫는다."""

    daemon_threads = True
    # ★ 0.2.0 검토 — 기본값 5 는 연결 상한(64)보다 훨씬 작다. 연결 60개가 한꺼번에 오면 상한
    #   아래인데도 연결이 1초 넘게 늦어졌다(재현). 검토의 측정에서는 13~19개가 시간 초과로 끝났다.
    request_queue_size = 128

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(*args, **kwargs)

    def handle_error(self, request: Any, client_address: Any) -> None:
        # 앱이 답을 다 받기 전에 끊은 것은 오류가 아니다 — 그때마다 트레이스백이 로그에 쌓였다.
        if not isinstance(sys.exception(), ConnectionError):
            super().handle_error(request, client_address)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            try:
                request.sendall(_BUSY)
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class _IPv6Server(_Server):
    address_family = socket.AF_INET6
