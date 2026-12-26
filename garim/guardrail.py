"""LiteLLM Generic Guardrail API — 가림을 게이트웨이의 가드레일로 꽂는다.

LiteLLM 프록시는 모델을 부르기 전(`input_type: "request"`)과 답을 받은 뒤(`"response"`)에
`POST /beta/litellm_basic_guardrail_api` 로 글과 도구 호출을 보낸다. 가림은 검사하고 답만 한다.
**이 서버는 아무 데도 보내지 않는다** — 상류가 없고, 모델은 LiteLLM 이 부른다.

**실험 기능이고, 지원하는 경로는 Chat Completions 다.** 가림은 게이트웨이가 넘겨준 것만 보고, 가린
것을 실제로 보내는 일도 게이트웨이가 한다. 넘겨받은 메시지 행이 보낼 요청 그대로인 경로는 Chat
Completions 하나다 — 다른 경로(Responses · Anthropic Messages)는 LiteLLM 이 바꿔서 넘기고, 바꾸면서
빠지는 자리는 가림이 맞춰 볼 수 없다(`docs/OPERATIONS.md` 5절 "경로마다 다른 것"). LiteLLM 이 가림을
부르지 않는 요청도 있다(1.115.0 — 글 파트도 도구 호출도 없는 Chat 요청, 검열 경로).

**위협 모델의 "막는다" 보증 밖이다**(`docs/THREAT_MODEL.md` 3절 머리말). 0.2.0 의 독립 검토 세
차례에서 이 경로의 결함이 차례마다 나왔고, 출시 기준대로 더 넓게 고치는 대신 줄였다. 아래 여섯
가지는 설계한 동작이고 테스트가 있지만, 게이트웨이와의 조합 전체를 보증하지는 않는다.

계약은 LiteLLM 소스에서 확인했다(2026-12) — `litellm/proxy/guardrails/guardrail_hooks/
generic_guardrail_api/` 와 `litellm/types/proxy/guardrails/guardrail_hooks/` 의 같은 이름 파일.

    요청  input_type · texts · tool_calls · tools · images · structured_messages ·
          litellm_call_id · request_data(사용자 정보) …
    응답  action(BLOCKED · NONE · GUARDRAIL_INTERVENED) · blocked_reason ·
          texts(받은 것과 일대일) · tool_calls(같은 개수) · tools · stream_holdback_chars

## 못박은 것 여섯

1. **검사 경로는 프록시와 같다.** 받은 것을 Chat Completions 모양으로 옮겨 `InspectionService.
   inspect` 하나로 검사하고 가린다. 길이 둘이면 한쪽에서 막은 우회가 다른 쪽에 남는다.
2. **돌려줄 수 없는 자리를 가려야 하면 막는다.** 이 계약으로 고쳐 돌려줄 수 있는 것은 `texts`,
   `tool_calls` 의 `function.name` · `function.arguments`, `tools` 뿐이다. 그 밖의 자리 — 첨부
   (이미지 · 파일 · 글 첨부), 메시지의 다른 필드, 도구 호출의 다른 키 — 에서 가릴 값이 나오면 가린
   것을 전할 길이 없으므로 `BLOCKED` 다. 프록시였다면 가려서 보냈을 요청이다.
   **옮겨 왔는지는 짐작하지 않고 맞춰 본다.** 구조화된 메시지의 글 · 도구 호출은 같은 것이 `texts` ·
   `tool_calls` 에 있을 때만 "거기서 검사했다" 로 친다. 없으면 여기서 검사하고, 가릴 값이면 막는다
   (옛 `function_call`, 문자열도 배열도 아닌 `content` 가 그렇다 — LiteLLM 이 옮기지 않는다).
3. **볼트는 호출 ID 와 호출자의 키로 이어지고, 메모리에만, 정해진 시간과 개수까지만 둔다.** 요청
   쪽에서 가린 값을 응답 쪽 호출이 같은 `litellm_call_id` · 같은 `request_data.user_api_key_hash`
   로 되돌린다. 호출 ID 는 비밀이 아니고 클라이언트가 정할 수도 있어서(LiteLLM 은 요청 헤더
   `x-litellm-call-id` 를 받아 쓴다) ID 만으로는 묶지 않는다. 맞는 볼트가 없으면 되돌리지 않는다 —
   답에 `<PHONE_1>` 이 남을 뿐, 원문이 엉뚱한 곳에 복원되지는 않는다.
4. **사용자 정보는 검사하지도 적지도 않는다.** `request_data` 의 사용자 ID · 전자우편은 읽지 않는다.
   키 해시 하나만 볼트를 묶는 데 쓰고(메모리에만), 기록에는 호출 ID 만 남는다.
5. **검사하지 못한 것은 오류가 아니라 판정으로 답한다.** 4xx · 500 으로 답하면 게이트웨이의
   `fail_on_error: false` 설정이 그 요청을 검사 없이 통과시킨다 — `BLOCKED` 로 답한다. 검사할 수
   없는 모양의 내용, 검사하다 난 예외, 항목이 너무 많은 요청이 모두 그렇다. 본문을 읽고 방향
   (`input_type`)을 안 뒤부터의 일이다 — 그 전의 거절(틀린 키 401, 너무 큰 본문 413, JSON 이 아닌
   본문 · 모르는 방향 400)은 HTTP 오류로 남는다. 너무 깊은 본문만은 방향을 몰라도 `BLOCKED` 다
   (`dispatch_too_deep`).
6. **호출 ID 가 없으면 가려서 돌려주지 않는다.** 되돌릴 수 없고, LiteLLM 이 호출 ID 없이 넘기는 경로
   가운데에는 가린 글을 받고도 원문을 보내는 것이 있다(1.115.0 의 이미지 생성). 가릴 값이 있으면
   막는다.

응답 쪽은 복원만 한다(검사하지 않는다) — 프록시와 같다.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import threading
import time
from collections import Counter, OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from garim.audit import AuditLog, call_id
from garim.detect.l1 import L1Backend
from garim.detect.l2 import L2Backend
from garim.json_depth import within_depth
from garim.mask.vault import Vault
from garim.proxy import (
    INSPECTION_FAILED,
    ROLE_TO_ORIGIN,
    UNINSPECTABLE,
    InspectionService,
    ProxyError,
    _Inspected,
    _restore_arguments,
    note_failure,
    serve,
)

GUARDRAIL_PATH = "/beta/litellm_basic_guardrail_api"

# 한 호출이 들고 있을 값의 수 — 넘으면 그 호출의 값은 두지 않는다(답에 토큰이 남는다).
_MAX_VALUES_PER_CALL = 20_000
# 한 호출이 실어 올 항목의 수 — 글 · 도구 호출 · 도구 정의 · 이미지 · 메시지 행과 그 안의 파트.
# ★ 독립 검토(2차) — 빈 글 15만 개가 CPU 16초를 썼다(하나에 55–110 µs). 넘으면 검사하지 않고 막는다.
_MAX_ITEMS = 8_192
# 글 파트의 종류 이름 — 글을 `texts` 로 옮기고 이것만 남은 파트는 더 볼 것이 없다.
_TEXT_PART_TYPES = frozenset({"text", "input_text", "output_text"})
# 사유 이름 — 기록과 `X-Garim-Degraded-Reasons` 에 실린다.
_UNRETURNABLE = "guardrail_unreturnable"
_NOT_KEPT = "vault_not_kept"
_NO_CALL_ID = "no_call_id"
_TOO_MANY = "too_many_parts"
_RESTORE_FAILED = "restore_failed"
# 사유마다 사용자에게 보일 한 줄.
_REFUSALS = {
    UNINSPECTABLE: "검사할 수 없는 모양의 내용이 들어 있습니다.",
    INSPECTION_FAILED: "검사를 끝내지 못했습니다.",
    _TOO_MANY: "한 요청에 실린 항목이 너무 많습니다.",
    _UNRETURNABLE: (
        "고쳐서 보내야 할 내용(가려야 할 값, 또는 표준 모양이 아닌 첨부)이 첨부나 메시지의 다른 "
        "필드에 있어, 이 연동으로는 고친 내용을 전할 수 없습니다."
    ),
    _NO_CALL_ID: (
        "가려야 할 값이 있는데 게이트웨이가 호출 ID 를 주지 않았습니다. 이 경로에서는 가린 "
        "내용이 쓰이는지, 답에서 되돌릴 수 있는지 알 수 없습니다."
    ),
}


@dataclass(frozen=True, slots=True)
class GuardrailConfig:
    policy_path: str | None = None
    mode: str = "interactive"
    l1_model_dir: str | None = None
    l1_model_file: str = "garim_l1.int8.onnx"
    observe: bool = False
    # 주면 요청의 `x-api-key` 가 같아야 한다(LiteLLM 의 `api_key` 설정이 이 헤더로 온다).
    # `repr` 에 싣지 않는다 — 설정을 찍는 로그 한 줄로 키가 새지 않게.
    api_key: str | None = field(default=None, repr=False)
    # 요청 쪽에서 가린 값을 응답 쪽 호출까지 들고 있는 시간(초)과 호출 수.
    vault_ttl_seconds: float = 900.0
    vault_capacity: int = 1024
    # 쓰는 동안에도 넘기지 않는 수명(초) — `vault_ttl_seconds` 보다 작으면 그 값을 쓴다.
    vault_max_age_seconds: float = 3600.0
    # 모든 호출을 합쳐 들고 있을 값의 수.
    vault_max_values: int = 100_000

    def __post_init__(self) -> None:
        if self.mode not in {"interactive", "thorough"}:
            raise ValueError("mode must be 'interactive' or 'thorough'")
        if self.api_key is not None and not self.api_key:
            raise ValueError("api_key must not be empty")
        if self.api_key is not None:
            try:
                self.api_key.encode("utf-8")
            except UnicodeEncodeError:
                # ★ 독립 검토(3차) — 환경 변수의 깨진 바이트는 짝 없는 서로게이트로 온다. 비교할 때
                #   터져서 모든 요청이 응답 없이 끊겼다. 뜨지 않는다(값은 메시지에 싣지 않는다).
                raise ValueError("api_key must be valid UTF-8") from None
        for name in ("vault_ttl_seconds", "vault_max_age_seconds"):
            value = getattr(self, name)
            if not (math.isfinite(value) and value > 0):
                raise ValueError(f"{name} must be a positive number")
        if self.vault_capacity < 1:
            raise ValueError("vault_capacity must be at least 1")
        if self.vault_max_values < 1:
            raise ValueError("vault_max_values must be at least 1")


class _VaultStore:
    """(호출 ID · 호출자 키) → 볼트. 메모리에만 두고, 시간과 크기를 모두 묶는다.

    - 마지막으로 쓴 뒤 `ttl` 초가 지나면 없다. 쓰는 동안은 늘어난다 — 긴 스트리밍 답 중간에 사라지지
      않게.
    - 그래도 만든 뒤 `max_age` 초는 넘기지 않는다. ★ 독립 검토 — 쓸 때마다 늘어나기만 해서, 같은
      호출 ID 로 10분마다 두드리면 두 시간 뒤에도 값이 되돌아왔다.
    - 볼트가 `capacity` 개를 넘거나 값의 합이 `max_values` 를 넘으면 가장 오래 쓰지 않은 것부터
      버린다. 한 볼트의 값이 `_MAX_VALUES_PER_CALL` 을 넘으면 그 볼트를 버린다. ★ 독립 검토 — 볼트
      수만 세어서, 같은 호출 ID 를 되풀이하면 볼트 하나가 끝없이 자랐다(호출 20번에 값 8만 개).

    같은 키의 요청이 겹쳐 와도 볼트 하나를 나눠 쓴다(`checkout` 이 찾기와 만들기를 한 번에 한다) —
    따로 만들면 둘 다 `<PHONE_1>` 을 내고, 늦게 둔 쪽의 값이 다른 쪽 답에 복원된다.

    - 값을 든 볼트를 **시간이 되기 전에** 버렸으면(밀려났거나, 한 호출의 상한을 넘었거나, 같은 키에
      볼트가 둘 생겼으면) 그 키에 묘비를 세운다. 묘비가 있는 동안은 그 키로 볼트를 새로 만들지
      않는다. ★ 독립 검토(2차) — 버린 뒤 같은 키의 다음 요청이 `<PHONE_1>` 부터 다시 세어서,
      늦게 온 앞 요청의 답이 새 값으로 복원됐다(같은 키 · 같은 호출 ID 안에서). 묘비는 그 볼트가
      살아 있었을 만큼만 선다 — 건드릴 때마다 `ttl` 초, 길어도 만든 뒤 `max_age` 초.
    """

    def __init__(
        self,
        ttl: float,
        capacity: int,
        clock: Callable[[], float],
        *,
        max_age: float = math.inf,
        max_values: int = 100_000,
    ) -> None:
        self._ttl, self._capacity, self._clock = ttl, capacity, clock
        self._max_age = max(max_age, ttl)
        self._max_values = max_values
        self._per_call = min(max_values, _MAX_VALUES_PER_CALL)
        self._lock = threading.Lock()
        # 키 → (만료 시각, 만든 시각, 볼트, 센 값의 수). 쓸 때마다 맨 뒤로 옮긴다.
        self._entries: OrderedDict[str, tuple[float, float, Vault, int]] = OrderedDict()
        self._values = 0
        # 묘비: 키 → (풀리는 시각, 넘기지 않는 시각). 키만 든다 — 볼트 수의 네 배까지.
        self._gone: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._gone_capacity = 4 * capacity

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    @property
    def values(self) -> int:
        """들고 있는 값의 수(센 것)."""
        with self._lock:
            return self._values

    def _drop(self, key: str) -> None:
        entry = self._entries.pop(key, None)
        if entry is not None:
            self._values -= entry[3]

    def _purge(self, now: float) -> None:
        # 앞에서부터 지운다. 수명 상한에 먼저 걸린 것은 앞줄이 아닐 수 있다 — 그것은 `_live` 가
        # 꺼낼 때 지우고, 아무도 꺼내지 않아도 `ttl` 안에 앞줄에 닿는다.
        while self._entries:
            key, entry = next(iter(self._entries.items()))
            if entry[0] > now:
                break
            self._drop(key)
        while self._gone:
            key, tomb = next(iter(self._gone.items()))
            if tomb[0] > now:
                break
            del self._gone[key]

    def _bury(self, key: str, born: float, now: float) -> None:
        """값을 든 볼트를 일찍 버렸다 — 그 볼트가 살았을 동안 이 키를 다시 쓰지 않는다."""
        limit = born + self._max_age
        self._gone.pop(key, None)
        self._gone[key] = (min(now + self._ttl, limit), limit)
        while len(self._gone) > self._gone_capacity:
            self._gone.popitem(last=False)

    def _buried(self, key: str, now: float) -> bool:
        tomb = self._gone.get(key)
        if tomb is None:
            return False
        if tomb[0] <= now:
            del self._gone[key]
            return False
        # 건드리면 늘어난다(볼트와 같다) — 상한까지만.
        self._gone[key] = (min(now + self._ttl, tomb[1]), tomb[1])
        self._gone.move_to_end(key)
        return True

    def _live(self, key: str, now: float) -> tuple[float, float, Vault, int] | None:
        self._purge(now)
        entry = self._entries.get(key)
        if entry is not None and entry[0] <= now:
            self._drop(key)
            return None
        return entry

    def _hold(self, key: str, born: float, vault: Vault, size: int, now: float) -> None:
        self._drop(key)
        self._entries[key] = (min(now + self._ttl, born + self._max_age), born, vault, size)
        self._values += size

    def get(self, key: str) -> Vault | None:
        """있는 볼트를 꺼낸다(응답 쪽). 꺼내면 수명이 늘어난다 — 수명 상한까지만."""
        with self._lock:
            now = self._clock()
            entry = self._live(key, now)
            # 묘비를 먼저 본다 — 건드릴 때마다 늘어나야 한다(스트리밍 답이 이어지는 동안).
            if self._buried(key, now) or entry is None:
                return None
            self._hold(key, entry[1], entry[2], entry[3], now)
            return entry[2]

    def checkout(self, key: str) -> tuple[Vault | None, bool]:
        """볼트를 꺼내거나 새로 만든다(요청 쪽). 돌려주는 것은 (볼트, 새로 만들었는가).

        검사가 끝나면 `settle` 을 불러야 한다 — 새 볼트는 그때까지 자리만 잡고 있다. 묘비가 선
        키면 볼트가 `None` 이다 — 이 요청의 값은 두지 않는다.
        """
        with self._lock:
            now = self._clock()
            entry = self._live(key, now)
            if self._buried(key, now):
                return None, True
            if entry is not None:
                self._hold(key, entry[1], entry[2], entry[3], now)
                return entry[2], False
            vault = Vault()
            self._hold(key, now, vault, 0, now)
            return vault, True

    def settle(self, key: str, vault: Vault, *, keep: bool) -> bool:
        """검사가 끝난 볼트를 다시 세어 두거나 버린다. 두었는지를 돌려준다.

        `keep` 이 거짓이면(가린 것을 돌려주지 않은 새 볼트) 버린다. 값이 없는 볼트도 버린다 —
        가릴 것이 없던 요청이 자리를 차지하면 값을 든 볼트가 밀려난다.
        """
        with self._lock:
            now = self._clock()
            entry = self._live(key, now)
            if self._buried(key, now):
                self._drop(key)
                return False
            if entry is not None and entry[2] is not vault:
                # 검사하는 사이에 이 키의 볼트가 바뀌었다(밀려난 뒤 다른 요청이 새로 만들었다).
                # 둘 다 같은 번호의 토큰을 냈을 수 있다 — 어느 쪽도 두지 않고, 셋째도 만들지 않는다.
                self._drop(key)
                self._bury(key, entry[1], now)
                return False
            born = entry[1] if entry is not None else now
            self._drop(key)
            size = len(vault.entries)
            if not keep or size == 0:
                return False
            if size > self._per_call:
                # 이 볼트의 토큰은 이미 나갔다 — 같은 키가 `<PHONE_1>` 부터 다시 세지 않게 한다.
                self._bury(key, born, now)
                return False
            self._hold(key, born, vault, size, now)
            while len(self._entries) > self._capacity or self._values > self._max_values:
                old, (_, old_born, _, old_size) = next(iter(self._entries.items()))
                self._drop(old)
                if old_size:
                    self._bury(old, old_born, now)
            return key in self._entries


def _vault_key(payload: dict[str, Any]) -> str | None:
    """볼트를 묶는 키 — 호출 ID 와, 게이트웨이가 알려 준 호출자의 키 해시.

    ★ 독립 검토 — 호출 ID 만으로 묶어서, 게이트웨이의 다른 사용자가 남의 호출 ID 를 요청 헤더
      `x-litellm-call-id` 에 넣고 "`<PHONE_1>` 을 따라 써" 라고 보내면 그 사람의 번호가 답에
      복원됐다. 호출 ID 는 글자 그대로 쓴다(대소문자만 다른 ID 가 한 볼트를 나누지 않게).

    게이트웨이에 인증이 없으면 키 해시가 오지 않는다 — 그때는 호출 ID 만으로 묶인다(문서에 적었다).

    호출 ID 는 모양을 가리지 않는다 — 클라이언트가 UUID 가 아닌 ID 를 정해 보내도 묶는다(해시로만
    쓴다). 기록에 적는 것은 UUID 모양일 때뿐이다(`audit.call_id`).
    """
    raw = payload.get("litellm_call_id")
    if not isinstance(raw, str) or not raw:
        return None
    data = payload.get("request_data")
    owner = data.get("user_api_key_hash") if isinstance(data, dict) else None
    owner = owner if isinstance(owner, str) else ""
    material = f"{raw}\x00{owner}".encode("utf-8", "surrogatepass")
    return hashlib.blake2b(material, digest_size=20).hexdigest()


def _list_of(payload: dict[str, Any], key: str, kind: type) -> list[Any]:
    value = payload.get(key)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, kind) for item in value):
        name = "strings" if kind is str else "objects"
        raise ProxyError(400, f"{key} must be an array of {name}")
    return value


def _role(message: dict[str, Any]) -> str:
    """검사 등급을 고를 역할. 모르는 역할은 `user` 로 본다 — 가장 엄하게 검사하는 쪽이다.

    프록시는 모르는 역할을 거절한다(그대로 상류에 보내야 해서다). 여기서는 역할이 검사 등급만
    고르고, 모르는 역할은 LiteLLM 이 다른 제공자 모양으로 준 것일 수 있다.
    """
    role = str(message.get("role", ""))
    return role if role in ROLE_TO_ORIGIN else "user"


def _text_roles(texts: list[str], structured: list[dict[str, Any]]) -> list[str]:
    """`texts` 하나하나가 어느 역할의 글인지. 알 수 없으면 모두 `user` 다.

    LiteLLM 은 메시지를 차례로 돌며 문자열 본문 하나, 또는 파트 배열에서 `text` 가 있는 파트마다
    하나를 `texts` 에 넣는다. `structured_messages` 로 같은 순서를 다시 만들어 글이 **모두** 같을
    때만 그 역할을 쓴다 — 하나라도 어긋나면 짐작하지 않는다.
    """
    slots: list[tuple[str, str]] = []
    for message in structured:
        content = message.get("content")
        if isinstance(content, str):
            slots.append((_role(message), content))
        elif isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    slots.append((_role(message), part["text"]))
    if [text for _, text in slots] == texts:
        return [role for role, _ in slots]
    return ["user"] * len(texts)


def _remainders(
    structured: list[dict[str, Any]], texts: list[str], tool_calls: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """게이트웨이가 `texts` · `tool_calls` 로 옮겨 주지 **않은** 나머지 — 메시지마다 한 행.

    검사만 한다. 여기서 가릴 값이 나오면 돌려줄 자리가 없어 막는다.

    ★ 독립 검토 — `content` · `tool_calls` · `function_call` 은 "다른 데로 왔을 것" 이라고 빼기만
      해서, LiteLLM 이 옮기지 않는 모양(옛 `function_call`, 객체인 `content`, 객체가 아닌 도구
      호출)의 값이 `allow` 로 나갔다. 이제 **같은 것이 실제로 왔을 때만** 뺀다 — 글은 `texts`
      에서 하나씩, 도구 호출은 `tool_calls` 에서 차례대로 하나씩 맞춘다. 맞지 않는 것은 여기 남는다.
      `function_call` 은 늘 남긴다(LiteLLM 은 기본 설정에서 옮기지 않는다).
    ★ 독립 검토(2차) — 도구 호출을 통째로 같아야 맞는다고 봐서, 게이트웨이가 두 사본을 조금 다르게
      줄 때(Anthropic 경로는 `tool_calls` 쪽에만 `index` 를 붙이고, 기본 설정의 행은
      `extra_content` 를 뺀다) 인자에 가릴 값이 있는 도구 왕복을 모두 막았다. 이제 게이트웨이가
      되돌려 쓰는 것 — `function.name` · `function.arguments` — 이 같으면 같은 호출로 보고, 행
      쪽에만 있거나 다른 나머지 키만 여기 남겨 검사한다(`_call_residue`).
    """
    spare_texts = Counter(texts)
    next_call = 0

    def carried_text(value: object) -> bool:
        if isinstance(value, str) and spare_texts[value] > 0:
            spare_texts[value] -= 1
            return True
        return False

    def uncarried(value: object) -> object:
        """이 도구 호출에서 `tool_calls` 로 오지 않은 것 — 다 왔으면 `None`."""
        nonlocal next_call
        if next_call >= len(tool_calls) or not isinstance(value, dict):
            return value
        left = _call_residue(value, tool_calls[next_call])
        if left is not value:
            next_call += 1
        return left

    rest: list[dict[str, Any]] = []
    for message in structured:
        extra = {
            key: value
            for key, value in message.items()
            if key not in {"role", "content", "tool_calls"}
        }
        calls = message.get("tool_calls")
        if isinstance(calls, list):
            loose = [left for left in map(uncarried, calls) if left is not None]
            if loose:
                extra["tool_calls"] = loose
        elif calls is not None:
            extra["tool_calls"] = calls
        content = message.get("content")
        left: Any = None
        if isinstance(content, list):
            parts: list[Any] = []
            for part in content:
                if isinstance(part, dict) and carried_text(part.get("text")):
                    part = {key: value for key, value in part.items() if key != "text"}
                    kind = part.get("type")
                    plain = kind is None or (isinstance(kind, str) and kind in _TEXT_PART_TYPES)
                    if set(part) <= {"type"} and plain:
                        continue  # 글 파트 — 글은 `texts` 에서 검사한다
                    # ★ 독립 검토(3차) — `type` 만 남으면 값을 보지 않고 버려서
                    #   `{"type": "text 010-…", "text": "안녕"}` 의 번호가 그대로 나갔다.
                    #   아는 이름이 아니면 남겨서 검사한다.
                parts.append(part)
            left = parts or None
        elif content is not None and not carried_text(content):
            left = content
        if extra or left is not None:
            # `content` 키는 늘 둔다 — 가린 사본을 만들 때 메시지마다 `content` 가 다시 쓰이므로,
            # 키가 없으면 그것만으로 "바뀌었다" 가 된다(실제 LiteLLM 으로 확인: 도구 결과
            # 메시지의 `tool_call_id` 만 남은 자리 때문에 가릴 수 있는 요청을 막았다).
            rest.append({"role": _role(message), **extra, "content": left})
        role = message.get("role")
        if role is not None and not (isinstance(role, str) and role in ROLE_TO_ORIGIN):
            # ★ 독립 검토(3차) — 모르는 역할은 `user` 로 보고 검사 등급만 골랐을 뿐 그 값은 보지
            #   않았다. 게이트웨이는 역할을 받은 그대로 보낸다 — `{"role": "user 010-…"}` 의 번호가
            #   나갔다. 값을 따로 검사한다(가릴 값이면 돌려줄 자리가 없어 막는다).
            rest.append({"role": "user", "content": None, "role_as_sent": role})
    return rest


def _call_residue(row: dict[str, Any], sent: dict[str, Any]) -> dict[str, Any] | None:
    """행의 도구 호출 `row` 에서, `tool_calls` 로 온 `sent` 에 없는 것만 남긴다.

    같은 호출이 아니면 `row` 를 그대로 돌려준다(같은 객체 — 부른 쪽이 그것으로 가린다). 같은
    호출이고 남는 것이 없으면 `None`. 같은 호출이란 이름과 인자가 둘 다 있고 같은 것이다 — `sent`
    의 그 둘은 검사해서 가린 것을 돌려줄 수 있다. 나머지 키는 `sent` 와 값이 같으면 거기서 검사한다.
    """
    if row == sent:
        return None
    ours, theirs = row.get("function"), sent.get("function")
    if not isinstance(ours, dict) or not isinstance(theirs, dict):
        return row
    for key in ("name", "arguments"):
        if key not in ours or key not in theirs or ours[key] != theirs[key]:
            return row
    left = {
        key: value
        for key, value in row.items()
        if key != "function" and (key not in sent or sent[key] != value)
    }
    inner = {
        key: value
        for key, value in ours.items()
        if key not in {"name", "arguments"} and (key not in theirs or theirs[key] != value)
    }
    if inner:
        left["function"] = inner
    return left or None


def _item_count(payload: dict[str, Any]) -> int:
    """한 호출에 실린 항목의 수 — 목록의 길이만 센다(내용은 보지 않는다)."""
    total = 0
    for key in ("texts", "tool_calls", "tools", "images", "structured_messages"):
        value = payload.get(key)
        if isinstance(value, list):
            total += len(value)
    rows = payload.get("structured_messages")
    for row in rows if isinstance(rows, list) else ():
        if isinstance(row, dict):
            for key in ("content", "tool_calls"):
                if isinstance(row.get(key), list):
                    total += len(row[key])
    return total


def _sendable_calls(calls: list[Any]) -> bool:
    """LiteLLM 이 받아 주는 도구 호출 모양인가 — `function.name` · `function.arguments` 가 문자열.

    하나라도 아니면 LiteLLM 이 응답 전체를 오류로 본다(`fail_on_error: false` 면 통과시킨다).
    """
    for call in calls:
        function = call.get("function") if isinstance(call, dict) else None
        if not isinstance(function, dict):
            return False
        if not isinstance(function.get("name"), str) or not isinstance(
            function.get("arguments"), str
        ):
            return False
    return True


def _written_back(sent: dict[str, Any], masked: Any) -> bool:
    """가린 도구 호출이 그대로 요청에 들어가는가.

    ★ 독립 검토 — LiteLLM 은 돌려받은 호출에서 `function.name` · `function.arguments` 만 보낸 호출에
      덮어쓴다. `id` 같은 다른 키에서 가린 값은 `GUARDRAIL_INTERVENED` 로 답해도 원문이 나갔다.
    """
    if masked == sent:
        return True
    function = masked.get("function") if isinstance(masked, dict) else None
    was = sent.get("function")
    if not isinstance(function, dict) or not isinstance(was, dict):
        return False
    written = {**was, "name": function.get("name"), "arguments": function.get("arguments")}
    return masked == {**sent, "function": written}


def _add_reason(trace: dict[str, Any], headers: dict[str, str], reason: str) -> None:
    reasons = [*(trace.get("degraded_reasons") or ())]
    if reason not in reasons:
        reasons.append(reason)
    trace["degraded"] = True
    trace["degraded_reasons"] = reasons
    headers["X-Garim-Degraded"] = "true"
    headers["X-Garim-Degraded-Reasons"] = ",".join(reasons)


class GuardrailService(InspectionService):
    """`texts` · `tool_calls` · `tools` 를 검사해 가리고, 응답 쪽 호출에서 되돌린다."""

    endpoint = "litellm.guardrail"

    def __init__(
        self,
        config: GuardrailConfig | None = None,
        *,
        l1_backend: L1Backend | None = None,
        l2_backend: L2Backend | None = None,
        audit: AuditLog | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config = config or GuardrailConfig()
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
        self._vaults = _VaultStore(
            config.vault_ttl_seconds,
            config.vault_capacity,
            clock,
            max_age=config.vault_max_age_seconds,
            max_values=config.vault_max_values,
        )

    def authorize(self, request_headers: Any) -> None:
        """키를 정했으면 `x-api-key` 가 같아야 한다 — 본문을 읽기 전에 본다."""
        expected = self.config.api_key
        if expected is None:
            return
        given = request_headers.get("x-api-key") or ""
        if not hmac.compare_digest(given.encode("utf-8"), expected.encode("utf-8")):
            raise ProxyError(401, "x-api-key is missing or wrong")

    def dispatch(
        self, payload: dict[str, Any], request_headers: Any, trace: dict[str, Any]
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        return self.handle(payload, trace)

    def dispatch_too_deep(
        self, payload: dict[str, Any], request_headers: Any, trace: dict[str, Any]
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        """본문이 너무 깊다 — 읽지 않았으므로 방향도 모른다. 요청이라고 보고 막는다.

        ★ 독립 검토(2026-12-26) — HTTP 400 으로 답해서, 게이트웨이의 `fail_on_error: false` 가 그
          요청을 검사 없이 통과시켰다.
        """
        return 200, *self._refuse(trace, UNINSPECTABLE)

    def unwritable(self, trace: dict[str, Any]) -> tuple[int, dict[str, Any], dict[str, str]]:
        """만든 답을 JSON 으로 쓰지 못했다 — 여기서도 오류가 아니라 판정으로 답한다."""
        if trace.get("direction") == "response":
            return self._untouched(trace, _RESTORE_FAILED)
        trace.pop("masked", None)  # 가린 것을 돌려주지 못했다
        return 200, *self._refuse(trace, INSPECTION_FAILED)

    def handle(
        self, payload: dict[str, Any], trace: dict[str, Any] | None = None
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        trace = {} if trace is None else trace
        try:
            within_depth(payload)
        except RecursionError:
            return self.dispatch_too_deep({}, None, trace)
        trace["outcome"] = "refused"
        direction = payload.get("input_type")
        # 문자열인지 먼저 본다 — 배열이 오면 집합에 넣어 보다가 TypeError(500)가 났다.
        if not isinstance(direction, str) or direction not in {"request", "response"}:
            raise ProxyError(400, "input_type must be 'request' or 'response'")
        trace["direction"] = direction
        gateway_call = call_id(payload.get("litellm_call_id"))
        if gateway_call is not None:
            trace["call_id"] = gateway_call
        try:
            return self._answer(payload, direction, trace)
        except Exception as exc:
            # 어느 쪽인지 알고 난 뒤에는 오류로 답하지 않는다(못박은 것 5). 모양이 틀린 목록(4xx),
            # 검사할 수 없는 내용(4xx), 예상하지 못한 예외가 모두 여기로 온다.
            # ★ 독립 검토(2차) — 검사하다 난 예외는 500 이었고, 게이트웨이의 `fail_on_error: false`
            #   가 그 요청을 검사 없이 내보냈다(도구 호출 인자 안의 4,300자리 넘는 정수).
            shape = isinstance(exc, ProxyError)
            if isinstance(exc, ProxyError) and not 400 <= exc.status < 500:
                raise
            if direction == "response":
                # 되돌리지 못했다 — 오류로 답하면 게이트웨이가 이미 받은 답을 실패시킨다. 토큰을
                # 남긴 채 그대로 두라고 답한다(원문은 어디로도 가지 않는다).
                if not shape:
                    note_failure("restore", exc)
                return self._untouched(trace, UNINSPECTABLE if shape else _RESTORE_FAILED)
            if not shape:
                note_failure("inspection", exc)
            return 200, *self._refuse(trace, UNINSPECTABLE if shape else INSPECTION_FAILED)

    def _answer(
        self, payload: dict[str, Any], direction: str, trace: dict[str, Any]
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        if _item_count(payload) > _MAX_ITEMS:
            # 세기만 하고 검사하지 않는다 — 검사가 항목 수만큼 걸린다.
            if direction == "response":
                return self._untouched(trace, _TOO_MANY)
            return 200, *self._refuse(trace, _TOO_MANY)
        texts = _list_of(payload, "texts", str)
        tool_calls = _list_of(payload, "tool_calls", dict)
        # 관찰 모드는 아무것도 가리지 않는다 — 되돌릴 것도 없으므로 볼트를 두지 않는다.
        key = None if self.observe else _vault_key(payload)
        if direction == "response":
            return self._restore(texts, tool_calls, key, trace)
        return self._check(payload, texts, tool_calls, key, trace)

    @staticmethod
    def _untouched(
        trace: dict[str, Any], reason: str
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        """응답 쪽에서 되돌리지 않았다 — 답을 그대로 두라고 답한다(토큰이 남는다)."""
        trace.update(outcome="answered", audit=False, degraded_reasons=[reason])
        return 200, {"action": "NONE"}, {"X-Garim-Degraded-Reasons": reason}

    def _check(
        self,
        payload: dict[str, Any],
        texts: list[str],
        tool_calls: list[dict[str, Any]],
        key: str | None,
        trace: dict[str, Any],
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        tools = _list_of(payload, "tools", dict)
        images = _list_of(payload, "images", str)
        structured = _list_of(payload, "structured_messages", dict)

        # 받은 것을 Chat Completions 모양으로 옮긴다 — 글 하나가 메시지 하나다(일대일로 돌려준다).
        roles = _text_roles(texts, structured)
        messages: list[dict[str, Any]] = [
            {"role": role, "content": text} for role, text in zip(roles, texts, strict=True)
        ]
        calls_at: int | None = None
        if tool_calls:
            calls_at = len(messages)
            messages.append({"role": "assistant", "content": None, "tool_calls": tool_calls})
        if structured:
            messages.extend(_remainders(structured, texts, tool_calls))
        elif images:
            # 구조화된 메시지가 없으면 이미지 주소만 온다 — 첨부로 본다.
            parts = [{"type": "image_url", "image_url": {"url": url}} for url in images]
            messages.append({"role": "user", "content": parts})
        if not messages and not tools:
            trace.update(verdict="allow", outcome="answered")
            return 200, {"action": "NONE"}, {"X-Garim-Verdict": "allow"}
        if not messages:
            messages.append({"role": "user", "content": ""})
        pseudo: dict[str, Any] = {"messages": messages}
        if tools:
            pseudo["tools"] = tools

        # 같은 호출에서 다시 불리면(게이트웨이가 한 호출을 두 번 검사하게 설정했거나, 클라이언트가
        # 호출 ID 를 다시 썼거나) 앞에서 가린 값의 번호를 잇는다 — 같은 값은 같은 토큰을 받고, 두
        # 요청이 같은 번호를 서로 다른 값에 쓰지 않는다.
        vault, fresh = self._vaults.checkout(key) if key is not None else (None, True)
        returned = False
        try:
            body, headers, returned = self._judge(
                pseudo, texts, tool_calls, tools, calls_at, vault, trace, bound=key is not None
            )
        finally:
            # 새 볼트는 가린 것을 실제로 돌려준 때에만 둔다 — 막은 요청의 값을 들고 있지 않는다.
            # 이미 있던 볼트는 다시 센다(이번 검사가 값을 더했을 수 있다).
            kept = (
                self._vaults.settle(key, vault, keep=returned or not fresh)
                if key is not None and vault is not None
                else False
            )
        if returned and not kept:
            # 가려서 돌려줬지만 값을 둘 수 없었다(너무 많거나, 이 키의 볼트를 일찍 버렸다) — 답에
            # 토큰이 남는다.
            _add_reason(trace, headers, _NOT_KEPT)
        return 200, body, headers

    def _refuse(
        self, trace: dict[str, Any], reason: str, headers: dict[str, str] | None = None
    ) -> tuple[dict[str, Any], dict[str, str]]:
        """검사하지 못했거나 가린 것을 전할 수 없다 — 오류가 아니라 판정으로 답한다(못박은 것 5).

        오류(4xx · 500)로 답하면 게이트웨이의 `fail_on_error: false` 가 그 요청을 검사 없이
        내보낸다. 관찰 모드에서는 무엇이 와도 "그대로 보내라" 다 — 막았을 것이라고만 적는다.
        """
        if headers is None:
            trace.update(findings=[], attachments=[])
            headers = {}
        trace.update(verdict="block", outcome="answered")
        headers["X-Garim-Verdict"] = "block"
        _add_reason(trace, headers, reason)
        if self.observe:
            headers["X-Garim-Observe"] = "true"
            return {"action": "NONE"}, headers
        text = f"가림이 이 요청을 차단했습니다. {_REFUSALS[reason]} 사유: {reason}."
        return {"action": "BLOCKED", "blocked_reason": text}, headers

    def _judge(
        self,
        pseudo: dict[str, Any],
        texts: list[str],
        tool_calls: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        calls_at: int | None,
        vault: Vault | None,
        trace: dict[str, Any],
        *,
        bound: bool = True,
    ) -> tuple[dict[str, Any], dict[str, str], bool]:
        """검사하고 답을 만든다. 돌려주는 것은 (본문, 헤더, 가린 것을 돌려줬는가).

        `bound` 는 이 요청에 호출 ID 가 있는가 — 없으면 가려서 돌려주지 않는다.
        """
        messages = pseudo["messages"]
        # 검사할 수 없는 내용(도구 호출 인자의 겹친 키, 가림이 예약한 글자 …)이면 여기서 예외가
        # 난다 — `handle` 이 판정으로 바꿔 답한다.
        inspected = self.inspect(pseudo, vault=vault, measured=True)
        trace.update(inspected.trace())
        trace["outcome"] = "answered"
        headers = inspected.headers()
        if self.observe:
            # 관찰 모드 — 판정은 기록만 하고 아무것도 바꾸지 않는다.
            headers["X-Garim-Observe"] = "true"
            return {"action": "NONE"}, headers, False
        if inspected.verdict == "block" or inspected.outbound is None:
            body = {"action": "BLOCKED", "blocked_reason": _blocked_reason(inspected)}
            return body, headers, False

        outbound = inspected.outbound
        sent = outbound["messages"]
        new_texts = [sent[index].get("content") for index in range(len(texts))]
        new_calls = sent[calls_at].get("tool_calls") if calls_at is not None else []
        new_tools = outbound.get("tools") if tools else []
        returnable = set(range(len(texts))) | ({calls_at} if calls_at is not None else set())
        elsewhere = any(
            sent[index] != messages[index]
            for index in range(len(messages))
            if index not in returnable
        )
        shape_kept = (
            all(isinstance(text, str) for text in new_texts)
            and isinstance(new_calls, list)
            and len(new_calls) == len(tool_calls)
            and isinstance(new_tools, list)
            and len(new_tools) == len(tools)
            and set(outbound) == set(pseudo)
        )
        changed_calls = shape_kept and new_calls != tool_calls
        calls_kept = not changed_calls or (
            _sendable_calls(new_calls)
            and all(_written_back(old, new) for old, new in zip(tool_calls, new_calls, strict=True))
        )
        if elsewhere or not shape_kept or not calls_kept:
            # 가려야 할 값이 돌려줄 수 없는 자리에 있다 — 가린 것을 전할 길이 없다(못박은 것 2).
            return *self._refuse(trace, _UNRETURNABLE, headers), False

        changed_tools = new_tools != tools
        if new_texts == texts and not changed_calls and not changed_tools:
            return {"action": "NONE"}, headers, False
        if not bound:
            # ★ 독립 검토(2차) — LiteLLM 1.115.0 은 이미지 생성 경로에서 가린 글을 받고도 원문을
            #   보낸다(기록은 `mask`). 그 경로는 호출 ID 도 주지 않는다. 호출 ID 가 없으면 답에서
            #   되돌릴 수도 없다 — 가려서 돌려주지 않고 막는다(못박은 것 6).
            return *self._refuse(trace, _NO_CALL_ID, headers), False
        body: dict[str, Any] = {"action": "GUARDRAIL_INTERVENED", "texts": new_texts}
        if changed_calls:
            body["tool_calls"] = new_calls
        if changed_tools:
            body["tools"] = new_tools
        trace["masked"] = inspected.masked_counts
        return body, headers, True

    def _restore(
        self,
        texts: list[str],
        tool_calls: list[dict[str, Any]],
        key: str | None,
        trace: dict[str, Any],
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        # 응답 쪽 호출은 스트리밍 중에 여러 번 온다 — 감사 이벤트는 요청 쪽에서만 남긴다.
        trace.update(outcome="answered", audit=False)
        vault = self._vaults.get(key) if key is not None else None
        if vault is None:
            return 200, {"action": "NONE"}, {}
        missing = False
        restored: list[str] = []
        holdback: list[int] = []
        for text in texts:
            # 스트리밍이면 같은 글이 조금씩 길어져 다시 온다 — 끝의 덜 정해진 글자 수를 함께 알린다.
            # 게이트웨이는 마지막 조각에서 이 수를 무시하고 다 내보낸다.
            value, lost, held = vault.restore_stream(text)
            missing = missing or lost
            restored.append(value)
            holdback.append(held)
        new_calls: list[dict[str, Any]] = []
        # 돌려줄 수 있는 모양일 때만 도구 호출을 되돌린다 — 이름이나 인자가 문자열이 아닌 호출이
        # 하나라도 섞여 있으면 게이트웨이가 답 전체를 오류로 본다. 그때는 토큰이 남는다.
        restorable = _sendable_calls(tool_calls)
        for call in tool_calls:
            function = call.get("function")
            if restorable and isinstance(function, dict):
                arguments, lost = _restore_arguments(function["arguments"], vault)
                missing = missing or lost
                if arguments != function["arguments"]:
                    call = {**call, "function": {**function, "arguments": arguments}}
            new_calls.append(call)
        headers: dict[str, str] = {}
        if missing:
            trace["degraded_reasons"] = ["vault_restore_miss"]
            headers["X-Garim-Degraded-Reasons"] = "vault_restore_miss"
        body: dict[str, Any] = {"action": "NONE"}
        if restored != texts or new_calls != tool_calls:
            body = {"action": "GUARDRAIL_INTERVENED", "texts": restored}
            if new_calls != tool_calls:
                body["tool_calls"] = new_calls
        if any(holdback):
            body["stream_holdback_chars"] = holdback
        return 200, body, headers


def _blocked_reason(inspected: _Inspected) -> str:
    """막은 까닭 — 탐지 코드와 사유 이름만 싣는다(값은 싣지 않는다). 사용자에게 그대로 보인다."""
    codes = sorted({str(item["code"]) for item in inspected.findings})
    parts = ["가림이 이 요청을 차단했습니다."]
    if codes:
        parts.append("탐지: " + ", ".join(codes) + ".")
    if inspected.reasons:
        parts.append("사유: " + ", ".join(inspected.reasons) + ".")
    return " ".join(parts)


def build_guardrail_server(
    config: GuardrailConfig | None = None,
    *,
    host: str = "127.0.0.1",
    port: int = 8082,
    l1_backend: L1Backend | None = None,
    l2_backend: L2Backend | None = None,
    audit: AuditLog | None = None,
) -> Any:
    """가드레일 서버 — `POST /beta/litellm_basic_guardrail_api` 와 `GET /health` · `/ready` ·
    `/metrics` 만 받는다. 상류로 보내는 경로가 없다."""
    service = GuardrailService(config, l1_backend=l1_backend, l2_backend=l2_backend, audit=audit)
    return serve(
        service,
        host,
        port,
        post_paths=frozenset({GUARDRAIL_PATH}),
        not_found=f"garim guardrail serves POST {GUARDRAIL_PATH} only",
    )
