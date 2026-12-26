"""Layer orchestration for one lossless source slice."""

from __future__ import annotations

import re
import threading
import unicodedata
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from time import perf_counter
from typing import TypeVar

from garim.detect.l1 import PII_LABEL_TO_CODE, L1Backend, L1Output
from garim.detect.merge import deduplicate_streams, merge_overlaps
from garim.detect.rules import (
    detect_attacks,
    detect_common_pii,
    detect_kr_pii,
    detect_markers,
    detect_secrets,
)
from garim.detect.rules.checksum import rrn_date_sex_valid
from garim.detect.rules.secrets import aws_edge, aws_spaced_run_ends, aws_split_key
from garim.models import ContentType, Finding, Origin
from garim.normalize.chain import (
    NormalizedBundle,
    NormalizedView,
    breaks_line,
    moves_cursor_left,
    normalize,
)
from garim.normalize.offsets import to_source_span
from garim.policy.codes import L1_PII_SCALE
from garim.policy.engine import PolicyEngine
from garim.policy.schema import Limits
from garim.segment.chunk import Chunk, chunk_text


@dataclass(slots=True)
class PipelineResult:
    findings: list[Finding]
    delta: dict[str, int]
    degraded: bool
    latency_ms: dict[str, float]
    # ★ §3.6 은 모델 로드 실패 / 추론 예외 / 지연 초과를 별개 행으로 나열하고
    #   "조용한 성능 저하가 구 프로젝트에서 문제였다"고 적었다. bool 하나로는
    #   호출자가 무엇이 degraded 인지 알 수 없다.
    degraded_reasons: list[str] = field(default_factory=list)


_T = TypeVar("_T")
# L1 창을 `max_length` 보다 이만큼 작게 자른다 — 특수 토큰 · 잘라 낸 조각을 다시 토큰화할 때의 차이.
_WINDOW_MARGIN = 8


def l1_windows(text: str, backend: object, *, chunk_size: int, chunk_overlap: int) -> list[Chunk]:
    """L1 이 한 번에 받는 창으로 정규화본을 나눈다 — 제품 경로와 오프라인 평가가 같이 쓴다.

    ★ 0.1.6 재검토 — 청크는 **원문** 토큰 수로 자르는데 L1 에는 **정규화본** 을 넣는다. NFKC 로
      한 글자가 18글자가 되는 U+FDFA 40개를 앞에 붙이면 정규화본이 512토큰을 넘었고, 백엔드는
      `truncation=True` 로 뒤를 조용히 버렸다 — 이름이 가려지지 않았고 degraded 도 아니었다. 이제
      정규화본을 백엔드의 `max_length` 에 맞춰 다시 나눈다. 창을 따로 토큰화하면 경계에서 토큰이
      늘 수 있어 `_WINDOW_MARGIN` 만큼 여유를 둔다. 토크나이저가 없는 백엔드는 `chunk_size` 를
      문자 예산으로 쓴다(`chunk_text`).
    ★ 0.1.6 3차 재검토 — 정규화본 전체가 한 창에 들어가도 여유만큼 작은 창으로 나눠, 꽉 찬 청크가
      전부 두 번씩 돌았다(510 토큰 > 502). 전체가 들어가면 한 창이다 — 전체를 토큰화한 것이 L1 이
      받는 토큰 그대로다.
    """
    tokenizer = getattr(backend, "tokenizer", None)
    max_length = getattr(backend, "max_length", None)
    if tokenizer is not None and isinstance(max_length, int) and max_length > _WINDOW_MARGIN:
        whole = chunk_text(text, chunk_size=max_length, chunk_overlap=0, tokenizer=tokenizer)
        if len(whole) == 1:
            return whole
        size = max_length - _WINDOW_MARGIN
    else:
        size, tokenizer = chunk_size, None
    overlap = min(chunk_overlap, size // 4)
    return chunk_text(text, chunk_size=size, chunk_overlap=overlap, tokenizer=tokenizer)


@dataclass(slots=True)
class L1Budget:
    """검사 하나의 조각들이 나눠 쓰는 것 — 첫 창 밖에 더 돌릴 창 수와, L1 자리를 기다릴 시간.

    `windows` 를 다 쓰면 `exhausted`. `wait_seconds` 는 기다린 만큼 줄고 다시 늘지 않는다 — 멈춘
    백엔드에 긴 글을 보내도 검사 하나가 자리를 기다리는 시간은 모두 더해 `limits.l1_wait_ms` 다.

    조각마다 첫 창은 조각 상한(`limits.max_l1_chunks`, `_select_l1_jobs` 가 조각을 고르게
    고른다)이 세고, 정규화본이 창 하나를 넘는 조각의 나머지 창을 이 예산이 센다(같은
    `max_l1_chunks` 개).
    시간 제한은 창 수에 비례한다 — 검사 하나의 L1 은 창 많아야 `2 × max_l1_chunks` 개다.

    ★ 0.1.6 4차 — 상한을 원문 조각 수에만 걸어서, 정규화로 18배가 되는 U+FDFA 로 채운 입력은
      조각 128개가 창 2,688개(21배)가 되었다. 조각마다의 시간 제한도 창 하나 기준이라, 느린
      백엔드에서는 이름이 든 조각이 시간 초과로 버려져 가려지지 않은 채 allow 였다.
    ★ 0.1.6 5차 재검토 — 창을 모두 조각 상한에서 빼자, `…` · `㈜` 하나로 창이 둘이 되는 평범한
      긴 글(6.2만 자부터)이 상한을 반만 써서 warn · degraded 가 되었고, 긴 system 글이 창을 다
      써서 짧은 user 글의 이름은 L1 을 거치지 않았다(3차본은 가렸다).
    """

    windows: int
    wait_seconds: float
    exhausted: bool = False


def l1_wait_seconds(limits: Limits) -> float:
    """검사 하나가 L1 자리를 기다릴 수 있는 시간(`limits.l1_wait_ms`) — 잠금이 받는 데까지다."""
    return min(limits.l1_wait_ms, threading.TIMEOUT_MAX * 1000) / 1000


class L1BusyError(RuntimeError):
    """L1 을 시작하지 못했다 — 이 파이프라인의 앞선 추론이 아직 돌거나, 백엔드에 빈 자리가 없다."""


class _Ticket:
    """자리를 청한 추론 하나. `called` 는 자리를 받을 때 풀린다 — 기다리는 쪽이 여기서 잔다."""

    __slots__ = ("called", "key")

    def __init__(self, key: int) -> None:
        self.key = key
        self.called = threading.Lock()
        self.called.acquire()


class _SlotQueue:
    """백엔드마다 추론 자리 `cap` 개와, 자리를 기다리는 줄.

    `lines[key]` 는 (자리를 쥔 번호표, 기다리는 번호표) 다. 번호표의 상태는 어느 쪽에 들어 있느냐가
    전부라, `release` 는 몇 번을 불러도, 어느 때에 불러도 된다. 자리는 `_hand_over` 한 곳에서만,
    줄의 맨 앞에게 바로 넘어간다 — 새로 온 요청이 앞지르지 못하고, 받는 하나만 깨운다.

    id(백엔드) 로 센다 — 도는 워커와 기다리는 쪽이 백엔드를 붙잡고 있으므로 줄이 빌 때까지 id 가
    바뀌지 않는다. 예산을 넘겨 버려진 추론도 끝날 때까지 자리를 쥔다.
    """

    def __init__(self, cap: int) -> None:
        self.cap = cap
        self.lines: dict[int, tuple[set[_Ticket], deque[_Ticket]]] = {}
        self._lock = threading.Lock()

    def acquire(self, ticket: _Ticket, budget: L1Budget) -> bool:
        """자리를 잡으면 True. 없으면 `budget.wait_seconds` 까지 기다리고, 기다린 만큼을 뺀다."""
        if self.enter(ticket, wait=budget.wait_seconds > 0):
            return True
        if budget.wait_seconds <= 0:
            return False
        started = perf_counter()
        try:
            called = self._sleep(ticket, budget.wait_seconds)
        finally:
            budget.wait_seconds = max(budget.wait_seconds - (perf_counter() - started), 0.0)
        if called:
            return True
        budget.wait_seconds = 0.0  # 시계의 오차로 남은 조각을 다음 조각이 다시 기다리지 않게
        return self.settle(ticket)

    def _sleep(self, ticket: _Ticket, seconds: float) -> bool:
        """자리를 받을 때까지 잔다. 시간 안에 받지 못하면 False."""
        return ticket.called.acquire(timeout=seconds)

    def enter(self, ticket: _Ticket, *, wait: bool) -> bool:
        """빈 자리가 있으면 잡고 True. 없으면 False 이고, `wait` 이면 줄 끝에 선다."""
        with self._lock:
            holding, waiting = self.lines.setdefault(ticket.key, (set(), deque()))
            if not wait and len(holding) >= self.cap:
                return False
            waiting.append(ticket)
            self._hand_over(holding, waiting)
            return ticket in holding

    def settle(self, ticket: _Ticket) -> bool:
        """기다리기를 그만둔다. 그 사이 자리를 받았으면 True — 쓰거나 `release` 로 넘긴다."""
        with self._lock:
            line = self.lines.get(ticket.key)
            if line is not None and ticket in line[0]:
                return True
            self._remove(ticket)
            return False

    def release(self, ticket: _Ticket) -> None:
        """자리를 내놓거나 줄에서 빠진다. 둘 다 아니면 아무 일도 없다."""
        with self._lock:
            self._remove(ticket)

    def _remove(self, ticket: _Ticket) -> None:
        line = self.lines.get(ticket.key)
        if line is None:
            return
        holding, waiting = line
        if ticket in holding:
            holding.remove(ticket)
        elif ticket in waiting:
            waiting.remove(ticket)
        self._hand_over(holding, waiting)
        if not holding:  # 자리가 비면 줄도 비어 있다
            del self.lines[ticket.key]

    def _hand_over(self, holding: set[_Ticket], waiting: deque[_Ticket]) -> None:
        while waiting and len(holding) < self.cap:
            ticket = waiting.popleft()
            holding.add(ticket)
            ticket.called.release()


# 상한은 프록시의 동시 요청을 받을 만큼 두되, 끝나지 않는 백엔드가 스레드를 끝없이 쌓지 못하게 한다.
MAX_INFLIGHT_PER_BACKEND = 8
_SLOTS = _SlotQueue(MAX_INFLIGHT_PER_BACKEND)


def _call_with_deadline(
    func: Callable[[float], _T],
    budget_seconds: float,
    *,
    gate: threading.Lock,
    wait: L1Budget,
    on_timeout: Callable[[int | None], None] | None = None,
    owner: object | None = None,
) -> _T:
    """`budget_seconds` 안에 결과를 못 받으면 포기한다 — §3.6.

    ★ 회귀 — `ThreadPoolExecutor` 를 쓰면 안 된다.

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(...)
            l1_findings = future.result(timeout=budget)   # TimeoutError 발생
        # ← 여기서 __exit__ 가 shutdown(wait=True) 로 폭주 워커를 join 한다

    `future.result()` 가 제때 터져도 `with` 블록을 빠져나가며 스레드가 끝날 때까지
    기다렸다. 실행으로 확인: 예산 100ms 에 3초 자는 백엔드를 물리면 **실제 3,003ms**
    를 쓰고도 `degraded_reasons=['l1_timeout']` 로 "타임아웃했다"고 보고했다.
    예산의 30배를 블로킹한 것이라 §7.1.3 의 p50 300ms / p95 700ms 를 어떤 구현으로도
    지킬 수 없었다.

    파이썬에는 임의의 스레드를 안전하게 죽이는 방법이 없다. 대신 파이프라인마다
    gate 하나만 허용한다. 타임아웃 난 워커가 끝나기 전에는 다음 추론을 시작하지
    않아 공격자가 타임아웃 호출마다 새 백그라운드 추론을 쌓을 수 없다. ONNX
    백엔드는 `cancel_current()` 로 ORT RunOptions 종료도 함께 요청한다.

    ★ 전수 검토(2026-10-28) — 프록시는 요청마다 Inspector(= 파이프라인 · gate)를 새로 만들고
      백엔드만 공유한다. 그래서 gate 의 상한이 요청 하나 안에서만 걸렸고, 느린 플러그인
      백엔드에 동시 요청 12개를 보내면 버려진 추론 12개가 살아 있었다. 처음 고친 판은 시간
      초과 **뒤에** 세어서 한꺼번에 몰린 요청은 다 통과했다(재검토). 이제 `owner`(백엔드)마다
      도는 추론을 **시작 전에** 세고 상한이면 시작하지 않는다(`l1_busy`).

    ★ 2026-12-26 — 상한이면 바로 포기하므로(0.1.3 부터), 50ms 걸리는 백엔드에 동시 요청 12개를
      보내면 4개는 이름이 든 원문이 allow 로 나간다. 정책에 `limits.l1_wait_ms` 를 적으면 자리를
      기다린다(`_SlotQueue`). 기본은 여전히 기다리지 않는다 — 켜면 오히려 덜 가리는 기계가 있다
      (까닭은 그 필드에 적었다). 배포하지 않은 첫 판(f33a7a9)은 기다린 시간을 추론의 예산에서 뺐다 —
      늦게 자리를 잡은 요청이 끝낼 수 없는 추론을 시작해 시간 초과가 나고, 그 추론이 자리를 쥐고
      있어 기다리지 않는 판이라면 가렸을 다음 요청까지 놓쳤다. 그래서 둘을 나눈다: 기다림은
      `wait`(검사 하나가 나눠 쓴다)에서만 빼고, `budget_seconds` 는 추론이 시작될 때부터 잰다.
      `func` 는 그 끝 시각을 받는다.

    자리와 gate 를 잡는 순서는 기다리느냐로 갈린다. 기다리지 않는 검사는 0.3.0 처럼 자리부터 본다 —
    상한이면 gate 를 건드리지 않고 `l1_busy` 다. 기다리는 검사는 gate 부터 잡는다 — 앞선 추론이 도는
    파이프라인은 자리를 받아도 시작할 수 없으니 줄에 서지 않고 바로 `l1_busy` 다.

    ★ 같은 날의 검토 — 처음에는 기다리지 않는 검사도 gate 부터 잡아서, 상한에 닿은 검사를 Ctrl-C 로
      끊으면 gate 가 잠긴 채 남을 수 있었다(신호 40,048번에 330번, 0.3.0 은 0번). 그 `Inspector` 는
      다시는 L1 을 돌지 않고 이름을 그대로 내보낸다.
    """
    slots = _SLOTS
    ticket = None if owner is None else _Ticket(id(owner))
    box: dict[str, object] = {}
    gated = False
    # 자리와 gate 를 내놓을 쪽 — 이것을 먼저 잡은 한쪽만 내놓는다. `start()` 가 스레드를 띄운 뒤에
    # Ctrl-C 로 끊기면 부른 쪽과 워커가 저마다 내놓아, 그 사이 다음 검사가 잡은 gate 까지 풀렸다.
    claim = threading.Lock()

    def no_slot() -> bool:
        nonlocal ticket
        if ticket is None or slots.acquire(ticket, wait):
            return False
        ticket = None  # 자리에도 줄에도 없다 — 내놓을 것이 없으니 줄의 잠금을 다시 잡지 않는다
        return True

    def give_back() -> None:
        """든 것을 모두 내놓는다 — 도중에 끊겨도 다시 부르면 나머지를 내놓는다."""
        nonlocal gated
        if gated:
            gated = False
            gate.release()
        if ticket is not None:
            slots.release(ticket)

    def runner() -> None:
        if not claim.acquire(blocking=False):
            return  # 부른 쪽이 이미 그만두었다
        try:
            box["value"] = func(deadline)
        except BaseException as exc:  # 워커의 예외를 호출자 스레드로 옮긴다
            box["error"] = exc
        finally:
            give_back()

    may_wait = wait.wait_seconds > 0
    try:
        if not may_wait and no_slot():
            raise L1BusyError("too many L1 inferences in flight on this backend")
        gated = gate.acquire(blocking=False)
        if not gated or (may_wait and no_slot()):
            give_back()  # 빈손으로 알린다 — 여기서 끊기면 아래에서 한 번 더 내놓는다
            raise L1BusyError("previous L1 inference is still running, or no slot came free")
        worker = threading.Thread(target=runner, daemon=True, name="garim-l1")
        deadline = perf_counter() + budget_seconds
        worker.start()
    except BaseException:
        if claim.acquire(blocking=False):
            give_back()
        raise
    worker.join(budget_seconds)
    if worker.is_alive():
        if on_timeout is not None:
            try:
                # 워커 id 를 넘긴다 — 백엔드를 공유하는 다른 요청의 추론을 끊지 않는다.
                on_timeout(worker.ident)
            except Exception:
                pass  # cancellation is best-effort; timeout semantics must remain stable
        raise TimeoutError("L1 inference exceeded its budget")
    error = box.get("error")
    if error is not None:
        raise error  # type: ignore[misc]
    return box["value"]  # type: ignore[return-value]


# ★ 키 뒤 공백은 줄 안에서만, YAML 키는 탐욕 매치 뒤 코드에서 공백을 뗀다. 게으른 키와 `\s*`
#   가 겹쳐 `'{"a":\n' + ' ' * 1500 + '1}'` 에 8초(세제곱)가 걸렸다(5차 검토).
_STRUCTURED_KEY = re.compile(
    r"""(?m)(?:["'](?P<json>[^"'\r\n]+)["'][ \t]*:|^[ \t]*(?P<yaml>[^\s#:][^#\r\n:]*):)"""
)


# 모델이 개체로 잘못 읽을 수 있는 필드 이름 — `user_name` · `phone` · `address.home`.
# 줄 머리의 `{"phone"` · `- phone` 처럼 앞에 붙은 기호는 뗀다.
_FIELD_NAME = re.compile(r"[ \t{\[,?\"'-]*(?P<name>[A-Za-z_$][\w$.\-]*)[\"']?", re.ASCII)


def _structured_key_spans(text: str) -> list[tuple[int, int]]:
    """콜론 앞의 필드 이름 자리.

    ★ 0.2.0 검토 — 콜론 앞이면 무엇이든 키로 보았다. `홍길동: 배송이 안 왔어요` 같은 대화 기록이
      `structured` 로 분류되어, 말한 사람의 이름이 모두 그대로 나갔다(`{"홍길동": 95}` 도 같다).
      영문 필드 이름만 뺀다.
    """
    spans: list[tuple[int, int]] = []
    for match in _STRUCTURED_KEY.finditer(text):
        group = "json" if match.group("json") is not None else "yaml"
        start, end = match.span(group)
        while end > start and text[end - 1] in " \t":
            end -= 1
        if field := _FIELD_NAME.fullmatch(text, start, end):
            spans.append(field.span("name"))
    return spans


def _is_digit_identifier(finding: Finding) -> bool:
    """숫자 경계로 끝나는 식별 번호 — 카드 · 전화와 한국 식별 번호."""
    return finding.code.startswith("L-KR-") or finding.code in ("L-CM-01", "L-CM-02")


def _is_pii_finding(finding: Finding) -> bool:
    """Only PII identifiers are noise in a structured/code key.

    Secret and attack findings must survive even when their bytes happen to occupy a
    mapping key.  Treating ``key_exclude`` as a blanket span filter allowed API keys used
    as dictionary keys to bypass the DLP boundary.
    """

    return finding.code.startswith(("L-KR-", "L-CM-", "L-CT-"))


def _code_identifier_spans(text: str, allowlist: list[str]) -> list[tuple[int, int]]:
    """Locate allow-listed assignment keys without suppressing matching values."""

    names = sorted({name for name in allowlist if name}, key=len, reverse=True)
    if not names:
        return []
    pattern = re.compile(
        rf"(?m)(?<![\w])(?P<name>{'|'.join(re.escape(name) for name in names)})"
        r"(?![\w])(?=\s*(?::|=(?!=)))"
    )
    return [match.span("name") for match in pattern.finditer(text)]


# 손실 스트림에서 이어 붙은 주민 · 외국인번호가 원문에서 공백 · 하이픈으로만 나뉘어 있었는가.
_SPLIT_IDENTIFIER = re.compile(r"\d{6}[\s\-]{1,5}[1-8]\d{6}")


def _evasion_codes(bundle: NormalizedBundle, stream: str) -> list[str]:
    codes: list[str] = []
    if stream in {"base64", "hex"}:
        codes.append("A-ENC-01")
    if bundle.delta["zero_width"] or bundle.delta["tag_chars"]:
        codes.append("A-ENC-02")
    if bundle.delta["homoglyph"]:
        codes.append("A-ENC-03")
    if bundle.delta["jamo_composed"]:
        codes.append("A-KO-01")
    if bundle.delta["hanja"]:
        codes.append("A-KO-04")
    if stream in {"nospace", "stripped"} and bundle.delta["space"]:
        codes.append("A-KO-05")
    if stream == "detensified":
        codes.append("A-KO-07")
    if bundle.delta["nfkc"]:
        codes.append("A-MISC-01")
    return codes


def attack_code_for(label: str, *, origin: Origin, normalized_text: str) -> str:
    """Map a model's 4-way attack label to a project attack code (L1 and L2 share it)."""
    if label == "INJECTION":
        # ★ origin 으로 끄지 않는다(§2.5b). 강등은 정책층이 trust_declared 를 보고 한다.
        return "A-INJ-02" if origin in ("retrieved", "tool") else "A-INJ-01"
    if label == "JAILBREAK":
        lexical = detect_attacks(normalized_text, origin=origin)
        return "A-JB-01" if any(item.code == "A-JB-01" for item in lexical) else "A-JB-02"
    if label == "SYSTEM_LEAK":
        return "A-LEAK-01"
    raise ValueError(f"not an attack label: {label!r}")


def _trim_span_whitespace(span: tuple[int, int], text: str) -> tuple[int, int]:
    start, end = span
    while start < end and text[start].isspace():
        start += 1
    while end > start and text[end - 1].isspace():
        end -= 1
    return start, end


class DetectionPipeline:
    def __init__(self, policy: PolicyEngine, l1_backend: L1Backend | None = None) -> None:
        self.policy = policy
        self.l1_backend = l1_backend
        self._l1_gate = threading.Lock()

    def _cancel_l1(self, thread_id: int | None = None) -> None:
        cancel = getattr(self.l1_backend, "cancel_current", None)
        if callable(cancel):
            cancel(thread_id)

    def _scan_view(
        self,
        view: NormalizedView,
        *,
        source_text: str,
        origin: Origin,
        stream: str,
    ) -> list[Finding]:
        aws_edges = None
        if view.spaced is not None:
            # ★ 0.1.6 6차 — 공백을 지운 보기에서는 이웃 낱말이 키에 붙는다. ★ 7차: 키 바깥이
            #   경계인지와 키를 나눈 꼴인지는 공백이 있던 정규화본에서 본다(원문은 보이지 않는
            #   글자 · 이스케이프 · `\u0041` 때문에 조각 길이와 이웃이 달랐다).
            spaced_text, places, gaps = view.spaced

            def symbol(index: int) -> bool:
                first, last = view.interval_map[index]
                return any(
                    unicodedata.category(char) in ("No", "Nl", "So")
                    for char in source_text[first:last]
                )

            def aws_edges(start: int, end: int) -> bool:
                begin, finish = places[start], places[end - 1] + 1
                digits = any(char.isdigit() for char in view.text[start + 4 : end])
                piece = spaced_text[begin:finish]
                # 이웃 글자가 원문에서 `①` · `²` 이면 NFKC 가 숫자 · 글자로 바꾼 것이다 — 경계다
                opened = start > 0 and places[start - 1] + 1 == begin and symbol(start - 1)
                closed = end < len(places) and places[end] == finish and symbol(end)
                if not digits and len(piece.split()) > 1:
                    # 띄어 쓴 글자만인 키는 띄어 쓴 글자가 키 앞뒤로 이어지면 머리말이다
                    if not aws_spaced_run_ends(view.text, gaps, start, end):
                        return False
                return aws_edge(
                    spaced_text, begin, finish, opened=opened, closed=closed
                ) and aws_split_key(piece, digits=digits)

        local = (
            detect_kr_pii(view.text, rrn_anchor=self.policy.config.rules.rrn_anchor)
            + detect_common_pii(view.text)
            + detect_secrets(view.text, aws_edges=aws_edges)
            + detect_markers(
                view.text, score_threshold=self.policy.config.rules.marker_score_threshold
            )
            + detect_attacks(view.text, origin=origin)
        )
        for pattern, compiled in self.policy.custom_patterns:
            for match in compiled.finditer(view.text):
                if match.start() < match.end():  # 길이 0 탐지는 마스킹을 멈춘다(스키마도 막는다)
                    local.append(
                        Finding(pattern.code, match.span(), 0.9, "L0", pattern.name, custom=True)
                    )

        mapped: list[Finding] = []
        source_len = len(source_text)
        for finding in local:
            source_span = to_source_span(finding.span, view.interval_map, source_len)
            if stream == "stripped" and finding.code == "L-SEC-05":
                # ★ 0.1.6 9차 재검토 — 지운 글은 덮어써 화면에 없는 진행 줄까지 이어 붙여
                #   `token 47% 3902/9999` 를 고엔트로피 시크릿으로 잡았다. ★ 10차: 9차는 이
                #   보기에서 AWS 키만 받아, 한 줄 지우기(`ESC[1K`) 앞뒤로 나눈 전화 · 카드 · 키를
                #   놓쳤다(8차는 잡았다) — 고엔트로피 하나만 받지 않는다.
                continue
            if (
                stream == "stripped"
                and _is_pii_finding(finding)
                and (
                    moves_cursor_left(drawn := source_text[source_span[0] : source_span[1]])
                    or (_is_digit_identifier(finding) and breaks_line(drawn))
                )
            ):
                # ★ 0.1.6 11차 재검토 — 이 보기는 커서 이동을 따르지 않아, zsh 가 기록을 되부르며
                #   공통 앞부분 뒤로 커서를 되돌리고(`ESC[9D`) 새 꼬리를 그린 출력에서 옛 꼬리와 새
                #   꼬리의 숫자를 이어 카드로 가렸다(`ls 4111 1111␛[9D1111 1111`, 9차 · 0.1.5 는
                #   허용). 왼쪽 이동(CSI `D`)을 건너 이어진 개인 식별 번호는 받지 않는다 — 공백이
                #   있는 시퀀스만 지운 보기와 화면 보기(`terminal`)는 그대로 본다. ★ 12차: CR · 열 ·
                #   위치 이동까지 건너뛰어, 줄을 넘겨 다시 그린 tmux · node · zsh 출력과 CR +
                #   지우기로 나눈 값(`010-1234-\r␛[K5678`)을 놓쳤다 — 둘은 이 보기에서만 이어진다.
                #   ★ 13차: 줄바꿈을 건너 이어진 숫자 식별 번호(카드 · 전화 · 한국 식별 번호)도 받지
                #   않는다 — node REPL 이 지운 결과 미리보기와 다음 줄의 결과(`43200000 …
                #   \r\r\n43200000`)를 이어 카드로 가렸다. 메일 · IP 는 앞 줄까지 늘어난 한 덩어리가
                #   그 값을 덮는 유일한 탐지라(tmux 창의 메일) 그대로 받는다.
                continue
            if stream in {"nospace", "stripped", "detensified"}:
                # 손실 스트림이다 — 체크섬 없이 형태만 맞은 식별자는 채택하지 않고,
                # 나머지는 신뢰도를 깎는다(§2.3).
                if finding.rule in ("secret_assignment", "korean_password_phrase"):
                    # ★ 재검토 — 공백을 지우면 `Password: at least 8 characters` 가 값 하나가 되어
                    #   block 됐다. 대입 꼴은 원문 · 정규화 스트림에서만 받는다.
                    continue
                if finding.code == "L-KR-08":
                    # ★ 공백을 지우면 날짜 · 시각 · 금액이 붙어 계좌 모양이 된다
                    #   (`입금 확인: 2025 01 15 1200` → 12자리). 계좌는 원문 · 정규화
                    #   스트림에서만 받는다(전수 검토).
                    continue
                split = _SPLIT_IDENTIFIER.fullmatch(source_text[source_span[0] : source_span[1]])
                if finding.code in {"L-KR-01", "L-KR-02"} and finding.confidence < 1.0:
                    if not split:
                        continue
                    # ★ 앵커가 있는 주민 · 외국인번호를 줄바꿈 · 띄어쓰기로 나누면(`주민번호
                    #   900101\n1234569`) 이 스트림만 보는데, 여기서 버려 통째로 나갔다(전수 검토).
                    #   2020년 10월 이후 번호는 체크섬이 없어 앵커가 유일한 길이다.
                else:
                    finding = replace(finding, confidence=finding.confidence * 0.8)
            mapped.append(
                replace(
                    finding,
                    span=source_span,
                    decoded_from=view.decoded_from,
                    stream=stream,
                )
            )
        return mapped

    def _l1_windows(self, text: str) -> list[Chunk]:
        """L1 이 한 번에 받는 창으로 정규화본을 나눈다(`l1_windows`)."""
        limits = self.policy.config.limits
        return l1_windows(
            text,
            self.l1_backend,
            chunk_size=limits.chunk_size,
            chunk_overlap=limits.chunk_overlap,
        )

    def _l1_findings(
        self,
        bundle: NormalizedBundle,
        *,
        origin: Origin,
        content_type: ContentType,
        deadline: float | None = None,
        windows: list[Chunk] | None = None,
    ) -> list[Finding]:
        assert self.l1_backend is not None
        norm = bundle.norm.text
        findings: list[Finding] = []
        # 공격 라벨마다 가장 확신하는 창 — 창마다 따로 판정한 것과 같다(스팬은 세그먼트 전체라
        # 병합이 하나로 합친다).
        attacks: dict[str, tuple[float, L1Output]] = {}
        for window in self._l1_windows(norm) if windows is None else windows:
            if deadline is not None and perf_counter() > deadline:
                # 호출자는 이미 시간 초과로 L0 결과를 냈다 — 버려진 워커가 다음 창을 돌지 않는다.
                raise TimeoutError("L1 window budget exhausted")
            output = self.l1_backend.infer(
                window.text,
                normalization_delta=bundle.delta,
                origin=origin,
                content_type=content_type,
            )
            output.validate(len(window.text))
            for entity in output.entities:
                code = PII_LABEL_TO_CODE.get(entity.label)
                if code is None:
                    continue
                norm_span = (entity.span[0] + window.start, entity.span[1] + window.start)
                span = to_source_span(norm_span, bundle.norm.interval_map, len(bundle.raw.text))
                span = _trim_span_whitespace(span, bundle.raw.text)
                if span[0] == span[1]:
                    continue
                rule = "ner"
                if code in {"L-KR-01", "L-KR-02"}:
                    entity_text = norm[norm_span[0] : norm_span[1]]
                    rule = "rrn_ctx" if rrn_date_sex_valid(entity_text) else "ner_over_format_fail"
                findings.append(
                    Finding(code, span, entity.score * L1_PII_SCALE[code], "L1", rule, stream="l1")
                )
            attack_label, attack_score = max(
                output.attack_probabilities.items(), key=lambda item: item[1]
            )
            if attack_label != "NONE" and attack_score > attacks.get(attack_label, (-1.0,))[0]:
                attacks[attack_label] = (attack_score, output)

        thresholds = self.policy.config.thresholds
        span = to_source_span((0, len(norm)), bundle.norm.interval_map, len(bundle.raw.text))
        for attack_label, (attack_score, output) in attacks.items():
            code = attack_code_for(attack_label, origin=origin, normalized_text=norm)
            evasion: list[str] = []
            if output.romanized_evasion >= thresholds.romanized_evasion:
                evasion.append("A-KO-03")
            if output.honorific_social_engineering >= thresholds.honorific_social_engineering:
                evasion.append("A-KO-06")
            findings.append(
                Finding(code, span, attack_score, "L1", "classifier", evasion=evasion, stream="l1")
            )
        return findings

    def scan(
        self,
        text: str,
        *,
        origin: Origin,
        content_type: ContentType,
        segment_idx: int,
        source_offset: int = 0,
        use_l0: bool = True,
        use_l1: bool = True,
        l1_budget: L1Budget | None = None,
    ) -> PipelineResult:
        started = perf_counter()
        normalization_started = perf_counter()
        bundle = normalize(text)
        normalization_ms = (perf_counter() - normalization_started) * 1000

        l0_started = perf_counter()
        all_l0: list[Finding] = []
        if use_l0:
            raw_findings = self._scan_view(
                bundle.raw, source_text=text, origin=origin, stream="raw"
            )
            all_l0.extend(raw_findings)
            all_l0.extend(
                self._scan_view(bundle.norm, source_text=text, origin=origin, stream="norm")
            )
            all_l0.extend(
                self._scan_view(bundle.nospace, source_text=text, origin=origin, stream="nospace")
            )
            if bundle.detensified.text != bundle.norm.text:
                all_l0.extend(
                    self._scan_view(
                        bundle.detensified,
                        source_text=text,
                        origin=origin,
                        stream="detensified",
                    )
                )
            for decoded in bundle.decoded:
                all_l0.extend(
                    self._scan_view(
                        decoded,
                        source_text=text,
                        origin=origin,
                        stream=decoded.name,
                    )
                )
        l0_findings = deduplicate_streams(all_l0, self.policy.mode_for, text)
        l0_findings = [
            replace(
                finding,
                evasion=sorted(set(finding.evasion + _evasion_codes(bundle, finding.stream)))
                if finding.normalized_only
                else finding.evasion,
            )
            for finding in l0_findings
        ]
        l0_ms = (perf_counter() - l0_started) * 1000

        l1_findings: list[Finding] = []
        l1_ms = 0.0
        degraded = False
        degraded_reasons: list[str] = []
        # `use_l1=False` 는 호출자가 L1 예산을 다 쓴 경우다(§3.6, api.py 의
        # max_l1_chunks). L0 는 그대로 돌고, degraded 보고는 호출자가 한다.
        windows: list[Chunk] = []
        if self.l1_backend is not None and use_l1:
            windows = self._l1_windows(bundle.norm.text)
            if l1_budget is not None and len(windows) > 1:
                extra = len(windows) - 1  # 첫 창은 조각 상한이 센다
                if extra > l1_budget.windows:
                    windows = windows[: 1 + max(l1_budget.windows, 0)]
                    l1_budget.exhausted = True  # 남은 창은 호출자가 degraded 로 알린다
                l1_budget.windows -= len(windows) - 1
        if windows:
            l1_started = perf_counter()
            limits = self.policy.config.limits
            budget = limits.l1_timeout_ms / 1000 * len(windows)
            waiting = L1Budget(0, l1_wait_seconds(limits)) if l1_budget is None else l1_budget
            try:
                l1_findings = _call_with_deadline(
                    lambda deadline: self._l1_findings(
                        bundle,
                        origin=origin,
                        content_type=content_type,
                        deadline=deadline,
                        windows=windows,
                    ),
                    budget,
                    gate=self._l1_gate,
                    wait=waiting,
                    on_timeout=self._cancel_l1,
                    owner=self.l1_backend,
                )
            except TimeoutError:
                # ★ §3.6 — 예산 초과면 L0 결과를 채택하고 degraded 로 알린다.
                degraded = True
                degraded_reasons.append("l1_timeout")
            except L1BusyError:
                degraded = True
                degraded_reasons.append("l1_busy")
            except KeyboardInterrupt:
                raise
            except BaseException as exc:
                # ★ 전수 검토 — 백엔드가 `sys.exit()` 를 부르면 검사 전체가 끝나 CLI 가 0 으로
                #   나갔다(주민번호가 든 입력에서도). 백엔드 경계에서는 SystemExit · 사용자
                #   정의 BaseException 도 실패다(재검토).
                degraded = True
                degraded_reasons.append(f"l1_error:{type(exc).__name__}")
            l1_ms = (perf_counter() - l1_started) * 1000

        accepted = [
            finding
            for finding in l0_findings + l1_findings
            if self.policy.accepts(finding, content_type, origin=origin)
        ]
        type_policy = self.policy.config.content_type_policy.get(content_type)
        if type_policy is not None and type_policy.key_exclude:
            # ★ 키 제외는 **L1** 의 문맥 개체에만 건다. 키 이름(`user_name` · `phone`)을
            #   개체로 읽는 것은 모델뿐이다. 초판은 L0 형식 탐지까지 지워서
            #   `{"ids": {"900101-…": "x"}}` 처럼 체크섬이 맞는 주민번호가 키 자리에 있으면
            #   그대로 통과했다 — 그건 이름이 아니라 값이다.
            key_spans = _structured_key_spans(text)
            accepted = [
                finding
                for finding in accepted
                if not (
                    finding.layer == "L1"
                    and _is_pii_finding(finding)
                    and any(
                        finding.span[0] < key_end and key_start < finding.span[1]
                        for key_start, key_end in key_spans
                    )
                )
            ]
        if type_policy is not None and type_policy.identifier_allowlist:
            identifier_spans = _code_identifier_spans(text, type_policy.identifier_allowlist)
            accepted = [
                finding
                for finding in accepted
                if not (
                    _is_pii_finding(finding)
                    and any(
                        finding.span[0] < identifier_end and identifier_start < finding.span[1]
                        for identifier_start, identifier_end in identifier_spans
                    )
                )
            ]
        # origin 지우기는 겹침 병합 **앞** 이다 — 뒤에 하면 같은 자리의 다른 공격 탐지까지 사라진다.
        accepted = [
            finding for finding in accepted if not self.policy.suppressed_by_origin(finding, origin)
        ]
        # 겹침 해소는 **활성 정책**의 심각도를 따른다. 하드코딩 기본값을 쓰면 사용자가
        # block 이라고 적은 코드가 조용히 사라진다(fail-open).
        mode_for = self.policy.mode_for
        leak_findings = merge_overlaps(
            [finding for finding in accepted if not finding.is_attack], mode_for
        )
        attack_findings = merge_overlaps(
            [finding for finding in accepted if finding.is_attack], mode_for
        )
        merged = sorted(leak_findings + attack_findings, key=lambda item: item.span)
        merged = [
            replace(
                finding,
                span=(finding.span[0] + source_offset, finding.span[1] + source_offset),
                segment_idx=segment_idx,
                decoded_from=(
                    None
                    if finding.decoded_from is None
                    else (
                        finding.decoded_from[0] + source_offset,
                        finding.decoded_from[1] + source_offset,
                    )
                ),
            )
            for finding in merged
        ]
        return PipelineResult(
            findings=merged,
            delta=bundle.delta,
            degraded=degraded,
            latency_ms={
                "normalize": normalization_ms,
                "l0": l0_ms,
                "l1": l1_ms,
                "total": (perf_counter() - started) * 1000,
            },
            degraded_reasons=degraded_reasons,
        )
