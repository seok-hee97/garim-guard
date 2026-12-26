"""L1 자리를 기다리는 줄 — `limits.l1_wait_ms` 와 `pipeline._SlotQueue`.

기다리는 자리는 `_SlotQueue._sleep` 하나다. 테스트는 그 자리를 바꿔 끼워 기다린 횟수를 세고, 시계
(`pipeline.perf_counter`)를 손으로 돌린다 — 실제로 흐른 시간으로 판정하지 않는다.
"""

from __future__ import annotations

import base64
import itertools
import random
import signal
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from types import FrameType

import pytest
from pydantic import ValidationError

from garim import Guard, Inspector, PolicyConfig, load_policy
from garim.detect import pipeline
from garim.detect.l1 import L1Entity, L1Output
from garim.detect.pipeline import L1Budget, l1_wait_seconds
from garim.policy.schema import Limits
from garim.proxy import InspectionService

CAP = pipeline.MAX_INFLIGHT_PER_BACKEND
TEXT = "담당 홍길동 님"
MASKED = "담당 <PERSON_1> 님"
LONG_TEXT = "담당 홍길동 님에게 안부를 전한다. " * 150
PATIENCE = 60  # 멈춘 테스트를 끝내는 상한 — 통과하는 테스트는 닿지 않는다


class _Names:
    """`홍길동` 을 PERSON 으로 내는 백엔드. `hold` 면 `go` 를 풀 때까지 답하지 않는다."""

    name = "names"

    def __init__(self, *, hold: bool = False) -> None:
        self.go = threading.Event()
        if not hold:
            self.go.set()
        self.entered = threading.Semaphore(0)
        self.lock = threading.Lock()
        self.texts: list[str] = []
        self.live = self.peak = 0
        self.workers: list[int] = []
        self.cancelled: list[int | None] = []
        self.during: Callable[[], None] = lambda: None

    def cancel_current(self, thread_id: int | None = None) -> None:
        self.cancelled.append(thread_id)

    def infer(self, text: str, **_: object) -> L1Output:
        with self.lock:
            self.texts.append(text)
            self.workers.append(threading.get_ident())
            self.live += 1
            self.peak = max(self.peak, self.live)
        self.entered.release()
        self.during()
        self.go.wait(PATIENCE)
        with self.lock:
            self.live -= 1
        start = text.find("홍길동")
        found = [] if start < 0 else [L1Entity("PERSON", (start, start + 3), 0.99)]
        return L1Output(entities=found)


class _Slots(pipeline._SlotQueue):
    """기다림을 적는 줄 — `asked` 에 줄에 설 뜻이 있었는지, `waits` 에 기다리려는 시간을 적는다.
    `nap` 이 있으면 자는 대신 부른다."""

    def __init__(self, cap: int = CAP) -> None:
        super().__init__(cap)
        self.asked: list[bool] = []
        self.waits: list[float] = []
        self.queued = threading.Semaphore(0)
        self.nap: Callable[[pipeline._Ticket, float], bool] | None = None
        self.on_enter: Callable[[], None] = lambda: None

    def enter(self, ticket: pipeline._Ticket, *, wait: bool) -> bool:
        self.on_enter()
        self.asked.append(wait)
        return super().enter(ticket, wait=wait)

    def _sleep(self, ticket: pipeline._Ticket, seconds: float) -> bool:
        self.waits.append(seconds)
        self.queued.release()  # `enter` 뒤다 — 이것을 본 쪽은 번호표가 줄에 선 것을 안다
        return super()._sleep(ticket, seconds) if self.nap is None else self.nap(ticket, seconds)

    def occupy(self, backend: object) -> list[pipeline._Ticket]:
        """남의 추론이 자리를 모두 쥔 것처럼 만든다."""
        tickets = [pipeline._Ticket(id(backend)) for _ in range(self.cap)]
        for ticket in tickets:
            assert pipeline._SlotQueue.enter(self, ticket, wait=False)
        return tickets

    def holding(self, backend: object) -> set[pipeline._Ticket]:
        return self.lines[id(backend)][0]


class _Clock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def slots(monkeypatch: pytest.MonkeyPatch) -> _Slots:
    made = _Slots()
    monkeypatch.setattr(pipeline, "_SLOTS", made)
    return made


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> _Clock:
    made = _Clock()
    monkeypatch.setattr(pipeline, "perf_counter", made)
    return made


@pytest.fixture
def joins(monkeypatch: pytest.MonkeyPatch) -> list[float | None]:
    """L1 워커를 기다리는 시간을 적고, 실제로는 `PATIENCE` 까지 기다린다 — 시계가 가짜일 때 쓴다."""
    given: list[float | None] = []
    join = threading.Thread.join

    def recorded(thread: threading.Thread, timeout: float | None = None) -> None:
        if thread.name == "garim-l1":
            given.append(timeout)
            timeout = PATIENCE
        join(thread, timeout)

    monkeypatch.setattr(threading.Thread, "join", recorded)
    return given


@pytest.fixture
def switching() -> Iterator[None]:
    """스레드를 자주 바꿔, 넘겨주기와 시간 초과가 엇갈리는 틈을 넓힌다."""
    before = sys.getswitchinterval()
    sys.setswitchinterval(1e-5)
    yield
    sys.setswitchinterval(before)


def _policy(**limits: int) -> PolicyConfig:
    return PolicyConfig.model_validate({"limits": {"l1_timeout_ms": 60_000, **limits}})


def _take(semaphore: threading.Semaphore, count: int) -> None:
    for _ in range(count):
        assert semaphore.acquire(timeout=PATIENCE)


def _until(done: Callable[[], bool]) -> None:
    end = time.monotonic() + PATIENCE
    while not done():
        assert time.monotonic() < end
        time.sleep(0.002)


@contextmanager
def _pool(workers: int, *backends: _Names) -> Iterator[ThreadPoolExecutor]:
    """실패해도 붙들린 추론을 풀고 나간다."""
    with ThreadPoolExecutor(workers) as pool:
        try:
            yield pool
        finally:
            for backend in backends:
                backend.go.set()


@contextmanager
def _started(
    monkeypatch: pytest.MonkeyPatch, start: Callable[[threading.Thread], None]
) -> Iterator[None]:
    """L1 워커의 `start()` 만 바꾼다."""
    real = threading.Thread.start

    def patched(thread: threading.Thread) -> None:
        (start if thread.name == "garim-l1" else real)(thread)

    with monkeypatch.context() as patch:
        patch.setattr(threading.Thread, "start", patched)
        yield


# ── 정책 필드 ─────────────────────────────────────────────────────────────


def test_the_wait_is_a_policy_field_and_off_unless_written(tmp_path: Path) -> None:
    for limits in (Limits(), Limits(l1_timeout_ms=9000), load_policy("strict").limits):
        assert limits.l1_wait_ms == 0
        assert l1_wait_seconds(limits) == 0
    assert l1_wait_seconds(Limits(l1_timeout_ms=250, l1_wait_ms=3000)) == 3.0
    path = tmp_path / "policy.yaml"
    path.write_text("limits: {l1_wait_ms: 700}\n", encoding="utf-8")
    assert l1_wait_seconds(load_policy(str(path)).limits) == 0.7
    for bad in (-1, 1.5, "soon", None):
        with pytest.raises(ValidationError):
            Limits(l1_wait_ms=bad)


def test_a_huge_wait_is_cut_to_what_a_lock_accepts() -> None:
    queue = _Slots(1)
    (holder,) = queue.occupy(queue)
    ticket = pipeline._Ticket(id(queue))

    def nap(waiting: pipeline._Ticket, seconds: float) -> bool:
        queue.release(holder)
        return waiting.called.acquire(timeout=seconds)  # 너무 크면 OverflowError 다

    queue.nap = nap
    assert queue.acquire(ticket, L1Budget(0, l1_wait_seconds(Limits(l1_wait_ms=10**400))))


def test_the_cap_is_the_documented_eight() -> None:
    """문서와 정책의 설명이 8개라고 적는다."""
    assert (pipeline.MAX_INFLIGHT_PER_BACKEND, pipeline._SLOTS.cap) == (8, 8)


# ── 1. 몰린 요청 · 끄는 스위치 ────────────────────────────────────────────


def test_a_burst_over_the_cap_is_masked_in_full(slots: _Slots) -> None:
    """★ 추론 8개가 도는 백엔드에 온 요청은 바로 L1 을 건너뛰어, 동시 요청 12개 가운데 4개는 이름이
    든 원문이 나간다. `l1_wait_ms` 를 적으면 기다렸다가 모두 가린다."""
    backend = _Names(hold=True)
    guard = Guard(_policy(l1_wait_ms=60_000), l1_backend=backend)
    request = {"messages": [{"role": "user", "content": TEXT}]}
    with _pool(CAP + 4, backend) as pool:
        futures = [pool.submit(guard.check_request, request) for _ in range(CAP + 4)]
        _take(backend.entered, CAP)
        _take(slots.queued, 4)
        assert not any(future.done() for future in futures)
        backend.go.set()
        checks = [future.result(PATIENCE) for future in futures]
    assert [check.outbound["messages"][0]["content"] for check in checks] == [MASKED] * (CAP + 4)
    assert not any(check.degraded for check in checks)
    assert len(backend.texts) == CAP + 4
    assert backend.peak == CAP
    assert not slots.lines


@pytest.mark.parametrize("written", [{}, {"limits": {"l1_wait_ms": 0}}])
def test_without_a_wait_l1_is_skipped_at_once_like_0_3_0(
    slots: _Slots, clock: _Clock, joins: list[float | None], written: dict[str, dict[str, int]]
) -> None:
    """`limits` 를 적지 않은 정책과 `l1_wait_ms: 0` 은 0.3.0 과 같다 — 여덟이 아직 도는 동안 나머지
    넷이 답을 받고, 아무도 줄에 서지 않는다."""
    backend = _Names(hold=True)
    guard = Guard(PolicyConfig.model_validate(written), l1_backend=backend)
    with _pool(CAP, backend) as pool:
        futures = [pool.submit(guard.check, TEXT) for _ in range(CAP)]
        _take(backend.entered, CAP)
        for _ in range(4):
            late = guard.check(TEXT)
            assert (late.verdict, late.degraded_reasons) == ("allow", ["l1_busy"])
            assert late.outbound_text == TEXT
            assert not slots.lines[id(backend)][1]
        assert not any(future.done() for future in futures)
        backend.go.set()
        results = [future.result(PATIENCE) for future in futures]
    assert [(item.outbound_text, item.degraded_reasons) for item in results] == [(MASKED, [])] * CAP
    assert slots.waits == []
    assert slots.asked == [False] * (CAP + 4)
    assert joins == [1.0] * CAP
    assert len(backend.texts) == CAP
    assert not slots.lines


# ── 2. 기다린 시간은 추론의 예산이 아니다 ─────────────────────────────────


def test_a_late_slot_still_comes_with_the_whole_inference_budget(
    slots: _Slots, clock: _Clock, joins: list[float | None]
) -> None:
    """★ f33a7a9(배포하지 않았다)는 기다린 시간을 추론의 예산에서 뺐다 — 늦게 자리를 잡으면 끝낼 수
    없는 추론을 시작했다. 여기서는 창 셋의 예산 3초 가운데 2.9초를 기다린 뒤에, 2.9초 걸리는 추론이
    끝까지 돈다."""
    slots.cap = 1
    backend = _Names()
    (holder,) = slots.occupy(backend)

    def nap(ticket: pipeline._Ticket, seconds: float) -> bool:
        clock.now += 2.9
        slots.release(holder)
        return ticket.called.acquire(timeout=PATIENCE)

    def during() -> None:
        clock.now += 1.45 if len(backend.texts) < 3 else 0.0

    slots.nap, backend.during = nap, during
    inspector = Inspector(_policy(l1_timeout_ms=1000, l1_wait_ms=5000), l1_backend=backend)
    text = "가" * 600 + TEXT
    assert len(inspector.pipeline._l1_windows(text)) == 3
    result = inspector.pipeline.scan(text, origin="user", content_type="prose", segment_idx=0)
    assert result.degraded_reasons == []
    assert [text[slice(*finding.span)] for finding in result.findings] == ["홍길동"]
    assert len(backend.texts) == 3  # 창 사이의 마감도 추론이 시작될 때부터 잰다
    assert joins == [3.0]
    assert slots.waits == [5.0]


def test_three_waves_are_all_masked(slots: _Slots, clock: _Clock) -> None:
    """★ f33a7a9 는 예산 1초 · 추론 0.6초에 t=0.2 · 0.3 · 0.88 초의 요청 여덟씩 가운데 첫 무리만
    가렸다. 둘째 무리가 남은 0.5초로 추론을 시작해 시간 초과가 나고, 그 추론이 셋째 무리의 자리까지
    쥐었다. 여기서는 뒤의 두 무리가 저마다 기다릴 시간을 1ms 만 남기고 자리를 받는다."""
    backend = _Names()
    guard = Guard(_policy(l1_wait_ms=60_000), l1_backend=backend)
    doors = [threading.Event() for _ in range(3)]
    arrivals = itertools.count()
    backend.during = lambda: doors[next(arrivals) // CAP].wait(PATIENCE)
    waves = []
    try:
        with ThreadPoolExecutor(3 * CAP) as pool:
            waves.append([pool.submit(guard.check, TEXT) for _ in range(CAP)])
            _take(backend.entered, CAP)
            for wave in (1, 2):
                waves.append([pool.submit(guard.check, TEXT) for _ in range(CAP)])
                _take(slots.queued, CAP)
                clock.now += 59.999
                doors[wave - 1].set()
                _take(backend.entered, CAP)  # 자리를 받아 추론을 시작했다
                time.sleep(0.05)  # 남은 1ms 를 받은 추론이라면 여기서 시간 초과다
            doors[2].set()
            results = [[future.result(PATIENCE) for future in wave] for wave in waves]
    finally:
        for door in doors:
            door.set()
    for wave in results:
        assert [(item.outbound_text, item.degraded_reasons) for item in wave] == [
            (MASKED, [])
        ] * CAP
    assert backend.peak == CAP
    assert not slots.lines


# ── 3. 검사 하나에 기다릴 시간 하나 ───────────────────────────────────────


def test_the_chunks_of_one_check_share_one_allowance_and_never_re_arm(
    slots: _Slots, clock: _Clock
) -> None:
    """★ f33a7a9 는 자리를 놓친 뒤에도 다음 조각이 자리를 잡으면 다시 처음부터 기다려, 멈춘 백엔드에
    긴 글 하나가 예산 0.5초로 5.4초를 썼다."""
    slots.cap = 1
    backend = _Names()
    inspector = Inspector(_policy(l1_wait_ms=1000), l1_backend=backend)
    assert inspector.check(LONG_TEXT).degraded_reasons == []
    assert (chunks := len(backend.texts)) > 6
    assert slots.waits == []

    others: list[pipeline._Ticket] = []

    def refill() -> None:
        """이 추론이 끝나면 남의 추론이 자리를 이어받는다."""
        others.append(pipeline._Ticket(id(backend)))
        pipeline._SlotQueue.enter(slots, others[-1], wait=True)

    def nap(ticket: pipeline._Ticket, seconds: float) -> bool:
        if len(slots.waits) % 2:  # 첫 조각은 0.6초를 기다려 자리를 받고
            clock.now += 0.6
            slots.release(others[-1])
            return ticket.called.acquire(timeout=PATIENCE)
        clock.now += seconds  # 둘째 조각은 남은 시간을 다 기다리고도 받지 못한다
        return False

    entries = 0

    def on_enter() -> None:
        nonlocal entries
        entries += 1
        if entries % chunks == 4:  # 넷째 조각이 올 때 자리가 비어 있다
            slots.release(others[-1])

    slots.nap, slots.on_enter, backend.during = nap, on_enter, refill
    for _ in range(2):  # 다음 검사는 제 몫을 새로 받는다
        others[:] = slots.occupy(backend) if not slots.lines else others
        slots.waits.clear()
        backend.texts.clear()
        before = clock.now
        result = inspector.check(LONG_TEXT)
        assert result.degraded_reasons == ["l1_busy"]
        assert slots.waits == [1.0, pytest.approx(0.4)]
        assert clock.now - before == pytest.approx(1.0)
        assert len(backend.texts) == 2  # 첫째와 넷째 — 넷째가 돈 뒤에도 다섯째는 기다리지 않는다
    assert entries == 2 * chunks


def test_a_scan_without_a_shared_budget_gets_one_allowance(slots: _Slots, clock: _Clock) -> None:
    backend = _Names()
    slots.occupy(backend)
    scan = Inspector(_policy(l1_wait_ms=700), l1_backend=backend).pipeline.scan

    def nap(_: pipeline._Ticket, seconds: float) -> bool:
        clock.now += seconds
        return False

    slots.nap = nap
    for _ in range(2):
        result = scan(TEXT, origin="user", content_type="prose", segment_idx=0)
        assert result.degraded_reasons == ["l1_busy"]
    assert slots.waits == [0.7, 0.7]


def test_a_stuck_backend_costs_a_proxy_request_one_wait_per_check(
    slots: _Slots, clock: _Clock
) -> None:
    """요청 하나의 검사는 많아야 셋이다 — 본문 · 그 밖의 필드 · 문서 첨부."""
    backend = _Names()
    slots.occupy(backend)

    def nap(_: pipeline._Ticket, seconds: float) -> bool:
        clock.now += seconds
        return False

    slots.nap = nap
    document = "data:text/plain;base64," + base64.b64encode(LONG_TEXT.encode()).decode()
    parts = [
        {"type": "text", "text": LONG_TEXT},
        {"type": "file", "file": {"filename": "a.txt", "file_data": document}},
        {"type": "file", "file": {"filename": "b.txt", "file_data": document}},
    ]
    tools = [
        {"type": "function", "function": {"name": name, "description": LONG_TEXT, "parameters": {}}}
        for name in ("f", "g")
    ]
    messages = [{"role": role, "content": parts} for role in ("system", "user", "user")]
    service = InspectionService(policy=_policy(l1_wait_ms=1000), l1_backend=backend)
    before = clock.now
    inspected = service.inspect({"messages": messages, "tools": tools})
    assert "l1_busy" in inspected.reasons
    assert backend.texts == []
    assert len(inspected.checked) == 3
    assert slots.waits == [1.0] * 3
    assert clock.now - before == pytest.approx(3.0)


# ── 4. 온 차례대로, 바로 넘긴다 ───────────────────────────────────────────


def test_a_freed_slot_goes_to_the_longest_waiting_ticket_only() -> None:
    queue = pipeline._SlotQueue(2)
    first, second, third, fourth, fifth, other = (pipeline._Ticket(1) for _ in range(6))
    assert queue.enter(first, wait=True) and queue.enter(second, wait=False)
    assert not queue.enter(third, wait=True)
    assert not queue.enter(fourth, wait=True)
    queue.release(first)
    # 셋째가 이미 쥐었다 — 깨어나기 전에 온 요청도 앞지르지 못한다
    assert queue.lines[1][0] == {second, third}
    assert third.called.acquire(blocking=False)
    assert not fourth.called.acquire(blocking=False)
    assert not queue.enter(other, wait=False)
    assert not queue.enter(fifth, wait=True)
    assert list(queue.lines[1][1]) == [fourth, fifth]
    queue.release(third)
    queue.release(second)
    assert queue.lines[1] == ({fourth, fifth}, deque())
    queue.release(fourth)
    queue.release(fifth)
    assert not queue.lines


def test_backends_do_not_share_a_line() -> None:
    queue = pipeline._SlotQueue(1)
    busy, waiting, elsewhere = pipeline._Ticket(1), pipeline._Ticket(1), pipeline._Ticket(2)
    assert queue.enter(busy, wait=True) and not queue.enter(waiting, wait=True)
    assert queue.enter(elsewhere, wait=False)
    queue.release(elsewhere)
    assert not waiting.called.acquire(blocking=False)
    assert set(queue.lines) == {1}


def test_waiting_requests_run_in_the_order_they_came(slots: _Slots) -> None:
    slots.cap = 1
    backend = _Names(hold=True)
    guard = Guard(_policy(l1_wait_ms=60_000), l1_backend=backend)
    texts = [f"{TEXT} {index}" for index in range(6)]
    with _pool(len(texts), backend) as pool:
        futures = [pool.submit(guard.check, texts[0])]
        _take(backend.entered, 1)
        for text in texts[1:]:
            futures.append(pool.submit(guard.check, text))
            _take(slots.queued, 1)
        backend.go.set()
        assert not any(future.result(PATIENCE).degraded for future in futures)
    assert backend.texts == texts
    assert backend.peak == 1


# ── 5. 어느 길로 끝나도 자리가 새지 않는다 ────────────────────────────────


def test_a_ticket_that_gives_up_leaves_the_line() -> None:
    queue = pipeline._SlotQueue(1)
    holder, quitter, patient = (pipeline._Ticket(1) for _ in range(3))
    queue.enter(holder, wait=True)
    queue.enter(quitter, wait=True)
    queue.enter(patient, wait=True)
    assert not queue.settle(quitter)
    assert queue.lines[1] == ({holder}, deque([patient]))
    queue.release(quitter)  # 이미 빠졌다
    queue.release(holder)
    queue.release(holder)  # 두 번 내놓아도 남의 자리를 내놓지 않는다
    assert queue.lines[1][0] == {patient}
    queue.release(patient)
    assert not queue.lines
    queue.release(patient)
    assert not queue.lines


@pytest.mark.parametrize("use", [True, False])
def test_a_slot_handed_over_as_the_wait_runs_out_is_not_lost(use: bool) -> None:
    """받는 쪽의 시간이 다 된 바로 그때 자리가 넘어왔다 — 쓰거나, 다음 번호표로 넘긴다."""
    queue = _Slots(1)
    holder, late, behind = (pipeline._Ticket(1) for _ in range(3))
    queue.enter(holder, wait=True)

    def nap(_: pipeline._Ticket, __: float) -> bool:
        pipeline._SlotQueue.enter(queue, behind, wait=True)
        queue.release(holder)
        return False  # 잠에서는 시간 초과로 깼다

    queue.nap = nap
    budget = L1Budget(0, 5.0)
    assert queue.acquire(late, budget)
    assert budget.wait_seconds == 0
    assert queue.lines[1][0] == {late}
    if use:
        assert not behind.called.acquire(blocking=False)
    queue.release(late)
    assert queue.lines[1][0] == {behind}
    queue.release(behind)
    assert not queue.lines


def test_a_check_uses_the_slot_it_got_as_its_wait_ran_out(slots: _Slots) -> None:
    slots.cap = 1
    backend = _Names()
    (holder,) = slots.occupy(backend)

    def nap(_: pipeline._Ticket, __: float) -> bool:
        slots.release(holder)
        return False

    slots.nap = nap
    inspector = Inspector(_policy(l1_wait_ms=1000), l1_backend=backend)
    assert inspector.check(TEXT).outbound_text == MASKED
    assert slots.waits == [1.0]
    assert not slots.lines


def test_a_wait_that_runs_out_leaves_the_line_and_the_gate(slots: _Slots) -> None:
    """가짜 시계 없이 — 1ms 를 정말 기다리고 포기한다."""
    backend = _Names()
    holders = slots.occupy(backend)
    inspector = Inspector(_policy(l1_wait_ms=1), l1_backend=backend)
    result = inspector.check(TEXT)
    assert (result.verdict, result.degraded_reasons) == ("allow", ["l1_busy"])
    assert slots.waits == [0.001]
    assert slots.lines[id(backend)] == (set(holders), deque())
    assert not inspector.pipeline._l1_gate.locked()
    assert backend.texts == [] and backend.cancelled == []
    slots.release(holders[0])
    assert inspector.check(TEXT).outbound_text == MASKED


def test_an_abandoned_inference_keeps_its_slot_until_it_ends(slots: _Slots) -> None:
    slots.cap = 1
    backend = _Names(hold=True)
    inspector = Inspector(_policy(l1_timeout_ms=20, l1_wait_ms=1), l1_backend=backend)
    try:
        assert inspector.check(TEXT).degraded_reasons == ["l1_timeout"]
        _take(backend.entered, 1)
        assert backend.cancelled == backend.workers and len(backend.workers) == 1
        assert len(slots.holding(backend)) == 1
        assert inspector.pipeline._l1_gate.locked()
        other = Inspector(_policy(l1_wait_ms=1), l1_backend=backend)
        assert other.check(TEXT).degraded_reasons == ["l1_busy"]
        assert len(backend.texts) == 1
    finally:
        backend.go.set()
    _until(lambda: not slots.lines and not inspector.pipeline._l1_gate.locked())
    assert Inspector(_policy(), l1_backend=backend).check(TEXT).outbound_text == MASKED


def test_a_worker_that_cannot_start_hands_its_slot_on(
    slots: _Slots, monkeypatch: pytest.MonkeyPatch
) -> None:
    slots.cap = 1
    backend = _Names()
    behind = pipeline._Ticket(id(backend))

    def start(_: threading.Thread) -> None:
        pipeline._SlotQueue.enter(slots, behind, wait=True)
        raise RuntimeError("can't start new thread")

    inspector = Inspector(_policy(), l1_backend=backend)
    with _started(monkeypatch, start):
        assert inspector.check(TEXT).degraded_reasons == ["l1_error:RuntimeError"]
    assert slots.holding(backend) == {behind}
    assert behind.called.acquire(blocking=False)
    assert not inspector.pipeline._l1_gate.locked()
    slots.release(behind)
    assert not slots.lines


class _Stop(BaseException):
    pass


@pytest.mark.parametrize("handed_over", [False, True])
@pytest.mark.parametrize("error", [KeyboardInterrupt, _Stop])
def test_an_interrupted_wait_leaves_nothing_behind(
    slots: _Slots, clock: _Clock, error: type[BaseException], handed_over: bool
) -> None:
    """`handed_over` — 자리를 받은 뒤, 그것을 알기 전에 끊겼다."""
    slots.cap = 1
    backend = _Names()
    (holder,) = slots.occupy(backend)
    behind = pipeline._Ticket(id(backend))

    def nap(_: pipeline._Ticket, __: float) -> bool:
        clock.now += 0.25
        pipeline._SlotQueue.enter(slots, behind, wait=True)
        if handed_over:
            slots.release(holder)
        raise error

    slots.nap = nap
    inspector = Inspector(_policy(), l1_backend=backend)
    budget = L1Budget(0, 1.0)

    def scan() -> list[str]:
        return inspector.pipeline.scan(
            TEXT, origin="user", content_type="prose", segment_idx=0, l1_budget=budget
        ).degraded_reasons

    if error is KeyboardInterrupt:
        with pytest.raises(KeyboardInterrupt):
            scan()
    else:
        assert scan() == ["l1_error:_Stop"]
    assert budget.wait_seconds == pytest.approx(0.75)  # 끊긴 기다림도 기다린 것이다
    assert slots.lines[id(backend)][0] == ({behind} if handed_over else {holder})
    assert not inspector.pipeline._l1_gate.locked()
    slots.release(holder)
    slots.release(behind)
    assert not slots.lines
    slots.nap = None
    assert inspector.check(TEXT).outbound_text == MASKED


@pytest.mark.skipif(not hasattr(signal, "pthread_kill"), reason="POSIX 신호가 필요하다")
def test_ctrl_c_really_interrupts_a_wait(slots: _Slots) -> None:
    backend = _Names()
    holders = slots.occupy(backend)
    inspector = Inspector(_policy(l1_wait_ms=60_000), l1_backend=backend)
    main = threading.get_ident()
    raised = threading.Event()

    def handler(*_: object) -> None:
        if not raised.is_set():
            raised.set()
            raise KeyboardInterrupt

    def interrupt() -> None:
        """받을 때까지 보낸다 — 잠금에서 자기 직전에 닿은 신호는 다음 신호가 깨워야 처리된다."""
        if slots.queued.acquire(timeout=PATIENCE):
            while not raised.wait(0.05):
                signal.pthread_kill(main, signal.SIGINT)

    before = signal.signal(signal.SIGINT, handler)
    sender = threading.Thread(target=interrupt)
    try:
        sender.start()
        with pytest.raises(KeyboardInterrupt):
            inspector.check(TEXT)
    finally:
        raised.set()
        sender.join()
        signal.signal(signal.SIGINT, before)
    assert slots.lines[id(backend)] == (set(holders), deque())
    assert not inspector.pipeline._l1_gate.locked()


class _Gate:
    """부른 순서를 적는 gate."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.calls: list[str] = []

    def acquire(self, blocking: bool = True) -> bool:
        self.calls.append("acquire")
        return self.lock.acquire(blocking)

    def release(self) -> None:
        self.calls.append("release")
        self.lock.release()


@pytest.mark.parametrize(("wait_ms", "calls"), [(0, []), (1000, ["acquire", "release"])])
def test_a_full_backend_is_seen_before_the_gate_unless_the_check_may_wait(
    slots: _Slots, wait_ms: int, calls: list[str]
) -> None:
    """★ 처음에는 기다리지 않는 검사도 gate 부터 잡아서, 상한에 닿은 흔한 길에 Ctrl-C 가 gate 를
    잠근 채 두는 틈이 생겼다. 0.3.0 은 그 길에서 gate 를 건드리지 않았다."""
    backend = _Names()
    slots.occupy(backend)
    slots.nap = lambda ticket, seconds: False
    inspector = Inspector(_policy(l1_wait_ms=wait_ms), l1_backend=backend)
    inspector.pipeline._l1_gate = gate = _Gate()
    assert inspector.check(TEXT).degraded_reasons == ["l1_busy"]
    assert gate.calls == calls


def _interrupt_at(target: int, gate: object, run: Callable[[], object]) -> str | None:
    """`_call_with_deadline` 안에서 `target` 번째로 지나는 부름의 경계(함수에 들어선 자리 · 돌아온
    자리 — 파이썬이 신호를 받는 자리다)에서 Ctrl-C 를 낸다. 끊은 자리를 돌려준다. 그만큼 지나지
    않고 끝났으면 None 이다.

    `with 잠금:` 에 막 들어선 자리는 세지 않는다. 파이썬 3.14 는 거기서도 신호를 받아 어떤 `with` 든
    잠금을 쥔 채 끊길 수 있다 — 3.13 까지는 받지 않는다. 이 코드로 메울 수 있는 틈이 아니다.
    """
    inside, seen, hit = False, 0, None

    def profile(frame: FrameType, event: str, arg: object) -> None:
        nonlocal inside, seen, hit
        here = frame.f_code.co_filename == pipeline.__file__
        if here and frame.f_code.co_name == "_call_with_deadline" and event in ("call", "return"):
            inside = event == "call"
        # 표준 라이브러리 함수(`Thread.start`)는 들고 나는 자리만 센다 — 그 안은 우리 코드가 아니다
        called = frame.f_back is not None and frame.f_back.f_code.co_filename == pipeline.__file__
        if (
            inside
            and event in (("call", "return", "c_return") if here else ("call", "return"))
            and (here or called)
            and (name := getattr(arg, "__name__", "") if event == "c_return" else "") != "__enter__"
        ):
            seen += 1
            if seen == target:
                owner = "gate." if getattr(arg, "__self__", None) is gate else ""
                hit = f"{frame.f_code.co_name}:{event} {owner}{name}".strip()
                raise KeyboardInterrupt

    sys.setprofile(profile)
    try:
        run()
    except KeyboardInterrupt:
        pass
    finally:
        sys.setprofile(None)
    for thread in threading.enumerate():
        if thread.name == "garim-l1":
            thread.join(PATIENCE)
    return hit


@pytest.mark.parametrize(
    ("path", "unavoidable"),
    [
        ("full", set()),
        ("pipeline busy", set()),
        # 잡은 gate 를 적기 전에 끊기는 한 자리 — 파이썬 코드로는 메울 수 없다.
        ("free", {"_call_with_deadline:c_return gate.acquire"}),
        ("wait runs out", {"_call_with_deadline:c_return gate.acquire"}),
    ],
)
def test_an_interrupt_at_any_call_leaves_nothing_behind(
    slots: _Slots, path: str, unavoidable: set[str]
) -> None:
    slots.nap = lambda ticket, seconds: False
    left: set[str] = set()
    for target in itertools.count(1):
        backend = _Names()
        waits = 1000 if path == "wait runs out" else 0
        inspector = Inspector(_policy(l1_wait_ms=waits), l1_backend=backend)
        gate = inspector.pipeline._l1_gate
        holders = slots.occupy(backend) if path in ("full", "wait runs out") else []
        if path == "pipeline busy":
            gate.acquire()
        hit = _interrupt_at(target, gate, lambda check=inspector.check: check(TEXT))
        if path == "pipeline busy":
            assert gate.locked(), hit  # 남이 잡은 gate 를 풀지 않는다
            gate.release()
        for holder in holders:
            slots.release(holder)
        if hit is None:
            break
        if gate.locked() or slots.lines:
            left.add(hit)
            slots.lines.clear()
        else:
            assert inspector.check(TEXT).outbound_text == MASKED, hit
    assert target > 6  # 정말 여러 자리에서 끊었다
    assert left <= unavoidable


def test_an_interrupt_after_the_worker_started_leaves_the_release_to_the_worker(
    slots: _Slots, monkeypatch: pytest.MonkeyPatch
) -> None:
    """★ 0.3.0 까지는 `start()` 가 스레드를 띄운 뒤 끊기면 부른 쪽과 워커가 gate 를 두 번 풀었다 —
    그 사이 다음 검사가 잡은 gate 가 풀리거나 워커가 `release unlocked lock` 으로 죽었다."""
    backend = _Names(hold=True)
    inspector = Inspector(_policy(), l1_backend=backend)
    died: list[object] = []
    monkeypatch.setattr(threading, "excepthook", died.append)
    real = threading.Thread.start

    def start(thread: threading.Thread) -> None:
        real(thread)
        _take(backend.entered, 1)
        raise KeyboardInterrupt

    try:
        with _started(monkeypatch, start), pytest.raises(KeyboardInterrupt):
            inspector.check(TEXT)
        assert inspector.pipeline._l1_gate.locked()
        assert len(slots.holding(backend)) == 1
        assert inspector.check(TEXT).degraded_reasons == ["l1_busy"]
    finally:
        backend.go.set()
    _until(lambda: not slots.lines and not inspector.pipeline._l1_gate.locked())
    assert inspector.check(TEXT).outbound_text == MASKED
    assert died == []


def test_a_worker_that_wakes_after_its_caller_gave_up_does_nothing(
    slots: _Slots, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = _Names()
    inspector = Inspector(_policy(), l1_backend=backend)
    late: list[threading.Thread] = []

    def start(thread: threading.Thread) -> None:
        late.append(thread)
        raise KeyboardInterrupt

    with _started(monkeypatch, start), pytest.raises(KeyboardInterrupt):
        inspector.check(TEXT)
    assert not slots.lines
    assert inspector.pipeline._l1_gate.acquire(blocking=False)  # 다음 검사가 gate 를 잡았다
    late[0].start()
    late[0].join(PATIENCE)
    assert inspector.pipeline._l1_gate.locked()
    assert backend.texts == []


def test_a_storm_of_short_budgets_ends_with_an_empty_table(slots: _Slots, switching: None) -> None:
    slots.cap = 2  # 스레드 48개가 자리 여섯을 다툰다
    backends = [_Names() for _ in range(3)]
    for index, backend in enumerate(backends):
        rng = random.Random(index)
        backend.during = lambda rng=rng: time.sleep(rng.random() * 0.004)
    wrong: list[object] = []

    def storm(seed: int) -> None:
        rng = random.Random(seed)
        for _ in range(12):
            policy = _policy(l1_timeout_ms=rng.choice([1, 3, 50]), l1_wait_ms=rng.choice([0, 1, 4]))
            result = Inspector(policy, l1_backend=rng.choice(backends)).check(TEXT)
            reasons = result.degraded_reasons
            if (result.outbound_text == MASKED) != (reasons == []):
                wrong.append((result.verdict, reasons))
            if not set(reasons) <= {"l1_busy", "l1_timeout"}:
                wrong.append(reasons)

    threads = [threading.Thread(target=storm, args=(seed,)) for seed in range(48)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(PATIENCE)
    assert not any(thread.is_alive() for thread in threads)
    _until(lambda: not slots.lines)  # 버려진 추론까지 끝난다
    assert wrong == []
    assert max(backend.peak for backend in backends) == slots.cap
    assert slots.waits  # 정말 기다린 요청이 있었다


# ── 6. 파이프라인 하나를 둘이 함께 쓸 때 ──────────────────────────────────


def test_a_second_caller_on_a_waiting_pipeline_is_busy_at_once(slots: _Slots) -> None:
    """먼저 온 쪽이 gate 를 쥐고 자리를 기다린다. 늦은 쪽은 그 뒤에 서지 않고 바로 답을 받는다."""
    backend = _Names()
    holders = slots.occupy(backend)
    inspector = Inspector(_policy(l1_wait_ms=60_000), l1_backend=backend)
    with _pool(1) as pool:
        first = pool.submit(inspector.check, TEXT)
        try:
            _take(slots.queued, 1)
            assert inspector.check(TEXT).degraded_reasons == ["l1_busy"]
            assert len(slots.waits) == 1
            assert not first.done()
        finally:
            slots.release(holders[0])
        assert first.result(PATIENCE).outbound_text == MASKED
    assert len(slots.holding(backend)) == CAP - 1
