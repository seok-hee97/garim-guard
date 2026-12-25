"""운영 기록 — 원문 없는 감사 이벤트(JSONL)와 메트릭(Prometheus 글 형식).

프록시와 가드레일 서버가 요청마다 "무엇을 판정했는가" 를 남긴다. 무엇이 들어 있었는지는 남기지
않는다.

## 못박은 것 넷

1. **원문 · 볼트 값 · 탐지 위치는 쓰지 않는다.** 이벤트에 들어가는 문자열은 이 모듈과 호출부의
   상수, 탐지 코드와 규칙 이름(코드와 정책 파일에서 온 것), 예외 클래스 이름, 이 프로세스가 만든
   요청 ID, UUID 모양을 확인한 호출 ID 뿐이다. 그 밖에서 온 문자열은 `label` 이 모양을 검사해,
   맞지 않으면 `"other"` 로 바꾼다. 사용자 식별자도 싣지 않는다 — 값이 전자우편일 수 있다.
   누가 보냈는지는 게이트웨이가 호출 ID 로 잇는다.
2. **파일은 이 사용자만 읽게 만든다**(디렉터리 0700, 파일 0600). 건수뿐이어도 어떤 종류의 값이
   언제 오갔는지는 드러난다. 이미 있는 디렉터리는 권한을 바꾸지 않는다 — 대신 **이 사용자의 것이
   아니거나 다른 사용자가 쓸 수 있으면 시작하지 않는다.** 그런 디렉터리에서는 내일 쓸 파일 이름
   (날짜라서 미리 안다)에 심볼릭 링크 · FIFO 를 놓아 다른 파일에 쓰게 하거나 서버를 멈출 수 있다.
   파일은 링크를 따라가지 않고 열고, 이 사용자의 보통 파일이 아니면 쓰지 않는다.
3. **지우는 것은 이 모듈이 만든 이름의 파일뿐이고, 보존 기간을 준 때만이다.** 이름이
   `garim-audit-YYYY-MM-DD.jsonl` 과 정확히 맞는 보통 파일만, 기간을 넘겼을 때 지운다. 이름을
   바꾸거나 덮어쓰지 않는다 — 날짜마다 새 파일에 덧붙인다.
4. **쓰지 못해도 요청은 멈추지 않는다.** 기록은 응답을 받은 뒤에 쓰므로 그때 멈춰도 이미 나간
   것을 되돌리지 못한다. 대신 실패 수를 세고(`garim_audit_write_errors_total`) 처음 한 번
   표준 오류로 알린다. 시작할 때 디렉터리를 열지 못하면 뜨지 않는다.
"""

from __future__ import annotations

import errno
import json
import math
import os
import re
import stat
import sys
import threading
import time
from collections.abc import Callable, Iterable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from garim._version import __version__
from garim.models import CheckResult

SCHEMA = "garim.audit/1"

_LABEL = re.compile(r"[A-Za-z0-9_.:+\-]{1,64}")
_UUID = re.compile(r"[0-9a-fA-F]{8}-?(?:[0-9a-fA-F]{4}-?){3}[0-9a-fA-F]{12}")
# `\d` 는 전각 숫자(`２０２０`)도 받는다 — 이 모듈이 만들지 않는 이름이다. ASCII 숫자만 본다.
_AUDIT_FILE = re.compile(r"garim-audit-([0-9]{4})-([0-9]{2})-([0-9]{2})\.jsonl")
# 링크를 따라가지 않고(`O_NOFOLLOW`), FIFO 에서 멈추지 않게(`O_NONBLOCK`) 연다.
_OPEN_FLAGS = (
    os.O_WRONLY
    | os.O_APPEND
    | os.O_CREAT
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)


def label(value: object) -> str:
    """코드 · 규칙 · 사유처럼 정해진 모양의 이름만 통과시킨다. 아니면 `"other"`."""
    text = value if isinstance(value, str) else ""
    return text if _LABEL.fullmatch(text) else "other"


def call_id(value: object) -> str | None:
    """게이트웨이가 준 호출 ID — UUID 모양일 때만 받는다(소문자로)."""
    if isinstance(value, str) and _UUID.fullmatch(value):
        return value.lower()
    return None


def finding_counts(sources: Iterable[tuple[str, CheckResult]]) -> list[dict[str, Any]]:
    """탐지를 (어디서 · 코드 · 계층 · 규칙)별 건수로 줄인다. 값도 위치도 싣지 않는다."""
    table: dict[tuple[str, str, str, str], list[float]] = {}
    for source, result in sources:
        for finding in (*result.leaks, *result.attacks):
            key = (label(source), label(finding.code), label(finding.layer), label(finding.rule))
            entry = table.setdefault(key, [0, 0.0])
            entry[0] += 1
            confidence = finding.confidence
            if isinstance(confidence, int | float) and math.isfinite(confidence):
                entry[1] = max(entry[1], float(confidence))
    return [
        {
            "source": source,
            "code": code,
            "layer": layer,
            "rule": rule,
            "count": int(count),
            "max_confidence": round(min(max(confidence, 0.0), 1.0), 3),
        }
        for (source, code, layer, rule), (count, confidence) in sorted(table.items())
    ]


_MAX_RETENTION_DAYS = 36_500  # 백 년


def _utc_day(clock: Callable[[], float]) -> date:
    return datetime.fromtimestamp(clock(), UTC).date()


class AuditLog:
    """날짜별 JSONL 파일에 이벤트를 한 줄씩 덧붙인다. 프록시 하나에 디렉터리 하나를 쓴다."""

    def __init__(
        self,
        directory: str | os.PathLike[str],
        *,
        retention_days: int | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if retention_days is not None and not 1 <= retention_days <= _MAX_RETENTION_DAYS:
            # 위쪽도 묶는다 — 날짜 계산이 넘치면(`10**9` 일) 자정마다 쓰기가 실패했다.
            raise ValueError(f"retention_days must be between 1 and {_MAX_RETENTION_DAYS}")
        self._directory = Path(directory)
        self._retention = retention_days
        self._clock = clock
        self._lock = threading.Lock()
        self._fd: int | None = None
        self._day: date | None = None
        self._warned = False
        self.errors = 0
        self._directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if hasattr(os, "geteuid"):
            held = os.stat(self._directory)
            if held.st_uid != os.geteuid() or stat.S_IMODE(held.st_mode) & 0o022:
                # ★ 독립 검토 — 이미 있는 디렉터리를 그대로 써서, 남이 쓸 수 있는 곳이면 내일 파일
                #   자리에 놓은 링크를 따라가 쓰고, FIFO 에서는 자정에 모든 요청 스레드가 멈췄다.
                raise PermissionError(
                    errno.EPERM,
                    "audit directory must belong to this user and not be writable by group or "
                    "others (chmod go-w)",
                    str(self._directory),
                )
        with self._lock:
            self._open(_utc_day(clock))  # 열지 못하면 여기서 OSError — 시작하지 않는다

    @property
    def directory(self) -> Path:
        return self._directory

    def _open(self, day: date) -> None:
        path = self._directory / f"garim-audit-{day.isoformat()}.jsonl"
        fd = os.open(path, _OPEN_FLAGS, 0o600)
        try:
            held = os.fstat(fd)
            ours = not hasattr(os, "geteuid") or held.st_uid == os.geteuid()
            # 보통 파일 하나여야 한다 — FIFO · 장치가 아니고, 다른 이름으로 이어진 파일(하드 링크)도
            # 아니다.
            if not stat.S_ISREG(held.st_mode) or held.st_nlink != 1 or not ours:
                raise PermissionError(
                    errno.EPERM, "audit file is not a regular file of this user", str(path)
                )
            if stat.S_IMODE(held.st_mode) & 0o077:
                os.fchmod(fd, 0o600)  # 이미 있던 파일이 넓게 열려 있으면 좁힌다
        except BaseException:
            os.close(fd)
            raise
        if self._fd is not None:
            os.close(self._fd)
        self._fd, self._day = fd, day
        self._expire(day)

    def _expire(self, today: date) -> None:
        if self._retention is None:
            return
        cutoff = today - timedelta(days=self._retention)
        try:
            names = os.listdir(self._directory)
        except OSError:
            return
        for name in names:
            match = _AUDIT_FILE.fullmatch(name)
            if match is None:
                continue
            try:
                written = date(*(int(part) for part in match.groups()))
            except ValueError:
                continue
            if written >= cutoff:
                continue
            path = self._directory / name
            try:
                # 심볼릭 링크 · 디렉터리는 건드리지 않는다 — 이 모듈이 만든 보통 파일만 지운다.
                if stat.S_ISREG(os.lstat(path).st_mode):
                    os.unlink(path)
            except OSError:
                continue

    def write(self, event: dict[str, Any]) -> bool:
        """이벤트 하나를 쓴다. 실패하면 세고 False 를 돌려준다(예외를 올리지 않는다)."""
        try:
            line = json.dumps(event, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
            data = (line + "\n").encode("utf-8")
            with self._lock:
                day = _utc_day(self._clock)
                # 파일이 밑에서 지워졌으면(`rm` · 정리 스크립트) 다시 연다 — 열린 핸들에 계속 쓰면
                # 자정까지의 기록이 아무 데도 남지 않는다.
                if day != self._day or self._fd is None or os.fstat(self._fd).st_nlink == 0:
                    self._open(day)
                view = memoryview(data)
                while view:
                    view = view[os.write(self._fd, view) :]  # type: ignore[arg-type]
            return True
        except (OSError, ValueError, TypeError) as exc:
            with self._lock:
                self.errors += 1
                first, self._warned = not self._warned, True
            if first:
                print(
                    f"garim: warning — audit event was not written ({type(exc).__name__}); "
                    "see garim_audit_write_errors_total",
                    file=sys.stderr,
                )
            return False

    def close(self) -> None:
        with self._lock:
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None


# 이름 → (종류, 설명). 여기에 없는 이름은 받지 않는다 — 계열이 끝없이 늘 자리를 두지 않는다.
_METRICS: dict[str, tuple[str, str]] = {
    "garim_info": ("gauge", "Build and run information."),
    "garim_requests_total": (
        "counter",
        "Inspected requests by endpoint, verdict and whether the verdict was enforced.",
    ),
    "garim_findings_total": ("counter", "Findings by code and layer (counts only)."),
    "garim_degraded_total": ("counter", "Requests whose inspection was incomplete, by reason."),
    "garim_http_responses_total": ("counter", "HTTP responses by status."),
    "garim_audit_write_errors_total": ("counter", "Audit events that could not be written."),
    "garim_request_duration_seconds": ("histogram", "Time to answer a request, by endpoint."),
    "garim_inspect_duration_seconds": ("histogram", "Time spent inspecting, by endpoint."),
    "garim_upstream_duration_seconds": ("histogram", "Time waiting for the upstream."),
}
_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0)
# 메트릭 하나의 계열 수 상한 — 넘으면 레이블을 모두 `other` 로 접는다.
_MAX_SERIES = 256

_Series = tuple[tuple[str, str], ...]


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _render_labels(series: _Series, extra: tuple[tuple[str, str], ...] = ()) -> str:
    pairs = (*series, *extra)
    if not pairs:
        return ""
    return "{" + ",".join(f'{name}="{_escape(value)}"' for name, value in pairs) + "}"


def _number(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else repr(float(value))


class Metrics:
    """의존성 없는 작은 계수기 · 히스토그램. 레이블 값은 `label` 을 거친 것만 받는다."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[str, dict[_Series, float]] = {}
        self._histograms: dict[str, dict[_Series, list[float]]] = {}

    def _series(self, table: dict[_Series, Any], labels: dict[str, object]) -> _Series:
        series = tuple(sorted((label(name), label(str(value))) for name, value in labels.items()))
        if series not in table and len(table) >= _MAX_SERIES:
            series = tuple((name, "other") for name, _ in series)
        return series

    def inc(self, name: str, value: float = 1.0, **labels: object) -> None:
        if _METRICS[name][0] == "histogram":
            raise ValueError(f"{name} is a histogram")
        with self._lock:
            table = self._counters.setdefault(name, {})
            series = self._series(table, labels)
            table[series] = table.get(series, 0.0) + value

    def set(self, name: str, value: float, **labels: object) -> None:
        if _METRICS[name][0] != "gauge":
            raise ValueError(f"{name} is not a gauge")
        with self._lock:
            table = self._counters.setdefault(name, {})
            table[self._series(table, labels)] = value

    def observe(self, name: str, seconds: float, **labels: object) -> None:
        if _METRICS[name][0] != "histogram":
            raise ValueError(f"{name} is not a histogram")
        if not (isinstance(seconds, int | float) and math.isfinite(seconds)) or seconds < 0:
            return
        with self._lock:
            table = self._histograms.setdefault(name, {})
            series = self._series(table, labels)
            # [버킷별 누적 수…, 합, 개수]
            cells = table.setdefault(series, [0.0] * (len(_BUCKETS) + 2))
            for index, bound in enumerate(_BUCKETS):
                if seconds <= bound:
                    cells[index] += 1
            cells[-2] += seconds
            cells[-1] += 1

    def value(self, name: str, **labels: object) -> float:
        """계수기 하나의 현재 값(테스트 · 진단용). 없으면 0."""
        series = tuple(sorted((label(key), label(str(item))) for key, item in labels.items()))
        with self._lock:
            return self._counters.get(name, {}).get(series, 0.0)

    def render(self) -> str:
        """Prometheus 글 형식(0.0.4)."""
        lines: list[str] = []
        with self._lock:
            for name in sorted(_METRICS):
                kind, text = _METRICS[name]
                counters = self._counters.get(name)
                histograms = self._histograms.get(name)
                if not counters and not histograms:
                    continue
                lines.append(f"# HELP {name} {text}")
                lines.append(f"# TYPE {name} {kind}")
                for series, value in sorted((counters or {}).items()):
                    lines.append(f"{name}{_render_labels(series)} {_number(value)}")
                for series, cells in sorted((histograms or {}).items()):
                    for bound, count in zip(_BUCKETS, cells, strict=False):
                        le = (("le", _number(bound)),)
                        lines.append(f"{name}_bucket{_render_labels(series, le)} {_number(count)}")
                    inf = (("le", "+Inf"),)
                    lines.append(f"{name}_bucket{_render_labels(series, inf)} {_number(cells[-1])}")
                    lines.append(f"{name}_sum{_render_labels(series)} {cells[-2]!r}")
                    lines.append(f"{name}_count{_render_labels(series)} {_number(cells[-1])}")
        return "\n".join(lines) + "\n"


_OUTCOMES = frozenset(
    {"forwarded", "blocked", "answered", "refused", "upstream_error", "error", "interrupted"}
)
_VERDICTS = frozenset({"allow", "mask", "warn", "block"})


class Recorder:
    """요청 하나의 결과를 메트릭과 감사 이벤트로 옮긴다.

    `trace` 는 서비스가 채운 dict 다 — 아래에서 읽는 키만 이벤트에 들어가고, 값은 모두 모양을
    다시 확인한다. 호출부가 실수로 다른 키를 넣어도 기록으로 가지 않는다.
    """

    def __init__(
        self,
        *,
        audit: AuditLog | None = None,
        mode: str = "interactive",
        policy: str = "default",
        layers: tuple[str, ...] = ("L0",),
        observe: bool = False,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.metrics = Metrics()
        self.audit = audit
        self._mode = label(mode)
        self._policy = label(policy)
        self._observe = bool(observe)
        self._clock = clock
        # 검사에 들어가 아직 적지 않은 요청 — 끌 때 기다리고, 못 기다린 것은 끊겼다고 적는다.
        self._open: dict[int, tuple[str, dict[str, Any], float]] = {}
        self._writing = 0
        self._closing = False
        self._quiet = threading.Condition()
        self.metrics.set(
            "garim_info",
            1,
            version=__version__,
            mode=self._mode,
            layers="+".join(label(layer) for layer in layers),
            observe="true" if observe else "false",
        )

    def http(self, status: int) -> None:
        self.metrics.inc("garim_http_responses_total", status=str(int(status)))

    def begin(self, endpoint: str, trace: dict[str, Any]) -> bool:
        """요청 하나를 시작한다. 끄는 중이면 False — 새 요청을 받지 않는다."""
        with self._quiet:
            if self._closing:
                return False
            self._open[id(trace)] = (endpoint, trace, time.perf_counter())
            return True

    def finish(self, trace: dict[str, Any], status: int, elapsed: float) -> None:
        """`begin` 한 요청을 적는다. `drain` 이 이미 적었으면 다시 적지 않는다."""
        with self._quiet:
            entry = self._open.pop(id(trace), None)
            if entry is None:
                return
            self._writing += 1
        try:
            self.record(entry[0], trace, status, elapsed)
        finally:
            with self._quiet:
                self._writing -= 1
                self._quiet.notify_all()

    def drain(self, seconds: float, hurry: Callable[[], bool] = lambda: False) -> int:
        """새 요청을 받지 않고 하던 요청을 `seconds` 까지 기다린다. 남은 것은 `interrupted` 로
        적고 그 수를 돌려준다. `hurry` 가 참이 되면 기다리기만 그만둔다 — 기록은 한다.

        ★ 0.2.0 검토 — 상류의 답을 기다리는 동안 서버를 끄면, 상류는 요청을 받았는데 감사 기록에는
          한 줄도 없었다.
        """
        deadline = time.monotonic() + seconds
        with self._quiet:
            self._closing = True
            while (self._open or self._writing) and not hurry():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._quiet.wait(min(remaining, 0.1))
            left, self._open = list(self._open.values()), {}
        for endpoint, trace, started in left:
            cut = {**trace, "outcome": "interrupted"}
            self.record(endpoint, cut, 503, time.perf_counter() - started)
        with self._quiet:
            self._quiet.wait_for(lambda: not self._writing, 1.0)
        return len(left)

    def record(self, endpoint: str, trace: dict[str, Any], status: int, elapsed: float) -> None:
        """기록 하나를 남긴다. 기록이 실패해도 요청 처리로 예외를 올리지 않는다."""
        try:
            self._record(endpoint, trace, status, elapsed)
        except Exception:  # 기록의 버그가 응답을 끊지 않게 — 실패는 센다
            self.metrics.inc("garim_audit_write_errors_total")

    def _record(self, endpoint: str, trace: dict[str, Any], status: int, elapsed: float) -> None:
        endpoint = label(endpoint)
        verdict = trace.get("verdict")
        verdict = verdict if verdict in _VERDICTS else "none"
        enforced = not self._observe
        outcome = trace.get("outcome")
        outcome = outcome if outcome in _OUTCOMES else "error"
        findings = [item for item in trace.get("findings") or () if isinstance(item, dict)]
        reasons = sorted({label(reason) for reason in trace.get("degraded_reasons") or ()})

        metrics = self.metrics
        metrics.inc(
            "garim_requests_total",
            endpoint=endpoint,
            verdict=verdict,
            enforced="true" if enforced else "false",
        )
        for item in findings:
            metrics.inc(
                "garim_findings_total",
                float(item.get("count", 0)),
                code=item.get("code", "other"),
                layer=item.get("layer", "other"),
            )
        for reason in reasons:
            metrics.inc("garim_degraded_total", reason=reason)
        metrics.observe("garim_request_duration_seconds", elapsed, endpoint=endpoint)
        for key, name in (
            ("inspect_seconds", "garim_inspect_duration_seconds"),
            ("upstream_seconds", "garim_upstream_duration_seconds"),
        ):
            if isinstance(trace.get(key), int | float):
                metrics.observe(name, trace[key], endpoint=endpoint)

        if self.audit is None or trace.get("audit") is False:
            return
        now = datetime.fromtimestamp(self._clock(), UTC)
        event: dict[str, Any] = {
            "schema": SCHEMA,
            "ts": now.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "request_id": label(trace.get("request_id")),
            "endpoint": endpoint,
            "direction": "response" if trace.get("direction") == "response" else "request",
            "outcome": outcome,
            "status": int(status),
            "verdict": verdict,
            "enforced": enforced,
            "degraded": bool(trace.get("degraded")) or bool(reasons),
            "degraded_reasons": reasons,
            "findings": [
                {
                    "source": label(item.get("source")),
                    "code": label(item.get("code")),
                    "layer": label(item.get("layer")),
                    "rule": label(item.get("rule")),
                    "count": int(item.get("count", 0)),
                    "max_confidence": float(item.get("max_confidence", 0.0)),
                }
                for item in findings
            ],
            "masked": {
                label(code): int(count)
                for code, count in sorted((trace.get("masked") or {}).items())
                if isinstance(count, int)
            },
            "attachments": [
                {"kind": label(item.get("kind")), "reason": label(item.get("reason"))}
                for item in trace.get("attachments") or ()
                if isinstance(item, dict)
            ],
            "stream": bool(trace.get("stream")),
            "mode": self._mode,
            "policy": self._policy,
            "duration_ms": round(max(elapsed, 0.0) * 1000, 3),
            "version": __version__,
        }
        gateway_call = call_id(trace.get("call_id"))
        if gateway_call is not None:
            event["call_id"] = gateway_call
        if not self.audit.write(event):
            metrics.inc("garim_audit_write_errors_total")
