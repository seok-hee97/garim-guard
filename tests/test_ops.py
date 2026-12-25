"""운영 표면 — 감사 이벤트 · 메트릭 · 관찰 모드 · `/health` · `degraded.min_verdict`.

기록은 "무엇을 판정했는가" 만 남긴다. 무엇이 들어 있었는지는 남기지 않는다 — 그 성질을 여기서
못박는다.
"""

from __future__ import annotations

import json
import os
import stat
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from garim.api import Inspector
from garim.audit import SCHEMA, AuditLog, Metrics, Recorder, call_id, label
from garim.policy.schema import PolicyConfig
from garim.proxy import ProxyConfig, ProxyError, ProxyService, serve

PHONE = "010-1234-5678"
EMAIL = "hong@example.test"
RRN = "900101-1234567"


class _Upstream:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def __call__(self, path: str, payload: dict[str, Any], headers: dict[str, str]) -> Any:
        self.calls.append(payload)
        last = payload["messages"][-1]["content"]
        return {"choices": [{"message": {"role": "assistant", "content": f"받음: {last}"}}]}


def _events(directory: Path) -> list[dict[str, Any]]:
    lines: list[str] = []
    for path in sorted(directory.glob("garim-audit-*.jsonl")):
        lines.extend(path.read_text(encoding="utf-8").splitlines())
    return [json.loads(line) for line in lines]


def _server(tmp_path: Path, upstream: Any, **config: Any) -> tuple[Any, AuditLog]:
    audit = AuditLog(tmp_path / "audit")
    service = ProxyService(
        ProxyConfig(upstream_base_url="https://upstream.test/v1", **config),
        sender=upstream,
        audit=audit,
    )
    server = serve(service, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, audit


def _call(
    server: Any,
    path: str,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], str]:
    request = urllib.request.Request(  # noqa: S310 - 루프백 테스트 서버
        f"http://127.0.0.1:{server.server_address[1]}{path}",
        data=None if body is None else json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="GET" if body is None else "POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=10) as response:
            return response.status, dict(response.headers), response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read().decode("utf-8")


def _chat(*contents: str) -> dict[str, Any]:
    return {"model": "x", "messages": [{"role": "user", "content": c} for c in contents]}


# ── 감사 이벤트 ────────────────────────────────────────────────────────────────────────────


def test_events_carry_counts_but_never_the_values(tmp_path: Path) -> None:
    """가린 요청 · 막은 요청 모두 — 이벤트 파일 어디에도 원문 값이 없다."""
    upstream = _Upstream()
    server, audit = _server(tmp_path, upstream)
    try:
        status, headers, _ = _call(
            server, "/v1/chat/completions", _chat(f"전화 {PHONE} 메일 {EMAIL} 로 연락 주세요")
        )
        assert status == 200
        blocked, _, _ = _call(server, "/v1/chat/completions", _chat(f"주민번호 {RRN} 확인"))
        assert blocked == 400
    finally:
        server.shutdown()
        server.server_close()
        audit.close()

    raw = "".join(p.read_text(encoding="utf-8") for p in (tmp_path / "audit").iterdir())
    for secret in (PHONE, EMAIL, RRN, "1234-5678", "hong", "900101", "연락 주세요", "확인"):
        assert secret not in raw

    masked, refused = _events(tmp_path / "audit")
    assert masked["schema"] == SCHEMA
    assert masked["endpoint"] == "chat.completions"
    assert (masked["outcome"], masked["status"], masked["verdict"]) == ("forwarded", 200, "mask")
    assert masked["enforced"] is True
    assert masked["masked"] == {"L-CM-02": 1, "L-CM-03": 1}
    assert {(f["code"], f["layer"], f["count"]) for f in masked["findings"]} == {
        ("L-CM-02", "L0", 1),
        ("L-CM-03", "L0", 1),
    }
    # 탐지 위치(span) · 마스킹본 · 토큰은 이벤트에 자리가 없다.
    assert set(masked["findings"][0]) == {
        "source",
        "code",
        "layer",
        "rule",
        "count",
        "max_confidence",
    }
    assert masked["request_id"] == headers["X-Garim-Request-Id"]
    assert (refused["outcome"], refused["status"], refused["verdict"]) == ("blocked", 400, "block")
    assert refused["masked"] == {}
    assert [f["code"] for f in refused["findings"]] == ["L-KR-01"]


def test_audit_files_are_private_and_append_only(tmp_path: Path) -> None:
    directory = tmp_path / "deep" / "audit"
    log = AuditLog(directory)
    assert log.write({"n": 1})
    log.close()
    again = AuditLog(directory)  # 다시 띄워도 덮어쓰지 않는다
    assert again.write({"n": 2})
    again.close()
    (path,) = directory.iterdir()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert [json.loads(line)["n"] for line in path.read_text().splitlines()] == [1, 2]


def _today_file() -> str:
    from datetime import UTC, datetime

    return f"garim-audit-{datetime.now(UTC).date().isoformat()}.jsonl"


@pytest.mark.parametrize("mode", [0o777, 0o770, 0o702, 0o1777])
def test_a_directory_others_can_write_to_is_refused(tmp_path: Path, mode: int) -> None:
    # 남이 쓸 수 있는 곳이면 내일 쓸 파일 이름(날짜라서 미리 안다)에 링크 · FIFO 를 놓을 수 있다.
    shared = tmp_path / "shared"
    shared.mkdir()
    os.chmod(shared, mode)
    with pytest.raises(PermissionError):
        AuditLog(shared)
    assert list(shared.iterdir()) == []
    os.chmod(shared, 0o755)  # 읽기만 열려 있는 것은 받는다 — 파일은 0600 이다
    AuditLog(shared).close()
    assert stat.S_IMODE((shared / _today_file()).stat().st_mode) == 0o600


def test_the_audit_file_is_not_opened_through_a_link(tmp_path: Path) -> None:
    directory = tmp_path / "audit"
    directory.mkdir(mode=0o700)
    target = tmp_path / "elsewhere.txt"
    os.symlink(target, directory / _today_file())
    with pytest.raises(OSError):
        AuditLog(directory)
    assert not target.exists(), "링크를 따라가 다른 파일을 만들었다"

    (directory / _today_file()).unlink()
    precious = tmp_path / "precious.txt"
    precious.write_text("keep\n", encoding="utf-8")
    os.link(precious, directory / _today_file())  # 하드 링크 — 같은 파일의 다른 이름
    with pytest.raises(PermissionError):
        AuditLog(directory)
    assert precious.read_text(encoding="utf-8") == "keep\n"


def test_an_audit_file_of_another_user_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 디렉터리는 우리 것인데 그 안의 파일이 남의 것이다 — 거기에 쓰지 않는다.
    directory = tmp_path / "audit"
    directory.mkdir(mode=0o700)
    real = os.fstat

    def someone_elses(fd: int) -> Any:
        held = real(fd)
        if not stat.S_ISREG(held.st_mode):
            return held
        return os.stat_result((*held[:4], held.st_uid + 1, *held[5:10]))

    with monkeypatch.context() as patched:
        patched.setattr(os, "fstat", someone_elses)
        with pytest.raises(PermissionError, match="regular file of this user"):
            AuditLog(directory)
    AuditLog(directory).close()


def test_an_existing_audit_file_is_narrowed_to_its_owner(tmp_path: Path) -> None:
    directory = tmp_path / "audit"
    directory.mkdir(mode=0o700)
    path = directory / _today_file()
    path.write_text("", encoding="utf-8")
    os.chmod(path, 0o644)
    log = AuditLog(directory)
    assert log.write({"n": 1})
    log.close()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.parametrize("reader", [False, True])
def test_a_fifo_in_tomorrows_place_does_not_stop_the_server(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], reader: bool
) -> None:
    # 자정에 파일을 바꿀 때 FIFO 를 열다가 잠금을 쥔 채 멈췄다 — 요청 스레드가 하나씩 다 멈췄다.
    now = [1_800_000_000.0]
    log = AuditLog(tmp_path, clock=lambda: now[0])
    assert log.write({"n": 0})
    now[0] += 86_400
    from datetime import UTC, datetime

    name = f"garim-audit-{datetime.fromtimestamp(now[0], UTC).date().isoformat()}.jsonl"
    os.mkfifo(tmp_path / name)
    held = os.open(tmp_path / name, os.O_RDONLY | os.O_NONBLOCK) if reader else None
    done: list[bool] = []
    threads = [
        threading.Thread(target=lambda: done.append(log.write({"n": 1})), daemon=True)
        for _ in range(3)
    ]
    started = time.monotonic()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(5)
    if held is not None:
        os.close(held)
    assert done == [False, False, False], "쓰지 못한 것은 세고, 멈추지 않는다"
    assert time.monotonic() - started < 5
    assert log.errors == 3
    assert "audit event was not written" in capsys.readouterr().err
    log.close()


def test_a_log_file_deleted_underneath_is_opened_again(tmp_path: Path) -> None:
    # 열린 핸들에 계속 써서, 파일을 지우면 자정까지의 기록이 아무 데도 남지 않았다.
    log = AuditLog(tmp_path)
    assert log.write({"n": 1})
    (path,) = tmp_path.iterdir()
    path.unlink()
    assert log.write({"n": 2}) and log.write({"n": 3})
    log.close()
    assert [json.loads(line)["n"] for line in path.read_text().splitlines()] == [2, 3]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert log.errors == 0


def test_retention_is_bounded_on_both_sides(tmp_path: Path) -> None:
    # `10**9` 일은 날짜 계산이 넘친다 — 시작할 때 거절한다.
    for days in (0, -1, 36_501, 10**9):
        with pytest.raises(ValueError, match="retention_days"):
            AuditLog(tmp_path / "refused", retention_days=days)
    AuditLog(tmp_path / "ok", retention_days=36_500).close()


def test_retention_ignores_names_this_module_never_writes(tmp_path: Path) -> None:
    wide = "garim-audit-２０２０-０１-０１.jsonl"  # 전각 숫자 — `\d` 는 이것도 받았다
    (tmp_path / wide).write_text("x", encoding="utf-8")
    (tmp_path / "garim-audit-2020-01-01.jsonl").write_text("x", encoding="utf-8")
    AuditLog(tmp_path, retention_days=30).close()
    names = {path.name for path in tmp_path.iterdir()}
    assert wide in names and "garim-audit-2020-01-01.jsonl" not in names


def test_a_new_day_starts_a_new_file_and_retention_deletes_only_its_own(tmp_path: Path) -> None:
    day = 86_400.0
    now = [1_800_000_000.0]
    log = AuditLog(tmp_path, retention_days=2, clock=lambda: now[0])
    first = next(tmp_path.iterdir()).name
    # 지우면 안 되는 것 — 이름이 다른 파일, 같은 이름 꼴의 디렉터리 · 심볼릭 링크.
    keep = tmp_path / "notes.jsonl"
    keep.write_text("mine", encoding="utf-8")
    other = tmp_path / "garim-audit-2001-01-01.jsonl.bak"
    other.write_text("mine", encoding="utf-8")
    folder = tmp_path / "garim-audit-2001-01-02.jsonl"
    folder.mkdir()
    outside = tmp_path.parent / f"{tmp_path.name}-outside.txt"
    outside.write_text("outside", encoding="utf-8")
    link = tmp_path / "garim-audit-2001-01-03.jsonl"
    os.symlink(outside, link)
    old = tmp_path / "garim-audit-2001-01-04.jsonl"
    old.write_text("{}\n", encoding="utf-8")

    log.write({"n": 1})
    for step in (1, 2, 3):
        now[0] += day
        log.write({"n": step + 1})
    log.close()

    names = {path.name for path in tmp_path.iterdir()}
    assert first not in names, "보존 기간을 넘긴 자기 파일은 지운다"
    assert old.name not in names
    assert {keep.name, other.name, folder.name, link.name} <= names
    assert outside.read_text(encoding="utf-8") == "outside"
    assert len([n for n in names if n.startswith("garim-audit-2027") and n.endswith(".jsonl")]) == 3


def test_without_retention_nothing_is_deleted(tmp_path: Path) -> None:
    old = tmp_path / "garim-audit-2001-01-04.jsonl"
    old.write_text("{}\n", encoding="utf-8")
    log = AuditLog(tmp_path)
    log.write({"n": 1})
    log.close()
    assert old.exists()


def test_a_failed_write_is_counted_and_does_not_raise(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = AuditLog(tmp_path)
    log.close()
    os.close(os.open(tmp_path / "x", os.O_CREAT | os.O_WRONLY))
    log._fd = 10**6  # 닫힌 디스크립터 — 쓰기가 실패한다
    log._day = None
    blocker = tmp_path / "garim-audit-blocked"
    blocker.mkdir()
    log._directory = blocker / "missing"  # 다시 열 수도 없다
    assert log.write({"n": 1}) is False
    assert log.write({"n": 2}) is False
    assert log.errors == 2
    assert capsys.readouterr().err.count("audit event was not written") == 1
    log._fd = None


def test_unwritable_directory_refuses_to_start(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    with pytest.raises(OSError):
        AuditLog(blocker / "audit")
    with pytest.raises(ValueError, match="retention_days"):
        AuditLog(tmp_path / "refused", retention_days=0)


def test_strings_from_outside_are_reduced_to_a_shape_or_dropped(tmp_path: Path) -> None:
    """호출부가 실수로 값을 넣어도 기록으로 가지 않는다 — 모양이 맞지 않으면 `other` 다."""
    assert label("L-CM-02") == "L-CM-02"
    assert label("judge:local-chat:gemma-4-e2b-it") == "judge:local-chat:gemma-4-e2b-it"
    assert label("전화 010") == "other"
    assert label("a b") == "other"
    assert label("x" * 65) == "other"
    assert label(None) == "other"
    assert call_id("0F8FAD5B-D9CB-469F-A165-70867728950E") == "0f8fad5b-d9cb-469f-a165-70867728950e"
    assert call_id("hong@example.test") is None
    assert call_id(123) is None

    log = AuditLog(tmp_path)
    recorder = Recorder(audit=log, policy="custom:abc", clock=lambda: 1_800_000_000.0)
    recorder.record(
        "chat.completions",
        {
            "request_id": f"메일 {EMAIL}",
            "verdict": PHONE,
            "outcome": EMAIL,
            "degraded_reasons": [f"사유 {PHONE}", "l1_timeout"],
            "findings": [{"source": EMAIL + " x", "code": "전화", "layer": "L0", "count": 2}],
            "masked": {f"코드 {PHONE}": 1, "L-CM-02": "many"},
            "attachments": [{"kind": f"파일 {EMAIL}.pdf", "reason": "document_too_large"}],
            "call_id": EMAIL,
            "raw_text": f"{PHONE} {EMAIL}",  # 읽지 않는 키
        },
        200,
        0.01,
    )
    log.close()
    raw = next(tmp_path.iterdir()).read_text(encoding="utf-8")
    assert PHONE not in raw and EMAIL not in raw and "hong" not in raw
    (event,) = _events(tmp_path)
    assert event["verdict"] == "none"
    assert event["outcome"] == "error"
    assert event["request_id"] == "other"
    assert event["degraded_reasons"] == ["l1_timeout", "other"]
    assert event["attachments"] == [{"kind": "other", "reason": "document_too_large"}]
    assert "call_id" not in event and "raw_text" not in event
    assert event["ts"] == "2027-01-15T08:00:00.000Z"


def test_recording_never_breaks_the_request() -> None:
    class _Broken:
        def write(self, event: dict[str, Any]) -> bool:
            raise RuntimeError("disk gone")

    recorder = Recorder(audit=_Broken())  # type: ignore[arg-type]
    recorder.record("chat.completions", {"verdict": "allow", "outcome": "forwarded"}, 200, 0.1)
    assert recorder.metrics.value("garim_audit_write_errors_total") == 1


# ── 메트릭 ─────────────────────────────────────────────────────────────────────────────────


def test_metrics_render_as_prometheus_text() -> None:
    metrics = Metrics()
    metrics.inc(
        "garim_requests_total", endpoint="chat.completions", verdict="mask", enforced="true"
    )
    metrics.inc(
        "garim_requests_total", endpoint="chat.completions", verdict="mask", enforced="true"
    )
    metrics.observe("garim_request_duration_seconds", 0.02, endpoint="chat.completions")
    metrics.observe("garim_request_duration_seconds", 100.0, endpoint="chat.completions")
    text = metrics.render()
    assert "# TYPE garim_requests_total counter" in text
    assert (
        'garim_requests_total{endpoint="chat.completions",enforced="true",verdict="mask"} 2' in text
    )
    assert 'garim_request_duration_seconds_bucket{endpoint="chat.completions",le="0.025"} 1' in text
    assert 'garim_request_duration_seconds_bucket{endpoint="chat.completions",le="+Inf"} 2' in text
    assert 'garim_request_duration_seconds_count{endpoint="chat.completions"} 2' in text
    assert text.endswith("\n")
    with pytest.raises(KeyError):
        metrics.inc("garim_made_up_total")


def test_label_values_cannot_grow_without_bound_or_carry_text() -> None:
    metrics = Metrics()
    metrics.inc("garim_degraded_total", reason=f"전화 {PHONE}")
    for index in range(600):
        metrics.inc("garim_degraded_total", reason=f"reason_{index}")
    text = metrics.render()
    assert PHONE not in text
    series = [line for line in text.splitlines() if line.startswith("garim_degraded_total{")]
    assert len(series) <= 257
    total = sum(float(line.rsplit(" ", 1)[1]) for line in series)
    assert total == 601, "접힌 계열로 가도 건수는 잃지 않는다"


# ── 프록시의 GET · 헤더 ───────────────────────────────────────────────────────────────────


def test_health_ready_and_metrics_say_nothing_about_requests(tmp_path: Path) -> None:
    upstream = _Upstream()
    server, audit = _server(tmp_path, upstream)
    try:
        _call(server, "/v1/chat/completions", _chat(f"전화 {PHONE}"))
        status, _, body = _call(server, "/health")
        assert (status, json.loads(body)) == (200, {"status": "ok"})
        status, _, body = _call(server, "/ready")
        ready = json.loads(body)
        assert status == 200
        assert ready["status"] == "ready"
        assert ready["layers"] == ["L0"]
        assert (ready["observe"], ready["audit"], ready["policy"]) == (False, True, "default")
        status, headers, text = _call(server, "/metrics")
        assert status == 200
        assert headers["Content-Type"].startswith("text/plain; version=0.0.4")
        assert (
            'garim_requests_total{endpoint="chat.completions",enforced="true",verdict="mask"} 1'
            in text
        )
        assert 'garim_findings_total{code="L-CM-02",layer="L0"} 1' in text
        assert PHONE not in text and "PHONE_1" not in text
        assert _call(server, "/v1/models")[0] == 404
        assert _call(server, "/metrics/../v1/chat/completions")[0] == 404
    finally:
        server.shutdown()
        server.server_close()
        audit.close()
    assert len(upstream.calls) == 1, "GET 은 상류로 가지 않는다"


def test_a_body_sent_with_a_get_is_not_read_as_a_second_request(tmp_path: Path) -> None:
    import socket

    server, audit = _server(tmp_path, _Upstream())
    try:
        smuggled = b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        head = f"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {len(smuggled)}\r\n\r\n"
        with socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=10) as peer:
            peer.sendall(head.encode("ascii") + smuggled)
            received = b""
            while chunk := peer.recv(65536):
                received += chunk
    finally:
        server.shutdown()
        server.server_close()
        audit.close()
    assert received.count(b"HTTP/1.") == 1, "본문을 다음 요청으로 읽었다"
    assert b'"status": "ok"' in received and b"garim_info" not in received


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({}, 200),
        ({"Host": "localhost:8080"}, 200),
        ({"Host": "[::1]:8080"}, 200),
        ({"Origin": "http://localhost:3000"}, 200),
        # DNS 리바인딩 — 공격자의 이름이 127.0.0.1 로 풀려 브라우저가 같은 출처로 읽는다.
        ({"Host": "attacker.example:8080"}, 403),
        ({"Host": "127.0.0.1.attacker.example"}, 403),
        ({"Origin": "https://attacker.example"}, 403),
        ({"Origin": "null"}, 403),
    ],
)
def test_get_endpoints_refuse_pages_from_other_origins(
    tmp_path: Path, headers: dict[str, str], expected: int
) -> None:
    server, audit = _server(tmp_path, _Upstream())
    try:
        for path in ("/health", "/ready", "/metrics"):
            assert _call(server, path, headers=headers)[0] == expected, path
    finally:
        server.shutdown()
        server.server_close()
        audit.close()


def test_requests_refused_before_inspection_leave_no_event(tmp_path: Path) -> None:
    """본문을 읽기 전에 거절한 것(404 · 다른 출처)은 검사한 요청이 아니다 — 응답 수만 센다."""
    server, audit = _server(tmp_path, _Upstream())
    try:
        assert _call(server, "/v1/embeddings", {"input": PHONE})[0] == 404
        refused = _call(
            server,
            "/v1/chat/completions",
            _chat("hi"),
            headers={"Origin": "https://attacker.example"},
        )
        assert refused[0] == 403
        # 검사에 들어간 뒤의 거절(모르는 역할)은 기록한다.
        bad = {"model": "x", "messages": [{"role": "moderator", "content": PHONE}]}
        assert _call(server, "/v1/chat/completions", bad)[0] == 400
        text = _call(server, "/metrics")[2]
    finally:
        server.shutdown()
        server.server_close()
        audit.close()
    (event,) = _events(tmp_path / "audit")
    assert (event["outcome"], event["status"], event["verdict"]) == ("refused", 400, "none")
    assert 'garim_http_responses_total{status="404"} 1' in text
    assert 'garim_http_responses_total{status="403"} 1' in text
    assert PHONE not in (tmp_path / "audit").joinpath(
        next(p.name for p in (tmp_path / "audit").iterdir())
    ).read_text(encoding="utf-8")


def test_upstream_failure_is_recorded_as_such(tmp_path: Path) -> None:
    from garim.proxy import ProxyError

    def failing(path: str, payload: dict[str, Any], headers: dict[str, str]) -> Any:
        raise ProxyError(502, "upstream is unreachable: test")

    server, audit = _server(tmp_path, failing)
    try:
        assert _call(server, "/v1/chat/completions", _chat(f"전화 {PHONE}"))[0] == 502
    finally:
        server.shutdown()
        server.server_close()
        audit.close()
    (event,) = _events(tmp_path / "audit")
    assert (event["outcome"], event["status"], event["verdict"]) == ("upstream_error", 502, "mask")


# ── 관찰 모드 ──────────────────────────────────────────────────────────────────────────────


def test_observe_mode_records_the_verdict_but_changes_nothing(tmp_path: Path) -> None:
    upstream = _Upstream()
    server, audit = _server(tmp_path, upstream, observe=True)
    try:
        masked = _chat(f"전화 {PHONE}")
        status, headers, body = _call(server, "/v1/chat/completions", masked)
        assert status == 200
        assert headers["X-Garim-Observe"] == "true"
        assert headers["X-Garim-Verdict"] == "mask"
        blocked = _chat(f"주민번호 {RRN} 확인")
        status, headers, _ = _call(server, "/v1/chat/completions", blocked)
        assert status == 200, "관찰 모드는 막지 않는다"
        assert headers["X-Garim-Verdict"] == "block"
        ready = json.loads(_call(server, "/ready")[2])
        metrics = _call(server, "/metrics")[2]
    finally:
        server.shutdown()
        server.server_close()
        audit.close()
    # 받은 그대로 나갔다 — 가리지 않았다.
    assert upstream.calls[0]["messages"] == masked["messages"]
    assert upstream.calls[1]["messages"] == blocked["messages"]
    assert ready["observe"] is True
    assert 'observe="true"' in metrics
    assert (
        'garim_requests_total{endpoint="chat.completions",enforced="false",verdict="block"} 1'
        in (metrics)
    )
    first, second = _events(tmp_path / "audit")
    assert (first["verdict"], first["enforced"], first["outcome"]) == ("mask", False, "forwarded")
    assert first["masked"] == {}, "관찰 모드에서는 가린 것이 없다"
    assert (second["verdict"], second["enforced"], second["outcome"]) == (
        "block",
        False,
        "forwarded",
    )


def _uninspectable() -> dict[str, Any]:
    call = {"id": "c1", "type": "function", "function": {"name": "f", "arguments": '{"a":1,"a":2}'}}
    return {
        "model": "x",
        "messages": [
            {"role": "user", "content": f"전화 {PHONE}"},
            {"role": "assistant", "content": None, "tool_calls": [call]},
            {"role": "tool", "tool_call_id": "c1", "content": "ok"},
        ],
    }


def test_observe_mode_forwards_what_enforcement_would_have_refused(tmp_path: Path) -> None:
    # 관찰 모드인데도 검사할 수 없는 요청은 400 이었다 — 시험 삼아 세운 프록시가 요청을 깨뜨렸다.
    upstream = _Upstream()
    server, audit = _server(tmp_path, upstream, observe=True)
    try:
        payload = _uninspectable()
        status, headers, _ = _call(server, "/v1/chat/completions", payload)
        assert status == 200
        assert headers["X-Garim-Observe"] == "true"
        assert headers["X-Garim-Degraded-Reasons"] == "request_uninspectable"
        assert "X-Garim-Verdict" not in headers, "판정은 내지 못했다"
    finally:
        server.shutdown()
        server.server_close()
        audit.close()
    assert upstream.calls[0]["messages"] == payload["messages"]
    (event,) = _events(tmp_path / "audit")
    assert (event["outcome"], event["status"], event["verdict"]) == ("forwarded", 200, "none")
    assert (event["enforced"], event["degraded_reasons"]) == (False, ["request_uninspectable"])
    assert PHONE not in json.dumps(event)

    # 막는 모드에서는 지금까지처럼 거절한다.
    enforcing = ProxyService(
        ProxyConfig(upstream_base_url="https://upstream.test/v1"), sender=_Upstream()
    )
    with pytest.raises(ProxyError) as refused:
        enforcing.handle_chat_completions(_uninspectable(), {})
    assert refused.value.status == 400


def _unreadable_number() -> dict[str, Any]:
    payload = _uninspectable()
    function = payload["messages"][1]["tool_calls"][0]["function"]
    function["arguments"] = '{"n": ' + "9" * 5_000 + "}"
    return payload


def test_observe_mode_forwards_whatever_goes_wrong_while_inspecting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 관찰 모드인데 검사 중의 예외는 500 이었다 — 인자 안의 4,300자리 넘는 정수 하나로 났다.
    def config(**extra: Any) -> ProxyConfig:
        return ProxyConfig(upstream_base_url="https://upstream.test/v1", **extra)

    upstream = _Upstream()
    watching = ProxyService(config(observe=True), sender=upstream)
    payload = _unreadable_number()
    trace: dict[str, Any] = {}
    status, _, headers = watching.handle_chat_completions(payload, {}, trace)
    assert (status, headers["X-Garim-Degraded-Reasons"]) == (200, "request_uninspectable")
    assert upstream.calls[0]["messages"] == payload["messages"]

    def crash(*_: Any, **__: Any) -> Any:
        raise RuntimeError(f"값 {PHONE}")

    monkeypatch.setattr(watching, "inspect", crash)
    trace = {}
    status, _, headers = watching.handle_chat_completions(_chat(f"전화 {PHONE}"), {}, trace)
    assert (status, headers["X-Garim-Degraded-Reasons"]) == (200, "inspection_failed")
    assert headers["X-Garim-Observe"] == "true" and "X-Garim-Verdict" not in headers
    assert trace["degraded_reasons"] == ["inspection_failed"]
    assert len(upstream.calls) == 2

    # 막는 모드에서는 보내지 않는다 — 읽을 수 없는 수는 400, 검사 중의 예외는 그대로 오른다(500).
    unsent = _Upstream()
    enforcing = ProxyService(config(), sender=unsent)
    with pytest.raises(ProxyError) as refused:
        enforcing.handle_chat_completions(_unreadable_number(), {})
    assert refused.value.status == 400
    monkeypatch.setattr(enforcing, "inspect", crash)
    with pytest.raises(RuntimeError):
        enforcing.handle_chat_completions(_chat("hi"), {})
    assert unsent.calls == []


def test_observe_mode_is_off_unless_asked(tmp_path: Path) -> None:
    assert ProxyConfig(upstream_base_url="https://upstream.test/v1").observe is False
    upstream = _Upstream()
    service = ProxyService(
        ProxyConfig(upstream_base_url="https://upstream.test/v1"), sender=upstream
    )
    status, _, headers = service.handle_chat_completions(_chat(f"주민번호 {RRN} 확인"), {})
    assert status == 400
    assert "X-Garim-Observe" not in headers
    assert upstream.calls == []


# ── degraded.min_verdict ───────────────────────────────────────────────────────────────────


class _Flaky:
    name = "flaky"

    def infer(self, text: str, **_: Any) -> Any:
        raise RuntimeError("boom")


@pytest.mark.parametrize(
    ("floor", "clean", "with_email"),
    [("allow", "allow", "mask"), ("warn", "warn", "warn"), ("block", "block", "block")],
)
def test_degraded_floor_raises_the_verdict_of_a_partly_inspected_input(
    floor: str, clean: str, with_email: str
) -> None:
    config = PolicyConfig.model_validate({"degraded": {"min_verdict": floor}})
    inspector = Inspector(config, l1_backend=_Flaky())  # type: ignore[arg-type]
    result = inspector.check("오늘 회의는 세 시입니다")
    assert result.degraded is True
    assert "l1_error:RuntimeError" in result.degraded_reasons
    assert result.verdict == clean
    assert inspector.check(f"메일 {EMAIL}").verdict == with_email


def test_degraded_floor_never_lowers_and_does_not_touch_complete_inspections() -> None:
    config = PolicyConfig.model_validate({"degraded": {"min_verdict": "warn"}})
    complete = Inspector(config)
    assert complete.check("오늘 회의는 세 시입니다").verdict == "allow"
    assert complete.check(f"메일 {EMAIL}").verdict == "mask"
    flaky = Inspector(config, l1_backend=_Flaky())  # type: ignore[arg-type]
    assert flaky.check(f"주민번호 {RRN} 확인").verdict == "block"
    with pytest.raises(ValueError):
        PolicyConfig.model_validate({"degraded": {"min_verdict": "mask"}})
    with pytest.raises(ValueError):
        PolicyConfig.model_validate({"degraded": {"min_verdit": "block"}})


def test_degraded_floor_does_not_treat_a_long_conversation_as_unseen(tmp_path: Path) -> None:
    # `min_verdict: block` 이면 메시지가 64개를 넘는 대화가 전부 막혔다. 개수만 넘었을 때는 건너뛴
    # 검사가 없다(L0 는 전량 돈다).
    from garim.guardrail import GuardrailConfig, GuardrailService
    from garim.models import Segment

    config = PolicyConfig.model_validate({"degraded": {"min_verdict": "block"}})
    turns = [Segment("안녕하세요") for _ in range(66)]
    result = Inspector(config).check(turns)
    assert result.degraded_reasons == ["segment_cap_exceeded"]
    assert result.verdict == "warn", "지금까지처럼 warn 이고, 하한이 block 으로 올리지 않는다"
    # 덜 본 것이 함께 있으면 올린다.
    flaky = Inspector(config, l1_backend=_Flaky()).check(turns)  # type: ignore[arg-type]
    assert "segment_cap_exceeded" in flaky.degraded_reasons
    assert flaky.verdict == "block"

    policy = tmp_path / "policy.yaml"
    policy.write_text("version: 1\ndegraded:\n  min_verdict: block\n", encoding="utf-8")
    messages = [
        {"role": "user" if index % 2 == 0 else "assistant", "content": "안녕"}
        for index in range(66)
    ]
    upstream = _Upstream()
    proxy = ProxyService(
        ProxyConfig(upstream_base_url="https://upstream.test/v1", policy_path=str(policy)),
        sender=upstream,
    )
    status, _, headers = proxy.handle_chat_completions({"model": "x", "messages": messages}, {})
    assert (status, headers["X-Garim-Verdict"]) == (200, "warn")
    assert len(upstream.calls) == 1
    guardrail = GuardrailService(GuardrailConfig(policy_path=str(policy)))
    request = {
        "input_type": "request",
        "texts": [message["content"] for message in messages],
        "structured_messages": messages,
    }
    assert guardrail.handle(request)[1] == {"action": "NONE"}


def test_degraded_floor_blocks_at_the_proxy(tmp_path: Path) -> None:
    policy = tmp_path / "policy.yaml"
    policy.write_text("version: 1\ndegraded:\n  min_verdict: block\n", encoding="utf-8")
    upstream = _Upstream()
    service = ProxyService(
        ProxyConfig(upstream_base_url="https://upstream.test/v1", policy_path=str(policy)),
        sender=upstream,
        l1_backend=_Flaky(),  # type: ignore[arg-type]
    )
    status, _, headers = service.handle_chat_completions(_chat("오늘 회의는 세 시입니다"), {})
    assert status == 400
    assert headers["X-Garim-Verdict"] == "block"
    assert headers["X-Garim-Degraded"] == "true"
    assert upstream.calls == []
    assert service.policy_label.startswith("custom:")
    assert len(service.policy_label) == len("custom:") + 12


# ── CLI ────────────────────────────────────────────────────────────────────────────────────


def _stop_at_once(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """서버를 띄우자마자 멈춘다. 돌려주는 목록에 뜬 서버의 서비스가 차례로 담긴다."""
    from garim import proxy

    services: list[Any] = []

    def interrupted(self: Any) -> None:
        services.append(self.RequestHandlerClass.service)
        raise KeyboardInterrupt

    monkeypatch.setattr(proxy._Server, "serve_forever", interrupted)
    return services


def test_cli_options_reach_the_server_that_is_started(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # 배너와 종료 코드만 봐서, 옵션을 서버에 넘기지 않아도 테스트가 통과했다.
    from garim.cli import main

    services = _stop_at_once(monkeypatch)
    monkeypatch.setenv("GARIM_GUARDRAIL_API_KEY", "s3cret-value-0123456789")
    audit = tmp_path / "audit"
    assert main(["guardrail", "--port", "0"]) == 0
    plain = services[-1]
    assert (plain.observe, plain.recorder.audit) == (False, None)
    assert (plain.config.api_key, plain.config.vault_ttl_seconds) == (
        "s3cret-value-0123456789",
        900.0,
    )
    err = capsys.readouterr().err
    assert "experimental" in err and "Chat Completions" in err

    options = ["--observe", "--audit-dir", str(audit), "--vault-ttl", "60"]
    assert main(["guardrail", "--port", "0", *options]) == 0
    tuned = services[-1]
    assert tuned.observe is True and tuned.config.observe is True
    assert tuned.recorder.audit is not None and tuned.recorder.audit.directory == audit
    assert tuned.config.vault_ttl_seconds == 60.0
    assert tuned.ready()["observe"] is True and tuned.ready()["audit"] is True

    monkeypatch.delenv("GARIM_GUARDRAIL_API_KEY")
    assert main(["guardrail", "--port", "0"]) == 0
    assert services[-1].config.api_key is None
    capsys.readouterr()

    upstream = ["proxy", "--upstream", "https://upstream.test/v1", "--port", "0"]
    assert main(upstream) == 0
    assert (services[-1].observe, services[-1].recorder.audit) == (False, None)
    assert "experimental" not in capsys.readouterr().err
    assert main([*upstream, "--observe", "--audit-dir", str(audit)]) == 0
    assert services[-1].observe is True
    assert services[-1].recorder.audit.directory == audit


def test_cli_guardrail_refuses_a_key_that_is_not_utf8(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from garim.cli import main

    _stop_at_once(monkeypatch)
    monkeypatch.setenv("GARIM_GUARDRAIL_API_KEY", "s3cret\udcff-value-0123456789")
    assert main(["guardrail", "--port", "0"]) == 4
    err = capsys.readouterr().err
    assert "valid UTF-8" in err and "s3cret" not in err and "Traceback" not in err


def test_cli_proxy_announces_observe_mode_loudly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from garim.cli import main

    _stop_at_once(monkeypatch)
    audit = tmp_path / "audit"
    code = main(
        [
            "proxy",
            "--upstream",
            "https://upstream.test/v1",
            "--port",
            "0",
            "--audit-dir",
            str(audit),
            "--audit-retention-days",
            "30",
            "--observe",
        ]
    )
    err = capsys.readouterr().err
    assert code == 0
    assert "NOTHING IS MASKED OR BLOCKED" in err
    assert f"audit={audit}" in err
    assert [path.name.startswith("garim-audit-") for path in audit.iterdir()] == [True]

    assert main(["proxy", "--upstream", "https://upstream.test/v1", "--port", "0"]) == 0
    quiet = capsys.readouterr().err
    assert "observe" not in quiet and "audit=" not in quiet

    main(["proxy", "--upstream", "https://upstream.test/v1", "--port", "0", "--observe"])
    assert "without --audit-dir" in capsys.readouterr().err


def test_cli_guardrail_takes_its_key_from_the_environment_only(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from garim.cli import main

    _stop_at_once(monkeypatch)
    monkeypatch.delenv("GARIM_GUARDRAIL_API_KEY", raising=False)
    assert main(["guardrail", "--port", "0"]) == 0
    err = capsys.readouterr().err
    assert "/beta/litellm_basic_guardrail_api" in err and "api_key=off" in err

    monkeypatch.setenv("GARIM_GUARDRAIL_API_KEY", "s3cret-value")
    assert main(["guardrail", "--port", "0"]) == 0
    err = capsys.readouterr().err
    assert "api_key=on" in err
    assert "s3cret-value" not in err, "키를 배너에 찍지 않는다"

    monkeypatch.setenv("GARIM_GUARDRAIL_API_KEY", "  ")
    assert main(["guardrail", "--port", "0"]) == 4
    assert "GARIM_GUARDRAIL_API_KEY is set but empty" in capsys.readouterr().err
    with pytest.raises(SystemExit) as raised:
        main(["guardrail", "--api-key", "x"])
    assert raised.value.code == 4


def test_cli_guardrail_needs_a_key_to_leave_loopback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """가드레일 서버는 가린 값을 호출 ID 로 되돌려 준다 — 키 없이 다른 호스트에 열지 않는다."""
    from garim.cli import main

    _stop_at_once(monkeypatch)
    monkeypatch.delenv("GARIM_GUARDRAIL_API_KEY", raising=False)
    assert main(["guardrail", "--host", "0.0.0.0", "--port", "0"]) == 4  # noqa: S104
    assert "set GARIM_GUARDRAIL_API_KEY" in capsys.readouterr().err
    assert main(["guardrail", "--host", "::1", "--port", "0"]) == 0
    capsys.readouterr()
    # 루프백 밖에서는 키가 유일한 문이다 — 짧은 키로는 열지 않는다.
    monkeypatch.setenv("GARIM_GUARDRAIL_API_KEY", "s3cret-value")
    assert main(["guardrail", "--host", "0.0.0.0", "--port", "0"]) == 4  # noqa: S104
    err = capsys.readouterr().err
    assert "shorter than 16 characters" in err and "s3cret-value" not in err
    assert main(["guardrail", "--port", "0"]) == 0, "루프백에서는 받는다"
    capsys.readouterr()
    monkeypatch.setenv("GARIM_GUARDRAIL_API_KEY", "s3cret-value-0123456789")
    assert main(["guardrail", "--host", "0.0.0.0", "--port", "0"]) == 0  # noqa: S104
    assert "travel unencrypted" in capsys.readouterr().err


def test_cli_refuses_bad_audit_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from garim.cli import main

    _stop_at_once(monkeypatch)
    base = ["proxy", "--upstream", "https://upstream.test/v1", "--port", "0"]
    assert main([*base, "--audit-retention-days", "7"]) == 4
    assert "--audit-retention-days needs --audit-dir" in capsys.readouterr().err
    for bad in ("0", "-1", "abc", "99999"):
        with pytest.raises(SystemExit) as raised:
            main([*base, "--audit-dir", str(tmp_path / "a"), "--audit-retention-days", bad])
        assert raised.value.code == 4
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    assert main([*base, "--audit-dir", str(blocker / "audit")]) == 4
