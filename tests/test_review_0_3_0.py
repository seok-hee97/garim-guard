"""0.2.0 의 가드레일 검토에서 나온 결함 — 고친 동작을 고정한다(0.3.0)."""

from __future__ import annotations

import http.client
import io
import json
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from garim import Guard, Inspector, PolicyConfig, Vault
from garim import cli as garim_cli
from garim.audit import AuditLog, Recorder
from garim.detect.l1 import L1Entity, L1Output
from garim.proxy import ProxyConfig, build_server

PHONE = "010-1234-5678"
RRN = "900101-" + "1234568"
HEALTH = b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"


# ── 정책: 가린다고 답하고 원문을 보내던 설정 ─────────────────────────────


@pytest.mark.parametrize(
    "policy",
    [
        {"custom_patterns": [{"code": "A-CUST-01", "name": "c", "regex": r"CUST-\d{6}"}]},
        {"codes": {"A-INJ-01": "mask"}},
        {"origin_policy": {"system_attack_verdict_cap": "mask"}},
    ],
)
def test_attack_codes_cannot_be_set_to_mask(policy: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="mask|must be allow"):
        PolicyConfig.model_validate(policy)


def test_attack_codes_may_still_warn_or_block() -> None:
    pattern = {"code": "A-CUST-01", "name": "c", "regex": r"몰래 \d+", "mode": "block"}
    policy = PolicyConfig.model_validate(
        {"custom_patterns": [pattern], "codes": {"A-JB-01": "block"}}
    )
    assert Guard(policy).check("몰래 33").verdict == "block"


@pytest.mark.parametrize("mode", ["warn", "block"])
def test_an_attack_pattern_may_take_its_verdict_from_codes(mode: str) -> None:
    # 0.2.0 에서 바르게 돌던 정책이다 — 패턴의 `mode` 를 적지 않으면 기본값이 mask 다.
    pattern = {"code": "A-X", "name": "x", "regex": r"몰래 \d+"}
    policy = PolicyConfig.model_validate({"custom_patterns": [pattern], "codes": {"A-X": mode}})
    assert Guard(policy).check("몰래 33").verdict == mode


@pytest.mark.parametrize("mode", ["warn", "block"])
def test_the_heaviest_of_several_attack_patterns_decides(mode: str) -> None:
    # 엔진은 같은 코드의 패턴 가운데 무거운 쪽으로 판정한다 — mask 가 이기지 않는 정책은 멀쩡하다.
    patterns = [
        {"code": "A-X", "name": "x", "regex": r"몰래 \d+", "mode": mode},
        {"code": "A-X", "name": "y", "regex": r"슬쩍 \d+"},
    ]
    for order in (patterns, patterns[::-1]):
        guard = Guard(PolicyConfig.model_validate({"custom_patterns": order}))
        assert guard.check("몰래 33").verdict == guard.check("슬쩍 33").verdict == mode


def test_a_policy_changed_after_it_was_made_is_checked_again() -> None:
    policy = PolicyConfig()
    policy.codes["A-INJ-01"] = "mask"
    for make in (Guard, Inspector):
        with pytest.raises(ValueError, match="mask"):
            make(policy)


def test_a_backspace_in_a_pattern_is_refused() -> None:
    with pytest.raises(ValueError, match="backspace"):
        PolicyConfig.model_validate(
            {"custom_patterns": [{"code": "X", "name": "x", "regex": "\bEMP-\\d{6}\b"}]}
        )


# ── check: 표준입력 대신 글자 `-` 를 검사하고 0 ───────────────────────────


@pytest.mark.parametrize("argv", [["check"], ["check", "-"]])
def test_a_dash_reads_standard_input(
    argv: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(f"번호 {PHONE}"))
    garim_cli.main(argv)
    assert "번호 <PHONE_1>" in capsys.readouterr().out


# ── scan: 하나도 검사하지 않고 0 ─────────────────────────────────────────


def test_a_scan_that_read_nothing_does_not_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert garim_cli.main(["scan", str(tmp_path)]) == 0  # 빈 디렉터리
    (tmp_path / "Dockerfile").write_text(f"# {RRN}\n", encoding="utf-8")
    assert garim_cli.main(["scan", str(tmp_path)]) == 4
    (tmp_path / "a.txt").write_text("안녕\n", encoding="utf-8")
    assert garim_cli.main(["scan", str(tmp_path)]) == 0
    assert "1 files not inspected" in capsys.readouterr().err


# ── 프록시 ──────────────────────────────────────────────────────────────


class _Upstream:
    def __init__(self) -> None:
        self.status = 200
        self.body = b'{"choices": [{"message": {"role": "assistant", "content": "ok"}}]}'
        self.headers: dict[str, str] = {}
        self.gate = threading.Event()
        self.gate.set()
        self.arrived = threading.Semaphore(0)
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def do_POST(self) -> None:  # noqa: N802
                self.rfile.read(int(self.headers["Content-Length"]))
                outer.arrived.release()
                outer.gate.wait(20)
                try:
                    self.send_response(outer.status)
                    for name, value in outer.headers.items():
                        self.send_header(name, value)
                    self.send_header("Content-Length", str(len(outer.body)))
                    self.end_headers()
                    self.wfile.write(outer.body)
                except OSError:
                    pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/v1"


@pytest.fixture
def upstream() -> Iterator[_Upstream]:
    made = _Upstream()
    yield made
    made.gate.set()
    made.server.shutdown()
    made.server.server_close()


@pytest.fixture
def port(upstream: _Upstream) -> Iterator[int]:
    server = build_server(ProxyConfig(upstream_base_url=upstream.url), port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_port
    server.shutdown()
    server.server_close()


def _post(port: int, *texts: str) -> tuple[int, dict[str, str], Any]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    body = {"model": "m", "messages": [{"role": "user", "content": text} for text in texts]}
    connection.request("POST", "/v1/chat/completions", json.dumps(body))
    response = connection.getresponse()
    raw = response.read()
    connection.close()
    return response.status, dict(response.headers), json.loads(raw)


def test_an_upstream_error_keeps_its_shape_and_retry_hint(upstream: _Upstream, port: int) -> None:
    upstream.status = 429
    upstream.headers = {"Retry-After": "7", "X-Should-Retry": "true", "Set-Cookie": "a=b"}
    error = {"error": {"message": "slow", "code": "rate_limit_exceeded", "type": "requests"}}
    upstream.body = json.dumps(error).encode()
    status, headers, body = _post(port, "안녕")
    assert (status, body) == (429, error)
    assert (headers["Retry-After"], headers["X-Should-Retry"]) == ("7", "true")
    assert "Set-Cookie" not in headers and "X-Garim-Request-Id" in headers


@pytest.mark.parametrize("raw", [b"busy", b'[{"error": {"code": 429}}]', b'{"error": "busy"}'])
def test_an_unusual_upstream_error_is_wrapped(upstream: _Upstream, port: int, raw: bytes) -> None:
    upstream.status, upstream.body = 503, raw
    upstream.headers = {"Retry-After": "7<script>"}
    status, headers, body = _post(port, "안녕")
    assert status == 503 and "Retry-After" not in headers
    assert body["error"]["message"] == "upstream rejected the request"
    assert body["error"]["detail"]


def test_a_block_says_what_and_where_without_the_value(port: int) -> None:
    status, _, body = _post(port, "안녕", f"제 번호 {RRN}", f"전화 {PHONE}", f"다시 {RRN}")
    error = body["error"]
    assert (status, error["code"]) == (400, "garim_blocked")
    assert "주민등록번호 L-KR-01(2, 4번째 메시지)" in error["message"]
    assert "전화번호 L-CM-02(3번째 메시지)" in error["message"]
    assert RRN not in json.dumps(body, ensure_ascii=False)
    _, _, body = _post(port, "가" * 100_001)
    assert "input_truncated" in body["error"]["message"]


def test_a_burst_under_the_limit_is_served(port: int) -> None:
    def one(results: list[int]) -> None:
        try:
            connection = socket.create_connection(("127.0.0.1", port), timeout=5)
        except OSError:
            results.append(0)
            return
        with connection:
            connection.sendall(
                b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            )
            connection.settimeout(20)
            with connection.makefile("rb") as reply:
                results.append(int(reply.read().split()[1]))

    results: list[int] = []
    threads = [threading.Thread(target=one, args=(results,)) for _ in range(60)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results == [200] * 60


def test_a_client_that_hangs_up_leaves_no_traceback(
    port: int, capsys: pytest.CaptureFixture[str]
) -> None:
    for _ in range(3):
        connection = socket.create_connection(("127.0.0.1", port), timeout=5)
        connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        connection.sendall(HEALTH)
        connection.close()  # RST
    time.sleep(0.3)
    assert "Traceback" not in capsys.readouterr().err


# ── 끄기 ────────────────────────────────────────────────────────────────


def _events(directory: Path) -> list[dict[str, Any]]:
    lines = [line for path in directory.glob("*.jsonl") for line in path.open(encoding="utf-8")]
    return [json.loads(line) for line in lines]


def _start(upstream: _Upstream, tmp_path: Path, *, drain: float) -> tuple[Any, int, Path]:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    audit = tmp_path / "audit"
    # 백그라운드로 돌린 셸은 SIGINT 를, `nohup` 은 SIGHUP 을 무시하게 해 두고 물려준다 — 되돌린다.
    code = (
        "import signal, sys; signal.signal(signal.SIGINT, signal.default_int_handler); "
        "signal.signal(signal.SIGHUP, signal.SIG_DFL); from garim import cli; "
        "cli.DRAIN_SECONDS = float(sys.argv.pop(1)); sys.exit(cli.main(sys.argv[1:]))"
    )
    options = ["--upstream", upstream.url, "--port", str(port), "--audit-dir", str(audit)]
    process = subprocess.Popen(
        [sys.executable, "-c", code, str(drain), "proxy", *options],
        stderr=subprocess.PIPE,
        text=True,
    )
    assert process.stderr is not None
    assert "->" in process.stderr.readline()
    return process, port, audit


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX 신호")
@pytest.mark.parametrize(
    ("name", "answers"), [("SIGTERM", True), ("SIGHUP", True), ("SIGINT", True), ("SIGTERM", False)]
)
def test_stopping_the_proxy_keeps_the_record_of_a_running_request(
    upstream: _Upstream, tmp_path: Path, name: str, answers: bool
) -> None:
    upstream.gate.clear()
    process, port, audit = _start(upstream, tmp_path, drain=15.0 if answers else 0.5)
    try:
        got: list[Any] = []

        def ask() -> None:
            try:
                got.append(_post(port, f"번호 {PHONE}")[0])
            except (OSError, http.client.HTTPException):
                got.append(None)

        client = threading.Thread(target=ask)
        client.start()
        assert upstream.arrived.acquire(timeout=20)
        process.send_signal(getattr(signal, name))
        if answers:
            time.sleep(0.3)
            upstream.gate.set()
        assert process.wait(20) == 0
        client.join(20)
    finally:
        process.kill()
        assert process.stderr is not None
        process.stderr.close()
    [event] = _events(audit)
    assert event["verdict"] == "mask"
    if answers:
        assert got == [200] and event["outcome"] == "forwarded"
    else:
        assert got == [None]
        assert (event["outcome"], event["status"]) == ("interrupted", 503)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX 신호")
@pytest.mark.parametrize("names", [("SIGTERM",), ("SIGHUP", "SIGTERM"), ("SIGINT", "SIGTERM")])
def test_a_busy_server_stops_and_keeps_every_record(
    upstream: _Upstream, tmp_path: Path, names: tuple[str, ...]
) -> None:
    """연결이 쉬지 않고 들어오는 동안 신호가 겹쳐 와도 꺼지고, 남은 요청이 모두 기록된다."""
    upstream.gate.clear()
    process, port, audit = _start(upstream, tmp_path, drain=30.0)
    done = threading.Event()

    def poll() -> None:
        while not done.is_set():
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=2) as connection:
                    connection.sendall(HEALTH)
                    connection.recv(4096)
            except OSError:
                time.sleep(0.005)

    def ask() -> None:
        try:
            _post(port, "안녕")
        except (OSError, http.client.HTTPException):
            pass

    threads = [threading.Thread(target=poll) for _ in range(4)]
    threads += [threading.Thread(target=ask) for _ in range(3)]
    try:
        for thread in threads:
            thread.start()
        for _ in range(3):
            assert upstream.arrived.acquire(timeout=20)
        for name in names:
            process.send_signal(getattr(signal, name))
        if len(names) == 1:
            time.sleep(1.0)
            process.send_signal(signal.SIGTERM)  # 기다리는 동안 한 번 더 — 기다림만 끝난다
        assert process.wait(25) == 0
        errors = process.stderr.read() if process.stderr is not None else ""
    finally:
        done.set()
        process.kill()
        for thread in threads:
            thread.join(20)
        assert process.stderr is not None
        process.stderr.close()
    assert "Traceback" not in errors and "3 requests unfinished" in errors
    assert [event["outcome"] for event in _events(audit)] == ["interrupted"] * 3


def test_a_drained_recorder_takes_nothing_new_and_writes_once(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit")
    recorder = Recorder(audit=log)
    first, second = {"request_id": "a" * 32}, {"request_id": "b" * 32}
    assert recorder.begin("chat.completions", first)
    assert recorder.begin("chat.completions", second)
    recorder.finish(first, 200, 0.1)
    assert recorder.drain(0.01) == 1
    recorder.finish(second, 200, 0.1)  # 늦게 끝난 스레드 — 다시 적지 않는다
    assert not recorder.begin("chat.completions", {})
    assert recorder.drain(0.01) == 0
    log.close()
    events = {event["request_id"]: event["outcome"] for event in _events(tmp_path / "audit")}
    assert events == {"a" * 32: "error", "b" * 32: "interrupted"}


# ── 마스킹 검토에서 나온 결함 ────────────────────────────────────────────


class _Names:
    """`names` 를 성명으로 읽는 가짜 L1."""

    name = "names"

    def __init__(self, *names: str) -> None:
        self.names = names

    def infer(self, text: str, **_: Any) -> L1Output:
        return L1Output(
            entities=[
                L1Entity("PERSON", match.span(), 0.9)
                for name in self.names
                for match in re.finditer(re.escape(name), text)
            ]
        )


@pytest.mark.parametrize(
    ("text", "outbound"),
    [
        ("홍길동: 안 왔어요\n김영희: 확인할게요", "<PERSON_1>: 안 왔어요\n<PERSON_2>: 확인할게요"),
        ("[오후 3:12] 홍길동 : 네", "[오후 3:12] <PERSON_1> : 네"),
        ('{"홍길동": 95, "김영희": 88}', '{"<PERSON_1>": 95, "<PERSON_2>": 88}'),
        ('{"user_name": "홍길동"}', '{"user_name": "<PERSON_1>"}'),
    ],
)
def test_a_speaker_before_a_colon_is_masked(text: str, outbound: str) -> None:
    guard = Guard(l1_backend=_Names("홍길동", "김영희", "user_name"))
    assert guard.check(text).outbound_text == outbound


@pytest.mark.parametrize("key", ["user_name", "phone", "address.home", "$ref", "home-address"])
def test_an_english_field_name_is_still_not_an_entity(key: str) -> None:
    guard = Guard(l1_backend=_Names(key))
    texts = [f'{{"{key}": 1, "b": 2}}', f'{{\n  "b": 2,\n  "{key}": 1\n}}']
    if key.isidentifier():  # 이 모양은 낱말 키일 때만 구조화된 글로 분류된다
        texts += [f"{key}: 1\nb: 2", f"items:\n  - {key}: 1\n    b: 2\n  - {key}: 3\n    b: 4"]
    for text in texts:
        result = guard.check(text)
        assert (result.outbound_text, result.degraded) == (text, False)


@pytest.mark.parametrize(
    ("line", "value"),
    [
        ("password: {}", "Kim#" + "2024abc!"),
        ("DB_PASSWORD={}", "Ab#" + "12345678"),
        ("DB_PASSWORD={} # 운영", "Ab#" + "12345678"),
        ("DB_PASSWORD={}#운영", "Ab" + "12345678"),
        ('password: "{}"', "Kim#" + "2024abc!"),
        # 닫는 따옴표가 없는 줄 — `#` 앞만으로 비밀이다.
        ('password="{}#운영용 비밀번호', "Sup3r" + "S3cret"),
        ("password: '{}#example", "Sup3r" + "S3cret"),
        ('{{"password": "{}#운영', "Sup3r" + "S3cret"),
    ],
)
def test_a_password_with_a_hash_is_found_whole(line: str, value: str) -> None:
    text = line.format(value)
    [finding] = [item for item in Guard().check(text).leaks if item.code == "L-SEC-04"]
    assert text[slice(*finding.span)].strip("\"'") == value


@pytest.mark.parametrize(
    "text",
    [
        "password: changeme#1",
        "password: # 비워 둔다",
        "token: ${TOKEN}#x",
        "api_key=abc#",
        # 2차 검토 — `#` 이 붙은 참조 · 주석 · URL 조각.
        "password: secret/data/mysql#password",
        "secret: acme/app#123",
        "token: common.yaml#/components/Token1",
        "https://docs.example.com/page?token=1#intro2",
        "SECRET_KEY=settings.SECRET_KEY#noqa1",
        "password = None#todo1",
        "token: v1.2.3#build",
        "access_token: string#optional",
        'password=""#v1.2 부터 쓰지 않는다',
        "token: docs#auth",
        # 3차 검토 — 숫자 든 주석.
        "password: $DB_PASSWORD#v2",
        "DB_PASSWORD=$MASTER_PW#2024-10-29",
        "password: *default_pw#1",
        "password=%DB_PW%#2",
        "token = new_token#noqa:S105",
    ],
)
def test_a_hash_does_not_turn_a_placeholder_into_a_password(text: str) -> None:
    assert Guard().check(text).verdict == "allow"


def test_an_account_number_that_reads_like_a_date_is_masked() -> None:
    guard = Guard()
    assert (
        guard.check("국민은행 201012-04-123456 입금").outbound_text
        == "국민은행 <KR_ACCOUNT_1> 입금"
    )
    for number in ("200-10-123456", "201-01-204567", "201-012041-12345", "201 01 204567"):
        assert (
            guard.check(f"신한은행 {number} 입금").outbound_text == "신한은행 <KR_ACCOUNT_1> 입금"
        )
    for text in ("입금 20101204-123456", "입금 시각 20101204123456", "입금 2010-12-04 123456"):
        assert guard.check(text).verdict == "allow"


@pytest.mark.parametrize(
    ("name", "expected"),
    [("홍길동", "홍길동으로부터"), ("김철수", "김철수로부터"), ("한결", "한결로부터")],
)
def test_from_keeps_its_particle(name: str, expected: str) -> None:
    vault = Vault()
    token = vault.token_for(name, "PERSON")
    for written in ("으로부터", "로부터"):
        assert vault.restore(f"{token}{written} 받음") == f"{expected} 받음"
        # 조각으로 와도 이미 내보낸 글자가 바뀌지 않는다.
        text, sent = f"{token}{written} 받음", ""
        for end in range(1, len(text) + 1):
            restored, _, held = vault.restore_stream(text[:end])
            ready = restored[: len(restored) - held]
            assert ready.startswith(sent)
            sent = ready
        assert sent == f"{expected} 받음"
    assert vault.restore(f"{token}로부산") == f"{name}로부산"
