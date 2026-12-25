"""Safe CLI: reports locations and rules, never matched source values."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from queue import Empty, SimpleQueue
from typing import Any, NoReturn

from garim._version import __version__
from garim.api import Inspector
from garim.attachments import DOCUMENT_SUFFIXES, extract_document
from garim.detect.l1 import L1Backend
from garim.detect.l2 import L2Backend
from garim.models import CheckResult
from garim.policy.engine import SEVERITY

_TEXT_SUFFIXES = {
    ".c",
    ".cc",
    ".cfg",
    ".conf",
    ".cpp",
    ".css",
    ".csv",
    ".env",
    ".go",
    ".h",
    ".html",
    ".ini",
    ".java",
    ".js",
    ".json",
    ".jsonl",
    ".jsx",
    ".key",
    ".kt",
    ".log",
    ".md",
    ".pem",
    ".php",
    ".properties",
    ".py",
    ".rb",
    ".rs",
    ".sh",
    ".sql",
    ".toml",
    ".ts",
    ".tsv",
    ".tsx",
    ".txt",
    ".xml",
    ".yaml",
    ".yml",
}
_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
# 이보다 큰 파일은 읽지 않고 "검사 안 됨" 으로 알린다 — 통째로 메모리에 올리지 않는다.
_MAX_SCAN_BYTES = 64 * 1024 * 1024
# 큰 파일을 나눌 때 창끼리 겹치는 글자 수 — 경계에 걸친 식별자 · 키가 한 창에는 온전히 든다.
_WINDOW_OVERLAP = 2_000


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # ★ argparse 는 사용법 오류에 2 를 내는데 여기서 2 는 block 이다 — 실행 오류(4)로 낸다.
        self.print_usage(sys.stderr)
        self.exit(4, f"{self.prog}: error: {message}\n")


def _port(value: str) -> int:
    # ★ 범위 밖 포트는 bind() 의 OverflowError 트레이스백 · 종료 코드 1(warn)로 끝났다.
    if not value.isdigit() or int(value) > 65535:
        raise argparse.ArgumentTypeError(f"port must be 0-65535: {value!r}")
    return int(value)


def _build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="garim", description="로컬 프롬프트 사전 검사기")
    parser.add_argument("--version", action="version", version=f"garim-guard {__version__}")
    parser.add_argument("--policy", help="정책 YAML 경로 또는 내장 프로필 이름(strict)")
    parser.add_argument("--mode", choices=("interactive", "thorough"), default="interactive")
    l1_source = parser.add_mutually_exclusive_group()
    l1_source.add_argument(
        "--l1-model-dir",
        help="학습된 L1 ONNX 디렉터리(garim_l1.*.onnx·labels.json·토크나이저). 생략하면 L0 만 돈다",
    )
    l1_source.add_argument(
        "--l1-backend",
        metavar="MODULE:NAME",
        help="패키지 밖 L1 모델 — L1Backend 를 돌려주는 `모듈:함수` 또는 `파일.py:함수`"
        "(docs/INTEGRATION.md)",
    )
    parser.add_argument(
        "--l1-model-file",
        default="garim_l1.int8.onnx",
        help="--l1-model-dir 안의 ONNX 파일 이름",
    )
    l2_source = parser.add_mutually_exclusive_group()
    l2_source.add_argument(
        "--l2-endpoint",
        help="thorough 모드 L2 판정기의 루프백 OpenAI 호환 /v1 주소 "
        "(llama-server·Ollama). 루프백이 아니면 거부한다",
    )
    l2_source.add_argument(
        "--l2-backend",
        metavar="MODULE:NAME",
        help="패키지 밖 L2 판정기 — L2Backend 를 돌려주는 `모듈:함수` 또는 `파일.py:함수`",
    )
    parser.add_argument(
        "--l2-model",
        default="gemma-4-e2b-it",
        help="L2 서버에 넘길 모델 이름. 기본은 Gemma 4 E2B(§6.4)",
    )
    parser.add_argument("--l2-timeout", type=float, default=30.0, help="L2 호출당 제한(초)")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser("check", help="문자열 또는 표준입력 검사")
    check.add_argument("text", nargs="?", help="생략하거나 `-` 면 표준입력 사용")
    check.add_argument("--json", action="store_true", dest="as_json")

    scan = subparsers.add_parser("scan", help="파일 또는 디렉터리 검사")
    scan.add_argument("path")
    scan.add_argument("--json", action="store_true", dest="as_json")
    scan.add_argument(
        "--show-masked",
        action="store_true",
        help="파일의 마스킹본을 출력한다. 기본은 탐지 목록만 — warn 탐지와 놓친 값은 원문 그대로라 "
        "CI 로그에 남는다",
    )

    # §1.1 세 번째 사용 방식 — 앱 코드를 고치지 않고 `base_url` 만 바꿔 끼운다.
    proxy = subparsers.add_parser("proxy", help="OpenAI 호환 로컬 프록시 실행")
    proxy.add_argument(
        "--upstream",
        required=True,
        help="상류 base URL. 코드에 박힌 기본값을 두지 않는다 — 목적지는 항상 선언이다.",
    )
    proxy.add_argument("--host", default="127.0.0.1", help="기본값은 루프백이다")
    proxy.add_argument(
        "--upstream-timeout",
        type=float,
        default=60.0,
        help="상류 응답 대기(초). 사고(thinking) 모델은 60초를 넘기기도 한다",
    )
    proxy.add_argument("--port", type=_port, default=8080)
    proxy.add_argument(
        "--refuse-streaming",
        action="store_const",
        const="refuse",
        default="buffered",
        dest="streaming",
        help="stream=true 요청을 거부한다. 기본은 모아서 복원한 뒤 SSE 로 돌려준다",
    )
    proxy.add_argument(
        "--no-forward-authorization",
        action="store_false",
        dest="forward_authorization",
        help="클라이언트의 Authorization 헤더를 상류로 넘기지 않는다",
    )
    _serving_arguments(proxy)

    # 게이트웨이(LiteLLM)의 가드레일로 꽂는다 — 이 서버는 검사하고 답만 한다. 상류가 없다.
    guardrail = subparsers.add_parser(
        "guardrail", help="LiteLLM Generic Guardrail API 서버 실행 (docs/OPERATIONS.md)"
    )
    guardrail.add_argument("--host", default="127.0.0.1", help="기본값은 루프백이다")
    guardrail.add_argument("--port", type=_port, default=8082)
    guardrail.add_argument(
        "--vault-ttl",
        type=float,
        default=900.0,
        metavar="SECONDS",
        help="요청에서 가린 값을 응답에서 되돌리려고 메모리에 두는 시간(마지막으로 쓴 뒤부터)",
    )
    _serving_arguments(guardrail)
    return parser


def _days(value: str) -> int:
    if not value.isdigit() or not 1 <= int(value) <= 36500:
        raise argparse.ArgumentTypeError(f"days must be 1-36500: {value!r}")
    return int(value)


def _serving_arguments(parser: argparse.ArgumentParser) -> None:
    """프록시와 가드레일 서버가 같이 받는 운영 옵션."""
    parser.add_argument(
        "--audit-dir",
        metavar="DIR",
        help="감사 이벤트를 날짜별 JSONL 로 남길 디렉터리(판정 · 탐지 코드별 건수만, 원문 없음)",
    )
    parser.add_argument(
        "--audit-retention-days",
        type=_days,
        metavar="DAYS",
        help="이보다 오래된 감사 파일(garim-audit-날짜.jsonl)을 지운다. 생략하면 지우지 않는다",
    )
    parser.add_argument(
        "--observe",
        action="store_true",
        help="관찰 모드 — 판정을 기록만 하고 가리지도 막지도 않는다(도입 전 영향 확인용)",
    )


def _exit_code(result: CheckResult) -> int:
    # ★ 전수 검토 — degraded(3)가 block(2)을 가려서, 2 에만 실패하는 게이트가 주민번호가 든
    #   10만 자 입력 · 깨진 인코딩 파일이 섞인 디렉터리를 통과시켰다. block 이 먼저다.
    if result.verdict == "block":
        return 2
    if result.degraded:
        return 3
    return {"allow": 0, "mask": 0, "warn": 1}[result.verdict]


# 여러 결과를 합칠 때의 무게 — block(2) > degraded(3) > warn(1) > allow · mask(0).
_EXIT_WEIGHT = {0: 0, 1: 1, 3: 2, 2: 3}


def _heavier(left: int, right: int) -> int:
    return left if _EXIT_WEIGHT[left] >= _EXIT_WEIGHT[right] else right


def _print_result(
    result: CheckResult, *, as_json: bool, prefix: str | None = None, show_masked: bool = True
) -> None:
    if as_json:
        payload = result.public_dict()
        if prefix is not None:
            payload["path"] = prefix
        if not show_masked:
            # 키는 남긴다 — 키를 기대하는 소비자가 깨지지 않게 값만 비운다(재검토).
            payload["masked_text"] = None
            payload["masked_segments"] = None
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
        return
    heading = f"{prefix}: " if prefix else ""
    print(f"{heading}{result.verdict} (degraded={str(result.degraded).lower()})")
    for finding in result.leaks + result.attacks:
        print(
            f"  {finding.code} segment={finding.segment_idx} span={finding.span} "
            f"confidence={finding.confidence:.2f} rule={finding.rule}"
        )
    if show_masked and result.masked_text is not None:
        print(result.masked_text)


def _is_scan_target(relative: Path) -> bool:
    *directories, name = relative.parts
    if any(part.startswith(".") for part in directories):
        return False  # .git · .venv 같은 숨은 디렉터리
    if name == ".env" or name.startswith(".env."):
        # ★ 숨은 파일 필터가 `.env` 를 늘 건너뛰었다 — 시크릿이 가장 많은 파일이다.
        return True
    suffix = Path(name).suffix.lower()
    return not name.startswith(".") and (suffix in _TEXT_SUFFIXES or suffix in DOCUMENT_SUFFIXES)


def _iter_files(path: Path) -> tuple[list[Path], list[str], int, int]:
    """검사할 파일, 읽지 못한 디렉터리, 형식 필터로 뺀 파일 수, 건너뛴 숨은 디렉터리 수.

    ★ 전수 검토 — `rglob` 은 열 수 없는 하위 디렉터리를 조용히 건너뛰어, 권한 없는 디렉터리의
      주민번호 파일을 두고도 0 을 냈다. 읽지 못한 디렉터리는 검사하지 못한 것으로 알린다.
    ★ 0.1.6 재검토 — 심볼릭 링크 디렉터리도 같은 구멍이었다(`os.walk` 는 따라가지 않는다). 루트 안의
      숨지 않은 곳을 가리키면 그 실제 경로로 검사하고, 그 밖을 가리키면 검사하지 못한 것으로 알린다.
    ★ 0.1.6 3차 재검토 — 루트 안의 숨은 곳을 가리키는 링크(pnpm 의 `node_modules/x` →
      `node_modules/.pnpm/…`)까지 "검사하지 못함"(종료 코드 3)으로 알려, pnpm 프로젝트마다 실패했다.
      숨은 디렉터리처럼 세어 알리기만 한다.
    ★ 0.1.6 4차 — 같은 숨은 디렉터리를 가리키는 링크마다 하나씩 더 세었고(pnpm 링크 5개 → "6
      hidden directories"), 대소문자만 다른 루트(`B5ROOT` 로 연 `b5root`)에서는 루트 안을 가리키는
      절대 경로 링크를 밖으로 보았다(APFS 는 대소문자를 가리지 않는다). 숨은 디렉터리는 실제 경로로
      한 번씩 세고, 루트 안인지는 문자열이 아니라 같은 파일인지로 본다.
    """
    if path.is_file():
        return [path], [], 0, 0
    if not path.is_dir():
        raise ValueError(f"path does not exist: {path}")
    root = path.resolve()
    root_stat = root.stat()
    files: list[Path] = []
    errors: list[str] = []
    excluded = 0
    # 숨은 디렉터리는 장치 · inode 로 한 번씩 센다 — ★ 0.1.6 5차 재검토: 실제 경로 문자열로 세어,
    # 대소문자만 다른 루트(`B5ROOT`)에서는 `.pnpm` 하나가 걸음 쪽 경로와 링크 쪽 경로로 두 번
    # 세였다.
    hidden: set[tuple[int, int] | str] = set()

    def count_hidden(directory: Path) -> None:
        try:
            status = directory.stat()
        except OSError:
            hidden.add(str(directory))
            return
        hidden.add((status.st_dev, status.st_ino))

    def unreadable(error: OSError) -> None:
        errors.append(f"{error.filename}: {type(error).__name__}")

    def inside(link: Path) -> bool | None:
        """링크가 루트 안을 가리키면 True(숨은 곳이면 그 숨은 디렉터리를 세고 None), 밖이면
        False."""
        target = link.resolve()
        ancestor = _ancestor(target, root_stat)
        if ancestor is None:
            return False
        parts = target.relative_to(ancestor).parts
        for depth, part in enumerate(parts):
            if part.startswith("."):
                count_hidden(ancestor.joinpath(*parts[: depth + 1]))
                return None
        return True

    for directory, subdirectories, names in os.walk(path, onerror=unreadable):
        kept: list[str] = []
        for name in sorted(subdirectories):
            candidate = Path(directory) / name
            if name.startswith("."):
                count_hidden(candidate)
                continue
            if candidate.is_symlink():
                if inside(candidate) is False:
                    errors.append(f"{candidate}: symlinked directory not followed")
                continue
            kept.append(name)
        subdirectories[:] = kept
        for name in names:
            candidate = Path(directory) / name
            if not candidate.is_file():
                continue
            if _is_scan_target(candidate.relative_to(path)):
                files.append(candidate)
            else:
                excluded += 1
    return sorted(files), errors, excluded, len(hidden)


def _ancestor(target: Path, root_stat: os.stat_result) -> Path | None:
    """`target` 이나 그 부모 가운데 루트와 같은 디렉터리(문자열이 아니라 장치 · inode 로 본다 —
    대소문자를 가리지 않는 APFS 에서 `B5ROOT` 와 `b5root` 는 같다). 없으면 None."""
    for ancestor in (target, *target.parents):
        try:
            if os.path.samestat(ancestor.stat(), root_stat):
                return ancestor
        except OSError:
            return None
    return None


def _windows(text: str, limit: int) -> list[tuple[int, str]]:
    """`limit` 글자 이하의 겹치는 창으로 나눈다. 가능하면 줄 경계에서 자른다.

    겹침은 창의 1/4 을 넘지 않는다 — ★ 6차 검토: 상한을 작게 둔 정책에서 겹침이 창만 해져
    한 글자씩 전진했다(3천 자 파일에 522회).
    """
    overlap = min(_WINDOW_OVERLAP, limit // 4)
    windows: list[tuple[int, str]] = []
    start = 0
    while True:
        end = min(len(text), start + limit)
        if end < len(text):
            cut = text.rfind("\n", start + limit // 2, end)
            if cut > start:
                end = cut + 1
        windows.append((start, text[start:end]))
        if end >= len(text):
            return windows
        start = max(start + 1, end - overlap)


def _check_file(inspector: Inspector, source: str, mode: str) -> tuple[CheckResult, bool]:
    """파일 하나를 검사한다. 입력 상한보다 길면 창으로 나눠 **끝까지** 본다.

    결과와 함께 가려야 할 값이 있었는지를 돌려준다 — 창으로 나눈 결과는 마스킹본이 없어서
    ★ 최종 검토: 13만 자 문서 속 전화번호가 `attachments.unmaskable` 을 비껴가 0 으로 끝났다.

    ★ 5차 검토 — 상한(기본 10만 자)을 넘는 파일은 잘린 입력이라 block · degraded 만 내고
      탐지 목록은 비어 있었다. 10만 500번째 글자의 AWS 키는 끝내 보고되지 않았다. 스캔은
      외부로 보내는 경로가 아니라 보고서이므로, 잘라서 막는 대신 나눠서 다 본다.
    """
    limit = inspector.policy.config.limits.max_input_chars
    if len(source) <= limit:
        result = inspector.check(source, mode=mode)
        return result, result.masked_text is not None
    results = []
    seen: set[tuple[str, tuple[int, int]]] = set()
    leaks, attacks = [], []
    for offset, window in _windows(source, limit):
        result = inspector.check(window, mode=mode)
        results.append(result)
        for bucket, findings in ((leaks, result.leaks), (attacks, result.attacks)):
            for finding in findings:
                span = (finding.span[0] + offset, finding.span[1] + offset)
                if (finding.code, span) not in seen:
                    seen.add((finding.code, span))
                    bucket.append(replace(finding, span=span))
    first = results[0]
    maskable = any(result.masked_text is not None for result in results)
    merged = replace(
        first,
        verdict=max((result.verdict for result in results), key=SEVERITY.__getitem__),
        leaks=leaks,
        attacks=attacks,
        masked_text=None,  # 겹치는 창의 마스킹본은 이어 붙일 수 없다 — 탐지 위치만 보고한다
        masked_segments=None,
        held=None,
        degraded=any(result.degraded for result in results),
        degraded_reasons=sorted({r for result in results for r in result.degraded_reasons}),
    )
    return merged, maskable


def _l1_backend(args: argparse.Namespace) -> L1Backend | None:
    if args.l1_backend is not None:
        from garim.backends import load_backend

        return load_backend(args.l1_backend, layer="L1")
    if args.l1_model_dir is None:
        return None
    # `[l1]` 설치는 torch 없이 토크나이저만 쓴다. transformers 가 임포트마다 "PyTorch was not
    # found" 안내를 찍어 판정 출력 앞에 섞인다 — CLI 에서만 끄고, 사용자가 정한 값은 존중한다.
    os.environ.setdefault("TRANSFORMERS_NO_ADVISORY_WARNINGS", "1")
    from garim.detect.l1 import OnnxL1Backend

    return OnnxL1Backend(args.l1_model_dir, model_filename=args.l1_model_file)


def _l2_backend(args: argparse.Namespace) -> L2Backend | None:
    if args.l2_backend is not None:
        from garim.backends import load_backend

        return load_backend(args.l2_backend, layer="L2")
    if args.l2_endpoint is None:
        return None
    from garim.detect.l2 import LocalChatL2Backend

    return LocalChatL2Backend(args.l2_endpoint, args.l2_model, timeout_seconds=args.l2_timeout)


_GUARDRAIL_KEY_ENV = "GARIM_GUARDRAIL_API_KEY"
# 루프백이 아닌 주소에 띄울 때 받는 키의 최소 길이.
_GUARDRAIL_KEY_MIN = 16


def _serve(
    args: argparse.Namespace, l1_backend: L1Backend | None, l2_backend: L2Backend | None
) -> int:
    """`garim proxy` · `garim guardrail` — 서버를 띄우고 끝날 때까지 돈다."""
    name = f"garim {args.command}"
    if args.audit_retention_days is not None and args.audit_dir is None:
        raise ValueError("--audit-retention-days needs --audit-dir")
    audit = None
    if args.audit_dir is not None:
        from garim.audit import AuditLog

        audit = AuditLog(args.audit_dir, retention_days=args.audit_retention_days)
    try:
        api_key = None
        if args.command == "proxy":
            from garim.proxy import ProxyConfig, build_server

            server = build_server(
                ProxyConfig(
                    upstream_base_url=args.upstream,
                    policy_path=args.policy,
                    mode=args.mode,
                    forward_authorization=args.forward_authorization,
                    timeout_seconds=args.upstream_timeout,
                    streaming=args.streaming,
                    l1_model_dir=args.l1_model_dir,
                    l1_model_file=args.l1_model_file,
                    observe=args.observe,
                ),
                host=args.host,
                port=args.port,
                l1_backend=l1_backend,
                l2_backend=l2_backend,
                audit=audit,
            )
        else:
            from garim.guardrail import GuardrailConfig, build_guardrail_server

            # 키는 환경 변수로만 받는다 — 명령줄 인자는 `ps` 에 보인다.
            api_key = os.environ.get(_GUARDRAIL_KEY_ENV)
            if api_key is not None and not api_key.strip():
                raise ValueError(f"{_GUARDRAIL_KEY_ENV} is set but empty")
            if api_key is None and args.host not in _LOOPBACK_HOSTS:
                # 이 서버는 가린 값을 메모리에 두고 호출 ID 로 되돌려 준다. 호출 ID 는 비밀이 아니다
                # (게이트웨이가 응답 헤더 · 로그에 싣는다) — 키 없이 다른 호스트에 열지 않는다.
                raise ValueError(
                    f"{args.host} is not loopback: set {_GUARDRAIL_KEY_ENV} to serve the guardrail "
                    "beyond this machine (it restores masked values by call id)"
                )
            if (
                api_key is not None
                and len(api_key) < _GUARDRAIL_KEY_MIN
                and args.host not in _LOOPBACK_HOSTS
            ):
                # 루프백 밖에서는 이 키가 유일한 문이다 — 한 글자짜리 키도 받았다.
                raise ValueError(
                    f"{_GUARDRAIL_KEY_ENV} is shorter than {_GUARDRAIL_KEY_MIN} characters: "
                    "use a random key (openssl rand -hex 32) to serve beyond this machine"
                )
            server = build_guardrail_server(
                GuardrailConfig(
                    policy_path=args.policy,
                    mode=args.mode,
                    l1_model_dir=args.l1_model_dir,
                    l1_model_file=args.l1_model_file,
                    observe=args.observe,
                    api_key=api_key,
                    vault_ttl_seconds=args.vault_ttl,
                ),
                host=args.host,
                port=args.port,
                l1_backend=l1_backend,
                l2_backend=l2_backend,
                audit=audit,
            )
    except BaseException:
        if audit is not None:
            audit.close()
        raise
    try:
        # L2 는 thorough 에서만 돈다 — interactive 배너에 L2 를 적으면 거짓이다(전수 검토).
        layers = "+".join(
            layer
            for layer, present in (
                ("L0", True),
                ("L1", l1_backend is not None),
                ("L2", l2_backend is not None and args.mode == "thorough"),
            )
            if present
        )
        bound_host, bound_port = server.server_address[:2]
        display_host = f"[{bound_host}]" if ":" in str(bound_host) else bound_host
        base = f"http://{display_host}:{bound_port}"
        details = f"mode={args.mode}, layers={layers}"
        if audit is not None:
            details += f", audit={audit.directory}"
        if args.command == "proxy":
            print(f"{name}: {base}/v1 -> {args.upstream} ({details})", file=sys.stderr)
        else:
            from garim.guardrail import GUARDRAIL_PATH

            # 환경 변수가 아니라 뜬 서버의 설정을 보고 적는다 — 키가 전해지지 않았는데 `on` 이라고
            # 찍으면 열린 서버를 닫힌 줄 안다.
            keyed = server.RequestHandlerClass.service.config.api_key is not None
            details += f", api_key={'on' if keyed else 'off'}"
            print(f"{name}: {base}{GUARDRAIL_PATH} ({details})", file=sys.stderr)
            print(
                f"{name}: note — experimental. It sees only what the gateway hands over; the "
                "supported route is Chat Completions (docs/OPERATIONS.md).",
                file=sys.stderr,
            )
        if args.observe:
            # 관찰 모드는 보호가 꺼진 상태다 — 조용히 켜져 있으면 안 된다.
            print(
                f"{name}: WARNING — observe mode: verdicts are recorded only. "
                "NOTHING IS MASKED OR BLOCKED.",
                file=sys.stderr,
            )
            if audit is None:
                print(
                    f"{name}: warning — observe mode without --audit-dir keeps only counters "
                    "(GET /metrics)",
                    file=sys.stderr,
                )
        if l2_backend is not None and args.mode != "thorough":
            print(
                f"{name}: warning — L2 is configured but runs only with --mode thorough",
                file=sys.stderr,
            )
        if args.host not in _LOOPBACK_HOSTS:
            if args.command == "proxy":
                # 프록시는 인증 없이 받은 요청을 사용자의 Authorization 헤더째 상류로 보낸다.
                reach = "anyone who can reach this port can send requests through it"
            else:
                reach = (
                    "requests are checked against the API key but travel unencrypted; "
                    "put TLS in front or keep it on a private network"
                )
            print(f"{name}: warning — {args.host} is not loopback; {reach}", file=sys.stderr)
        with _stop_signals() as stops:
            failure = _serve_until(server, stops)
            left = server.RequestHandlerClass.service.recorder.drain(
                DRAIN_SECONDS, hurry=lambda: not stops.empty()
            )
        if left:
            print(f"{name}: stopped with {left} requests unfinished", file=sys.stderr)
        if failure is not None:
            raise failure
        return 0
    finally:
        if audit is not None:
            audit.close()


# 끌 때 하던 요청을 기다리는 시간 — `docker stop` 이 기다려 주는 10초보다 짧게.
DRAIN_SECONDS = 8.0


@contextmanager
def _stop_signals() -> Iterator[SimpleQueue[None]]:
    """Ctrl-C · SIGTERM · SIGHUP 을 큐에 적는다. 끄는 일은 처리기가 아니라 큐를 보는 쪽이 한다.

    ★ 독립 검토(0.3.0) — 처리기가 `KeyboardInterrupt` 를 올리던 판은, 연결을 받는 코드 안에서 터진
      예외를 `socketserver` 가 삼켜 서버가 꺼지지 않거나, 기록하는 도중에 터져 남은 이벤트를 잃었다.
      `SimpleQueue.put` 은 신호 처리기에서 불러도 된다(`Event.set` 은 잠금이 겹칠 수 있다).
    """
    stops: SimpleQueue[None] = SimpleQueue()
    if threading.current_thread() is not threading.main_thread():
        yield stops  # 신호는 주 스레드에서만 받을 수 있다
        return
    before = {}
    for name in ("SIGINT", "SIGTERM", "SIGHUP"):
        number = getattr(signal, name, None)  # Windows 에는 SIGHUP 이 없다
        # `nohup` 이 무시하게 한 것은 둔다.
        if number is not None and signal.getsignal(number) is not signal.SIG_IGN:
            before[number] = signal.signal(number, lambda *_: stops.put(None))
    try:
        yield stops
    finally:
        for number, handler in before.items():
            signal.signal(number, handler or signal.SIG_DFL)  # None: 파이썬 밖에서 단 것


def _serve_until(server: Any, stops: SimpleQueue[None]) -> BaseException | None:
    """멈추라는 신호가 올 때까지 연결을 받는다. 서버가 스스로 멈췄으면 그 까닭을 돌려준다."""
    ended: list[BaseException | None] = []

    def run() -> None:
        try:
            server.serve_forever()
        except BaseException as exc:
            ended.append(None if isinstance(exc, KeyboardInterrupt) else exc)
        else:
            ended.append(None)

    worker = threading.Thread(target=run, daemon=True, name="garim-accept")
    worker.start()
    # 짧게 끊어 기다린다 — Windows 에서는 끝없는 대기가 Ctrl-C 를 받지 못한다.
    while not ended:
        try:
            stops.get(timeout=0.5)
            break
        except Empty:
            pass
    if not ended:
        server.shutdown()
    worker.join()
    server.server_close()
    return ended[0]


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    # 스캔은 파일이 몇이든 `Inspector` 하나로 돈다 — 볼트가 붐빈다는 알림은 라이브러리의 것이다.
    warnings.filterwarnings("ignore", message="one garim vault", category=RuntimeWarning)
    try:
        l1_backend = _l1_backend(args)
        l2_backend = _l2_backend(args)
        inspector = Inspector(args.policy, l1_backend=l1_backend, l2_backend=l2_backend)
        if args.command == "check":
            text = sys.stdin.read() if args.text in (None, "-") else args.text
            result = inspector.check(text, mode=args.mode)
            _print_result(result, as_json=args.as_json)
            return _exit_code(result)

        if args.command in {"proxy", "guardrail"}:
            return _serve(args, l1_backend, l2_backend)

        highest = 0
        seen = 0
        root = Path(args.path).resolve()
        targets, unreadable, excluded, hidden = _iter_files(Path(args.path))
        skipped: list[str] = [f"{entry} (directory)" for entry in unreadable]
        partial: list[str] = []  # 검사했지만 일부를 읽지 못한 파일(글이 없는 PDF 의 바깥 글)
        if hidden:
            print(
                f"garim: {hidden} hidden directories not inspected (.git · .venv …)",
                file=sys.stderr,
            )
        if excluded:
            print(
                f"garim: {excluded} files not inspected — not a type garim scans "
                f"({' '.join(sorted(_TEXT_SUFFIXES | DOCUMENT_SUFFIXES))})",
                file=sys.stderr,
            )
        for path in targets:
            seen += 1
            if root.is_dir() and _ancestor(path.resolve(), root.stat()) is None:
                # ★ 파일 심볼릭 링크를 따라 스캔 루트 밖(`../outside/private.conf`)을 읽고
                #   마스킹본을 출력했다(5차 검토). 루트 밖은 검사 대상이 아니다.
                skipped.append(f"{path}: symlink outside scan root")
                continue
            try:
                if path.stat().st_size > _MAX_SCAN_BYTES:
                    skipped.append(f"{path}: larger than {_MAX_SCAN_BYTES // (1024 * 1024)}MB")
                    continue
                document = path.suffix.lower() in DOCUMENT_SUFFIXES
                if document:
                    # 문서는 글을 꺼내 검사한다 — 꺼내지 못하면(글이 없는 문서 포함) 검사하지 못한
                    # 파일이다. 문서가 아닌 바이트(확장자만 문서)가 텍스트면 그 텍스트를 본다.
                    raw = path.read_bytes()
                    extraction = extract_document(raw)
                    if extraction is not None and extraction.text is not None:
                        source = extraction.text
                        if extraction.reason is not None:
                            # 글이 없는 PDF — 바깥 글은 검사하지만 본문은 검사하지 못했다.
                            # ★ 0.1.6 4차: `skipped` 에 넣어 "0 of 1 files" · 4 가 되었고, 바깥
                            #   글의 block 이 실행 오류로 가려졌다. 검사한 파일이다 — degraded(3).
                            partial.append(f"{path}: {extraction.reason}")
                    else:
                        reason = extraction.reason if extraction is not None else "not a document"
                        fallback = None
                        if extraction is None:
                            try:
                                fallback = raw.decode("utf-8")
                            except UnicodeDecodeError:
                                fallback = None
                        if fallback is None:
                            skipped.append(f"{path}: {reason}")
                            continue
                        source = fallback
                else:
                    source = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                # ★ 조용히 넘기면 안 된다. 읽지 못한 파일은 **검사되지 않은 파일**이고,
                #   CI 게이트가 `garim scan` 종료 코드를 보고 있으면 그대로 fail-open 이
                #   된다. 실제로 UTF-8 이 아닌 파일 둘만 있는 디렉터리에서 아무것도
                #   출력하지 않고 0 을 냈다.
                skipped.append(f"{path}: {type(exc).__name__}")
                continue
            result, maskable = _check_file(inspector, source, args.mode)
            _print_result(
                result, as_json=args.as_json, prefix=str(path), show_masked=args.show_masked
            )
            code = _exit_code(result)
            if document and maskable:
                # 문서 안은 가릴 수 없다 — 프록시와 같이 `attachments.unmaskable` 을 따른다.
                setting = inspector.policy.config.attachments.unmaskable
                print(f"garim: {path}: unmaskable document → {setting}", file=sys.stderr)
                code = _heavier(code, {"block": 2, "warn": 1}[setting])
            highest = _heavier(highest, code)
        for entry in skipped:
            print(f"garim: skipped (not inspected) {entry}", file=sys.stderr)
        for entry in partial:
            print(f"garim: partly inspected {entry}", file=sys.stderr)
        if (seen or unreadable) and seen + len(unreadable) == len(skipped):
            # 파일은 있었는데 한 건도 검사하지 못했다 — 통과라고 말할 근거가 없다.
            what = f"0 of {seen} files" if seen else "0 files (directories not inspected)"
            print(f"garim: inspected {what}; refusing to report success", file=sys.stderr)
            return 4
        if skipped or partial:
            # ★ 일부만 읽은 경우는 0 이 나왔다. CP949 한글 파일 하나가 검사되지 않아도
            #   나머지가 깨끗하면 CI 게이트가 통과했다 — 검사가 불완전하면 degraded(3)다.
            return _heavier(highest, 3)
        if not seen:
            print(f"garim: no files to inspect under {args.path}", file=sys.stderr)
            if excluded:
                # ★ 0.2.0 검토 — 형식 필터가 전부 뺀 디렉터리(`Dockerfile` · `.ipynb` 뿐인 곳)가 0
                #   이었다. 파일은 있는데 하나도 검사하지 않았다.
                return 4
        return highest
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        # RuntimeError: L1 extra(onnxruntime·transformers) 미설치. 모델을 달라고 했는데
        # 못 올렸으면 L0 만으로 조용히 도는 대신 시작하지 않는다.
        print(f"garim: {exc}", file=sys.stderr)
        return 4
    except Exception as exc:
        # ★ 재검토 — 예상하지 못한 예외는 트레이스백과 종료 코드 1(= warn)로 끝나, 2 에만 실패하는
        #   게이트가 통과시켰다. 실행 오류(4)로 낸다.
        print(f"garim: internal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
