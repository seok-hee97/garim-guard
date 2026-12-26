"""출시 기준 대조의 자식 프로세스 — 리비전 하나의 `garim` 에 입력을 넣고 결과를 적는다.

`bench/release_diff.py` 가 게이트마다, 리비전마다 따로 띄운다. 직접 부를 일은 없다.

    python -I bench/release_gates/dump.py l0 --tree <꺼낸 트리> --rows-tree <기준 트리> \
        --data-dir data --out <파일>.json

- `garim` 은 `--tree` 에서만 온다(`use_tree` · `assert_isolated`). 이 파일은 표준 라이브러리와 그
  `garim` 말고는 아무것도 import 하지 않는다 — `-I` 로 뜨므로 옆 파일도 못 찾는다.
- 글 · 파일 내용 · 경로는 어디에도 적지 않는다. 번호 · 해시 · 코드 · 구간 · 건수뿐이다. 실패해도
  예외의 종류와 난 자리만 알린다 — 예외 글에는 입력이 섞일 수 있다.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import random
import re
import subprocess
import sys
import time
import traceback
import warnings
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any

EVAL_SETS = (
    "kdpii-test",
    "bc_pii_augmented_negative-test",
    "pii-negative-r2-test",
    "pii-synthetic-test",
    "klue_eval-test",
    "t4-test",
    "t4-r2-test",
    "t4-prime-test",
    "attack-synthetic-test",
    "attack-synthetic-r2-test",
    "attack-external-gold-test",
    "deepset-ko-test",
    "polyguard_eval-test",
)
KO_GUARDRAIL = "raw/KoreanGuardrail/benchmark.jsonl"
PROXY_SETS = (
    "kdpii-test",
    "pii-synthetic-test",
    "t4-test",
    "attack-synthetic-test",
    "klue_eval-test",
    "bc_pii_augmented_negative-test",
    "attack-external-gold-test",
    "deepset-ko-test",
)
PROXY_EVERY = 12  # 요청 여섯 모양 × 정책 둘이라 열두 행에 하나만 넣는다
FILE_SHARDS = 3
L1_TIMEOUT_MS = 30_000  # 기기가 바빠서 건너뛴 행이 차이로 보이지 않게 넉넉히 준다
UPSTREAM = "https://upstream.test/v1"  # 보내지 않는다 — 보내는 함수를 바꿔 끼운다

Items = dict[str, Any]


class GateError(Exception):
    """이 게이트를 돌릴 수 없다. 글에 입력이나 경로를 넣지 않는다."""


# ── 트리 격리 ───────────────────────────────────────────────────────────────


def use_tree(tree: Path) -> Path:
    """`garim` 을 `tree` 에서만 가져오게 한다.

    ★ `.venv` 의 editable 설치는 `garim.<하위 모듈>` 에도 답하는 finder 를 단다. 트리에 없는 모듈이
      작업 트리에서 조용히 올라온다 — 그 finder 를 뺀다.
    """
    root = tree.resolve()
    sys.meta_path[:] = [
        finder
        for finder in sys.meta_path
        if not getattr(finder, "__module__", "").startswith("__editable__")
    ]
    sys.path.insert(0, str(root))
    assert_isolated(root, required=False)
    return root


def assert_isolated(root: Path, *, required: bool = True) -> int:
    """올라온 `garim` 모듈이 모두 `root` 에서 왔는지 본다. 모듈 수를 돌려준다."""
    loaded = {n: m for n, m in sys.modules.items() if n == "garim" or n.startswith("garim.")}
    for name, module in loaded.items():
        file = getattr(module, "__file__", None)
        if not file or not Path(file).resolve().is_relative_to(root):
            raise GateError(f"{name} 이 이 리비전의 트리 밖에서 올라왔다")
    if required and not loaded:
        raise GateError("garim 이 올라오지 않았다")
    return len(loaded)


# ── 적는 것 — 원문 없이 ─────────────────────────────────────────────────────


def digest(value: Any) -> str:
    if not isinstance(value, bytes):
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
        value = text.encode("utf-8", "surrogatepass")
    return hashlib.sha256(value).hexdigest()[:16]


_TOKEN = re.compile(r"<[A-Z][A-Z0-9_]*_\d+>")


def merged(spans: Iterable[Any]) -> list[list[int]]:
    """겹치거나 맞닿은 구간을 합친다."""
    out: list[list[int]] = []
    for start, end in sorted((s[0], s[1]) for s in spans):
        if out and start <= out[-1][1]:
            out[-1][1] = max(out[-1][1], end)
        else:
            out.append([start, end])
    return out


def _squashed(text: str) -> str:
    return "".join(filter(str.isalnum, text)).casefold()


def _covered_until(original: str, piece: str, place: int, limit: int, value: str | None) -> int:
    """`place` 부터 토큰이 덮은 글의 끝 — 다음 조각 `piece` 가 시작하는 자리. 없으면 -1."""
    first = found = original.find(piece, place + 1, limit)
    if value is not None:
        end = place + len(value)
        if original.startswith(value, place) and original.startswith(piece, end):
            return end
        # 같은 값을 다르게 쓴 것(`0 1 0 - …`)도 볼트에서는 토큰 하나다 — 글자만 견준다.
        while 0 <= found <= place + 4 * len(value):
            if _squashed(original[place:found]) == _squashed(value):
                return found
            found = original.find(piece, found + 1, limit)
    return first


def hidden_spans(
    original: str, masked: str, values: Callable[[str], str | None] = lambda token: None
) -> list[list[int]] | None:
    """가린 글의 토큰(`<PHONE_1>`)이 덮은 원문 구간. 원문과 맞춰 볼 수 없으면 None.

    판정 · 탐지가 아니라 **실제로 나가는 글**에서 거꾸로 찾는다. 토큰 사이의 글자는 원문 그대로다.
    그 글자가 원문에 여러 번 나오면 토큰의 값(`values`)으로 자리를 가린다.
    ★ 처음에는 가장 이른 자리에 맞췄다. `4111 1111 … 010-…` 이 `<CARD_1> <PHONE_1>` 이 되면 토큰
      사이의 빈칸을 카드번호 안의 빈칸으로 읽어, 더 넓게 가린 글이 덜 가린 것으로 나왔다.
    """
    if masked == original:
        return []
    pieces: list[str] = []
    tokens: list[str] = []
    cursor = 0
    for token in _TOKEN.finditer(masked):
        if token.group() in original:  # 원문에 있던 글자다 — 볼트는 그 번호를 피한다
            continue
        pieces.append(masked[cursor : token.start()])
        tokens.append(token.group())
        cursor = token.end()
    tail = masked[cursor:]
    if not pieces or not original.startswith(pieces[0]) or not original.endswith(tail):
        return None
    limit = len(original) - len(tail)
    for known in (values, lambda token: None):  # 값으로 맞춘 자리가 막다르면 가장 이른 자리로
        place = len(pieces[0])
        spans = []
        for token, piece in zip(tokens, pieces[1:], strict=False):
            found = _covered_until(original, piece, place, limit, known(token))
            if found < 0:
                break
            spans.append((place, found))
            place = found + len(piece)
        else:
            if place < limit:
                return merged([*spans, (place, limit)])
    return None


def _findings(items: Iterable[Any]) -> list[list[Any]]:
    return sorted(
        [f.code, *f.span, f.layer, f.rule, sorted(f.evasion), round(f.confidence, 4)] for f in items
    )


def check_record(text: str, result: Any) -> dict[str, Any]:
    """`CheckResult` 하나 — 판정(v) · 유출(l) · 공격(a) · 강등(d) · 가린 글의 해시(h)와 자리(m)."""
    masked = result.masked_text

    def value(token: str) -> str | None:
        restored = result.vault.restore(token)
        return None if restored == token else restored

    return {
        "v": result.verdict,
        "l": _findings(result.leaks),
        "a": _findings(result.attacks),
        "d": sorted(result.degraded_reasons),
        "h": None if masked is None else digest(masked),
        "m": [] if masked is None else hidden_spans(text, masked, value),
    }


def checked(inspector: Any, text: str, *, planted: bool = False) -> dict[str, Any]:
    # 볼트를 새로 끼운다 — 토큰 번호가 앞 행에 따라 달라지지 않게.
    inspector.vault = type(inspector.vault)(scope="session")
    try:
        result = inspector.check(text)
    except Exception as exc:  # noqa: BLE001
        return {"error": type(exc).__name__}
    record = check_record(text, result)
    if planted:
        record["x"] = exposed(text, result)
    return record


# ── 입력 ────────────────────────────────────────────────────────────────────


def jsonl_texts(path: Path) -> Iterator[str]:
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            yield json.loads(line)["text"]


def secret_texts(rows_tree: Path) -> list[str]:
    """시크릿 슬라이스는 파일이 아니라 `garim` 이 만든다.

    생성기가 바뀐 릴리스에서도 두 쪽에 같은 글이 들어가도록 늘 기준 트리의 것을 쓴다. 다른 트리의
    `garim` 이라 프로세스를 따로 띄우고, 글은 파이프로만 받는다.
    """
    command = [sys.executable, "-I", __file__, "secret-texts", "--tree", str(rows_tree)]
    done = subprocess.run(command, capture_output=True, check=False)
    if done.returncode:
        raise GateError("기준 트리에서 시크릿 슬라이스를 만들지 못했다")
    return json.loads(done.stdout)


def eval_rows(data_dir: Path, rows_tree: Path) -> Iterator[tuple[str, Iterable[str]]]:
    for name in EVAL_SETS:
        yield name, jsonl_texts(data_dir / "corpus" / f"{name}.jsonl")
    yield "KoreanGuardrail", jsonl_texts(data_dir / KO_GUARDRAIL)
    yield "secret-slice", secret_texts(rows_tree)


# 직접 쓴 글 — 필드 이름이나 말한 사람의 이름이 콜론 앞에 온다. 평가 셋에는 이런 행이 거의 없다.
_LABEL_PROBE = {
    "담당자 이름 성명 고객명 고객 예금주 작성자 수신 발신 참조 상담원 사용자 관리자 신청인 대표자 "
    "보호자 환자명 회원명 받는사람 보내는사람 기사님 팀장 선생님": "김민수",
    "연락처 전화 전화번호 휴대폰 휴대폰번호 비상연락처 팩스": "010-" + "1234-5678",
    "이메일 메일 이메일주소": "minsu@example.com",
    "주소 배송지 자택주소 회사주소": "서울시 마포구 월드컵로 12",
    "계좌번호 카드번호 주문번호 회원번호 운송장번호 사번": "확인 중",
    "제목 내용 비고 문의 답변 질문 날짜 상태 부서 회사 직급 메모 결과 안건 금액 요청사항": (
        "검토 부탁드립니다"
    ),
    "홍길동 김민수 이서연 박지훈 최유진 정하늘 남궁민 황보라": "배송이 아직 안 왔어요",
}


def label_probe() -> Iterator[str]:
    for names, value in _LABEL_PROBE.items():
        for name in names.split():
            yield f"{name}: {value}\n접수일: 2026-03-02\n처리 상태: 진행 중"
            yield json.dumps({name: value, "접수일": "2026-03-02"}, ensure_ascii=False)


class Inputs:
    """무엇을 넣었는지 셋마다 건수와 해시로 남긴다 — 두 쪽의 입력이 같았는지 부모가 본다."""

    def __init__(self, limit: int | None) -> None:
        self.limit = limit
        self._seen: dict[str, tuple[int, Any]] = {}

    def take(self, name: str, texts: Iterable[str]) -> Iterator[tuple[int, str]]:
        count, sha = 0, hashlib.sha256()
        self._seen[name] = (0, sha)
        for index, text in enumerate(texts):
            if self.limit is not None and count >= self.limit:
                break
            raw = text.encode("utf-8", "surrogatepass")
            sha.update(len(raw).to_bytes(8, "big") + raw)
            count += 1
            self._seen[name] = (count, sha)
            yield index, text

    def summary(self) -> dict[str, list[Any]]:
        return {name: [count, sha.hexdigest()[:16]] for name, (count, sha) in self._seen.items()}


# ── 게이트 (c) — 평가 셋 행 ─────────────────────────────────────────────────


def gate_l0(args: argparse.Namespace, inputs: Inputs, meta: dict[str, Any]) -> Items:
    from garim import Inspector

    inspector = Inspector()
    return {
        f"{name}:{index}": checked(inspector, text)
        for name, texts in eval_rows(args.data_dir, args.rows_tree)
        for index, text in inputs.take(name, texts)
    }


def l1_unfinished(record: dict[str, Any]) -> bool:
    """다시 돌리면 달라질 까닭(시간 초과 등)으로 L1 을 덜 돌았나 — 청크 상한은 행의 성질이다."""
    return any(r.startswith("l1_") and r != "l1_chunk_cap" for r in record.get("d", ()))


def gate_l1(args: argparse.Namespace, inputs: Inputs, meta: dict[str, Any]) -> Items:
    """같은 행을 실제 모델까지 태운다. 트리 하나에 십수 분 걸린다."""
    from garim import Inspector
    from garim.detect.l1 import OnnxL1Backend
    from garim.policy.schema import load_policy

    config = load_policy(str(args.tree / "config" / "policy.yaml"))
    config.limits.l1_timeout_ms = L1_TIMEOUT_MS
    backend = OnnxL1Backend(args.model_dir)
    model = args.model_dir / "garim_l1.int8.onnx"
    with model.open("rb") as handle:
        meta["model_sha256"] = hashlib.file_digest(handle, "sha256").hexdigest()
    meta["model_calls"] = 0
    infer = backend.infer

    def counted(*positional: Any, **named: Any) -> Any:
        meta["model_calls"] += 1
        return infer(*positional, **named)

    backend.infer = counted  # type: ignore[method-assign]
    inspector = Inspector(config, l1_backend=backend)
    items: Items = {}
    again: list[tuple[str, str]] = []
    started = time.perf_counter()
    sources = [*eval_rows(args.data_dir, args.rows_tree), ("label-probe", label_probe())]
    for name, texts in sources:
        for index, text in inputs.take(name, texts):
            key = f"{name}:{index}"
            items[key] = checked(inspector, text)
            if l1_unfinished(items[key]):
                again.append((key, text))
            if len(items) % 1000 == 0:
                elapsed = time.perf_counter() - started
                print(f"     {len(items):,}행 · {elapsed / 60:.1f}분", flush=True)
    # 기기가 잠깐 바빠 L1 을 건너뛴 행은 한 번 더 돌린다. 그래도 남으면 부모가 견주지 않는다.
    for key, text in again:
        items[key] = checked(inspector, text)
    meta["skipped"] = sum(map(l1_unfinished, items.values()))
    return items


# ── 프록시 대조 · 게이트 (d) — 상류가 실제로 받는 것 ────────────────────────


def _file_text(value: str) -> str | None:
    """텍스트 첨부(`data:…;base64,…`)의 글. 글이 아니면 None."""
    head, mark, body = value.partition(";base64,")
    if not mark or not head.startswith("data:"):
        return None
    try:
        return base64.b64decode(body, validate=True).decode("utf-8")
    except ValueError:  # binascii.Error · UnicodeDecodeError
        return None


def leaves(node: Any, path: tuple[Any, ...] = ()) -> Iterator[tuple[tuple[Any, ...], str]]:
    """요청 안의 글을 자리와 함께 낸다. 도구 인자의 JSON 과 텍스트 첨부는 풀어서 본다."""
    if isinstance(node, str):
        text = _file_text(node)
        yield path, node if text is None else text
    elif isinstance(node, dict):
        for key, value in node.items():
            if key == "arguments" and isinstance(value, str):
                try:
                    value = {"<json>": json.loads(value)}
                except ValueError:
                    pass
            yield from leaves(value, (*path, key))
    elif isinstance(node, list):
        parts = [p["text"] for p in node if isinstance(p, dict) and isinstance(p.get("text"), str)]
        if parts:
            # 프록시는 글 파트를 이어 붙여 검사하고, 가렸으면 첫 파트에 모아 보낸다.
            yield (*path, "<text>"), "\n".join(part for part in parts if part)
        place = 0
        for item in node:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                item = {key: value for key, value in item.items() if key not in ("text", "type")}
                if not item:
                    continue
            yield from leaves(item, (*path, place))
            place += 1


def hidden_leaves(
    before: dict[tuple[Any, ...], str],
    after: dict[tuple[Any, ...], str],
    values: Callable[[str], str | None] = lambda token: None,
) -> list[list[Any]] | None:
    """상류가 받은 요청에서 가려진 자리 — `[몇 번째 글, 구간들]`. 맞춰 볼 수 없으면 None."""
    if after.keys() - before.keys():
        return None  # 받은 요청에 없던 글이 생겼다
    out: list[list[Any]] = []
    for index, (path, text) in enumerate(before.items()):
        hidden = path not in after
        spans = [[0, len(text)]] if hidden else hidden_spans(text, after[path], values)
        if spans is None:
            return None
        if spans and text:
            out.append([index, spans])
    return out


class Exchange:
    """상류 대역을 끼운 프록시 하나. 요청을 넣고 상태 · 판정 · 상류가 받은 것 · 답을 적는다.

    대역은 정해진 답(`choices[0]`) 뒤에, 받은 토큰을 하나씩 되돌려 준다. 프록시가 그것을 복원하므로
    토큰마다 무엇을 가렸는지 안다 — 가린 자리를 맞추는 데만 쓰고 적지 않는다.
    """

    def __init__(self, answer: dict[str, Any], policy: str | None = None) -> None:
        from garim.proxy import ProxyConfig, ProxyError, ProxyService

        self._sent: list[Any] = []
        self._tokens: list[str] = []
        self._refused = ProxyError

        def sender(path: str, payload: Any, headers: dict[str, str]) -> dict[str, Any]:
            self._sent.append(payload)
            seen = _TOKEN.findall("\n".join(text for _, text in leaves(payload)))
            self._tokens = list(dict.fromkeys(seen))
            echoed = [_answer(token)["choices"][0] for token in self._tokens]
            return json.loads(json.dumps({"choices": [*answer["choices"], *echoed]}))

        config = ProxyConfig(upstream_base_url=UPSTREAM, policy_path=policy)
        self._service = ProxyService(config, sender=sender)

    def __call__(self, payload: dict[str, Any]) -> dict[str, Any]:
        before = dict(leaves(payload))
        self._sent.clear()
        headers: dict[str, str] = {}
        # 헤더의 판정은 답을 복원한 뒤의 것이다 — 정해진 답에는 없는 토큰이 있어 가린 요청마다
        # `warn` 이 된다. 검사의 판정은 기록용 `trace` 에 있다(0.2.0 부터).
        trace: dict[str, Any] = {}
        values: dict[str, str] = {}
        try:
            status, body, headers = self._service.handle_chat_completions(
                payload, {"Authorization": "Bearer x"}, trace
            )
            if self._sent:
                echoed = [choice["message"]["content"] for choice in body["choices"][1:]]
                pairs = zip(self._tokens, echoed, strict=True)
                values = {token: value for token, value in pairs if value != token}
                body = {**body, "choices": body["choices"][:1]}
        except self._refused as exc:
            status, body = exc.status, ["ProxyError", exc.message]
        except Exception as exc:  # noqa: BLE001
            return {"error": type(exc).__name__}
        headers = {key: value for key, value in headers.items() if key != "X-Garim-Request-Id"}
        reasons = headers.get("X-Garim-Degraded-Reasons")
        after = dict(leaves(self._sent[0])) if self._sent else before
        return {
            "s": status,
            "v": trace.get("verdict"),
            "d": reasons.split(",") if reasons else [],
            "t": digest(headers),
            "p": bool(self._sent),  # 상류로 나갔다
            "o": digest(self._sent),
            "m": hidden_leaves(before, after, values.get),
            "b": digest(body),
        }


def _user(content: Any, **more: Any) -> dict[str, Any]:
    return {"model": "m", "messages": [{"role": "user", "content": content, **more}]}


def _file_part(kind: str, raw: bytes) -> dict[str, Any]:
    data = f"data:{kind};base64,{base64.b64encode(raw).decode('ascii')}"
    return {"type": "file", "file": {"filename": "a.txt", "file_data": data}}


def request_shapes(text: str) -> Iterator[tuple[str, dict[str, Any]]]:
    """글 하나를 요청의 여섯 자리에 넣는다."""
    yield "user", _user(text)

    asked = {"role": "user", "content": "q"}
    tool = {"role": "tool", "tool_call_id": "call_abc123", "content": text}
    system = {"role": "system", "content": "규칙"}
    yield "sys+tool", {"model": "m", "messages": [system, asked, tool]}

    function = {"name": "f", "arguments": json.dumps({"note": text}, ensure_ascii=False)}
    call = {"id": "call_abc123", "type": "function", "function": function}
    called = {"role": "assistant", "content": None, "tool_calls": [call]}
    yield "args", {"model": "m", "messages": [asked, called]}

    described = {"name": "f", "description": text, "parameters": {"type": "object"}}
    tools = [{"type": "function", "function": described}]
    yield "tools", {**_user("q"), "stream": True, "tools": tools, "user": text[:40]}

    half = len(text) // 2
    parts = [{"type": "text", "text": text[:half]}, {"type": "text", "text": text[half:]}]
    yield "parts", _user(parts, name=text[:30])

    attached = _file_part("text/plain", text.encode("utf-8", "replace"))
    yield "file", _user([{"type": "text", "text": "요약"}, attached])


_ANSWER = "답: <PHONE_1>으로 <EMAIL_1>를 <PERSON_1>과 <CARD_1> <RRN_1> <ACCOUNT_1>은 <PHONE_2>"


def _answer(content: str, **more: Any) -> dict[str, Any]:
    return {"choices": [{"message": {"role": "assistant", "content": content, **more}}]}


def gate_proxy(args: argparse.Namespace, inputs: Inputs, meta: dict[str, Any]) -> Items:
    items: Items = {}
    arguments = json.dumps({"to": "<PHONE_1>", "m": "<EMAIL_1>"})
    call = {"id": "c1", "type": "function", "function": {"name": "f", "arguments": arguments}}
    for policy in (None, "strict"):
        exchange = Exchange(_answer(_ANSWER, tool_calls=[call]), policy)
        for name in PROXY_SETS:
            path = args.data_dir / "corpus" / f"{name}.jsonl"
            every = (text for i, text in enumerate(jsonl_texts(path)) if i % PROXY_EVERY == 0)
            for index, text in inputs.take(name, every):
                for shape, payload in request_shapes(text):
                    key = f"{policy or 'default'}:{name}:{index * PROXY_EVERY}:{shape}"
                    items[key] = exchange(payload)
    return items


def listed_paths(lists: Iterable[Path]) -> list[str]:
    """목록 파일들을 이어 붙인 경로. 번호는 이 순서로 0 부터 센다."""
    return [line for item in lists for line in item.read_text("utf-8").split("\n") if line]


def gate_files(args: argparse.Namespace, inputs: Inputs, meta: dict[str, Any]) -> Items:
    """실제 파일을 첨부로 보낸다. 열쇠는 `목록의 번호:내용 해시` — 경로는 적지 않는다."""
    try:
        import pypdf  # noqa: F401
    except ImportError as exc:  # 없으면 두 쪽 다 PDF 를 못 읽어 "같다" 가 된다
        raise GateError("pypdf 가 없다 — `--extra docs` 로 환경을 맞춘다") from exc
    items: Items = {}
    exchange = Exchange(_answer("ok"))
    meta["unreadable"] = 0
    for index, path in list(enumerate(listed_paths(args.files_list)))[: inputs.limit]:
        if index % FILE_SHARDS != args.shard:
            continue
        try:
            raw = Path(path).read_bytes()
        except OSError:
            meta["unreadable"] += 1
            continue
        part = _file_part("application/octet-stream", raw)
        payload = _user([{"type": "text", "text": "요약해 줘"}, part])
        items[f"{index}:{digest(raw)}"] = exchange(payload)
    return items


# ── 사용자 패턴 × 임계 ──────────────────────────────────────────────────────

_PHONES = (
    "010-" + "1234-5678",
    "010 " + "1234 5678",
    "010" + "12345678",
    "0 1 0 - 1 2 3 4 - 5 6 7 8",
    "02-" + "345-6789",
)
_MAILS = (
    "hong.gildong@example.test",
    "lee@example.test",
    "h o n g @ e x a m p l e . t e s t",
)
_IDS = ("EMP-123456", "E M P - 1 2 3 4 5 6", "PRJ-1234", "P R J - 1 2 3 4", "PRJ-12345678")
_CARDS = ("4111 " + "1111 1111 1111", "4111-" + "1111-1111-1111")
_WORDS = (
    *("연락처", "번호", "담당", "코드명", "메일", "사번", "결제", "문의는", "입니다", "으로"),
    *("확인", "```", "\n", "password =", "token:", "- ", "{", "}", ":", "대외비"),
)
_PATTERNS = (
    {"code": "L-CM-02", "name": "tail", "regex": r"5678", "mode": "mask"},
    {"code": "L-CM-02", "name": "head", "regex": r"연락처 ?010", "mode": "block"},
    {"code": "L-CT-03", "name": "emp", "regex": r"EMP-\d{6}", "mode": "mask"},
    {"code": "L-CM-03", "name": "dom", "regex": r"@example", "mode": "mask"},
    {"code": "L-SEC-90", "name": "prj", "regex": r"PRJ-\d{4}", "mode": "block"},
    {"code": "L-CM-01", "name": "card4", "regex": r"1111 1111", "mode": "warn"},
    {"code": "L-KR-08", "name": "acct", "regex": r"\d{3}-\d{4}", "mode": "mask"},
)
_THRESHOLDS = (0.5, 0.65, 0.75, 0.82, 0.9, 0.95, 1.0)
_LOOSENED = {"secret_threshold_delta": 0.3, "attack_threshold_delta": 0.3}


def custom_texts() -> list[str]:
    """씨앗을 고정한 글 260개. 번호 · 메일 · 사번을 여러 표기로 잇댄다."""
    rnd = random.Random(20261226)
    texts = []
    for _ in range(260):
        parts = [
            rnd.choice(rnd.choice([_PHONES, _MAILS, _IDS, _CARDS, _WORDS, _WORDS]))
            for _ in range(rnd.randint(2, 7))
        ]
        texts.append(rnd.choice([" ", " ", "", "\n"]).join(parts))
    return texts


def gate_custom(args: argparse.Namespace, inputs: Inputs, meta: dict[str, Any]) -> Items:
    """사용자 패턴 묶음 × `thresholds.l0` × 가감. 정책을 거부한 조합은 `<조합>` 하나로 적는다."""
    from garim import Inspector
    from garim.policy.schema import PolicyConfig

    warnings.simplefilter("ignore")  # 0.3.0 부터 일부 임계에 경고를 낸다
    texts = [text for _, text in inputs.take("custom", custom_texts())]
    groups = [*([pattern] for pattern in _PATTERNS), list(_PATTERNS[:3]), list(_PATTERNS)]
    items: Items = {}
    for number, patterns in enumerate(groups):
        for threshold in _THRESHOLDS:
            for extra in ({}, {"content_type_policy": {"prose": _LOOSENED}}):
                name = f"{number}:{threshold}:{'loose' if extra else 'plain'}"
                policy = {"thresholds": {"l0": threshold}, "custom_patterns": patterns, **extra}
                try:
                    inspector = Inspector(PolicyConfig.model_validate(policy))
                except Exception as exc:  # noqa: BLE001
                    items[name] = {"policy": type(exc).__name__}
                    continue
                for index, text in enumerate(texts):
                    items[f"{name}:{index}"] = checked(inspector, text)
    return items


# ── 게이트 (e) — 노출 검사 ──────────────────────────────────────────────────

# 코퍼스에 심어 둔 가짜 값. 가린 글에서 이스케이프 시퀀스 · 공백 · `-` 를 지우고 찾는다.
PLANTED = ("010" + "12345678", "4111" + "111111111111", "hong.gildong@example.test")
_ESCAPES = re.compile(
    r"\x1b(?:\[[\x20-\x3f]*[\x40-\x7e]|\][^\x07\x1b]*(?:\x07|\x1b\\)|.)|[\x00-\x1f\x7f\s]"
)


def planted_in(text: str) -> list[bool]:
    seen = _ESCAPES.sub("", text.replace("-", ""))
    return [value in seen for value in PLANTED]


def exposed(text: str, result: Any) -> list[bool]:
    """심은 값마다 나가는 글에 남았는가. 막힌 글은 나가지 않고, 가린 것이 없으면 원문이 나간다."""
    if result.verdict == "block":
        return [False] * len(PLANTED)
    return planted_in(text if result.masked_text is None else result.masked_text)


def exposure_texts(directory: Path) -> Iterator[tuple[int, list[str]]]:
    """폴더 아래의 JSON 가운데 글의 배열인 것. 번호는 경로 순서다."""
    for number, path in enumerate(sorted(directory.rglob("*.json"))):
        try:
            data = json.loads(path.read_text("utf-8"))
        except ValueError:
            continue
        if isinstance(data, list) and data and all(isinstance(text, str) for text in data):
            yield number, data


def gate_exposure(args: argparse.Namespace, inputs: Inputs, meta: dict[str, Any]) -> Items:
    from garim import Inspector

    inspector = Inspector()
    items: Items = {}
    meta["planted"] = 0
    for number, texts in exposure_texts(args.exposure_dir):
        for index, text in inputs.take(f"file-{number}", texts):
            meta["planted"] += any(planted_in(text))
            items[f"{number}:{index}"] = checked(inspector, text, planted=True)
    return items


# ── 시작 ────────────────────────────────────────────────────────────────────

GATES = {
    "l0": gate_l0,
    "proxy": gate_proxy,
    "custom": gate_custom,
    "exposure": gate_exposure,
    "files": gate_files,
    "l1": gate_l1,
}


def _where(exc: BaseException) -> str:
    """예외가 난 자리 — 파일 이름과 줄 번호만."""
    frames = traceback.extract_tb(exc.__traceback__)
    return " < ".join(f"{Path(f.filename).name}:{f.lineno}" for f in reversed(frames[-3:]))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("gate", choices=[*GATES, "secret-texts"])
    parser.add_argument("--tree", type=Path, required=True, help="`garim` 을 가져올 트리")
    parser.add_argument("--rows-tree", type=Path, help="시크릿 슬라이스를 만들 트리(기준)")
    parser.add_argument("--data-dir", type=Path)
    parser.add_argument("--exposure-dir", type=Path)
    parser.add_argument("--files-list", type=Path, nargs="+")
    parser.add_argument("--shard", type=int, default=0, help=f"파일 게이트의 0 ~ {FILE_SHARDS - 1}")
    parser.add_argument("--model-dir", type=Path)
    parser.add_argument("--limit", type=int, help="셋마다 앞의 N 개만(시험용)")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)

    args.tree = use_tree(args.tree)
    if args.gate == "secret-texts":
        from garim.training.secret_slice import generate_secret_slice

        texts = [record.text for record in generate_secret_slice()]
        assert_isolated(args.tree)
        sys.stdout.write(json.dumps(texts))
        return 0

    started = time.perf_counter()
    inputs, meta = Inputs(args.limit), {}
    items = GATES[args.gate](args, inputs, meta)
    meta["modules"] = assert_isolated(args.tree)
    meta["inputs"] = inputs.summary()
    meta["seconds"] = round(time.perf_counter() - started, 1)
    args.out.write_text(json.dumps({"meta": meta, "items": items}), encoding="utf-8")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except GateError as exc:
        print(f"dump: {exc}", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001
        print(f"dump: {type(exc).__name__} ({_where(exc)})", file=sys.stderr)
    raise SystemExit(1)
