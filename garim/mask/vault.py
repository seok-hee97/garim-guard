"""In-memory scoped token vault; raw values never appear in result serialization or repr."""

from __future__ import annotations

import bisect
import re
import threading
import unicodedata
import warnings
from collections.abc import Set as AbstractSet

from garim.mask.josa import correct_particle
from garim.models import Finding

_TOKEN = re.compile(
    # 번호는 9자리까지 — ★ 6차 검토: `<PHONE_111…(4,400자리)>` 가 `int()` 한도를 넘어 검사가 멈췄다.
    r"<\s*([A-Z][A-Z0-9_]*)\s*_\s*(\d{1,9})\s*>(이|가|을|를|은|는|과|와|으로|로)?",
    re.IGNORECASE,
)


# 조각으로 오는 글(스트리밍)의 끝 — 둘 다 `_TOKEN` 과 같은 글자 집합을 쓴다.
# 덜 온 토큰: `<` · `<PHO` · `<PHONE_` · `<PHONE_1` 처럼 글자가 더 오면 토큰이 될 수 있는 끝.
_TOKEN_HEAD = re.compile(r"<\s*(?:[A-Z][A-Z0-9_]*\s*(?:_\s*\d{0,9}\s*)?)?", re.IGNORECASE)
# 토큰 바로 뒤에서 끝난 조사(또는 `으로` 의 `으`) — 다음 글자를 봐야 교정이 정해진다.
_TOKEN_TAIL = re.compile(
    r"<\s*[A-Z][A-Z0-9_]*\s*_\s*\d{1,9}\s*>(이|가|을|를|은|는|과|와|으?로부?|으)", re.IGNORECASE
)

# 입력의 토큰 모양 글자를 피해 번호를 매길 때 따라가는 상한 — 발급 번호가 9자리를 넘지 않게.
_RESERVE_CEILING = 10**8
# 볼트 하나에 값이 이만큼 쌓이면 한 번 알린다 — 대화 하나로는 닿기 어렵고, `Inspector` 하나를
# 서버 전체가 나눠 쓸 때 닿는다(값이 끝없이 쌓이고, 남의 토큰이 복원될 수 있다).
_CROWDED = 10_000

# 조사 바로 뒤에 붙어 조사로 읽히게 하는 음절 — `과의` · `과도` · `로만` · `로는` · `로서` · `은요`.
_PARTICLE_CONTINUATIONS = frozenset("의도만요는서써")

_DIGIT_GAP = re.compile(r"(?<=\d)\s+(?=\d)")
# 토큰의 꺾쇠를 이스케이프로 쓴 글자 — JSON(`\u003c`) · HTML(`&lt;`) · URL(`%3C`) · 전각. 두 번
# 이스케이프한 것(`\\u003c` · `&amp;lt;`)도 받는다. 되풀이 상한은 긴 `\\\…` 에 느려지지 않게 한다.
_ESCAPED_OPEN = re.compile(
    r"\\{1,8}(?:u003c|x3c)|&(?:amp;){0,4}(?:lt|#0{0,6}60|#x0{0,6}3c);|%(?:25){0,4}3c|＜",
    re.IGNORECASE,
)
_ESCAPED_CLOSE = re.compile(
    r"\\{1,8}(?:u003e|x3e)|&(?:amp;){0,4}(?:gt|#0{0,6}62|#x0{0,6}3e);|%(?:25){0,4}3e|＞",
    re.IGNORECASE,
)


def _coreference_key(value: str) -> str:
    """같은 값으로 볼 열쇠 — `김 철수` 와 `김철수` 는 같다.

    ★ 독립 검토(2026-12-25) — 숫자 사이의 공백까지 지워서 `역삼로 1 23` 과 `역삼로 12 3` 이 한
      토큰이 됐고, 복원하면 둘째 주소가 첫째로 바뀌었다. 숫자 사이의 공백은 한 칸으로 남긴다.
    """
    text = _DIGIT_GAP.sub("\0", unicodedata.normalize("NFKC", value))
    return "".join(text.split())


class Vault:
    """토큰 ↔ 원문 표.

    ★ 데이터클래스가 아니다 — 데이터클래스였을 때 `dataclasses.asdict(result)` 같은 범용
      직렬화가 `entries` 를 평범한 dict 로 펼쳐 원문 값을 꺼냈다(전수 검토 2026-10-28).
    ★ 0.1.6 재검토 — 잠금이 없어서, 한 볼트를 스레드 넷이 나눠 쓰면 값 2만 개 중 2,196개가 다른 값과
      같은 토큰을 받았다(번호를 읽고 쓰는 사이에 끼어들었다). 복원하면 엉뚱한 값이 나온다.
    """

    __slots__ = ("scope", "entries", "counters", "_reverse", "_literals", "_lock")

    def __init__(self, scope: str = "session") -> None:
        if scope not in {"task", "session"}:
            raise ValueError("vault scope must be 'task' or 'session'")
        self.scope = scope
        self.entries: dict[str, str] = {}
        self.counters: dict[str, int] = {}
        self._reverse: dict[tuple[str, str], str] = {}
        # 입력에 원래 있던 토큰 모양 글자 — 복원하지 않고, "없는 토큰" 으로 세지도 않는다.
        self._literals: set[str] = set()
        self._lock = threading.RLock()

    def __repr__(self) -> str:
        return f"Vault(scope={self.scope!r}, entries=<redacted:{len(self.entries)}>)"

    # 복사 · 피클은 잠금 없이 상태만 옮긴다 — `dataclasses.asdict(result)` 가 볼트를 deepcopy 한다.
    def __getstate__(self) -> dict[str, object]:
        with self._lock:
            return {
                "scope": self.scope,
                "entries": dict(self.entries),
                "counters": dict(self.counters),
                "_reverse": dict(self._reverse),
                "_literals": set(self._literals),
            }

    def __setstate__(self, state: dict[str, object]) -> None:
        for name, value in state.items():
            object.__setattr__(self, name, value)
        self._lock = threading.RLock()

    def reserve_literals(self, text: str) -> None:
        """입력에 이미 있는 `<PHONE_1>` 같은 글자보다 큰 번호부터 쓴다.

        ★ 5차 검토 — `예시 <PHONE_1> … 010-1234-5678` 에서 실제 번호도 `<PHONE_1>` 이 되어
        상류가 같은 토큰 둘을 받았고, 응답을 복원하면 예시 자리까지 실제 번호로 바뀌었다.
        """
        with self._lock:
            self._reserve(text)

    def _reserve(self, text: str) -> None:
        self._reserve_shapes(text)
        # ★ 독립 검토(2026-12-25) — 도구 결과의 `\u003cPHONE_1\u003e`(Go 의 JSON)나
        #   `&lt;PHONE_1&gt;` 는 모델이 `<PHONE_1>` 로 읽고 인용한다. 피하지 않으면 그 예시가 실제
        #   번호로 복원된다.
        plain = _ESCAPED_CLOSE.sub(">", _ESCAPED_OPEN.sub("<", text))
        if plain != text:
            self._reserve_shapes(plain)

    def _reserve_shapes(self, text: str) -> None:
        for match in _TOKEN.finditer(text):
            label, number = match.group(1).upper(), int(match.group(2))
            canonical = f"<{label}_{number}>"
            if canonical not in self.entries:
                self._literals.add(canonical)
                # ★ 큰 번호(`<PHONE_999999999>`)를 그대로 따르면 다음 토큰이 10자리가 되어 복원
                #   정규식(9자리)에 걸리지 않았다 — 복원도, "없는 토큰" 보고도 안 됐다(전수 검토).
                if number < _RESERVE_CEILING:
                    self.counters[label] = max(self.counters.get(label, 0), number)

    def token_for(self, value: str, label: str) -> str:
        with self._lock:
            return self._token_for(value, label)

    def _token_for(self, value: str, label: str) -> str:
        key = (label, _coreference_key(value))
        existing = self._reverse.get(key)
        if existing is not None:
            return existing
        sequence = self.counters.get(label, 0) + 1
        # ★ 재검토 — 상한 위의 입력 글자(`<PHONE_100000001>`)는 번호를 끌어올리지 않으므로, 세다가
        #   그 번호에 닿으면 입력 글자와 같은 토큰을 냈다. 입력에 있던 토큰은 건너뛴다.
        while f"<{label}_{sequence}>" in self._literals:
            sequence += 1
        self.counters[label] = sequence
        token = f"<{label}_{sequence}>"
        self.entries[token] = value
        self._reverse[key] = token
        if len(self.entries) == _CROWDED:
            warnings.warn(
                f"one garim vault now holds {_CROWDED:,} values; an Inspector keeps every value of "
                "its conversation, so use one per conversation, or a garim.Guard for a server",
                RuntimeWarning,
                stacklevel=2,
            )
        return token

    def restore(self, text: str) -> str:
        restored, _ = self.restore_with_status(text)
        return restored

    def restore_with_status(
        self, text: str, *, only: AbstractSet[str] | None = None
    ) -> tuple[str, bool]:
        """Restore known tokens and report whether a vault-shaped token was missing.

        `only` 를 주면 그 토큰만 되돌린다 — 다른 토큰은 볼트에 있어도 없는 것으로 본다.
        """

        # 읽기만 한다 — `dict.get` · `in` 은 원자적이라 잠그지 않는다(쓰기는 `_lock` 안에서만).
        entries, literals = self.entries, self._literals
        missing = False

        def replace(match: re.Match[str]) -> str:
            nonlocal missing
            canonical = f"<{match.group(1).upper()}_{int(match.group(2))}>"
            value = entries.get(canonical) if only is None or canonical in only else None
            if value is None:
                missing = missing or canonical not in literals
                return match.group(0)
            particle = match.group(3)
            following = text[match.end() : match.end() + 1]
            syllable_follows = bool(following) and 0xAC00 <= ord(following) <= 0xD7A3
            # `<X_1>이에요`·`<X_1>이고` 의 `이` 는 주격 조사가 아니라 서술격이다.
            # 주격으로 보고 바꾸면 `김철수가에요` 가 된다 — 뒤에 음절이 이어지면 두지 않는다.
            copula = particle in {"이", "가"} and syllable_follows
            # ★ 다른 조사도 뒤에 음절이 이어지면 대개 낱말의 첫 글자다 — `<PERSON_1>과장님` 이
            #   `김철수와장님` 이, `은행원` 이 `는행원` 이 됐다(5차 검토). 조사 뒤에 붙는 음절
            #   (`과의` · `로는` · `은요` …)일 때만 교정한다.
            word = syllable_follows and following not in _PARTICLE_CONTINUATIONS
            # `홍길동으로부터` · `김철수로부터` — `부` 만으로는 `로부산` 과 구분되지 않는다.
            if particle in {"으로", "로"} and text.startswith("부터", match.end()):
                word = False
            if particle and not copula and not word:
                particle = correct_particle(value, particle)
            return value + (particle or "")

        return _TOKEN.sub(replace, text), missing

    def restore_stream(self, text: str) -> tuple[str, bool, int]:
        """지금까지 모인 글을 복원하고, 복원한 글의 끝에서 **아직 내보내면 안 되는** 글자 수를 준다.

        글이 조각으로 오면 이미 내보낸 글자는 고칠 수 없다. 그래서 글자가 더 와야 정해지는 끝은
        붙잡아 둔다 — 덜 온 토큰(`<PHO`)과, 토큰 바로 뒤에서 끝난 조사다. 조사는 다음 글자에 따라
        교정이 달라진다(`<PERSON_1>과` 는 `김철수와` 가 되지만 `과장님` 이 이어지면 그대로 둔다).

        돌려준 글에서 끝의 그 글자 수를 뺀 앞부분은, 뒤에 어떤 글이 더 붙어도 바뀌지 않는다.
        글이 끝났으면(마지막 조각) 붙잡지 않고 다 내보낸다 — 그때의 복원이 최종이다.
        """
        restored, missing = self.restore_with_status(text)
        opened = text.rfind("<")
        if opened == -1:
            return restored, missing, 0
        if _TOKEN_HEAD.fullmatch(text, opened) is not None:
            # 덜 온 토큰은 복원되지 않고 끝에 그대로 있다.
            return restored, missing, len(text) - opened
        tail = _TOKEN_TAIL.fullmatch(text, opened)
        if tail is None:
            return restored, missing, 0
        settled, _ = self.restore_with_status(text[: tail.start(1)])
        return restored, missing, len(restored) - len(settled)


def mask_text(
    text: str,
    findings: list[Finding],
    *,
    vault: Vault,
    labels: dict[str, str],
) -> str:
    """스팬을 토큰으로 바꾼다. 겹치는 스팬은 합집합 하나로 가린다(앞 탐지의 라벨).

    ★ 초판은 뒤에서부터 문자열을 잘라 붙여 탐지 수 × 길이만큼 복사했고(제곱), 겹치는 스팬이
    오면 원문 글자가 남거나 토큰이 깨졌으며, 번호가 뒤에서부터 매겨졌다(`<EMAIL_2>` 가 앞).
    """
    return masked_layout(text, findings, vault=vault, labels=labels)[0]


def masked_layout(
    text: str,
    findings: list[Finding],
    *,
    vault: Vault,
    labels: dict[str, str],
) -> tuple[str, list[tuple[int, int, int, int]]]:
    """`mask_text` 와 같은 글과, 토큰마다 (가린 글의 시작 · 끝, 원문의 시작 · 끝)."""
    regions: list[tuple[int, int, str]] = []
    for finding in sorted(findings, key=lambda item: (item.span[0], -item.span[1])):
        start, end = finding.span
        if not 0 <= start < end <= len(text):
            raise ValueError(f"mask span outside source: {finding.span}")
        if regions and start < regions[-1][1]:
            first, last, label = regions[-1]
            regions[-1] = (first, max(end, last), label)
            continue
        regions.append((start, end, labels.get(finding.code, "SENSITIVE")))
    pieces: list[str] = []
    layout: list[tuple[int, int, int, int]] = []
    cursor = place = 0
    for start, end, label in regions:
        token = vault.token_for(text[start:end], label)
        pieces.append(text[cursor:start])
        place += start - cursor
        layout.append((place, place + len(token), start, end))
        pieces.append(token)
        place += len(token)
        cursor = end
    pieces.append(text[cursor:])
    return "".join(pieces), layout


def source_span(span: tuple[int, int], layout: list[tuple[int, int, int, int]]) -> tuple[int, int]:
    """가린 글의 구간을 원문 구간으로 — 토큰에 걸친 끝은 토큰이 가린 원문 전체를 품는다."""
    starts = [item[0] for item in layout]

    def place(position: int, *, closing: bool) -> int:
        index = bisect.bisect_right(starts, position - closing) - 1
        if index < 0:
            return position
        masked_start, masked_end, start, end = layout[index]
        if position < masked_end or (closing and position == masked_end):
            return end if closing else start
        return end + position - masked_end

    return place(span[0], closing=False), place(span[1], closing=True)
