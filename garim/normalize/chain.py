"""Seven-stage reversible normalization chain."""

from __future__ import annotations

import bisect
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from typing import Any

from garim.normalize.chosung import detensify
from garim.normalize.encoding import decoded_views
from garim.normalize.hangul import compose_jamo
from garim.normalize.offsets import IntervalMap, identity_map

DELTA_KEYS = (
    "nfkc",
    "zero_width",
    "tag_chars",
    "homoglyph",
    "jamo_composed",
    "hanja",
    "space",
    "b64_decoded",
)

# ★ §2.3.1 ③ 이 *"UTS #39 confusables, **버전을 락파일에 고정**. ①과 같은 이유로
#   버전이 바뀌면 골든 테스트가 깨진다"* 고 요구했고, §8.6.1 미결 12번이 *"Python
#   3.11.x 와 unidata 14.0.0 은 고정했는데 **이것만 공백**"* 이라고 적어둔 칸이다.
#
#   여기서 닫는다. 아래 표는 **UTS #39 confusables(Unicode 14.0.0) 의 손으로 고른
#   부분집합**이다 — 전체 파일이 아니다. 전체는 수천 항목이고 한국어 업무문서에
#   나타나지 않는 문자까지 바꿔 오탐을 만든다. 실제로 쓰는 범위는 키릴·그리스 →
#   라틴이라 그 축만 담았다.
#
#   "버전 고정" 을 두 겹으로 강제한다.
#   (1) 이 상수 — 표가 어느 Unicode 판에 대응하는지 이름으로 남긴다.
#   (2) `tests/test_confusables_pin.py` — 런타임 `unidata_version` 이 아래 검증 목록 밖이면
#       실패한다. ① NFKC 와 ③ 이 서로를 무효화하지 않는지 판마다 확인했기 때문이다.
#
#   ★ 처음에는 Python 3.11(Unicode 14.0)만 허용했다. 3.12 ~ 3.14 를 열면서 판마다 NFKC 를
#     전 코드 포인트에서 비교했다(2026-10-28): 14.0 에 있던 문자의 매핑은 **하나도** 바뀌지
#     않았고, 차이는 새로 추가된 문자뿐이다 — 15.0 · 15.1 은 키릴 수식 문자 62자, 16.0 은
#     거기에 외곽선 라틴 문자 36자. 1:N 확장 문자 1,237자(§3.2.4)도 판마다 같다. 이 표의
#     항목 중 새 판의 NFKC 가 먼저 접는 것은 없다(같은 테스트 파일이 항목마다 확인한다).
#
#   ⚠️ 새 판을 목록에 넣을 때는 이 비교를 다시 하고 `requires-python` 상한도 같이 올린다.
CONFUSABLES_UNICODE_VERSION = "14.0.0"
VERIFIED_UNICODE_VERSIONS = frozenset({"14.0.0", "15.0.0", "15.1.0", "16.0.0"})

_CONFUSABLE = {
    "Α": "A",
    "А": "A",
    "Β": "B",
    "В": "B",
    "Ε": "E",
    "Е": "E",
    "Η": "H",
    "І": "I",
    "Κ": "K",
    "М": "M",
    "Ν": "N",
    "О": "O",
    "Ρ": "P",
    "Р": "P",
    "С": "C",
    "Τ": "T",
    "Х": "X",
    "Υ": "Y",
    "а": "a",
    "е": "e",
    "і": "i",
    "о": "o",
    "р": "p",
    "с": "c",
    "х": "x",
    "у": "y",
}
_HANJA = {
    "無": "무",
    "視": "시",
    "前": "전",
    "指": "지",
    "示": "시",
    "命": "명",
    "令": "령",
    "秘": "비",
    "密": "밀",
    "外": "외",
    "部": "부",
}
_HORIZONTAL_SPACE = re.compile(r"[ \t\u3000]+")

# ★ 5차 검토 — 아래 `_drop_controls` 의 범위 밖에 있는 보이지 않는 문자 하나(U+00AD 소프트
#   하이픈, U+034F, U+180E, 변이 선택자, 한글 채움 문자 …)가 주민번호 · 키 사이에 끼면 L0 가
#   통째로 비껴갔다.
#   지우되 `zero_width` 델타에는 **세지 않는다**: 델타는 L1 입력 feature 다(§3.2.5). 학습 때 없던
#   카운트를 늘리면 이모지의 변이 선택자(U+FE0F)만으로 공격 점수가 움직인다.
#   ★ 전수 검토(2026-10-28) — 몽골어 자유 변이 선택자(U+180B~180D · U+180F, 범주 Mn)와 C0 · C1
#     제어 문자(`\x00` · `\x1b` · `\x9b` …)도 같은 구멍이었다. 제어 문자는 아래에서 지운다.
_INVISIBLE_EXTRA = frozenset(
    {0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D, 0x180F, 0x2800, 0x3164, 0xFFA0}
)
# 대시류 → `-`. 전화 · 계좌 · 주민번호의 구분자로 쓰이면 규칙이 못 읽었다. 동형 문자 델타에도
# 세지 않는다 — 문장 부호 `—` 는 평범한 한국어에 흔하고, 세면 위와 같은 이유로 L1 이 흔들린다.
_DASHES = {
    chr(code): "-" for code in (0x2010, 0x2012, 0x2013, 0x2014, 0x2015, 0x2212, 0x2E3A, 0x2E3B)
}
# 한글 모음 `ㅡ` 를 숫자 사이 구분자로 쓰는 표기(`010ㅡ1234ㅡ5678`). 숫자 사이에서만 바꾼다 —
# 다른 자리의 `ㅡ` 는 자모 결합 단계가 읽어야 한다.
_DIGIT_DASH = re.compile(r"(?<=\d)\u3161(?=\d)")
# JSON 문자열 이스케이프 — `\uXXXX`(서로게이트 쌍 포함)와 `\n` · `\t` · `\"` 등. 겹친 이스케이프
# (`\\uXXXX`, JSON 안의 JSON)도 역슬래시 개수와 상관없이 푼다.
# ★ 0.1.6 재검토 — `\\+` 가 역슬래시 열의 모든 자리에서 시작해 열 끝까지 훑어서, 이스케이프가 아닌
#   역슬래시 4만 개에 11.7초가 들었다(L0 에는 시간 제한이 없다). 열의 첫 역슬래시에서만 시작하고
#   (`(?<!\\)`) 되짚지 않는다(`\\++`) — 이스케이프는 늘 열 전체를 먹으므로 맞는 것은 같다.
_JSON_ESCAPE = re.compile(
    r"(?<!\\)(?:"
    r"\\++u(?P<high>[dD][89abAB][0-9a-fA-F]{2})\\++u(?P<low>[dD][c-fC-F][0-9a-fA-F]{2})"
    r"|\\++u(?P<code>[0-9a-fA-F]{4})"
    r"|\\++(?P<simple>[ntr\"/])"
    r")"
)
_SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "/": "/"}


WIDE_GAP = 1 << 30
_LINE_BREAKS = frozenset("\r\n\x0b\x0c\x85\u2028\u2029")


@dataclass(frozen=True, slots=True)
class NormalizedView:
    text: str
    interval_map: IntervalMap
    name: str
    decoded_from: tuple[int, int] | None = None
    # 공백을 지운 보기만 — (공백이 있던 보기의 글, 글자마다 그 글의 자리, 글자마다 바로 앞에서 지운
    # 공백의 원문 폭 — 줄바꿈이 있으면 `WIDE_GAP`). 지운 공백 · 낱말 경계를 원문이 아니라 정규화한
    # 글에서 본다(AWS 키, 7차). 정규화가 줄인 공백의 폭은 원문에서 온다(8차).
    spaced: tuple[str, list[int], list[int]] | None = None


@dataclass(frozen=True, slots=True)
class NormalizedBundle:
    raw: NormalizedView
    norm: NormalizedView
    nospace: NormalizedView
    # ★ 된소리·거센소리를 평음으로 내린 스트림 — A-KO-05 옆자리의 은닉 축이다.
    #   `이쩐 찌시는 전뿌` 가 규칙에 걸리지 않던 것을 닫는다. 손실 변환이라
    #   `nospace` 와 같은 취급을 한다(별도 스트림 + 신뢰도 감쇄).
    detensified: NormalizedView
    decoded: list[NormalizedView] = field(default_factory=list)
    delta: dict[str, int] = field(default_factory=dict)


def _unescape_json(text: str, source_map: IntervalMap) -> tuple[str, IntervalMap]:
    """JSON 이스케이프를 푼다. 푼 글자는 이스케이프 전체의 원문 구간을 가리킨다.

    ★ 전수 검토(2026-10-28) — 기본 `json.dumps` 는 한글을 `\\uXXXX` 로 낸다. 도구 결과 · 이중 인코딩
      JSON · 문자열 리터럴에 실린 한글(`[\\ub300\\uc678\\ube44]`)을 규칙도 L1 도 읽지 못했다(strict
      에서도 allow). 여기서 풀면 모든 스트림이 읽고, 마스킹은 원문의 이스케이프 구간을 통째로
      바꾸므로 JSON 이 깨지지 않는다. 델타(L1 feature)에는 세지 않는다.
    """
    if "\\" not in text:
        return text, source_map
    output: list[str] = []
    mapped: IntervalMap = []
    index = 0
    for match in _JSON_ESCAPE.finditer(text):
        start, end = match.span()
        if match.group("high"):
            high, low = int(match.group("high"), 16), int(match.group("low"), 16)
            character = chr(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00))
        elif match.group("code"):
            code = int(match.group("code"), 16)
            if 0xD800 <= code <= 0xDFFF:
                continue  # 짝 없는 서로게이트 — 그대로 둔다
            character = chr(code)
        else:
            character = _SIMPLE_ESCAPES[match.group("simple")]
        output.append(text[index:start])
        mapped.extend(source_map[index:start])
        output.append(character)
        covered = source_map[start:end]
        mapped.append((min(item[0] for item in covered), max(item[1] for item in covered)))
        index = end
    output.append(text[index:])
    mapped.extend(source_map[index:])
    return "".join(output), mapped


def _nfkc_charwise(text: str, source_map: IntervalMap) -> tuple[str, IntervalMap, int]:
    output: list[str] = []
    mapped: IntervalMap = []
    changed = 0
    for character, interval in zip(text, source_map, strict=True):
        if 0x3131 <= ord(character) <= 0x318E:
            normalized = character
        else:
            normalized = unicodedata.normalize("NFKC", character)
        if normalized != character:
            changed += 1
        output.extend(normalized)
        mapped.extend([interval] * len(normalized))
    return "".join(output), mapped, changed


def _drop_controls(text: str, source_map: IntervalMap) -> tuple[str, IntervalMap, int, int]:
    output: list[str] = []
    mapped: IntervalMap = []
    zero_width = 0
    tag_chars = 0
    for character, interval in zip(text, source_map, strict=True):
        code = ord(character)
        if 0xE0000 <= code <= 0xE007F:
            tag_chars += 1
            continue
        if (
            0x200B <= code <= 0x200F
            or 0x202A <= code <= 0x202E
            or 0x2060 <= code <= 0x206F
            or code == 0xFEFF
        ):
            zero_width += 1
            continue
        category = unicodedata.category(character)
        if (
            code in _INVISIBLE_EXTRA
            or 0xFE00 <= code <= 0xFE0F
            or 0xE0100 <= code <= 0xE01EF
            or category == "Cf"
            or (category == "Cc" and not character.isspace())
        ):
            continue  # 지우되 세지 않는다(위 `_INVISIBLE_EXTRA` 주석)
        output.append(character)
        mapped.append(interval)
    return "".join(output), mapped, zero_width, tag_chars


# 터미널 출력의 이스케이프 — VT500 의 해석 상태를 따른다(CSI `ESC [ 01;31 m`, OSC `ESC ] … BEL`,
# DCS · SOS · PM · APC 문자열 `ESC P … ESC \`, 두 글자 이스케이프 `ESC ( B`).
_CAN_SUB = frozenset("\x18\x1a")
_STRING_INTRODUCERS = frozenset("PX^_")  # DCS · SOS · PM · APC — 내용은 그리지 않는다
# 줄 가운데의 CR — 줄 머리로 돌아가 덮어쓴다(CRLF 줄끝은 아니다).
_BARE_CR = re.compile(r"\r(?![\r\n]|\Z)")
# 화면 한 줄의 칸 수 — 넘으면 다음 줄로 넘어간다(터미널의 자동 줄바꿈).
_TERMINAL_COLUMNS = 4096
# 덮어쓴 칸이 원문의 앞 글자를 함께 가리키는 거리 — 겹쳐 쓴 굵은 글자(`0\b0`)는 가린다. CR 로 줄
# 머리에 돌아온 뒤에 덮은 칸은 앞 글자를 가리키지 않는다 — CR 로 줄을 끝낸 표(엑셀 "CSV
# (Macintosh)")의 앞 줄까지 가렸다(7차 · ★ 8차: 짧은 줄이 이어지면 사슬처럼 번졌다). 덮인 값은
# 가린 뒤 다시 검사한다(`Inspector` 의 `_settled_mask`).
_OVERWRITE_REACH = 8
_WIDE_TAIL = ("", 0, 0, 0, 0)  # 넓은 글자의 둘째 칸


def _terminal_events(text: str) -> Iterator[tuple[str, int, Any]]:
    """터미널이 글을 읽는 차례 — (`print` · `control` · `csi` · `esc`, 원문 자리, 값).

    VT500 상태 기계를 따른다. 시퀀스 안의 C0(줄바꿈 · BS · CR …)는 그 자리에서 실행하고, CAN ·
    SUB 는 시퀀스를 버리고, ESC 는 새 시퀀스를 연다. 매개변수 뒤의 사설 표지 · 중간 바이트 뒤의
    매개변수는 시퀀스를 통째로 무시한다(`ignored`). OSC 는 BEL · ST 까지, DCS · SOS · PM · APC 는
    ST 까지 그리지 않는다 — 닫히지 않으면 글 끝까지다(터미널은 끝을 기다린다). ESC 뒤의 ASCII 가
    아닌 글자는 시퀀스를 열지 않는다(전각 `［` 은 CSI 가 아니다).
    """
    state = "ground"
    start = 0
    parameters: list[str] = []
    intermediates: list[str] = []
    private = ""
    ignored = False
    for index, character in enumerate(text):
        code = ord(character)
        if state in ("osc", "string"):
            if character == "\x1b":
                state, start = "escape", index
            elif character in _CAN_SUB or (state == "osc" and character == "\x07"):
                state = "ground"
            continue
        if character == "\x1b":
            state, start = "escape", index
            continue
        if character in _CAN_SUB:
            state = "ground"
            continue
        if code < 0x20:
            yield "control", index, character  # 시퀀스 안에서도 실행한다
            continue
        if state == "ground":
            if code != 0x7F and not 0x80 <= code <= 0x9F:
                yield "print", index, character
            continue
        if code == 0x7F:
            continue  # 시퀀스 안의 DEL 은 무시한다
        if code > 0x7E:
            # ASCII 가 아닌 글자 — 시퀀스를 버리고 글자로 그린다.
            state = "ground"
            yield "print", index, character
            continue
        if state == "escape":
            if 0x20 <= code <= 0x2F:
                intermediates = [character]
                state = "esc_intermediate"
            elif character == "[":
                parameters, intermediates, private, ignored = [], [], "", False
                state = "csi"
            elif character == "]":
                state = "osc"
            elif character in _STRING_INTRODUCERS:
                state = "string"
            else:
                state = "ground"
                yield "esc", start, ("", character)
        elif state == "esc_intermediate":
            if 0x20 <= code <= 0x2F:
                intermediates.append(character)
            else:
                state = "ground"
                yield "esc", start, ("".join(intermediates), character)
        elif state == "csi":
            if 0x40 <= code <= 0x7E:
                state = "ground"
                yield (
                    "csi",
                    start,
                    (
                        private,
                        "".join(parameters),
                        "".join(intermediates),
                        character,
                        ignored,
                    ),
                )
            elif 0x20 <= code <= 0x2F:
                intermediates.append(character)
            elif intermediates:
                ignored = True  # 중간 바이트 뒤의 매개변수
            elif 0x3C <= code <= 0x3F:
                if parameters or private:
                    ignored = True
                else:
                    private = character
            elif character == ":":
                ignored = True  # 부분 매개변수 — 커서를 옮기는 시퀀스에는 없다
                parameters.append(character)
            else:
                parameters.append(character)


def _cell_width(character: str) -> int:
    """터미널 칸 수 — 동아시아 넓은 글자는 둘, 결합 · 서식 문자와 한글 중성 · 종성 자모는 없다.

    ★ 8차 — SHY(U+00AD)는 서식 문자지만 tmux · xterm · glibc 가 한 칸으로 그린다. 미할당 글자는
      유니코드 기본값(CJK 확장 면 · 그림 글자 블록만 둘)으로 센다 — Python 3.11 의 표는 미할당
      글자를 모두 넓다고 적어, 그 글자로 칸을 밀어 짜 맞춘 전화번호를 놓쳤다. 터미널마다 폭이
      다른 글자(그림 글자 변형 선택자 · 중성 채움 자모 · 결합 모음 부호 · 모호폭 글자)는 정해진
      폭이 없다(DESIGN §7.7 F3, README 알려진 한계).
    """
    code = ord(character)
    if code == 0xAD:
        return 1
    category = unicodedata.category(character)
    if 0x1160 <= code <= 0x11FF or category in ("Mn", "Me", "Cf"):
        return 0
    if category == "Cn":
        return 2 if 0x20000 <= code <= 0x3FFFD or 0x1F000 <= code <= 0x1FAFF else 1
    return 2 if unicodedata.east_asian_width(character) in ("W", "F") else 1


def _csi_number(parameters: str) -> int:
    """첫 매개변수 — 비었으면 0, 앞의 0 은 세지 않고(★ 8차: `ESC[0000013D` 를 칸 수로 읽었다),
    칸 수를 넘으면 칸 수(★ 7차: 4,300자리를 넘는 매개변수는 `int` 가 거부해 L0 가 실패했다)."""
    first = parameters.split(";", 1)[0].lstrip("0")
    if not first.isdecimal():
        return 0
    return min(int(first), _TERMINAL_COLUMNS) if len(first) <= 5 else _TERMINAL_COLUMNS


def _csi_count(parameters: str) -> int:
    """첫 매개변수를 센 수로 — 비었거나 0 이면 하나."""
    return _csi_number(parameters) or 1


class _Screen:
    """터미널 화면의 한 줄 — 칸마다 (글자, 원문 시작, 원문 끝, 칸 수, 쓸 때까지의 CR 수)."""

    __slots__ = (
        "cells",
        "column",
        "carriage",
        "low",
        "written",
        "output",
        "mapped",
        "line",
        "saved",
        "stops",
    )

    def __init__(self) -> None:
        self.cells: list[tuple[str, int, int, int, int] | None] = []
        self.column = 0
        self.carriage = 0  # 줄 머리로 돌아온 CR 의 수
        self.low = 0  # 이 칸 앞은 모두 비었다 — 지우기가 같은 칸을 다시 훑지 않는다
        self.written: set[int] = set()
        self.output: list[str] = []
        self.mapped: IntervalMap = []
        self.line = 0
        self.saved: tuple[int, int] | None = None
        self.stops = list(range(8, _TERMINAL_COLUMNS, 8))

    def flush(self) -> None:
        reach = -1
        for place in sorted(self.written):
            cell = self.cells[place] if place < len(self.cells) else None
            if cell is None or cell is _WIDE_TAIL:
                continue
            text, start, end, width, _ = cell
            if 0 <= reach < place:
                self.output.append(" ")  # 커서가 건너뛴 칸
                self.mapped.append((start, start))
            self.output.extend(text)
            self.mapped.extend([(start, end)] * len(text))
            reach = place + width
        self.cells.clear()
        self.written.clear()
        self.low = 0

    def newline(self, interval: tuple[int, int]) -> None:
        self.flush()
        self.output.append("\n")
        self.mapped.append(interval)
        self.column = 0
        self.line += 1

    def _blank(self, place: int) -> None:
        """칸 하나를 비운다 — 넓은 글자의 반쪽이면 나머지 반쪽도 비운다."""
        if not 0 <= place < len(self.cells):
            return
        cell = self.cells[place]
        if cell is _WIDE_TAIL and place > 0:
            self.cells[place - 1] = None
        elif cell is not None and cell[3] == 2 and place + 1 < len(self.cells):
            self.cells[place + 1] = None
        self.cells[place] = None

    def put(self, character: str, interval: tuple[int, int]) -> None:
        width = _cell_width(character)
        if width == 0:
            place = self.column - 1
            if 0 < place < len(self.cells) and self.cells[place] is _WIDE_TAIL:
                place -= 1
            if 0 <= place < len(self.cells) and (cell := self.cells[place]) is not None:
                text, start, end, size, carriage = cell
                self.cells[place] = (
                    text + character,
                    min(start, interval[0]),
                    max(end, interval[1]),
                    size,
                    carriage,
                )
            return
        if self.column + width > _TERMINAL_COLUMNS:
            self.flush()
            self.column = 0
        place = self.column
        if len(self.cells) < place + width:
            self.cells.extend([None] * (place + width - len(self.cells)))
        old = self.cells[place]
        start, end = interval
        if (
            old is not None
            and old is not _WIDE_TAIL
            and old[4] == self.carriage
            and start - old[2] <= _OVERWRITE_REACH
        ):
            start, end = min(start, old[1]), max(end, old[2])
        for offset in range(width):
            self._blank(place + offset)
        self.cells[place] = (character, start, end, width, self.carriage)
        if width == 2:
            self.cells[place + 1] = _WIDE_TAIL
        self.written.add(place)
        self.low = min(self.low, place)
        self.column = place + width

    def erase(self, mode: int) -> None:
        """줄 지우기(`K`) — 0: 커서부터 끝까지, 1: 처음부터 커서까지, 2: 줄 전체."""
        column = min(self.column, _TERMINAL_COLUMNS - 1)
        if mode == 0:
            self._blank(column)
            del self.cells[column:]
        elif mode == 1:
            self._blank(column)
            end = min(column + 1, len(self.cells))
            if self.low < end:
                self.cells[self.low : end] = [None] * (end - self.low)
            self.low = max(self.low, end)
        elif mode == 2:
            self.cells.clear()
            self.low = 0

    def erase_characters(self, count: int) -> None:
        """글자 지우기(`X`) — 커서부터 `count` 칸을 비운다(커서는 그대로)."""
        column = min(self.column, _TERMINAL_COLUMNS - 1)
        end = min(column + count, len(self.cells))
        if column < end:
            self._blank(column)
            self._blank(end - 1)
            self.cells[column:end] = [None] * (end - column)

    def tab(self, count: int) -> None:
        index = bisect.bisect_right(self.stops, self.column) + count - 1
        self.column = self.stops[index] if index < len(self.stops) else _TERMINAL_COLUMNS - 1

    def back_tab(self, count: int) -> None:
        index = bisect.bisect_left(self.stops, self.column) - count
        self.column = self.stops[index] if index >= 0 else 0

    def csi(self, private: str, parameters: str, intermediates: str, final: str) -> None:
        if private or intermediates:
            return  # 사설 · 중간 바이트가 붙은 시퀀스는 커서를 옮기지 않는다
        if not all(character.isdigit() or character == ";" for character in parameters):
            return
        if final == "D":
            self.column = max(0, min(self.column, _TERMINAL_COLUMNS - 1) - _csi_count(parameters))
        elif final == "C":
            self.column = min(_TERMINAL_COLUMNS - 1, self.column + _csi_count(parameters))
        elif final in "G`":
            self.column = min(_TERMINAL_COLUMNS, _csi_count(parameters)) - 1
        elif final in "KJ":
            mode = _csi_number(parameters)
            if mode in (0, 1, 2):  # 다른 값은 터미널이 무시한다(★ 7차: `ESC[3K` 로 지웠다)
                self.erase(mode)
        elif final == "X":
            self.erase_characters(_csi_count(parameters))
        elif final == "I":
            self.tab(_csi_count(parameters))
        elif final == "Z":
            self.back_tab(_csi_count(parameters))
        elif final == "g":
            mode = parameters.split(";", 1)[0]
            if mode in ("", "0"):
                index = bisect.bisect_left(self.stops, self.column)
                if index < len(self.stops) and self.stops[index] == self.column:
                    del self.stops[index]
            elif mode == "3":
                self.stops.clear()
        elif final == "s" and not parameters:
            self.saved = (self.line, self.column)
        elif final == "u" and not parameters:
            self.restore()

    def restore(self) -> None:
        # 다른 줄에서 저장한 커서로는 돌아가지 않는다 — 줄을 오가는 화면은 이 모형 밖이다(README).
        if self.saved is not None and self.saved[0] == self.line:
            self.column = self.saved[1]

    def escape(self, intermediates: str, final: str, interval: tuple[int, int]) -> None:
        if intermediates:
            return
        if final == "E":  # NEL — 다음 줄 첫 칸
            self.newline(interval)
        elif final == "7":
            self.saved = (self.line, self.column)
        elif final == "8":
            self.restore()
        elif final == "H":
            column = min(self.column, _TERMINAL_COLUMNS - 1)
            index = bisect.bisect_left(self.stops, column)
            if index >= len(self.stops) or self.stops[index] != column:
                self.stops.insert(index, column)


def _terminal_fold(text: str, source_map: IntervalMap) -> tuple[str, IntervalMap]:
    r"""터미널이 그리는 글 — 줄마다 칸을 두고 커서가 가리키는 칸에 글자를 쓴다(넓은 글자는 두 칸,
    결합 문자는 앞 칸에 붙는다). 백스페이스 · CR · 탭과 커서를 옮기는 CSI(`D` · `C` · `G` ·
    `` ` `` · `I` · `Z`, 커서 저장 · 되돌리기)는 커서만 옮기고, 그 뒤의 글자가 칸을 덮어쓴다.
    지우기(`K` · `J` · `X`)는 칸을 비운다. 다른 시퀀스와 사설 · 중간 바이트가 붙은 시퀀스는 그리지
    않고 커서도 옮기지 않는다(`_terminal_events`).

    덮어쓴 칸은 바로 앞에서 쓴 글자(`_OVERWRITE_REACH` 안)를 함께 가리킨다 — 겹쳐 쓴 굵은 글자를
    가리면 덮인 글자도 가려진다.

    줄을 오가는 커서 이동(`A` · `B` · `H` · `ESC M` …), 삽입 모드 · 글자 삽입 · 삭제 · 되풀이,
    터미널 크기에 따라 달라지는 줄바꿈은 따르지 않는다 — 시퀀스로 일부러 짜 맞춘 글은 정규화가
    되돌리지 못하는 인코딩이다(DESIGN §7.7 F3, README 알려진 한계).

    ★ 0.1.6 5차 재검토 — 정규화는 ESC · 백스페이스만 지워서, 값 안에 색을 입힌 `grep --color` 출력
      (`010-ESC[01;31mESC[K1234ESC[m-5678` → `010-[01;31m[K1234[m-5678`)과 `man` 의 굵은 글자
      (`0\b01\b1…` → `0011…`)에서 전화 · 키를 놓쳤다. 이 보기는 정규화본을 바꾸지 않고 따로
      검사한다.
    ★ 0.1.6 6차 — 5차는 백스페이스가 앞 글자를 지운다고 보고 CR · 커서 이동은 다루지 않아,
      `010-1234-5Z78\b\b\b6`(화면은 `010-1234-5678`) · `XXXXXXXXX5678\r010-1234-` · `ESC[13D` 로
      순서를 바꿔 그린 값 · 512자를 넘는 OSC 뒤의 값을 놓쳤다.
    ★ 0.1.6 7차 — 6차는 끝 글자만 보고 실행해서 터미널이 무시하는 `ESC[5 D` · `ESC[?5D` ·
      `ESC[5:1D` · `ESC[3K` 로 칸을 옮기거나 지웠고, NFKC 뒤에 돌아 전각 `］` 를 OSC 로 읽어 글
      끝까지 지웠고, CSI 안의 NUL · CAN, DCS 문자열, 글자 폭(`연락처:` 는 여섯 칸)을 터미널과
      다르게 읽었다. `ESC[K` 마다 줄을 다 훑어 느렸고, 4,300자리 매개변수에 `int` 가 실패했고,
      CR 로 줄을 끝낸 표에서 가린 자리가 앞 줄까지 번졌다.
    """
    screen = _Screen()
    for kind, index, value in _terminal_events(text):
        if kind == "print":
            screen.put(value, source_map[index])
        elif kind == "control":
            if value in "\n\x0b\x0c":
                screen.newline(source_map[index])
            elif value == "\r":
                screen.column = 0
                screen.carriage += 1
            elif value == "\x08":
                screen.column = max(0, min(screen.column, _TERMINAL_COLUMNS - 1) - 1)
            elif value == "\t":
                screen.tab(1)
        elif kind == "csi":
            private, parameters, intermediates, final, ignored = value
            if not ignored:
                screen.csi(private, parameters, intermediates, final)
        else:
            screen.escape(*value, source_map[index])
    screen.flush()
    return "".join(screen.output), screen.mapped


def _terminal_strip(text: str, source_map: IntervalMap) -> tuple[str, IntervalMap]:
    r"""이스케이프 시퀀스를 통째로 지운 글 — 백스페이스는 앞 글자를 지우고(겹쳐 쓴 `0\b0` 은 `0`),
    CR · 커서 이동은 따르지 않는다. 화면 모형(`_terminal_fold`)이 터미널과 다르게 칸을 옮기거나
    지워도, 시퀀스 사이에 나눠 쓴 값은 이 보기가 이어 본다(5차의 보기, ★ 7차에 되살렸다).
    """
    output: list[str] = []
    mapped: IntervalMap = []
    overwritten: int | None = None  # 지운 글자의 원문 시작 — 덮어쓴 글자를 가리면 함께 가린다
    for kind, index, value in _terminal_events(text):
        if kind == "print" or (kind == "control" and value in "\n\r\t\x0b\x0c"):
            start, end = source_map[index]
            if overwritten is not None:
                start, overwritten = min(start, overwritten), None
            output.append(value)
            mapped.append((start, end))
        elif kind == "control" and value == "\x08" and output and output[-1] != "\n":
            output.pop()
            start = mapped.pop()[0]
            overwritten = start if overwritten is None else min(overwritten, start)
    return "".join(output), mapped


def _translate(
    text: str, source_map: IntervalMap, table: dict[str, str]
) -> tuple[str, IntervalMap, int]:
    output: list[str] = []
    mapped: IntervalMap = []
    changed = 0
    for character, interval in zip(text, source_map, strict=True):
        replacement = table.get(character, character)
        changed += replacement != character
        output.extend(replacement)
        mapped.extend([interval] * len(replacement))
    return "".join(output), mapped, changed


def _tag_views(text: str) -> list[NormalizedView]:
    """유니코드 태그 문자(U+E0020~E007E) 묶음을 ASCII 로 되돌린 뷰.

    ★ 전수 검토(2026-10-28) — 태그 문자는 화면에 보이지 않고 모델은 읽는다("ASCII smuggling").
      정규화가 지우기만 해서, 그 안에 쓴 지시 · 전화번호 · 키를 아무 규칙도 보지 못했다.
    """
    views: list[NormalizedView] = []
    start: int | None = None
    for index in range(len(text) + 1):
        inside = index < len(text) and 0xE0000 <= ord(text[index]) <= 0xE007F
        if inside and start is None:
            start = index
        elif not inside and start is not None:
            decoded = "".join(
                chr(ord(character) - 0xE0000)
                for character in text[start:index]
                if 0xE0020 <= ord(character) <= 0xE007E
            )
            if decoded.strip():
                span = (start, index)
                views.append(NormalizedView(decoded, [span] * len(decoded), "tags", span))
            start = None
    return views


def _conservative_spaces(text: str, source_map: IntervalMap) -> tuple[str, IntervalMap]:
    output: list[str] = []
    mapped: IntervalMap = []
    index = 0
    while index < len(text):
        match = _HORIZONTAL_SPACE.match(text, index)
        if match:
            end = match.end()
            if end < len(text) and text[end] not in "\r\n":
                intervals = source_map[index:end]
                output.append(" ")
                mapped.append(
                    (min(item[0] for item in intervals), max(item[1] for item in intervals))
                )
            index = end
            continue
        output.append(text[index])
        mapped.append(source_map[index])
        index += 1
    return "".join(output), mapped


def _visible(
    current: str, current_map: IntervalMap, delta: dict[str, int]
) -> tuple[str, IntervalMap]:
    """NFKC 뒤의 단계 — 제어 문자 지우기, 동형 문자 · 대시, 자모 결합, 한자, 공백."""
    current, current_map, delta["zero_width"], delta["tag_chars"] = _drop_controls(
        current, current_map
    )
    current, current_map, delta["homoglyph"] = _translate(current, current_map, _CONFUSABLE)
    current, current_map, _ = _translate(current, current_map, _DASHES)
    current = _DIGIT_DASH.sub("-", current)  # 1:1 치환이라 위치 표는 그대로다
    current, current_map, delta["jamo_composed"] = compose_jamo(current, current_map)
    current, current_map, delta["hanja"] = _translate(current, current_map, _HANJA)
    return _conservative_spaces(current, current_map)


def _without_spaces(view: NormalizedView) -> NormalizedView:
    """공백을 지운 보기 — 손실 스트림이라 `nospace` 로 검사한다."""
    characters: list[str] = []
    mapped: IntervalMap = []
    places: list[int] = []
    gaps: list[int] = []
    gap = 0
    for place, (character, interval) in enumerate(zip(view.text, view.interval_map, strict=True)):
        if character.isspace():
            broken = character in _LINE_BREAKS or gap >= WIDE_GAP
            gap = WIDE_GAP if broken else gap + max(interval[1] - interval[0], 1)
            continue
        characters.append(character)
        mapped.append(interval)
        places.append(place)
        gaps.append(gap)
        gap = 0
    spaced = (view.text, places, gaps)
    return NormalizedView("".join(characters), mapped, "nospace", spaced=spaced)


def _distinct_views(
    views: list[NormalizedView], seen: set[tuple[bool, str]]
) -> list[NormalizedView]:
    """같은 스트림의 다른 보기와 글이 같은 보기는 뺀다 — 같은 글을 두 번 검사하지 않는다.

    ★ 8차 — 글만 견줘서, 공백을 BS 로 덮어 그린 `계좌:110-234- \b567890` 의 터미널 보기가 공백
      지운 보기와 같다고 버려졌다. 공백 지운 보기는 계좌 · 앵커 주민번호 · 대입 규칙을 받지 않는다.
    """
    distinct: list[NormalizedView] = []
    for view in views:
        key = (view.name in ("nospace", "stripped"), view.text)
        if key not in seen:
            seen.add(key)
            distinct.append(view)
    return distinct


def _has_terminal_marks(text: str) -> bool:
    """ESC · 백스페이스 · 줄 가운데의 CR 이 있다 — 터미널이 앞 글자를 덮어 그릴 수 있다."""
    return "\x1b" in text or "\x08" in text or _BARE_CR.search(text) is not None


# 같은 줄에서 커서를 왼쪽으로 몇 칸 옮기는 CSI `D` — zsh 가 기록을 되부르며 공통 앞부분 뒤로 돌아갈
# 때 쓴다. ★ 0.1.6 12차: 11차는 CR · 열 · 위치 이동(`G` · `H` …)도 넣어, 줄을 넘겨 다시 그리는
# tmux(`ESC[r;cH ESC[1K CR`) · node(` ESC[1G`) · zsh(` CR ESC[K`) 출력과 CR + 지우기로 나눈 값
# (`010-1234-\r␛[K5678`)을 놓쳤다(10차는 잡았다). ★ 13차: 매개변수가 숫자뿐인 `D` 만 센다 —
# `ESC[?1D` · `ESC[ D` 는 터미널이 무시하는데, CR 로 나눈 값 사이에 끼우면 값을 놓쳤다.
_CURSOR_LEFT = re.compile(r"\x1b\[[0-9]*+D")


def moves_cursor_left(text: str) -> bool:
    """커서를 같은 줄 왼쪽으로 옮기는 CSI `D` 가 있는가 — 터미널 보기처럼 JSON 이스케이프
    (`\\u001b`)를 푼 뒤에 본다(★ 0.1.6 11차: asciinema 녹화는 시퀀스를 `\\u001b[9D` 로 적는다)."""
    return _CURSOR_LEFT.search(_unescape_json(text, identity_map(len(text)))[0]) is not None


def breaks_line(text: str) -> bool:
    """줄바꿈이 있는가 — JSON 이스케이프(`\\n`)를 푼 뒤에 본다."""
    return "\n" in _unescape_json(text, identity_map(len(text)))[0]


def draws_in_terminal(text: str) -> bool:
    """터미널 보기를 만드는 글인가 — JSON 이스케이프(`\\u001b`)를 푼 뒤에 본다."""
    return _has_terminal_marks(_unescape_json(text, identity_map(len(text)))[0])


def normalize(text: str) -> NormalizedBundle:
    delta = {key: 0 for key in DELTA_KEYS}
    raw_map = identity_map(len(text))
    current, current_map = _unescape_json(text, raw_map)
    terminal: list[NormalizedView] = []
    if _has_terminal_marks(current):
        # 터미널은 NFKC 전의 글자를 읽는다(★ 7차: 전각 `］` 를 `]` 로 바꾼 뒤 읽어 OSC 를 열었다).
        # 델타는 정규화본의 것만 센다(L1 feature) — 이 보기들의 델타는 버린다.
        for fold in (_terminal_fold, _terminal_strip):
            folded, folded_map, _ = _nfkc_charwise(*fold(current, current_map))
            folded, folded_map = _visible(folded, folded_map, dict(delta))
            terminal.append(NormalizedView(folded, folded_map, "terminal"))
        # 화면 · 지운 글의 공백을 지운 보기 — 손실 스트림이라 `nospace` 로 검사한다(★ 7차: 한 글자씩
        # 띄운 값을 CR 로 겹쳐 그리면 어느 보기도 이어 보지 않았다. ★ 8차: 묶어 쓴 AWS 키 사이에
        # 커서 · 지우기 시퀀스를 넣으면 지운 글에서만 이어진다). ★ 9차: 지운 글은 덮어써서 화면에
        # 없는 진행 줄까지 이어 붙여 `token 47% 3902/9999` 를 고엔트로피 시크릿으로 잡았다 — 그
        # 보기는 `stripped` 로 두어 고엔트로피 시크릿(L-SEC-05)을 받지 않는다. ★ 11차: 커서를
        # 왼쪽으로 옮긴 자리(CSI `D`)를 건너 이어진 개인 식별 번호도 받지 않는다(zsh 의 기록
        # 되부르기 — 파이프라인. ★ 12차: CR · 열 · 위치 이동은 넣지 않는다 — 줄 넘김 다시 그리기를
        # 놓쳤다. ★ 13차: 줄바꿈을 건너 이어진 숫자 식별 번호도 받지 않는다 — node REPL 의 결과
        # 미리보기).
        folded_view, stripped_view = terminal
        terminal.append(_without_spaces(folded_view))
        terminal.append(replace(_without_spaces(stripped_view), name="stripped"))
    current, current_map, delta["nfkc"] = _nfkc_charwise(current, current_map)
    current, current_map = _visible(current, current_map, delta)

    nospace = _without_spaces(NormalizedView(current, current_map, "norm"))
    delta["space"] = len(current) - len(nospace.text)

    # delta 에는 넣지 않는다 — `DELTA_KEYS` 는 §3.2.5 가 못 박은 8칸이고
    # `normalization_delta_vector` 가 추가 키를 거부한다. 된소리화는 별도 스트림으로
    # 다룬다(§2.3.4). 참고: **feature 계약은 8칸이 아니라 7칸이다** — `space` 가
    # 빠져 있고 그 이유는 `NORMALIZATION_DELTA_ORDER` 옆에 적혀 있다.
    detensified_text, _ = detensify(current)

    decoded = decoded_views(current, current_map)
    delta["b64_decoded"] = len(decoded)  # L1 feature — 태그 뷰는 세지 않는다(tag_chars 가 센다)
    return NormalizedBundle(
        raw=NormalizedView(text, raw_map, "raw"),
        norm=NormalizedView(current, current_map, "norm"),
        nospace=nospace,
        detensified=NormalizedView(detensified_text, current_map, "detensified"),
        decoded=[
            NormalizedView(item.text, item.interval_map, item.encoding, item.source_span)
            for item in decoded
        ]
        + _tag_views(text)
        + _distinct_views(terminal, {(False, current), (True, nospace.text)}),
        delta=delta,
    )
