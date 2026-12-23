"""첨부 문서에서 검사할 글을 꺼낸다 — PDF · DOCX · XLSX · PPTX · HWPX · ODF.

가림은 첨부 문서 안을 가리지 않는다(문서를 다시 만들지 않는다). 꺼낸 글은 탐지에만 쓰고, 무엇이
나오면 프록시가 정책(`attachments.unmaskable`)에 따라 막거나 경고한다. 문서인데 읽지 못하면
(`too_large` · `unreadable` · `encrypted` · `timeout` · `needs_docs_extra`) `attachments.unreadable`
(기본 block)을, 글이 없거나(`no_text`) 문서가 아닌 이진이면 `attachments.uninspected` 를 따른다.

오피스 · 한글 · ODF 문서는 표준 라이브러리(zipfile)와 선형 토크나이저로 XML 의 글자만 꺼낸다 —
XML 파서를 쓰지 않아 엔티티 확장이 닿지 않는다. PDF 는 선택 의존성 `pypdf`(`garim-guard[docs]`)로,
별도 프로세스에서 시간 제한을 두고 읽는다.

★ 전수 검사(2026-10-29) — 0.1.3 까지 프록시는 이진 첨부를 통째로 건너뛰어, PDF · 워드 파일에 실린
  주민번호 · 키가 그대로 상류로 나갔다. 처음 판은 검토에서 결함이 여럿 나왔다 — 일부러 크게 · 깨지게
  만든 문서가 "검사 못 함 → 허용" 으로 새고, 글자 노드 정규식이 제곱 시간이었고, 엑셀 셀이 붙어
  주민번호를 놓치거나 카드 번호를 지어냈다.
★ 0.1.4 최종 검토 — 그 수정에서 또 새는 길이 나왔다. CDATA · 주석 안의 `</w:t>` 가 뒤의 글을 버렸고,
  `.xml` 이 아닌 이름에 둔 본문 · 앞에 바이트를 붙인 문서 · `[docs]` 없는 ASCII PDF 가 검사 없이
  나갔고, 탭 · 공유 문자열이 글자 상한에 세지지 않았고, PDF 자식 프로세스가 현재 디렉터리의 모듈을
  import 했다.
"""

from __future__ import annotations

import base64
import bisect
import codecs
import html
import io
import itertools
import json
import re
import struct
import subprocess
import sys
import time
import unicodedata
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from functools import cache, lru_cache
from pathlib import Path

MAX_DOCUMENT_BYTES = 32 * 1024 * 1024
# 압축을 푼 XML 합계 · 멤버 수 · 꺼낸 글자 수 상한 — 압축 폭탄과 끝없는 문서를 막는다.
MAX_UNCOMPRESSED_BYTES = 64 * 1024 * 1024
MAX_MEMBERS = 4_000
MAX_EXTRACTED_CHARS = 2_000_000
MAX_PDF_PAGES = 500
PDF_TIMEOUT_SECONDS = 20.0
# 오피스 · 한글 · ODF 문서 하나(내장 문서 포함)를 읽는 시간 — 넘기면 읽지 못한 문서(`timeout`)다.
OFFICE_TIMEOUT_SECONDS = 20.0
MAX_NESTING = 2
# 요청 하나에서 꺼낼 문서 수 — PDF 하나마다 새 파이썬을 띄우므로, 작은 PDF 수천 개로 요청 하나가
# 몇십 분을 쓰지 못하게 한다. 넘친 문서는 읽지 못한 문서(`too_many`)다.
MAX_DOCUMENTS_PER_REQUEST = 16

# 읽지 못한 문서 — 정책 `attachments.unreadable`(기본 block). 그 밖의 사유는 `uninspected`.
UNREADABLE_REASONS = frozenset(
    {"too_large", "too_many", "unreadable", "encrypted", "timeout", "needs_docs_extra"}
)
DOCUMENT_SUFFIXES = frozenset({".pdf", ".docx", ".pptx", ".xlsx", ".hwpx", ".odt", ".ods", ".odp"})

_EMBEDDED_DOCUMENT = re.compile(r"\.(?:docx|xlsx|pptx|hwpx|odt|ods|odp)$")
# 열지 못한 zip 이 문서였는가 — 로컬 헤더의 파트 이름은 압축되지 않는다.
_DOCUMENT_ZIP_NAMES = re.compile(
    rb"\[content_types\]\.xml|word/document|xl/workbook|ppt/presentation|contents/section|"
    rb"opendocument|hwp\+zip",
    re.I,
)
# PDF 머리(`%PDF-`)와 객체 구조(`endobj` · `12 0 obj`)가 둘 다 있으면 PDF 다.
# ★ 0.1.6 재검토 — 머리를 앞 1KB 안에서만 찾고 `obj` 앞 공백을 16개까지만 받아서, 머리 앞에
#   1.1KB 를 붙이거나 `1 0` 과 `obj` 사이에 공백 20개를 둔 PDF 가 이진 · 텍스트 첨부로 분류돼
#   strict 정책(`uninspected: block`)에서도 그대로 나갔다. pypdf · poppler 는 둘 다 읽는다.
#   이제 머리는 어디서든 찾고 공백 수를 따지지 않는다. 시작점을 숫자 열의 첫 자리로 묶고
#   소유 수량자를 써서 선형이다. 머리나 구조 하나만 있으면 PDF 일 수도 있는 것(후보)이다.
# ★ 0.1.6 2차 재검토 — 토큰 사이의 주석(`1 0 %c\nobj`)을 공백으로 보지 않아, `endobj` 를 뺀 PDF 는
#   후보도 못 됐다. PDF 문법처럼 주석도 공백이다. `startxref` 도 구조다(poppler 는 머리 없이 끝의
#   `startxref` 로 연다).
# ★ 0.1.6 3차 재검토 — 토큰 사이 주석을 정규식 안에서 공백으로 받으니(`%[^\r\n]*+`) 시작점마다
#   줄 끝까지 읽어 제곱 시간이었다. `1%` 를 2만 번 이은 40KB 첨부 하나가 6.8초, `%` 가 든 한 줄
#   JSON 150KB 가 6초 동안 GIL 을 잡아 프록시 전체를 멈췄다. 이제 주석은 한 번 훑어 지운
#   사본(`_PDF_COMMENT`)에서 따로 찾고, 정규식은 공백만 받는다 — 둘 다 선형이다.
_PDF_SPACE = rb"[ \t\r\n\f\x00]++"
_PDF_OBJECT = re.compile(
    rb"(?<![0-9])[0-9]++" + _PDF_SPACE + rb"[0-9]++" + _PDF_SPACE + rb"obj(?![A-Za-z0-9_])"
)
_PDF_ENDOBJ = re.compile(rb"(?<![A-Za-z0-9_])(?:endobj|startxref)(?![A-Za-z0-9_])")
_PDF_COMMENT = re.compile(rb"%[^\r\n]*+")
# 0.1.5 와 같이, 글로 읽히는 바이트는 머리가 이 안에 있고 구조가 있어야 그것만으로 PDF 다.
_PDF_HEAD_WINDOW = 1024
# 글을 담는 PDF 문법 — 내용 스트림(`<< … >> stream`)과 글 값을 갖는 사전 항목(주석 · 양식 · 문서
# 속성). pypdf 가 읽지 못한 **이진** 이 머리나 구조 하나만 가졌을 때, 이것이 있어야 읽지 못한
# PDF 다(없으면 이진 속 우연한 표지다).
_PDF_CONTENT = re.compile(
    rb">>[ \t\r\n\f\x00]*+stream(?![A-Za-z0-9_])|"
    rb"/(?:Contents|V|T|TU|RC|Subj|Title|Author|Subject|Keywords|Creator|Producer)"
    rb"[ \t\r\n\f\x00]*+[(<]"
)
# 글로 읽히는 바이트에서 리더가 보여 줄 글을 텍스트 검사가 놓칠 수 있는 PDF 문법 — 필터를 건
# 스트림, 문자열 · 배열 뒤의 글 쓰기 연산자(Tj · TJ), 16진 · 이스케이프로 적은 주석 · 양식 글.
# 이것이 없으면 PDF 문법을 언급할 뿐인 텍스트(코드 · 메모)로 보고 텍스트로 검사한다.
# ★ 0.1.6 3차 재검토 — `>> stream` · `/Title (` 를 언급한 코드가 읽지 못한 PDF 로 막혔다(이 파일
#   자체도). 그 둘로는 글이 숨지 않는다. 이 파일이 스스로 걸리지 않게 표지를 따옴표 안에 그대로
#   적지 않는다.
_PDF_HIDDEN = re.compile(
    rb"/Filter(?>[ \t\r\n\f\x00]*)(?:/|\[)|"
    rb"[)>\]][ \t\r\n\f\x00]*+T[jJ](?![A-Za-z0-9_])|"
    rb"/(?:Contents|V|T|TU|RC|Subj|CA)(?>[ \t\r\n\f\x00]*)(?:<(?!<)|\([^()\\\r\n]{0,256}+\\)"
)
# 글로 읽히는 PDF 의 바이트 그대로 — 탐지에서 뺄 PDF 문법(16진 문자열 · xref 줄 · 긴 16진 덩어리).
# ★ 0.1.6 3차 재검토 — 압축하지 않은 글꼴의 16진 덩어리에서 16자리 숫자 열이 카드 번호로 잡혀
#   글로 읽히는 PDF 가 막혔다.
# ★ 0.1.6 4차 — 소수(색 `[0.8 0.8 0.8]` · 좌표)도 뺀다. 정규화가 숫자 사이 공백을 지워 `0.80.80.8`
#   이 IPv4 로 잡혔고, 탐지에만 쓰는 보기라 가리지 못해(unmaskable) 시스템 PDF 가 막혔다. 점이
#   하나인 수만이다 — IP(점 셋) · 전화 · 카드 번호는 남는다.
_PDF_NOISE = re.compile(
    r"(?P<hex><[0-9A-Fa-f\s]*+>)|^[0-9]{10} [0-9]{5} [nf]\b|(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,}+|"
    r"(?<![\w.])[-+]?[0-9]*+\.[0-9]++(?![\w.])",
    re.M,
)
_OBJECT_START = re.compile(r"(?<![0-9])[0-9]++[ \t\r\n\f\x00]++[0-9]++[ \t\r\n\f\x00]++obj(?!\w)")
_OBJECT_END = re.compile(r"(?<!\w)endobj(?!\w)")
# 줄 머리의 `trailer` — ★ 7차: 쪽에 그린 글 문자열 속의 `trailer` 낱말이 트레일러를 열었다.
_TRAILER = re.compile(r"(?<![^\r\n])[ \t]*+trailer(?!\w)")
_TRAILER_REACH = 4096


def _without_noise(text: str) -> str:
    """PDF 문법(`_PDF_NOISE`)을 공백으로 바꾼 글 — 16진 문자열(`<…>`)은 객체(`obj` ~ `endobj`) ·
    트레일러 사전(`trailer << … >>`) 안이고 주석이 아닐 때만이다. 주석(`%` 뒤, 줄 끝까지)에 적은
    `obj` · `trailer` 는 객체를 열지 않는다.

    ★ 0.1.6 5차 재검토 — 16진 문자열을 어디서든 지워서, 객체 밖 · 주석에 `<4111111111111111>` 로
      적은 카드 번호를 보지 못했다(`text/plain` 으로 읽는 상류는 숫자를 그대로 본다).
    ★ 0.1.6 6차 — 객체 안만 지우자 트레일러의 파일 ID(`/ID [<5592C42660…>]`)에서 카드 번호가 잡혀
      Keynote 의 그림 PDF 가 막혔다. 줄 끝을 `\n` 으로만 보아 CR 만 쓰는 PDF 는 머리 줄의 `%` 를
      주석으로 여겨 같은 ID 를 남겼고, 16진 문자열마다 줄 머리까지 거꾸로 훑어 한 줄짜리 PDF 에
      제곱 시간이었다(0.4MB 에 18초). 주석 속 `% 9 0 obj` · `trailer` 낱말이 뒤 줄의 카드 번호를
      "객체 안" 으로 만들었다.
    """
    percents = [match.start() for match in _PERCENT.finditer(text)]
    breaks = [match.start() for match in _LINE_BREAK.finditer(text)]

    def commented(place: int) -> bool:
        index = bisect.bisect_left(percents, place) - 1
        if index < 0:
            return False
        line = bisect.bisect_left(breaks, place) - 1
        return percents[index] > (breaks[line] if line >= 0 else -1)

    objects: list[tuple[int, int]] = []
    position = 0
    while (start := _OBJECT_START.search(text, position)) is not None:
        if commented(start.start()):
            position = start.end()
            continue
        end = _OBJECT_END.search(text, start.end())
        objects.append((start.start(), len(text) if end is None else end.end()))
        if end is None:
            break
        position = end.end()
    position = 0
    for trailer in _TRAILER.finditer(text):
        if trailer.start() < position or commented(trailer.start()):
            continue
        position, closed = _dictionary_end(text, trailer.end())
        if closed:
            objects.append((trailer.start(), position))
    objects.sort()
    starts = [start for start, _ in objects]
    ends = list(itertools.accumulate((end for _, end in objects), max))

    def replace(match: re.Match[str]) -> str:
        if match.group("hex") is None:
            return " "
        place = match.start()
        index = bisect.bisect_right(starts, place) - 1
        inside = index >= 0 and place < ends[index]
        return " " if inside and not commented(place) else match.group()

    return _PDF_NOISE.sub(replace, text)


_PERCENT = re.compile(r"%")
_LINE_BREAK = re.compile(r"[\r\n]")
_DICTIONARY_MARK = re.compile(r"<<|>>|[%(]")
_DICTIONARY_START = re.compile(r"[ \t\r\n\f\x00]*+(<<)")
_LITERAL_MARK = re.compile(r"[()\\]")


def _dictionary_end(text: str, start: int) -> tuple[int, bool]:
    """`start` 바로 뒤(공백만 건너뛴다) 사전(`<< … >>`)의 (끝, 닫혔는가) — 짝이 맞는 `>>` 뒤. 주석
    · 문자열 속의 `<<` · `>>` 는 세지 않는다. 사전이 없으면 (`start`, 거짓), `_TRAILER_REACH` 안에서
    닫히지 않으면 (그 자리, 거짓) — 닫히지 않은 사전은 트레일러로 보지 않는다.

    ★ 0.1.6 7차 — 주석 · 문자열의 `<<`(`% <<`, `/Note (<<)`)를 세어 사전이 닫히지 않은 것으로 보고
      `trailer` 뒤 4KB 를 통째로 트레일러로 보아, `%%EOF` 뒤에 적은 `<카드 번호>` 를 지웠다.
    """
    reach = min(len(text), start + _TRAILER_REACH)
    opening = _DICTIONARY_START.match(text, start, reach)
    if opening is None:
        return start, False  # `trailer` 낱말만 — 사전이 아니다
    depth = 0
    position = opening.start(1)
    while (mark := _DICTIONARY_MARK.search(text, position, reach)) is not None:
        token = mark.group()
        position = mark.end()
        if token == "%":
            line = _LINE_BREAK.search(text, position, reach)
            position = line.end() if line is not None else reach
            continue
        if token == "(":
            nested = 1
            while nested and (event := _LITERAL_MARK.search(text, position, reach)) is not None:
                position = event.end() + (event.group() == "\\")
                nested += {"(": 1, ")": -1}.get(event.group(), 0)
            if nested:
                return reach, False
            continue
        if token == "<<":
            depth += 1
        elif depth:
            depth -= 1
        if depth == 0:
            return mark.end(), True
    return reach, False


# PDF 이름의 16진 이스케이프(`/Filt#65r` = `/Filter`) — 표지를 찾기 전에 푼다.
_PDF_NAME_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")


def _pdf_names(data: bytes) -> bytes:
    """이름의 `#xx` 를 푼 사본 — ★ 0.1.6 4차: 필터 이름을 `#xx` 로 적은(`Filt#65r`) 스트림을
    필터가 없는 스트림으로 보아, ASCII85 로 숨긴 글을 텍스트로만 검사했다(poppler 는 보여 준다)."""
    if b"#" not in data:
        return data
    return _PDF_NAME_ESCAPE.sub(lambda match: bytes([int(match.group(1), 16)]), data)


# 스트림의 시작 — 데이터는 다음 `endstream` 까지다.
_PDF_STREAM = re.compile(r"(?<![A-Za-z0-9_])stream(?:\r\n|\r|\n)")
# 태그. 따옴표 안의 `>` 는 속성 값이다. 소유 수량자라 이름과 속성 사이를 되짚지 않고(★ 재검토:
# 이름 2만 자에 11초), 태그 안에 `<` 를 허락하지 않아 실패해도 다음 `<` 에서 멈춘다.
_TAG = re.compile(r"""<(/?)(?:[\w.-]++:)?([\w.-]++)((?>(?:[^<>"']++|"[^"<]*+"|'[^'<]*+')*))>""")
# DOCTYPE 안에서 건너뛸 것 — 따옴표, 주석, 내부 부분집합의 끝.
_DOCTYPE_MARK = re.compile(r"""["'\[\]>]|<!--|<\?""")
# 내부 일반 엔티티 선언과 참조 — 매개변수 엔티티(`%`) · 외부 엔티티(SYSTEM)는 풀지 않는다.
_ENTITY_DECL = re.compile(r"""<!ENTITY\s+([^\s%"'<>]+)\s+(?:"([^"]*)"|'([^']*)')""")
_ENTITY_DEPTH = 16
_MAX_ENTITIES = 4096
# 엔티티 참조(`&name;`) — 이름은 사전에서 찾는다. 선언이 적으면 그 이름들만 찾는 정규식을 쓴다
# (모르는 참조마다 콜백을 부르지 않게). ★ 0.1.6 6차 재검토: 이름 4,096개를 엮은 정규식은 글
# 노드마다 느렸다.
# ★ 0.1.6 7차: 이름을 ASCII 로만 받아, 엔티티가 65개 이상이면 `&가;` · `&a·1;` 을 풀지 않았다(XML
# 이름은 한글 · 가운뎃점도 된다) — 이름은 넓게 받고 사전에서 찾는다.
_ENTITY_REFERENCE = re.compile(r"""&([^\s&;<>"'%]++);""")
_FEW_ENTITIES = 64
# 엔티티 값의 문자 참조(`&#38;` · `&#x26;`) — 선언할 때 푼다(일반 엔티티 참조는 쓸 때 푼다).
# 앞의 0 은 몇 개든 받는다(XML 은 자릿수를 묶지 않는다 — ★ 8차: `&#00000038;` 를 풀지 않았다).
_CHARACTER_REFERENCE = re.compile(r"&#(?:0*+([0-9]{1,7})|x0*+([0-9A-Fa-f]{1,6}));")
# 선언 안에서 건너뛸 것 — 따옴표 글과 선언의 끝.
_DECLARATION_MARK = re.compile(r"""["'>]""")
_DTD_SKIPPED = (("<!--", "-->"), ("<?", "?>"))


def _dtd_entities(subset: str) -> dict[str, str]:
    """DOCTYPE 내부 부분집합의 일반 엔티티 선언 — XML 파서처럼 주석 · 처리 지시와 다른 선언의
    따옴표 글은 건너뛰고, 같은 이름이면 처음 선언을 쓴다. 한 번 훑는다.

    선언 사이에 `%` 가 있으면(매개변수 엔티티 참조 `%p;` — 그 값이 선언을 만들 수 있다) 읽지 못한
    것이다(`_Malformed`). 값의 문자 참조는 선언할 때 푼다(`&#38;b;` 는 쓸 때 `&b;` 로 읽힌다).

    ★ 0.1.6 6차 재검토 — 정규식으로 선언을 찾아, DTD 주석 · 처리 지시 속의 가짜 선언이 먼저
      잡혀 진짜 값(전화번호 뒷부분)을 가렸다. 매개변수 엔티티로 만든 선언은 몰랐다(libxml2 는
      푼다).
    ★ 0.1.6 7차 — 매개변수 엔티티 이름을 ASCII 로만 찾아 `%피;` 가 빠져나갔고, 값의 문자 참조
      (`&#38;`)를 선언할 때 풀지 않아 그것으로 만든 참조(`&b;`)를 놓쳤다.
    """
    declared: dict[str, str] = {}
    position, end = 0, len(subset)
    while position < end:
        start = subset.find("<", position)
        if subset.find("%", position, start if start >= 0 else end) >= 0:
            raise _Malformed
        if start < 0:
            break
        skipped = next((item for item in _DTD_SKIPPED if subset.startswith(item[0], start)), None)
        if skipped is not None:  # 주석 · 처리 지시
            opener, closer = skipped
            close = subset.find(closer, start + len(opener))
            if close < 0:
                raise _Malformed
            position = close + len(closer)
            continue
        cursor = start + 1
        while True:  # 따옴표 글을 건너뛰며 선언의 끝(`>`)까지
            mark = _DECLARATION_MARK.search(subset, cursor)
            if mark is None:
                raise _Malformed
            if mark.group() == ">":
                break
            close = subset.find(mark.group(), mark.end())
            if close < 0:
                raise _Malformed
            cursor = close + 1
        found = _ENTITY_DECL.match(subset[start : mark.end()])
        if found is not None:
            value = found.group(2) if found.group(2) is not None else found.group(3)
            declared.setdefault(found.group(1), _CHARACTER_REFERENCE.sub(_character, value))
        position = mark.end()
    return declared


def _character(match: re.Match[str]) -> str:
    code = int(match.group(1)) if match.group(1) is not None else int(match.group(2), 16)
    if 0 < code <= 0x10FFFF and not 0xD800 <= code <= 0xDFFF:
        return chr(code)
    return match.group()


def _entity_pattern(names: dict[str, str]) -> re.Pattern[str]:
    if len(names) <= _FEW_ENTITIES:
        return re.compile("&(" + "|".join(map(re.escape, names)) + ");")
    return _ENTITY_REFERENCE


def _resolved_entities(declared: dict[str, str], budget: _Budget) -> dict[str, str]:
    """DOCTYPE 엔티티를 끝까지 푼 값 — 다른 엔티티로 엮은 값(`<!ENTITY n "&p1;&p2;">`)을 XML
    파서처럼 바뀌지 않을 때까지(`_ENTITY_DEPTH` 단계) 풀고, 값 속의 마크업(태그 · 주석 · 처리
    지시)을 지운다. 값을 모두 더한 길이를 글자 상한에 견줘 엔티티 폭탄을 막는다.

    ★ 0.1.6 5차 재검토 — 8단에서 멈추고 남은 참조를 글자 그대로 두어, 9단 사슬로 엮은 전화번호를
      놓쳤다(브라우저의 XML 파서는 끝까지 푼다). 이제 상한 뒤에도 참조가 남으면 읽지 못한 문서다
      (고리도 그렇다). 값 속 마크업(`010<tspan>-1234</tspan>-5678`)도 글을 끊었다.
    ★ 0.1.6 6차 재검토 — 값 하나하나만 상한에 견줘, 엔티티 4,096개가 저마다 상한만큼 커지면 수 GB
      를 쥐었다.
    ★ 0.1.6 7차 — 값을 다 펼친 뒤에야 길이를 세어, 큰 엔티티를 수천 번 가리키는 값 하나가 상한을
      넘는 문자열을 먼저 만들었다(10KB SVG 하나가 메모리 80MB 를 더 썼다). 이제 펼치는 동안 센다.
    """
    if len(declared) > _MAX_ENTITIES:
        raise _TooLarge
    pattern = _entity_pattern(declared)
    resolved = dict(declared)
    total = sum(map(len, resolved.values()))
    if total > budget.chars:
        raise _TooLarge

    def substitute(match: re.Match[str]) -> str:
        nonlocal total
        value = resolved.get(match.group(1))
        if value is None:
            return match.group()
        total += len(value) - len(match.group())
        if total > budget.chars:
            raise _TooLarge
        return value

    for _ in range(_ENTITY_DEPTH):
        if time.monotonic() > budget.shared.deadline:
            raise _Timeout
        changed = False
        for name, value in resolved.items():
            if "&" not in value:
                continue
            expanded = pattern.sub(substitute, value)
            if expanded != value:
                resolved[name], changed = expanded, True
        if not changed:
            break
    for value in resolved.values():
        if "&" in value and any(match.group(1) in resolved for match in pattern.finditer(value)):
            raise _TooLarge  # 상한보다 깊거나 고리다(`a → b → a` 는 `&a;` 로 멈춘다)
    return {name: _without_markup(value) for name, value in resolved.items()}


def _without_markup(value: str) -> str:
    """엔티티 값 속의 마크업을 지운 글 — XML 파서는 값을 마크업으로 다시 읽는다(태그 · 주석 · 처리
    지시는 글이 아니고 CDATA 는 글이다). 닫히지 않은 마크업부터는 글 그대로 둔다. 한 번 훑는다.

    ★ 0.1.6 6차 재검토 — 정규식(`<!--.*?-->|…`)은 닫히지 않은 `<!--` 마다 끝까지 다시 훑어 제곱
      시간이었고, CDATA(`<![CDATA[010-1234-5678]]>`)를 태그로 보아 지웠다.
    """
    if "<" not in value:
        return value
    out: list[str] = []
    position = 0
    while (start := value.find("<", position)) >= 0:
        out.append(value[position:start])
        opener, closer, keep = next(
            item for item in _VALUE_MARKUP if value.startswith(item[0], start)
        )
        close = value.find(closer, start + len(opener))
        if close < 0:
            out.append(value[start:])
            return "".join(out)
        if keep:
            out.append(value[start + len(opener) : close])
        position = close + len(closer)
    out.append(value[position:])
    return "".join(out)


_VALUE_MARKUP = (
    ("<!--", "-->", False),
    ("<![CDATA[", "]]>", True),
    ("<?", "?>", False),
    ("<", ">", False),
)


# XML 파트의 시작 — `<` 다음에 이름 · `?` · `!` 가 온다.
_XML_START = re.compile(r"<[A-Za-z_?!]")
# 문서의 본문 파트 — XML 로 읽히지 않으면 문서를 읽지 못한 것이다.
_MAIN_PART = re.compile(
    r"^(?:word/document\.xml|xl/workbook\.xml|xl/worksheets/[^/]+|ppt/presentation\.xml|"
    r"ppt/slides/[^/]+|content\.xml|contents/section\d*\.xml)$",
    re.I,
)
_SVG_ROOT = re.compile(r"<svg[\s>/]", re.I)
# 워드 altChunk 처럼 문서가 그대로 보여 주는 HTML · 글 파트.
_TEXT_PART = re.compile(r"\.(?:html?|xhtml|mht(?:ml)?|txt)$", re.I)
_ATTRIBUTE_TEXT = re.compile(
    r"""\b(?:descr|title|alt)\s*=\s*"([^"]*)"|\b(?:descr|title|alt)\s*=\s*'([^']*)'"""
)
# ★ 0.1.6 4차 재검토 — 엑셀이 보여 주지만 글자 노드가 아닌 글: 셀 서식(`0##-####-####` 로 앞의 0
#   을 되살린 휴대폰 번호, 서식 문자열 `"4111 1111 1111 "0000`), 시트 이름(`<sheet name=…>`,
#   ODS `table:name`), 머리글 · 바닥글(`<oddHeader>&amp;C…`), 워드 기호 글자(`<w:sym w:char=…>`).
# 속성은 이름과 값으로 나눠 엔티티를 풀고 읽는다 — ★ 8차: 원문을 정규식으로 찾아 `s="&#49;"` ·
# `s="0000001"` · 다른 속성 값 속의 `s='0'` 으로 엑셀이 쓰는 스타일을 놓쳤다. 정수는
# 리브레오피스처럼 앞 공백 · `+` · 앞의 0 을 받고 뒤 군더더기는 버린다(7차).
# 이름의 첫 글자에서만 시작한다 — 글자마다 다시 시작하면 `=` 없는 긴 속성 글에서 제곱 시간이다.
_ATTRIBUTE = re.compile(r"""(?<![^\s=/"'<>])([^\s=/"'<>]++)\s*+=\s*+(?:"([^"]*+)"|'([^']*+)')""")
_SYMBOL_CHAR = re.compile(r"[0-9A-Fa-f]{1,6}")
_LEADING_INTEGER = re.compile(r"\s*+\+?0*+([0-9]{0,9})([0-9]?)")
_NAME_ATTRIBUTE = re.compile(r"""(?<![\w.:-])(?:[\w.-]++:)?name\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_NAMED_TAGS = frozenset({"sheet", "table"})
_HEADER_TAGS = frozenset(
    {"oddheader", "oddfooter", "evenheader", "evenfooter", "firstheader", "firstfooter"}
)
# 머리글 · 바닥글의 코드 — 글꼴(`&"이름,굵게"`) · 색(`&KFF0000`) · 자리(`&L` `&C` `&R`) · 쪽 번호
# 같은 글자 코드. 글꼴 크기(`&12`)는 숫자 몇 자리까지인지 엑셀이 정하므로 따로 본다.
_HEADER_CODE = re.compile(r'&(?:"[^"]*+"|K(?:[0-9A-Fa-f]{6}|\d\d[+-]\d{3})|[A-Za-z])')
_HEADER_SIZE = re.compile(r"&(\d{1,3})")
# `f` 는 엑셀 수식 — 캐시 값 없이 수식의 문자열 상수에만 값을 둘 수 있다.
_TEXT_TAGS = frozenset({"t", "deltext", "instrtext", "f"})
# ODS 셀 — 리브레오피스는 `<text:p>` 가 아니라 속성의 값을 서식으로 그린다.
_SPREADSHEET_CELLS = frozenset({"table-cell", "covered-table-cell"})
_SPREADSHEET_VALUE = re.compile(
    r"""(?<![\w.:-])(?:[\w.-]++:)?(value|string-value)\s*=\s*(?:"([^"]*)"|'([^']*)')"""
)
_LINE_TAGS = frozenset({"p", "tr", "row", "si", "h", "list-item", "table-row"})
_LINE_BREAKS = frozenset({"br", "cr", "linebreak", "line-break"})
_CELL_TAGS = frozenset({"tc", "c", "tab", "table-cell", "s"})


@dataclass(frozen=True, slots=True)
class Extraction:
    """꺼낸 글. `text` 가 None 이면 꺼내지 못했고 `reason` 이 이유다.

    글과 `reason` 이 둘 다 있으면 일부만 검사했다 — 글이 없는 PDF(`no_text`)의 머리 앞 · 끝 뒤 ·
    바이트 그대로의 글은 검사하지만 PDF 본문은 검사하지 못했다.
    """

    kind: str
    text: str | None
    reason: str | None = None


class _Shared:
    """내장 문서까지 한 문서 전체가 나눠 쓰는 상한 — 압축을 푼 바이트 · 마감 시각."""

    def __init__(self) -> None:
        self.bytes_left = MAX_UNCOMPRESSED_BYTES
        self.deadline = time.monotonic() + OFFICE_TIMEOUT_SECONDS

    def spend(self, size: int) -> None:
        self.bytes_left -= size
        if self.bytes_left < 0:
            raise _TooLarge
        if time.monotonic() > self.deadline:
            raise _Timeout


class _Budget:
    def __init__(self, chars: int, depth: int = 0, shared: _Shared | None = None) -> None:
        self.chars = chars
        self.depth = depth
        # ★ 재검토 — 내장 문서마다 64MB 를 새로 줘서, 내장 문서 4개짜리 1.9KB DOCX 가 40초를 썼다.
        self.shared = shared or _Shared()


class _TooLarge(Exception):
    pass


class _Timeout(Exception):
    pass


class _Malformed(Exception):
    """닫히지 않은 주석 · CDATA · 처리 지시 · DOCTYPE — 글을 다 읽었다고 말할 수 없는 XML."""


def _is_zip(raw: bytes) -> bool:
    """zip 인가. ★ 재검토 — 앞에 1바이트를 붙인 DOCX 를 이진으로 보내서, zip 은 끝의 중앙
    디렉터리로도 알아본다."""
    try:
        return raw.startswith(b"PK\x03\x04") or zipfile.is_zipfile(io.BytesIO(raw))
    except Exception:
        # ★ 재검토: 디스크 번호가 틀린 zip64 로케이터에 BadZipFile 이 새어 500 이 났다
        return False


# zip 항목을 몇 개까지 따라가나 — 항목 수만 개짜리 zip 도 여기서 멈춘다.
_ZIP_MEMBERS = 4096


def _zip_members(raw: bytes) -> list[tuple[int, int]]:
    """zip 항목의 바이트 범위(로컬 헤더부터 데이터 끝까지). 로컬 헤더가 맞는 항목만 — 중앙
    디렉터리만 꾸며 붙인 바이트는 zip 항목이 아니다. zip 이 아니면 빈 목록."""
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            infos = archive.infolist()[:_ZIP_MEMBERS]
    except Exception:
        return []
    spans = []
    for info in infos:
        start = info.header_offset
        if start < 0 or raw[start : start + 4] != b"PK\x03\x04":
            continue
        names = int.from_bytes(raw[start + 26 : start + 28], "little")
        extra = int.from_bytes(raw[start + 28 : start + 30], "little")
        end = start + 30 + names + extra + info.compress_size
        if end <= len(raw):
            spans.append((start, end))
    return spans


def _without_zip_members(raw: bytes) -> bytes:
    """zip 항목의 바이트를 NUL 로 지운 사본 — 압축 없이 담은 PDF 는 zip 의 내용이다.

    ★ 0.1.6 4차 — 3차 수정본은 zip 의 첫 로컬 헤더 뒤를 통째로 잘라, `PK\\x03\\x04` 를 앞에 붙인
      PDF · 첫 항목이 0 이라고 적은 중앙 디렉터리를 붙인 PDF · DOCX 뒤에 붙인 PDF 를 보지 않았다
      (0.1.5 는 막았다). 이제 항목 안만 지운다.
    """
    spans = _zip_members(raw)
    if not spans:
        return raw
    masked = bytearray(raw)
    position = 0
    for start, end in sorted(spans):  # 겹친 항목은 한 번만 지운다
        start = max(start, position)
        if end > start:
            masked[start:end] = bytes(end - start)
            position = end
    return bytes(masked)


@dataclass(frozen=True, slots=True)
class _PdfMarks:
    """PDF 일 수 있는 바이트 — 자식 프로세스로 읽어 본다."""

    start: int  # 머리(`%PDF-`)의 위치, 없으면 0
    sure: bool  # pypdf 가 읽지 못해도 PDF 다(읽지 못한 문서)
    text: str | None  # 글로 읽히면 그 글 — 바이트 그대로의 보기(`_pdf_view`)를 만든다
    # 글로 읽히면 다른 해석의 보기(`text_views` — CP949 가 삼킨 ASCII, 밀린 UTF-16,
    # 이스케이프 문자열).
    # ★ 0.1.6 4차: 글로 읽히는 PDF 는 첫 해석만 보아, 주석에 둔 `0xB0` + 키를 놓쳤다.
    views: tuple[str, ...] = ()


def _pdf_signs(scope: bytes) -> tuple[int, bool, bytes] | None:
    """(머리 위치 또는 -1, 구조가 있는가, 주석을 지운 사본). 머리도 구조도 없으면 None."""
    header = scope.find(b"%PDF-")
    # 토큰 사이 주석(`1 0 %c\nobj`)은 지운 사본에서 찾는다 — ★ 0.1.6 2차 재검토: 그런 PDF 를 poppler
    # 는 연다. 문자열 안의 `%`(`(50%) 1 0 obj`)는 주석이 아니어서 원본에서도 찾는다.
    uncommented = _PDF_COMMENT.sub(b" ", scope) if b"%" in scope else scope
    # 구조 표지는 모두 `obj` · `startxref` 를 담는다 — 없으면 정규식을 돌리지 않는다(C 로 찾는다).
    # ★ 0.1.6 4차: 6MB 해석 넷이 든 요청에서 이 정규식들이 2.6초를 썼다.
    structure = (b"obj" in scope or b"startxref" in scope) and any(
        pattern.search(view) is not None
        for view in (scope, uncommented)
        for pattern in (_PDF_ENDOBJ, _PDF_OBJECT)
    )
    if header < 0 and not structure:
        return None
    return header, structure, uncommented


# 마지막으로 본 바이트의 표지 — 프록시는 같은 바이트로 `extract_document` 와 `pdf_candidate` 를
# 잇달아 부른다. 같은 객체(`is`)일 때만 쓴다(스레드가 바꿔 써도 틀린 값을 주지 않는다).
_LAST_MARKS: tuple[bytes, bool, _PdfMarks | None] | None = None


def _pdf_marks(raw: bytes, is_zip: bool) -> _PdfMarks | None:
    global _LAST_MARKS
    last = _LAST_MARKS
    if last is not None and last[0] is raw and last[1] == is_zip:
        return last[2]
    marks = _find_pdf_marks(raw, is_zip)
    _LAST_MARKS = (raw, is_zip, marks)
    return marks


def _find_pdf_marks(raw: bytes, is_zip: bool) -> _PdfMarks | None:
    """PDF 일 수 있는 바이트인가(아니면 None) — 머리(`%PDF-`)와 구조(`12 0 obj` · `endobj` ·
    `startxref`)를 본다.

    - 이진은 표지가 하나만 있어도 PDF 일 수 있다 — 머리 앞에 1KB 를 붙이거나 구조 하나를 지운 PDF 를
      poppler 는 연다(★ 0.1.6 재검토). 머리와 구조가 다 있거나 글을 담는 문법(`_PDF_CONTENT`)이
      있으면 읽지 못해도 PDF 다.
    - 글로 읽히는 바이트는 0.1.5 와 같이 앞 1KB 안의 머리와 구조가 다 있으면 PDF 다. 아니면 텍스트
      검사가 놓칠 PDF 문법(`_PDF_HIDDEN`)이 있을 때만 PDF 다 — 없으면 PDF 문법을 언급할 뿐인
      텍스트(코드 · 메모)다. ★ 0.1.6 3차 재검토: 머리를 어디서든 찾고 `>> stream` · `/Title (`
      만으로 읽지 못한 PDF 라고 해서, PDF 를 다루는 코드가 막혔다.
    - zip 이면 항목 밖(PDF 뒤에 붙인 DOCX 의 PDF)에서만 찾는다. ★ 0.1.6 3차 재검토: 압축하지 않고
      담은 PDF 가 든 보통 zip 이 읽지 못한 PDF 로 막혔다(0.1.5 는 허용).
    """
    scope = raw
    signs = _pdf_signs(scope)
    if signs is not None and is_zip:
        scope = _without_zip_members(raw)
        signs = _pdf_signs(scope)
    if signs is None:
        return None
    header, structure, uncommented = signs
    start = max(header, 0)
    decoded, views = _reading_views(raw)
    if decoded is None:
        content = any(_PDF_CONTENT.search(view) is not None for view in (scope, uncommented))
        return _PdfMarks(start, (header >= 0 and structure) or content, None)
    # 주석을 지운 사본에서도 찾는다 — ★ 0.1.6 4차: `(…) %c\nTj` 처럼 주석을 끼운 글 쓰기를 놓쳤다.
    hidden = any(
        _PDF_HIDDEN.search(_pdf_names(view)) is not None
        for view in dict.fromkeys((scope, uncommented))
    )
    sure = (0 <= header < _PDF_HEAD_WINDOW and structure) or hidden
    # 구조와 글 쓰기(`BT` … `ET`) · 필터가 있으면 pypdf 로 읽어 본다 — 읽히면 PDF 다. ★ 0.1.6 5차
    # 재검토: 필터를 간접 참조(`/Filter 6 0 R`)로 두거나 `'` · `"` 연산자와 글꼴 `/Differences` 로
    # 글자를 바꾼 PDF 는 `_PDF_HIDDEN` 이 보지 않아, 머리가 1KB 뒤에 있거나 없으면 텍스트로만
    # 검사했다(poppler 는 전화번호를 그린다). 읽히지 않으면 PDF 문법을 언급하는 텍스트다.
    trial = structure and any(
        (_PDF_TEXT_BEGIN.search(view) is not None and _PDF_TEXT_END.search(view) is not None)
        or b"/Filter" in _pdf_names(view)
        for view in dict.fromkeys((scope, uncommented))
    )
    if sure or trial:
        # 다른 해석의 보기도 필터를 건 스트림(16진 · ASCII85 그림 — `(` `)` `\` 가 문자열처럼
        # 보인다)과 PDF 문법을 뺀 바이트에서 만든다 — `_pdf_view` 와 같다.
        unfiltered = _unfiltered(raw.decode("latin-1")).encode("latin-1")
        if len(unfiltered) != len(raw):
            views = _reading_views(unfiltered)[1]
        views = [_without_noise(view) for view in views]
        return _PdfMarks(start, sure, decoded[0], tuple(view for view in views if view.strip()))
    return None


_PDF_TEXT_BEGIN = re.compile(rb"(?<![A-Za-z0-9_])BT(?![A-Za-z0-9_])")
_PDF_TEXT_END = re.compile(rb"(?<![A-Za-z0-9_])ET(?![A-Za-z0-9_])")


def _outside_pdf(raw: bytes, start: int) -> list[Extraction]:
    """PDF 머리 앞 · 마지막 `%%EOF` 뒤의 글 — 리더는 보여 주지 않지만 상류로 가는 바이트다."""
    found = []
    prefix = _plain_text(raw[:start])
    if prefix:
        found.append(Extraction("pdf", prefix))
    end = raw.rfind(b"%%EOF")
    if end >= start:
        suffix = _plain_text(raw[end + 5 :])
        if suffix:
            found.append(Extraction("pdf", suffix))
    return found


_FILTER_NAME = re.compile(r"/(?:F|#46)(?:i|#69)(?:l|#6[cC])(?:t|#74)(?:e|#65)(?:r|#72)(?![\w#])")


def _pdf_view(text: str) -> list[Extraction]:
    """글로 읽히는 PDF 의 바이트 그대로 — 탐지에만 쓴다. 필터를 건 스트림의 데이터(16진 · ASCII85
    로 적은 그림)와 PDF 문법(`_PDF_NOISE`)은 뺀다.

    ★ 0.1.6 2차 재검토 — 두 `%%EOF` 사이 · `startxref` 앞 주석에 둔 글은 리더가 보여 주지 않아 pypdf
      가 꺼낸 글에도, 마지막 `%%EOF` 뒤의 글에도 없었다. 상류가 `text/plain` 으로 받으면 그대로
      읽는다. 이진 PDF 는 해당하지 않는다(머리 앞 · 끝 뒤의 글만 읽는다).
    ★ 0.1.6 3차 재검토 — 인코딩한 그림 데이터까지 넣어, 우연히 생긴 전자우편 · 카드 번호 모양으로
      그림이 든 ASCII PDF 8개 중 5개가 막혔다.
    """
    view = _without_noise(_unfiltered(text)).strip()
    return [Extraction("pdf", view)] if view else []


def _unfiltered(text: str) -> str:
    """필터를 건 스트림의 데이터를 뺀 글 — 데이터가 그 필터로 풀리거나 글로 읽히지 않는(이진)
    스트림이다.

    ★ 0.1.6 6차 — 풀리지 않는 스트림을 모두 남기자, CP949 로 읽은 PDF 의 Flate 데이터(Latin-1 로
      되돌릴 수 없어 풀어 보지 못한다)가 한글 잡음이 되어 Keynote 의 그림 PDF 가 초성 탐지로 warn
      이었다. 필터 이름만 적은 평문은 글로 읽힌다.
    """
    kept: list[str] = []
    position = 0
    while (match := _PDF_STREAM.search(text, position)) is not None:
        end = text.find("endstream", match.end())
        if end < 0:
            break  # 끝나지 않은 스트림 — 나머지를 그대로 본다
        owner = text.rfind("obj", position, match.start())
        kept.append(text[position : match.end()])
        dictionary = text[max(owner, position) : match.start()]
        filtered = "/Filter" in dictionary or (
            "#" in dictionary and _FILTER_NAME.search(dictionary)
        )
        data = text[match.end() : end]
        if not filtered:
            kept.append(data)
        elif not _encoded_stream(dictionary, data):
            # 필터로 풀리지 않는 스트림 — 글로 읽히면 그대로, 아니면 ASCII 덩어리만(6차: 평문
            # 사이에 `\x01` 을 끼워 "글로 읽히지 않는" 스트림으로 만든 키를 놓쳤다).
            kept.append(data if _readable(data) else "\n".join(_TEXT_RUN.findall(data)))
        position = end
    kept.append(text[position:])
    return "".join(kept)


# 글로 읽히는 PDF 의 스트림 필터 — ASCII 필터 · Flate 는 풀어 보고, 그 뒤의 그림 필터는 믿는다.
_STREAM_FILTERS = re.compile(r"/([A-Za-z0-9]++)")
_ASCII_FILTERS = frozenset({"ASCIIHexDecode", "AHx", "ASCII85Decode", "A85", "FlateDecode", "Fl"})
_MAX_INFLATED = 1 << 20
# 글로 읽히지 않는 스트림에서 보는 ASCII 덩어리(8자 이상).
_TEXT_RUN = re.compile(r"[\x20-\x7e]{8,}+")


def _encoded_stream(dictionary: str, data: str) -> bool:
    """스트림 데이터가 사전에 적은 필터로 풀리는가 — 풀리면 인코딩한 데이터(그림 · 글꼴)다.

    필터를 간접 참조(`/Filter 6 0 R`)로 두었거나 첫 필터가 그림 필터(DCT · LZW …)면 풀어 볼 수
    없다 — 그런 스트림은 데이터가 글로 읽힐 때만 남긴다(`_unfiltered`).

    ★ 0.1.6 5차 재검토 — 필터를 건 스트림은 데이터를 다 빼서, 어느 쪽도 가리키지 않는 스트림에
      Flate 필터 이름만 적고 평문(전화 · 키)을 두면 아무도 검사하지 않았다.
    """
    names = _pdf_names(dictionary.encode("latin-1", "replace")).decode("latin-1")
    listed = names.partition("/Filter")[2].lstrip(" \t\r\n\f\x00")
    if listed.startswith("["):
        chain = _STREAM_FILTERS.findall(listed[1:].partition("]")[0])
    else:
        first = _STREAM_FILTERS.match(listed)  # 간접 참조(`6 0 R`)면 None
        chain = [first.group(1)] if first is not None else []
    if not chain or chain[0] not in _ASCII_FILTERS:
        return False
    try:
        body = data.encode("latin-1")
    except UnicodeEncodeError:
        return False  # ASCII 필터 · Flate 의 데이터에는 이런 글자가 없다
    for name in chain:
        if name not in _ASCII_FILTERS:
            return True  # 그 뒤는 그림 필터 — 여기까지 풀렸다
        try:
            # ★ 0.1.6 6차 — 끝 표지(`>` · `~>`) · Flate 끝 뒤의 바이트를 버려서, 데이터를 `>` +
            #   평문으로 둔 스트림을 "풀린다" 고 보고 평문을 검사하지 않았다. 뒤에 공백 말고 글이
            #   남으면 풀리지 않는 스트림이다.
            if name in ("ASCIIHexDecode", "AHx"):
                payload, _, tail = body.partition(b">")
                digits = re.sub(rb"[ \t\r\n\f\x00]", b"", payload)
                body = bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode("ascii"))
            elif name in ("ASCII85Decode", "A85"):
                payload, _, tail = body.strip().removeprefix(b"<~").partition(b"~>")
                body = base64.a85decode(payload, ignorechars=b" \t\r\n\f\x00\x0b")
            else:
                inflater = zlib.decompressobj()
                body = inflater.decompress(body.strip(b"\r\n"), _MAX_INFLATED)
                tail = inflater.unused_data if inflater.eof else b""
        except (ValueError, zlib.error):
            return False
        if tail.strip(b" \t\r\n\f\x00"):
            return False
    return True


def _pdf_document(
    raw: bytes, marks: _PdfMarks, *, max_chars: int, timeout: float = PDF_TIMEOUT_SECONDS
) -> Extraction | None:
    """PDF 로 읽은 글(머리 앞 · 끝 뒤, 글로 읽히면 바이트 그대로까지). PDF 가 아니면 None.

    pypdf 가 글을 꺼내지 못하면 `marks.sure` 일 때만 읽지 못한(또는 글 없는) PDF 다. 그 밖의 후보
    (이진 속 우연한 `%PDF-` · `endobj`)는 PDF 가 아니다.
    """
    trial = _pdf(raw, max_chars, timeout=timeout)
    if trial.text is None and not marks.sure:
        return None
    extra = _pdf_view(marks.text) if marks.text is not None else []
    extra += [Extraction("pdf", view) for view in marks.views]
    return _joined([trial, *(extra or _outside_pdf(raw, marks.start))], max_chars)


def pdf_candidate(raw: bytes) -> bool:
    """PDF 일 수도 있는 바이트인가 — `extract_document` 가 PDF 자식 프로세스를 띄워 확인한다.

    프록시는 이것도 요청 하나의 문서 수(`MAX_DOCUMENTS_PER_REQUEST`)에 센다 — `%PDF-` 한 줄이 든
    이진 수천 개로 자식 프로세스 수천 개를 띄우지 못하게.
    """
    return _pdf_marks(raw, _is_zip(raw)) is not None


def document_kind(raw: bytes) -> str | None:
    """글을 꺼내지 않고 문서인지만 본다(`pdf` · `docx` · …). 문서가 아니면 None."""
    is_zip = _is_zip(raw)
    if is_zip:
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                names = {info.filename.lower(): info.filename for info in archive.infolist()}
                kind = _zip_kind(names, archive)
        except Exception:
            kind = "document" if _DOCUMENT_ZIP_NAMES.search(raw) else None
        if kind is not None:
            return kind
    marks = _pdf_marks(raw, is_zip)
    return "pdf" if marks is not None and marks.sure else None


def extract_document(raw: bytes, *, max_chars: int = MAX_EXTRACTED_CHARS) -> Extraction | None:
    """문서 형식이면 글을 꺼낸다. 문서가 아니면(이미지 · 오디오 · 모르는 이진 · 보통 zip) None.

    여러 형식으로 읽히면(PDF 뒤에 붙인 DOCX, PDF 머리 앞의 글) 전부 읽고, 하나라도 읽지 못하면
    문서 전체를 읽지 못한 것으로 본다.
    """
    is_zip = _is_zip(raw)
    marks = _pdf_marks(raw, is_zip)
    if not is_zip and marks is None:
        return _svg(raw, max_chars)
    if len(raw) > MAX_DOCUMENT_BYTES:
        if is_zip or (marks is not None and marks.sure):
            return Extraction("document", None, "too_large")
        return _svg(raw, max_chars)
    found: list[Extraction] = []
    if is_zip:
        office = _zip_document(raw, _Budget(max_chars))
        if office is not None:
            found.append(office)
            # zip 앞 · 끝 레코드 뒤의 글 — ★ 재검토: 주민번호 한 줄 뒤에 DOCX 를 붙인 텍스트
            # 첨부에서 DOCX 만 읽었다.
            start, end = raw.find(b"PK\x03\x04"), raw.rfind(b"PK\x05\x06")
            for outside in (raw[: max(start, 0)], raw[end + 22 :] if end >= 0 else b""):
                text = _plain_text(outside)
                if text:
                    found.append(Extraction(office.kind, text))
    # zip 문서 하나의 PDF 읽기(겹친 PDF · 담은 PDF · zip 전체)는 시간을 함께 쓴다(7차).
    deadline = time.monotonic() + 2 * PDF_TIMEOUT_SECONDS
    if marks is not None:
        document = _pdf_document(raw, marks, max_chars=max_chars)
        if document is not None:
            found.append(document)
    if is_zip:
        # 겹친 PDF 를 읽었으면 zip 전체를 다시 PDF 로 읽지 않는다 — 같은 바이트다.
        found.extend(_stored_pdfs(raw, max_chars, deadline, whole=marks is None))
    if not found:
        return None if is_zip else _svg(raw, max_chars)
    return _joined(found, max_chars)


_MAX_STORED_PDFS = 16
# 글 없는 PDF 만 건너뛴다 — 나머지 실패는 문서 전체를 읽지 못한 것이다. PDF 문법을 언급할 뿐인
# 글(`marks.sure` 가 아닌 항목)과 zip 전체를 PDF 하나로 읽는 갈래는 깨진 것(`unreadable`)도
# 건너뛴다 — 코드 파일도, 보통 zip 도 PDF 로 읽히지 않는다.
_STORED_PDF_SKIPPED = frozenset({"no_text"})
_UNSURE_PDF_SKIPPED = frozenset({"unreadable", "no_text"})


# 압축한 항목인지 풀어 보는 양(항목 모두를 합쳐). ★ 10차: 9차는 이 상수를 글로 읽히는 PDF 스트림
# 상한과 같은 이름(`_MAX_INFLATED`)으로 두어, 그 상한이 1MB 에서 64MB 가 됐다.
_MAX_MEMBER_INFLATED = 64 * 1024 * 1024
# 공유 한도를 다 써도 항목마다 제 압축 크기의 이만큼은 풀어 본다 — 보통 PDF 는 1.2배 안으로
# 풀린다. 더 푸는 양은 훑는 바이트의 네 배로 묶인다. ★ 12차: 64MB 넘게 풀리는 항목 뒤의 PDF
# 항목은 한 바이트에 한도에 닿아, 순서만 바꾼 zip 이 막혔다.
_MEMBER_INFLATE_FLOOR = 4
# 한도에 닿을 때 이미 푼 바이트와 겹쳐 PDF 표지를 찾는 너비 — 경계에 걸친 표지(`%PDF-` ·
# `12 0 obj`)를 놓치지 않는다. 넓으면 한도 바로 앞에서 끝난 PDF 의 표지까지 본다.
_INFLATE_MARK_OVERLAP = 64
# 그대로 담은 블록으로 나눠 읽는 블록 수(항목 모두를 합쳐) — 넘으면 너무 큰 문서다. 실제
# 도구는 32 ~ 64KB 블록을 쓴다(8MB 에 수백 개). ★ 11차: 빈 블록(`00 00 00 ff ff`) 백만 개를
# 블록마다 파이썬으로 돌았다.
_MAX_STORED_BLOCKS = 1 << 16


def _stored_pdf_candidates(raw: bytes) -> list[tuple[bytes, frozenset[str]]]:
    """압축 없이 담은 바이트가 PDF 일 수 있는 zip 항목 — 데이터와 로컬 헤더의 이름 · extra 를 따로
    보고, 읽지 못하면 PDF 인 것을 앞에 둔다. 읽지 못하면 PDF 인 것이 상한을 넘으면 거기서 멈춘다.

    ★ 0.1.6 9차 재검토 — deflate 는 줄지 않는 부분을 원문 그대로 두어, 보통 방식으로 압축한 PDF 의
      바이트에도 머리와 객체가 보인다. 압축 방식을 보지 않자 그런 PDF 를 깨진 PDF 로 읽어 평범한 zip
      이 막혔다. 끝까지 풀리는 항목은 압축한 것이다. 같은 로컬 헤더를 가리키는 항목 수천 개는 항목
      마다 바이트를 베껴 훑었다 — 겹친 항목은 zip 이 아니므로 훑는 양을 묶는다.
    ★ 10차 — 9차는 압축 수준 0(`ditto -k --zlibCompressionLevel 0` · zipfile `compresslevel=0`)의
      deflate 도 끝까지 풀린다고 빼, 바이트에 그대로 드러난 깨진 PDF 를 보냈다. 그대로 담은 블록만
      이어진 deflate 는 그 내용을 압축 없이 담은 항목으로 본다. 또 풀어 보는 한도에 닿으면 끝을 보지
      않고 압축으로 보아, 64MB 로 풀리는 앞머리를 둔 항목 뒤의 PDF 를 보냈다 — 이제 너무 큰 문서다.
    ★ 11차 — 10차는 한도에 닿으면 늘 너무 큰 문서로 보아, PDF 와 0 으로 찬 70MB 파일을 묶은
      tar 를 보통 방식으로 담은 0.8MB zip 을 막았다. 이제 아직 풀지 않은 바이트에 PDF 표지가 남을
      때만 너무 큰 문서다(이미 푼 바이트의 PDF 는 허프만 블록과 섞어 담은 항목과 같다). 빈 블록
      백만 개를 둔 항목은 블록마다 돌아 요청 하나가 3초 가까이 썼다 — 블록 수에 상한을 둔다.
    """
    candidates = []
    sure = 0
    budget = 2 * len(raw) + 1_000_000
    inflated = 0
    blocks = [_MAX_STORED_BLOCKS]  # 남은 블록 수 — `_stored_blocks` 가 줄인다
    for start, end in dict.fromkeys(_zip_members(raw)):
        budget -= end - start
        if budget < 0:
            raise _TooLarge
        names = int.from_bytes(raw[start + 26 : start + 28], "little")
        extra = int.from_bytes(raw[start + 28 : start + 30], "little")
        data = start + 30 + names + extra
        for begin, stop in ((start + 30, data), (data, end)):
            scope = raw[begin:stop]
            marks = _find_pdf_marks(scope, False)
            if marks is None:
                continue
            if begin == data:
                payload = _stored_blocks(scope, blocks)
                if payload is not None:  # 압축 수준 0 — 내용이 바이트에 그대로 있다
                    scope = payload
                    if (marks := _find_pdf_marks(scope, False)) is None:
                        continue
                else:
                    limit = max(_MAX_MEMBER_INFLATED - inflated, _MEMBER_INFLATE_FLOOR * len(scope))
                    size = _inflated_size(scope, limit)
                    if size is not None:
                        inflated += size
                        continue
            sure += marks.sure
            skipped = _STORED_PDF_SKIPPED if marks.sure else _UNSURE_PDF_SKIPPED
            candidates.append((scope, skipped))
        if sure > _MAX_STORED_PDFS:
            break
    return sorted(candidates, key=lambda item: item[1] is _UNSURE_PDF_SKIPPED)


def _stored_blocks(data: bytes, blocks: list[int]) -> bytes | None:
    """`data` 가 처음부터 끝까지 그대로 담은 블록(BTYPE 0)만으로 된 deflate 면 그 내용,
    아니면 None. 읽은 블록 수를 `blocks[0]` 에서 빼고, 모자라면 너무 큰 문서다(`_TooLarge`)."""
    pieces: list[bytes] = []
    position = 0
    while position < len(data):
        head = data[position]
        if head & 0b110 or position + 5 > len(data):
            return None  # 허프만 블록 — 내용이 바이트에 드러나지 않는다
        size, check = struct.unpack_from("<HH", data, position + 1)
        if size ^ 0xFFFF != check or position + 5 + size > len(data):
            return None
        blocks[0] -= 1
        if blocks[0] < 0:
            raise _TooLarge
        pieces.append(data[position + 5 : position + 5 + size])
        position += 5 + size
        if head & 1:  # 마지막 블록
            return b"".join(pieces) if position == len(data) else None
    return None


def _inflated_size(data: bytes, limit: int) -> int | None:
    """`data` 가 처음부터 끝까지 deflate 한 덩어리면 푼 크기, 아니면 None. `limit` 을 넘게 풀리면
    끝을 보지 않는다 — 아직 풀지 않은 바이트에 PDF 표지가 있으면 너무 큰 문서(`_TooLarge`. 압축으로
    보면 그 뒤에 둔 PDF 를 놓친다)이고, 없으면 압축한 것으로 보아 그때까지 푼 크기다."""
    inflater = zlib.decompressobj(-zlib.MAX_WBITS)
    whole = data
    size = 0
    try:
        while not inflater.eof:
            chunk = inflater.decompress(data, min(1 << 20, max(limit - size, 0) + 1))
            size += len(chunk)
            data = inflater.unconsumed_tail
            if size > limit:
                # ★ 0.1.6 13차 재검토 — 한도를 넘는 그 호출에서 덩어리가 끝나면 `unconsumed_tail`
                #   은 비고 덩어리 뒤의 바이트는 `unused_data` 에 남는다. 그것을 빼고 끝 64바이트만
                #   보아, 12차의 항목마다 네 배 바닥에서 한도 + 1 로 풀리고 끝나는 덩어리 뒤의
                #   PDF 를 놓쳤다.
                left = len(data) + len(inflater.unused_data)
                rest = whole[max(len(whole) - left - _INFLATE_MARK_OVERLAP, 0) :]
                if _pdf_signs(rest) is not None:
                    raise _TooLarge
                return size
            if not data and not chunk and not inflater.eof:
                return None  # 덜 끝난 덩어리 — 남은 출력을 한 번 더 꺼내 본 뒤에 판정한다
    except zlib.error:
        return None
    return None if inflater.unused_data else size


def _stored_pdfs(raw: bytes, max_chars: int, deadline: float, *, whole: bool) -> list[Extraction]:
    """압축 없이 담은 zip 항목 가운데 PDF 일 수 있는 것에서 꺼낸 글 — 열여섯까지 읽고, 더 있으면
    `too_many`. `whole` 이면 zip 바이트 전체도 첫 `%PDF-` 부터 PDF 하나로 읽는다(PDF 리더가 zip 을
    여는 방식) — 이것은 상한에 세지 않고, 항목에서 이미 읽은 글은 다시 내지 않는다. 글 없는 PDF 는
    건너뛰고, 나머지 실패(깨짐 · 너무 큼 · 시간 초과 · 암호)는 문서 전체를 읽지 못한 것으로 낸다.
    문서 하나의 PDF 읽기가 `deadline` 을 함께 쓴다.

    ★ 0.1.6 5차 재검토 — 3차가 zip 항목 안의 PDF 표지를 지운 뒤로, 압축 없이 담은 PDF 가 든 zip ·
      DOCX(`word/media/…`)는 DOCX 로만 읽혔다(0.1.5 는 PDF 로 막았다). poppler 는 같은 바이트를
      PDF 로 열어 전화번호를 그린다.
    ★ 0.1.6 6차 재검토 — 셋째 PDF 부터 말없이 건너뛰고(미끼 PDF 둘 뒤에 둔 전화번호), 너무 크거나
      시간을 넘긴 PDF 도 깨진 것처럼 건너뛰었다. 머리가 항목 앞 1KB 뒤에 있으면 PDF 로 보지 않았다
      (poppler 는 머리 없이도 연다).
    ★ 0.1.6 7차 — 머리나 구조 하나만 있으면(`startxref` 를 언급한 코드) 자식 프로세스를 띄워 넷
      상한을 채웠고(평범한 PDF 다섯이 든 zip 도 막혔다), 깨진 PDF 를 건너뛰어 pypdf 만 못 읽는 PDF
      (poppler 는 그린다)가 나갔다. 둘째 항목을 첫 항목의 증분 갱신으로 만든 zip · 압축 방식만 8 로
      적은 항목 · 로컬 헤더의 extra 에 둔 PDF 는 항목별로 읽지 못했다(0.1.5 는 zip 전체를 PDF 로
      읽어 막았다). 겹친 PDF 의 20초는 공유 시간 밖이었다.
    ★ 0.1.6 8차 — 7차는 머리와 구조가 다 있는 항목만 읽어 머리 없는 PDF 를 놓쳤고, PDF 를 다루는
      코드 파일(Pillow `PdfParser.py`)을 읽지 못한 PDF 로 막았다. zip 전체를 다시 읽은 글을 한 번
      더 세어 6만 자 PDF 하나가 든 zip 을 `too_large` 로 막았고, 그 읽기를 상한에 세어 PDF 열여섯이
      든 zip 을 `too_many` 로 막았다. 압축 방식만 8 로 적은 항목과 extra 의 PDF 는 zip 전체로만
      읽혀, 깨진 PDF 를 거기 두면 나갔다.
    """
    found: list[Extraction] = []
    remaining_chars = max_chars
    try:
        candidates = _stored_pdf_candidates(raw)
    except _TooLarge:
        return [Extraction("pdf", None, "too_large")]
    sure = sum(skipped is _STORED_PDF_SKIPPED for _, skipped in candidates)
    if sure > _MAX_STORED_PDFS:
        return [Extraction("pdf", None, "too_many")]
    trials = [(data, skipped, False) for data, skipped in candidates[:_MAX_STORED_PDFS]]
    if whole and b"%PDF-" in raw:
        trials.append((raw, _UNSURE_PDF_SKIPPED, True))
    for data, skipped, whole_zip in trials:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return [*found, Extraction("pdf", None, "timeout")]
        budget = max_chars if whole_zip else remaining_chars
        trial = _pdf(data, budget, timeout=min(PDF_TIMEOUT_SECONDS, remaining))
        if trial.text is not None:
            if whole_zip and any(trial.text == item.text for item in found):
                continue  # 항목에서 읽은 PDF 를 다시 읽었다
            found.append(trial)
            remaining_chars -= len(trial.text)
        elif trial.reason not in skipped:
            return [*found, trial]
    return found


def _joined(found: list[Extraction], max_chars: int) -> Extraction:
    """여러 갈래로 읽은 글을 하나로 — 하나라도 읽지 못했으면 문서 전체를 읽지 못한 것이다."""
    if sum(len(item.text or "") for item in found) > max_chars:
        return Extraction(found[0].kind, None, "too_large")
    for item in found:
        if item.text is None and item.reason in UNREADABLE_REASONS:
            return item
    texts = [item.text for item in found if item.text]
    if not texts:
        return found[0]
    # 글이 없는 갈래(`no_text`)가 있으면 그 사유를 남긴다 — ★ 0.1.6 3차 재검토: 글로 읽히는 PDF 의
    # 바이트 그대로를 더하자 글 없는(그림뿐인) PDF 가 "다 검사함" 이 되어 strict 의 `uninspected`
    # 가 걸리지 않았다.
    reason = next((item.reason for item in found if item.reason), None)
    return Extraction(found[0].kind, "\n".join(texts), reason)


def _svg(raw: bytes, max_chars: int) -> Extraction | None:
    """SVG 그림이면 보이는 글(`<text>` · 제목)만 꺼낸다. SVG 가 아니면 None.

    ★ 재검토 — SVG data URL 을 텍스트 첨부로 보고 가려 다시 인코딩하면서, 경로 좌표(`1.5.5.5`)를
      IP 주소로 가려 그림을 깨뜨렸다. 좌표는 속성에 있으므로 글자 노드만 읽고, 가리지 않는다.
    """
    encoding = _xml_encoding(raw[:4096])
    if encoding is None:
        return None
    # 앞 공백은 끝까지 건너뛴다 — ★ 7차: 공백 4KB 뒤의 SVG 를 그림으로 보지 않았다(XML 선언이
    # 없으면 뿌리 앞 공백은 문법에 맞다).
    if encoding.startswith("utf-8"):
        offset = _LEADING_SPACE.match(raw, 3 if raw.startswith(b"\xef\xbb\xbf") else 0).end()
        text = raw[offset : offset + 4096].decode("utf-8", errors="replace")
    else:
        text = raw[: MAX_DOCUMENT_BYTES + 2].decode(encoding, errors="replace")
        text = text.lstrip("\ufeff \t\r\n")[:4096]
    if not text.startswith("<"):
        return None
    if _SVG_ROOT.search(text) is None and not _svg_after_prolog(raw, encoding):
        return None
    if len(raw) > MAX_DOCUMENT_BYTES:
        return Extraction("svg", None, "too_large")
    try:
        pieces = _xml_text(raw, _Budget(max_chars), every_text=True)
    except _TooLarge:
        return Extraction("svg", None, "too_large")
    except _Timeout:
        return Extraction("svg", None, "timeout")
    except Exception:
        return Extraction("svg", None, "unreadable")
    return Extraction("svg", _tidy("".join(pieces)))  # 글이 없는 그림도 다 읽은 그림이다


_LEADING_SPACE = re.compile(rb"[ \t\r\n]*+")


def _svg_after_prolog(raw: bytes, encoding: str) -> bool:
    """앞 4KB 뒤에 뿌리 `<svg` 가 있는가 — XML 선언 · 주석 · DOCTYPE 을 건너뛰고 첫 요소를 본다.
    `<!DOCTYPE svg` 로 시작하면 끝을 찾지 못해도 SVG 다. 앞 4KB 에서 첫 요소를 찾으면 끝까지 풀지
    않는다.

    ★ 0.1.6 6차 재검토 — DOCTYPE(엔티티 선언)을 4KB 넘게 만들면 앞 4KB 에서 `<svg` 를 찾지 못해
      SVG 가 아닌 글로 검사했다. 엔티티로 나눠 쓴 전화번호를 브라우저는 그린다.
    """
    head = raw[:4096].decode(encoding, errors="replace")
    if _SVG_DOCTYPE.search(head) is not None:
        return True
    first = _first_element(head)
    if first is None and len(raw) > 4096:
        first = _first_element(raw[: MAX_DOCUMENT_BYTES + 1].decode(encoding, errors="replace"))
    return first == "svg"


def _first_element(text: str) -> str | None:
    """첫 요소의 이름(소문자) — 없거나 닫히지 않은 주석 · DOCTYPE 이면 None."""
    try:
        for _, tag, _, _, _ in _tokens(text):
            if tag is not None:
                return tag.lower()
    except _Malformed:
        return None
    return None


_SVG_DOCTYPE = re.compile(r"<!DOCTYPE\s++svg(?![\w.:-])", re.I)


# 깨진 바이트 몇 개를 U+FFFD 로 바꿔 읽는다 — 바꾼 글자가 1% 또는 넷 이하이고, 짧은 글에서도 10%
# 이하일 때만 받는다. ★ 넷만 보면 base64 로 푼 `4111111111111111`(12바이트, 그중 넷이 깨짐)이 CP949
# "글" 이 되어 그 자리의 평문(카드 번호)을 검사하지 않았다.
_FEW_REPLACEMENTS = 0.01
_FEW_REPLACEMENTS_MIN = 4
_FEW_REPLACEMENTS_MAX = 0.1
# 해석이 맞는지 먼저 보는 앞부분 — 8MB 이진을 해석마다 끝까지 풀면 몇 초가 든다.
_SAMPLE_BYTES = 65536
_ASCII_BYTES = bytes(range(128))
# 세지 않는 글자 — 줄바꿈 · 탭, 터미널 출력의 ESC(색) · 백스페이스(겹쳐 쓰기), 그리고 늘 인쇄 가능한
# ASCII(먼저 지워 남은 글자만 센다).
# ★ 0.1.6 4차 — 색을 입힌 `grep` · `ls` 출력과 `col -b` 없이 저장한 `man` 페이지는 ESC ·
#   백스페이스가 5% 를 넘어 이진이 되었고, 그 안의 전화번호가 검사 없이(엄격 프로필도 warn) 나갔다.
_LINE_CHARACTERS = str.maketrans("", "", "\r\n\t\x1b\x08" + "".join(map(chr, range(0x20, 0x7F))))
# 위와 같은 바이트 쪽 — 이 밖의 제어 바이트(NUL 은 끝을 채운 것만 빼고)는 인쇄할 수 없는 글자다.
_COUNTED_CONTROLS = bytes([code for code in range(0x20) if code not in b"\t\n\r\x1b\x08"] + [0x7F])
# 글의 ASCII — 탭 · 줄바꿈 · 인쇄 가능한 글자.
_ASCII_TEXT_SET = frozenset(b"\t\n\r" + bytes(range(0x20, 0x7F)))


def _nonprintable(piece: str) -> int:
    """인쇄할 수 없는 글자 수(`_LINE_CHARACTERS` 제외). 다 인쇄 가능한 덩어리는 C 로 한 번에
    넘긴다."""
    piece = piece.translate(_LINE_CHARACTERS)
    count = 0
    for start in range(0, len(piece), 4096):
        chunk = piece[start : start + 4096]
        if not chunk.isprintable():
            count += sum(not character.isprintable() for character in chunk)
    return count


def _readable(text: str, *, repaired: bool = False) -> bool:
    """거의 다(95%) 인쇄 가능한 글자 — 끝을 채운 NUL 은 세지 않는다.

    NUL 과 U+FFFD(읽지 못한 바이트)는 인쇄 가능으로 세지 않는다. `repaired` 면 개수를 이미 따진
    U+FFFD 를 분모에서도 뺀다 — 짧은 글에 깨진 바이트 셋이면 비율로는 95% 아래다.

    ★ 0.1.6 3차 재검토 — NUL 이 하나라도 있으면 이진으로 봐서, 끝을 NUL 로 채운 로그 · 중간에 NUL
      하나가 든 글 · NUL 로 나눈 경로 목록(`find -print0`)이 검사 없이(기본 allow) 나갔다.
    """
    text = text.rstrip("\x00")
    if not text:
        return False

    def mostly_printable(piece: str) -> bool:
        replaced = piece.count("\ufffd")
        printable = len(piece) - _nonprintable(piece) - replaced
        return printable >= 0.95 * (len(piece) - (replaced if repaired else 0))

    head = text[:65536]
    return mostly_printable(head) and (len(head) == len(text) or mostly_printable(text))


def _utf16_order(data: bytes) -> str | None:
    """BOM 없는 UTF-16 의 바이트 순서 — ASCII(공백 · 숫자 · 문장 부호)가 섞인 글은 한쪽 자리에
    NUL 이 몰리고, 그 짝이 ASCII 다. NUL 이 10% 이상인 쪽 가운데 (ASCII, NUL) 짝이 많은 순서를
    고른다(끝을 채운 NUL 은 뺀다). 이진을 걸러 내는 것은 그 뒤의 엄격한 해석과 `_readable` 이다.

    ★ 0.1.6 3차 재검토 — 다른 쪽 자리의 NUL 을 2% 까지만 받아서, 아래 바이트가 0 인 음절(가 · 대 ·
      저 · 관 …)이 많은 한국어 UTF-16 이 이진으로 분류되어 검사 없이 나갔다. NUL 수만 견주면 그런
      글에서 순서를 거꾸로 고를 수 있다 — 거꾸로 읽은 UTF-16 도 대부분 인쇄 가능한 한자라 걸러지지
      않는다. 그래서 NUL 의 짝이 ASCII 인지를 센다(`가` 의 짝 0xAC 는 ASCII 가 아니다).
    """
    head = data.rstrip(b"\x00")[:_SAMPLE_BYTES]
    even, odd = head[0::2], head[1::2]
    if not even or not odd:
        return None
    little = big = 0
    for first, second in zip(even, odd, strict=False):
        if second == 0 and first in _ASCII_TEXT_SET:
            little += 1
        elif first == 0 and second in _ASCII_TEXT_SET:
            big += 1
    if little > big and odd.count(0) >= 0.1 * len(odd):
        return "utf-16-le"
    if big > little and even.count(0) >= 0.1 * len(even):
        return "utf-16-be"
    return None


def _few_replacements(text: str) -> bool:
    replaced = text.count("\ufffd")
    return replaced <= max(_FEW_REPLACEMENTS_MIN, int(len(text) * _FEW_REPLACEMENTS)) and (
        replaced <= len(text) * _FEW_REPLACEMENTS_MAX
    )


def decode_text(data: bytes) -> tuple[str, str] | None:
    """사람이 읽는 글이면 (글, 다시 인코딩할 코덱). 글이 아니면 None.

    엄격한 해석(UTF-8 · BOM 이 있는 UTF-16 · NUL 무늬로 보이는 BOM 없는 UTF-16 · CP949)을 먼저 보고,
    그다음 깨진 바이트가 조금 섞인 UTF-16 · UTF-8 · CP949, CP1252, 깨진 바이트가 더 섞인 UTF-8
    순이다.

    ★ 0.1.6 재검토 — 엄격한 해석만 받아서, 끝에 붙은 0xFF 하나 · 중간에서 잘린 UTF-8 · CP1252 따옴표
      (윈도 내보내기)가 든 텍스트 첨부가 "글이 아닌 이진" 이 되어 검사 없이(기본 allow) 나갔다.
      프록시와 문서 추출이 따로 갖고 있던 판별을 이 함수 하나로 합쳤다.
    ★ 0.1.6 2차 재검토 — UTF-8 만 너그럽게 읽어서, 끝 글자가 잘린 CP949 · 길이가 홀수인 UTF-16 ·
      짝 없는 서로게이트가 든 UTF-16 · 깨진 바이트 셋이 붙은 짧은 글은 여전히 이진이었다. 이제
      UTF-16 · CP949 도 깨진 바이트 몇 개를 U+FFFD 로 읽고, 짧은 글은 넷까지 받는다. 가려서 다시
      인코딩하면 깨진 바이트는 U+FFFD(CP949 는 `?`)가 된다.
    """
    if not data:
        return None
    attempts: list[tuple[str, str]]
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        # ★ 0.1.6 5차 재검토 — BOM 이면 UTF-16 만 시도해서, UTF-8 글 앞에 BOM 을 붙이면 이진(기본
        #   allow)이었다. UTF-8 로 읽는 상류는 BOM 두 바이트만 깨진 글로 본다.
        attempts = [("utf-16", "strict"), ("utf-16", "few"), ("utf-8", "few")]
    else:
        attempts = [("utf-8", "strict")]
        # BOM 없는 UTF-16 은 NUL 무늬가 있을 때만 — ★ 0.1.6 2차 재검토: NUL 하나만 보고 짝수 길이면
        # 받아서, NUL 이 든 ASCII · 이진(압축 PDF)이 `‱‰扯…` 같은 한자 "글" 로 읽혔다.
        order = _utf16_order(data) if b"\x00" in data else None
        if order is not None:
            attempts += [(order, "strict"), (order, "few")]
        attempts += [
            ("cp949", "strict"),
            ("utf-8", "few"),
            ("cp949", "few"),
            ("cp1252", "strict"),
            ("utf-8", "replace"),
        ]
    # ★ 0.1.6 4차 — 해석마다 전체 글을 세어, 앞 64KB 만 인쇄 가능한 3MB 해석 넷이 든 요청 하나가
    #   8.4초 동안 GIL 을 잡았다. UTF-8 · CP949 · CP1252 는 제어 바이트 하나가 인쇄할 수 없는 글자
    #   하나다 — 바이트에서 5% 를 넘으면 셀 것도 없다. ASCII 면 세 해석이 같은 글이고, 엄격히 풀린
    #   글이 읽을 수 없으면 깨진 바이트를 바꿔 푼 같은 해석도 같은 글이다.
    core = data.rstrip(b"\x00")
    single_byte_ok = len(core) - len(core.translate(None, _COUNTED_CONTROLS)) <= 0.05 * len(core)
    ascii_only = data.isascii()
    unreadable: set[str] = set()
    for encoding, errors in attempts:
        if not encoding.startswith("utf-16"):
            if not single_byte_ok or encoding in unreadable:
                continue
            if ascii_only and (encoding != "utf-8" or errors != "strict"):
                continue
        if encoding == "cp1252" and len(data.translate(None, _ASCII_BYTES)) > 0.1 * len(data):
            # CP1252 는 제어 문자 말고는 거의 모든 바이트를 글자로 읽는다 — 영문에 따옴표 · 악센트가
            # 섞인 글(대부분 ASCII)일 때만 받는다. ★ 받지 않으면 base64 로 푼 `4111111111111111`
            # 같은 짧은 이진이 `ã]u×…` 글이 되어 그 자리의 평문(카드 번호)을 검사하지 않았다.
            continue
        if errors != "strict" and len(data) > _SAMPLE_BYTES:
            sample = data[:_SAMPLE_BYTES].decode(encoding, "replace")
            if (errors == "few" and not _few_replacements(sample)) or not _readable(
                sample, repaired=errors == "few"
            ):
                continue  # 앞부분부터 많이 깨졌다 — 끝까지 풀지 않는다
        try:
            text = data.decode(encoding, "strict" if errors == "strict" else "replace")
        except UnicodeDecodeError:
            continue
        if errors == "few" and not _few_replacements(text):
            continue
        if _readable(text, repaired=errors == "few"):
            return text, encoding
        # 이 해석의 다음 시도(깨진 바이트를 바꿔 풀기)는 같은 글을 더 엄격하게 센다
        unreadable.add(encoding)
    return None


# 글처럼 보이는 바이트(`legacy_text`) — 제어 바이트(탭 · 줄바꿈 · 폼 피드 말고)와 ASCII 글자.
_CONTROL_BYTES = bytes([*range(0x01, 0x08), 0x0B, *range(0x0E, 0x1B), *range(0x1C, 0x20), 0x7F])
_ASCII_TEXT_BYTES = bytes([0x09, 0x0A, 0x0C, 0x0D, *range(0x20, 0x7F)])
_LEGACY_MIN_BYTES = 64


def legacy_text(data: bytes) -> str | None:
    """`decode_text` 가 읽지 못했지만 글처럼 보이는 바이트(Shift_JIS · CP1251 처럼 가림이 모르는
    인코딩의 글)를 Latin-1 로 읽은 보기 — ASCII 부분(전자우편 · 번호 · 키)을 탐지에만 쓴다.

    NUL 을 지우고 64바이트 이상 남아, 제어 바이트가 1% 이하이고 ASCII 글자가 10% 이상일 때만이다 —
    압축 · 그림 · 실행 파일은 제어 바이트가 11% 안팎이다.

    ★ 0.1.6 3차 재검토 — Shift_JIS · CP1251 글은 이진으로 분류되어 그 안의 전자우편 · 카드 번호가
      검사 없이(기본 allow) 나갔다. UTF-8 글 사이사이에 NUL 을 넣은 것도 같았다(UTF-8 로 읽는
      상류는 글을 그대로 본다).
    """
    core = data.replace(b"\x00", b"")
    if len(core) < _LEGACY_MIN_BYTES:
        return None
    controls = len(core) - len(core.translate(None, _CONTROL_BYTES))
    ascii_text = len(core) - len(core.translate(None, _ASCII_TEXT_BYTES))
    if controls > 0.01 * len(core) or ascii_text < 0.1 * len(core):
        return None
    return core.decode("latin-1")


# NUL 없이 이어진 ASCII 글 — 진짜 UTF-16 의 ASCII 글자는 NUL 과 번갈아 나와 이런 덩어리가 없다.
_ASCII_RUN = re.compile(rb"[\t\n\r\x20-\x7e]{8,}+")


def ascii_runs(data: bytes) -> str | None:
    """UTF-16 으로 읽은 바이트 속에 NUL 없이 이어진 ASCII 글(8바이트 이상)이 있으면 그 글 — 탐지에만
    쓴다.

    ★ 0.1.6 3차 재검토 — UTF-8 글 뒤에 UTF-16 처럼 보이는 `a\\0` 쌍을 붙이면 UTF-16 으로 읽혀 앞의
      글이 한자 뭉치가 되었고, UTF-8 로 읽는 상류는 전화번호를 그대로 보았다. 거꾸로 UTF-8 글 속의
      UTF-16 글자(`0\\x001\\x00…`)는 정규화가 NUL 을 지워 그대로 잡힌다.
    """
    return "\n".join(match.group().decode("ascii") for match in _ASCII_RUN.finditer(data)) or None


@cache
def _cp949_swallowers() -> tuple[re.Pattern[str], re.Pattern[str], dict[int, str]]:
    """CP949 로 읽을 때 뒤 바이트가 ASCII 글자인 확장 한글(UHC, 3,606자), 그 글자와 ASCII 가 이어진
    덩어리, 확장 한글 → 삼킨 ASCII 글자."""
    trails: dict[int, str] = {}
    for code in range(0xAC00, 0xD7A4):
        encoded = chr(code).encode("cp949")
        if len(encoded) == 2 and encoded[1] < 0x80:
            trails[code] = chr(encoded[1])
    characters = "".join(map(chr, trails))
    return re.compile(f"[{characters}]"), re.compile(f"[\\t\\n\\r -~{characters}]++"), trails


def swallowed_ascii(text: str) -> str | None:
    """CP949 로 읽은 글에서 확장 한글이 ASCII 글자를 삼킨 자리의 ASCII 줄 — 탐지에만 쓴다.

    앞 바이트를 버리고 삼킨 글자를 되살린다(UTF-8 로 읽는 상류가 보는 ASCII 그대로). 줄을 넘어
    잇는다 — 여러 줄 값(개인키)의 한 줄만 삼켜도 값 전체가 보인다. 그런 자리가 없으면 None.

    ★ 0.1.6 4차 — CP949 는 0x81 ~ 0xC6 바이트 뒤의 ASCII 글자를 한 글자(확장 한글)로 읽는다. 키 앞에
      `0xB0` 하나를 붙이면 가림은 `컎k-proj-…` 를 보아 OpenAI 키를 놓쳤고(기본 정책에서 block →
      allow), UTF-8 로 읽는 상류는 `�sk-proj-…` 로 키를 그대로 보았다. 0.1.5 에도 있었다.
    """
    swallowers, segment, trails = _cp949_swallowers()
    if swallowers.search(text) is None:
        return None
    pieces = [
        match.group().translate(trails)
        for match in segment.finditer(text)
        if swallowers.search(match.group()) is not None
    ]
    return "\n".join(pieces) or None


_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_PNG_CHUNK_TYPE = re.compile(rb"[A-Za-z]{4}")


_MEDIA_STEPS = 65536


class _MediaScan:
    """한 바이트열에서 여러 그림 후보가 함께 쓰는 기억 — 실패로 끝난 자리(바이트마다 하나)와
    압축 데이터를 훑은 양.

    ★ 0.1.6 7차 — 실패한 자리를 정수 집합에 담아 2MB 첨부 하나가 100MB 를 더 썼고, 같은 JPEG
      압축 데이터로 뛰어드는 후보마다 그 데이터를 한 바이트씩 다시 훑어 1MB 가 10초였다. 이제
      훑을 바이트와 따라갈 청크 · 세그먼트 수를 후보들이 함께 쓴다 — 다 쓰면 그 뒤 후보는 그림으로
      보지 않는다(그 바이트를 글로 읽는다).
    """

    __slots__ = ("failed", "bytes_left", "steps_left")

    def __init__(self, size: int) -> None:
        self.failed = bytearray(size + 1)
        self.bytes_left = 2 * size + (1 << 20)  # 채움 바이트 · 압축 데이터를 훑을 양
        self.steps_left = _MEDIA_STEPS  # 청크 · 세그먼트를 따라갈 횟수(후보들이 함께 쓴다)

    def skip(self, pattern: re.Pattern[bytes], data: bytes, position: int) -> int | None:
        """`pattern` 이 처음 맞는 자리 — 훑을 양을 다 쓰면 `None`(실패)이다."""
        limit = min(len(data), position + max(self.bytes_left, 0))
        found = pattern.search(data, position, limit)
        self.bytes_left -= (found.start() if found is not None else limit) - position
        return found.start() if found is not None else None

    def step(self) -> bool:
        self.steps_left -= 1
        return self.steps_left >= 0

    def mark(self, positions: list[int]) -> None:
        for position in positions:
            self.failed[position] = 1


def _png_end(data: bytes, start: int = 0, scan: _MediaScan | None = None) -> int | None:
    """`start` 에서 시작하는 PNG 의 끝(IEND 뒤). 청크 길이 · 종류 · CRC 가 다 맞을 때만이다.

    `scan` 은 실패로 끝난 청크 자리를 기억한다 — 다른 후보가 같은 자리에 닿으면 바로 실패다(6차).
    """
    if data[start : start + 8] != _PNG_SIGNATURE:
        return None
    position = start + 8
    first = True
    visited: list[int] = []
    while position + 12 <= len(data):
        if scan is not None and ((not first and scan.failed[position]) or not scan.step()):
            break
        visited.append(position)
        length = int.from_bytes(data[position : position + 4], "big")
        kind = data[position + 4 : position + 8]
        end = position + 12 + length
        if length > 0x7FFFFFFF or end > len(data) or not _PNG_CHUNK_TYPE.fullmatch(kind):
            break
        checksum = int.from_bytes(data[end - 4 : end], "big")
        if (first and kind != b"IHDR") or zlib.crc32(data[position + 4 : end - 4]) != checksum:
            break
        if kind == b"IEND":
            return end
        position, first = end, False
    if scan is not None:
        scan.mark(visited[1:])
    return None


_JPEG_STANDALONE = frozenset([0x01, *range(0xD0, 0xD8)])
_JPEG_SEGMENTS = 65536


_JPEG_FILL_END = re.compile(rb"[^\xff]")
# 압축 데이터 뒤의 표지 — 0xFF 다음이 채운 0 · 재시작 표지 · 채움 바이트가 아닌 자리.
_JPEG_ENTROPY_END = re.compile(rb"\xff(?=[^\x00\xd0-\xd7\xff])")


def _jpeg_end(data: bytes, start: int = 0, scan: _MediaScan | None = None) -> int | None:
    """`start` 에서 시작하는 JPEG 의 끝(EOI 뒤). 세그먼트 표지 · 길이와 압축 데이터의 표지가 다 맞을
    때만이다. `scan` 은 `_png_end` 와 같고, 후보들이 함께 쓰는 훑을 양도 센다(`_MediaScan`).

    ★ 0.1.6 6차 — 채움 바이트(0xFF)를 파이썬 반복으로 한 바이트씩 건너뛰고 후보마다 같은 세그먼트
      사슬을 다시 따라가, `(FF D8 FF + FF…) × 64`(6MB) 하나가 3.8초였다(4차 0.11초).
    """
    if data[start : start + 3] != b"\xff\xd8\xff":
        return None
    position = start + 2
    visited: list[int] = []
    end: int | None = None
    for _ in range(_JPEG_SEGMENTS):
        if position >= len(data) or data[position] != 0xFF:
            break
        if scan is not None and (scan.failed[position] or not scan.step()):
            break
        visited.append(position)
        if scan is not None:
            fill = scan.skip(_JPEG_FILL_END, data, position)  # 채움 바이트 뒤
        else:
            found = _JPEG_FILL_END.search(data, position)
            fill = found.start() if found is not None else None
        if fill is None:
            break
        position = fill
        marker = data[position]
        position += 1
        if marker == 0xD9:
            end = position
            break
        if marker in _JPEG_STANDALONE:
            continue
        if marker == 0x00 or position + 2 > len(data):
            break
        length = int.from_bytes(data[position : position + 2], "big")
        position += length
        if length < 2 or position > len(data):
            break
        if marker == 0xDA:  # 압축 데이터 — 채운 0 · 재시작 표지가 아닌 다음 표지까지
            if scan is not None:
                stop = scan.skip(_JPEG_ENTROPY_END, data, position)
            else:
                found = _JPEG_ENTROPY_END.search(data, position)
                stop = found.start() if found is not None else None
            if stop is None:
                break
            position = stop
    if end is None and scan is not None:
        scan.mark(visited)
    return end


def _zip_span(data: bytes) -> tuple[int, int] | None:
    """zip 의 범위(첫 로컬 헤더부터 끝 레코드 · 주석까지). 항목 하나라도 맞아야 zip 이다."""
    record = data.rfind(b"PK\x05\x06", max(0, len(data) - 65558))
    if record < 0 or record + 22 > len(data):
        return None
    spans = _zip_members(data)
    if not spans:
        return None
    comment = int.from_bytes(data[record + 20 : record + 22], "little")
    return min(start for start, _ in spans), min(len(data), record + 22 + comment)


_MEDIA_START = re.compile(re.escape(_PNG_SIGNATURE) + b"|\xff\xd8\xff")
_MEDIA_CANDIDATES = 64


def _media_spans(data: bytes) -> list[tuple[int, int]]:
    """구조가 맞는 그림(PNG · JPEG, 이어 붙인 것 포함) · zip 의 바이트 범위 — 글로 읽지 않는다.

    ★ 0.1.6 5차 재검토 — 맨 앞의 그림만 알아봐서, 글 뒤에 PNG · JPEG 를 붙이면 통째로 이진(기본
      allow)이 되어 앞의 글을 검사하지 않았다. 어디서 시작하든 본다(서명 64곳까지).
    """
    spans: list[tuple[int, int]] = []
    position = 0
    scan: _MediaScan | None = None
    for count, match in enumerate(_MEDIA_START.finditer(data)):
        if count >= _MEDIA_CANDIDATES:
            break
        start = match.start()
        if start < position:
            continue
        if scan is None:
            scan = _MediaScan(len(data))
        end = (
            _png_end(data, start, scan)
            if match.group() == _PNG_SIGNATURE
            else _jpeg_end(data, start, scan)
        )
        if end is not None:
            spans.append((start, end))
            position = end
    if not spans:
        archive = _zip_span(data)
        if archive is not None:
            spans.append(archive)
    return spans


# 그림 · zip 안에서 메타데이터 · 압축 항목이 아닌 바이트 — 글로 읽히면 탐지에만 쓰는 보기로 본다.
# ★ 0.1.6 5차 재검토 — 구조만 맞으면 범위 안을 읽지 않아, `FF D8 FF DA 20 20` + 글 + `FF D9`
#   처럼 8바이트로 감싼 글(UTF-8 글에는 0xFF 가 없어 글 전체가 JPEG 압축 데이터가 된다) · PNG
#   IHDR 에 넣은 글 · zip 항목 사이와 주석에 둔 글을 검사하지 않았다(3차본은 막았다). UTF-8 로
#   읽는 쪽은 글을 그대로 본다. 알아보는 메타데이터(XMP · EXIF · ICC · JFIF · Photoshop · Adobe)와
#   zip 항목은 여전히 보지 않는다 — JPEG 주석(COM) · 다른 APPn · PNG 글 청크(tEXt · zTXt · XMP 가
#   아닌 iTXt)는 본다.
_PNG_METADATA = frozenset({b"eXIf", b"iCCP"})
_PNG_XMP = b"XML:com.adobe.xmp\x00"
_JPEG_METADATA = (
    (0xE0, (b"JFIF\x00", b"JFXX\x00")),
    (
        0xE1,
        (
            b"Exif\x00",
            b"http://ns.adobe.com/xap/1.0/\x00",
            b"http://ns.adobe.com/xmp/extension/\x00",
        ),
    ),
    (0xE2, (b"ICC_PROFILE\x00", b"MPF\x00", b"FPXR\x00")),
    (0xED, (b"Photoshop 3.0\x00",)),
    (0xEE, (b"Adobe",)),
)


def _jpeg_metadata(marker: int, payload: bytes) -> bool:
    return any(marker == known and payload.startswith(heads) for known, heads in _JPEG_METADATA)


def _media_body(data: bytes, begin: int, end: int) -> bytes:
    """`_media_spans` 의 범위 하나에서 메타데이터 · zip 항목 · 중앙 디렉터리를 뺀 바이트."""
    parts: list[bytes] = []
    if data.startswith(_PNG_SIGNATURE, begin):
        position = begin + 8
        while position + 12 <= end:
            length = int.from_bytes(data[position : position + 4], "big")
            kind, payload = (
                data[position + 4 : position + 8],
                data[position + 8 : position + 8 + length],
            )
            if kind not in _PNG_METADATA and not (kind == b"iTXt" and payload.startswith(_PNG_XMP)):
                parts.append(payload)
            position += 12 + length
        return b"\n".join(parts)
    if data.startswith(b"\xff\xd8\xff", begin):
        position = begin + 2
        while position < end:
            fill = _JPEG_FILL_END.search(data, position, end)
            if fill is None:
                break
            position = fill.start()
            marker = data[position]
            position += 1
            if marker == 0xD9 or marker in _JPEG_STANDALONE:
                continue
            length = int.from_bytes(data[position : position + 2], "big")
            payload = data[position + 2 : position + length]
            position += length
            if not _jpeg_metadata(marker, payload):
                parts.append(payload)
            if marker == 0xDA:  # 압축 데이터 — `_jpeg_end` 와 같이 다음 표지까지
                found = _JPEG_ENTROPY_END.search(data, position, end)
                stop = found.start() if found is not None else end
                parts.append(data[position:stop])
                position = stop
        return b"\n".join(parts)
    # zip — 항목 사이 · 앞의 틈과 끝 레코드의 주석
    record = data.rfind(b"PK\x05\x06", max(0, len(data) - 65558))
    if record < 0:
        return b""
    directory = record - int.from_bytes(data[record + 12 : record + 16], "little")
    position = begin
    for start, stop in sorted(_zip_members(data)):
        if start > position:
            parts.append(data[position : min(start, max(directory, position))])
        position = max(position, stop)
    if directory > position:
        parts.append(data[position:directory])
    parts.append(data[record + 22 : end])
    return b"\n".join(part for part in parts if part)


# UTF-16 으로 읽은 글에서 한 바이트 밀린 ASCII — `(NUL, ASCII)` 짝이 U+XX00 글자가 된다.
_SHIFTED_ASCII = [0x09, 0x0A, 0x0D, *range(0x20, 0x7F)]
_SHIFTED_RUN = re.compile("[" + "".join(chr(code << 8) for code in _SHIFTED_ASCII) + "]{8,}+")
_UNSHIFT = {code << 8: code for code in _SHIFTED_ASCII}


def shifted_ascii(text: str) -> str | None:
    """UTF-16 으로 읽은 글 속 한 바이트 밀린 ASCII 덩어리(8글자 이상) — 탐지에만 쓴다.

    ★ 0.1.6 4차 — UTF-16 글 끝에 바이트 하나를 끼우고 이어 쓴 UTF-16 은 가림에게 `灰濿湥…` 같은
      한자로 읽혀, NUL 을 버리고 읽는 상류가 보는 전화 · 키를 놓쳤다.
    """
    return "\n".join(m.group().translate(_UNSHIFT) for m in _SHIFTED_RUN.finditer(text)) or None


def text_views(data: bytes) -> tuple[tuple[str, str] | None, list[str]]:
    """(`decode_text` 의 해석, 탐지에만 쓸 다른 보기).

    UTF-16 으로 읽었으면 NUL 없는 ASCII 덩어리(`ascii_runs`)와 한 바이트 밀린
    ASCII(`shifted_ascii`)를, CP949 로 읽었으면 확장 한글이 삼킨 ASCII 줄(`swallowed_ascii`)을,
    읽지 못했으면 글처럼 보이는 바이트의 Latin-1 보기(`legacy_text`)를, PDF 문법이 든 글이면
    이스케이프 문자열을 푼 보기를 더한다. 그 밖의 이진의 ASCII 덩어리는 보지 않는다 — 사진의 EXIF
    같은 메타데이터로 막지 않는다. 구조가 맞는 PNG · JPEG · zip 은 글로 읽지 않고, 그 앞뒤에 붙은
    바이트만 본다.

    ★ 0.1.6 4차 — 읽지 못한 이진도 NUL 이 한쪽 자리에 몰리면(빅엔디언 필드가 많은 글꼴 · 실행 파일 ·
      에셋 카탈로그) ASCII 덩어리를 검사해, 앱 · 시스템 파일 1,395개 중 12개(0.9%)가 저작권 줄의
      전자우편 · 버전 번호(IP 모양) 때문에 막히거나(11개) 경고를 받았다(1개). UTF-16 처럼 보이는데
      읽지 못하는 글은 `legacy_text` 가 본다. XMP 가 1.2MB 인 PNG 는 깨진 바이트가 0.01% 라 UTF-8
      글로 읽혔고(가리면 그림이 깨진다), XMP 가 큰 JPEG · 압축 없이 담은 zip(Firefox 확장 `.xpi`)도
      글로 읽혀 가려지며 깨지거나 막혔다(0.1.5 는 NUL 로 이진이라 그대로 보냈다).
    """
    spans = _media_spans(data)
    if not spans:
        return _reading_views(data)
    views: list[str] = []
    edges = [0, *(edge for span in spans for edge in span), len(data)]
    pieces = [data[begin:end] for begin, end in zip(edges[0::2], edges[1::2], strict=True)]
    pieces += [_media_body(data, begin, end) for begin, end in spans]
    for piece in pieces:
        if piece.strip(b"\x00 \t\r\n"):
            decoded, more = _reading_views(piece)
            views.extend([decoded[0], *more] if decoded is not None else more)
    return None, views


def utf8_pieces(data: bytes) -> str | None:
    """다른 인코딩으로 읽은 글을 UTF-8 로 읽었을 때 깨진 바이트가 조금뿐이면, ASCII 가 아닌 글자가
    든 조각(깨진 바이트 · 줄바꿈으로 나눈 것) — 탐지에만 쓴다. ASCII 만인 조각은 두 해석이 같다.

    ★ 0.1.6 5차 재검토 — UTF-8 글 앞에 CP949 `가`(B0 A1) 하나나 UTF-16 BOM 을 붙이면 가림은 CP949 ·
      UTF-16 으로 읽어, 전각 숫자로 적은 전화번호를 보지 못했다. UTF-8 로 읽는 상류는 그대로 본다.
    """
    if len(data) > _SAMPLE_BYTES and not _few_replacements(
        data[:_SAMPLE_BYTES].decode("utf-8", "replace")
    ):
        return None
    text = data.decode("utf-8", "replace")
    if not _few_replacements(text) or not _readable(text, repaired=True):
        return None
    pieces = [piece for piece in _UTF8_BREAKS.split(text) if not piece.isascii()]
    return "\n".join(pieces) or None


_UTF8_BREAKS = re.compile("[\ufffd\r\n]++")


def shifted_reading(data: bytes) -> str | None:
    """읽지 못한 바이트가 UTF-16 처럼 보이면(`_utf16_order`), 한 바이트 밀린 ASCII 를 되살린 그 해석
    — 되살린 뒤 읽을 수 있는 글일 때만이다. 탐지에만 쓴다.

    ★ 0.1.6 5차 재검토 — 4차의 `shifted_ascii` 는 UTF-16 으로 읽힌 글에만 붙어서, 밀린 부분이 여러
      줄이면(밀린 숫자 · 공백 · 줄바꿈은 인쇄할 수 없는 U+3000 · U+2000 · U+0A00) 해석 전체가 읽을
      수 없는 글이 되어 이진(기본 allow)이었다. NUL 을 버리고 읽는 상류는 값을 그대로 본다.
    """
    if b"\x00" not in data or _utf16_order(data) is None:
        return None
    # 밀린 부분이 길면 NUL 무늬는 그쪽 순서를 고른다 — 앞의 글은 다른 순서다. 둘 다 본다.
    for order in ("utf-16-le", "utf-16-be"):
        head = data[:_SAMPLE_BYTES].decode(order, "replace")
        if not _SHIFTED_RUN.search(head) and len(data) <= _SAMPLE_BYTES:
            continue
        head = _SHIFTED_RUN.sub(_unshift, head)
        if not (_few_replacements(head) and _readable(head, repaired=True)):
            continue
        plain = data.decode(order, "replace")
        text = _SHIFTED_RUN.sub(_unshift, plain)
        if text != plain and _few_replacements(text) and _readable(text, repaired=True):
            return text
    return None


def _unshift(match: re.Match[str]) -> str:
    return match.group().translate(_UNSHIFT)


def _reading_views(data: bytes) -> tuple[tuple[str, str] | None, list[str]]:
    decoded = decode_text(data)
    if decoded is None:
        views = [legacy_text(data), shifted_reading(data)]
    elif decoded[1].startswith("utf-16"):
        views = [ascii_runs(data), shifted_ascii(decoded[0])]
    elif decoded[1] == "cp949":
        views = [swallowed_ascii(decoded[0])]
    else:
        views = []
    if decoded is not None and decoded[1] != "utf-8":
        views.append(utf8_pieces(data))
    if decoded is not None and (b"obj" in data or b"%PDF-" in data) and _pdf_signs(data):
        views.append(escaped_pdf_strings(data))
    return decoded, [view for view in views if view is not None]


def _plain_text(data: bytes) -> str | None:
    """사람이 읽는 글이면 앞뒤 공백을 걷은 그 글(`text_views` 의 보기를 이어 붙인다)."""
    if not data.strip():
        return None
    decoded, views = text_views(data)
    text = "\n".join([decoded[0], *views] if decoded is not None else views)
    return text.strip("\ufeff \t\r\n\x00") or None


# ── 오피스 · 한글 · ODF ──────────────────────────────────────────────────────


def _zip_kind(names: dict[str, str], archive: zipfile.ZipFile) -> str | None:
    """zip 이 문서인가. 이름은 대소문자를 가리지 않는다(`Word/Document.xml`)."""
    # 주 파트가 있으면 `[Content_Types].xml` 을 빼고 보내도 문서로 읽는다.
    for kind, marker in (
        ("docx", "word/document.xml"),
        ("pptx", "ppt/presentation.xml"),
        ("xlsx", "xl/workbook.xml"),
    ):
        if marker in names:
            return kind
    if "[content_types].xml" in names:
        for kind, folder in (("docx", "word/"), ("pptx", "ppt/"), ("xlsx", "xl/")):
            if any(name.startswith(folder) for name in names):
                return kind
        return "office"  # 주 파트를 `_rels` 로 옮긴 문서도 문서다 — 모든 XML 을 읽는다
    if "mimetype" in names:
        try:
            # 앞만 읽는다 — 통째로 읽으면 압축 폭탄 하나가 상한 밖에서 수 GB 를 푼다(재검토).
            with archive.open(names["mimetype"]) as stream:
                mimetype = stream.read(100).decode("ascii", errors="replace")
        except Exception:
            return None
        if "hwp" in mimetype:
            return "hwpx"
        if "opendocument" in mimetype:
            return "odf"
    if any(name.startswith("contents/section") for name in names):
        return "hwpx"
    return None


def _zip_document(raw: bytes, budget: _Budget) -> Extraction | None:
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw))
    except Exception:  # BadZipFile · 지원하지 않는 압축 · 깨진 중앙 디렉터리
        # 파트 이름이 문서의 것이면 깨진 문서다 — 이진으로 보내지 않는다.
        if budget.depth == 0 and not _DOCUMENT_ZIP_NAMES.search(raw):
            return None
        return Extraction("document", None, "unreadable")
    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_MEMBERS:
            return Extraction("document", None, "too_large")
        names = {info.filename.lower(): info.filename for info in infos}
        kind = _zip_kind(names, archive)
        if kind is None:
            return None  # 문서가 아닌 zip — 첨부로 건너뛴다
        try:
            # ★ 재검토 — 이름이 `.xml` 인 파트만 읽어서, 관계(`_rels`)로 가리킨 `word/body.bin` ·
            #   `word/settings.xml` 의 본문을 놓쳤다. 이름이 아니라 내용(XML 인가)으로 고른다.
            members = [info for info in infos if not info.is_dir()]
            embedded = [
                info for info in members if _EMBEDDED_DOCUMENT.search(info.filename.lower())
            ]
            parts, texts = [], []
            for info in members:
                if info in embedded:
                    continue
                if _is_xml(archive, info, budget.shared):
                    parts.append(info)
                elif _MAIN_PART.match(info.filename):
                    raise _Malformed  # 본문 파트가 XML 로 읽히지 않는다 — 다 읽었다고 할 수 없다
                elif _TEXT_PART.search(info.filename):
                    texts.append(info)
            budget.shared.spend(sum(info.file_size for info in parts + texts + embedded))
            # 엑셀 공유 문자열을 먼저 읽는다 — 셀은 번호로만 가리킨다.
            shared: list[str] = []
            for info in parts:
                if info.filename.lower().endswith("sharedstrings.xml"):
                    shared = _xml_text(_read(archive, info), budget, collect_items=True)
            # 셀이 가리키지 않는 공유 문자열에도 값을 숨길 수 있다 — 전부 검사한다. 셀은 아래에서
            # 행 순서대로 한 번 더 나온다(행 문맥).
            pieces: list[str] = [item for text in shared for item in (text, "\n")]
            spreadsheet = kind in ("xlsx", "office")
            ordered = sorted(parts, key=lambda item: _natural_key(item.filename))
            if spreadsheet:  # 서식 파트를 먼저 읽는다 — 셀을 그 자리에서 그린다
                ordered.sort(key=lambda item: not _style_part(archive, item))
            chars = budget.chars
            for attempt in range(2):
                formats = _CellFormats(budget.shared.deadline) if spreadsheet else None
                body: list[str] = []
                styles: list[zipfile.ZipInfo] = []
                for info in ordered:
                    if info.filename.lower().endswith("sharedstrings.xml"):
                        continue
                    lowered = info.filename.lower()
                    every_text = (
                        kind == "odf" or "docprops/" in lowered or bool(_TEXT_PART.search(lowered))
                    )
                    begun = len(formats.parts) if formats is not None else 0
                    body.extend(
                        _xml_text(_read(archive, info), budget, shared, every_text, formats=formats)
                    )
                    body.append("\n")
                    if formats is not None and len(formats.parts) > begun:
                        styles.append(info)
                if formats is None or not formats.late:
                    break
                if attempt:
                    raise _Malformed  # 서식 파트를 앞에 두어도 셀 뒤에 나온다
                # 셀 뒤에 서식 파트가 나왔다 — 서식 파트를 앞에 두고 다시 읽는다
                ordered = styles + [info for info in ordered if info not in styles]
                budget.chars = chars
            pieces.extend(body)
            for shown in formats.literals() if formats is not None else ():
                budget.chars -= len(shown) + 1
                if budget.chars < 0:
                    raise _TooLarge
                pieces.extend((shown, "\n"))
            for info in texts:  # 글 파트(altChunk `.txt` 등)
                text = _plain_text(_read(archive, info))
                if text:
                    budget.chars -= len(text)
                    if budget.chars < 0:
                        raise _TooLarge
                    pieces.extend((text, "\n"))
            for info in embedded:
                if budget.depth + 1 >= MAX_NESTING:
                    return Extraction(kind, None, "too_large")
                inner = _zip_document(
                    _read(archive, info), _Budget(budget.chars, budget.depth + 1, budget.shared)
                )
                if inner is not None:
                    if inner.text is None:
                        if inner.reason == "no_text":
                            continue  # ★ 재검토: 빈 내장 문서 하나로 바깥 문서의 글을 버렸다
                        return Extraction(kind, None, inner.reason)
                    budget.chars -= len(inner.text)
                    if budget.chars < 0:
                        raise _TooLarge
                    pieces.extend((inner.text, "\n"))
        except _TooLarge:
            return Extraction(kind, None, "too_large")
        except _Timeout:
            return Extraction(kind, None, "timeout")
        except Exception:
            # 깨진 멤버(CRC) · 암호 · 지원하지 않는 압축 · 닫히지 않은 주석 — 일부만 읽은 문서는
            # 믿지 않는다
            return Extraction(kind, None, "unreadable")
    text = _tidy("".join(pieces))
    return Extraction(kind, text) if text else Extraction(kind, None, "no_text")


# ── 엑셀 셀 서식 ─────────────────────────────────────────────────────────────
# 서식 문자열의 조각 — 따옴표 글 · `\` 글자 · `_` 자리(공백) · `*` 채움 · `[…]` 색 · 조건 · 자리표
# (`0` `#` `?`) · 그 밖의 글자.
_FORMAT_PIECE = re.compile(r'"([^"]*+)"?|\\(.)|_(.)|\*(.)|\[([^\]]*+)\]?|([0#?])|(.)', re.S)
_FORMAT_REJECT = frozenset("yYmMdDhHsSeE%/")  # 날짜 · 시각 · 지수 · 백분율 · 분수 — 그리지 않는다
# 서식 길이 — 엑셀이 받는 길이(255자)보다 긴 서식도 그리되, 4,096자를 넘으면 문서를 읽지 못한
# 것이다. 긴 서식은 작은 캐시에 두고, 셀을 그릴 때마다 시간 제한을 본다.
# ★ 0.1.6 5차 재검토 — 3,000자 서식 × 셀 10만 개가 서식을 셀마다 다시 풀어 문서 시간 제한을 다 썼다.
# ★ 0.1.6 6차 재검토 — 그래서 255자보다 긴 서식을 그리지 않자, 300자 서식(엑셀 · 리브레오피스는
#   그린다)으로 앞의 0 을 되살린 휴대폰 번호를 놓쳤다. 4,096개를 담는 캐시는 긴 서식으로 수 GB 를
#   쥘 수 있었다.
_MAX_FORMAT_CODE = 4096
_SHORT_FORMAT_CODE = 255
_MAX_STYLE_PARTS = 4
# 서식 파트 하나의 `<cellXfs>` 목록 수 · 번호 하나의 서식 수 — 마크업 호환(`mc:Choice` ·
# `mc:Fallback`)으로 둘이 될 수 있다.
_MAX_STYLE_LISTS = 4
_MAX_CODES_PER_ID = 4
# 조건부 서식(`<dxfs>`)의 서식 수 — 어느 셀에 걸리는지 보지 않고 모든 셀을 그린다.
_MAX_CONDITIONAL_CODES = 16
# 셀을 그리는 데 쓸 서식 글자의 합 — 넘으면 문서를 읽지 못한 것이다(★ 7차: 3,900자 서식을 셀마다
# 64번 그려 3KB 엑셀 하나가 문서 시간 20초를 다 썼다).
_MAX_RENDER_WORK = 4_000_000
# 엑셀이 쓰는 구역 수 — 양수 · 음수 · 0 · 글.
_MAX_SECTIONS = 4
# 서식 파트에서 투명하게 보는 마크업 호환 요소.
_COMPATIBLE = "alternatecontent"
_MARKUP_COMPATIBILITY = frozenset({_COMPATIBLE, "choice", "fallback"})
_Section = tuple[tuple[int, str], ...]


def _format_sections(code: str) -> tuple[_Section, ...]:
    """서식을 `;` 로 나눈 구역 — 구역마다 (조각 종류, 글자) 목록."""
    if len(code) <= _SHORT_FORMAT_CODE:
        return _short_format_sections(code)
    return _long_format_sections(code)


@lru_cache(maxsize=1024)
def _short_format_sections(code: str) -> tuple[_Section, ...]:
    return _split_format(code)


@lru_cache(maxsize=8)
def _long_format_sections(code: str) -> tuple[_Section, ...]:
    return _split_format(code)


def _split_format(code: str) -> tuple[_Section, ...]:
    sections: list[list[tuple[int, str]]] = [[]]
    for match in _FORMAT_PIECE.finditer(code):
        kind = match.lastindex or 7
        text = match.group(kind) or ""
        if kind == 7 and text == ";":
            sections.append([])
            continue
        sections[-1].append((kind, text))
    return tuple(tuple(section) for section in sections)


def _text_section(section: _Section) -> bool:
    return (7, "@") in section


def _format_literal(code: str) -> str:
    """서식이 늘 보여 주는 글자(따옴표 글 · 역슬래시 글자 · 통화 기호 · 숫자) — 구역 · 자리표 사이는
    공백으로 나눈다."""
    pieces: list[str] = []
    for section in _format_sections(code):
        for kind, text in section:
            if kind in (1, 2, 5) or (kind == 7 and text.isdigit()):
                pieces.append(_literal(kind, text) or "")
            else:
                pieces.append(" ")
        pieces.append(" ")
    return re.sub(r"\s{2,}", " ", "".join(pieces)).strip()


def _literal(kind: int, text: str) -> str | None:
    """자리표가 아닌 조각이 보여 주는 글 — 채움 · 색 · 조건은 빈 글, 자리표면 None."""
    if kind in (1, 2):
        return text
    if kind == 3:
        return " "
    if kind == 4:
        return ""
    if kind == 5:  # `[$₩-412]` 같은 통화 기호만 보인다
        return text[1:].split("-", 1)[0] if text.startswith("$") else ""
    if kind == 6:
        return None
    return text


def _format_numbers(number: str, code: str) -> list[str]:
    """숫자 셀을 서식의 숫자 구역마다 그린 글 — 조건(`[<0]`)은 보지 않는다(어느 구역이 쓰일지
    값만으로 정하지 않는다).

    ★ 0.1.6 5차 재검토 — 값의 부호로 구역 하나만 골라, 첫 구역의 조건이 맞지 않아 엑셀이 둘째 구역
      (`[<0]"-";0##-####-####`)으로 그린 전화번호를 놓쳤다.
    """
    try:
        value = float(number)
    except ValueError:
        return []
    if value != value or value in (float("inf"), float("-inf")):
        return []
    sections = [
        section for section in _format_sections(code)[:_MAX_SECTIONS] if not _text_section(section)
    ]
    shown: list[str] = []
    for section in sections:
        sign = "-" if value < 0 and len(sections) == 1 else ""
        text = _format_section(abs(value), number, section)
        if text is not None:
            shown.append(sign + text)
    return shown


def _format_section(value: float, number: str, section: _Section) -> str | None:
    """양수 `value` 를 구역 하나로 그린다 — 자리표 · 소수점 · 천 단위 쉼표 · 글자만. 날짜 · 지수
    같은 구역이면 None(그리지 않는다). `General` 은 값 그대로다."""
    lowered = "".join(text for kind, text in section if kind == 7).lower()
    if "general" in lowered:
        joined = "".join(
            text if kind == 7 else (_literal(kind, text) or "") for kind, text in section
        )
        return re.sub("general", lambda _: _general(number), joined, count=1, flags=re.I)
    if any(kind == 7 and text in _FORMAT_REJECT for kind, text in section):
        return None
    point = next((i for i, (kind, text) in enumerate(section) if (kind, text) == (7, ".")), None)
    places = [
        i for i, (kind, _) in enumerate(section) if kind == 6 and (point is None or i < point)
    ]
    fraction = [
        i for i, (kind, _) in enumerate(section) if kind == 6 and point is not None and i > point
    ]
    grouping = scale = 0
    for i, (kind, text) in enumerate(section):
        if (kind, text) != (7, ","):
            continue
        if places and places[0] < i < places[-1]:
            grouping = 1
        elif places and i > places[-1] and (point is None or i < point):
            scale += 1
    value /= 1000**scale
    rendered = f"{value:.{len(fraction)}f}"
    whole, _, decimals = rendered.partition(".")
    if whole == "0" and places and all(section[i][1] != "0" for i in places):
        whole = ""
    out = [
        "" if (kind, text) == (7, ",") else (_literal(kind, text) or "") for kind, text in section
    ]
    if grouping and places:
        # 앞자리 `0` 자리표만큼 0 을 채우고 세 자리마다 쉼표 — 사이의 글자는 엑셀도 버린다
        digits = whole.rjust(sum(1 for i in places if section[i][1] == "0"), "0")
        head = len(digits) % 3 or 3
        groups = [digits[:head]] + [digits[i : i + 3] for i in range(head, len(digits), 3)]
        grouped = ",".join(groups)
        for i in range(places[0], places[-1] + 1):
            out[i] = ""
        out[places[0]] = grouped
    else:
        left = len(whole)
        for i in reversed(places):
            if left > 0:
                out[i] = whole[left - 1]
                left -= 1
            else:
                out[i] = {"0": "0", "?": " "}.get(section[i][1], "")
        if left > 0:
            if places:
                out[places[0]] = whole[:left] + out[places[0]]
            elif point is not None:
                out[point] = whole[:left] + out[point]
    for position, i in enumerate(fraction):
        digit = decimals[position] if position < len(decimals) else "0"
        out[i] = digit
    # 소수의 끝자리 `#` 0 은 보이지 않는다
    for i in reversed(fraction):
        if section[i][1] == "#" and out[i] == "0":
            out[i] = ""
        else:
            break
    return "".join(out)


def _general(number: str) -> str:
    """`General` 이 보여 주는 수 — 지수 · 앞 0 없이(★ 7차: `<v>1.012345678E9</v>` 를 그대로 끼워,
    `"0"General` 로 그린 휴대폰 번호를 놓쳤다). 열한 자리가 넘는 수는 쓰인 그대로다."""
    try:
        value = Decimal(number.strip()).copy_abs()
    except (InvalidOperation, ValueError):
        return number.lstrip("-")
    if not value.is_finite() or value >= Decimal(10) ** 11 or value.adjusted() < -20:
        return number.lstrip("-")
    if value == value.to_integral_value():
        return str(int(value))
    return format(value.normalize(), "f")


def _format_text(text: str, code: str) -> str | None:
    """글 셀을 서식의 글 구역(`@` 가 든 구역)으로 그린다. 글 구역이 없으면 None(글 그대로)."""
    for section in _format_sections(code)[:_MAX_SECTIONS]:
        if _text_section(section):
            return "".join(
                text if (kind, value) == (7, "@") else (_literal(kind, value) or "")
                for kind, value in section
            )
    return None


def _may_reveal(code: str, numeric: bool) -> bool:
    """서식이 그 셀(숫자 · 글)에 값에 없는 글자를 더해 보여 줄 수 있는가.

    숫자 셀은 숫자 구역만 본다 — 글자에 숫자가 있거나, 0 으로 자리를 채운다(`0##-####-####`). 글
    셀은 글 구역만 본다 — 공백 · 채움 말고 글자를 더한다. 천 단위 쉼표 · 소수 · 단위(`#,##0"원"`)만
    바꾸는 흔한 서식은 그리지 않는다 — 큰 장부의 글이 두 배가 되지 않게. 서식의 글자는 따로 한 번
    검사한다(`_format_literal`).

    ★ 0.1.6 5차 재검토 — 글 구역(`@`)이 있으면 숫자 셀도 그려서, 엑셀이 직접 쓰는 회계 서식
      (`_(* #,##0_);…;_(@_)`)이 붙은 장부는 숫자 셀마다 글이 늘어 요청 글자 상한에 막혔다.
    """
    for section in _format_sections(code)[:_MAX_SECTIONS]:
        if _text_section(section) == numeric:
            continue
        if not numeric:
            if any(
                (_literal(kind, text) or "").strip() for kind, text in section if kind != 7
            ) or any(kind == 7 and text not in "@ " for kind, text in section):
                return True
            continue
        literal = "".join(_literal(kind, text) or "" for kind, text in section if kind != 7)
        literal += "".join(text for kind, text in section if kind == 7 and text not in ",.")
        if any(char.isdigit() for char in literal):
            return True
        # 정수 자리표 가운데 마지막이 아닌 `0` — 값에 없는 앞자리 0 을 채운다
        point = next((i for i, item in enumerate(section) if item == (7, ".")), len(section))
        places = [text for kind, text in section[:point] if kind == 6]
        if "0" in places[:-1]:
            return True
    return False


class _CellFormats:
    """엑셀 서식 표 — 서식 파트(`styleSheet`)마다 서식(`<numFmts>` 의 `<numFmt>`), 셀 스타일
    (`<cellXfs>` 의 `<xf>`), 셀 스타일의 바탕(`<cellStyleXfs>`), 조건부 서식(`<dxfs>` 의
    `<numFmt>`).

    서식 파트는 이름이 아니라 뿌리 요소로 찾고(관계 `_rels` 로 가리킨 파트의 이름은 바꿀 수 있다),
    다른 파트보다 먼저 읽는다. 셀이 어느 서식으로 그려질지는 프로그램마다 다르게 읽을 수 있는 것을
    모두 따른다 — 서식 파트마다, `<cellXfs>` 를 목록마다 따로 · 마크업 호환 갈래마다 이어 붙여서,
    서식이 없는 스타일은 바탕 스타일(`xfId`)과 기본 스타일(`<cellStyles>` 의 `builtinId=0`)로,
    번호가 범위 밖이면 첫 스타일로, 번호가 없는 셀은 스타일 0 · 기본 스타일 · 그 셀의 행 스타일
    (없으면 열 스타일)로. 조건부 서식은 모든 셀에 그린다. 확장(`extLst`) 안의 것은 엑셀이 서식으로
    쓰지 않는다.
    서식 목록 안의 마크업 호환(`mc:Choice`)과 이어 붙일 갈래를 정할 수 없는 것은 읽지 못한 문서다.

    ★ 0.1.6 5차 재검토 — 아무 파트의 `<numFmt>` · `<cellXfs>` 나 모아서, 서식 파트보다 앞에 정렬되는
      `customXml/` 의 `<cellXfs>` 가 셀 스타일 번호를 밀거나, 조건부 서식(`<dxfs>`)의 같은 번호
      서식이 셀 서식을 덮어써서 엑셀이 그리는 전화번호를 놓쳤다. `s` 가 없는 셀(스타일 0)과 수식
      글(`<f>`)이 붙은 셀 값도 틀렸다.
    ★ 0.1.6 6차 재검토 — `extLst` 안의 `<numFmts>` 가 같은 번호를 덮어쓰고, `mc:Choice` 와
      `mc:Fallback` 의 `<cellXfs>` 를 이어 붙여 스타일 번호가 밀렸다. 서식 파트 앞에 공백 5천 자나
      `<a` 가 든 주석을 두면 서식 파트로 알아보지 못해 셀을 그리기 전에 서식이 없었다 — 이제 셀
      뒤에 서식 파트가 나오면(`late`) 서식 파트를 앞에 두고 다시 읽는다.
    ★ 0.1.6 7차 — `<cellXfs>` 둘을 따로만 번호 매겨(리브레오피스는 이어 매긴다), 바탕 스타일
      (`cellStyleXfs`)과 조건부 서식의 서식을 보지 않아, 그렇게 건 전화번호 서식을 놓쳤다.
    ★ 0.1.6 8차 — 셀마다 모든 목록을 세 번 이어 붙여, 셀 스타일이 6만 개인 평범한 엑셀이 시간
      초과로 막혔다. 이제 스타일마다 한 번 풀어 둔다.
    """

    def __init__(self, deadline: float = float("inf")) -> None:
        self.parts: list[_StylePart] = []
        self._revealing: dict[tuple[str, bool], bool] = {}
        self.deadline = deadline
        self.work = _MAX_RENDER_WORK
        self.seen_cells = False  # 서식 파트가 아닌 파트에서 값이 있는 셀을 보았다
        self.late = False  # 셀을 본 뒤에 서식 파트가 나왔다

    def begin(self) -> None:
        if len(self.parts) >= _MAX_STYLE_PARTS:
            raise _TooLarge
        if self.seen_cells:
            self.late = True
        self.parts.append(_StylePart())

    def add_code(self, number: int, code: str) -> None:
        if len(code) > _MAX_FORMAT_CODE:
            raise _TooLarge
        codes = self.parts[-1].codes.setdefault(number, [])
        if code not in codes:
            if len(codes) >= _MAX_CODES_PER_ID:
                raise _TooLarge
            codes.append(code)
            self.parts[-1].forget()

    def add_conditional(self, code: str) -> None:
        conditional = self.parts[-1].conditional
        if len(code) > _MAX_FORMAT_CODE:
            raise _TooLarge
        if code not in conditional:
            if len(conditional) >= _MAX_CONDITIONAL_CODES:
                raise _TooLarge
            conditional.append(code)
            self.parts[-1].forget()

    def begin_styles(self, path: _BranchPath = ()) -> None:
        self.parts[-1].begin(self.parts[-1].lists, path)

    def begin_parents(self, path: _BranchPath = ()) -> None:
        self.parts[-1].begin(self.parts[-1].parents, path)

    def add_style(self, number: int | None, parent: int, parents: bool = False) -> None:
        part = self.parts[-1]
        (part.parents if parents else part.lists)[-1].styles.append((number, parent))
        part.forget()

    def add_default(self, parent: int) -> None:
        self.parts[-1].defaults.append(parent)
        self.parts[-1].forget()

    def render(
        self,
        style: int | None,
        text: str,
        numeric: bool,
        inherited: int | None = None,
    ) -> list[str]:
        """셀이 보여 줄 수 있는 글 — `style` 이 없는 셀은 그 행의 스타일(없으면 열의 스타일,
        `inherited`)로도 그린다."""
        shown: list[str] = []
        for part in self.parts:
            for code in part.codes_for(style, inherited):
                shown.extend(
                    item for item in self._rendered(code, text, numeric) if item not in shown
                )
        return shown

    def _rendered(self, code: str, text: str, numeric: bool) -> list[str]:
        revealing = self._revealing.get((code, numeric))
        if revealing is None:
            revealing = self._revealing[code, numeric] = _may_reveal(code, numeric)
        if not revealing:
            return []
        self.work -= len(code)
        if self.work < 0:
            raise _TooLarge
        if len(code) > _SHORT_FORMAT_CODE and time.monotonic() > self.deadline:
            raise _Timeout
        items = _format_numbers(text, code) if numeric else [_format_text(text, code)]
        return [item for item in items if item and item.strip() and item.strip() != text]

    def literals(self) -> list[str]:
        found: dict[str, None] = {}
        for part in self.parts:
            for code in [
                *(code for group in part.codes.values() for code in group),
                *part.conditional,
            ]:
                literal = _format_literal(code)
                if literal:
                    found.setdefault(literal)
        return list(found)


# 마크업 호환 요소를 거쳐 온 길 — 요소마다 (이름, 차례 번호). 빈 길은 갈래 밖이다.
_BranchPath = tuple[tuple[str, int], ...]


@dataclass(slots=True)
class _StyleList:
    """셀 스타일 목록 하나(`<cellXfs>` · `<cellStyleXfs>`) — 스타일마다 (서식 번호, 바탕 번호)."""

    path: _BranchPath = ()
    styles: list[tuple[int | None, int]] = field(default_factory=list)


@dataclass(slots=True)
class _StylePart:
    """서식 파트 하나 — 서식 번호 → 서식들, 셀 스타일 목록들, 바탕 스타일 목록들, 기본 스타일의
    바탕 번호들, 조건부 서식들. 스타일마다 푼 서식은 목록이 바뀔 때까지 기억한다."""

    codes: dict[int, list[str]] = field(default_factory=dict)
    lists: list[_StyleList] = field(default_factory=list)
    parents: list[_StyleList] = field(default_factory=list)
    defaults: list[int] = field(default_factory=list)
    conditional: list[str] = field(default_factory=list)
    _numbered: list[list[tuple[int | None, int]]] | None = None
    _default_numbers: set[int] | None = None
    _resolved: dict[tuple[int | None, int | None], tuple[str, ...]] = field(default_factory=dict)

    def forget(self) -> None:
        self._numbered = self._default_numbers = None
        if self._resolved:
            self._resolved.clear()

    def begin(self, lists: list[_StyleList], path: _BranchPath) -> None:
        if len(lists) >= _MAX_STYLE_LISTS:
            raise _TooLarge
        for other in (*self.lists, *self.parents):  # 한 갈래의 이웃한 마크업 호환 — 짝을 모른다
            shared = 0
            for first, second in zip(path, other.path, strict=False):
                if first != second:
                    break
                shared += 1
            if shared < min(len(path), len(other.path)) and path[shared][0] == _COMPATIBLE:
                raise _Malformed
        lists.append(_StyleList(path))
        self.forget()

    def _orders(self) -> list[list[tuple[int | None, int]]]:
        """셀 스타일 번호를 매기는 꼴들 — 목록마다 따로, 그리고 갈래 하나를 고를 때마다 이어서."""
        if self._numbered is None:
            chosen = [(), *dict.fromkeys(item.path for item in self.lists)]
            joined = [
                [
                    style
                    for item in self.lists
                    if path[: len(item.path)] == item.path
                    for style in item.styles
                ]
                for path in chosen
            ]
            orders = [item.styles for item in self.lists]
            orders.extend(order for order in joined if order not in orders)
            self._numbered = orders
        return self._numbered

    def codes_for(self, style: int | None, inherited: int | None) -> tuple[str, ...]:
        """셀 스타일이 가리킬 수 있는 서식들. `style` 이 None 이면 번호가 없는 셀이고, `inherited`
        는 그 셀의 행에 건 스타일(없으면 열에 건 스타일)이다."""
        key = (style, inherited if style is None else None)
        resolved = self._resolved.get(key)
        if resolved is None:
            numbers = self._numbers(0 if style is None else style)
            if style is None:
                numbers |= self._defaults()
                if inherited is not None:
                    numbers |= self._numbers(inherited)
            codes = [code for number in sorted(numbers) for code in self.codes.get(number, ())]
            resolved = tuple(dict.fromkeys([*codes, *self.conditional]))
            self._resolved[key] = resolved
        return resolved

    def _defaults(self) -> set[int]:
        """기본 스타일(`builtinId=0`, 없으면 첫 바탕 스타일)의 서식 번호."""
        if self._default_numbers is None:
            self._default_numbers = {
                number for parent in self.defaults or [0] for number in self._bases(parent)
            }
        return self._default_numbers

    def _bases(self, parent: int) -> set[int]:
        found = set()
        for item in self.parents:
            base = item.styles[parent] if parent < len(item.styles) else None
            base = base if base is not None else (item.styles[0] if item.styles else None)
            if base is not None and base[0] is not None:
                found.add(base[0])
        return found

    def _numbers(self, style: int) -> set[int]:
        """셀 스타일 번호 `style` 이 가리킬 수 있는 서식 번호들."""
        orders = self._orders()
        entries = [order[style] for order in orders if style < len(order)]
        numbers: set[int] = set()
        if not entries:  # 범위 밖 — 첫 스타일과 기본 스타일
            entries = [order[0] for order in orders if order] or [(None, 0)]
            numbers |= self._defaults()
        for number, parent in entries:
            if number is not None:
                numbers.add(number)
                continue
            # 서식이 없는 스타일은 바탕 스타일의 서식을 쓴다. 이름 없는 바탕은 기본 스타일이다
            # (리브레오피스).
            numbers |= self._bases(parent) | self._defaults() | {0}
        return numbers


# 셀을 그리는 시트 파트의 뿌리 — `customXml` 의 `<col>` · `<row>` 는 시트가 아니다.
_SHEET_ROOTS = frozenset({"worksheet", "macrosheet", "dialogsheet"})
_CELL_COLUMN = re.compile(r"\s*+\$?([A-Za-z]{1,3})\$?[0-9]")
# ODS 셀 하나의 값 속성 — 셀 글을 값마다 견주므로 수를 묶는다(XML 은 같은 이름의 속성을 두 번 두지
# 못하지만, 접두사만 다른 `a:value` · `b:value` 는 둘 수 있다 — 리브레오피스가 쓰는 값은 몇 개다).
_MAX_CELL_VALUES = 16


def _column_number(reference: str) -> int:
    """셀 자리(`AB12`)의 열 번호(1부터) — 자리가 없거나 읽을 수 없으면 0."""
    match = _CELL_COLUMN.match(reference)
    number = 0
    for letter in match.group(1).upper() if match is not None else "":
        number = number * 26 + ord(letter) - 64
    return number


class _ColumnStyles:
    """시트의 열 스타일 — `<col min="2" max="3" style="1">` 은 그 열들의 `s` 없는 셀에 걸린다.

    ★ 0.1.6 9차 재검토 — 8차는 `min` · `max` 를 보지 않고 시트의 모든 열 스타일을 모든 셀에 그려,
      전화번호 서식을 건 열이 하나 있으면 다른 열의 주문번호가 전화번호로 막히고 글이 두 배가 됐다.
      `<col>` 과 셀을 번갈아 두면 그때마다 다시 모아 시간 · 메모리가 제곱으로 늘었다. 셀 뒤의
      `<col>` 과 스타일이 다른 `<col>` 이 겹친 시트는 엑셀이 열지 못하는 시트라 읽지 못한 문서로
      본다.
    ★ 10차 — 9차는 이웃한 범위끼리만 겹침을 보고 마지막으로 시작한 범위만 찾아, 같은 스타일로
      겹친 `<col min=1 max=10>` · `<col min=2 max=2>` 뒤의 E 열 셀을 그리지 않았다(리브레오피스는
      그린다). 같은 스타일의 겹침은 합치고, 다른 스타일은 앞의 어느 범위와 겹쳐도 읽지 못한 문서다.
    """

    __slots__ = ("_ranges", "_starts")

    def __init__(self) -> None:
        self._ranges: list[tuple[int, int, int]] = []
        self._starts: list[int] | None = None  # 셀이 처음 물을 때 만든다

    def add(self, named: dict[str, str]) -> None:
        if not {"min", "max", "style"} <= named.keys():
            return
        first, last, style = (_leading_integer(named[key]) for key in ("min", "max", "style"))
        if not 0 < first <= last:
            return
        if self._starts is not None:
            raise _Malformed
        self._ranges.append((first, last, style))

    def at(self, column: int) -> int | None:
        if self._starts is None:
            merged: list[tuple[int, int, int]] = []
            for first, last, style in sorted(self._ranges):
                if merged and first <= merged[-1][1]:  # 앞에서 합친 범위(끝까지 이어진)와 겹친다
                    if style != merged[-1][2]:
                        raise _Malformed
                    merged[-1] = (merged[-1][0], max(last, merged[-1][1]), style)
                else:
                    merged.append((first, last, style))
            self._ranges = merged
            self._starts = [first for first, _, _ in merged]
        index = bisect.bisect_right(self._starts, column) - 1
        if index < 0 or column > self._ranges[index][1]:
            return None
        return self._ranges[index][2]


# ODS 셀 글에서 숫자를 견줄 때 지우는 글자 — 천 단위 묶음 · 공백 · 통화 기호(유니코드 `Sc`).
_SHOWN_NUMBER_NOISE = re.compile(
    "[,'\\s"
    + re.escape("".join(chr(c) for c in range(0x10000) if unicodedata.category(chr(c)) == "Sc"))
    + "]"
)


def _value_hidden(key: str, value: str, shown: str) -> bool:
    """ODS 셀 속성의 값이 셀 글(`<text:p>`)과 다른가 — 그러면 그 값도 검사한다. 숫자는 셀 글에서
    묶음 쉼표 · 공백 · 통화 기호만 지우고 수로 견준다(`1234.5` 와 `1,234.50` 은 같다). 날짜 · 시각 ·
    참거짓 값은 보지 않는다.

    ★ 0.1.6 5차 재검토 — 셀 글만 읽어서, `office:value="4111111111111111"` 에 16자리 서식을 건 셀
      (리브레오피스는 카드 번호를 그린다)과 `office:string-value` 의 전화번호를 놓쳤다.
    ★ 0.1.6 6차 재검토 — 값이 셀 글 속에 부분 문자열로 들어 있으면 보지 않아, 셀 글을 17자리
      (`9` + 카드 번호) · 전화번호 + `9` 로 쓰면 리브레오피스가 값으로 그리는 번호를 놓쳤다.
    ★ 0.1.6 7차 — 수로 같으면 보지 않아, 셀 글을 `4,111,111,111,111,111` · `4.111111111111111E15`
      처럼 쓰고 값에 소수 0자리 서식을 건 카드 번호(리브레오피스는 값으로 `4111111111111111` 을
      그린다)를 놓쳤다. 정수부가 여덟 자리 이상인 수는 그 숫자가 셀 글에 한 덩어리로 있어야 같다.
    ★ 0.1.6 8차 — 그래서 `₩12,345,678` 로 쓴 금액마다 값을 한 번 더 내어, 평범한 장부의 글이 두 배가
      되어 요청 글자 상한에 막혔다. 세 자리마다 쉼표를 쓴 여덟 ~ 열한 자리 수는 값과 같다고 본다 —
      이 길이의 숫자만으로 걸리는 규칙은 없다(카드 · 주민 번호는 열두 자리부터다).
    """
    if key == "string-value":
        return " ".join(value.split()) != " ".join(shown.split())
    try:
        number = Decimal(value.strip())
        if not number.is_finite():
            return True
        if number.copy_abs() >= _LONG_NUMBER:
            digits = _spreadsheet_number(key, value)
            grouped = _THOUSANDS.fullmatch(shown) if number.adjusted() < 11 else None
            if grouped is not None:  # 소수는 반올림해 보여 준다 — 1 보다 작은 차이는 같은 수다
                written = Decimal(grouped.group(1).replace(",", ""))
                if abs(written - number.copy_abs()) < 1:
                    return False
            # 소수 자리가 붙은 꼴(`4111….000`)은 다른 수로 쓴 것이다
            pattern = rf"(?<![0-9])(?<![0-9][.,]){re.escape(digits)}(?![.,]?[0-9])"
            return re.search(pattern, shown) is None
        written = Decimal(_SHOWN_NUMBER_NOISE.sub("", shown))
        return number != written
    except (InvalidOperation, ValueError):
        return True


# 세 자리마다 쉼표를 쓴 수 — 통화 기호 · 단위(`원`)가 붙은 것까지.
_THOUSANDS = re.compile(r"[^0-9]*([0-9]{1,3}(?:,[0-9]{3})+(?:\.[0-9]+)?)[^0-9.,]*")
# 정수부가 이만큼 긴 수는 셀 글에 숫자가 그대로 있어야 값과 같다고 본다 — 전화 · 카드 · 계좌 번호.
_LONG_NUMBER = Decimal(10) ** 7


_MAX_NUMBER_DIGITS = 40


def _spreadsheet_number(key: str, value: str) -> str:
    """ODS 셀 속성의 수가 서식 없이 보이는 꼴 — 부호 · 지수 · 앞 0 · 뒤 0 없이."""
    if key == "string-value":
        return value
    try:
        number = Decimal(value.strip()).copy_abs()
    except (InvalidOperation, ValueError):
        return value
    # 자릿수가 아주 많은 지수(`1E+1000000`)는 쓰인 그대로 — ★ 8차: 정수로 바꾸는 데 수십 초 동안
    # 다른 스레드까지 멈췄다.
    if not number.is_finite() or abs(number.adjusted()) > _MAX_NUMBER_DIGITS:
        return value
    if number == number.to_integral_value():
        return str(int(number))
    return format(number.normalize(), "f")


def _header_texts(piece: str) -> list[str]:
    """머리글 · 바닥글이 보여 주는 글 — 코드를 지운다. 글꼴 크기(`&12`) 뒤에 숫자가 붙으면 어디까지
    크기인지 알 수 없어 한 자리 · 두 자리 · 세 자리로 끊은 것을 모두 낸다."""
    piece = _HEADER_CODE.sub(" ", piece.replace("&&", "\x00")).replace("\x00", "&")
    if _HEADER_SIZE.search(piece) is None:
        return [piece]
    texts = [_HEADER_SIZE.sub(lambda match: " " + match.group(1), piece)]
    for width in (1, 2, 3):
        texts.append(
            _HEADER_SIZE.sub(lambda match, width=width: " " + match.group(1)[width:], piece)
        )
    return texts


def _tidy(text: str) -> str:
    """줄 끝 · 줄 머리의 공백 · 탭과 빈 줄을 지운다.

    ★ 재검토 — `[ \\t]*\\n` 정규식은 긴 공백 줄에서 제곱 시간이었다(1.6만 칸에 0.36초, 길이가
      두 배면 네 배). 줄 단위로 잘라 선형으로 한다.
    """
    lines = (line.strip(" \t") for line in text.split("\n"))
    return "\n".join(line for line in lines if line).strip()


def _read(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    return archive.read(info)


def _xml_encoding(head: bytes) -> str | None:
    """XML 파트의 인코딩 — BOM, 또는 ASCII 마크업이 만드는 NUL 무늬(BOM 없는 UTF-16).

    이진이면 None.
    """
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    if b"\x00" not in head:
        return _declared_encoding(head) or "utf-8"
    even, odd = head[0::2], head[1::2]
    if even.count(0) > len(even) * 0.4 and odd.count(0) < len(odd) * 0.1:
        return "utf-16-be"
    if odd.count(0) > len(odd) * 0.4 and even.count(0) < len(even) * 0.1:
        return "utf-16-le"
    return None


# XML 선언의 인코딩(`<?xml version="1.0" encoding="ISO-8859-1"?>`).
_XML_DECLARED = re.compile(
    rb"[ \t\r\n]*+<\?xml[^>]*?encoding[ \t\r\n]*=[ \t\r\n]*"
    rb"""["']([A-Za-z][A-Za-z0-9._-]{0,39})["']"""
)


def _declared_encoding(head: bytes) -> str | None:
    """XML 선언이 적은 ASCII 계열 인코딩 — 파이썬이 아는 것만(UTF-16 · 32 는 NUL 무늬로 본다).

    ★ 0.1.6 7차 — 선언을 보지 않고 UTF-8 로 풀어, `ISO-8859-1` 파트의 높은 바이트가 깨진 글자가 되면
      XML 이 아니라고 보고 서식 · 공유 문자열 파트를 통째로 건너뛰었다.
    """
    found = _XML_DECLARED.match(head)
    if found is None:
        return None
    try:
        name = codecs.lookup(found.group(1).decode("ascii")).name
    except LookupError:
        return None
    if name.startswith(("utf-16", "utf-32", "utf_16", "utf_32")):
        return None
    return name


def _is_xml(archive: zipfile.ZipFile, info: zipfile.ZipInfo, shared: _Shared) -> bool:
    """앞부분으로 XML 파트인지 본다 — 그림 · 글꼴 · 내장 OLE 는 읽지 않는다.

    공백으로 시작하는 XML 은 공백을 끝까지 넘겨 본다(★ 재검토: 앞 64바이트만 · 4KB 만 보던 판은
    공백 뒤의 본문을 건너뛰었다). 넘겨 읽은 양은 문서의 압축 해제 상한에 센다. 첫 글자가 우연히
    `<` 인 글꼴 같은 이진은 깨진 글자 · NUL 로 거른다. `<?xml` 로 시작하는데 그렇게 걸러지는 파트는
    읽지 못한 문서다.
    """
    with archive.open(info) as stream:
        head = stream.read(4096)
        shared.spend(len(head))
        encoding = _xml_encoding(head)
        if encoding is None:
            return False
        # 증분 디코더 — 청크 경계에서 UTF-8 글자 · UTF-16 짝이 잘려도 이어 읽는다.
        decoder = codecs.getincrementaldecoder(encoding)(errors="replace")
        text = decoder.decode(head).lstrip("\ufeff \t\r\n")
        while len(text) < 2:
            chunk = stream.read(65536)
            shared.spend(len(chunk))
            text = (text + decoder.decode(chunk, final=not chunk)).lstrip("\ufeff \t\r\n")
            if not chunk:
                break
    if not _XML_START.match(text):
        return False
    sample = text[:1024]
    if "\x00" not in sample and sample.count("\ufffd") <= len(sample) // 10:
        return True
    if text.startswith("<?xml"):
        # XML 이라고 선언한 파트를 풀지 못한다 — 건너뛰면 그 글을 놓친다(★ 7차)
        raise _Malformed
    return False


def _style_part(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bool:
    """엑셀 서식 파트(뿌리 요소가 `styleSheet`)인가 — 앞 4KB 를 본다(주석 · 처리 지시는 건너뛴다).
    알아보지 못하면 셀 뒤에 서식 파트가 나오고, 그때는 서식 파트를 앞에 두고 다시 읽는다."""
    try:
        with archive.open(info) as stream:
            head = stream.read(4096)
        for _, tag, _, _, _ in _tokens(_decode_xml(head)):
            if tag is not None:
                return tag.lower() == "stylesheet"
    except Exception:
        return False
    return False


def _decode_xml(data: bytes) -> str:
    return data.decode(_xml_encoding(data[:4096]) or "utf-8", errors="replace")


def _tokens(xml: str) -> Iterator[tuple[str | None, str | None, str, str | None, str]]:
    """(닫힘 `/`, 태그, 속성, 글자, 글자의 종류 `text` · `cdata` · `dtd`).

    주석 · 처리 지시는 건너뛰고 CDATA 는 글자다. DOCTYPE 의 내부 부분집합은 `dtd` 글자로 내놓는다 —
    엔티티 값(`<!ENTITY n "…">`)에 숨긴 글도 탐지에 닿는다. 닫히지 않은 주석 · CDATA · 처리 지시 ·
    DOCTYPE 는 `_Malformed` 다. 닫는 표시를 한 번씩만 찾으므로 선형이다.

    ★ 재검토 — 정규식 하나로 토큰을 끊던 판은 CDATA · 주석 · 처리 지시 안의 `</w:t>` 를 진짜 닫는
      태그로 읽어 뒤의 글을 버렸다(`<w:t><![CDATA[</w:t>]]>주민번호…</w:t>`). DOCTYPE 를 통째로
      거부하던 판은 SVG 그림 · LibreOffice 매크로가 든 평범한 문서를 막았다.
    """
    position, end = 0, len(xml)
    while position < end:
        start = xml.find("<", position)
        if start < 0:
            yield None, None, "", xml[position:], "text"
            return
        if start > position:
            yield None, None, "", xml[position:start], "text"
        for opener, closer, keep in (
            ("<!--", "-->", False),
            ("<![CDATA[", "]]>", True),
            ("<?", "?>", False),
        ):
            if xml.startswith(opener, start):
                close = xml.find(closer, start + len(opener))
                if close < 0:
                    raise _Malformed
                if keep:
                    yield None, None, "", xml[start + len(opener) : close], "cdata"
                position = close + len(closer)
                break
        else:
            if xml.startswith("<!DOCTYPE", start):
                position, subset = _doctype(xml, start + len("<!DOCTYPE"))
                if subset.strip():
                    yield None, None, "", subset, "dtd"
                continue
            match = _TAG.match(xml, start)
            if match is None:
                position = start + 1  # 짝 없는 `<` — 버린다
            else:
                yield match.group(1), match.group(2), match.group(3), None, "text"
                position = match.end()


def _doctype(xml: str, position: int) -> tuple[int, str]:
    """DOCTYPE 의 끝 위치와 내부 부분집합. 따옴표 · 주석 안의 `>` · `]` 는 건너뛴다."""
    subset_start = -1
    while (mark := _DOCTYPE_MARK.search(xml, position)) is not None:
        found = mark.group()
        if found in "\"'":
            close = xml.find(found, mark.end())
            if close < 0:
                raise _Malformed
            position = close + 1
        elif found in ("<!--", "<?"):
            closer = "-->" if found == "<!--" else "?>"
            close = xml.find(closer, mark.end())
            if close < 0:
                raise _Malformed
            position = close + len(closer)
        elif found == "[" and subset_start < 0:
            subset_start = position = mark.end()
        elif found == "]" and subset_start >= 0:
            close = xml.find(">", mark.end())
            if close < 0:
                raise _Malformed
            return close + 1, xml[subset_start : mark.start()]
        elif found == ">" and subset_start < 0:
            return mark.end(), ""
        else:
            position = mark.end()
    raise _Malformed


def _attributes(text: str) -> dict[str, str]:
    """여는 태그의 속성 — 이름 → 푼 값. 같은 이름이면 앞의 것이다."""
    found: dict[str, str] = {}
    for name, double, single in _ATTRIBUTE.findall(text):
        found.setdefault(name, html.unescape(double or single))
    return found


def _leading_integer(value: str) -> int:
    """리브레오피스가 읽는 정수 속성 — 앞 공백 · `+` · 앞의 0 은 버리고, 숫자가 없으면 0 이다.
    열 자리가 넘으면 범위 밖의 번호다."""
    match = _LEADING_INTEGER.match(value)
    if match is None:
        return 0
    return 10**9 if match.group(2) else int(match.group(1) or 0)


def _xml_text(
    data: bytes,
    budget: _Budget,
    shared: list[str] | None = None,
    every_text: bool = False,
    collect_items: bool = False,
    formats: _CellFormats | None = None,
) -> list[str]:
    """글자 노드 · 셀 · 문단 구분을 꺼낸다. `collect_items` 면 엑셀 `<si>` 별 문자열 목록.

    내놓는 글은 탭 · 줄바꿈 · 공유 문자열 참조까지 전부 글자 상한에 센다 — ★ 재검토: 셀이 가리키는
    공유 문자열과 `<v>` 값을 세지 않아 888바이트 엑셀이 상한 1만 자에 500만 자를 냈다.
    `formats` 가 있으면 엑셀 서식을 모으고, 서식이 붙은 셀을 엑셀처럼 그린 글도 낸다.
    """
    xml = _decode_xml(data)
    out: list[str] = []
    items: list[str] = []
    inside_text = 0
    inside_header = 0
    root: str | None = None
    styles_part = in_cell_styles = in_style_parents = in_number_formats = False
    in_conditional = 0  # 서식 파트의 `<dxfs>` 안
    branch: list[tuple[str, int]] = []  # 서식 파트에서 지금 든 마크업 호환 요소들
    branches = 0  # 지금까지 연 마크업 호환 요소의 수
    in_cell_style_names = False  # 서식 파트의 `<cellStyles>` 안
    columns = _ColumnStyles()  # 이 시트의 열 스타일(`<col min max style>`)
    row_style: int | None = None  # 지금 행의 스타일(`<row s customFormat>`)
    row_or_column = False  # 행 스타일과 열 스타일로 다 그린다(`customFormat` 이 앱마다 다르다)
    column = 0  # 지금 셀의 열(1부터)
    cell_depth = 0  # 셀(`<c>`) 안 — 셀 안의 셀 요소는 무시한다(★ 7차: 바깥 셀의 값을 버렸다)
    spreadsheet_depth = 0  # ODS 셀 안
    style_depth = 0  # 서식 파트 안의 요소 깊이 — 마크업 호환 요소는 세지 않는다
    cell_type = ""
    cell_style: int | None = None  # 번호가 없으면 None
    in_cell = False  # 글을 그릴 셀 안
    # 셀 값의 자리 — `<v>` · `<is>` 가 낸 글(수식 `<f>` 의 글은 값이 아니다)
    value_spans: list[tuple[int, int]] = []
    value_start = 0
    in_value = False
    value: list[str] = []
    # ODS 셀 — 속성의 값(`office:value` · `office:string-value`)과 셀 글이 시작한 자리
    spreadsheet_values: list[tuple[str, str]] = []
    spreadsheet_start = 0

    def emit(piece: str) -> None:
        out.append(piece)
        budget.chars -= len(piece)
        if budget.chars < 0:
            raise _TooLarge

    entities: dict[str, str] = {}
    known: re.Pattern[str] | None = None
    doctype = False

    def expand(chars: str) -> str:
        # DOCTYPE 의 엔티티를 푼다 — ★ 재검토: `&a;&b;` 로 나눠 쓴 주민번호를 놓쳤다. 값은 미리
        # 끝까지 풀어 두었다(`_resolved_entities`). ★ 5차 재검토: 모르는 참조(`&zz;`) 마다 파이썬
        # 콜백을 불러, 그런 참조 수십만 개가 든 글 노드를 단계마다 다시 훑었다 — 이제 한 번이다.
        if "&" not in chars:
            return chars
        grown = 0

        def substitute(match: re.Match[str]) -> str:
            nonlocal grown
            value = entities.get(match.group(1))
            if value is None:
                return match.group()
            grown += len(value)
            if grown > budget.chars:
                raise _TooLarge
            return value

        return known.sub(substitute, chars)

    def separate(mark: str) -> None:
        # 구분자는 이어 쓰지 않는다 — ★ 재검토: 서식만 있는 빈 셀 10만 개의 탭이 상한을 넘겨
        # 평범한 엑셀이 막혔다. 줄바꿈이 탭보다 세다.
        if not out:
            return
        if out[-1] in ("\t", "\n", " "):
            if mark == "\n":
                out[-1] = "\n"
            return
        emit(mark)

    for index, (closing, tag, attributes, chars, kind) in enumerate(_tokens(xml)):
        if index % 4096 == 0 and time.monotonic() > budget.shared.deadline:
            raise _Timeout
        if chars is not None:
            if kind == "text" and known is not None:
                chars = expand(chars)
            piece = chars if kind != "text" else html.unescape(chars)
            if kind == "dtd":
                # XML 문서의 DOCTYPE 은 하나다 — ★ 0.1.6 6차 재검토: DOCTYPE 마다 다시 풀었다
                if doctype:
                    raise _Malformed
                doctype = True
                declared = _dtd_entities(piece)
                if declared:
                    entities = _resolved_entities(declared, budget)
                    known = _entity_pattern(entities)
                emit(f"\n{piece}\n")
            elif inside_header and piece.strip():
                for text in _header_texts(piece):
                    emit(f"\n{text}\n")
            elif inside_text or every_text:
                if piece.strip():
                    emit(piece)
                else:  # 들여쓰기 같은 공백 덩어리는 구분자 하나다
                    separate("\n" if "\n" in piece else " ")
            elif in_value:
                value.append(piece)  # 엔티티로 쓴 숫자(`&#57;`)도 값이다(재검토)
            continue
        name = (tag or "").lower()
        self_closing = attributes.rstrip().endswith("/")
        if root is None and tag is not None and not closing:
            root = name
            if formats is not None and name == "stylesheet":
                styles_part = True
                formats.begin()
        level = -1  # 서식 파트에서 이 요소의 깊이(뿌리 0)
        if styles_part and tag is not None:
            if name in _MARKUP_COMPATIBILITY:
                # 서식 목록 안의 마크업 호환은 어느 쪽을 쓸지에 따라 번호가 밀린다 — 읽지 않는다
                if in_cell_styles or in_style_parents or in_number_formats or in_cell_style_names:
                    raise _Malformed
                if closing:
                    if branch and branch[-1][0] == name:
                        branch.pop()
                elif not self_closing:
                    branches += 1
                    branch.append((name, branches))
            elif closing:
                style_depth -= 1
                level = style_depth
            else:
                level = style_depth
                style_depth += 0 if self_closing else 1
        if attributes and not closing:
            for first, second in _ATTRIBUTE_TEXT.findall(attributes):
                text = html.unescape(first or second)
                if text.strip():
                    emit(f"\n{text}\n")
            if name in _NAMED_TAGS:  # 시트 이름 — 엑셀 · 리브레오피스가 탭에 보여 준다
                for first, second in _NAME_ATTRIBUTE.findall(attributes):
                    text = html.unescape(first or second)
                    if text.strip():
                        emit(f"\n{text}\n")
            elif name == "sym":  # 워드 기호 글자 — 기호 글꼴의 F0xx 는 xx 자리의 글자다
                named = _attributes(attributes)
                char = next((named[key] for key in named if key.split(":")[-1] == "char"), "")
                code = int(char, 16) if _SYMBOL_CHAR.fullmatch(char) else -1
                code = code - 0xF000 if 0xF000 <= code <= 0xF0FF else code
                if 0 < code <= 0x10FFFF and not 0xD800 <= code <= 0xDFFF:
                    emit(chr(code))
            elif formats is not None and name == "numfmt" and in_number_formats and level == 2:
                named = _attributes(attributes)
                number_id, code = named.get("numFmtId"), named.get("formatCode")
                if number_id is not None and code is not None:
                    formats.add_code(_leading_integer(number_id), code)
            elif formats is not None and name == "numfmt" and in_conditional:
                code = _attributes(attributes).get("formatCode")
                if code is not None:
                    formats.add_conditional(code)
            elif formats is not None and name == "cellstyle" and in_cell_style_names:
                named = _attributes(attributes)
                if _leading_integer(named.get("builtinId", "-")) == 0 and "builtinId" in named:
                    formats.add_default(_leading_integer(named.get("xfId", "0")))
            elif formats is not None and name == "col" and root in _SHEET_ROOTS:
                columns.add(_attributes(attributes))
            elif (
                formats is not None
                and name == "xf"
                and level == 2
                and (in_cell_styles or in_style_parents)
            ):
                named = _attributes(attributes)
                number_id = named.get("numFmtId")
                formats.add_style(
                    None if number_id is None else _leading_integer(number_id),
                    _leading_integer(named.get("xfId", "0")),
                    parents=in_style_parents,
                )
            elif name in _SPREADSHEET_CELLS and spreadsheet_depth:
                pass  # 셀 안의 셀 요소 — 바깥 셀의 값을 지우지 않는다
            elif name in _SPREADSHEET_CELLS:
                spreadsheet_values = list(
                    dict.fromkeys(
                        (key, html.unescape(double or single))
                        for key, double, single in _SPREADSHEET_VALUE.findall(attributes)
                    )
                )
                if len(spreadsheet_values) > _MAX_CELL_VALUES:
                    raise _Malformed
                spreadsheet_start = len(out)
                if self_closing:
                    for _, text in spreadsheet_values:
                        if text.strip():
                            emit(f" {text} ")
                    spreadsheet_values = []
        if formats is not None and name == "row" and not closing and root in _SHEET_ROOTS:
            column = 0
            named = _attributes(attributes)
            # 엑셀(xsd:boolean)과 리브레오피스가 같게 읽는 값(`1` · `true` · `0` · `false`)만
            # 한쪽 스타일로 그리고, 다른 값은 행 · 열 스타일로 다 그린다. ★ 10차: 9차는 소문자로
            # 바꿔 읽어 리브레오피스가 열 스타일로 그린 전화번호(`True`)를 행 스타일로만 그렸다.
            # ★ 11차: 10차는 앞뒤 공백을 지우고 `-1` 을 거짓 · int32 를 넘는 수를 참으로 읽어,
            # 리브레오피스와 반대였다(` true` 는 거짓, `-1` 은 참, `4294967297` 은 거짓).
            custom = named.get("customFormat", "0")
            row_style = (
                _leading_integer(named["s"])
                if custom not in ("0", "false") and "s" in named
                else None
            )
            row_or_column = custom not in ("1", "true")
        if formats is not None and name == "cellxfs" and not self_closing and level == 1:
            in_cell_styles = not closing
            if not closing:
                formats.begin_styles(tuple(branch))
        if formats is not None and name == "cellstylexfs" and not self_closing and level == 1:
            in_style_parents = not closing
            if not closing:
                formats.begin_parents(tuple(branch))
        if styles_part and name == "cellstyles" and not self_closing and level == 1:
            in_cell_style_names = not closing
        if styles_part and name == "dxfs" and not self_closing and level == 1:
            in_conditional = 0 if closing else 1
        if name == "numfmts" and not self_closing and level == 1:
            in_number_formats = not closing
        if name in _SPREADSHEET_CELLS and not self_closing:
            spreadsheet_depth = max(spreadsheet_depth + (-1 if closing else 1), 0)
        if closing and name in _SPREADSHEET_CELLS and not spreadsheet_depth and spreadsheet_values:
            shown = "".join(out[spreadsheet_start:])
            for key, text in spreadsheet_values:
                if text.strip() and _value_hidden(key, text, shown):
                    emit(f" {_spreadsheet_number(key, text)} ")
            spreadsheet_values = []
        if name in _HEADER_TAGS and not self_closing:
            inside_header = max(inside_header + (-1 if closing else 1), 0)
        if name in _TEXT_TAGS and not self_closing:
            inside_text += -1 if closing else 1
            inside_text = max(inside_text, 0)
            if closing and name == "f":
                separate("\n")  # ★ 재검토: 수식 글이 셀 값에 붙어 `C1900101-…` 가 됐다
        elif name == "c" and cell_depth and not (closing and cell_depth == 1):
            # 셀 안의 셀 요소는 무시한다(★ 7차: 안쪽 셀이 바깥 셀의 스타일 · 값을 지웠다)
            if not self_closing:
                cell_depth += -1 if closing else 1
        elif name == "c" and not closing:
            cell_depth = 0 if self_closing else 1
            named = _attributes(attributes)
            cell_type = named.get("t", "").strip()
            # `s` 가 없는 셀은 스타일 0 과 기본 · 열 · 행 스타일이다(★ 5차 재검토: 그리지 않았다)
            style = named.get("s")
            cell_style = None if style is None else _leading_integer(style)
            in_cell = not self_closing
            column = _column_number(named.get("r", "")) or column + 1
            value_spans = []
        elif name == "c":
            cell_depth = 0
            if formats is not None and in_cell and not styles_part:
                text = "".join("".join(out[start:end]) for start, end in value_spans).strip()
                numeric = cell_type in ("", "n")
                if text and (numeric or cell_type in ("s", "str", "inlineStr")):
                    formats.seen_cells = True
                    inherited: tuple[int | None, ...] = (None,)
                    if cell_style is None:  # 행 스타일이 열 스타일보다 앞선다(리브레오피스)
                        if row_style is None:
                            inherited = (columns.at(column),)
                        elif row_or_column:  # 앱마다 다르게 읽는 `customFormat`
                            inherited = (row_style, columns.at(column))
                        else:
                            inherited = (row_style,)
                    drawn = dict.fromkeys(
                        shown
                        for style_number in inherited
                        for shown in formats.render(cell_style, text, numeric, style_number)
                    )
                    for shown in drawn:
                        emit(f" {shown}")
            in_cell = False
        elif name == "is" and not self_closing:
            if closing:
                value_spans.append((value_start, len(out)))
            else:
                value_start = len(out)
        elif name == "v":
            if closing:
                in_value = False
                number = "".join(value).strip()
                start = len(out)
                if cell_type == "s" and shared is not None and number.isdigit():
                    index = int(number)
                    emit(shared[index] if index < len(shared) else "")
                elif number:
                    emit(number)
                value_spans.append((start, len(out)))
                value = []
            elif not self_closing:
                in_value, value = True, []
        if name in _LINE_BREAKS and (self_closing or not closing):
            separate("\n")
        elif closing and name in _LINE_TAGS:
            separate("\n")
            if collect_items and name == "si":
                items.append("".join(out).strip())
                out.clear()
        elif name in _CELL_TAGS and (closing or self_closing):
            separate("\t")
    return items if collect_items else out


# ── PDF ─────────────────────────────────────────────────────────────────────


# PDF 를 읽는 자식 프로세스 — 표준입력으로 바이트를 받아 표준출력으로 `[글, 사유]` JSON 을 낸다.
# ★ 0.1.6 — 부모의 소켓 봉인(`tools/no_external_calls.py`)은 자식 프로세스에 닿지 않는다. 자식은
#   감사 훅으로 소켓 · 다른 프로세스 띄우기 · 공유 라이브러리 직접 열기를 스스로 막는다. 감사 훅은
#   파이썬 코드가 거치는 길만 막는다 — 확장 모듈의 C 코드까지 가두는 샌드박스는 아니다.
# ★ 0.1.6 2차 재검토 — 소켓만 막아서 자식이 `subprocess.run` 으로 다른 프로그램을 띄울 수 있었다.
_PDF_CHILD = (
    "import json, sys\n"
    "_DENIED = ('socket.', 'subprocess.', 'os.system', 'os.exec', 'os.posix_spawn', 'os.spawn',"
    " 'os.fork', 'os.startfile', 'pty.', 'ctypes.dlopen')\n"
    "def _sealed(event, args):\n"
    "    if event.startswith(_DENIED):\n"
    "        raise OSError('garim: the PDF reader may not ' + event)\n"
    "sys.addaudithook(_sealed)\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "from garim.attachments import _read_pdf\n"
    "raw = sys.stdin.buffer.read()\n"
    "try:\n"
    "    result = _read_pdf(raw, int(sys.argv[2]))\n"
    "except Exception:\n"
    "    result = (None, 'unreadable')\n"
    "sys.stdout.write(json.dumps(result))\n"
)


def _pdf(raw: bytes, max_chars: int, *, timeout: float = PDF_TIMEOUT_SECONDS) -> Extraction:
    try:
        import pypdf  # noqa: F401 — 있는지만 본다. 읽기는 자식 프로세스에서 한다.
    except ImportError:
        return Extraction("pdf", None, "needs_docs_extra")
    # ★ pypdf 는 악의적 스트림(모든 쪽이 같은 큰 FlateDecode 를 가리키는 것)에 몇 시간을 쓸 수 있고
    #   스레드로는 멈출 수 없다. 새 파이썬에서 읽고 시간을 넘기면 죽인다. multiprocessing(spawn)은
    #   부모의 메인 스크립트를 다시 import 해서, `if __name__ == "__main__"` 없이 가림을 부르는
    #   스크립트에서 시작조차 못 했다(재검토).
    # ★ 최종 검토 — `python -c` 는 현재 디렉터리를 import 경로 맨 앞에 둔다. 검사하는 디렉터리에
    #   `json.py` 를 심으면 `garim scan .` 이 그 코드를 돌렸다. `-P` 로 그 경로를 뺀다.
    package_root = str(Path(__file__).resolve().parents[1])
    try:
        completed = subprocess.run(  # noqa: S603 — 고정된 인자, 셸 없음
            [sys.executable, "-P", "-c", _PDF_CHILD, package_root, str(max_chars)],
            input=raw,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        text, reason = json.loads(completed.stdout.decode("utf-8"))
    except subprocess.TimeoutExpired:
        return Extraction("pdf", None, "timeout")
    except (OSError, ValueError, UnicodeDecodeError, TypeError):
        return Extraction("pdf", None, "unreadable")
    if text is None:
        return Extraction("pdf", None, reason or "unreadable")
    if not text.strip():
        return Extraction("pdf", None, "no_text")
    return Extraction("pdf", text, reason if reason == "no_text" else None)


def _read_pdf(raw: bytes, max_chars: int, depth: int = 0) -> tuple[str | None, str | None]:
    """쪽의 글 · 주석 · 양식 값, 그리고 뷰어가 쪽 밖에 보여 주는 글(문서 정보 · XMP · 책갈피 ·
    첨부 파일).

    ★ 0.1.6 4차 재검토 — 쪽 · 주석 · 양식만 읽어서, 문서 정보(`/Info` 의 작성자 · 주제)와 책갈피
      제목, PDF 에 첨부한 파일(`/EmbeddedFiles` — CSV 한 장), 링크의 `mailto:` 주소를 poppler 는
      보여 주고 가림은 놓쳤다. README 는 "문서 속성" 을 읽는다고 적었다.
    """
    from pypdf import PdfReader

    start = raw.find(b"%PDF-")  # 머리가 없는 후보는 통째로 읽는다(★ `raw[-1:]` 이었다)
    reader = PdfReader(io.BytesIO(raw[start:] if start >= 0 else raw))
    if reader.is_encrypted and not reader.decrypt(""):
        return None, "encrypted"
    if len(reader.pages) > MAX_PDF_PAGES:  # 쪽 수는 읽기 전에 본다
        return None, "too_large"
    pieces: list[str] = []
    size = 0

    def add(texts: list[str]) -> bool:
        nonlocal size
        for text in texts:
            pieces.append(text)
            size += len(text)
        return size <= max_chars

    forms: dict[int, set[str]] = {}
    for page in reader.pages:
        # 주석 · 위젯이 보여 주는 글, 그린 글 대신 내는 `/ActualText`
        shown = [page.extract_text() or "", *_annotation_texts(page, reader)]
        try:
            actual = _tried(_actual_texts, page, forms)
        except _TooLarge:
            return None, "too_large"
        if not add(shown + actual):
            return None, "too_large"
    try:  # 양식 필드 값(AcroForm) — 깨진 양식 하나로 문서 전체를 버리지 않는다
        fields = reader.get_fields() or {}
    except Exception:
        fields = {}
    for form_field in fields.values():
        value = form_field.get("/V") if hasattr(form_field, "get") else None
        if value:
            pieces.append(str(value))
    # 쪽 · 주석 · 양식에 글이 없으면 문서는 검사하지 못한 것이다 — 문서 정보 · XMP · 책갈피 · 첨부
    # 파일의 글은 검사하되 `no_text` 를 함께 낸다(글 + 사유 = 일부만 검사). ★ 0.1.6 5차 재검토:
    # 그것들을 쪽 글과 같이 세자, 만든 프로그램(`/Producer`)만 있는 그림 PDF 가 "다 검사함" 이
    # 되어 `attachments.uninspected` 를 비껴갔다.
    page_text = any(piece.strip() for piece in pieces)
    readers = (_document_info, _metadata, _outline_titles)
    found: list[str] = []
    for read in readers:
        try:
            found.extend(read(reader))
        except _TooLarge:
            return None, "too_large"
        except Exception:
            continue
    if not add(found):
        return None, "too_large"
    found, reason = _embedded_files(reader, max_chars - size, depth)
    if reason is not None:
        return None, reason
    if not add(found):
        return None, "too_large"
    return "\n".join(pieces), (None if page_text else "no_text")


def _escaped_name(name: bytes) -> bytes:
    """PDF 이름을 찾는 정규식 조각 — 글자마다 `#xx` 이스케이프도 받는다(`/Actual#54ext`)."""
    pieces = []
    for char in name:
        escapes = dict.fromkeys((b"#%02x" % char, b"#%02X" % char))
        pieces.append(b"(?:" + b"|".join((re.escape(bytes([char])), *escapes)) + b")")
    return b"".join(pieces)


# `/ActualText` 이름과, 이름과 값 사이의 공백 · 주석. ★ 0.1.6 6차 재검토: 이름을 `#xx` 로
# 적거나(`/Actual#54ext`) 값 앞에 주석을 두면 poppler 는 읽고 가림은 놓쳤다. ★ 7차: 이름 뒤의
# 공백 · 주석을 정규식 하나로 찾아, 한 줄에 이은 `/ActualText%` 마다 줄 끝까지 다시 훑었다(제곱).
# 이제 이름만 찾고, 건너뛴 자리 뒤에서 다음 이름을 찾는다.
_ACTUAL_TEXT = re.compile(
    rb"/" + _escaped_name(b"ActualText") + rb"(?![^ \t\r\n\f\x00()<>\[\]{}/%])"
)
_PDF_GAP = re.compile(rb"(?>(?:[ \t\r\n\f\x00]|%[^\r\n]*)*)")
# 쪽들이 함께 쓰는 폼 XObject 의 상한 — 넘으면 너무 큰 문서다.
_MAX_FORMS = 10_000


def _actual_texts(page, seen: dict[int, set[str]] | None = None) -> list[str]:  # noqa: ANN001
    """내용 스트림 · 폼 XObject(폼 안의 폼까지) · 표시 내용 속성(`/Properties`)의 `/ActualText` —
    poppler 는 그린 글자 대신 이것을 낸다. `seen` 은 쪽들이 함께 쓰는 객체 번호 → 쓰임들이다
    (쓰임마다 한 번만 읽는다).

    ★ 0.1.6 5차 재검토 — pypdf 는 `/ActualText` 를 내지 않아, 표시 내용(`/Span`)의 ActualText 에
      전화번호를 두고 `xxxx` 를 그린 PDF 에서 poppler 는 전화번호를, 가림은 `xxxx` 만 보았다.
    ★ 0.1.6 6차 재검토 — 쪽 자원의 XObject 앞 64개만(그림도 세어) 보고, 폼 안의 폼과 폼 자원의
      `/Properties` 는 보지 않았다.
    ★ 0.1.6 7차 — 폼의 `/Subtype` 을 간접 참조로 두거나, ActualText 를 주석 겉모습 · 소프트 마스크
      (`/ExtGState` 의 `/SMask /G`)에 두면 보지 않았다. 소프트 마스크에 그린 글은 pypdf 가 쪽 글로
      읽지 않는다(poppler 는 낸다 — 마스크를 건 칠하기가 글자 꼴로 보인다) — 여기서 읽는다.
    ★ 0.1.6 8차 — 번호 하나로 걸러, 한 사전을 `/XObject` 와 `/Properties` 로 함께 쓰거나 폼의
      `/Resources` 로도 쓰면 둘째 쓰임을 보지 않았다. 소프트 마스크는 번호 없는 객체로 받아 거르지
      못해, 자기 자신을 마스크로 거는 1KB PDF 가 시간 제한까지 돌았다. 겉모습 폼은 뷰어가
      `/Subtype` 을 보지 않고 그린다. 끝나지 않는 `/ActualText (` 하나(주석에 적은 것도)가 그 뒤의
      ActualText 를 모두 가렸다. pypdf 가 읽지 못하는 `/Properties` 항목(틀린 16진 글자 —
      poppler 는 0 으로 읽는다)은 원본 바이트에서 읽는다.
    """
    seen = {} if seen is None else seen

    def fresh(role: str, value) -> bool:  # noqa: ANN001 — 이 쓰임으로 처음 보는 객체인가
        reference = value if hasattr(value, "idnum") else getattr(value, "indirect_reference", None)
        number = getattr(reference, "idnum", None)
        return number is None or first(role, number)  # 직접 객체는 고리가 될 수 없다

    def first(role: str, number: int) -> bool:
        roles = seen.setdefault(number, set())
        if role in roles:
            return False
        roles.add(role)
        if len(seen) > _MAX_FORMS:  # 객체 수를 센다 — 쓰임마다 세면 상한이 반으로 준다
            raise _TooLarge
        return True

    try:  # 깨진 내용 스트림 하나로 폼의 글을 버리지 않는다
        streams = [page.get_contents()]
    except Exception:
        streams = []
    texts: list[str] = []
    masks = []  # 소프트 마스크의 폼 — pypdf 가 쪽 글로 읽지 않는다
    pending = [page.get("/Resources")]
    # 주석 겉모습도 폼이다 — 뷰어는 `/Subtype` 을 보지 않고 그린다.
    forms = [("appearance", form) for form in _tried(_appearance_forms, page)]
    while pending or forms:
        for role, value in forms:
            try:
                if not fresh(role, value):
                    continue
                form = _pdf_object(value)
                if role == "form" and _pdf_object(form.get("/Subtype")) != "/Form":
                    continue
                if not hasattr(form, "get_data"):
                    continue
            except _TooLarge:
                raise
            except Exception:
                continue
            if fresh("stream", value):
                streams.append(form)
            if role == "mask":
                masks.append(form)
            pending.append(form.get("/Resources"))
        forms = []
        if not pending:
            continue
        value = pending.pop()
        try:
            if not fresh("resources", value):
                continue
            resources = _pdf_object(value)
            groups = {
                role: resources.get(key)
                for role, key in (
                    ("xobjects", "/XObject"),
                    ("properties", "/Properties"),
                    ("states", "/ExtGState"),
                )
            }
            xobjects, properties, states = (
                list(_pdf_object(group).values())
                if group is not None and fresh(role, group)
                else []
                for role, group in groups.items()
            )
        except _TooLarge:
            raise
        except Exception:
            continue
        forms = [("form", form) for form in xobjects]
        for state in states:  # 소프트 마스크의 폼(`/SMask /G`) — 참조를 그대로 받아 거른다
            forms.extend(("mask", form) for form in _tried(_mask_forms, state))
        for value in properties:
            texts.extend(_property_texts(page.pdf, value, first))
    for stream in streams:
        try:
            data = stream.get_data() if stream is not None else b""
        except Exception:
            continue
        texts.extend(_actual_text_strings(data))
    for mask in masks:
        texts.extend(_tried(_drawn_texts, page, page.pdf, mask))
    return texts


def _mask_forms(state) -> list:  # noqa: ANN001 — pypdf 객체
    """그래픽 상태(`/ExtGState`)의 소프트 마스크 폼(`/SMask /G`)."""
    mask = _pdf_object(_pdf_object(state).get("/SMask"))
    return [mask.get("/G")] if hasattr(mask, "get") and mask.get("/G") is not None else []


def _property_texts(reader, value, first) -> list[str]:  # noqa: ANN001 — pypdf 객체
    """표시 내용 속성(`/Properties` 의 항목)의 `/ActualText`. pypdf 가 읽지 못한 객체(빈 사전 ·
    null 로 준다)면 원본 바이트에서 찾는다 — `first` 는 그 바이트를 한 번만 읽게 한다."""
    try:
        held = _pdf_object(value)
        if hasattr(held, "keys") and held:
            return _pdf_strings(held.get("/ActualText"))
    except _TooLarge:
        raise
    except Exception:  # noqa: S110 — 아래에서 원본 바이트를 본다
        pass
    return _tried(lambda: _actual_text_strings(_raw_object(reader, value, first)))


def _raw_object(reader, value, first) -> bytes:  # noqa: ANN001 — pypdf 객체
    """간접 객체의 원본 바이트 — 객체 스트림에 담겼으면 그 스트림 전체. 찾지 못했거나 이미 읽은
    것이면 빈 바이트."""
    number = value.idnum
    held = getattr(reader, "xref_objStm", {}).get(number)
    if not first("raw", number if held is None else held[0]):
        return b""
    if held is not None:
        return reader.get_object(held[0]).get_data()
    for generation in reader.xref.values():
        if number in generation:
            data = reader.stream.getvalue()
            start = generation[number]
            end = data.find(b"endobj", start)
            return data[start : end if end >= 0 else len(data)]
    return b""


def _actual_text_strings(data: bytes) -> list[str]:
    """바이트에서 `/ActualText` 이름 뒤의 문자열을 모두 — 문자열 · 주석 안의 이름도 본다(더 볼 뿐).
    괄호 짝을 한 번 맞추고 꺼낸 양을 묶어 선형이다."""
    if b"/Actual" not in data and b"#" not in data:
        return []
    texts: list[str] = []
    ends: dict[int, int] | None = None  # 여는 괄호 → 닫는 괄호
    close = -1  # 마지막으로 찾은 `>` — 자리가 늘기만 하므로 다시 찾지 않는다
    budget = 2 * len(data) + 1_000_000
    position = 0
    while (match := _ACTUAL_TEXT.search(data, position)) is not None:
        # 이름 뒤의 공백 · 주석 뒤에서 잇는다 — 주석을 이름마다 줄 끝까지 다시 훑지 않는다
        position = begin = _PDF_GAP.match(data, match.end()).end()
        opener = data[begin : begin + 1]
        if opener == b"(":
            if ends is None:
                ends = _string_ends(data)
            end = ends.get(begin)
            if end is None:
                continue  # 끝나지 않은 문자열 — 뒤의 이름을 계속 본다
            budget -= end - begin
            value = _LITERAL_ESCAPE.sub(_unescape, data[begin + 1 : end]) if budget >= 0 else b""
        elif opener == b"<" and data[begin + 1 : begin + 2] != b"<":
            if close < begin:
                close = data.find(b">", begin)
                if close < 0:
                    close = len(data)
            if close >= len(data):
                continue
            budget -= close - begin
            value = _hex_string(data[begin + 1 : close]) if budget >= 0 else b""
        else:
            continue
        if budget < 0:
            raise _TooLarge
        if value:
            texts.append(_pdf_text_string(value))
    return texts


def _string_ends(data: bytes) -> dict[int, int]:
    """여는 괄호마다 짝이 되는 닫는 괄호의 자리 — 짝이 없는 괄호는 없다. 한 번 훑는다."""
    ends: dict[int, int] = {}
    opened: list[int] = []
    cursor = 0
    while (event := _PAREN_EVENT.search(data, cursor)) is not None:
        place = event.start()
        cursor = event.end()
        character = data[place]
        if character == 0x5C:  # 역슬래시 — 다음 바이트를 건너뛴다
            cursor += 1
        elif character == 0x28:
            opened.append(place)
        elif opened:
            ends[opened.pop()] = place
    return ends


def _hex_string(body: bytes) -> bytes:
    """16진 문자열의 내용 — 공백 · NUL 은 건너뛰고, 16진이 아닌 글자는 0 으로 센다(poppler)."""
    digits = re.sub(rb"[\s\x00]+", b"", body)
    digits = re.sub(rb"[^0-9A-Fa-f]", b"0", digits)
    return bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode("ascii"))


def _appearance_forms(page) -> list:  # noqa: ANN001 — pypdf 객체
    """쪽 주석의 겉모습 스트림(`/AP` 의 `/N` · `/R` · `/D`, 상태별 사전 포함)."""
    forms = []
    for reference in list(_pdf_object(page.get("/Annots")) or ()):
        try:
            annotation = _pdf_object(reference)
            appearance = _pdf_object(annotation.get("/AP"))
            if appearance is None:
                continue
            for state in _APPEARANCE_STATES:
                entry = appearance.get(state)
                resolved = _pdf_object(entry)
                if hasattr(resolved, "get_data"):
                    forms.append(entry)
                elif hasattr(resolved, "keys"):
                    forms.extend(_state_entries(resolved, annotation))
        except Exception:
            continue
    return forms


def _state_entries(states, annotation) -> list:  # noqa: ANN001 — pypdf 객체
    """상태별 겉모습 — 고른 상태(`/AS`)를 먼저, 열여섯까지."""
    try:
        selected = annotation.get("/AS")
    except Exception:
        selected = None
    keys = list(states.keys())
    if selected is not None and selected in states:
        keys = [selected, *(key for key in keys if key != selected)]
    return [states.get(key) for key in keys[:_MAX_APPEARANCES]]


def _pdf_text_string(value: bytes) -> str:
    """PDF 글 문자열 — BOM 이 있으면 UTF-16 · UTF-8, 없으면 PDFDocEncoding(Latin-1 로 가깝게)."""
    if value.startswith((b"\xfe\xff", b"\xff\xfe")):
        return value.decode("utf-16", "replace")
    if value.startswith(b"\xef\xbb\xbf"):
        return value[3:].decode("utf-8", "replace")
    return value.decode("latin-1")


def _tried(read, *args) -> list[str]:  # noqa: ANN001 — pypdf 객체를 읽는 함수
    """깨진 항목 하나로 나머지를 버리지 않는다 — 읽지 못하면 빈 목록. 너무 크면(`_TooLarge`) 그대로
    올린다."""
    try:
        return read(*args)
    except _TooLarge:
        raise
    except Exception:
        return []


def _document_info(reader) -> list[str]:  # noqa: ANN001 — pypdf 객체
    """문서 정보(`/Info` — 제목 · 작성자 · 주제 · 키워드 · 만든 프로그램)."""
    texts: list[str] = []
    info = reader.trailer.get("/Info")
    info = info.get_object() if info is not None else None
    for value in (info or {}).values():
        texts.extend(_tried(_pdf_strings, value))
    return texts


def _metadata(reader) -> list[str]:  # noqa: ANN001 — pypdf 객체
    """XMP 메타데이터의 값(`_xmp_texts`)."""
    metadata = reader.trailer["/Root"].get_object().get("/Metadata")
    metadata = metadata.get_object() if metadata is not None else None
    return _xmp_texts(metadata.get_data()) if hasattr(metadata, "get_data") else []


# XMP 속성(`xmp:CreatorTool="…"`)과 글 노드에 든 base64 덩어리(축소판 그림 `xmpGImg:image`).
_XMP_ATTRIBUTE = re.compile(
    r"""(?<![\w.:-])((?:[\w.-]++:)?[\w.-]++)\s*=\s*(?:"([^"]*)"|'([^']*)')"""
)
_BASE64_BLOCK = re.compile(r"[A-Za-z0-9+/=\r\n]{1024,}+")
# XMP 의 문서 · 인스턴스 ID(`xmp.did:…` · `uuid:…` · `adobe:docid:photoshop:…`, 16진 ID) — 편집
# 이력(`DocumentAncestors`)에 수천 개가 쌓인다. UUID 꼴(8-4-4-4-12)이거나, 글자(A-F)가 하나라도
# 든 16자 이상의 16진이다. ★ 7차: 접두어 뒤를 아무 16진 · `-` 로 받아 `uuid:010-1234-5678` 을
# ID 로 보고 건너뛰었다.
_XMP_ID = re.compile(
    r"(?:(?:xmp\.(?:did|iid)|uuid|adobe:docid:[A-Za-z]++):)?"
    r"(?:[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
    r"|(?=[0-9]*+[A-Fa-f])[0-9A-Fa-f]{16,}+)"
)
# ID 를 담는 이름(지역 이름, 소문자) — ★ 7차: 이름이 `…id` 인 아무 요소(`my:CustomerID`)를 ID 로
# 보았다.
_XMP_ID_NAMES = frozenset({"documentid", "instanceid", "originaldocumentid", "about"})


def _xmp_texts(data: bytes) -> list[str]:
    """XMP 의 값 — 글 노드와 속성 값(이름공간 선언은 뺀다). 마크업 · 축소판 그림
    (`xmp:Thumbnails` 안 `…:image` 의 base64) · 문서 ID 는 뺀다. ID 는 이름이 `…ID` 인 요소 ·
    속성(`xmpMM:DocumentID` · `stEvt:instanceID` · `stRef:documentID`) · `rdf:about` 과
    `photoshop:DocumentAncestors` 안에서만 뺀다.

    ★ 0.1.6 4차 — XMP 를 마크업째 읽자 일러스트레이터 PDF(견본 색 · 편집 이력 · 축소판 5.7만 자)의
      글이 요청 한도를 넘어 읽지 못한 문서로 막혔다. 뷰어의 문서 속성은 값만 보여 준다.
    ★ 0.1.6 5차 재검토 — base64 글자로만 된 1024자 이상의 글은 어디서든 축소판으로 보고 건너뛰어,
      설명(`dc:description`)에 줄을 바꿔 적은 카드 · 휴대폰 번호를 놓쳤다(poppler `pdfinfo -meta`
      는 보여 준다). 이제 그림 요소 안에서만이다. 시스템 PDF(메뉴 그림)는 편집 이력의 ID 4,826개
      (18.7만 자)가 글자 상한을 넘겨 읽지 못한 문서로 막혔다 — ID 는 세지 않는다.
    ★ 0.1.6 6차 재검토 — ID 처럼 보이는 값(16진 글자가 하나 든 16자 이상)은 어디서든 건너뛰어,
      설명에 적은 `4111111111111111a` 같은 값을 보지 않았다. 축소판도 이름이 `image` 인 아무
      요소에서나 건너뛰었다 — 이제 `xmp:Thumbnails` 안에서만이다(시스템 PDF 400개 가운데 132개의
      축소판이 모두 그 안이다).
    """
    xml = _decode_xml(data)
    texts: list[str] = []
    element = ""
    ancestors = 0  # `DocumentAncestors` 안 — 조상 문서 ID 목록
    thumbnails = 0  # `xmp:Thumbnails` 안 — 축소판 그림(`xmpGImg:image`)

    def identifier(name: str, value: str) -> bool:
        named = name.rsplit(":", 1)[-1].lower() in _XMP_ID_NAMES  # `rdf:about="uuid:…"` 도
        return (ancestors > 0 or named) and _XMP_ID.fullmatch(value) is not None

    try:
        for closing, tag, attributes, chars, kind in _tokens(xml):
            if chars is not None:
                piece = (html.unescape(chars) if kind == "text" else chars).strip()
                if not piece or identifier(element, piece):
                    continue
                if thumbnails and element == "image" and _thumbnail(piece):
                    texts.extend(_thumbnail_values(piece))
                    continue
                texts.append(piece)
                continue
            if tag is None:
                continue
            lowered = tag.lower()
            self_closing = attributes.rstrip().endswith("/")
            if lowered == "documentancestors" and not self_closing:
                ancestors = max(ancestors + (-1 if closing else 1), 0)
            elif lowered == "thumbnails" and not self_closing:
                thumbnails = max(thumbnails + (-1 if closing else 1), 0)
            element = "" if closing else lowered
            if attributes and not closing:
                for name, double, single in _XMP_ATTRIBUTE.findall(attributes):
                    value = html.unescape(double or single).strip()
                    if not name.startswith("xmlns") and value and not identifier(name, value):
                        texts.append(value)
    except _Malformed:  # 닫히지 않은 주석 · CDATA — 마크업째 본다
        return [xml]
    return texts


# 축소판의 base64 에 그대로 드러나는 값 — 클라우드 키와 열 자리 이상의 숫자(전화 · 주민 · 카드).
_THUMBNAIL_VALUE = re.compile(r"A[KS]IA[A-Z0-9]{16}|AIza[0-9A-Za-z]{35}|[0-9]{10,}+|[0-9a-f]{32,}+")


def _thumbnail_values(piece: str) -> list[str]:
    """건너뛴 축소판에서 값처럼 보이는 줄(줄을 넘어 이어지면 걸친 줄 모두).

    ★ 0.1.6 8차 — 진짜 축소판의 끝이나 가운데에 한 줄로 끼운 키 · 카드 번호를 축소판과 함께
      건너뛰었다(`pdfinfo -meta` 는 보여 준다). 무작위 base64 에서 이 꼴이 우연히 나올 확률은
      축소판 하나에 0.1% 아래라, 걸린 줄만 검사한다.
    """
    lines = piece.split()
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line))
    found: list[str] = []
    for match in _THUMBNAIL_VALUE.finditer("".join(lines)):
        first = bisect.bisect_right(starts, match.start()) - 1
        last = bisect.bisect_left(starts, match.end()) - 1
        found.append("\n".join(lines[first : last + 1]))
    return list(dict.fromkeys(found))


def _thumbnail(piece: str) -> bool:
    """축소판 그림의 base64 인가 — 줄 길이가 고르고(인코더가 접은 꼴) 풀면 JPEG · PNG 다.

    ★ 0.1.6 7차 — base64 글자로만 된 덩어리면 건너뛰어, 그 안에 한 줄로 끼운 AWS 키를 놓쳤다.
    """
    if _BASE64_BLOCK.fullmatch(piece) is None:
        return False
    lines = piece.split()
    if len({len(line) for line in lines[:-1]}) > 1 or (lines and len(lines[-1]) > len(lines[0])):
        return False
    head = "".join(lines[:2])
    try:
        head = base64.b64decode(head[: len(head) - len(head) % 4])
    except ValueError:
        return False
    return head.startswith((b"\xff\xd8\xff", _PNG_SIGNATURE))


_MAX_OUTLINES = 10_000


def _outline_titles(reader) -> list[str]:  # noqa: ANN001 — pypdf 객체
    """책갈피 제목 — `/First` · `/Next` 를 따라간다. 고리는 한 번만, 수는 상한까지."""
    outlines = reader.trailer["/Root"].get_object().get("/Outlines")
    texts: list[str] = []
    stack = [outlines] if outlines is not None else []
    seen: set[int] = set()
    while stack:
        if len(seen) >= _MAX_OUTLINES:
            raise _TooLarge  # ★ 0.1.6 5차 재검토: 상한 뒤의 책갈피를 말없이 버렸다
        reference = stack.pop()
        key = getattr(reference, "idnum", None)
        if key is not None:
            if key in seen:
                continue
            seen.add(key)
        else:
            seen.add(-len(seen) - 1)
        try:
            node = reference.get_object()
            texts.extend(_pdf_strings(node.get("/Title")))
        except Exception:
            continue
        for link in ("/Next", "/First"):
            target = node.get(link)
            if target is not None:
                stack.append(target)
    return texts


_MAX_EMBEDDED_FILES = 64


def _embedded_files(reader, max_chars: int, depth: int) -> tuple[list[str], str | None]:  # noqa: ANN001
    """PDF 에 첨부한 파일의 이름과 글. 문서(PDF · 오피스)는 읽고, 글로 읽히면 글과 다른 해석의
    보기를 더한다. 그림 같은 이진은 검사하지 않는다(프록시의 이진 첨부와 같다).

    읽지 못한 문서가 들어 있거나, 꺼내지 못한 파일이 있거나, 파일이 상한(64)보다 많으면 그 사유를
    낸다 — 오피스 안의 내장 문서와 같다.

    ★ 0.1.6 5차 재검토 — pypdf 의 `attachments` 는 이름 트리의 한 단(`/Kids`)만 · 파일 사양의 `/F`
      스트림만(`/UF` 는 건너뜀) 보고, 쪽의 첨부 주석(FileAttachment)을 보지 않았다. 64개 뒤의 파일과
      꺼내다 실패한 파일(풀면 75MB 넘는 CSV)은 말없이 건너뛰었다. poppler(`pdfdetach`)는 다 꺼낸다.
    """
    try:
        specs = _file_specs(reader)
    except _TooLarge:
        return [], "too_large"
    except Exception:
        return [], None
    texts: list[str] = []
    seen: set[int] = set()
    for name, spec in specs:
        texts.append(name)
        try:
            spec = spec.get_object()
            texts.extend(_tried(lambda spec=spec: _pdf_strings(spec.get("/Desc"))))
            streams = list(_pdf_object(spec.get("/EF")).values())
        except Exception:
            continue  # 파일 사양이 아니다(이름만 있다)
        for stream in streams:
            key = getattr(stream, "idnum", None)
            if key is not None:
                if key in seen:
                    continue
                seen.add(key)
            try:
                data = stream.get_object().get_data()
            except Exception:
                return [], "unreadable"
            remaining = max_chars - sum(map(len, texts))
            if remaining < 0:
                return texts, None  # 바깥에서 글자 상한으로 막는다
            kind = document_kind(data)
            if kind == "pdf":
                if depth + 1 >= MAX_NESTING:
                    return [], "too_large"
                try:
                    text, reason = _read_pdf(data, remaining, depth + 1)
                except Exception:
                    text, reason = None, "unreadable"
                if text is None:
                    return [], reason or "unreadable"
                texts.append(text)
            elif kind is not None:
                inner = extract_document(data, max_chars=max(remaining, 0) + 1)
                if inner is not None and inner.text is None:
                    if inner.reason != "no_text":
                        return [], inner.reason or "unreadable"
                elif inner is not None:
                    texts.append(inner.text)
            else:
                decoded, views = text_views(data)
                texts.extend(([decoded[0]] if decoded is not None else []) + views)
    return texts, None


_MAX_NAME_NODES = 4096


def _file_specs(reader) -> list[tuple[str, object]]:  # noqa: ANN001 — pypdf 객체
    """(이름, 파일 사양) — 이름 트리 `/EmbeddedFiles`(`/Kids` 를 끝까지) · 쪽의 FileAttachment
    주석. 상한(`_MAX_EMBEDDED_FILES`)을 넘으면 `_TooLarge`.

    깨진 마디 · 주석 하나는 그것만 건너뛴다. ★ 0.1.6 6차 재검토: 이름 트리의 `/Kids` 에 없는 객체
    (`99 0 R`)를 하나 끼우자 예외 하나로 첨부 파일 전부를 말없이 버렸다(poppler 는 나머지를 꺼낸다).
    """
    specs: list[tuple[str, object]] = []
    try:
        root = _pdf_object(reader.trailer["/Root"])
        tree = _pdf_object(_pdf_object(root.get("/Names")).get("/EmbeddedFiles"))
    except Exception:
        tree = None
    stack = [tree] if tree is not None else []
    seen: set[int] = set()
    nodes = 0
    while stack:
        reference = stack.pop()
        key = getattr(reference, "idnum", None)
        if key is not None:
            if key in seen:
                continue
            seen.add(key)
        nodes += 1
        if nodes > _MAX_NAME_NODES:
            raise _TooLarge
        try:
            node = _pdf_object(reference)
        except Exception:
            continue
        # `/Kids` · `/Names` 와 짝마다 따로 — ★ 7차: `/Kids 5`(정수) 나 pypdf 가 읽지 못하는 첫
        # 이름 하나로 같은 마디의 나머지 짝을 다 버렸다.
        stack.extend(_tried(lambda node=node: list(_pdf_object(node.get("/Kids")) or ())))
        pairs = _tried(lambda node=node: list(_pdf_object(node.get("/Names")) or ()))
        for index in range(0, len(pairs) - 1, 2):
            try:
                specs.append((str(_pdf_object(pairs[index])), pairs[index + 1]))
            except Exception:
                specs.append(("", pairs[index + 1]))
    for page in reader.pages:
        try:
            annotations = list(_pdf_object(page.get("/Annots")) or ())
        except Exception:
            continue
        for reference in annotations:
            try:
                annotation = _pdf_object(reference)
                subtype = _pdf_object(annotation.get("/Subtype"))
                if subtype != "/FileAttachment" or "/FS" not in annotation:
                    continue
                spec = annotation["/FS"]
                label = spec.get_object().get("/UF") or spec.get_object().get("/F") or ""
            except Exception:
                continue
            specs.append((str(label), spec))
    if len(specs) > _MAX_EMBEDDED_FILES:
        raise _TooLarge
    return specs


def _pdf_object(value):  # noqa: ANN001, ANN202 — pypdf 객체
    """간접 참조면 가리키는 객체."""
    return value.get_object() if hasattr(value, "get_object") else value


# 주석 · 위젯이 글을 담는 항목 — 내용 · 리치 텍스트 · 제목 · 설명 · 값 · 기본값. 위젯은 부모
# 필드(`/Parent`)에서 물려받는다.
_ANNOTATION_KEYS = ("/Contents", "/RC", "/T", "/TU", "/Subj", "/V", "/DV")
# 단추 · 목록의 글 — 위젯 모양 사전(`/MK`)의 글자와 선택 목록(`/Opt`).
_CAPTION_KEYS = ("/CA", "/RC", "/AC")
_APPEARANCE_STATES = ("/N", "/R", "/D")
_MAX_PARENTS = 8
_MAX_APPEARANCES = 16
# 겉모습 스트림의 문자열 — pypdf 가 글꼴 없이 읽지 못할 때 대신 쓴다(`_literal_strings`).
_STRING_START = re.compile(rb"[(<]")
_PAREN_EVENT = re.compile(rb"[()\\]")
# 16진 문자열의 글자 — 공백에는 NUL 도 든다(★ 7차: poppler 는 NUL 을 건너뛰고 가림은 문자열을
# 버려, 그 뒤의 문자열을 ActualText 로 읽었다).
_HEX_DIGITS = re.compile(rb"[0-9A-Fa-f\s\x00]*+")
_LITERAL_ESCAPE = re.compile(rb"\\(?:([0-7]{1,3})|(\r\n|\r|\n)|(.))", re.S)
_ESCAPED = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}


def _annotation_texts(page, reader) -> list[str]:  # noqa: ANN001 — pypdf 객체
    """쪽의 주석 · 위젯이 보여 주는 글 — 글 항목(`_ANNOTATION_KEYS`) · 단추 글 · 선택 목록 · 링크
    주소 · 겉모습 스트림(`/AP`).

    ★ 0.1.6 3차 재검토 — `/Contents` 만 읽어서, 겉모습 스트림에만 글을 둔 FreeText · Stamp 주석,
      AcroForm 을 지운 PDF 의 채운 위젯, 단추 글(`/MK`) · 목록 선택지(`/Opt`)를 poppler 는 보여
      주고 가림은 놓쳤다.
    ★ 0.1.6 4차 재검토 — 주석 하나를 한 번에 읽다가 실패하면 통째로 건너뛰어, 뷰어가 무시하는 깨진
      항목(`/MK 0` · `/Parent 0`) 하나로 겉모습 스트림의 글을 놓쳤다. 항목마다 따로 읽는다.
    """
    try:
        annotations = page.get("/Annots")
        annotations = annotations.get_object() if annotations is not None else []
        annotations = list(annotations or [])
    except Exception:
        return []
    texts: list[str] = []
    for annotation in annotations:
        try:
            item = annotation.get_object()
            item.get("/Subtype")
        except Exception:
            continue
        texts.extend(_field_texts(item))
        texts.extend(_tried(_caption_texts, item))
        texts.extend(_tried(_action_texts, item))
        texts.extend(_tried(_appearance_texts, page, reader, item))
    return texts


def _field_texts(item) -> list[str]:  # noqa: ANN001 — pypdf 객체
    """주석과 부모 필드(`/Parent`)의 글 항목 · 선택 목록 — 항목마다 따로 읽는다."""
    texts: list[str] = []
    node, depth = item, 0
    while node is not None and depth < _MAX_PARENTS:
        for key in (*_ANNOTATION_KEYS, "/Opt"):
            texts.extend(_entry_strings(node, key))
        try:
            parent = node.get("/Parent")
            node = parent.get_object() if parent is not None else None
            node.get("/T") if node is not None else None
        except Exception:
            node = None
        depth += 1
    return texts


def _entry_strings(node, key: str) -> list[str]:  # noqa: ANN001 — pypdf 객체
    """사전 항목 하나의 문자열 — 깨진 항목이면 빈 목록."""
    try:
        return _pdf_strings(node.get(key))
    except Exception:
        return []


def _caption_texts(item) -> list[str]:  # noqa: ANN001 — pypdf 객체
    caption = item.get("/MK")
    caption = caption.get_object() if caption is not None else {}
    return [text for key in _CAPTION_KEYS for text in _entry_strings(caption, key)]


def _action_texts(item) -> list[str]:  # noqa: ANN001 — pypdf 객체
    """링크 · 동작이 가리키는 주소와 파일 이름(`/A` 의 `/URI` · `/F`) — 뷰어가 마우스를 올리면
    보여 준다."""
    action = item.get("/A")
    action = action.get_object() if action is not None else {}
    texts: list[str] = []
    for key in ("/URI", "/F", "/UF", "/D"):
        value = action.get(key)
        value = value.get_object() if value is not None else None
        if hasattr(value, "keys"):  # 파일 지정 사전
            for inner in ("/F", "/UF", "/Desc"):
                texts.extend(_entry_strings(value, inner))
        else:
            texts.extend(_tried(_pdf_strings, value))
    return texts


def _pdf_strings(value, depth: int = 0) -> list[str]:  # noqa: ANN001 — pypdf 객체
    """PDF 값 안의 문자열(배열은 펼친다, 리치 텍스트 스트림은 푼다)."""
    from pypdf.generic import NameObject

    if value is None or depth > 4:
        return []
    value = value.get_object() if hasattr(value, "get_object") else value
    if isinstance(value, NameObject):  # 체크 상자의 `/Yes` 같은 이름 — 글이 아니다
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, bytes):
        return [value.decode("latin-1")]
    if isinstance(value, list):
        return [text for item in value for text in _pdf_strings(item, depth + 1)]
    if hasattr(value, "get_data"):
        return [value.get_data().decode("utf-8", "replace")]
    return []


def _appearance_texts(page, reader, item) -> list[str]:  # noqa: ANN001 — pypdf 객체
    """겉모습 스트림(`/AP` 의 `/N` · `/R` · `/D`, 상태별 사전 포함)이 그리는 글.

    상태별 사전은 고른 상태(`/AS`)를 먼저 읽는다 — ★ 0.1.6 4차 재검토: 빈 상태 16개 뒤에 둔
    고른 상태가 상한(`_MAX_APPEARANCES`) 밖이라 읽지 않았다.
    """
    appearance = item.get("/AP")
    if appearance is None:
        return []
    appearance = appearance.get_object()
    streams = []
    for state in _APPEARANCE_STATES:
        try:
            entry = appearance.get(state)
            entry = entry.get_object() if entry is not None else None
            if hasattr(entry, "get_data"):
                streams.append(entry)
            elif hasattr(entry, "keys"):
                streams.extend(_state_entries(entry, item))
        except Exception:
            continue
    texts = []
    for stream in streams[:_MAX_APPEARANCES]:
        texts.extend(_tried(_drawn_texts, page, reader, stream))
    return texts


def _drawn_texts(page, reader, stream) -> list[str]:  # noqa: ANN001 — pypdf 객체
    """폼 스트림(겉모습 · 소프트 마스크)이 그리는 글 — pypdf 가 쪽처럼 읽는다(글꼴 · ToUnicode).
    내부 함수라 실패하거나 글이 없으면 문자열만 본다."""
    stream = stream.get_object()
    data = stream.get_data()
    try:
        text = page._extract_text(stream, reader, (0, 90, 180, 270), 200.0, None)
    except Exception:
        text = ""
    if not text.strip():
        text = _literal_strings(data)
    return [text] if text.strip() else []


def _string_tokens(data: bytes, *, escaped_only: bool = False, start: int = 0) -> Iterator[bytes]:
    """PDF 문자열(`( … )` 은 괄호 짝 · 이스케이프를 따라, `< … >` 는 16진)을 푼 바이트 — 한 번
    훑는다. 끝나지 않는 `(` 에서 멈춘다(리더도 끝까지 문자열로 읽는다). `escaped_only` 면
    이스케이프가 든 `( … )` 만 — 나머지는 바이트에 이미 그대로 있다.

    ★ 0.1.6 4차 — 정규식(`\\((?>(?:[^()\\\\]|\\\\.)*)\\)`)은 끝나지 않는 `(\\(\\(…` 에서 `(` 마다
      끝까지 다시 훑어 40KB 에 4.8초였고, 압축한 겉모양 스트림 1.2KB 짜리 PDF 가 자식 프로세스를
      시간 제한(20초)까지 붙잡았다.
    """
    position = start
    while (found := _STRING_START.search(data, position)) is not None:
        begin = found.start()
        if data[begin : begin + 1] == b"<":
            if data[begin + 1 : begin + 2] == b"<":
                position = begin + 2  # 사전
                continue
            digits = _HEX_DIGITS.match(data, begin + 1)
            end = digits.end() if digits is not None else begin + 1
            if data[end : end + 1] == b">" and not escaped_only:
                compact = re.sub(rb"[\s\x00]+", b"", data[begin + 1 : end])
                yield bytes.fromhex((compact + b"0" * (len(compact) % 2)).decode("ascii"))
            position = end + 1
            continue
        depth, escaped, cursor = 0, False, begin
        while (event := _PAREN_EVENT.search(data, cursor)) is not None:
            character = data[event.start()]
            cursor = event.end()
            if character == 0x5C:  # 역슬래시 — 다음 바이트를 건너뛴다
                escaped, cursor = True, cursor + 1
            elif character == 0x28:
                depth += 1
            else:
                depth -= 1
                if depth == 0:
                    break
        else:
            return
        if escaped or not escaped_only:
            yield _LITERAL_ESCAPE.sub(_unescape, data[begin + 1 : cursor - 1])
        position = cursor


def _literal_strings(data: bytes) -> str:
    """내용 스트림의 문자열 연산자 — 이어 붙인 것과 줄로 나눈 것 둘 다(쪼갠 글이 이어 보인다)."""
    pieces = [raw.decode("latin-1") for raw in _string_tokens(data)]
    return "".join(pieces) + "\n" + "\n".join(pieces) if pieces else ""


def escaped_pdf_strings(data: bytes) -> str | None:
    """PDF 문법이 든 글의 이스케이프 문자열(`(\\060\\061\\060…)`)을 푼 보기 — 탐지에만 쓴다.

    ★ 0.1.6 4차 — 머리가 없거나 1KB 뒤에 있는 ASCII PDF 는 텍스트로 검사하는데, 8진 이스케이프로
      적은 전화번호를 `'` 연산자 · 주석을 끼운 `Tj` 로 그리면 텍스트 검사도 PDF
      표지(`_PDF_HIDDEN`)도 놓쳤다. poppler 는 보여 준다.
    """
    pieces = [raw.decode("latin-1") for raw in _string_tokens(data, escaped_only=True)]
    return "".join(pieces) + "\n" + "\n".join(pieces) if pieces else None


def _unescape(match: re.Match[bytes]) -> bytes:
    if match.group(1) is not None:
        return bytes([int(match.group(1), 8) & 0xFF])
    if match.group(2) is not None:
        return b""  # 줄 잇기
    return _ESCAPED.get(match.group(3), match.group(3))


def _natural_key(name: str) -> list[object]:
    """`slide10` 이 `slide2` 뒤에 오게."""
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", name)]
