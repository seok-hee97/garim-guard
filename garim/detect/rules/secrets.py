"""Prompt-oriented secret detection: precise prefixes first, heuristics gated by context."""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter
from collections.abc import Callable

from garim.models import Finding
from garim.normalize.chain import WIDE_GAP

_PREFIX_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}"), "openai_key"),
    (re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"), "anthropic_key"),
    # ghp_ · gho_ · ghu_ · ghs_ · ghr_ — 개인 · OAuth · 앱 토큰이 같은 모양이다.
    (re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})"), "github_token"),
    (re.compile(r"(?:sk|rk)_live_[A-Za-z0-9]{20,}"), "stripe_live_key"),
    # 구형 OpenAI 키(`sk-` + 48자). 다른 `sk-` 접두는 위 줄들이 먼저 받는다.
    (re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9]{40,}(?![A-Za-z0-9_-])"), "openai_legacy_key"),
    (re.compile(r"(?:xox[baprs]-[A-Za-z0-9-]{20,}|xapp-[A-Za-z0-9-]{20,})"), "slack_token"),
    (re.compile(r"AIza[A-Za-z0-9_-]{30,}"), "google_api_key"),
    (re.compile(r"(?:glpat-|hf_)[A-Za-z0-9_-]{20,}"), "developer_token"),
    # ★ §2.4 「국내 서비스 키 앵커」 표가 지목한 것들인데 구현에 없었다. 이 표는
    #   §7.5·§9-3 이 기여로 내세우는 부분이라 비어 있으면 안 된다.
    #   토스페이먼츠 — API 연동(`test_sk_`/`live_sk_`)과 결제위젯(`test_gsk_`/`live_gsk_`).
    (re.compile(r"(?:test|live)_g?sk_[A-Za-z0-9]{20,}"), "toss_secret_key"),
    # 카카오 — §2.4 가 "키 자체보다 이 앵커가 신뢰도 최상" 이라고 적은 헤더 문자열.
    #   `Authorization:` 이 앞에 붙지 않은 맨 `KakaoAK ` 형태도 받아야 한다.
    (re.compile(r"KakaoAK\s+[A-Za-z0-9]{20,}"), "kakao_admin_key"),
    # ★ 전수 검토(2026-10-28) — 흔히 붙여 넣는 형식인데 없었다.
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*"), "bearer_token"),
    (
        re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}"),
        "slack_webhook",
    ),
    (
        re.compile(
            r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{40,}"
        ),
        "discord_webhook",
    ),
    (re.compile(r"GOCSPX-[A-Za-z0-9_-]{24,}"), "google_oauth_client_secret"),
    (re.compile(r"(?<![A-Za-z0-9])ya29\.[A-Za-z0-9_-]{20,}"), "google_oauth_access_token"),
    (re.compile(r"(?<![A-Za-z0-9])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])"), "npm_token"),
    (re.compile(r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,}"), "pypi_token"),
    (re.compile(r"(?<![A-Za-z0-9])dop_v1_[a-f0-9]{64}(?![a-f0-9])"), "digitalocean_token"),
    (
        re.compile(r"(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])"),
        "sendgrid_key",
    ),
    (re.compile(r"AccountKey=[A-Za-z0-9+/]{60,}={0,2}"), "azure_storage_key"),
)
_KOREAN_HEADER = re.compile(
    r"(?i)(?:Authorization\s*:\s*KakaoAK|KAKAO_(?:REST_)?API_KEY|X-Naver-Client-(?:Id|Secret)|"
    r"NCP_(?:ACCESS_KEY_ID|SECRET_KEY)|TOSS_(?:SECRET|CLIENT)_KEY|DATA_GO_KR_KEY|"
    # 네이버 클라우드는 키 형태가 아니라 **헤더명**이 앵커다(§2.4).
    r"x-ncp-(?:iam-access-key|apigw-api-key|apigw-signature-v2))"
    r"\s*[:=]\s*['\"]?([A-Za-z0-9_+/=-]{10,})"
)
# 카카오 JavaScript 키 — `Kakao.init('<32hex>')`.
_KAKAO_INIT = re.compile(r"Kakao\.init\(\s*['\"]([0-9a-f]{32})['\"]")
# 공공데이터포털은 shape 보다 파라미터 키워드가 정확하다(§2.4).
_PUBLIC_DATA_KEY = re.compile(r"(?i)serviceKey\s*=\s*['\"]?([A-Za-z0-9%_+/=-]{20,})")
# 공동인증서(NPKI) — 파일명·경로 자체가 자격증명 유출 신호다(§2.4).
_NPKI = re.compile(r"(?i)(?:signCert\.der|signPri\.key|NPKI[\\/][^\s'\"]+)")
# RSA · EC · DSA · OPENSSH · ENCRYPTED · PGP(`… PRIVATE KEY BLOCK`) 모두 같은 머리다.
_PEM = re.compile(r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = re.compile(r"-----END (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----")
# 키 본문의 조각 — 공백 · 줄바꿈으로 나뉜 base64(PGP 체크섬 `=AbCd` 포함). 영어 낱말(`Thanks`)을
# 삼키지 않게 숫자 · `+/=` 가 있거나 16자 이상이어야 한다(64자 본문 줄에 숫자가 없을 확률은 10만
# 분의 2).
_PEM_PIECE = re.compile(r"(?=[A-Za-z0-9+/=]*[0-9+/=]|[A-Za-z0-9+/=]{16})[A-Za-z0-9+/=]++")
# 본문 앞의 머리 줄 — `Proc-Type:` · `DEK-Info:` · `Version:` · `Comment:`.
_PEM_HEADER = re.compile(r"[A-Za-z][A-Za-z-]{0,30}:")
_PEM_TOKEN = re.compile(r"[ \t\r\n]*+([^ \t\r\n]++)")
_PEM_BREAK = re.compile(r"[\r\n]")
# 끝 줄을 찾는 거리 — 4096비트 RSA 키 본문이 3.2KB 다.
_PEM_REACH = 64 * 1024


def _pem_span(text: str, match: re.Match[str]) -> tuple[int, int]:
    """개인키 머리부터 끝 줄(`-----END … PRIVATE KEY-----`)까지. 끝 줄이 없으면 이어지는 키
    본문 조각까지.

    ★ 0.1.6 재검토 — 머리 줄만 잡아서, 정책으로 L-SEC-03 을 mask 로 바꾸면 머리만 토큰이 되고 키
      본문은 원문으로 나갔다(기본 block 에서는 보내지 않는다). 다음 머리까지만 찾아 전체가 선형이다.
    ★ 0.1.6 2차 재검토 — 끝 줄이 없을 때 `\n` 으로 나눈 줄 단위로 봐서, CR 로만 끊은 본문 · 공백으로
      이어 붙인 한 줄 본문 · 머리 줄에 이어 쓴 본문이 원문으로 남았다. 이제 조각 단위로 본다.
    """
    start, end = match.span()
    following = text.find("-----BEGIN ", end)
    limit = min(len(text), end + _PEM_REACH, following if following >= 0 else len(text))
    closing = _PEM_END.search(text, end, limit)
    if closing is not None:
        return start, closing.end()
    position = end
    while position < limit:
        token = _PEM_TOKEN.match(text, position, limit)
        if token is None:
            break
        if _PEM_PIECE.fullmatch(token.group(1)):
            end = position = token.end()
        elif _PEM_HEADER.match(token.group(1)):
            line = _PEM_BREAK.search(text, token.start(1), limit)
            end = position = limit if line is None else line.start()
        else:
            break
    return start, end


# AWS 액세스 키 ID — `AKIA` · `ASIA` + 16자(`_aws_keys`).
# ★ 0.1.6 4차 — 공백을 지운 보기에서 대문자 법률 문구의 낱말이 이어 붙어(`QUALSIASI ALTRO` →
#   `…ASIALTRO…`) 키로 잡혀, Apple 라이선스 PDF(이탈리아어 · 핀란드어 · 말레이어 …)가 막혔다.
# ★ 0.1.6 5차 재검토 — 4차의 "글자뿐이면 앞뒤가 영숫자가 아닐 때만" 은 공백을 지운 보기에서
#   이웃 낱말(`aws A K I A …H done` → `awsAKIA…Hdone`) · `%3D` · `=3D` 뒤의 키를 놓쳤고,
#   크로아티아어(`ČAK I AKO JE APPLE`)는 여전히 막혔다.
# ★ 0.1.6 6차 — 5차는 숫자가 든 키에도 보기 안에서 경계를 요구해서, 0.1.5 · 4차가 잡던 키 —
#   PDF 표에서 이웃 칸과 붙은 키(`IDAKIA…`), 줄바꿈으로 접혀 다음 줄 `REGION:` · `Active` 와
#   붙은 키, 띄어 쓴 키 뒤의 `Thanks` — 를 놓쳤다. 이제 숫자가 든 키(base32 키의 96%)는 경계 없이
#   잡고(0.1.5 처럼), 글자만인 키는 앞뒤가 대문자 · 숫자(모든 문자 체계)가 아니거나 `%XX` ·
#   `=XX` 뒤일 때 잡는다.
# ★ 0.1.6 7차 — 6차는 공백을 지운 보기의 키를 원문에서 재서(앞뒤가 글자 · 숫자가 아닌가, 원문을
#   공백으로 나눈 조각의 길이) 한글 · 가나 · 한자에 붙은 키(`…9986입니다`), 두 조각으로 띄운 키,
#   8자 미만에서 접힌 키, 묶음 안에 보이지 않는 글자가 든 키, 이스케이프로 색을 입힌 키를 놓쳤고,
#   글자 사이를 띄운 대문자 머리말(`A S I A  P A C I F I C …`)을 키로 잡았다. 이제 공백이 있던
#   정규화본(`NormalizedView.spaced`)에서 경계 · 조각을 본다 — 앞뒤가 대문자 · 숫자가 아니면 된다.
# ★ 0.1.6 8차 — 7차는 띄어 쓴 글자만인 키 옆에 띄어 쓴 글자가 하나만 있어도 머리말로 보아(`K E Y
#   A K I A …`) 놓쳤고, 크기가 다른 세 조각 이상으로 띄운 키(`AKIA 2E0A8F3B 244C9986`, 0.1.5 는
#   잡았다)와 `①` · `²` 에 붙은 키도 놓쳤다. 낱말 사이가 글자 사이보다 넓으면 경계고, 가운데
#   조각마다 글자와 숫자가 섞이면 크기와 상관없이 키다.
# ★ 0.1.6 9차 · 10차 — 9차는 가운데 조각마다 네 자를 요구해 분기 표(`ASIA H1 H2 FY23 …`)는 막지 않게
#   됐지만 `AKIA 2E 0A8F3B244C9986` 처럼 짧은 조각이 든 키(0.1.5 · 8차는 잡았다)를 놓쳤다. 이제
#   가운데 조각이 모두 네 자 이상의 글자 + 숫자이거나, 첫 조각 뒤에 다섯 자 이상인 조각이 하나는
#   있고 가운데 조각에 글자만인 것이 없을 때, 끝 조각이 글자 + 숫자 · 숫자만 · 두 자 이하면 키다.
_AWS_KEY = re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{16}")
_AWS_ESCAPE = re.compile(r"[%=][0-9A-F]{2}")


def aws_edge(
    text: str, start: int, end: int, *, opened: bool = False, closed: bool = False
) -> bool:
    """`text[start:end]` 바깥이 키의 경계인가 — 앞뒤가 대문자 · 숫자가 아니거나, 앞이 `%XX` ·
    `=XX` 다. `opened` · `closed` 는 앞 · 뒤가 이미 경계임을 안다."""

    def inside(char: str) -> bool:  # `①` · `²` · `Ⅰ` 은 글자 · 숫자가 아니다
        return unicodedata.category(char) in ("Lu", "Lt", "Nd")

    before = (
        opened
        or start == 0
        or not inside(text[start - 1])
        or (start >= 3 and _AWS_ESCAPE.fullmatch(text, start - 3, start) is not None)
    )
    return before and (closed or end >= len(text) or not inside(text[end]))


_AWS_BREAK = re.compile(r"[\r\n\x0b\x0c\x85\u2028\u2029]")


def aws_spaced_run_ends(text: str, gaps: list[int], start: int, end: int) -> bool:
    """띄어 쓴 키(공백을 지운 글의 `text[start:end]`, `A K I A …`)의 앞뒤가 띄어 쓴 글자로 이어지지
    않는가 — 이어지면 띄어 쓴 머리말(`C A U C A S I A N …`)의 일부다. `gaps` 는 글자마다 앞에서 지운
    공백의 폭이다. 키 안보다 넓은 간격(낱말 사이) · 줄바꿈 너머의 글자와 키에 붙은 낱말(`… D F G H
    Thanks`)은 경계다. 키 안의 간격이 고르지 않으면(낱말 사이) 머리말이다 — 줄바꿈은 접힌 키라
    고른 것으로 보되, 그때는 줄바꿈 너머의 글자도 이어진 것이다(★ 9차: 한 줄에 한 글자씩 세로로 쓴
    `SOUTHEASTASIAPACIFIC…` 과 줄마다 띄어 쓴 머리말을 키로 잡았다)."""
    inner = {gap for gap in gaps[start + 1 : end] if gap < WIDE_GAP}
    if len(inner) > 1:
        return False
    folded = any(gap >= WIDE_GAP for gap in gaps[start + 1 : end])
    width = WIDE_GAP if folded else max(inner, default=1)

    def letter(index: int) -> bool:  # 앞뒤가 비어 있는 대문자 · 숫자 한 글자
        alone = gaps[index] > 0 or index == 0
        followed = index + 1 >= len(text) or gaps[index + 1] > 0
        return alone and followed and (text[index].isupper() or text[index].isdigit())

    before = start > 0 and 0 < gaps[start] <= width and letter(start - 1)
    after = end < len(text) and 0 < gaps[end] <= width and letter(end)
    return not before and not after


def _mixed(chunk: str) -> bool:
    """글자와 숫자가 함께 있다."""
    return any(char.isdigit() for char in chunk) and not chunk.isdigit()


def aws_split_key(piece: str, *, digits: bool) -> bool:
    """공백을 지운 보기의 키 후보가 공백이 있던 글(`piece`)에서 키를 나눈 꼴인가.

    받는 꼴: 띄어 쓴 키(`A K I A …`). 숫자가 든 키는 같은 길이로 셋 이상 묶은 키(`AKIA 2E0A 8F3B
    …`, 끝 묶음은 길이가 달라도 된다), 두 조각으로 띄운 키(`AKIA 2E0A8F3B244C9986`), 가운데
    묶음이 모두 네 자 이상의 글자 + 숫자이거나(`AKIA2E0A 8F3B 244C 9986`) 첫 묶음 뒤에 다섯 자
    이상인 묶음이 있고 가운데 묶음이 글자 + 숫자 · 숫자만이며(`AKIA 2E 0A8F3B244C9986`), 끝 묶음도
    섞였거나 숫자만 · 두 자 이하인 키, 줄을 바꿔 넷 줄까지 접은 키(가운데 줄들의 길이가 같다)도.
    숫자만인 묶음이 둘 이상(3자 이상)이거나 하나라도 열 자 이상이면 표 · 번호(`ASIA 1200 1350
    1420 1600` · `ASIA 1234567890123456`)다. 낱말이 이어진 글(`ASIAANKUULUVAT APPLEN` · `ASIA 2024
    ANNUAL REPORT`)과 글자만인 묶음(`ASIA EAST WEST NEWS DESK`)은 키가 아니다.

    ★ 0.1.6 9차 재검토 — 8차는 섞인 묶음의 크기를 보지 않아 분기 표(`ASIA H1 H2 FY23 H1 H2
      FY24`)를 키로 잡았다. 표의 묶음은 모두 네 자 이하다. ★ 10차: 9차는 가운데 묶음마다 네 자를
      요구해 짧은 묶음이 든 키를 놓쳤다.
    """
    chunks = piece.split()
    if len(chunks) == 1:
        return True  # 공백 없이 붙어 있다 — 다른 보기와 같다
    numbers = [len(chunk) for chunk in chunks if chunk.isdigit()]
    if sum(size >= 3 for size in numbers) >= 2 or max(numbers, default=0) >= 10:
        return False
    if all(len(chunk) == 1 for chunk in chunks):
        return True
    if not digits:
        return False  # 글자만인 묶음은 대문자 머리말이다(`ASIA EAST WEST NEWS DESK`)
    size = len(chunks[0])
    if len(chunks) >= 3 and all(len(chunk) == size for chunk in chunks[1:-1]):
        return True
    if len(chunks) == 2:
        return True
    last, middle = chunks[-1], chunks[1:-1]
    even = all(len(chunk) >= 4 and _mixed(chunk) for chunk in middle)  # `AKIA2E0A 8F3B 244C 9986`
    long = max(len(chunk) for chunk in chunks[1:]) >= 5 and not any(c.isalpha() for c in middle)
    if (even or long) and (_mixed(last) or last.isdigit() or len(last) <= 2):
        return True
    gaps = re.findall(r"\s+", piece.strip())
    sizes = {len(chunk) for chunk in middle}
    return (
        len(chunks) <= 4
        and all(_AWS_BREAK.search(gap) for gap in gaps)
        and len(sizes) == 1
        and len(last) <= min(sizes)
    )


def _aws_keys(text: str, edges: Callable[[int, int], bool] | None) -> list[tuple[int, int]]:
    """AWS 키 자리. `edges` 가 있으면(공백을 지운 보기) 숫자와 상관없이 그것으로 경계를 본다."""
    found: list[tuple[int, int]] = []
    position = 0
    while (match := _AWS_KEY.search(text, position)) is not None:
        start, end = match.span()
        if edges is not None:
            accepted = edges(start, end)
        else:
            accepted = any(char.isdigit() for char in text[start + 4 : end]) or aws_edge(
                text, start, end
            )
        if accepted:
            found.append((start, end))
            position = end
        else:
            position = start + 1
    return found


_JWT = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
# ★ 길이에 상한을 둔다 — `"mysql://a:" * 5000` 처럼 `@` 가 없으면 시작점마다 끝까지 되짚어
#   제곱 시간이 들었다(5차 검토). 실제 자격증명은 이 길이 안에 든다.
# 드라이버 접미(`postgresql+psycopg2`) · TLS 변형(`rediss`) · AMQP · MSSQL 도 받는다(전수 검토).
_DB_URL = re.compile(
    r"(?i)(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|oracle)"
    r"(?:\+[a-z0-9]+)?://[^\s:/]{1,256}:[^\s@]{1,2048}@[^\s]{1,2048}"
)
# `이름 = 값` · `이름: 값` · `"이름": "값"` · `?이름=값`(.env · 코드 · YAML · JSON · 쿼리 문자열).
# ★ 처음 판은 `.env` 모양만 봤고 이름 **안**의 키워드면 받았으며(`TOKEN_EXPIRE_SECONDS`), 값이
#   식인지 보지 않아 `api_key = os.getenv("…")` · `API_KEY=your_api_key_here` 가 block 됐다. 반대로
#   Spring · YAML · JSON 비밀번호와 `DB_PASS` 는 놓쳤다(전수 검토 2026-10-28).
#   이름의 **마지막 낱말**이 비밀 낱말이고 값이 리터럴일 때만 받는다. 길이 상한으로 선형을 지킨다.
#   이름과 값을 따로 찾는다 — 한 정규식으로 잡으면 `https://…?token=…` 의 `https:` 가 값으로 뒤를
#   통째로 삼켜 `token=` 을 다시 보지 못했다.
_ASSIGNMENT = re.compile(
    r"(?m)(?:^|(?<=[\s{,;(?&]))(?:export[ \t]+)?[\"']?(?P<name>[A-Za-z][A-Za-z0-9_.-]{0,80})[\"']?"
    r"(?P<before>[ \t]*)(?P<op>[=:])[ \t]*"
)
# `#` 도 받아 두고, 값이 어디까지인지는 `_assigned_secret` 이 정한다.
_ASSIGNED_VALUE = re.compile(r"\"[^\"\n]{1,256}\"|'[^'\n]{1,256}'|[^\s#,;}\]&][^\s,;}\]&]{0,255}")
_PATH_LIKE = re.compile(r"[\w.~-]*(?:/[\w.~-]+)+/?")
_KOREAN_PASSWORD = re.compile(
    r"(?:비밀번호|패스워드|비번)\s*(?:[:=]|(?:은|는)\s)\s*(?P<value>[^\s가-힣ㄱ-ㅎㅏ-ㅣ]{6,64})"
)
_SECRET_LAST_WORDS = frozenset({"password", "passwd", "passphrase", "secret", "token", "apikey"})
# `pass` · `pwd` 는 서비스 낱말 뒤에서만 — `Boarding pass: KE0123`, `pwd: /Users/kim` 은
# 아니다(재검토).
_WEAK_LAST_WORDS = frozenset({"pass", "pwd"})
_WEAK_QUALIFIERS = frozenset(
    {
        "db",
        "user",
        "admin",
        "root",
        "redis",
        "mysql",
        "postgres",
        "pg",
        "smtp",
        "mail",
        "ftp",
        "sftp",
        "ldap",
        "app",
        "api",
        "service",
        "svc",
        "master",
        "login",
        "account",
    }
)
_KEY_QUALIFIERS = frozenset(
    {"api", "access", "secret", "private", "encryption", "signing", "master", "client", "auth"}
)
# 비밀 낱말 뒤에 붙는 꼬리(`DB_PASSWORD_PROD`, `API_KEY_V2`, `SECRET_KEY_BASE`) — ★ 재검토: 마지막
# 낱말만 봐서 이 꼴을 전부 놓쳤다.
_TRAILING_QUALIFIERS = frozenset(
    {
        "prod",
        "production",
        "dev",
        "develop",
        "development",
        "stage",
        "staging",
        "test",
        "qa",
        "local",
        "base",
        "b64",
        "base64",
        "hash",
        "hex",
        "ro",
        "rw",
        "old",
        "new",
        "primary",
        "secondary",
        "default",
        "value",
        "enc",
        "encrypted",
    }
)
# 값이 식 · 참조인가 — `os.getenv(…)`, `form.data["…"]`, `$VAR`, `${…}`, YAML `&anchor` · `*alias`.
# ★ 재검토: 괄호 · `$` · `@` 가 든 값을 통째로 버려 `P@ss(w0rd)2024` · `$ecr3tP4ss!` 를 놓쳤다.
_CALL_OR_INDEX = re.compile(r"[A-Za-z_][\w.]*[(\[]")
_REFERENCE_START = re.compile(
    r"\$(?:\{|\(|[A-Za-z_]\w*$)|[&*][A-Za-z_]\w*$|%(?:\(|[A-Za-z_]\w*%$)|[{<]"  # %WIN_VAR%
)
_DATE_OR_VERSION = re.compile(
    r"(?:\d{4}[-./]\d{1,2}[-./]\d{1,2}|v?\d+(?:\.\d+){1,3}(?:[-+][\w.]+)?)$"
)
_PLACEHOLDER_VALUE = re.compile(
    r"(?i)(?:example|sample|dummy|placeholder|your[_-]|changeme|change_me|redacted|"
    r"test[_-]?key|x{4,}|\*{3,}|\$\{|\{\{|%\(|"
    r"^(?:none|null|nil|true|false|undefined|required|optional|string|str|env|"
    r"password|secret|token|api_?key)$)"
)
_IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
_VISIBLE = re.compile(r"\S")
_DOTTED_REFERENCE = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+")
_ENV_REFERENCE = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")
_GENERIC_TOKEN = re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_+/=-]{20,}(?![A-Za-z0-9_-])")
_SECRET_ANCHOR = re.compile(
    r"(?i)(?:api[_ -]?key|secret|token|password|비밀번호|인증키|접근키|시크릿)"
)
_WORDS_JOINED = re.compile(r"[a-z]+(?:[-_][a-z]+)+(?:=\d+)?")
_PLACEHOLDER = re.compile(
    r"(?i)(?:example|sample|dummy|placeholder|your[_-]|changeme|test[_-]?key|x{4,})"
)


def _entropy(value: str) -> float:
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _secret_name(name: str) -> bool:
    words = [
        word
        for word in re.split(r"[._-]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower())
        if word
    ]
    while len(words) > 1 and (
        words[-1] in _TRAILING_QUALIFIERS or words[-1].isdigit() or re.fullmatch(r"v\d+", words[-1])
    ):
        words.pop()
    if not words:
        return False
    last = words[-1]
    if last in _SECRET_LAST_WORDS:
        return True
    if last in _WEAK_LAST_WORDS:
        return len(words) >= 2 and words[-2] in _WEAK_QUALIFIERS
    return last == "key" and len(words) >= 2 and words[-2] in _KEY_QUALIFIERS


def _assigned_secret(raw: str, *, env_style: bool, upper_env: bool, cut: bool) -> int:
    """대입한 값에서 비밀이 차지하는 길이. 비밀이 아니면 0 이다.

    따옴표 없는 값의 `#` 은 비밀번호의 글자일 수도, 붙여 쓴 주석 · URL 조각 · 참조(`경로#이름`)일
    수도 있다. `#` 앞만으로 비밀이면 언제나 잡고, `#` 까지 넣은 전체는 앞토막이 참조 꼴이 아니고
    숫자가 있을 때만 비밀로 본다. `cut` 이면 `#` 에서 값이 끝나는 자리다 — 쿼리 문자열과, 코드처럼
    `=` 를 띄어 쓴 줄(`token = new_token#noqa:S105`).
    ★ 0.2.0 검토 — `#` 에서 늘 잘라 `password: Kim#…` 처럼 앞토막이 짧은 비밀번호를 놓쳤다.
    ★ 0.3.0 2차 검토 — `#` 을 늘 값에 넣으니 `secret/data/mysql#password` · `None#todo` 가 막혔고,
      닫히지 않은 따옴표(`password="…#운영용`)에서는 앞토막을 보지 않아 놓쳤다.
    """
    head, mark, tail = raw.partition("#")
    closed = len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'"
    if not mark or closed:
        return len(raw) if _literal_secret(raw, env_style=env_style, upper_env=upper_env) else 0
    word = head.lstrip("\"'")
    reference = (
        cut
        or not word  # `password=""#v1.2`
        or "/" in word
        or tail.startswith("/")
        or _PLACEHOLDER_VALUE.search(word)
        or _DATE_OR_VERSION.match(word)
        or _REFERENCE_START.match(word)
        or _DOTTED_REFERENCE.fullmatch(word)
        or _ENV_REFERENCE.fullmatch(word)
    )
    if (
        not reference
        and any(character.isdigit() for character in raw)
        and _literal_secret(raw, env_style=env_style, upper_env=upper_env)
    ):
        return len(raw)
    return len(head) if _literal_secret(head, env_style=env_style, upper_env=upper_env) else 0


def _literal_secret(raw: str, *, env_style: bool, upper_env: bool = False) -> bool:
    """값이 식 · 참조 · 자리표시가 아닌 리터럴인가.

    `env_style` 은 따옴표 없는 영숫자 값도 리터럴로 볼 자리다 — 줄 머리의 `이름=값`(.env ·
    properties · INI), YAML · 헤더(`이름: 값`), 쿼리 문자열(`?password=값`). 코드 줄 가운데의
    `password = user_password` 는 아니다. `upper_env` 는 `.env` 의 대문자 이름이라 글자만으로 된
    값(`DB_PASSWORD=SuperSecretPassword`)도 받는다.
    """
    quoted = len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'"
    value = raw[1:-1] if quoted else raw
    if not 6 <= len(value) <= 256 or "://" in value:
        return False
    # 한글 · 공백이 든 값은 산문이다(`Token: 발급 후 30일`, `Password: at least 8 characters`).
    if not value.isascii() or any(character.isspace() for character in value):
        return False
    if _CALL_OR_INDEX.match(value) or _REFERENCE_START.match(value):
        return False
    if _PLACEHOLDER_VALUE.search(value) or _DATE_OR_VERSION.match(value):
        return False
    if _PATH_LIKE.fullmatch(value) and not any(c.isdigit() for c in value):
        return False  # `projects/x/secrets/db-password`, `/etc/app/secrets/prod`
    if not quoted:
        if _DOTTED_REFERENCE.fullmatch(value) or _ENV_REFERENCE.fullmatch(value):
            return False  # `settings.JWT_SECRET`, `GITHUB_TOKEN`
        if _IDENTIFIER.fullmatch(value):
            if not env_style:
                return False
            if not any(c.isdigit() for c in value) and not (upper_env and len(value) >= 8):
                return False
    has_signal = any(c.isdigit() for c in value) or any(not c.isalnum() for c in value)
    return has_signal or len(value) >= 16 or (upper_env and len(value) >= 8)


def detect_secrets(
    text: str, *, aws_edges: Callable[[int, int], bool] | None = None
) -> list[Finding]:
    """`aws_edges` — 공백을 지운 보기에서 AWS 키 후보(보기 안의 자리)를 받을지 공백이 있던
    글로 본다."""
    findings: list[Finding] = []
    for start, end in _aws_keys(text, aws_edges):
        placeholder = _PLACEHOLDER.search(text, start, end) is not None
        findings.append(
            Finding(
                "L-SEC-01",
                (start, end),
                0.35 if placeholder else 1.0,
                "L0",
                "aws_access_key_placeholder" if placeholder else "aws_access_key",
            )
        )
    for pattern, rule in _PREFIX_PATTERNS:
        for match in pattern.finditer(text):
            # ★ 고정밀 prefix 도 플레이스홀더 검사를 거친다. 이 검사가 (A) 단계에
            #   걸려 있지 않아 `AKIAIOSFODNN7EXAMPLE`(AWS 공식 문서 예제)과
            #   `sk-proj-xxxxxxxx` 가 신뢰도 1.0 으로 나갔다 — 축 (d) 오탐 0.170 의
            #   실체다. 같은 슬라이스에서 CredSweeper 는 0.000 이었다.
            #
            #   버리지 않고 **강등**한다. §2.4 의 (C) 는 "애매한 것은 차단이 아니라
            #   사용자 확인" 이고, `sk-proj-xxxx` 는 진짜 키를 부분 가린 것일 수도
            #   있다. 기본 임계(0.5) 아래로 내려 판정에서 빠지되 감사에는 남는다.
            if _PLACEHOLDER.search(match.group(0)):
                findings.append(
                    Finding("L-SEC-01", match.span(), 0.35, "L0", f"{rule}_placeholder")
                )
                continue
            findings.append(Finding("L-SEC-01", match.span(), 1.0, "L0", rule))
    for match in _KOREAN_HEADER.finditer(text):
        findings.append(Finding("L-SEC-02", match.span(1), 0.95, "L0", "korean_service_header"))
    for match in _PUBLIC_DATA_KEY.finditer(text):
        findings.append(Finding("L-SEC-02", match.span(1), 0.9, "L0", "public_data_service_key"))
    for match in _NPKI.finditer(text):
        findings.append(Finding("L-SEC-03", match.span(), 0.9, "L0", "npki_certificate"))
    for match in _PEM.finditer(text):
        findings.append(
            Finding("L-SEC-03", _pem_span(text, match), 1.0, "L0", "private_key_header")
        )
    for match in _JWT.finditer(text):
        findings.append(Finding("L-SEC-03", match.span(), 0.95, "L0", "jwt_format"))
    for match in _KAKAO_INIT.finditer(text):
        findings.append(Finding("L-SEC-02", match.span(1), 0.9, "L0", "kakao_javascript_key"))
    for match in _DB_URL.finditer(text):
        findings.append(Finding("L-SEC-04", match.span(), 0.95, "L0", "database_url"))
    # 줄 머리는 직전 매치 뒤만 살펴 이어 간다 — 매치마다 줄 머리를 되짚으면 한 줄짜리 긴 입력에서
    # 제곱이 됐다(`"a: " * 40000` 에 10초).
    line_start, scanned, first_visible = 0, 0, -1
    for match in _ASSIGNMENT.finditer(text):
        value_match = _ASSIGNED_VALUE.match(text, match.end())
        if value_match is None:
            continue
        name, raw = match.group("name"), value_match.group(0)
        newline = text.rfind("\n", scanned, match.start())
        if newline != -1:
            line_start, first_visible = newline + 1, -1
        scanned = match.start()
        if first_visible < 0:
            visible = _VISIBLE.search(text, line_start)
            first_visible = visible.start() if visible else len(text)
        # `export NAME=` 은 매치가 `export` 에서 시작하므로 따로 볼 것이 없다.
        at_line_start = first_visible >= match.start()
        op = match.group("op")
        before = text[match.start() - 1 : match.start()]
        env_style = op == ":" or before in ("?", "&", ";") or at_line_start
        upper_env = at_line_start and op == "=" and name.isupper()
        if not _secret_name(name):
            continue
        cut = before in ("?", "&") or (op == "=" and match.group("before") != "")
        length = _assigned_secret(raw, env_style=env_style, upper_env=upper_env, cut=cut)
        if length:
            span = (value_match.start(), value_match.start() + length)
            findings.append(Finding("L-SEC-04", span, 0.9, "L0", "secret_assignment"))
    for match in _KOREAN_PASSWORD.finditer(text):
        if _literal_secret(match.group("value"), env_style=True):
            findings.append(
                Finding("L-SEC-04", match.span("value"), 0.9, "L0", "korean_password_phrase")
            )

    for match in _GENERIC_TOKEN.finditer(text):
        value = match.group(0)
        if _PLACEHOLDER.search(value) or not value.isascii() or _entropy(value) < 3.5:
            continue
        # ★ 비밀 낱말 뒤의 코드 이름 · 경로(`RefreshTokenRepository`,
        #   `projects/x/secrets/db-password`)를 시크릿으로 봤다(전수 검토). 무작위 키는 거의
        #   언제나 숫자를 품는다. 낱말을 하이픈 · 밑줄로 이은 설정 이름
        #   (`access-token-validity-in-seconds=3600`)도 뺀다.
        if not any(c.isdigit() for c in value) or _WORDS_JOINED.fullmatch(value):
            continue
        context = text[max(0, match.start() - 40) : match.start()]
        if _SECRET_ANCHOR.search(context):
            findings.append(Finding("L-SEC-05", match.span(), 0.7, "L0", "anchored_entropy"))
    return findings
