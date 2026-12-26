# 앱에서 쓰기 — `Guard` · 요청 검사 · OpenAI SDK

파이썬 앱 안에서 가림을 부르는 방법이다. 프록시를 띄우는 방법은 [README](../README.md), 모델을 붙이는 방법은
[INTEGRATION.md](INTEGRATION.md) 에 있다.

공개 API 는 `garim` 에서 바로 import 되는 이름과 `garim.integrations.openai` 의 두 함수다. 그 밖의 모듈은
예고 없이 바뀔 수 있다.

## 1. 무엇을 쓰나

| 상황 | 쓰는 것 |
|---|---|
| OpenAI SDK · LangChain 으로 Chat Completions 를 부른다 | `guarded_client` — 앱 코드는 그대로 둔다 |
| 요청을 직접 만들어 보낸다 | `Guard.check_request` |
| 보내기 전에 글 하나를 검사한다 | `Guard.check` |
| 한 대화에서 여러 차례 같은 토큰을 쓴다 | `Guard.conversation()` — 대화마다 하나 |
| 앱 코드를 고칠 수 없다, 파이썬이 아니다 | 프록시(`garim proxy`) |

`Guard` 는 앱에 하나만 만들어 스레드와 사용자 사이에서 나눠 쓴다. 정책과 모델만 쥐고, 원문이 들어가는 볼트는
검사마다 새로 만든다.

```python
from garim import Guard, OnnxL1Backend

guard = Guard(l1_backend=OnnxL1Backend("models/garim/l1/r1/onnx"))   # 정책: Guard("strict"), Guard("policy.yaml")
```

**`l1_backend` 를 주지 않으면(`Guard()`) L0 만 돈다.** 전화번호 · 이메일 · 키처럼 형식이 있는 값은 가리거나 막지만
성명 · 주소는 원문 그대로 나가고, `degraded` 로도 알리지 않는다. 모델 폴더를 받아 확인하는 명령은
[README](../README.md) 빠른 시작 2 · 3단계에 있다. `[l1]` 을 설치하지 않았으면 `OnnxL1Backend` 가 `RuntimeError` 를,
폴더에 모델이 없으면 `ValueError` 를 올린다 — 조용히 L0 로 내려가지 않는다.

## 2. OpenAI SDK

```bash
pip install 'garim-guard[openai,l1]'
```

```python
from openai import AsyncOpenAI, BadRequestError, OpenAI
from garim import Guard, OnnxL1Backend
from garim.integrations.openai import guarded_async_client, guarded_client

guard = Guard(l1_backend=OnnxL1Backend("models/garim/l1/r1/onnx"))   # 빼면 성명 · 주소는 가리지 않는다(1절)
client = OpenAI(http_client=guarded_client(guard))
async_client = AsyncOpenAI(http_client=guarded_async_client(guard))

try:
    answer = client.chat.completions.create(model="…", messages=[{"role": "user", "content": text}])
except BadRequestError as exc:
    if exc.code == "garim_blocked":      # 보내지 않았다
        ...
```

LangChain 은 `ChatOpenAI(http_client=guarded_client(guard), http_async_client=guarded_async_client(guard))` 다.
둘 다 넣는다 — 하나만 넣으면 다른 쪽 호출(`invoke` 와 `ainvoke`)은 검사를 거치지 않는다.

| 요청 | 하는 일 |
|---|---|
| `/chat/completions` | 검사한다. 가린 사본을 보내고, 답의 토큰을 되돌린다 |
| 막힌 요청 | 보내지 않는다. SDK 가 `BadRequestError`(`code="garim_blocked"`)를 올린다. 되풀이하지 않는다 |
| 본문이 있는 다른 경로 — Responses API · 임베딩 · 파일 · 이미지 | **보내지 않는다**(`code="garim_unsupported"`) |
| 본문이 없는 요청(`models.list()` 등) | 그대로 보낸다 |
| 스트리밍, 가린 것이 있을 때 | 답을 전부 받은 뒤 되돌려서 낸다 — 첫 글자가 늦다. 읽기 시간 제한을 답 전체에 맞춰 잡는다 |
| 스트리밍, 가린 것이 없을 때 | 상류의 스트림을 그대로 흘린다 |

- 검사 없이 보내도 되는 경로는 `unchecked_paths=["/embeddings"]` 처럼 직접 적는다. **적은 경로의 글은 원문
  그대로 나간다.**
- 판정은 응답 헤더 `X-Garim-Verdict` · `X-Garim-Degraded` 에 있다
  (`client.chat.completions.with_raw_response.create(…)`).
- `httpx.Client` 의 인자(`timeout=`, `proxy=`, `verify=` 등)를 그대로 넘길 수 있다.
- SDK 3.x 는 `httpx2`, 그 앞은 `httpx` 를 쓴다. 설치된 SDK 를 보고 고르고, `library="httpx"` 로 정할 수도 있다.
- **웹소켓은 이 클라이언트를 거치지 않으므로 검사하지 않는다.** SDK 3.x 의 `client.realtime.connect()` ·
  `client.responses.connect()` · `client.live` 가 그렇다. 표의 "보내지 않는다" 는 HTTP 요청 이야기다.
- `auth=` 로 넘긴 인증이 토큰을 받으려고 다른 주소에 `POST` 하면 그 요청도 보내지 않는다. 토큰을 받는 경로를
  `unchecked_paths=["/oauth/token"]` 처럼 적는다.
- X.509 인증(`workload_identity=x509_workload_identity(…)`)은 쓸 수 없다. SDK 가 이 클라이언트의 검사를 건너뛰고
  전송만 빌려 쓰는 길이라, 본문을 보내지 않고 오류로 끝난다. `api_key` 나 다른 인증을 쓴다.
- 본문은 가린 것이 없어도 새로 만들어 보낸다. 본문 해시를 미리 서명하는 인증(AWS SigV4 등)과는 맞지 않는다.
- 비동기 클라이언트는 asyncio 에서 쓴다.
- 연결 오류가 나면 SDK 의 예외(`APIConnectionError.request`)가 **가리기 전의** 요청을 쥔다. 예외 객체를
  통째로 올리는 오류 수집기를 쓴다면 요청 본문을 빼도록 설정한다.

확인한 조합: `openai` 1.50.0 · 1.109.1 · 2.54.0 · 3.76.1(동기 · 비동기), `langchain-openai` 1.8.11.

## 3. 요청을 직접 보낼 때

```python
from garim import BlockedError

check = guard.check_request(request)            # 비동기: await guard.acheck_request(request)
try:
    answer = send(check.outbound)               # 가린 사본. 막혔으면 BlockedError
except BlockedError as exc:
    print(exc.codes)                            # ('L-SEC-01',) — 값은 싣지 않는다
else:
    answer = check.restore(answer)              # dict. 글 하나면 check.restore_text(text)
```

프록시와 같은 코드가 본문 · 도구 정의 · 도구 인자 · 첨부를 검사한다. 받은 `request` 는 고치지 않는다. 읽을 수
없는 모양이면 `InvalidRequestError` 다 — 검사하지 못한 것이므로 보내지 않는다. JSON 으로 적을 수 있는 dict · list ·
문자열 · 수만 받는다. SDK 가 준 메시지나 도구 호출 객체는 `message.model_dump(exclude_none=True)` 로 바꿔 넣는다.
`check.public_dict()` 는 기록해도 되는 요약이다.

`response_format` 으로 JSON 을 청한 요청이면 `check.restore` 가 `content` 의 JSON 문자열 안에서만 토큰을 바꾼다.
숫자와 공백은 받은 그대로다. `content` 전체가 JSON 일 때만 그렇다 — 코드 울타리(` ```json `)로 감싼 답, 길이
제한에 잘린 답, 글 파트의 배열은 글로 보고 되돌리므로 원문에 줄바꿈이나 따옴표가 있으면 JSON 이 깨질 수 있다.
`restore_text` 도 글자를 그대로 바꾼다.

`check_request` 는 128겹보다 깊게 겹친 요청을 `InvalidRequestError` 로 거절한다. `check.restore` 는 답의 도구 호출
인자 · 구조화 출력이나 다른 필드가 그보다 깊으면 그 자리의 토큰을 되돌리지 않고 둔다. 되돌리지 못한 토큰이
있었는지는 `answer, missed = check.restore_with_status(answer)` 의 둘째 값으로 안다.

## 4. 글을 검사할 때

```python
result = guard.check(text)                      # 비동기: await guard.acheck(text)
send(result.outbound_text)                      # Segment 목록을 검사했다면 result.outbound_segments
answer = result.restore(answer)
```

- **`masked_text` 를 보내지 않는다.** 가릴 것이 없을 때도, 막혔을 때도 `None` 이다. `result.masked_text or text`
  로 쓰면 막힌 원문이 나간다. `outbound_text` 는 막혔으면 `BlockedError` 를 올린다.
- `warn` 은 알리기만 하는 판정이다. 그 값은 `outbound_text` 에 그대로 있다. 보내지 않으려면
  `result.verdict` 를 본다.
- `degraded` 가 참이면 일부 검사를 건너뛴 결과다. 이런 결과를 막으려면 정책의
  `degraded.min_verdict: block` 을 쓴다([OPERATIONS.md](OPERATIONS.md) 4절).
- `result.restore` 는 이 검사가 만든 토큰만 되돌린다.

## 5. 대화와 `Inspector`

`Inspector` 는 볼트 하나를 계속 쥐어서, 대화가 이어지는 동안 같은 값이 같은 토큰을 받는다. **대화마다 하나씩**
만들고 대화가 끝나면 버린다.

```python
talk = guard.conversation()                     # 정책과 모델은 나눠 쓰고 볼트는 따로다
first = talk.check("제 번호는 010-1234-5678 입니다")
later = talk.check("아까 그 번호로 연락 주세요")
answer = talk.vault.restore(answer)             # 앞 차례의 토큰까지 되돌린다
```

하나를 여러 사용자가 나눠 쓰면 `vault.restore` 가 다른 사용자의 값을 되돌릴 수 있고, 값도 끝없이 쌓인다.
볼트 하나에 값이 10,000개 쌓이면 `RuntimeWarning` 을 한 번 낸다. 여러 스레드가 동시에 부르면 늦은 쪽은 L1 없이
돌고 `degraded`(`l1_busy`)가 된다 — 앞선 검사가 L1 을 돌리거나 자리를 기다리는 동안 온 쪽이다. `Guard` 의
검사는 서로 막지 않는다. 다만 모델 하나에서 동시에 도는 추론이 8개면 그때 온 검사는 기다리지 않고 L1 을
건너뛴다(`l1_busy`). 정책의 `limits.l1_wait_ms` 로 기다리게 할 수 있다(0.3.0 에는 없다. 기본 0 —
[OPERATIONS](OPERATIONS.md) 의 "L1 이 건너뛰어질 때").

## 6. 비동기

`acheck` · `acheck_request` 는 검사를 스레드에서 돌린다. 검사하는 동안 이벤트 루프가 멈추지 않을 뿐, 검사가
빨라지거나 여러 검사가 나란히 도는 것은 아니다(L0 는 파이썬 코드라 GIL 을 쥔다). 5만여 자를 검사할 때 이벤트
루프가 멈춘 시간은 직접 부르면 약 350ms, 스레드로 돌리면 약 25ms 였다(M1).
