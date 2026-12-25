# 운영 — 기록 · 관찰 모드 · 게이트웨이 연동

> 기준: 0.3.0. `garim proxy` 와 `garim guardrail` 이 같이 쓰는 운영 옵션과, LiteLLM 게이트웨이에
> 가드레일로 꽂는 방법을 적는다. 무엇을 지키고 무엇을 지키지 않는지는 [THREAT_MODEL.md](THREAT_MODEL.md)
> 에 있다.

| 하려는 일 | 쓰는 것 |
|---|---|
| 무엇을 가리고 막았는지 남긴다 | `--audit-dir` (1절) |
| 떠 있는지 · 얼마나 걸리는지 본다 | `GET /health` · `/ready` · `/metrics` (2절) |
| 막기 전에 영향부터 잰다 | `--observe` (3절) |
| 검사가 덜 된 요청을 내보내지 않는다 | 정책의 `degraded.min_verdict` (4절) |
| 이미 쓰는 LiteLLM 게이트웨이에 붙인다 | `garim guardrail` (5절) |

## 1. 감사 이벤트 — `--audit-dir`

```bash
garim proxy --upstream https://api.openai.com/v1 --audit-dir ~/garim-audit --audit-retention-days 90
```

검사에 들어간 요청마다 JSON 한 줄을 `garim-audit-YYYY-MM-DD.jsonl`(UTC 날짜)에 덧붙인다.

```json
{"schema":"garim.audit/1","ts":"2026-12-23T14:30:08.347Z","request_id":"89b60b74e06a42a686ae72e541890894",
 "endpoint":"chat.completions","direction":"request","outcome":"forwarded","status":200,"verdict":"mask",
 "enforced":true,"degraded":false,"degraded_reasons":[],
 "findings":[{"source":"message","code":"L-CM-02","layer":"L0","rule":"phone_format","count":1,"max_confidence":0.8}],
 "masked":{"L-CM-02":1},"attachments":[],"stream":false,"mode":"interactive","policy":"default",
 "duration_ms":1.293,"version":"0.2.0"}
```

| 필드 | 뜻 |
|---|---|
| `request_id` | 이 요청의 ID. 응답의 `X-Garim-Request-Id` 헤더와 같다 |
| `endpoint` | `chat.completions`(프록시) · `litellm.guardrail`(가드레일 서버) |
| `outcome` | `forwarded`(상류로 보냄) · `blocked`(막음) · `answered`(가드레일이 답함) · `refused`(형식 오류 등으로 거절) · `upstream_error` · `error` · `interrupted`(서버를 끌 때까지 끝나지 않음. 상류로 나갔을 수 있다. `status` 는 503 이지만 답은 보내지 못했다) |
| `verdict` · `enforced` | 판정과, 그 판정을 실제로 적용했는지. 관찰 모드면 `enforced` 가 `false` 다 |
| `degraded` · `degraded_reasons` | 검사가 다 되지 않았는지와 사유 이름 |
| `findings` | 탐지를 (어디서 · 코드 · 계층 · 규칙)별 **건수**로 줄인 것. `source` 는 `message` · `field` · `document` |
| `masked` | 코드별로 가린 건수 |
| `attachments` | 정책에 걸린 첨부의 종류와 사유 |
| `policy` | `default`, 내장 프로필 이름, 또는 `custom:` + 정책 파일 SHA-256 앞 12자 |
| `call_id` | 가드레일 서버에서만 — 게이트웨이가 준 호출 ID(UUID 모양일 때만) |

**쓰지 않는 것.** 원문, 가린 글, 볼트 값, 탐지 위치, 요청 헤더, 사용자 식별자. 이벤트에 들어가는 문자열은
코드와 정책 파일에서 온 이름(탐지 코드 · 규칙 · 사유)과 가림이 만든 ID 뿐이고, 그 밖에서 온 문자열은 정해진
모양이 아니면 `other` 로 바뀐다. 누가 보냈는지는 가림이 모른다 — 게이트웨이의 로그와 `call_id` 로 잇는다.

건수뿐이어도 어떤 종류의 값이 언제 오갔는지는 드러난다. 그래서 디렉터리는 `0700`, 파일은 `0600` 으로
만든다.

- **디렉터리.** 없으면 `0700` 으로 만든다. 이미 있으면 권한을 바꾸지 않는다 — 대신 **이 사용자의 것이
  아니거나 그룹 · 다른 사용자가 쓸 수 있으면 뜨지 않는다**(`chmod go-w` 로 고친다). 이 확인은 띄울 때 한
  번이고, 경로에 낀 심볼릭 링크는 따라간다. 없던 상위 디렉터리는 umask 대로 만들어진다 — 남이 바꿀 수
  없는 위치를 준다. 내일 쓸 파일 이름은
  날짜라서 미리 알 수 있고, 남이 쓸 수 있는 디렉터리에서는 그 자리에 심볼릭 링크나 FIFO 를 놓을 수 있다.
- **파일.** 링크를 따라가지 않고 열고, 이 사용자의 보통 파일(다른 이름으로 이어지지 않은 것)이 아니면 쓰지
  않는다. 이미 있던 파일이 넓게 열려 있으면 `0600` 으로 좁힌다. 쓰는 중인 파일을 지우면 다음 이벤트부터
  같은 이름으로 다시 만든다. 이름을 바꿔 옮긴 파일에는 자정까지 계속 쓴다.

- **보존.** `--audit-retention-days` 를 주면(1–36,500) 그보다 오래된 `garim-audit-날짜.jsonl` 을 지운다.
  이름이 정확히 맞는 보통 파일만 지우고, 주지 않으면 아무것도 지우지 않는다. 이름을 바꾸거나 덮어쓰지
  않는다.
- **쓰기 실패.** 디스크가 찼거나 권한이 바뀌어 쓰지 못해도 요청은 멈추지 않는다. 실패 수를
  `garim_audit_write_errors_total` 로 세고 표준 오류로 한 번 알린다. 시작할 때 디렉터리를 열지 못하면 뜨지
  않는다.
- **끌 때.** Ctrl-C · SIGTERM · SIGHUP 을 받으면 새 요청을 받지 않고(503) 하던 요청을 8초까지 기다린 뒤
  내려간다. 그때까지 끝나지 않은 요청은 `interrupted` 로 적는다. 한 번 더 누르면 기다리지 않는다. `SIGKILL`
  로 끄면 하던 요청의 기록은 남지 않는다.
- **기록되는 요청.** 본문을 읽고 검사에 들어간 요청이다. 그 전에 거절한 것(없는 경로 404 · 다른 출처 403 ·
  너무 큰 본문 413 · 틀린 키 401)은 `garim_http_responses_total` 로만 센다.

## 2. 상태 · 메트릭 — `GET /health` · `/ready` · `/metrics`

옵션 없이 늘 켜져 있다. 요청의 내용은 어디에도 없다.

```bash
curl -s http://127.0.0.1:8080/health     # {"status": "ok"}
curl -s http://127.0.0.1:8080/ready      # 버전 · 모드 · 계층 · 정책 이름 · 관찰 모드 · 기록 여부
curl -s http://127.0.0.1:8080/metrics    # Prometheus 글 형식
```

| 메트릭 | 레이블 |
|---|---|
| `garim_requests_total` | `endpoint` · `verdict` · `enforced` |
| `garim_findings_total` | `code` · `layer` |
| `garim_degraded_total` | `reason` |
| `garim_http_responses_total` | `status` |
| `garim_audit_write_errors_total` | — |
| `garim_request_duration_seconds` · `garim_inspect_duration_seconds` · `garim_upstream_duration_seconds` | `endpoint` (히스토그램) |
| `garim_info` | `version` · `mode` · `layers` · `observe` |

- 레이블 값은 정해진 모양의 이름만 받고, 메트릭 하나의 계열은 256개까지다(넘으면 `other` 로 모은다).
- 루프백에 띄웠으면 `Host` 가 루프백 이름인 요청만 받는다. 다른 출처의 웹 페이지가 보낸 요청은 403 이다.
  루프백이 아닌 주소에 띄웠으면 그 포트에 닿는 누구나 읽을 수 있다(건수뿐이다).

## 3. 관찰 모드 — `--observe`

```bash
garim --policy strict proxy --upstream https://api.openai.com/v1 --observe --audit-dir ~/garim-audit
```

판정을 **기록만** 하고 가리지도 막지도 않는다. 받은 요청을 그대로 상류로 보낸다. 정책을 적용하기 전에
"이 정책이면 무엇이 얼마나 막히는가" 를 실제 트래픽으로 재려고 쓴다.

**관찰 모드는 보호가 꺼진 상태다.** 조용히 켜져 있지 않게 다섯 군데에 드러난다 — 시작할 때의 경고 줄,
응답의 `X-Garim-Observe: true` 헤더, `GET /ready` 의 `observe`, `garim_info{observe="true"}`, 이벤트의
`enforced: false`.

```bash
# 관찰한 기간에 판정이 어떻게 나뉘었나
cat ~/garim-audit/garim-audit-*.jsonl | jq -r .verdict | sort | uniq -c
# 막혔을 요청에서 어떤 코드가 나왔나
cat ~/garim-audit/garim-audit-*.jsonl | jq -r 'select(.verdict=="block") | .findings[].code' | sort | uniq -c
```

**검사할 수 없는 요청도 그대로 보낸다.** 막는 모드에서 프록시가 400 으로 거절하는 요청(모르는 역할,
도구 호출 인자의 겹친 키, 가림이 예약한 글자 U+E000 이 든 요청 등)을 관찰 모드에서는 받은 그대로 보내고,
이벤트에 `degraded_reasons: ["request_uninspectable"]` 로 적는다. 프록시는 이때 판정을 내지 못해 `verdict`
가 `none` 이고, 가드레일 서버는 막는 모드에서 `BLOCKED` 로 답하는 요청이므로 `block` 이다.

```bash
# 거절했을 요청은 몇 건인가
cat ~/garim-audit/garim-audit-*.jsonl | jq -c 'select(.degraded_reasons | index("request_uninspectable"))' | wc -l
```

검사하다 예상하지 못한 오류가 나도(가림의 결함이거나 자원이 모자란 것이다) 그대로 보내고
`inspection_failed` 로 적는다. 막는 모드에서 프록시는 이때 500 으로 답하고 보내지 않는다.

관찰 모드에서도 거절하는 것이 있다 — 판정이 아니라 서버가 받지 못하는 요청이다.

- 읽지 못한 본문 — JSON 이 아니거나 객체가 아닌 본문(400), 8MiB 를 넘는 본문(413), 제때 오지 않은
  본문(408). 보낼 수 있는 요청이 아니다.
- `--refuse-streaming` 으로 띄운 프록시의 스트리밍 요청. 관찰하려면 이 옵션을 빼고 띄운다.
- 가드레일 서버에서는 틀린 키(401)와 요청 쪽인지 응답 쪽인지 알 수 없는 호출(400)도 그렇다. 게이트웨이가
  이런 오류를 받으면 어떻게 하는지는 5절의 `fail_on_error` 에 있다.

## 4. 덜 본 요청의 최소 판정 — `degraded.min_verdict`

L1 · L2 모델이 시간 안에 답하지 못하거나 오류를 내면, 가림은 규칙(L0) 결과로 판정하고 `degraded` 로
알린다. 검사기가 앱을 멈추면 사용자가 검사기를 끄기 때문에 기본은 통과다. 조직의 게이트웨이처럼 "덜 본
것은 내보내지 않는다" 가 맞는 자리에서는 정책으로 올린다.

```yaml
version: 1
degraded:
  min_verdict: block   # allow(기본) · warn · block
```

- 올리기만 한다. 이 값 때문에 판정이 낮아지지는 않는다.
- 검사가 다 된 요청에는 영향이 없다.
- **건너뛴 검사가 있을 때만 올린다.** 모델의 오류 · 시간 초과(`l1_error:…` · `l1_pipeline_error` ·
  `l1_timeout` · `l1_busy` · `l2_error:…` · `l2_parse_error` · `l2_skipped_after_error`), 모델이 다 보지 못한 긴 입력(`l1_chunk_cap` · `l2_chunk_cap`),
  `thorough` 모드인데 L2 가 없는 경우(`l2_not_wired`), 깨진 글자(`input_encoding_error`)가 그렇다.
- `l1_busy` 는 모델 하나에서 추론이 이미 8개 돌고 있거나(예산을 넘겨 버려졌지만 아직 도는 것 포함), 같은
  요청에서 예산을 넘긴 추론이 아직 끝나지 않은 것이다. 기다리지 않고 바로 건너뛴다. 요청이 몰리면 사람 이름처럼
  L1 만 잡는 것이 가려지지 않은 채 나가므로, 내보내지 않으려면 `min_verdict: block` 을 쓴다.
- 메시지가 64개(`limits.max_segments`)를 넘었다는 것만으로는 올리지 않는다(`segment_cap_exceeded`) — 그때도
  규칙 검사는 전부 돈다. 판정은 지금까지처럼 `warn` 이다.
- L1 을 켠 채 `block` 으로 두면 아주 긴 대화가 L1 조각 상한(`limits.max_l1_chunks`, 기본 128)에 닿아
  막힌다. 그런 대화를 받아야 하면 상한을 함께 올린다.
- 입력이 잘렸거나 규칙 검사가 실패한 요청은 이 값과 상관없이 `block` 이다. 읽지 못한 첨부는
  `attachments` 정책이 따로 정한다.

## 5. LiteLLM 가드레일 — `garim guardrail`

LiteLLM 프록시를 이미 게이트웨이로 쓰고 있으면, 가림을 그 앞에 프록시로 하나 더 세우는 대신 가드레일로
꽂는다. LiteLLM 이 모델을 부르기 전과 답을 받은 뒤에 가림에 묻고, 가림은 검사해서 답만 한다 — 이 서버는
상류가 없고 아무 데도 보내지 않는다.

> **실험 기능이고, 지원하는 경로는 Chat Completions 다.** 가드레일로 꽂은 가림은 게이트웨이가 넘겨준 것만
> 보고, 가린 것을 실제로 보내는 일도 게이트웨이가 한다. 넘겨받은 것이 보낼 요청과 같은지 가림이 맞춰 볼
> 수 있는 경로는 Chat Completions 하나다. 다른 경로는 아래 [경로마다 다른 것](#경로마다-다른-것)을 먼저
> 읽는다. 보낼 요청 전체를 가림이 직접 보고 고쳐야 하면 `garim proxy` 를 쓴다.
>
> 0.2.0 의 독립 검토 세 차례에서 이 경로의 결함이 차례마다 나와, 출시 기준
> ([THREAT_MODEL.md](THREAT_MODEL.md) 7절)대로 보증 범위 밖에 두었다. 아래에 적은 동작은 테스트가 있고
> 다르게 움직이면 고치지만, "막는다" 는 약속은 프록시 · 라이브러리 · CLI 까지다.

```bash
export GARIM_GUARDRAIL_API_KEY="$(openssl rand -hex 32)"
garim --policy strict guardrail --audit-dir ~/garim-audit        # 127.0.0.1:8082
```

```yaml
# LiteLLM config.yaml
guardrails:
  - guardrail_name: garim
    litellm_params:
      guardrail: generic_guardrail_api
      mode: [pre_call, post_call]               # 보내기 전에 가리고, 받은 뒤에 되돌린다
      api_base: http://127.0.0.1:8082
      api_key: os.environ/GARIM_GUARDRAIL_API_KEY
      default_on: true
      forward_messages_as_sent: true            # 메시지의 다른 필드(name 등)도 검사하게 한다
      streaming_transform_mode: incremental_diff  # 스트리밍 답에서도 되돌린다
```

- `post_call` 을 빼면 답에 `<PHONE_1>` 같은 토큰이 그대로 남는다.
- `forward_messages_as_sent: true` 를 빼면 LiteLLM 이 메시지에서 본문 밖의 필드를 지운 뒤에 보여 준다.
  메시지 `name` 에 든 전화번호가 검사 없이 상류로 가는 것을 확인했다.
- `unreachable_fallback` · `fail_on_error` 는 기본값(막음)을 둔다. 가림이 내려가 있으면 LiteLLM 이 요청을
  상류로 보내지 않는다. `fail_on_error: false` 로 바꾸면 가림이나 LiteLLM 이 오류를 낸 요청은 검사 없이
  나간다 — 가림은 검사할 수 없는 내용을 오류가 아니라 `BLOCKED` 로 답하지만, LiteLLM 쪽에서 난 오류까지
  막지는 못한다. 가림이 본문을 읽기 전에 거절하는 호출도 오류다 — 8MiB 를 넘는 호출이 그렇다(413).
  LiteLLM 은 이미지를 한 호출에 두 번 실어 보내므로 3MB 남짓한 이미지 하나로 넘는다. 기본 설정에서는 그
  요청이 실패하고(관찰 모드에서도), `fail_on_error: false` 에서는 검사 없이 나간다.
- **LiteLLM 은 글 파트도 도구 호출도 없는 요청에는 가드레일을 부르지 않는다**(1.115.0). 이미지나 파일만
  실은 메시지 하나로 된 요청이 그렇다 — 그 첨부와, 같은 요청의 `tools` 설명 · 메시지 `name` · 옛
  `function_call` 이 검사 없이 나간다. 가림은 불리지 않으므로 기록도 남지 않는다.

### 확인한 것

LiteLLM 1.115.0 과 흉내 상류로 2026-12-25 에 확인했다. 소스 저장소의 `bench/litellm_e2e.py` 로 다시 돌릴 수
있다(LiteLLM 은 따로 설치한다 — 가림의 의존성이 아니다). LiteLLM 의 다른 버전에서는 다시 돌려 본다 —
아래 표의 절반은 LiteLLM 이 하는 일이다.

```bash
python -m bench.litellm_e2e --litellm /path/to/litellm --seeds 400
```

| 경로 | 결과 |
|---|---|
| Chat Completions, 스트리밍 아님 | 본문 · 도구 호출 인자 · `tools` 설명을 가려 보내고, 답의 글과 도구 호출 인자를 되돌린다 |
| 막는 판정 | LiteLLM 이 400 과 사유(탐지 코드)를 돌려주고 상류를 부르지 않는다 |
| 스트리밍 + `incremental_diff` | 되돌린다. 토큰 · 조사가 조각 경계에 걸리게 만든 답 400개에서 전문 복원과 한 글자도 다르지 않았다 |
| 스트리밍, 기본값(`block_only`) | 요청은 가려 보내지만, 답의 토큰은 되돌리지 못한다(LiteLLM 이 고친 글을 버린다) |
| 스트리밍의 도구 호출 인자 | 되돌리지 못한다(LiteLLM 이 스트리밍 도구 호출을 그대로 넘긴다). 도구를 쓰는 앱은 `stream: false` 로 쓰거나 가림 프록시를 쓴다 |
| 도구 호출 · 도구 결과가 든 대화 | 막지 않고 인자를 가려 보낸다. 도구 호출에 다른 키(Gemini 의 `extra_content` 등)가 있어도 같다 |
| 옛 `function_call` 에 가릴 값 | LiteLLM 이 이 필드를 가림에 따로 넘기지 않는다. 가림이 메시지 행에서 찾아 막는다(LiteLLM 이 400 을 돌려준다) |
| 검사할 수 없는 내용(도구 호출 인자의 겹친 키 · 4,300자리 넘는 정수) | 가림이 `BLOCKED` 로 답하고 LiteLLM 이 400 을 돌려준다 |
| 역할 이름 · 글 파트의 `type` 에 가릴 값 | 가림이 `BLOCKED` 로 답한다(돌려줄 자리가 아니다) |
| 글 파트도 도구 호출도 없는 요청(이미지 · 파일만 든 메시지) | **LiteLLM 이 가림을 부르지 않는다.** 첨부와 `tools` 설명이 검사 없이 나간다 |
| 정규 꼴이 아닌 data URL 로 실은 이미지 | 값이 없어도 막힌다(아래 "프록시와 다른 점" 2) |
| 가림 서버가 내려감 | LiteLLM 이 500 을 돌려주고 상류를 부르지 않는다 |

### 경로마다 다른 것

LiteLLM 은 경로마다 다른 것을 가림에 넘기고, 돌려받은 것을 다르게 쓴다. 가림은 요청이 어느 경로로 왔는지
알지 못한다 — 넘겨받은 것에 경로가 없다.

| 경로 | LiteLLM 1.115.0 이 하는 일 | 결과 |
|---|---|---|
| Chat Completions | 글 파트나 도구 호출이 하나라도 있으면 메시지 행을 그대로 넘기고, 가린 글 · 도구 호출 인자를 요청에 옮겨 적는다. 하나도 없으면 부르지 않는다 | **지원한다.** 가려 보내고 되돌린다. 부르지 않은 요청은 검사하지 않는다 |
| Responses API · Anthropic Messages (스트리밍 아님) | 요청을 Chat 모양으로 **바꿔서** 넘긴다. 바꾸면서 빠지는 자리가 있다 | 글과 Anthropic 의 도구 왕복은 가려 보내고 되돌린다. 아래 빈틈이 있다. 스트리밍은 확인하지 않았다 |
| 텍스트 완성(`/v1/completions`) · 임베딩 | 글만 넘긴다(메시지 행이 없다). 응답 쪽은 부르지 않는다 | 가려 보낸다. 텍스트 완성의 답에는 토큰이 남는다 |
| 이미지 생성 · 음성 합성 · rerank | 호출 ID 없이 넘긴다. **이미지 생성은 가린 글을 돌려받고도 원문을 보낸다** | 가릴 값이 있으면 **막는다**(사유 `no_call_id`). 없으면 지나간다 |
| 검열(`/v1/moderations`) | 가드레일을 부르지 않는다 | **검사하지 않는다.** 원문이 그대로 나간다 |

- **Responses API · Anthropic Messages 의 빈틈.** 이 경로에서 가림이 받는 메시지 행은 실제 요청이 아니라
  LiteLLM 이 바꾼 것이다. LiteLLM 이 `texts` 로 옮기지 않는 자리(Responses 의 추론 요약 등)에 든 값은,
  같은 글이 다른 자리에서 `texts` 로 왔으면 가림이 "거기서 검사했다" 로 본다 — 그 자리의 원문은 그대로
  나가고 판정은 `mask` 로 남는다. LiteLLM 이 행에도 보여 주지 않는 자리는 가림이 아예 보지 못한다. 이
  경로들에서 가림이 지키는 것은 **LiteLLM 이 꺼내 준 글**까지다.
- **Responses API 의 도구 왕복.** `function_call` 항목의 인자는 LiteLLM 이 도구 호출로 넘기지 않는다.
  가림이 메시지 행에서 찾아 검사하고, 가릴 값이면 돌려줄 자리가 없어 막는다.
- **호출 ID 가 없는 요청.** 가림은 가린 값을 호출 ID 로 이어 되돌린다. ID 가 없으면 되돌릴 수 없고, 가린
  글이 실제로 쓰이는지도 위 표처럼 경로에 달려 있다. 그래서 가려서 돌려주지 않고 막는다. 음성 합성은
  LiteLLM 이 가린 글을 쓰는 경로지만 같은 규칙으로 막힌다.

### 프록시와 다른 점

1. **게이트웨이가 넘겨준 것만 본다.** 본문 글, 도구 호출, 도구 정의, 메시지 행이다. 요청 최상위의 다른
   필드는 가림에 오지 않는다(`model` 과 요청 헤더의 일부는 오지만 검사하지 않는다). 게이트웨이가 가림을
   부르지 않은 요청은 아예 보지 못한다. 프록시는 요청에 실린 문자열 값을 전부 본다.
2. **돌려줄 수 있는 자리는 본문 글, 도구 호출의 이름 · 인자, 도구 정의뿐이다.** 그 밖의 자리 — 첨부,
   메시지의 다른 필드, 도구 호출의 `id` 같은 다른 키 — 에서 가려야 할 값이 나오면 가린 것을 전할 길이 없어
   **막는다**(사유 `guardrail_unreturnable`). 프록시였다면 가려서 보냈을 텍스트 첨부도 여기서는 막힌다.
   - 역할 이름과 파트의 `type` 도 그 밖의 자리다. 가림이 아는 이름(`user` · `text` 등)이 아니면 그 값을
     검사하고, 가릴 값이면 막는다.
   - **값이 없어도 막히는 첨부가 있다.** 프록시는 정규 꼴이 아닌 data URL 을 정규 꼴로 고쳐서 보낸다
     (해석기마다 다르게 읽히지 않게). 가드레일 서버는 고친 첨부를 돌려줄 길이 없어 그런 첨부를 막는다 —
     패딩(`=`)을 뗀 base64, URL-safe 알파벳(`-` · `_`), `; base64` 처럼 공백이 낀 머리, 대문자 `DATA:`,
     base64 로 싣지 않은 SVG(퍼센트 인코딩 · `;utf8`)가 그렇다. `data:image/png;base64,` 뒤에 표준
     base64 를 붙인 보통 꼴과 원격 주소(`https://`)는 지나간다.
   - LiteLLM 이 본문 글 · 도구 호출로 **옮겨 주지 않은 것**도 여기에 든다. 가림은 메시지 행의 글과 도구
     호출이 `texts` · `tool_calls` 에 실제로 왔는지 맞춰 보고, 오지 않은 것은 따로 검사해 가릴 값이면
     막는다. 옛 `function_call` 필드, 문자열도 배열도 아닌 `content` 가 그렇다.
   - 도구 호출은 이름과 인자가 같으면 같은 호출로 본다(LiteLLM 이 두 사본에 서로 다른 키를 붙인다). 행
     쪽에만 있는 나머지 키는 따로 검사한다.
   - 검사할 수 없는 모양의 내용(도구 호출 인자의 겹친 키 · 읽을 수 없이 긴 수, 가림이 예약한 글자 U+E000
     등)도 막는다. 사유는 `request_uninspectable` 이다. 프록시는 같은 요청을 400 으로 거절한다. 목록의
     모양이 틀린 호출(문자열이 아닌 글 등)도 같은 사유로 막는다.
   - 판정으로 답하는 것은 본문을 읽고 요청 쪽인지 응답 쪽인지(`input_type`)를 안 뒤부터다. 그 전의 거절은
     HTTP 오류다 — 틀린 키(401), 다른 출처의 브라우저 요청(403), 다른 경로(404), 8MiB 를 넘는 호출(413),
     JSON 객체로 읽을 수 없는 본문과 모르는 `input_type`(400). 게이트웨이가 이 오류를 어떻게 다루는지는
     위 `fail_on_error` 에 있다.
   - 검사하다 예상하지 못한 오류가 나도 500 이 아니라 `BLOCKED` 로 답한다(사유 `inspection_failed`). 오류의
     종류는 표준 오류에 한 번 찍힌다.
   - 한 호출에 실린 항목(글 · 도구 호출 · 도구 정의 · 이미지 · 메시지 행과 그 안의 파트)이 8,192개를 넘으면
     검사하지 않고 막는다(사유 `too_many_parts`).
   - 가릴 값이 있는데 호출 ID 가 없으면 막는다(사유 `no_call_id`) — [경로마다 다른 것](#경로마다-다른-것).
3. **가린 값은 호출 ID 와 호출자의 키로 이어진다.** 요청에서 가린 값을 메모리에 두고, `litellm_call_id` 와
   LiteLLM 이 알려 주는 키 해시(`request_data.user_api_key_hash`)가 모두 같은 응답에서 되돌린다.
   - 호출 ID 는 비밀이 아니고 클라이언트가 정할 수도 있다(LiteLLM 은 요청 헤더 `x-litellm-call-id` 를 받아
     쓴다). 그래서 ID 만으로는 묶지 않는다 — 다른 키의 사용자가 남의 ID 로 보내도 그 값에 닿지 않는다.
     ID 의 모양은 가리지 않는다(UUID 가 아니어도 묶는다). 기록에는 UUID 모양일 때만 적는다.
   - 같은 키가 같은 호출 ID 를 다시 쓰면 한 볼트를 잇는다. 키 하나를 여럿이 나눠 쓰거나 게이트웨이에
     인증이 없어 키 해시가 오지 않으면, 가림은 그 사용자들을 구분하지 못한다.
   - 마지막으로 쓴 뒤 15분(`--vault-ttl`)이 지나면 버린다. 쓰는 동안은 늘어나지만 만든 뒤 1시간을 넘기지는
     않는다(`--vault-ttl` 을 1시간보다 길게 주면 그 값까지다). 볼트가 1,024개를 넘거나 값이 모두 합쳐
     10만 개를 넘으면 오래 쓰지 않은 것부터 버리고, 한 호출의 값이 2만 개를 넘으면 그 호출의 값은 두지
     않는다. 이 상한은 호출자를 가리지 않고 서버 전체에 하나다 — 한 사용자가 요청을 많이 보내면 다른
     사용자의 볼트가 밀려나고, 그 답에는 토큰이 남는다.
   - 버린 뒤에는 답에 토큰이 남는다. 스트리밍 중간에 버려지면 LiteLLM 이 그 스트림을 끊는다. 가려서
     보냈는데 값을 두지 못한 요청은 이벤트에 `vault_not_kept` 로 남는다.
   - 시간이 되기 전에 버린 호출(밀려났거나 값이 너무 많았다)의 ID 로 요청이 또 오면, 그 볼트가 살아 있었을
     동안은 값을 두지 않는다(`vault_not_kept`). 새로 두면 `<PHONE_1>` 부터 다시 세어, 늦게 온 앞 요청의
     답이 새 값으로 되돌려진다. 이 표시는 4,096개까지 둔다 — 그보다 많은 호출이 밀려난 뒤에는 이 보호가
     닿지 않는 ID 가 생긴다.
4. **역할은 맞을 때만 쓴다.** LiteLLM 이 준 본문 글과 메시지 행이 차례대로 정확히 맞으면 그 역할
   (`system` · `user` · `tool` …)로 검사하고, 하나라도 어긋나면 모두 `user` 로 검사한다. LiteLLM 에서
   시스템 · 도구 메시지를 검사에서 빼도록 설정하면 가림은 그 글을 보지 못한다.
5. **사용자 정보는 검사하지도 적지도 않는다.** LiteLLM 이 함께 보내는 사용자 ID · 전자우편은 읽지 않는다.
   키 해시 하나만 볼트를 묶는 데 쓰고(메모리에만), 기록에는 남기지 않는다.
6. **답은 되돌리기만 한다.** 답의 내용은 검사하지 않는다(프록시와 같다). 감사 이벤트는 요청 쪽 호출에만
   남고, 응답 쪽 호출은 메트릭으로만 센다. 되돌리다 오류가 나면 답을 그대로 두라고 답한다(토큰이 남는다 —
   `restore_failed`). 답의 도구 호출 인자가 읽을 수 없는 JSON 이면 그 인자는 건드리지 않는다.
7. **세그먼트 상한에 먼저 닿는다.** 가림은 받은 것을 본문 글마다 한 행, 도구 호출 한 행, 메시지마다 나머지
   한 행으로 옮겨 검사한다. 도구를 많이 쓰는 긴 대화는 프록시보다 먼저 64행(`limits.max_segments`)을 넘어
   판정이 `warn`(`segment_cap_exceeded`)이 된다. 막지는 않는다.

### 띄우는 자리

- 기본은 `127.0.0.1:8082` 이다(8081 은 이 저장소의 L2 `llama-server` 예시가 쓴다). 게이트웨이와 같은 기기 · 같은 파드에 둔다.
- 다른 호스트에서 닿아야 하면 `GARIM_GUARDRAIL_API_KEY` 가 있어야 뜬다. 이 서버에 직접 닿는 쪽은 호출 ID 와
  키 해시를 스스로 적어 보낼 수 있다 — 둘 다 비밀이 아니다(호출 ID 는 게이트웨이가 응답 헤더와 로그에
  싣는다). 게이트웨이만 닿게 둔다.
- 키는 환경 변수로만 받는다(명령줄 인자는 프로세스 목록에 보인다). 루프백이 아닌 주소에는 16자보다 짧은
  키로는 뜨지 않는다. 통신은 평문 HTTP 다 — 사설망에 두거나
  TLS 를 앞에 세운다.
- `--observe` 로 띄우면 판정과 상관없이 — 검사할 수 없는 내용이어도 — "그대로 보내라" 고 답한다.
