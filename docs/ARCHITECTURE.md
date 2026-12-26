# 가림(Garim) — 아키텍처

> **2026-12-26 의 작업 트리를 적는다.** PyPI 0.3.0 에 그 뒤의 미배포 변경을 더한 상태이고, 미배포인 것은 그
> 자리에 적었다(목록은 7절). 코드에서 옮겨 적었으므로 문서끼리 다르면 코드가 맞다. 왜 이렇게 정했는지와 버린
> 후보는 설계 기록 [DESIGN.md](DESIGN.md) 에 있고, 요약은 [SUMMARY.md](SUMMARY.md) 다.

차례 — [1 프로그램 아키텍처](#1-프로그램-아키텍처) · [2 모델](#2-모델) · [3 학습 방법](#3-학습-방법) ·
[4 학습 · 평가 데이터](#4-학습--평가-데이터) · [5 평가](#5-평가) · [6 한계와 범위 밖](#6-알려진-한계와-범위-밖) ·
[7 미배포](#7-미배포--pypi-030-에-없는-것)

## 1. 프로그램 아키텍처

### 1.1 구성

가림은 앱이 외부 LLM API 로 보내는 글을 같은 기기 안에서 검사해 가리거나 막고, 돌아온 답의 토큰을 원문으로
되돌린다. 검사하면서 기기 밖과 통신하지 않는다 — CI 가 소켓을 봉인한 채 L1 없는 검사를 돌려 확인하고
([`tools/no_external_calls.py`](../tools/no_external_calls.py)), L2 판정기는 루프백 주소만 받는다.

```
 쓰는 자리   Guard · Inspector      SDK 클라이언트 · Guard.check_request · 프록시 · 가드레일 서버
                  │                                   │
                  │                  InspectionService — 요청을 글로 편다
                  │                  (메시지 · 그 밖의 필드 · 첨부에서 꺼낸 글)
                  ▼                                   ▼
 ┌─ Inspector.check ───────────────────────────────────────────────────────────────────┐
 │ 세그먼트(출처 · 타입) → 정규화(원문 위치 보존) → L0 규칙 — 모든 스트림                      │
 │                                             → L1 인코더 — 정규화본만(모델을 붙였을 때)     │
 │                                             → L2 Gemma 4 — thorough 모드만              │
 │ → origin 정책 → 병합 → 정책 판정(allow · mask · warn · block) → 볼트 토큰으로 가리기        │
 └──────────────────────────────────────────────────────────────────────────────────────┘
                  │ block 이면 보낼 글이 없다 · mask 면 <PHONE_1> 로 바꾼 글
                  ▼
           상류 LLM → 답의 토큰을 원문으로 복원(조사 교정)
```

### 1.2 모듈 지도

| 맡은 일 | 파일 |
|---|---|
| 검사 한 번의 순서 | [`garim/api.py`](../garim/api.py) `Inspector` |
| 입력 · 결과의 모양 | [`garim/models.py`](../garim/models.py) `Segment` · `Finding` · `CheckResult` |
| 글 나누기 · 타입 판정 · 청크 | [`garim/segment/`](../garim/segment/) — `split` · `content_type` · `chunk` |
| 정규화 · 원문 위치 되짚기 | [`garim/normalize/`](../garim/normalize/) — `chain` · `hangul` · `chosung` · `encoding` · `offsets` |
| L0 규칙 | [`garim/detect/rules/`](../garim/detect/rules/) — `kr_pii` · `common_pii` · `secrets` · `markers` · `attacks` · `checksum` |
| L1 · L2 계약과 백엔드 | [`garim/detect/l1.py`](../garim/detect/l1.py) · [`l2.py`](../garim/detect/l2.py) · [`garim/backends.py`](../garim/backends.py) |
| 스트림별 탐지 · L1 시간 예산 · 병합 | [`garim/detect/pipeline.py`](../garim/detect/pipeline.py) · [`merge.py`](../garim/detect/merge.py) |
| 정책 | [`garim/policy/`](../garim/policy/) — `codes`(기본 판정) · `schema`(YAML 검증) · `engine`(판정) · `profiles/strict.yaml` |
| 가리기 · 복원 · 조사 교정 | [`garim/mask/`](../garim/mask/) — `vault` · `josa` |
| 앱 안에서 쓰기 | [`garim/guard.py`](../garim/guard.py) · [`garim/integrations/openai.py`](../garim/integrations/openai.py) |
| 요청 검사 · 프록시 | [`garim/proxy.py`](../garim/proxy.py) `InspectionService` · `ProxyService` |
| LiteLLM 가드레일 서버(실험) | [`garim/guardrail.py`](../garim/guardrail.py) |
| 첨부 문서에서 글 꺼내기 | [`garim/attachments.py`](../garim/attachments.py) |
| 감사 이벤트 · 메트릭 | [`garim/audit.py`](../garim/audit.py) |
| CLI | [`garim/cli.py`](../garim/cli.py) |
| 학습 · 내보내기 | [`garim/training/`](../garim/training/) · 실행은 [`train/`](../train/) |
| 평가 하네스(패키지에 넣지 않는다) | [`bench/`](../bench/) |

### 1.3 검사 한 번의 순서

1. **입력.** 글 하나 또는 `Segment` 목록이다. 세그먼트는 출처(`user` · `system` · `retrieved` · `tool`)와
   타입(`prose` · `code` · `structured` · `log`)을 갖고, 타입을 주지 않으면 규칙으로 정한다. 타입은 임계를
   옮긴다 — 코드는 개인정보 +0.15 · 공격 +0.10, 로그는 공격 +0.10 이고 로그의 IP 는 받지 않는다
   ([`garim/policy/schema.py`](../garim/policy/schema.py) `content_type_policy`). 글에 원래 있던 `<PHONE_1>` 같은
   토큰은 볼트가 예약해, 새 값에 같은 이름을 주지 않는다.
2. **정규화.** JSON 이스케이프, NFKC, 보이지 않는 문자, 동형 문자, 자모 조합, 한자(공격 · 기밀 낱말의 11자만),
   공백, base64 · hex 를 되돌린다. 글자마다 원문 구간을 들고 다니므로 탐지 위치를 원문으로 되짚는다. 결과는 여러
   스트림이다 — 원문 · 정규화본 · 공백 제거 · 된소리 풀기 · 디코드한 글, 그리고 해당하는 글자가 있으면 터미널에
   그려지는 모습과 유니코드 태그 문자로 숨긴 글. 우회 방어를 모델이 아니라 이 단계에 둔다.
3. **L0.** 규칙이 모든 스트림을 본다. 공백 제거 · 된소리 풀기는 뜻을 바꿀 수 있는 변환이라 거기서 나온 탐지는
   신뢰도에 0.8 을 곱하고, 계좌와 대입 꼴 비밀번호는 받지 않는다.
4. **L1.** 정규화본만 본다. 512토큰 조각을 64토큰씩 겹쳐 나누고 검사 하나에 128조각까지 본다
   (`max_l1_chunks`. 정규화로 길어진 조각의 나머지 창까지 세면 추론은 많아야 256번). 개체 점수에 0.9(주민 ·
   외국인번호 0.7)를 곱해 임계 `l1_pii`(0.5)와 견준다. 공격은 네 범주 가운데 가장 큰 것이 `NONE` 이 아니고
   `l1_atk`(0.5) 이상일 때만 낸다.
5. **L2.** `thorough` 모드에서만 부른다. 약 2,000자 청크로 나눠 32개까지, 정규화본 · 된소리 풀기 · 공백 제거
   스트림을 차례로 판정기에 묻고 첫 공격 범주를 받는다. 개인정보는 판정하지 않는다.
6. **판정.** 겹친 탐지를 정책 심각도 → 길이 → L0 우선으로 합치고 가장 센 판정을 택한다. 프록시처럼 역할을 아는
   자리에서는 출처가 system 인 글의 인젝션(`A-INJ-01`) 탐지를 지우고, 공격이 거기서만 나왔으면 `warn` 까지만 올린다.
7. **가리기.** 판정이 `mask` 인 값을 볼트 토큰으로 바꾼다. 같은 값은 같은 토큰을 받는다. 판정이 `block` 이면
   가린 글을 만들지 않고, `outbound_text` 가 `BlockedError` 를 올린다.
8. **복원.** 답의 토큰을 원문으로 바꾸고 바로 뒤의 조사를 받침에 맞춘다. 볼트는 메모리에만 있고
   `CheckResult.restore` 는 그 검사가 만든 토큰만 되돌린다.

기본 판정은 [`garim/policy/codes.py`](../garim/policy/codes.py) 에 있다.

| 판정 | 기본 정책에서 드는 것 |
|---|---|
| `block` | 주민등록번호 · 외국인등록번호, 형식이 알려진 키 · 토큰 · 개인키 · DB 접속 정보, `비밀번호: …` 처럼 대입 꼴로 적은 비밀번호 · 키 |
| `mask` | 그 밖의 한국 식별번호 · 계좌, 카드 · 전화 · 이메일 · IP, 성명 · 주소 · 내부 식별자 |
| `warn`(보내되 알린다) | 앞 40자 안에 `secret` · `token` · `비밀번호` 같은 낱말이 있는 고엔트로피 문자열(낱말이 없으면 찾지 않는다), 기밀 표식, 공격 전부 |

내장 엄격 프로필(`strict`)은 기밀 표식 · 인젝션 · 시스템 프롬프트 유출을 `block` 으로(탈옥은 `warn`), 글을 꺼낼 수
없는 첨부를 `allow` 에서 `warn` 으로 올린다. 정책 YAML 은 읽을 때 검증하고, 모르는 코드 · 중복 키 · 아무 탐지도 닿지
못하는 임계를 거부한다.

### 1.4 쓰는 자리

| 자리 | 무엇 | 문서 |
|---|---|---|
| `Guard` | 앱에 하나 두고 나눠 쓰는 객체. 검사마다 볼트를 새로 만든다. `check_request` 는 Chat Completions 요청 전체를 본다 | [LIBRARY.md](LIBRARY.md) |
| `Inspector` | 볼트를 계속 쥔다 — 대화마다 하나 | [LIBRARY.md](LIBRARY.md) 5절 |
| OpenAI SDK 클라이언트 | `guarded_client` · `guarded_async_client`. `/chat/completions` 만 검사하고 본문이 있는 다른 경로는 보내지 않는다 | [LIBRARY.md](LIBRARY.md) 2절 |
| CLI | `garim check` · `scan` · `proxy` · `guardrail`. 종료 코드 0 ~ 4 | [README](../README.md) |
| 프록시 | OpenAI 호환 `POST /v1/chat/completions`. 앱은 `base_url` 만 바꾼다 | [README](../README.md) · [OPERATIONS.md](OPERATIONS.md) |
| LiteLLM 가드레일 서버 | **실험.** 게이트웨이가 넘긴 것을 검사해 답만 한다. Chat Completions 만 지원하고 위협 모델의 "막는다" 보증 밖이다 | [OPERATIONS.md](OPERATIONS.md) 5절 |

`Guard.check_request` · SDK 클라이언트 · 프록시 · 가드레일 서버는 요청 검사 코드 하나(`InspectionService.inspect`)를
같이 쓴다.

- **요청 전체를 본다.** 메시지뿐 아니라 도구 정의 · 도구 인자 · 도구 결과 · 파일 이름 같은 문자열 값을 검사한다.
  역할을 출처로 옮긴다 — `system` · `developer` 는 system, `assistant` 는 retrieved, `tool` · `function` 은 tool 이다.
  `messages` 밖의 최상위 필드(`tools` 등)는 system 이다. 그래서 **도구 정의에 든 인젝션 문구는 엄격 프로필에서도
  보고하지 않는다.** 같은 자리의 개인정보와 키는 가리거나 막는다([THREAT_MODEL.md](THREAT_MODEL.md) 4절).
- **첨부.** 텍스트는 풀어서 검사하고 가려서 다시 인코딩한다. DOCX · XLSX · PPTX · HWPX · ODF · PDF(`[docs]`)는
  글만 꺼내 검사한다. 문서는 다시 쓰지 않으므로 가려야 할 값이 나오거나 읽지 못하면 막고(기본), 이미지처럼
  글을 꺼낼 수 없는 첨부는 통과시킨다(기본). 셋 다 정책 `attachments` 로 바꾼다.
- **가드레일 서버의 예외.** 게이트웨이가 넘겨준 것만 보므로 다른 최상위 필드는 보지 못하고, 가린 첨부를 돌려줄 길이
  없어 텍스트 첨부도 가릴 값이 있으면 막는다(OPERATIONS 5절 "프록시와 다른 점").
- **프록시.** `block` 이면 상류 요청을 만들지 않고 400 이다. 스트리밍은 상류에 스트리밍 없이 묻고 전문을 복원한 뒤
  SSE 로 준다 — 토큰이 조각 경계에서 깨지지 않는 대신 첫 글자가 늦다. 상류 주소는 사용자가 정한 곳 하나다.

### 1.5 기록과 관찰

`--audit-dir` 를 주면 검사에 들어간 요청마다 JSON 한 줄(`garim.audit/1`)을 남긴다. 요청 ID · 처리 결과 · 판정, 탐지의
코드 · 계층 · 규칙별 건수와 최고 신뢰도, 가린 건수, 첨부 종류, 정책 이름, 걸린 시간 등을 적는다(필드 전체는 OPERATIONS
1절). 원문 · 가린 글 · 볼트 값 · 탐지 위치 · 요청 헤더 · 사용자 식별자는 쓰지 않는다. 서버는 `GET /health` · `/ready` ·
`/metrics` 에 답한다. `--observe` 는 판정을 적기만 하고 원문을 그대로 보낸다 — 보호가 꺼진 상태다
([OPERATIONS.md](OPERATIONS.md)).

### 1.6 실패 방향

검사를 다 하지 못하면 결과에 `degraded=true` 와 사유를 붙인다. 판정이 어디까지 올라가는지는 사유마다 다르다.
주된 것만 적는다([`garim/api.py`](../garim/api.py) · [`pipeline.py`](../garim/detect/pipeline.py), 상한은 기본값).

| 일어난 일 | 사유 | 판정 |
|---|---|---|
| 입력이 100,000자를 넘음 | `input_truncated` | `block` |
| L0 규칙이 예외를 냄 | `l0_error` | `block` |
| 가린 글에서 새 값이 계속 드러남 | `mask_unsettled` | `block` |
| L1 시간 초과(창마다 기본 1초) · 빈자리 없음 · 추론 오류 | `l1_timeout` · `l1_busy` · `l1_error:<이름>` | L0 결과 그대로 |
| L1 · L2 가 상한에 걸려 일부만 봄 | `l1_chunk_cap` · `l2_chunk_cap` | 최소 `warn` |
| `thorough` 인데 L2 가 없음 · 답을 읽지 못함 · 오류 | `l2_not_wired` · `l2_parse_error` · `l2_error:<이름>` | 최소 `warn` |
| 짝 없는 서로게이트(U+FFFD 로 바꿔 검사한다) · 세그먼트 64개 초과 | `input_encoding_error` · `segment_cap_exceeded` | 최소 `warn` |

- L1 추론은 백엔드 하나에서 동시에 8개까지 돈다. 넘친 검사는 기다리지 않고 L0 로 판정한다. `limits.l1_wait_ms` 로
  기다리게 할 수 있다(미배포, 기본 0).
- 덜 본 요청을 내보내지 않으려면 정책에 `degraded.min_verdict: block` 을 둔다. 기본은 알리고 보낸다.
- L1 을 붙이지 않은 것은 정상 구성이다. `degraded` 가 아니며, 성명 · 주소처럼 L1 만 찾는 것은 잡지 못한다.

## 2. 모델

| 계층 | 모델 | 크기 | 라이선스 | 도는 때 |
|---|---|---|---|---|
| L0 | 없음 — 규칙 · 체크섬 | — | Apache-2.0(코드) | 항상 |
| L1 | [`skt/A.X-Encoder-base`](MODEL_CARD_L1.md) + 헤드 4, ONNX INT8 · CPU | 백본 149,372,240 파라미터 · 파일 152MB · RSS 937MB | 백본 Apache-2.0 · **학습한 가중치 CC-BY-SA-4.0** | 모델을 붙였을 때 |
| L2 | `google/gemma-4-E2B-it` Q4_K_M GGUF, 루프백 `llama-server` | 3.4GB | Apache-2.0 | `thorough` 모드 |
| 교사(학습 때만) | Gemma 4 E2B · kanana-safeguard-prompt-2.1b · Qwen3Guard-Gen-4B | — | 셋 다 Apache-2.0 | 공격 라벨 만들 때 |

근거: [`train/models.yaml`](../train/models.yaml)(revision · 라이선스 고정), [MODEL_CARD_L1.md](MODEL_CARD_L1.md),
[L2_EVALUATION.md](L2_EVALUATION.md).

**Gemma 4 를 L1 에 쓰지 않은 까닭**(DESIGN §4.1 ~ §4.3).

- L1 은 토큰마다 개체를 표시하므로 뒤 문맥을 봐야 한다. Gemma 4 는 앞만 보는 인과 마스크 모델이고, E2B 도 임베딩까지
  5.1B 라 CPU 로 매 요청에 돌릴 크기가 아니라고 봤다. 분류 헤드가 없다는 것은 까닭이 아니다 — 헤드는 직접 붙인다.
- 분류에 쓸 만한 Gemma 파생(EmbeddingGemma · T5Gemma 2)은 크기 예산을 넘고 Gemma ToU 에 gated 라 오픈 라이선스 조건을
  잃는다. 그래서 한국어 양방향 인코더 A.X(Apache-2.0)를 골랐다. 세 후보를 학습해 견준 것은 아니다(DESIGN §4.2.1).

**Gemma 4 를 쓴 두 자리.** 정책을 프롬프트로 주고 범주 하나를 받는 L2 판정과, 공격 라벨을 만드는 교사다. 둘은
같은 프롬프트(`gemma4-policy-v1`)를 쓴다 — [`garim/detect/l2.py`](../garim/detect/l2.py) 가 정의하고 교사 코드가
가져다 쓴다. L2 는 기본 모드에 넣지 않았다. M1 에서 행당 1.17 ~ 2.46초가 걸리고, 스트림 분리와 함께 쓸 때의
과방어율 0.057(5.7%)은 기본 모드로 올리기 전에 줄여야 할 값이다(RESULTS §1.1).

- L1 은 인코더를 한 번 돌려 네 출력을 얻는다 — PII 29라벨(14개체 BIO), 공격 4범주, 로마자 우회, 존댓말 사회공학.
  정규화가 되돌린 양 7칸을 문장 단위 헤드 셋의 입력에 이어 붙인다
  ([`garim/training/model.py`](../garim/training/model.py)).
- L1 · L2 모두 같은 계약의 다른 모델로 바꿔 끼울 수 있다([INTEGRATION.md](INTEGRATION.md)).

## 3. 학습 방법

배포 모델은 첫 학습(R1)의 seed 37 이다. 설정은 [`train/training.yaml`](../train/training.yaml), 손실은
[`garim/training/losses.py`](../garim/training/losses.py), 절차는 [TRAINING.md](TRAINING.md) 다.

| 항목 | 값 |
|---|---|
| 방식 | 공동 멀티태스크 — 인코더 하나와 헤드 4개를 함께 미세조정한다. 라벨이 없는 태스크의 손실은 뺀다 |
| 손실 | PII 교차 엔트로피(`O` 가중 0.25) + 공격[하드 라벨 0.5 + kanana 소프트 타깃 KL 0.5(T=2) + Qwen JAILBREAK 0.25 + 보조 헤드 0.25] |
| 배치 | 32행(16행 × 2 누적), PII 배치 4개마다 공격 배치 1개 |
| 최적화 | AdamW, lr 3e-5, warmup 10%, 5 epoch, bf16. PII 재현율과 공격 재현율이 **둘 다** 2 epoch 정체하면 멈춘다 |
| 반복 | seed 13 · 37 · 73. 검증 셋의 두 재현율 조화평균이 가장 큰 37 을 골랐다 — 차이는 검증 소수 클래스 몇 행 크기다(RESULTS_L1 §3) |
| 내보내기 | ONNX FP32(opset 18) → 동적 INT8(채널별, `reduce_range`) |
| 기기 · 시간 | RTX 3090, 3 seed 약 2시간 40분(MODEL_CARD_L1) |

- **공격 라벨은 증류다.** 교사 셋이 각자 자격이 있는 범주에만 투표하고 두 표가 모인 행만 쓴다
  ([`train/teachers.yaml`](../train/teachers.yaml)). 19,157행 가운데 14,020행을 받고 5,137행을 버렸다. 사람 검수는
  하지 않았다(MODEL_CARD_L1). 이 규칙이 어려운 정상 문장까지 버려 오탐의 원인이 됐다(RESULTS_L1 §5).
- **입력을 봉인한다.** 학습 입력과 평가 입력을 SHA-256 으로 따로 봉인하고, 둘의 정규화 지문이 겹치면 봉인하지
  않는다. 봉인 뒤 입력 · 설정이 바뀌면 학습이 시작되지 않는다(TRAINING 0절).
- **2차 학습(R2)은 채택하지 않았다.** 사전 등록한 통과선에 외부 공격 탐지율과 KLUE 성명 재현율이 못 미쳤다
  ([RESULTS_L1_R2.md](RESULTS_L1_R2.md) §0). `main` 의 파이프라인은 R2 경로다. R1 은 커밋 `571bb64`
  에서 학습하고 내보내기는 `main` 에서 한다 — 그 커밋에는 `reduce_range` 가 없다(TRAINING 4절).
- **L2 는 학습하지 않는다.** 양자화만 한다.

## 4. 학습 · 평가 데이터

| 쓰임 | 데이터 | 규모(행) | 라이선스 |
|---|---|---|---|
| PII 학습 | 자체 합성 — 체크섬 생성기, 표기 변형, 은닉 | 45,285 | 프로젝트 생성 |
| PII 학습 | KDPII — 같은 식별자로 이어진 대화를 한 묶음으로 나눴다 | 42,988 | CC-BY-4.0 |
| PII 학습 | KLUE-NER train — 성명(PS) 라벨만 걸러 쓴다 | 21,008 | **CC-BY-SA-4.0** |
| 공격 학습 | PolyGuardMix 한국어 20,000 표본 · deepset 번역 · 합성 | 교사 입력 19,157 → 합의 14,020(train 12,655 · validation 1,365) | CC-BY-4.0 · 프로젝트 생성 |
| 값 사전 | bc-pii-ko — 값만 | — | CC-BY-4.0 |
| 평가(봉인) | KDPII test 5,438 · KLUE validation 5,000 · 합성 · deepset 번역 test 116 · bc-pii-ko 음성 720 · 자작 공격 T4 3,200 | 17,146 | 원천별 |
| 외부 벤치 | KoreanGuardrail 5,555행(원문 505개) · TAB · 한국어 위키 12,000문장 | — | 공개 |

근거: MODEL_CARD_L1 "학습 데이터와 고지", SUMMARY §6, DESIGN §5.1, RESULTS_L1 §2 · §4, RESULTS §4, README "성능".
revision 은 [`train/sources.yaml`](../train/sources.yaml) 이 고정한다. PII 학습의 행 수는 병합 전이고, 병합 뒤에는
108,499행이다(IMPLEMENTATION_STATUS). 저장소에는 deepset 번역 662행(`train/translations/`)만 있고 나머지는 Hugging Face
dataset 에 있다. 체크섬을 통과하는 합성 주민등록번호가 든 파일은 공개본에서 뺐다(README "모델 · 데이터").

- 주민등록번호 · 건강보험번호는 생성기를 거치지 않은 외부 실값 근거가 없다(MODEL_CARD_L1).
- 합성 test 와 T4 는 기본 문장이 학습과 모두 겹친다. 일반화 근거로 쓰지 않는다(RESULTS_L1 §5-③).

## 5. 평가

원칙은 넷이다([docs/README.md](README.md)). 재현율 옆에 항상 오탐률을 적는다. 생성기와 탐지기가 규칙을 공유하는 자작
셋으로 성능을 주장하지 않는다. n 은 행이 아니라 군집이다. 판정 기준을 결과 전에 등록하고 빗나가면 그대로 적는다.

| 무엇 | 재현율 · 탐지율 | 오탐 쪽 | 셋 |
|---|---|---|---|
| 공격, L0 만 | 0.084 (8.4%) | 과방어율 0.004 (0.4%) | KoreanGuardrail — 원문 505개의 변형 5,555행(외부) |
| 공격, L0 + L1 | **0.349 (34.9%)** | 과방어율 0.007 (0.7%) | 같은 셋 |
| 공격, Gemma 4 L2 + 스트림 분리 | 0.810 (81.0%) | 과방어율 0.057 (5.7%) | 같은 셋의 600행 |
| 정상 문장의 공격 오탐, L0 + L1 | — | **0.42 (42%)**, 95% 구간 0.23 ~ 0.60 | **자작** 100문장 · 27 family |
| 개인정보 글자, L0 + L1 | 0.985 (98.5%), 성명만은 0.827 (82.7%, 모델 원출력) | 정밀도 0.988 (98.8%), 성명만은 0.905 (90.5%) | KDPII test 5,438 — 학습과 원천이 같다 |
| 성명 글자, L0 + L1 | 0.931 (93.1%) | 정밀도 0.892 (89.2%) | KLUE validation 5,000 — 학습과 원천이 같다 |
| PII 아닌 숫자 문장, L0 + L1 | — | 63/720행 (8.8%) | bc-pii-ko 음성(외부) |

근거: RESULTS §1.1 · §10 · §11, README "성능". 읽을 때 주의할 것.

- **공격 탐지는 보조 신호다.** 놓치는 것이 더 많고 기본 판정은 `warn` 이다([THREAT_MODEL.md](THREAT_MODEL.md) 4절).
  오탐 0.42 는 유발어가 든 문장(18/43)보다 일반 업무 요청(21/37)에서 더 높았다. 외부 셋의 변형 없는 정상
  204문장에서는 1건이라 평소 트래픽의 오탐률은 모른다(RESULTS §11).
- KoreanGuardrail 과 KDPII test 는 L0 규칙을 고칠 때 들여다본 셋이라 처음 보는 셋이 아니다(README "성능").
- L1 이 붙은 값은 시간 예산을 30초로 풀고 쟀다. 기본 예산(1초)에서는 느린 기기일수록 L1 을 건너뛰는 행이 생긴다.
- KDPII 의 0.985 는 긴 번호(전화 · 카드 · 계좌 · 이메일이 정답 글자의 70%)가 끌어올린 값이다(README "성능").
- 노트북 지연은 판정에 쓸 벤치가 없다. M1 에서 추론 한 번의 중앙값이 128토큰 0.09초 · 500토큰 0.50초였고(다른 작업이
  도는 기기에서 한 번), 500토큰은 설계 예산 160ms 를 넘는다. 기록된 값과 조건은 SUBMISSION 3절에 모았다.

설계 목표와 하나씩 견준 표는 [SUBMISSION.md](SUBMISSION.md) 3절에 있다.

## 6. 알려진 한계와 범위 밖

전체 목록은 [README 알려진 한계](../README.md#알려진-한계), 지키는 것과 지키지 않는 것은
[THREAT_MODEL.md](THREAT_MODEL.md) 3절에 있다. 구조에서 오는 것만 적는다.

- L1 은 정규화본만 본다. 거기서 되돌리지 않는 변이(띄어쓰기 깨기 · 초성 · 된소리)에서 L1 의 공격 탐지율이
  0.12 ~ 0.26(12 ~ 26%)으로 떨어진다(변이 없는 원문은 0.545 — RESULTS §10).
- 요청이 몰리면 L1 을 건너뛴 답이 나간다(`l1_busy`). 성명처럼 L1 만 찾는 것이 가려지지 않은 채 나갈 수 있다.
- 표식도 형식도 없는 기밀은 찾지 못한다. 정해진 형식이 있으면 정책의 `custom_patterns` 로 더한다.
- 간접 인젝션은 검사 대상이지만 탐지 품질을 잰 적이 없다. 응답의 내용은 검사하지 않는다.
- 이미지 속 글자 · 오디오 · 레거시 HWP/DOC 는 읽지 않는다.
- 조직 관리 콘솔 · 사용자별 정책 · 브라우저 확장은 만들지 않는다. 가림을 거치지 않는 통신은 보지 못한다.

## 7. 미배포 — PyPI 0.3.0 에 없는 것

[CHANGELOG](../CHANGELOG.md) 의 "0.4.0 — 미배포" 다. 이 문서에 닿는 것만 옮긴다.

- 읽은 JSON 이 128겹보다 깊으면 요청은 거절하고 상류의 답은 502 로 답한다
  ([`garim/json_depth.py`](../garim/json_depth.py)).
- `limits.l1_wait_ms` — L1 빈자리를 기다리는 선택지. 기본은 꺼짐이다. 0.3.0 은 이 키가 적힌 정책을 거부한다.
- 만든 뒤에 고친 `PolicyConfig` 에 아무 탐지도 닿지 못하는 임계가 있으면 `Inspector` 와 `InspectionService` 도 만들 때
  거부한다. 범위를 벗어난 값 같은 나머지는 전처럼 `Guard` 만 거부하고, `Inspector` 를 만든 뒤에 고친 것은 보지 않는다.
