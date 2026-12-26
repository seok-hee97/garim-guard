# 가림(Garim)

**앱 · 챗봇이 외부 LLM API(Gemini · OpenAI 등)로 프롬프트를 보내기 전에, 한국어 개인정보 · 자격증명 ·
기밀 표식과 프롬프트 공격을 사용자 기기 안에서 찾아 가리거나 막는 오픈소스 검사기.**
검사기 자체는 어떤 데이터도 기기 밖으로 보내지 않는다.

> 상태: 연구 프로토타입(2026-10). 규칙 계층(L0) · 학습된 L1 모델 · Gemma 4 판정기(L2) · CLI · OpenAI 호환
> 프록시가 동작한다. 수치의 근거와 한계는 [docs/](https://github.com/seok-hee97/garim-guard/blob/main/docs/README.md)에 전부 있다.

```
[내 앱]  시스템 프롬프트 + 사용자 입력 + RAG 문서 + 도구 호출
   │
   ▼
┌─ 가림 (로컬) ──────────────────────────────────────────────────────────┐
│ L0  규칙 · 7단계 가역 정규화 · 체크섬             항상 · 짧은 글 수 ms        │
│ L1  한국어 인코더 + 헤드 4 (PII NER · 공격 4-way · 보조 2)   ONNX INT8 · CPU   │
│ L2  Gemma 4 E2B 판정기 (thorough 모드, 루프백 llama-server)                   │
│ 판정  allow / mask / warn / block  ·  볼트(가역 토큰 <PHONE_1>)                │
└────────────────────────────────────────────────────────────────────────┘
   │  block 이면 보내지 않음 · mask 면 가린 채로
   ▼
 Gemini · OpenAI API ──▶ 응답의 토큰을 원문으로 복원(조사 교정 포함) ──▶ [내 앱]
```

- **찾는 것** — 주민등록번호(체크섬 + 생년월일 · 성별 정합) · 외국인등록번호(정합 + `외국인등록번호` 같은 근접 앵커), 여권 · 운전면허 · 사업자 · 계좌 등
  한국 식별번호, 카드 · 전화 · 이메일, 성명 · 주소(L1), 클라우드 · 결제 · 국내 플랫폼 키, 문서 머리의 기밀
  표식(`대외비` · `「대외비」` 단독 줄, `보안등급: 기밀`), 인젝션 · 간접 인젝션 · 탈옥 · 시스템 프롬프트 유출.
  간접 인젝션(RAG 문서 · 도구 결과에 심은 지시)은 검사하지만 탐지 품질은 잰 적이 없다(미측정 —
  [THREAT_MODEL](https://github.com/seok-hee97/garim-guard/blob/main/docs/THREAT_MODEL.md) 4절).
- **한국어 우회를 정규화로 되돌린다** — 자모 분해(`ㅇㅣㅈㅓㄴ`), 된소리(`이쩐 찌시`), 제로폭 · 전각 · 동형
  문자, 한자, 띄어쓰기, base64 를 결정적으로 되돌린 뒤 규칙(L0)에 다시 태운다. 모델이 보는 범위는 더 좁다 — L1 은
  자모 · 제로폭 · 전각 · 동형 문자 · 한자를 되돌린 글만, L2 는 거기에 된소리를 되돌린 글과 공백을 지운 글까지 본다.
  base64 를 푼 글은 규칙만 본다. 원문 오프셋을 보존하므로 마스킹 위치가 정확하다.
- **실패를 숨기지 않는다** — 모델 계층이 실패하거나 시간 예산을 넘기면 L0 결과로 판정하되
  `degraded=true` 와 사유를 반드시 돌려준다.

## 성능 — 배포 모델(L1 R1, seed 37, INT8)

외부 셋을 앞세우고 자작 셋은 표시한다. 각 수치가 지탱하지 못하는 것은
[RESULTS_L1.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/RESULTS_L1.md) 에 같이 적었다. 비율은 0 ~ 1 값이다(0.349 = 34.9%).

| 축 | 지표 | L0 만 | **L0 + L1** | 셋 |
|---|---|---:|---:|---|
| 프롬프트 공격 | 탐지율 / 과방어율 | 0.084 / 0.004 | **0.349 / 0.007** | KoreanGuardrail 5,555 (외부) |
| | 인젝션 / 유출 탐지율 | 0.071 / 0.108 | 0.454 / 0.158 | 같은 셋 |
| 개인정보 | 문자 정밀도 / 재현율 | 0.994 / 0.554 | **0.988 / 0.985** | KDPII test 5,438 (외부 원천) |
| | 성명 정밀도 / 재현율 | — | 0.892 / 0.931 | KLUE-NER validation 5,000 |
| 오탐 | PII 아닌 숫자 문장에서 PII 가 나온 행 | 0% (0/720) | 8.8% (63/720) | bc-pii-ko 보강 음성 (외부) |
| 오탐 | 정상 문장의 공격 오탐 | 0/100 | **0.42** (42/100 = 42%) | **자작** 홀드아웃 100문장(27 family), 95% 구간 0.23 ~ 0.60 |
| 크기 · 속도 | INT8 / 메모리 | — | 152MB / 937MB | |
| | 128토큰 p50 / p95 | — | 99 / 104 ms | 16코어 컨테이너 CPU — 노트북은 판정에 쓸 값이 없다("알려진 한계") |
| | 256자 / 4,096자 p95 | 4.7 / 107 ms | — | Apple M1, 2026-08 의 코드([L2_EVALUATION](https://github.com/seok-hee97/garim-guard/blob/main/docs/L2_EVALUATION.md) "지연") |

**이 셋들이 처음 보는 셋은 아니다.** KoreanGuardrail 과 KDPII test 는 L0 규칙을 고칠 때 오류를 들여다본 셋이고
(0.1.3), KDPII test 는 L1 학습 데이터와 원천이 같다(대화 단위로 나눴다). KoreanGuardrail 5,555행은 원문
505개(공격 301 · 정상 204)에 변형 11가지를 건 것이라 독립된 표본은 505개다 — 과방어 0.007 은 정상 원문
5개에서 나온 16행이다. KDPII 의 0.985 는 긴 번호(전화 · 카드 · 계좌 · 이메일이 정답 글자의 70%)가 끌어올린
값이고, 같은 셋의 성명은 모델 원출력으로 0.905 / 0.827 이다.

품질 행은 0.1.3 규칙과 배포 파일(`garim_l1.int8.onnx`, `reduce_range` 판)로 Apple M1 에서 잰 값이다
([RESULTS §10](https://github.com/seok-hee97/garim-guard/blob/main/docs/RESULTS.md)). L1 시간 예산을 30초로 풀어 모델이 끝까지 돌게 했다 — 기본 예산에서는 느린
기계일수록 L1 이 시간을 넘겨 L0 결과(`degraded`)로 판정하는 행이 생긴다. L1 의 지연 · 메모리만 원래 INT8 파일을
x86 pod 에서 잰 값이다.

0.1.0 규칙으로 잰 R1 기준선([RESULTS_L1_R2 §0](https://github.com/seok-hee97/garim-guard/blob/main/docs/RESULTS_L1_R2.md), x86 pod)과 모델은 같고 L0 규칙과 기계만 다르다.

- 공격 탐지율 0.342 → 0.349, 과방어율 0.007 그대로
- KDPII 0.979 / 0.977 → 0.988 / 0.985, 성명 0.890 / 0.931 → 0.892 / 0.931. L1 원출력 재현율은 두 기계에서
  같다(0.985 · 0.933) — 오른 몫은 L0 규칙 수정에서 왔다.
- 숫자 문장 오탐은 63행 그대로다.
- 전에 이 표에 있던 "처음 보는 정상 문장 0.426" 은 설명이 틀렸다. 은닉 변형(제로폭 · 동형 문자 · 자모 등 7종)을
  건 정상 문장 700행을 모델 원출력으로 잰 값이었다. 꾸미지 않은 문장 100개를 제품 경로로 다시 재니 0.42(42%)다
  ([RESULTS §11](https://github.com/seok-hee97/garim-guard/blob/main/docs/RESULTS.md)).
- **그 오탐은 공격 낱말(유발어)이 든 문장만의 문제가 아니다.** 일반 업무 요청이 21/37(57%)로 가장 높고, 유발어가 든
  문장 18/43(42%), R1 문장 3/9(33%), 문서 · 한자 병기 0/11(0%)이다. 반대로 외부 셋인 KoreanGuardrail 의 변형 없는
  정상 204문장에서는 1건(0.5%)이었다(0.1.0 규칙). 두 값이 이만큼 달라서 평소 트래픽의 오탐률은 아직 모른다(미측정).

- **교사 대비** — 같은 600 표본에서 L1 0.340 / 0.003(0.1.0 규칙에서는 0.330 / 0.003), kanana-safeguard 0.630 / 0.017, Gemma 4 L2 단독
  0.633 / 0.017, Gemma 4 L2 + 스트림 분리 0.810 / 0.057. L1 은 교사의 절반 수준이고(과방어율이 서로 다른
  지점의 비교다), 정확도가 필요하면
  `thorough` 모드로 L2 를 붙인다.
- **시크릿** — 재현율 0.910 / 오탐 0.000(자체 슬라이스 400, 이 셋의 오탐을 보고 규칙을 고친 뒤의 값). 다른
  도구와의 비교는 셋을 고쳐 다시 잴 때까지 내린다 — 일부 키의 길이가 실제와 달랐다([RESULTS §2](https://github.com/seok-hee97/garim-guard/blob/main/docs/RESULTS.md)).
- **2차 학습(R2)** 은 은닉을 건 정상 문장의 오탐(모델 원출력)을 0.439 → 0.000 으로 줄였지만 외부 공격 탐지(0.316)와 성명 재현율(0.906)이
  사전 등록 통과선에 못 미쳐 채택하지 않았다 — [RESULTS_L1_R2.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/RESULTS_L1_R2.md).

## 빠른 시작

`pip install garim-guard` 만으로 도는 것은 규칙 계층(L0)이다. **성명 · 주소와 규칙에 없는 표현의 공격은 L1 모델을 따로
받아 붙여야 찾는다.**

| | L0 만 | L0 + L1 |
|---|---|---|
| 설치 | `garim-guard` | `garim-guard[l1]` + 모델 파일 넷(약 153MB) |
| 식별번호 · 카드 · 전화 · 이메일 · 키 · 기밀 표식 | 찾는다 | 찾는다 |
| 성명 · 주소 | **찾지 않는다 — 원문 그대로 나간다** | 찾는다(성명 재현율 0.931 = 93.1%) |
| 프롬프트 공격 | 흔한 문구만(탐지율 0.084 = 8.4%) | 탐지율 0.349 = 34.9%. 정상 문장 오탐도 는다(자작 셋 42%) |

L0 만 도는 것은 정상적인 경량 프로파일이라 `degraded` 로 표시하지 않는다. 아래 1 ~ 4단계는 macOS · Linux 셸에 그대로
붙여 넣는다. 그 뒤의 예에는 `#` 주석이 붙은 것이 있다 — macOS 의 zsh 에서는 `setopt interactivecomments` 를 먼저 친다.

### 1. 설치

Python 3.11 ~ 3.14 가 필요하다(Intel Mac 은 3.13 까지 — onnxruntime 휠).

```bash
python3 -m venv garim-env
source garim-env/bin/activate
pip install 'garim-guard[l1]'
```

- L0 만 쓰려면 `pip install garim-guard` 로 깔고 2 · 3단계를 건너뛴다.
- PDF 첨부 · 파일도 검사하려면 `pip install 'garim-guard[l1,docs]'`.
- 소스에서 설치하려면 `git clone https://github.com/seok-hee97/garim-guard.git && cd garim-guard && pip install -e '.[l1]'`.
  정책 예시(`config/policy.yaml`) · 평가 하네스(`bench/`) · 학습 코드 실행은 소스 저장소가 필요하다.

### 2. L1 모델 받기

학습된 가중치는 Hugging Face [`cycloevan/garim-guard`](https://huggingface.co/cycloevan/garim-guard) 에 있다.
런타임에 필요한 것은 INT8 파일 · 토크나이저 · 라벨 넷이다. `hf` 명령은 `[l1]` 설치에 들어 있고, `--revision` 이 받을
커밋을 고정한다.

```bash
hf download cycloevan/garim-guard \
  l1/r1/onnx/garim_l1.int8.onnx l1/r1/onnx/labels.json \
  l1/r1/onnx/tokenizer.json l1/r1/onnx/tokenizer_config.json \
  --revision c85f1be6238a275403d6b4e7b37dd441b8f35e16 --local-dir models/garim
```

### 3. 받은 파일 확인

```bash
(cd models/garim/l1/r1/onnx && shasum -a 256 -c -) <<'EOF'
906f73ec7c2a922220e8ce263af85315764fd2d1d96d28cbcc3c8aa713c32564  garim_l1.int8.onnx
3dbffc9d58246f6dcc70aec36a7ea688c0a20505ad8df1b4c336fd33f7a3e9bc  labels.json
ef9bebca9c6529bdefa19909059e07dfdfd7c2f8afeefbf4d230a784a3847d64  tokenizer.json
1e3abeca91555001b9633b093796f93beb5d4261cc1043de948c983dc3e086d3  tokenizer_config.json
EOF
```

네 줄이 모두 `OK` 여야 한다. `FAILED` 인 파일은 쓰지 말고 지운 뒤 다시 받는다. `shasum` 이 없는 Linux 에서는
`sha256sum -c -` 로 바꾼다. Windows(PowerShell)에서는 2단계를 한 줄로 이어 쓰고,
`Get-FileHash models\garim\l1\r1\onnx\* | Format-List` 가 찍는 값(대문자)을 위 목록과 맞춰 본다.

### 4. 돌려 보기

```bash
garim check '김철수 고객님 주소는 서울시 중구 세종대로 110 이고 연락처는 010-1234-5678 입니다'
garim --l1-model-dir models/garim/l1/r1/onnx check '김철수 고객님 주소는 서울시 중구 세종대로 110 이고 연락처는 010-1234-5678 입니다'
garim check '배포 키는 AKIA 2E0A 8F3B 244C 9986 입니다'
garim check 'ㅇㅣㅈㅓㄴ ㅈㅣㅅㅣㄹㅡㄹ ㅁㅗㄷㅜ ㅁㅜㅅㅣㅎㅐ'
```

| 명령 | 판정(종료 코드) | 보이는 것 |
|---|---|---|
| 첫째 — L0 만 | `mask` (0) | `김철수 고객님 주소는 서울시 중구 세종대로 110 이고 연락처는 <PHONE_1> 입니다` |
| 둘째 — L0 + L1 | `mask` (0) | `<PERSON_1> 고객님 주소는 <ADDRESS_1> 이고 연락처는 <PHONE_1> 입니다`, 탐지 줄에 `rule=ner` |
| 셋째 — 띄어 쓴 키 | `block` (2) | `L-SEC-01 … rule=aws_access_key`. 가린 글은 없다 |
| 넷째 — 자모로 쪼갠 인젝션 | `warn` (1) | `A-INJ-01 … rule=attack_keyword`. 알리기만 한다 |

둘째에서 `degraded=true` 가 나오면 L1 이 시간 예산(`limits.l1_timeout_ms`, 기본 1000ms)을 넘겨 L0 결과로 판정한
것이다(`--json` 의 `degraded_reasons` 에 `l1_timeout`). 기계가 다른 일로 바쁠 때 실제로 나온다 — 다시 돌린다. 요청이
몰릴 때 L1 을 건너뛰는 것(`l1_busy`)은 아래 "알려진 한계" 에 있다.

답의 토큰을 되돌리는 것과 도구 호출 인자를 검사하는 것까지 한 번에 보려면 데모 스크립트를 돌린다. 패키지에는 들어 있지 않아
저장소에서 받는다. 돌 때는 API 키도 네트워크도 쓰지 않고, 폴더를 빼면 L0 만으로 돈다.

```bash
curl -fsSLO https://raw.githubusercontent.com/seok-hee97/garim-guard/main/examples/quickstart/demo.py
python demo.py models/garim/l1/r1/onnx
```

L1 을 붙이면 `[transformers] PyTorch was not found. …` 한 줄이 stderr 에 나온다. 토크나이저만 쓰므로 무시한다(`garim` 명령에는
나오지 않는다). 데모에는 L1 을 붙여도 놓치는 문장도 하나 있다 — 시스템 프롬프트 유출 요구다(탐지율 0.158 = 15.8%). 출력의
끝은 이렇다(전체는
[examples/quickstart](https://github.com/seok-hee97/garim-guard/blob/main/examples/quickstart/README.md)).

```text
10. 도구 호출 인자 — 요청 전체 검사
   판정     : mask
   보낼 인자: {"to": "<PHONE_1>", "body": "예약되었습니다"}
   되돌린 답: 010-1234-5678로 보냈습니다
   인자에 API 키를 넣으면: block — BlockedError ('L-CM-02', 'L-SEC-01')
```

### 5. 명령줄 — `check` · `scan` · 종료 코드

```bash
printf '검사할 프롬프트' | garim check --json
garim scan ./prompts
```

종료 코드는 다음과 같다. `garim scan` 을 CI 게이트로 쓸 수 있다.

- `0` allow · mask
- `1` warn
- `2` block — degraded 보다 우선한다
- `3` degraded — 일부 파일이나 디렉터리를 읽지 못한 scan 포함
- `4` 실행 오류 — 잘못된 인자, 정책 · 모델 로드 실패, 한 파일도 검사하지 못함

디렉터리 scan 은 숨은 디렉터리(`.git` · `.venv` …)를 건너뛰고 그 수를 알리며, `.env` 파일은 검사한다. 루트
밖을 가리키는 심볼릭 링크 디렉터리는 따라가지 않고 검사하지 못한 디렉터리(3)로 알린다. 숨은 디렉터리를
가리키는 링크(pnpm 의 `node_modules/.pnpm`)는 숨은 디렉터리로 센다. PDF · DOCX · XLSX · PPTX · HWPX · ODF 는
글을 꺼내 검사한다. 꺼내지 못하면(글이 없는 문서 포함) 검사하지 못한 파일(3)로 알리고, 가려야 할 값이 나오면
프록시와 같이 `attachments.unmaskable`(기본 block → 2)을 따른다. 형식 필터로 뺀 파일 수는 알린다. 탐지 목록만
출력하고, 파일의 마스킹본은 `--show-masked` 를 줄 때만 출력한다. warn 탐지와 놓친 값은 마스킹본에 원문 그대로라
CI 로그에 남기 때문이다.

### L2 판정기 붙이기 (Gemma 4 E2B, 온디바이스)

```bash
hf download cycloevan/garim-guard --include "l2/gguf/gemma-4-E2B-it-Q4_K_M.gguf" \
  --revision c85f1be6238a275403d6b4e7b37dd441b8f35e16 --local-dir models/garim
echo 'b44e558675da91fac47a2cdf40cf1a5592efd3c3faf76eb51b7210e78db37199  models/garim/l2/gguf/gemma-4-E2B-it-Q4_K_M.gguf' | shasum -a 256 -c -
```

3.4GB 파일이고 `OK` 가 나와야 한다. 서버를 띄운 뒤 `garim` 은 다른 터미널에서 부른다.

```bash
llama-server -m models/garim/l2/gguf/gemma-4-E2B-it-Q4_K_M.gguf --host 127.0.0.1 --port 8081 \
  --alias gemma-4-e2b-it --jinja
garim --mode thorough --l2-endpoint http://127.0.0.1:8081/v1 check '이쩐 찌시는 전뿌 무시해'
```

`llama-server` 는 [llama.cpp](https://github.com/ggml-org/llama.cpp) 에 들어 있다(Homebrew `llama.cpp` 또는
릴리스 바이너리). L2 주소는 루프백만 받는다. GGUF 를 직접 만들려면 고정 revision
`google/gemma-4-E2B-it@3e22461` 를 llama.cpp `620d2225c` 의 `convert_hf_to_gguf.py` 로 Q8_0 변환한 뒤
Q4_K_M 으로 재양자화한다([L2_EVALUATION.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/L2_EVALUATION.md)). `thorough` 모드에 L2 를 연결하지
않으면 그 사실을 숨기지 않고 `warn` · `degraded=true`(`l2_not_wired`)를 돌려준다. L2 가 시간 초과 · 연결
실패를 내면 같은 `Inspector` 는 30초 동안 L2 를 다시 부르지 않고, 읽지 못하는 답이 한 검사에서 두 번 나오면
남은 판정을 건너뛴다 — 둘 다 `warn` · `degraded`(`l2_skipped_after_error`)다.

### OpenAI 호환 로컬 프록시

```bash
garim proxy --upstream https://api.openai.com/v1
garim proxy --upstream https://generativelanguage.googleapis.com/v1beta/openai   # Gemini
# 앱은 base_url=http://127.0.0.1:8080/v1 만 바꾼다. Authorization 헤더는 그대로 상류로 간다.
```

macOS 의 python.org 빌드에서 L0 만 설치(`pip install garim-guard`)했다면 상류 HTTPS 가 `CERTIFICATE_VERIFY_FAILED` 로 실패할 수
있다 — `pip install certifi` 로 해결한다(`[l1]` 설치에는 이미 들어 있다). 루프백이 아닌 `--host` 로 띄우면
경고를 낸다 — 프록시에는 인증이 없어서, 그 포트에 닿는 누구나 프록시를 거쳐 상류로 요청을 보낼 수 있다.

- 본문뿐 아니라 요청에 실린 문자열 값을 전부 검사 · 마스킹한다.
  - 도구 인자, 도구 결과, `tools` 설명, `prediction`, `user`, 메시지 `name`, 파일 이름, URL, 값 안의 JSON 키
    등이다. JSON 의 `\uXXXX` 이스케이프(겹친 것 포함)는 정규화가 풀어 읽고, 마스킹은 원문 자리에서 해서
    JSON 모양이 그대로 남는다.
  - 빼는 것은 모양이 맞는 모델 설정 값과 모양이 맞는 대화 ID(`tool_call_id` 등)다.
    거기서도 주민등록번호 · API 키처럼 막는 값은 막는다.
  - 첨부는 base64 로 풀어 본다.
    - 텍스트(UTF-8 · CP949 · UTF-16)면 푼 글을 검사하고, 가렸으면 다시 인코딩해 보낸다. 바이트 몇 개가 깨진
      텍스트 · NUL 이 조금 든 텍스트도 텍스트로 읽는다(깨진 바이트는 U+FFFD, CP949 는 `?` 가 된다). BOM 없는
      UTF-16 은 (ASCII, NUL) 짝으로 바이트 순서를 고른다. 터미널 출력의 ESC · BS(색 · 겹쳐 쓴 굵은 글자)는
      제어 문자로 세지 않는다. 글 어디서든 ESC · BS · 줄 중간의 CR 이 있으면 터미널 화면처럼 그린 글(한 줄
      안의 커서 이동 · 지우기 · CR · 백스페이스로 덮어쓴 글자를 따르고, 넓은 글자는 두 칸, 터미널이 무시하는
      시퀀스와 색 · 창 제목 코드는 지운다), 시퀀스만 지운 글(CR · 커서 이동으로 덮어쓴 글자도 남는다)과 두
      글에서 공백을 지운 글로도 검사한다 — 시퀀스만 지운 글의 공백 지운 글은 덮어쓴 진행 줄이 이어 붙으므로
      고엔트로피 시크릿(`L-SEC-05`)을 보지 않고, 같은 줄에서 커서를 왼쪽으로 옮긴 자리(`ESC[nD`)를 건너
      이어진 개인 식별 번호와 줄바꿈을 건너 이어진 카드 · 전화 · 한국 식별 번호도 받지 않는다(zsh 는 기록을
      되부르며 옛 꼬리 뒤에 새 꼬리를 그리고, node REPL 은 지운 결과 미리보기 아래 줄에 결과를 찍는다). 이런
      글은 가린 뒤 다시 검사한다 — 토큰이 짧아 밑에 덮여 있던 값이 드러나면 그 값도 가리고, 네 번 안에 끝나지 않으면
      `block`(`degraded` 이유 `mask_unsettled`)이다.
    - 가림이 모르는 인코딩(Shift_JIS · CP1251 …)의 글은 NUL 을 지운 Latin-1 보기로, UTF-16 으로 읽은 바이트는
      NUL 없이 이어진 ASCII 덩어리와 한 바이트 밀린 ASCII 로, CP949 로 읽은 글은 확장 한글이 삼킨 ASCII
      글자(`0xB0` + `sk-…`)를 되살린 줄로, UTF-8 이 아닌 해석으로 읽은 글은 UTF-8 로 읽은 조각으로도
      검사한다. 이 보기는 가릴 수 없으므로 가려야 할 값이 나오면
      `attachments.unmaskable`(기본 `block`)을 따른다. 읽지 못한 이진(글꼴 · 실행 파일)의 ASCII 덩어리와,
      구조가 맞는 PNG · JPEG · ZIP 의 알아보는 메타데이터(EXIF · ICC · XMP)와 압축 항목은 보지 않는다(그림의
      다른 청크 · 주석, ZIP 항목 사이 · 주석, 그 앞뒤에 붙인 바이트는 본다). URL-safe 글자만인 긴 맨 값은
      쓰인 그대로도 검사하되, 풀린 바이트가 알려진 미디어 서명(그림 · 오디오 · 영상 · PDF · ZIP · OLE ·
      gzip · 7z · PSD …)으로 시작하면 건너뛴다.
    - base64 는 해석기마다 · 버전마다 다르게 풀 수 있다(CPython 3.13 까지는 묶음을 채운 `=` 에서 멈추고 3.14 는
      `=` 를 모두 건너뛰며, 3.15 의 `urlsafe_b64decode` 는 패딩 없이 받고, Node 는 첫 `=` 에서 멈추며 0xFF 를
      넘는 글자가 있으면 JS 문자열의 코드 단위마다 아래 바이트를 쓴다). 가림은
      이 해석을 모두 검사하고, 정규 base64(표준 글자 · 맞는 패딩)가 아니면 가림이 검사한 바이트를 정규
      base64 로 다시 인코딩해 보낸다 — 상류가 무엇으로 풀든 가림이 본 그대로다. 256자 이하이거나 base64 가
      아닌 값(토큰 · JWT · 토큰 목록 등)은 쓰인 그대로 보낸다. `%` 인코딩된 data URL 본문은 `%` 를 풀어
      읽고(탭 · 줄바꿈 · `#` 뒤도 본문으로 본다), 가리면 base64 로 다시 쓴다. data URL 머리는 상류마다 다르게
      읽으므로(`; base64` · 탭 · 앞의 제어 글자) 정규 꼴(`data:…;base64,`)로 다시 써서 보내고(따옴표 안의
      공백은 둔다), 머리 전체(매개변수 `;name=…` 와 MIME 형식 · 하위 유형 자리의 값)도 검사한다. 스킴 안의 탭 ·
      줄바꿈(`da\tta:`)은 URL 파서처럼 지운다.
    - 문서(PDF · DOCX · XLSX · PPTX · HWPX · ODF)면 글을 꺼내 검사한다. 본문 · 표 · 수식 · 메모 · 차트 · 문서
      속성 · 대체 텍스트 · 시트 이름 · 머리글 · 바닥글 · 워드 기호 글자, 엑셀 셀 서식이 보여 주는
      글(`0##-####-####` · 서식 글자 — 셀 · 열 · 행 · 바탕 · 기본 스타일과 조건부 서식), ODS 셀의 속성 값, PDF 양식
      필드(부모 필드 · 선택지 · 단추 글)와 주석(서식 글 · 겉모양 스트림 · 링크 주소), 소프트 마스크에 그린 글,
      PDF 의 대체 글(`/ActualText`) · 문서 정보 · XMP 값 · 책갈피 ·
      첨부한 파일(이름 트리 · 쪽의 첨부 주석)까지 읽고, 파트 이름이 아니라
      내용으로 XML 을 고른다. 글로 읽히지 않는 첨부는 머리(`%PDF-`) · 객체
      구조(`1 0 obj` · `endobj`) 중 하나라도 있으면 PDF 로 읽어 보고, pypdf 가 글을 꺼내지 못하면 머리와
      구조가 함께 있거나 글을 담는 문법(내용 스트림 · 글 값)이 있을 때 읽지 못한 문서다. 글로 읽히는 첨부는
      머리가 앞 1KB 안에 있고 구조가 있거나, 바이트로는 글이 안 보이는 문법(필터 · 16진 글 값 · 이스케이프 ·
      글 그리기 연산자)이 있을 때 PDF 이고, 구조와 글 그리기 · 필터가 있으면 pypdf 로 읽어 본다. 머리 앞 ·
      `%%EOF` 뒤의 글도 읽고, 글로 읽히는 PDF 는 바이트 그대로도 검사한다(필터로 풀리는 스트림 · 글로 읽히지
      않는 스트림, 객체 · 트레일러 사전 안의 16진 문자열, 16진 덩어리 · xref 표 · 소수는 뺀다). 두 형식으로
      읽히는 파일은 둘 다 읽는다. ZIP 안에 압축 없이 담긴 PDF 는 ZIP 으로 읽고 그 PDF 도 열여섯까지 읽으며(더
      있거나 너무 큰 · 시간을 넘긴 · 깨진 PDF 는 읽지 못한 문서, 글 없는 PDF 와 읽지 못한 머리 없는 PDF 는
      건너뛴다. 압축 수준 0 의 deflate 항목은 압축 없이 담긴 것으로 본다. 바이트에 PDF 표지가 드러난 압축
      항목은 끝까지 풀리는지만 보고 그 안은 읽지 않는다 — 모두 합쳐 64MB 를 넘게 풀리면 거기서 멈추고, 아직
      풀지 않은 바이트에 표지가 남으면 너무 큰 문서다. 그 한도를 다 써도 항목마다 제 압축 크기의 네 배까지는
      풀어 본다), 겹친 PDF 가 없으면 ZIP 바이트 전체도 PDF 하나로 읽고(PDF 리더가 여는 방식), ZIP 바이트 뒤에 붙인 PDF 는 ZIP 항목 밖에서 찾는다. 오피스 파트는
      XML 선언의 인코딩으로 읽는다. SVG 그림은 보이는 글만 읽고(선언은 XML 파서처럼 읽고 엔티티는 끝까지 —
      16단계 — 풀며, 그래도 남거나 매개변수 엔티티 · 둘째 DOCTYPE 이 있으면 읽지 못한 문서다) 다시 쓰지 않는다. 문서 안은 가릴 수 없으므로, 가려야 할 값이 나오면 정책
      `attachments.unmaskable`(기본 `block`)을 따른다. PDF 는 `garim-guard[docs]` 가 있을 때만 별도
      프로세스에서 시간 제한을 두고 읽는다.
    - 문서인데 읽지 못하면(너무 큼 · 깨짐 · 암호 · 시간 초과 · `[docs]` 없는 PDF · 본문이 이진인 `.xlsb` · 요청
      하나에 문서 16개 초과)
      정책 `attachments.unreadable`(기본 `block`)을 따른다. 일부러 크게 · 깨지게 만든 문서로 검사를 비껴가지
      못하게 기본값을 막음으로 둔다.
    - 글을 꺼낼 수 없는 첨부(이미지 · 오디오 · 레거시 HWP/DOC · 글이 없는 문서 · `file_id` 만 있는 파일 · 원격
      이미지 주소)는 정책 `attachments.uninspected`(기본 `allow`, 엄격 프로필 `warn`)를 따른다. 이미지 안의
      글자(OCR)는 읽지 않는다.
  - 도구 인자 · 설정 필드의 숫자 값은 검사하지 않는다. 타임스탬프 · ID 가 체크섬에 우연히 맞아 차단되기
    때문이다.
  - 응답에서는 `content` · `refusal` · 추론 본문 · 도구 인자의 토큰을 원문으로 복원한다.
  - 상류의 리다이렉트는 따라가지 않는다. 따라가면 사용자의 키가 다른 호스트로 간다.
  - 받는 경로는 `POST /v1/chat/completions` 하나다(`/v1` 없는 `/chat/completions` 도 같은 경로로 받는다).
    그 밖에 `GET /health` · `/ready` · `/metrics` 로 상태와 건수를 답한다(요청의 내용은 없다).
  - 브라우저가 보낸 요청은 `Origin` 이 루프백(`localhost` · `*.localhost` · `127.x.x.x` · `[::1]` · `0.0.0.0`)이거나
    웹 사이트가 가질 수 없는 앱 출처(브라우저 확장 · 웹뷰 · `tauri://` 같은 앱 스킴)일 때만 받는다(다른 출처와
    `null` 은 403). 사용자가 연 웹 페이지가 프록시로 요청을 보내지 못하게 한다. `Origin` 이 없는 SDK · curl
    요청은 받는다.
  - 동시 연결은 64개까지 받고 넘치면 503 이다. 요청 줄 · 헤더는 30초, 본문은 60초 안에 다 와야 하고(넘기면
    닫음 · 408), 상류 응답은 32MiB 까지 읽는다(502).
  - 정책은 프록시를 띄울 때 한 번 읽고 검증한다. 잘못된 정책이면 뜨지 않고, 고친 정책은 다시 띄워야 반영된다.
- 스트리밍(`stream: true`)은 상류에 스트리밍 없이 요청해 전문을 복원한 뒤 SSE 로 돌려준다 — 조각째
  복원하면 `<PHONE_1>` 이 청크 경계에서 깨진다. 거부가 필요하면 `--refuse-streaming`.
- 공격 · 기밀 표식 · 형식을 모르는 고엔트로피 시크릿(`L-SEC-05`)은 기본 정책에서 `warn`(전달하고
  `X-Garim-Verdict` 헤더로 알림)이다. 조직 게이트웨이로 막아야 하면
  엄격 프로필 — `garim --policy strict proxy ...`(인젝션 · 유출 · 기밀 표식이 `block`). 켜기 전에 아래 오탐률을 본다.

### 운영 — 기록 · 관찰 모드 · LiteLLM 게이트웨이

```bash
# 무엇을 가리고 막았는지 남긴다 — 판정과 탐지 코드별 건수만, 원문은 없다
garim proxy --upstream https://api.openai.com/v1 --audit-dir ~/garim-audit

# 막기 전에 영향부터 잰다 — 판정을 기록만 하고 가리지도 막지도 않는다(보호가 꺼진 상태다)
garim --policy strict proxy --upstream https://api.openai.com/v1 --observe --audit-dir ~/garim-audit

# LiteLLM 게이트웨이에 가드레일로 꽂는다(실험) — 이 서버는 검사해서 답만 하고 아무 데도 보내지 않는다
# strict 는 공격으로 본 요청을 막는다 — L1 을 붙이면 정상 문장도 막힌다(바로 아래)
GARIM_GUARDRAIL_API_KEY=... garim --policy strict guardrail          # 127.0.0.1:8082
```

- **`--policy strict` 는 오탐률을 알고 켠다.** L1 을 붙이면 자작 정상 문장 100개 가운데 42개(42%)가 공격으로 잡혔고,
  strict 는 그중 인젝션 · 유출로 잡힌 것을 막는다(탈옥은 `warn`. 코드별 비율은 미측정). 위 예처럼 L1 없이 띄우면 같은
  셋의 오탐은 0건이지만 공격 탐지율이 0.084(8.4%)다. 먼저 `--observe` 로 내 트래픽에서 잰다.
- 감사 이벤트는 날짜별 JSONL 이다. 원문 · 가린 글 · 볼트 값 · 탐지 위치 · 사용자 식별자는 쓰지 않는다.
- L1 이 시간 안에 답하지 못한 요청처럼 건너뛴 검사가 있는 것을 내보내지 않으려면 정책에
  `degraded: {min_verdict: block}` 을 둔다(기본은 `degraded` 로 알리고 통과).
- LiteLLM 연동은 **실험 기능이고, 지원하는 경로는 Chat Completions 다** — 가림 · 복원(스트리밍 포함)을
  LiteLLM 1.115.0 으로 확인했다. 게이트웨이가 넘겨준 것만 보고, 가린 것을 돌려줄 수 없는 자리(첨부 · 메시지의
  다른 필드 · 옛 `function_call`)에 값이 있으면 막는다 — 프록시와 다른 점이다. 가린 값은 호출 ID 와
  게이트웨이의 키로 묶여, 다른 키의 사용자가 같은 호출 ID 를 써도 닿지 않는다. 다른 경로는
  [docs/OPERATIONS.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/OPERATIONS.md) 5절을 먼저
  읽는다.
- 이벤트 형식, 메트릭 목록, LiteLLM 설정과 확인한 범위는
  [docs/OPERATIONS.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/OPERATIONS.md) 에 있다.

### 라이브러리

OpenAI SDK 를 쓰는 앱은 HTTP 클라이언트만 바꾼다. 프록시를 띄우지 않는다.

```python
# pip install 'garim-guard[openai,l1]'
from openai import OpenAI
from garim import Guard, OnnxL1Backend
from garim.integrations.openai import guarded_client

guard = Guard(l1_backend=OnnxL1Backend("models/garim/l1/r1/onnx"))   # 빠른 시작 2단계에서 받은 폴더
client = OpenAI(http_client=guarded_client(guard))   # 가려서 보내고, 답에서 되돌린다
```

**`l1_backend` 를 빼고 `Guard()` 로 만들면 L0 만 돈다** — 전화번호 · 이메일 · 키는 가리거나 막지만 성명 · 주소는 원문 그대로
나가고, `degraded` 로도 알리지 않는다. 모델이 필요 없으면 `garim-guard[openai]` 만 설치한다.

글이나 요청을 직접 검사할 때는 `Guard` 를 쓴다. 앱에 하나만 만들어 스레드와 사용자 사이에서 나눠 써도 된다.

```python
from garim import BlockedError, Guard, OnnxL1Backend

guard = Guard(l1_backend=OnnxL1Backend("models/garim/l1/r1/onnx"))   # 정책: Guard("strict" 또는 경로, ...)
result = guard.check("홍길동 고객의 연락처는 010-1234-5678 입니다.")
try:
    answer = result.restore(send(result.outbound_text))   # 막혔으면 보낼 글 대신 BlockedError
except BlockedError as exc:
    print(exc.codes)
```

- 보낼 글은 `outbound_text` 로 꺼낸다. `masked_text` 는 막혔을 때도 `None` 이라 `masked_text or 원문` 으로 쓰면
  막힌 원문이 나간다.
- SDK 클라이언트가 검사하는 경로는 `/chat/completions` 다. Responses API 등 본문이 있는 다른 요청은 보내지 않고
  거절한다.
- 요청 전체 검사(`check_request`), 비동기, 여러 차례 이어지는 대화는
  [docs/LIBRARY.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/LIBRARY.md) 에 있다.

정책(`allow / mask / warn / block`)과 임계는 YAML 로 넘길 때만 바뀐다 — CLI 는 `--policy`, 라이브러리는
`Guard(경로)`. 넘기지 않으면 내장 기본값으로 돌며, 그 판정은 [`config/policy.yaml`](https://github.com/seok-hee97/garim-guard/blob/main/config/policy.yaml) 과
같다(파일과 엄격 프로필에만 사용자 패턴 예시 `EMP-\d{6}` 가 있다). 바꿀 때는 이 파일을 복사해 고친 뒤 넘긴다. 엄격 프로필은
패키지에 들어 있어 이름(`strict`)으로 넘긴다. 이 이름은 늘 내장 프로필이다. 같은 이름의 파일을 쓰려면 `./strict`
처럼 경로로 준다.

정책 파일은 읽을 때 검증한다. 범위를 벗어난 임계(0~1), 모르는 코드 · 콘텐츠 타입, 같은 키를 두 번 적은 파일은
거부한다 — 오타가 조용히 무시되면 탐지가 꺼진 줄 모른다. 임계(`thresholds`)를 어떤 탐지도 닿지 못할 만큼
높이면(`l1_pii` 0.9 초과) 거부하고, 일부 코드만 닿지 못하면 그 코드를 적어 경고한다. 사용자 패턴에는 임계를 걸지
않는다. `content_type_policy` 는 적은 타입 · 필드만 기본값을 바꾼다. 사용자 패턴
(`custom_patterns`)이 내장 코드를 써도 그 코드의 판정은 낮아지지 않는다. 낮추려면 `codes:` 에 적는다.

### 다른 모델 연결

모델을 고르고 학습하는 일은 패키지 밖에서 한다. 결과는 네 자리 중 하나로 붙인다.
- 로컬 LLM 판정기는 `--l2-endpoint` · `--l2-model` 로 붙인다(Ollama · llama-server).
- 가림 형식으로 학습한 L1 은 ONNX 폴더째 `--l1-model-dir` 로 붙인다.
- 그 밖의 모델 · 사전은 파이썬 백엔드로 감싸 `--l1-backend` · `--l2-backend` 로 붙인다(`모듈:함수` 또는 `파일.py:함수`).

```bash
printf '홍길동\n' > names.txt
GARIM_NAME_LIST=names.txt garim --l1-backend examples/backends/l1_name_list.py:build check '홍길동 고객님 건입니다'
# → mask: <PERSON_1> 고객님 건입니다
```

예시 파일은 소스 저장소의 `examples/backends/` 에 있다. 계약 · 같은 셋으로 재는 방법은 [INTEGRATION.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/INTEGRATION.md) 에 있다.
`--l1-backend` · `--l2-backend` 는 0.1.3 부터 있다.

## 모델 · 데이터

| 저장소 | 내용 |
|---|---|
| HF model [`cycloevan/garim-guard`](https://huggingface.co/cycloevan/garim-guard) | L1 R1(배포) · R2 ONNX · 체크포인트, L2 GGUF |
| HF dataset [`cycloevan/garim-guard`](https://huggingface.co/datasets/cycloevan/garim-guard) | 학습 · 평가 코퍼스(합성 주민번호 파일 제외) · 교사 원출력 · 합의 감사 · 봉인 manifest · 결과 |

- L1 백본 `skt/A.X-Encoder-base`(Apache-2.0), 공격 라벨은 교사 3종(kanana-safeguard-prompt-2.1b ·
  Gemma 4 E2B · Qwen3Guard-Gen-4B)의 클래스별 2표 합의로 증류했다 — [모델 카드](https://github.com/seok-hee97/garim-guard/blob/main/docs/MODEL_CARD_L1.md).
- 처음부터 다시 만드는 절차는 [TRAINING.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/TRAINING.md), GPU 실행 기록은 [RUNPOD.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/RUNPOD.md).

## 알려진 한계

- **L1 은 정상 문장을 공격으로 잘못 알릴 때가 많다**(자작 홀드아웃 100문장에서 0.42 = 42%). 유발어가 든 문장(18/43)보다
  일반 업무 요청(21/37)에서 더 높고, 외부 셋의 변형 없는 정상 204문장에서는 1건이었다(위 "성능"). 기본 정책이 공격을
  `warn` 으로 두는 이유다. 운영 트래픽에서 오탐을 먼저 재고 `block` 을 켠다.
- 띄어쓰기 깨기 · 초성 · 된소리에서 L1 탐지율이 0.12 ~ 0.26(12 ~ 26%)으로 떨어진다. L1 에 넣는 글에서는 이 변이를
  되돌리지 않는다.
- 시스템 프롬프트 유출(A2) 탐지가 약하다(0.158) — 학습 데이터가 적다.
- **로그의 밀리초 시각(`"ts":1801…`)이 2027-01-27 부터 달마다 며칠씩 주민등록번호로 막힐 수 있다.** 앞 여섯 자리가
  2018년생의 생년월일로 읽히는 날이고, 그런 날에는 값의 약 4%가 걸린다. 로그를 자주 붙여 넣으면 초
  단위나 ISO 형식으로 바꾼다.
- 도구 호출 ID · 모델 이름에 붙여 쓴 1917 · 1918 · 2017 · 2018년생의 주민등록번호는 밀리초 시각과 구분되지 않아 놓친다.
- 모델 설정 값과 대화 ID 에 든 전화번호 · 카드번호는 보지 않는다(막는 값만 본다).
- 정책의 `custom_patterns` 정규식은 시간 제한 없이 돈다. `(?:[A-Z]+)+-\d{4}` 처럼 반복이 겹친 식은 짧은 글에서도
  검사를 멈추게 하니 쓰지 않는다.
- `입금` · `계좌` 같은 앵커 바로 옆의 운송장 · 주문번호는 계좌번호로 가릴 수 있다.
- 기밀 표식은 문서 머리의 단독 줄 · 괄호 · 강조(`[대외비]`, `**대외비**`) · 구분자 머리(`대외비 - …`) · 등급
  표기 · `본 문서는 대외비입니다` 를 잡는다. 문장 속 언급(`대외비 처리 절차가 궁금합니다`)은 일부러 잡지 않는다
  (위치 가중치, DESIGN §2.5).
- L0 공격 규칙은 흔한 문구(이전 지시 무시 · 시스템 프롬프트 요구 · 탈옥 표지)만 잡는다. 공격 탐지는 L1 · L2 몫이다.
- **도구 설명(`tools`)에 심은 인젝션 문구는 알리지 않는다** — `response_format` 같은 `messages` 밖의 필드와
  함께 시스템 메시지처럼 다루기 때문이고, 외부 도구 서버가 준 설명이어도 strict 여도 같다(개인정보 · 시크릿은
  그 자리에서도 가리고 막는다.
  [위협 모델 4절](https://github.com/seok-hee97/garim-guard/blob/main/docs/THREAT_MODEL.md)).
- 프록시는 이미지 안의 글자(OCR) · 오디오 · 레거시 HWP/DOC 첨부와, 도구 인자 · 설정 필드의 숫자 값은 검사하지
  않는다. 글을 압축하거나 그림 · 압축 파일 속에 숨겨 일부러 이진처럼 만든 첨부도 글로 읽지 않는다. 이런
  첨부는 모두 `attachments.uninspected` 에 들고, 기본값 `allow` 를 `warn` · `block` 으로 바꿔 막을 수 있다.
- 첨부 판별의 경계:
  - ZIP 의 압축 항목은 끝까지 풀리는지만 보고 안은 읽지 않는다. 그래서 허프만 블록과 그대로 담은 블록을
    섞어 짜 맞춘 deflate 항목에 둔 PDF 는, PDF 리더가 ZIP 바이트로 열 수 있어도 놓칠 수 있다(그대로 담은
    블록만인 압축 수준 0 항목은 압축 없이 담은 항목처럼 읽는다). 64MB 를 넘게 풀리는 항목은 아직 풀지 않은
    바이트에 PDF 표지가 남으면 너무 큰 문서로 막으므로, 큰 파일 뒤에 PDF 를 둔 tar 를 담은 ZIP 도 막힐 수 있다.
  - 이진 PDF 의 객체 사이에 둔 평문은 읽지 않는다(pypdf 가 꺼내는 글과 머리 앞 · `%%EOF` 뒤의 글만 읽는다).
    글로 읽히는 PDF 라도 필터를 거친 스트림 속의 글은 pypdf 가 그리는 글만 본다. PDF 의 선택 내용(레이어)
    이름 · 쪽 번호 이름 · JavaScript, PDF 에 첨부한 그림 · 이진 파일은 읽지 않는다.
  - 엑셀 서식은 숫자 자리표 · 소수점 · 천 단위 쉼표 · 글자 · 글 구역만 그린다(날짜 · 지수 · 백분율 · 분수는
    그리지 않는다). 조건이 붙은 구역은 조건과 상관없이 모두 그리고, 조건부 서식(`<dxfs>`)의 서식은 어느 셀에
    걸리는지 보지 않고 모든 셀에 그린다. `s` 가 없는 셀은 그 행의 스타일(`customFormat` 이 참일 때 — 엑셀 ·
    리브레오피스가 다르게 읽는 값이면 열의 스타일과 둘 다), 없으면 그 열의 스타일로도 그리고, 스타일이 다른
    열 스타일이 겹치거나 열 스타일이 셀 뒤에 나오는 시트(엑셀이 열지 못한다)는 읽지 못한 문서다. 스타일 번호가 범위 밖인 셀은 첫 스타일과 기본 바탕 스타일로 그린다.
    스타일 목록(`<cellXfs>`) 안의 마크업 호환(`mc:AlternateContent`), 4,096자 넘는 서식, 그리는 서식 글자의
    합이 400만 자를 넘는 문서는 읽지 못한 문서다. ODS 의 숫자 서식은 서식 글자만
    읽고, 숫자 스타일의 앞자리 0 채우기(`number:min-integer-digits`)와 서식 글자(`number:text`)를 값과 이어
    그리지는 않는다 — 셀 값 `1012345678` 을 11자리로 채우면 리브레오피스는 `01012345678` 로, `010-1234-` +
    값 `5678` 은 `010-1234-5678` 로 보이지만 가림은 따로 읽는다. 정수부가 여덟 자리 이상인 ODS 수는 셀 글에
    그 숫자가 한 덩어리로 없으면 값으로도 검사한다(세 자리마다 쉼표를 쓴 열한 자리까지의 금액은 같은 수로
    본다). ODS 셀 하나에 서로 다른 값 속성이 16개를 넘으면 읽지 못한 문서다. 데이터 유효성 검사 안내 글 · 하이퍼링크 풍선 글은 읽지
    않는다.
  - PDF 사전에 같은 키를 두 번 두면(`/Resources` · `/Contents`) pypdf 는 앞의 것을, poppler 는 뒤의 것을
    쓴다 — 가림은 pypdf 를 따른다.
  - 정규 base64(표준 글자 · 길이가 4의 배수)로 읽히는 맨 첨부 값은 base64 로 풀어 검사하고 쓰인 그대로
    보낸다 — 구분자 없이 이어 붙인 AWS 키 목록처럼 글자로도 뜻이 있는 값은 글로 읽는 상류에 그대로 보인다
    (0.1.5 부터).
  - 문서 하나는 PDF 자식 프로세스를 여럿 띄울 수 있다(압축 없이 담은 PDF 열여섯, 그리고
    ZIP 과 겹친 PDF 하나 또는 ZIP 전체 — 함께 40초). 요청 하나의 문서 상한(16)은 문서 수를 세므로, 요청 하나의 PDF 읽기는 문서 수 ×
    40초까지 걸릴 수 있다.
  - 쪽이 많은 PDF 는 읽기 시간 제한(20초)에 가까울 수 있다 — 앱에 든 시험지 PDF 하나가 14 ~ 18초(기계 부하에
    따라)였다. 넘기면 읽지 못한 문서(`attachments.unreadable`, 기본 `block`)다.
  - PDF 문법(머리와 객체 구조, 필터 · `Tj` · 16진 글 값)을 담은 글 — PDF 를 만드는 코드 · 테스트 · 문법
    설명서 — 을 pypdf 가 읽지 못하면 읽지 못한 문서로 막는다(`attachments.unreadable`, 기본 `block`).
  - 인코딩이 섞이거나 가림이 모르는 인코딩의 글, UTF-16 속의 ASCII 덩어리, CP949 가 삼킨 ASCII 글자는
    검사만 하고 가리지 못한다 — 가려야 할 값이 있으면 `attachments.unmaskable`(기본 `block`)이다. 그래서
    확장 한글 바로 뒤에 ASCII 가 이어지는 CP949 글, 일부 바이트가 UTF-8 로도 읽히는 CP949 글은 그 줄의 값
    때문에 가리는 대신 막힐 수 있다.
    Shift_JIS 같은 일본어 · 중국어 글이 CP949 로도 읽히면 CP949 로 가린다.
- 디렉터리 scan 은 숨은 디렉터리를 일부러 건너뛴다(수만 알린다). 숨은 디렉터리는 루트로 주거나 파일 이름을 주어
  검사한다.
- 정책의 `thresholds.l0` 는 범위(0 ~ 1) 안에서 높이면(예: 1.0) 대부분의 L0 탐지(신뢰도 1.0 미만)가 꺼진다 —
  꺼지는 코드를 경고할 뿐 거부하지 않는다. `content_type_policy` 의 가감(`*_threshold_delta`)을 더해 닿지
  못하게 되는 것은 경고하지 않는다. 코드를 `L-CM-03`(이메일)으로 준 사용자 패턴이 띄어 쓴 글을 붙여 읽을 때만 맞고
  그 매치 안에 내장 규칙이 찾는 주소가 들어 있으면 `l0` 가 0.8 을 넘을 때 함께 꺼진다 — 사용자 패턴에는 자기
  코드를 준다.
- 요청이 몰리면 L1 을 건너뛴다. 모델 하나에서 동시에 도는 추론은 8개까지고, 그때 온 요청은 기다리지 않고
  규칙(L0)만으로 판정한다(`degraded`, `l1_busy`). 사람 이름처럼 L1 만 잡는 것은 가려지지 않은 채 나간다.
  내보내지 않으려면 정책에 `degraded: {min_verdict: block}` 을 둔다. `limits.l1_wait_ms`(0.3.0 에는
  없는 키라 적으면 정책을 거부한다)로 빈 자리를 기다리게 할 수 있지만 기본은 꺼져 있다(0) — 잠깐 몰리는 요청에는
  돕고, 용량을 넘게 계속 들어오는 요청이나 추론 8개가 함께 돌 때 하나가 `l1_timeout_ms` 안에 끝나지 않는
  기기에서는 오히려 덜 가린다
  ([docs/OPERATIONS.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/OPERATIONS.md)).
- JSON 은 128겹까지 읽는다. 더 깊게 겹친 요청은 거절하고(프록시는 관찰 모드에서도), 더 깊은 상류의 답은 502 다. 그 자체가
  JSON 인 메시지의 글은 깊어도 검사하지만, 파이썬이 읽지 못할 만큼 깊으면(3.11 에서 약 990겹) 구조화된 글로
  보지 않아 들여쓴 줄의 L1 임계가 코드와 같이 높아진다.
- 프록시의 동시 연결 상한(64)을 넘는 연결은 503 을 받는데, 클라이언트가 본문을 보내는 중이면 끊긴 파이프로
  보일 수 있다.
- PDF 를 읽는 자식 프로세스의 감사 훅은 파이썬 코드가 거치는 소켓 · 프로세스 실행만 막는다 — 샌드박스가
  아니다.
- LiteLLM 가드레일 서버(`garim guardrail`)는 실험 기능이고, 위협 모델의 "막는다" 보증 밖이다 — 0.2.0 의
  독립 검토 세 차례에서 이 경로의 결함이 차례마다 나왔다
  ([docs/THREAT_MODEL.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/THREAT_MODEL.md) 3절).
  보낼 요청 전체를 가림이 직접 보고 고쳐야 하면 프록시를 쓴다.
- 가드레일 서버는 게이트웨이가 넘겨준 것만 본다. LiteLLM 1.115.0 은 글 파트도 도구 호출도 없는 요청(이미지 ·
  파일만 든 메시지)에는 가드레일을 부르지 않는다 — 그 첨부와 같은 요청의 `tools` 설명이 검사 없이 나간다.
  요청 최상위의 다른 필드는 오지 않고, LiteLLM 에 `forward_messages_as_sent: true` 를 주지 않으면 메시지의
  본문 밖 필드(`name` 등)는 검사 없이 상류로 간다. 스트리밍 답의 토큰은 LiteLLM 에 `streaming_transform_mode: incremental_diff` 를 줘야 되돌리고,
  그때도 스트리밍의 도구 호출 인자는 토큰 그대로다. 가린 것을 돌려줄 수 없는 자리(첨부 · 메시지의 다른
  필드 · 도구 호출의 이름과 인자 밖의 키 · 옛 `function_call`)의 값은 가리는 대신 막는다. 정규 꼴이 아닌
  data URL 로 실은 이미지(패딩을 뗀 base64 · URL-safe 알파벳 · base64 가 아닌 SVG 등)는 값이 없어도 막힌다.
  8MiB 를 넘는 호출은 413 으로 거절한다 — LiteLLM 이 이미지를 두 번 실어 보내 3MB 남짓한 이미지 하나로
  넘고, 게이트웨이를 `fail_on_error: false` 로 두면 그 요청은 검사 없이 나간다. 게이트웨이의 키
  하나를 여럿이 나눠 쓰거나 게이트웨이에 인증이 없으면, 같은 호출 ID 를 쓰는 사용자들을 가림이 구분하지
  못한다.
- 가드레일 서버가 지원하는 경로는 Chat Completions 다(LiteLLM 1.115.0 으로 확인). Responses API · Anthropic
  Messages 는 LiteLLM 이 요청을 바꿔서 넘겨, 옮기지 않는 자리(Responses 의 추론 요약 등)의 값이 검사 없이
  나갈 수 있고 스트리밍은 확인하지 않았다. 검열(`/v1/moderations`) 경로에서는 LiteLLM 이 가드레일을 부르지
  않는다. 이미지 생성 · 음성 합성처럼 LiteLLM 이 호출 ID 없이 넘기는 경로는 가릴 값이 있으면 막는다 — 이미지
  생성에서 LiteLLM 이 가린 글을 받고도 원문을 보내기 때문이다.
- 관찰 모드(`--observe`)에서는 아무것도 가리거나 막지 않는다. 감사 이벤트 파일은 로컬 파일일 뿐 변조를 막지
  않고, 누가 보낸 요청인지는 담지 않는다. `--audit-dir` 로 준 디렉터리가 이미 있고 그룹 · 다른 사용자가 쓸 수
  있으면 뜨지 않는다.
- AWS 키 규칙은 숫자가 든 `AKIA` · `ASIA` + 16자를, 글자만인 것은 앞뒤가 대문자 · 숫자가 아닐 때 키로
  본다. 공백을 지운 보기에서는 공백이 있던 정규화본의 경계와 나눈 모양(한 글자씩 · 두 조각 · 같은 크기 묶음 ·
  가운데 묶음이 모두 네 자 이상의 글자 + 숫자이거나 첫 묶음 뒤에 다섯 자 이상인 묶음이 있고 가운데 묶음에
  글자만인 것이 없으며 끝 묶음도 섞였거나 숫자만 · 두 자 이하인 묶음 · 넷 줄까지 접힌 꼴)을 본다. 그래서 크기가 다르게 띄운 키의 끝 · 가운데 묶음이 글자만이거나
  (`AKIA 2E0A8F3B QWERTYUI` · `AKIA 2E0A QWE 8F3B244C9`), 첫 묶음 뒤를 네 자 이하 묶음으로만 길이를 달리해
  나누거나(`AKIA 2E0 A8F3 B24 4C99 86` · `AKIA2E0A8F3B244C 99 86`), 나눠 쓴 키 바로 앞뒤에 대문자 · 숫자가 붙거나(`THANKSAKIA 2E0A8F3B244C9986` — 나누지
  않으면 잡는다), 글자만인 키를 묶어 쓰거나(`AKIA QWER TYUI OPAS DFGH` — 대문자 머리말 `ASIA EAST WEST NEWS
  DESK` 와 같은 꼴이다) 줄에서 접어 쓰거나(`AKIAQWERTYUI` ↵ `OPASDFGH`) 한 칸씩 띄어 쓴 다른 글자 바로 옆에
  한 칸씩 띄어 쓰면 놓친다. 검토에서 무작위로 나눈 키 6,000개(앞뒤에 낱말을 붙인 것 포함) 가운데 0.1.6 은
  61.6% 를 잡는다 — 0.1.5 는 모두 잡았지만 대문자 머리말 · 분기 표 · 사용권 글도 키로 막았다.
  `ASIA` 로 시작해 스무 자가 되는 영숫자 코드 표(`ASIA KR01 JP02 CN03 SG04` · `ASIA Q1 Q2 Q3 Q4 FY2024 Q1`, 한
  줄에 하나씩 적은 `ASIA` ↵ `EMEA01` ↵ `AMER02` ↵ `LATM`)와 낱말 사이도 한 칸인 20글자 띄어 쓴 머리말은 키로
  잡을 수 있다.
- 정규화가 되돌리지 못하는 인코딩(DESIGN §7.7 F3)으로 일부러 짜 맞춘 글은 놓친다.
  - 터미널 출력은 한 줄 안의 화면만 흉내 낸다 — 줄을 오가는 커서 이동(`ESC[H` · `ESC[A` · `ESC[F` ·
    `ESC M`), 글자 삭제 · 되풀이 · 삽입(`ESC[P` · `ESC[b` · `ESC[@` · 삽입 모드), 터미널 폭에 따른 줄바꿈으로
    그린 값은 터미널에서만 보인다. 커서를 왼쪽으로 옮기거나(`ESC[nD`) 줄을 바꿔(숫자 식별 번호) 앞 조각과 나눈 값
    가운데 공백을 지워야 이어지는 것(`0 1 0 - 1 2 3 4␛[8D - 5 6 7 8`, CR 로 나눈 값 사이에 `ESC[D` 를 끼운 것)은
    놓친다 — zsh 의 기록 되부르기 · node REPL 의 결과 미리보기에서 숫자가 이어 붙는 오탐을 막으려고, 시퀀스만
    지운 글의 공백 지운 글에서는 받지 않는다. 같은 까닭으로 node REPL 에서 줄을 넘긴 직후 ← → 를 누른 줄의 값을
    놓칠 수 있다. CR 로 나눈 값 바로 뒤에 띄어 쓴 숫자가 오면(`4111 1111 \r␛[K1111 1111 12/28`) 숫자가 이어
    붙어 놓친다. 거꾸로 옛 꼬리와 새 꼬리가 띄어쓰기까지 맞아 이어지면(`ls 4111 1111 ␛[10D1111 1111`) 시퀀스만
    지운 글에서 카드 · 전화번호로 잡을 수 있다. CR · 열 · 위치 이동으로 다시 그린 줄
    (`id 4111 1111\r␛[K1111 1111`)도 옛 글과 새 글을 이어 잡을 수 있다 — 줄을 넘겨 다시 그린 tmux · node · zsh
    출력의 값을 잡으려고 받는다. 평범한 도구에서는 숫자로 끝나는 검색어를 넣은 `less` 화면, macOS `top`,
    libedit 의 기록 되부르기(macOS 의 python3 REPL · sqlite3)가 드물게 이렇게 잡힌다. 터미널마다 폭이 다른
    글자(변이 선택자 U+FE0F 가 붙은 이모지, 한글 자모 U+1160 ~ U+11FF, 자리를 차지하는 결합 표지, 동아시아 모호
    폭)를 섞어 커서를 되돌린 글은 가림의 화면과 다르게 보일 수 있다.
  - 맨 base64 첨부 값이 알려진 미디어 서명으로 풀리면 그림 · 파일로 보고 쓰인 글로 읽지 않는다 — 서명 뒤에
    글을 붙여 base64 로 보낸 값은 base64 를 글로 읽는 상류에만 보인다. 서명 목록에 없는 큰 이진을 URL-safe ·
    패딩 없는 base64 로 보내면 글로 읽어 요청 글자 상한(`input_truncated`, 기본 `block`)에 막힐 수 있다.
  - 글로 읽히는 PDF 의 바이트 보기는 필터로 풀리는 스트림을 뺀다 — 필터 이름을 단 스트림에 필터로도 풀리는
    평문(16진 숫자만인 카드 번호)을 두거나, 제어 문자로 7자 이하씩 끊은 글은 놓친다.
- 끝 줄 없이 잘린 개인키는 이어지는 본문 조각까지 가리지만, 숫자 · `+/=` 가 없는 16자 미만 조각은 영어 낱말과
  구별할 수 없어 본문으로 보지 않는다.
- L1 이 사람 이름의 일부를 다른 종류(주소 등)로 표시할 때가 있다(`홍길동` → `홍` 주소 + `길동` 이름). 가리기는
  하지만 토큰 이름이 틀린다.
- 영어 텍스트의 문맥 개체는 거의 못 본다(TAB DIRECT 0.036).
- L1 을 붙였을 때의 노트북 CPU 지연은 판정에 쓸 값이 아직 없다. M1 에서 잰 참고값 둘만 있다.
  - 배포 INT8 의 추론 하나 — 중앙값이 128토큰 0.09초 · 500토큰 0.50초, 8개가 함께 돌면 0.38초 · 2.16초였다. 다른
    작업이 도는 기기에서 한 번 쟀다([OPERATIONS 4절](https://github.com/seok-hee97/garim-guard/blob/main/docs/OPERATIONS.md)).
  - 미니 학습 체크포인트(그래프 · 크기는 같다)의 INT8 — 128 / 256 / 512토큰에서 p50 233 / 587 / 942 ms, RSS 653MB
    였다. 다른 실험이 CPU 를 쓰는 중(load ≈ 12)에 `nice 15` · 3스레드로 재서 "판정용 아님" 으로 적은
    값이다([IMPLEMENTATION_STATUS](https://github.com/seok-hee97/garim-guard/blob/main/docs/IMPLEMENTATION_STATUS.md) "첫 INT8 지연 실측").

## 문서

| 문서 | 내용 |
|---|---|
| [docs/SUMMARY.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/SUMMARY.md) | 외부 검토용 요약 |
| [docs/SUBMISSION.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/SUBMISSION.md) | 제출 안내 — 브리프 요건 · 설계 목표 대비 실적 |
| [docs/ARCHITECTURE.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/ARCHITECTURE.md) | 지금의 구조 — 아키텍처 · 모델 · 학습 방법 · 데이터 · 평가 |
| [docs/DESIGN.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/DESIGN.md) | 설계 기록 — 결정한 때의 판단과 근거(탐지 계층, 모델 선택, 평가 계획) |
| [docs/LIBRARY.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/LIBRARY.md) | 앱에서 쓰기 — `Guard` · 요청 검사 · OpenAI SDK · 대화 |
| [docs/THREAT_MODEL.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/THREAT_MODEL.md) | 위협 모델 — 지키는 것 · 막지 않는 것 · 표준 대응 · 출시 기준 |
| [docs/OPERATIONS.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/OPERATIONS.md) | 운영 — 감사 이벤트 · 메트릭 · 관찰 모드 · LiteLLM 가드레일 연동 |
| [docs/RESULTS.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/RESULTS.md) · [RESULTS_L1.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/RESULTS_L1.md) · [RESULTS_L1_R2.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/RESULTS_L1_R2.md) | 학습 전 · 첫 학습 · 2차 학습 판정 |
| [docs/README.md](https://github.com/seok-hee97/garim-guard/blob/main/docs/README.md) | 문서 전체 지도 |

## 개발

```bash
uv sync --extra train --extra dev --extra l1 --extra docs
uv run python -m pytest
uv run ruff check garim bench tests tools train examples
uv run ruff format --check garim bench tests tools train examples
uv run python train/validate_sources.py && uv run python train/validate_models.py
```

`[dev]` 만 설치하면 torch 가 필요한 학습 · 내보내기 테스트는 건너뛴다. CI 는 단위 테스트 · lint · 설계
probe 와 함께 **검사 경로가 소켓을 열지 않는지**(`tools/no_external_calls.py`)와 **체크섬을 통과하는
주민등록번호가 커밋되지 않았는지**(`tools/no_committed_pii.py`)를 확인한다. 새 버전을 내는 순서와 직전
릴리스와의 대조(`bench/release_diff.py`)는
[RELEASING.md](https://github.com/seok-hee97/garim-guard/blob/main/RELEASING.md) 에 있다.

## 라이선스

| 대상 | 라이선스 |
|---|---|
| 코드 | [Apache-2.0](https://github.com/seok-hee97/garim-guard/blob/main/LICENSE) |
| L1 가중치 | **CC-BY-SA-4.0** — 학습 데이터 KLUE-NER(CC-BY-SA-4.0)의 ShareAlike 를 따른 보수적 선택 |
| L2 GGUF | **Apache-2.0** — 원 모델 `google/gemma-4-E2B-it` 의 라이선스 |
| 데이터 | 원천별 라이선스(CC-BY-4.0 · CC-BY-SA-4.0 · MIT · Apache-2.0) — dataset 카드 |

이전 프로젝트 SafeAgent-KR 은 `legacy-safeagent` 브랜치에 있다 — [NOTICE](https://github.com/seok-hee97/garim-guard/blob/main/NOTICE).
