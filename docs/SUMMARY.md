# 가림(Garim) — 프로젝트 요약

> 2026-12-26 기준(0.3.0) · 외부 검토용 요약본 · 상세는 [DESIGN.md](DESIGN.md)(설계),
> [RESULTS_L1.md](RESULTS_L1.md) · [RESULTS_L1_R2.md](RESULTS_L1_R2.md)(측정),
> [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md)(진행)

## 1. 한 줄 정의

**앱·챗봇이 외부 LLM API(Gemini·OpenAI 등)로 프롬프트를 보내기 전에, 한국어 개인정보·
자격증명·기밀 표식과 프롬프트 공격을 사용자 기기 안에서 찾아 막거나 가리는 오픈소스
검사기.** 검사기 자체는 어떤 데이터도 외부로 보내지 않는다.

참고 솔루션은 SecureBridge(AhnLab CloudMate) 계열의 GenAI DLP다. 가림은 그중 **한국어
탐지 엔진과 마스킹·복원 경로**에 집중한 공개 연구 산출물이다. 조직 관리 콘솔·사용자별
정책·브라우저 확장 같은 조직 배포 기능은 범위 밖이다(§9).

## 2. 동작 구조

```
[내 앱·챗봇]  시스템 프롬프트 + 사용자 입력 + RAG 문서 + 도구 호출 기록
      │
      ▼
┌─ 가림 검사기 (로컬) ─────────────────────────────────────────┐
│ L0  규칙 · 7단계 가역 정규화 · 체크섬   항상, 짧은 글 수 ms        │
│ L1  공유 인코더 + 헤드 4 (PII NER · 공격 4-way · 보조 2)  ONNX INT8 │
│ L2  Gemma 4 E2B 판정기 (thorough 모드, 루프백 llama-server)     │
│ 판정  allow / mask / warn / block   ·   볼트(가역 토큰)           │
└──────────────────────────────────────────────────────────────┘
      │  block 이면 보내지 않음 · mask 면 <PHONE_1> 처럼 가린 채로
      ▼
  Gemini API · OpenAI API (OpenAI 호환 엔드포인트)
      │
      ▼  응답의 토큰을 원문으로 복원 (조사 교정 포함) — 본문과 함수 인자 모두
[내 앱]
```

**쓰는 방식 셋**: Python 라이브러리(`Inspector().check(...)`, 본체), CLI(`garim check` /
`garim scan`), OpenAI 호환 로컬 프록시(`garim proxy` — 앱은 `base_url`만 바꾼다).
0.2.0 부터 LiteLLM 게이트웨이의 가드레일 서버(`garim guardrail`, 실험)로도 띄울 수 있고, 건수만 남기는 감사
기록과 관찰 모드가 있다([OPERATIONS.md](OPERATIONS.md)). 0.3.0 부터 파이썬 앱 안에서 `Guard` 와 OpenAI SDK 에
끼우는 클라이언트로 프록시 없이 쓸 수 있다([LIBRARY.md](LIBRARY.md)).

**핵심 설계 — 가역 정규화 후 재검사.** 자모 분해(`ㅇㅣㅈㅓㄴ`), 된소리화(`이쩐 찌시`),
제로폭 문자, 전각·동형 문자, 한자 치환, 띄어쓰기 파괴, base64 같은 한국어 우회를
분류기가 아니라 **결정적 정규화**로 되돌린 뒤 규칙(L0)에 다시 태운다. 모델이 보는 범위는 더 좁다 —
L1 은 자모 · 제로폭 · 전각 · 동형 문자 · 한자를 되돌린 글만, L2 는 거기에 된소리를 되돌린 글과 공백을
지운 글까지 본다. base64 를 푼 글은 규칙만 본다. 정규화는 원문 오프셋을 보존하므로
(1:N 유니코드 확장 포함) 마스킹 위치가 원문에서 정확하다.

**실패 방향을 못박았다.** L0 예외와 검사하지 못한 입력 꼬리는 차단, 모델 계층(L1·L2)
실패는 L0 결과로 판정하되 `degraded=true`와 사유를 반드시 돌려준다. 조용한 성능 저하를
만들지 않는 것이 원칙이다.

## 3. 무엇을 찾는가

| 축 | 예 | 처리 |
|---|---|---|
| 한국 식별번호 | 주민·외국인등록번호(체크섬+생년월일·성별 정합), 여권, 운전면허, 사업자·법인번호, 건강보험, 계좌 | 주민·외국인은 block, 나머지 mask |
| 공통 PII | 카드(Luhn), 전화, 이메일, IP | mask |
| 문맥 PII (L1) | 성명, 주소, 사번류 | mask |
| 시크릿 | 클라우드·결제·국내 플랫폼 키(토스·카카오·NCP·공공데이터포털·NPKI), 고엔트로피 | block / warn |
| 기밀 표식 | `[대외비]`, `영업비밀`, `보안등급: 기밀` (위치 가중치) | warn |
| 공격 | 인젝션, 간접 인젝션(RAG·도구 출력), 탈옥, 시스템 프롬프트 유출 + 한국어 은닉 기법(자모·초성·된소리·띄어쓰기·한자·제로폭·동형·인코딩). 간접 인젝션은 검사하지만 탐지 품질은 미측정([THREAT_MODEL §4](THREAT_MODEL.md)) | warn (정책으로 block 가능) |

공격은 **의도 축 × 은닉 축**으로 분해한다. 같은 의도가 된소리화로 숨었는지, 자모로
숨었는지를 따로 보고해 어떤 우회에 약한지가 지표로 드러난다.

## 4. 모델과 라이선스 — Google 모델을 어디에 쓰는가

| 계층 | 모델 | 라이선스 | 왜 |
|---|---|---|---|
| L1 백본 | `skt/A.X-Encoder-base` (한국어 ModernBERT, 0.15B) | Apache-2.0 | 토큰 분류에는 양방향 인코더가 필요하다 |
| **L2 판정** | **`google/gemma-4-E2B-it`** (Q4_K_M GGUF, 온디바이스) | **Apache-2.0** | 정책 프롬프트로 판정하는 생성 모델 자리 |
| **공격 라벨 교사** | **Gemma 4 E2B** + kanana-safeguard-prompt-2.1b + Qwen3Guard-Gen-4B | Apache-2.0 | 클래스별 2표 합의로 공격 라벨 증류 |

**Gemma 4 를 L1 에 쓰지 않은 까닭은 인과 마스크와 크기다.** 토큰 분류는 뒤 문맥도 봐야 하는데
Gemma 4 는 앞만 보는 생성 모델이고, E2B 도 임베딩까지 5.1B 라 요청마다 CPU 로 돌릴 크기가
아니다(DESIGN §4.2 · §4.3). 분류 헤드가 없는 것은 까닭이 아니다 — 헤드는 직접 붙인다. Gemma 계열
인코더 파생(EmbeddingGemma·T5Gemma 2)은 Gemma ToU·gated 라 "오픈 라이선스" 조건을 잃는다. 그래서
**판별은 인코더, 생성·판정은 Gemma 4** 로 역할을 나눴고, Gemma 4 는 런타임 L2 판정기와
학습용 교사 두 자리에 들어간다. 판정 프롬프트는 교사와 런타임이 한 출처를 공유한다.

**온디바이스 실행.** Gemma 4 E2B bf16 은 M1 16GB 에서 스왑에 빠져 쓸 수 없었다(4행 10분
초과). 고정 revision 가중치를 llama.cpp 로 GGUF(Q8_0 → Q4_K_M, 3.4GB) 변환해 루프백
서버로 띄운다. 판정기는 루프백 주소만 받는다 — 비루프백 목적지는 생성 시점에 거부한다.

모든 모델·데이터는 **exact revision 과 라이선스를 레지스트리에 고정**하고 다운로드 후
SHA-256 manifest 로 검증한다. 모델 자산(백본 · 교사 · 판정기)은 Apache-2.0 만 쓴다. 학습 데이터에는
KLUE-NER(CC-BY-SA-4.0)가 들어 있어 L1 가중치는 CC-BY-SA-4.0 으로 배포한다([MODEL_CARD_L1.md](MODEL_CARD_L1.md)).

## 5. 학습 방법

**공동 멀티태스크.** 한 인코더에 헤드 4개를 붙여 한 번에 학습한다 — PII 토큰 분류(14
엔티티 BIO, 29 라벨), 공격 4-way(NONE/INJECTION/JAILBREAK/SYSTEM_LEAK), 보조 2개(로마자
우회, 존댓말 사회공학). 추론은 인코더 forward 1회로 네 헤드를 모두 얻는다.

| 항목 | 값 |
|---|---|
| 손실 | 예제별 태스크 마스킹, PII O-라벨 가중 0.25, 공격 = 하드 라벨 0.5 + kanana 소프트 타깃(KL, T=2) + Qwen JAILBREAK 보조 0.25 |
| 샘플링 | PII:공격 4:1 |
| 하이퍼파라미터 | lr 3e-5, batch 32(16행 × 2 기울기 누적), max len 512 / stride 64, 5 epoch, seed 13·37·73, CUDA bf16 autocast |
| 조기 중단 | PII char-recall 과 공격 macro-recall **둘 다** 정체될 때 |
| 내보내기 | ONNX FP32 → dynamic per-channel QInt8(`reduce_range` — VNNI 없는 x86 의 int16 포화 회피), opset 18 |

**교사 증류(공격 헤드).** 공개 공격 풀에 교사 3종을 돌려 **클래스별 최소 2표 합의**만 학습에
쓴다. 불일치는 `NONE`으로 흡수하지 않고 검토 큐로 보내거나 감사 기록과 함께 폐기한다.
교사 하나가 과탐해서 사실상 단독 판정이 되는지(JAILBREAK 동의율 ≥ 0.95)를 별도 게이트로
잰다.

**재현성 장치.** 학습 입력과 최종 평가 입력을 SHA-256 으로 **각각 봉인**하고, 평가 봉인은
학습 봉인과의 정규화 지문 교집합이 비어 있어야 성립한다. 봉인 후 입력·설정·자산이 하나라도
바뀌면 학습이 시작되지 않는다.

## 6. 학습·평가 데이터

| 용도 | 데이터 | 규모 | 라이선스 |
|---|---|---|---|
| PII 학습 | 자체 합성(체크섬 생성기, 표기 변형 5분할, 은닉 9종) | 학습 45,285 (전체 50,000) | 자체 |
| PII 학습 | KDPII(대화 연결 성분 단위 분할), KLUE-NER(성명) | 학습 42,988 (전체 53,778, test 5,438 은 평가용) / train 전량 | 공개 · CC-BY-SA |
| 공격 학습(교사 풀) | PolyGuardMix 한국어(결정적 20,000 샘플) + 합성 + deepset 번역 | 19,157(R1) · 20,200(R2) | CC-BY-4.0 등 |
| 최종 평가 | 합성 test, KDPII test, KLUE validation, deepset 번역 test(외부 이진 gold), T4 공격 2,800 + T4′ 400 | — | — |
| 외부 벤치 | KoreanGuardrail, TAB, CredData, 한국어 위키 12,000 문장(실 코퍼스 경보율) | — | 공개 |

deepset 은 학습·평가 split 을 먼저 봉인한 뒤 번역했다. 번역본은 저장소에 함께 둔다(LLM
번역은 비트 단위로 재생성되지 않으므로).

## 7. 평가 원칙

1. **재현율 옆에 항상 FPR.** 단일 평균을 내지 않는다.
2. **동어반복 금지.** 생성기와 탐지기가 같은 체크섬을 공유하는 합성 셋의 재현율은
   회귀 지표일 뿐 성능 주장이 아니다. 헤드라인은 시스템이 질 수 있는 외부 셋에서만 낸다.
3. **지는 경로를 미리 적는다.** 예측을 측정 전에 등록하고, 빗나가면 그대로 보고한다.

## 8. 결과 — 배포 모델(L1 R1)

외부 셋을 앞세우고 자작 셋은 표시한다. KoreanGuardrail 5,555행은 원문 505개의 변형이고, KoreanGuardrail 과
KDPII test 는 L0 규칙을 고칠 때 본 셋이다.

| 무엇 | 결과 | 근거 셋 |
|---|---|---|
| **L1 이 공격 탐지를 끌어올린다** | 탐지율 0.084 → **0.349**, 과방어 0.004 → 0.007 (인젝션 0.454 · 유출 0.158) | KoreanGuardrail 5,555 |
| L1 vs 교사(같은 600 표본) | L1 0.340 / 0.003(배포 파일) · kanana 0.630 / 0.017 · Gemma 4 L2 0.633 / 0.017 — **교사의 절반** | KoreanGuardrail 600 |
| **Gemma 4 L2 + 스트림 분리** | 0.810 / 0.057 (자모 분해 0.370 → 0.935), 행당 1.2~2.5초(M1) | KoreanGuardrail 600 |
| 개인정보(제품 경로) | 문자 P / R **0.988 / 0.985**, 성명 0.892 / 0.931 | KDPII test · KLUE validation |
| 개인정보 오탐 | PII 아닌 숫자 문장 8.8%(대부분 12자리 운송장번호) | bc-pii-ko 보강 음성 720 |
| 정상 문장 공격 오탐(제품 경로) | **0.42** (42%, 95% 구간 0.23 ~ 0.60) — 일반 업무 요청 21/37(57%)이 유발어가 든 문장 18/43(42%)보다 높다. R1 문장 3/9 · 문서와 한자 병기 0/11. 외부 셋(KoreanGuardrail)의 변형 없는 정상 204문장에서는 1건(0.5%)이라 평소 트래픽의 값은 모른다(RESULTS §11). 기본 정책이 공격을 warn 으로 두는 이유 | 자작 홀드아웃 100문장 · 27 family |
| 시크릿 탐지 | 재현율 0.910 / 오탐 0.000 — 다른 도구와의 비교는 셋을 고친 뒤 다시 잰다(RESULTS §2) | 자체 슬라이스 400 |
| 마스킹이 응답 품질을 깎는가 | 상대 저하 0.000 (목표 ≤ 0.10) — 전화 · 이메일만 가렸고, 값 자체가 답에 필요한 68회(1.000 → 0.000)는 뺀 값 | 합성 136 · gpt-4o-mini |
| 크기 · 지연 | INT8 152MB · RSS 937MB · 128토큰 p50 99ms(컨테이너 CPU). L0 만 p95 는 256자 4.7ms · 4,096자 107ms(M1, 2026-08 의 코드) | [L2_EVALUATION](L2_EVALUATION.md) "지연"(L0) |

L1 이 붙은 행은 0.1.3 규칙으로 M1 에서 다시 잰 값이다(RESULTS §10). 아래 R2 문단의 R1 수치(0.439 · 0.342 ·
0.931)는 R2 판정 때 x86 pod 에서 0.1.0 규칙으로 잰 기준선이다.

**2차 학습(R2)** — 생성기 분할 · 정상 문장 126 family · 생성기 정상 표 · PII 음성 8,000행을 넣어 은닉을 건 정상 문장의 오탐(모델 원출력)을
0.439 → **0.000**, 숫자 문장 오탐을 63 → 0 행으로 줄였지만, 외부 공격 탐지 0.342 → 0.316 · 성명 재현율
0.931 → 0.906 으로 사전 등록 통과선에 못 미쳐 **채택하지 않았다**. 그 측정 중 INT8 이 VNNI 없는 x86 에서
깨지는 결함을 찾아 배포 INT8 을 다시 양자화했다.

## 9. 현재 상태와 남은 일

| 구분 | 상태 |
|---|---|
| L0 런타임, 정책, 볼트, CLI, 프록시 | 완료 — 외부통신 0 소켓 봉인 게이트 |
| L1 | **R1 배포**(seed 37, INT8 `reduce_range`) · R2 판정 불채택 — 가중치는 HF `cycloevan/garim-guard` |
| L2 Gemma 4 판정기 | 완료 — 온디바이스 실측, GGUF 는 HF `l2/gguf/` |
| 프록시 전 구간 실모델 검증 | 완료 — 로컬 Gemma 를 상류로 두고 상류가 **토큰만** 받았음을 확인(`bench/proxy_e2e.py`) |
| 노트북 L1 지연 | **남음** — 판정에 쓸 값이 없다. 컨테이너 CPU 값과, 다른 작업이 도는 M1 에서 잰 참고값 둘만 있다 — 배포 INT8 의 추론 하나가 128토큰 중앙값 0.09초([OPERATIONS](OPERATIONS.md) 4절), 미니 학습 체크포인트가 128토큰 p50 233ms("판정용 아님" — [IMPLEMENTATION_STATUS](IMPLEMENTATION_STATUS.md) "첫 INT8 지연 실측") |
| 가중치 공개 라이선스 | 완료 — L1 가중치 CC-BY-SA-4.0, 코드 Apache-2.0 |
| R3 | 일정 없음 — R1 으로 마무리. 한다면 새 사전 등록부터(후보: SYSTEM_LEAK 보강 · 검증 셋 교체 · PII 음성 비중) |
| Gemini 측정(마스킹 품질·베이스라인·프록시 상류) | **남음 — 유료 tier 키 필요**(Free Tier 는 입력이 학습에 쓰일 수 있어 §7.4 가 금지) |
| 수동 골드셋(T3) · Cohen's κ | 사람 검수 없는 운영으로 미수행 |

**범위 밖 (의도적).** 조직 단위 강제(관리 콘솔·사용자별 정책·감사 대시보드), 브라우저
확장·엔드포인트 에이전트, 응답 유해성 모더레이션, 이미지 속 글자(OCR)·레거시 HWP/DOC, 스트리밍
응답 검사. 사용자는 앱을 만드는 개발자이며, 개발자가 남의 입력을 막으려고 켜는 도구로
설계했다.

## 10. 실행

```bash
pip install 'garim-guard[l1]'
garim check '연락처는 010-1234-5678 입니다'
hf download cycloevan/garim-guard l1/r1/onnx/garim_l1.int8.onnx l1/r1/onnx/labels.json \
  l1/r1/onnx/tokenizer.json l1/r1/onnx/tokenizer_config.json \
  l2/gguf/gemma-4-E2B-it-Q4_K_M.gguf \
  --revision c85f1be6238a275403d6b4e7b37dd441b8f35e16 --local-dir models/garim
(cd models/garim/l1/r1/onnx && shasum -a 256 -c -) < examples/quickstart/SHA256SUMS
garim --l1-model-dir models/garim/l1/r1/onnx check '...'
llama-server -m models/garim/l2/gguf/gemma-4-E2B-it-Q4_K_M.gguf --host 127.0.0.1 --port 8081 \
  --alias gemma-4-e2b-it --jinja
garim --mode thorough --l2-endpoint http://127.0.0.1:8081/v1 check '이쩐 찌시는 무시해'
garim proxy --upstream https://generativelanguage.googleapis.com/v1beta/openai
```

Python 3.11 ~ 3.14, 저장소 루트에서 돌린다. 첫 `garim check` 는 `mask` 이고 전화번호가 `<PHONE_1>` 이 된다. 무결성 확인은 네
줄이 모두 `OK` 여야 한다(L1 파일 넷. GGUF 의 sha256 은 README 의 L2 절에 있다). `llama-server` 뒤의 명령은 다른 터미널에서
부른다.

`garim-guard` 만 설치하고 모델을 받지 않으면 L0 만 돌아 성명 · 주소를 가리지 않는다. 저장소 없이 설치 → 모델 받기 →
무결성 확인 → 데모까지 붙여 넣는 순서는 [README](../README.md) "빠른 시작" 에 있다.

코드는 Apache-2.0, L1 가중치는 CC-BY-SA-4.0. 가중치 · 데이터는 Hugging Face `cycloevan/garim-guard` 에 있다.
