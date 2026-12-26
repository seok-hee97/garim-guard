# 문서 지도

가림의 문서는 **결정을 먼저 적고, 측정한 뒤, 빗나간 것까지 그대로 남긴다.** 그래서 오래된 문서도 지우지
않고 "언제 · 무엇을 보고 쓴 것인지" 를 머리에 적어 둔다. 처음이면 위에서 아래로 읽는다.

## 먼저 읽을 것

| 문서 | 내용 |
|---|---|
| [SUBMISSION.md](SUBMISSION.md) | 제출 안내 — 과제 브리프 요건 · 설계 목표와 실제 결과의 대조, 재지 못한 것 |
| [SUMMARY.md](SUMMARY.md) | 외부 검토용 요약 — 무엇을 왜 만들었고 지금 어디까지 왔는가 |
| [../README.md](../README.md) | 설치 · 사용법 · 성능 요약 |
| [LIBRARY.md](LIBRARY.md) | 앱에서 쓰기 — `Guard` · 요청 검사 · OpenAI SDK · 대화 · 비동기 |
| [INTEGRATION.md](INTEGRATION.md) | 외부 모델 연결 — 로컬 LLM · ONNX 폴더 · 파이썬 백엔드 계약과 예시, 같은 셋으로 재는 법 |
| [OPERATIONS.md](OPERATIONS.md) | 운영 — 감사 이벤트 · 상태와 메트릭 · 관찰 모드 · 덜 본 요청의 최소 판정 · LiteLLM 가드레일 연동과 확인한 범위 |
| [MODEL_CARD_L1.md](MODEL_CARD_L1.md) | 배포 L1 모델 카드 — 데이터 · 교사 · 결과 · 한계 |

## 설계

| 문서 | 내용 |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | **지금의 구조** — 프로그램 아키텍처 · 모델 · 학습 방법 · 데이터 · 평가 · 한계. 코드에서 옮겨 적었다 |
| [DESIGN.md](DESIGN.md) | **설계 기록** — 결정한 때의 판단과 근거. L0 · L1 · L2 계층, 정규화, 모델 · 라이선스 선택, 학습 · 평가 계획, 검토 기록. 지금과 다른 곳은 머리에 적었다 |
| [THREAT_MODEL.md](THREAT_MODEL.md) | 위협 모델 — 무엇을 누구로부터 지키고 무엇을 막지 않는가, 표준 대응표, 출시 기준 |
| [LABELING_GUIDE.md](LABELING_GUIDE.md) | 사람 검수를 할 때의 공격 라벨 기준 |
| [L2_EVALUATION.md](L2_EVALUATION.md) | L2 축별 평가 현황 — 파인튜닝 없이 얻은 것(2026-08) |
| [probes/](probes/) | 설계 부록 A 의 검증 스크립트 — 체크섬 · 오탐원 · 정규화 · 오프셋 · 볼트 · 토큰 효율. CI 가 돌린다 |

## 측정 결과 — 시간 순

| 문서 | 기준 | 내용 |
|---|---|---|
| [RESULTS.md](RESULTS.md) | L1 학습 전 | L0 · 기성 도구 · 교사 · Gemma 4 L2 실측 |
| [RESULTS_L1.md](RESULTS_L1.md) | 첫 학습(R1) | 봉인 test · 외부 벤치 · 찾은 결함 넷 — **배포 모델** |
| [PREREG_L1_R2.md](PREREG_L1_R2.md) | 2차 학습 전 | 무엇을 바꾸고 무엇으로 판정할지 학습 전에 고정한 사전 등록 · 벗어남 기록 |
| [RESULTS_L1_R2.md](RESULTS_L1_R2.md) | 2차 학습(R2) | 사전 등록 판정 — 불채택, 측정 중 찾은 INT8 결함 |
| [PREREG_COMPARE.md](PREREG_COMPARE.md) | 비교 측정 전(초안) | 다른 가드레일 · Presidio 와 견줄 셋 · 상대 · 지표 · 분석. 아직 고정하지 않았다 |

## 재현 · 운영

| 문서 | 내용 |
|---|---|
| [TRAINING.md](TRAINING.md) | 자산 고정 → 코퍼스 → 교사 합의 → 봉인 → 학습 → 내보내기 · 평가 |
| [RUNPOD.md](RUNPOD.md) | GPU(RunPod) 실행 절차와 실제 실행에서 겪은 문제 · 해시 대조값 |
| [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) | 구성요소별 구현 상태와 남은 일 |
| [../RELEASING.md](../RELEASING.md) | 릴리스 절차 — 테스트 · 직전 릴리스와의 대조 · 태그 · PyPI |

## 평가 원칙 — 모든 결과 문서에 적용

1. **재현율 옆에 항상 FPR.** 단일 평균을 내지 않는다.
2. **동어반복 금지.** 생성기와 탐지기가 같은 규칙을 공유하는 자작 셋의 수치는 회귀 지표다. 헤드라인은
   시스템이 질 수 있는 외부 셋에서만 낸다.
3. **n 은 행이 아니라 군집이다.** 같은 기본 문장의 변주는 한 family 로 묶어 bootstrap 한다.
4. **지는 경로를 미리 적는다.** 판정 기준은 결과 전에 등록하고, 빗나가면 그대로 보고한다.

## 커밋 해시에 대해

2026-10-28 공개 전에 이력을 두 번 다시 썼다 — 커밋 메시지 정리, 그리고 로컬 작업 지침 파일(`CLAUDE.md`)을
모든 커밋에서 뺀 것. 그 밖의 파일 내용은 그대로다. 문서 안의 커밋 해시는 새 이력으로 바꿨고, `data/` 봉인
manifest 의 `git_commit` 처럼 그 전에 기록된 해시는 [commit-map-2026-10-28.tsv](commit-map-2026-10-28.tsv)로
지금 해시를 찾는다(옛 해시 → 지금 해시, 두 번의 정리를 이어 붙인 값).
