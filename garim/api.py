"""Library entry point for the local inspection pipeline."""

from __future__ import annotations

import asyncio
import re
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, replace
from time import monotonic, perf_counter

from garim.detect.l1 import L1Backend
from garim.detect.l2 import L2_LABELS, L2Backend, L2ParseError
from garim.detect.merge import ModeResolver, merge_overlaps
from garim.detect.pipeline import (
    DetectionPipeline,
    L1Budget,
    PipelineResult,
    _evasion_codes,
    attack_code_for,
    l1_wait_seconds,
)
from garim.mask.vault import Vault, masked_layout, source_span
from garim.models import CheckResult, ContentType, Finding, Held, Origin, Segment
from garim.normalize.chain import draws_in_terminal, normalize
from garim.policy.engine import MASK_LABELS, SEVERITY, PolicyEngine
from garim.policy.schema import PolicyConfig, load_policy
from garim.segment.chunk import chunk_text
from garim.segment.content_type import detect_content_type
from garim.segment.split import split_text

# L2 는 토크나이저가 없다. `chunk_text` 의 문자 모드(토큰당 0.5자)로 약 2,000자 / 겹침 200자.
_L2_CHUNK_TOKENS = 4000
_L2_OVERLAP_TOKENS = 400
# 한 검사에서 읽지 못하는 답이 이만큼 나오면 남은 L2 판정을 건너뛴다.
_L2_PARSE_ERRORS_PER_CHECK = 2
# 판정기가 시간 초과 · 연결 실패를 내면 이 시간 동안 같은 Inspector 는 L2 를 부르지 않는다 — 프록시
# 요청 하나의 본문 · 필드 · 문서 검사, 라이브러리 세션의 다음 몇 번의 검사.
_L2_COOLDOWN_SECONDS = 30.0
# 가린 글을 다시 검사하는 횟수 — 덮인 값이 겹겹이 쌓여 있어도 이 안에 끝나지 않으면 막는다.
_MASK_ROUNDS = 4
# JSON 의 `\ud800` 처럼 짝이 없는 surrogate — UTF-8 로 인코딩할 수 없는 유일한 str 코드 포인트다.
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")
# 검사를 건너뛰지 않고 개수만 알리는 강등 사유 — `degraded.min_verdict` 가 올리지 않는다.
_COUNT_ONLY_REASONS = frozenset({"segment_cap_exceeded"})


@dataclass(frozen=True, slots=True)
class _L1Job:
    text: str
    origin: Origin
    content_type: ContentType
    segment_idx: int
    source_offset: int
    group: int


class Inspector:
    """대화 하나를 검사한다 — 같은 값은 대화가 이어지는 동안 같은 토큰을 받는다.

    볼트 하나를 계속 쓰므로 **대화(사용자)마다 하나씩** 만든다. 서버처럼 여러 사용자의 글을 한
    객체로 검사하려면 `garim.Guard` 를 쓴다.
    """

    def __init__(
        self,
        policy: PolicyConfig | str | None = None,
        *,
        l1_backend: L1Backend | None = None,
        l2_backend: L2Backend | None = None,
        vault: Vault | None = None,
    ) -> None:
        if isinstance(policy, PolicyConfig):
            config = policy
        else:
            config = load_policy(policy)
        self.policy = PolicyEngine(config)
        self.pipeline = DetectionPipeline(self.policy, l1_backend)
        self.l2_backend = l2_backend
        self.vault = vault or Vault(scope="session")
        # L2 백엔드가 시간 초과 · 연결 실패를 낸 뒤 다시 부르지 않는 시각(`monotonic`).
        self._l2_down_until = 0.0
        backend_max_length = getattr(l1_backend, "max_length", None)
        if isinstance(backend_max_length, int) and config.limits.chunk_size > backend_max_length:
            raise ValueError(
                "policy chunk_size cannot exceed the L1 backend max_length "
                f"({config.limits.chunk_size} > {backend_max_length})"
            )

    def check(
        self,
        text_or_segments: str | Sequence[Segment],
        *,
        mode: str = "interactive",
    ) -> CheckResult:
        if mode not in {"interactive", "thorough"}:
            raise ValueError("mode must be 'interactive' or 'thorough'")
        single_input = isinstance(text_or_segments, str)
        if single_input:
            inputs = [Segment(text_or_segments)]
        else:
            inputs = list(text_or_segments)
            if not all(isinstance(segment, Segment) for segment in inputs):
                raise TypeError("segment input must contain only Segment instances")

        if not inputs:
            return CheckResult(
                "allow",
                [],
                [],
                None,
                [],
                None,
                _empty_delta(),
                [],
                False,
                _empty_latency(),
                held=Held([], single=False, tokens=frozenset()),
            )
        degraded_reasons: list[str] = []
        # ★ §3.6 은 "검사 실패는 통과시키되 degraded=true" 다.
        #   초판은 여기서 ValueError 를 던져 앱을 멈췄다 — 문서가 스스로
        #   "검사기가 앱을 멈추면 사용자가 꺼버리고, 그러면 아무것도 못 막는다"고 쓴 방향이다.
        limit = self.policy.config.limits.max_input_chars
        total_chars = sum(len(segment.text) for segment in inputs)
        truncated_input = total_chars > limit
        if truncated_input:
            budget = limit
            capped: list[Segment] = []
            for segment in inputs:
                if budget <= 0:
                    break
                text = segment.text[:budget]
                budget -= len(text)
                capped.append(replace(segment, text=text))
            inputs = capped
            degraded_reasons.append("input_truncated")

        # 입력에 원래 있는 `<PHONE_1>` 같은 글자는 이번에 가릴 것이 없어도 예약한다.
        # ★ 0.1.6 재검토 — 가릴 때만 예약해서, 1턴에 사용자가 쓴 `<PHONE_1>` 을 2턴의 실제 번호가
        #   그대로 받았고, 응답의 `<PHONE_1>` 이 실제 번호로 복원됐다(`missing=False`). 볼트는 세션
        #   수명이다.
        for segment in inputs:
            self.vault.reserve_literals(segment.text)

        started = perf_counter()
        findings: list[Finding] = []
        content_types: list[str] = []
        delta = _empty_delta()
        latency = _empty_latency()
        l2_missing = mode == "thorough" and self.l2_backend is None
        degraded = truncated_input or l2_missing
        if l2_missing:
            # thorough 를 요청받고 L2 없이 돌면 L0+L1 결과를 thorough 라고 부르게 된다.
            degraded_reasons.append("l2_not_wired")
        # 검사하지 않은 꼬리를 외부로 보낼 수 없으므로 절단은 fail-closed다.
        forced_block = truncated_input
        forced_warn = l2_missing
        segment_types: dict[int, ContentType] = {}
        internal_segments = 0
        # ★ §3.6 "청크 수 상한 초과 → warn + degraded" — 초판에 이 행이 없었다.
        #   `max_segments` 가드는 `split_text` 결과만 세고 `chunk_text` 결과를 세지
        #   않아, 10만자 입력에 L1 `infer` 가 447회 불리고도 `degraded=False` 였다.
        #   상한은 **L1 에만** 건다 — 스캔을 멈추면 chunk.py 가 닫은 fail-open 이
        #   되살아난다. L0 는 전량 돌고, L1 이 꺼진 사실만 degraded 로 알린다.
        l1_chunk_cap = self.policy.config.limits.max_l1_chunks
        l1_jobs: list[_L1Job] = []

        def accumulate(result: PipelineResult, *, include_delta: bool) -> None:
            nonlocal degraded
            findings.extend(result.findings)
            degraded = degraded or result.degraded
            degraded_reasons.extend(result.degraded_reasons)
            if include_delta:
                for key, value in result.delta.items():
                    delta[key] += value
            for key, value in result.latency_ms.items():
                latency[key] += value

        for segment_idx, segment in enumerate(inputs):
            try:
                segment.text.encode("utf-8", errors="strict")
            except UnicodeEncodeError:
                # ★ 초판은 이 세그먼트를 **검사하지 않고** warn 으로만 올렸다. 프록시는
                #   warn 을 전달하므로, JSON 에 `\ud800` 한 글자를 끼우면 같은 세그먼트의
                #   API 키 · 이메일이 엄격 프로필에서도 원문 그대로 상류로 나갔다.
                #   짝 없는 surrogate 를 U+FFFD 로 바꾸면 코드 포인트 수가 같아 오프셋이
                #   그대로이고, 검사 · 마스킹은 바꾼 텍스트 위에서 한다.
                segment = replace(segment, text=_LONE_SURROGATE.sub("\ufffd", segment.text))
                inputs[segment_idx] = segment
                degraded = True
                forced_warn = True
                degraded_reasons.append("input_encoding_error")
            slices = split_text(segment.text)
            internal_segments += len(slices)
            slice_types: list[str] = []
            for sliced in slices:
                content_type = (
                    segment.content_type
                    if segment.content_type != "unknown"
                    else sliced.content_type
                )
                if content_type == "unknown":
                    content_type = detect_content_type(sliced.text)
                slice_types.append(content_type)
                content_types.append(content_type)

            # L0는 원문 세그먼트 전체를 한 번만 본다. 세그먼트/청크 경계가 긴
            # 시크릿이나 식별자를 자르는 문제를 없앤다. 혼합 타입은 보수적으로 prose다.
            l0_content_type = (
                segment.content_type
                if segment.content_type != "unknown"
                else (slice_types[0] if len(set(slice_types)) == 1 else "prose")
            )
            segment_types[segment_idx] = l0_content_type
            try:
                accumulate(
                    self.pipeline.scan(
                        segment.text,
                        origin=segment.origin,
                        content_type=l0_content_type,
                        segment_idx=segment_idx,
                        use_l0=True,
                        use_l1=False,
                    ),
                    include_delta=True,
                )
            except Exception:
                degraded = True
                forced_block = True
                degraded_reasons.append("l0_error")
                continue

            if self.pipeline.l1_backend is None:
                continue
            tokenizer = getattr(self.pipeline.l1_backend, "tokenizer", None)
            group_base = internal_segments - len(slices)
            for slice_index, (sliced, content_type) in enumerate(
                zip(slices, slice_types, strict=True)
            ):
                pieces = chunk_text(
                    sliced.text,
                    chunk_size=self.policy.config.limits.chunk_size,
                    chunk_overlap=self.policy.config.limits.chunk_overlap,
                    tokenizer=tokenizer,
                )
                for piece in pieces:
                    l1_jobs.append(
                        _L1Job(
                            piece.text,
                            segment.origin,
                            content_type,
                            segment_idx,
                            sliced.start + piece.start,
                            group=group_base + slice_index,
                        )
                    )

        selected_jobs = _select_l1_jobs(l1_jobs, l1_chunk_cap)
        if len(selected_jobs) < len(l1_jobs):
            degraded = True
            forced_warn = True
            degraded_reasons.append("l1_chunk_cap")
        l1_budget = L1Budget(l1_chunk_cap, l1_wait_seconds(self.policy.config.limits))
        for job in selected_jobs:
            try:
                accumulate(
                    self.pipeline.scan(
                        job.text,
                        origin=job.origin,
                        content_type=job.content_type,
                        segment_idx=job.segment_idx,
                        source_offset=job.source_offset,
                        use_l0=False,
                        use_l1=True,
                        l1_budget=l1_budget,
                    ),
                    include_delta=False,
                )
            except Exception:
                degraded = True
                forced_warn = True
                degraded_reasons.append("l1_pipeline_error")
        if l1_budget.exhausted and "l1_chunk_cap" not in degraded_reasons:
            degraded = True
            forced_warn = True
            degraded_reasons.append("l1_chunk_cap")

        if mode == "thorough" and self.l2_backend is not None and monotonic() < self._l2_down_until:
            # ★ 0.1.6 2차 재검토 — 한 요청 안에서 실패를 기억하지 않아, 프록시가 본문 · 필드 ·
            #   문서를 따로 검사할 때마다 죽은 판정기를 다시 기다렸다(기본 30초 × 3).
            degraded = True
            forced_warn = True
            degraded_reasons.append("l2_skipped_after_error")
        elif mode == "thorough" and self.l2_backend is not None:
            l2_jobs = [
                _L1Job(
                    piece.text,
                    inputs[segment_idx].origin,
                    content_type,
                    segment_idx,
                    piece.start,
                    group=segment_idx,
                )
                # L0 실패 세그먼트는 `segment_types` 에 없다 — 이미 block 이다.
                for segment_idx, content_type in segment_types.items()
                for piece in chunk_text(
                    inputs[segment_idx].text,
                    chunk_size=_L2_CHUNK_TOKENS,
                    chunk_overlap=_L2_OVERLAP_TOKENS,
                )
                if piece.text.strip()
            ]
            selected_l2 = _select_l1_jobs(l2_jobs, self.policy.config.limits.max_l2_chunks)
            if len(selected_l2) < len(l2_jobs):
                degraded = True
                forced_warn = True
                degraded_reasons.append("l2_chunk_cap")
            l2_started = perf_counter()
            parse_errors = 0
            for job_index, job in enumerate(selected_l2):
                try:
                    findings.extend(self._l2_findings(job))
                except L2ParseError:
                    # §3.6 "L2 출력 파싱 실패 → L1 결과 유지, 최소 warn + degraded".
                    degraded = True
                    forced_warn = True
                    degraded_reasons.append("l2_parse_error")
                    # ★ 0.1.6 2차 재검토 — 읽지 못하는 답을 내게 하는 입력이면 청크마다 다시 불러
                    #   (백엔드의 재시도까지) 한 요청에 22번 판정기를 돌렸다. 두 번째에서 멈춘다.
                    parse_errors += 1
                    if parse_errors >= _L2_PARSE_ERRORS_PER_CHECK:
                        if job_index + 1 < len(selected_l2):
                            degraded_reasons.append("l2_skipped_after_error")
                        break
                except KeyboardInterrupt:
                    raise
                except BaseException as exc:  # 백엔드 경계 — pipeline.py 의 L1 과 같다
                    degraded = True
                    forced_warn = True
                    degraded_reasons.append(f"l2_error:{type(exc).__name__}")
                    # ★ 0.1.6 재검토 — 판정기가 시간 초과 · 연결 실패를 내도 남은 청크 × 스트림을
                    #   끝까지 다시 불렀다(한 요청에 24회, 기본 제한 30초면 10분이 넘는다). 백엔드가
                    #   실패하면 이 요청에서는 더 부르지 않는다.
                    self._l2_down_until = monotonic() + _L2_COOLDOWN_SECONDS
                    if job_index + 1 < len(selected_l2):
                        degraded_reasons.append("l2_skipped_after_error")
                    break
            latency["l2"] += (perf_counter() - l2_started) * 1000

        # ★ 0.1.6 재검토 — 상한을 내부 조각(`split_text`) 수에 걸어서, 코드 블록 33개가 든 평범한
        #   문서 하나가 warn · degraded(`segment_cap_exceeded`)가 되고 `garim scan` 이 3 을 냈다.
        #   조각마다의 L1 은 `max_l1_chunks` 가 묶고 L0 는 전량 돈다 — 상한은 호출자가 넘긴 세그먼트
        #   수다.
        if len(inputs) > self.policy.config.limits.max_segments:
            # ★ 사유를 안 적으면 감사 로그가 "무언가 나빠졌다" 까지만 말한다. 다른
            #   강등 경로는 전부 사유를 남기는데(`input_truncated`·`l0_error`·
            #   `l1_pipeline_error`) 이 자리만 비어 있어 `degraded_reasons=[]` 인 채
            #   verdict 만 warn 으로 내려갔다 — 왜 내려갔는지 밖에서 알 방법이 없었다.
            degraded = True
            forced_warn = True
            degraded_reasons.append("segment_cap_exceeded")

        # ★ origin 정책 — trust_declared 일 때만 공격 축 강등 (§2.5b)
        origins = {idx: segment.origin for idx, segment in enumerate(inputs)}
        # 지우기를 먼저 한다 — 병합 뒤에 지우면 같은 자리의 다른 공격 탐지까지 함께 사라진다.
        findings = self.policy.apply_origin_policy(findings, origins)
        findings = _merge_across_chunks(findings, self.policy.mode_for)

        leaks = sorted((finding for finding in findings if not finding.is_attack), key=_finding_key)
        attacks = sorted((finding for finding in findings if finding.is_attack), key=_finding_key)
        # ★ 상한은 공격 축에만 건다(§2.5b). 초판은 전체 판정에 걸어 system 세그먼트의
        #   공격 문구 한 줄이 user 세그먼트의 유출 block 을 warn 으로 끌어내렸다.
        verdict = self.policy.aggregate_with_origin(findings, origins)
        if forced_warn and SEVERITY[verdict] < SEVERITY["warn"]:
            verdict = "warn"
        if forced_block:
            verdict = "block"
        # 덜 본 요청의 최소 판정(`degraded.min_verdict`) — 올리기만 한다. 기본값 allow 는 아무것도
        # 바꾸지 않는다.
        # ★ 독립 검토 — `degraded` 면 모두 올려서, `min_verdict: block` 인 게이트웨이에서 메시지가
        #   64개를 넘는 대화가 전부 막혔다. `segment_cap_exceeded` 는 개수만 알리는 사유다 — 그때도
        #   L0 는 전량 돌고, L1 이 덜 본 것은 `l1_chunk_cap` 이 따로 알린다. 건너뛴 검사가 있을
        #   때만 올린다.
        floor = self.policy.config.degraded.min_verdict
        unseen = degraded and not (
            degraded_reasons and set(degraded_reasons) <= _COUNT_ONLY_REASONS
        )
        if unseen and SEVERITY[verdict] < SEVERITY[floor]:
            verdict = floor

        masked_text: str | None = None
        masked_segments: list[str] | None = None
        result_vault: Vault | None = None
        issued: set[str] = set()
        outbound = [segment.text for segment in inputs]
        maskable = [
            finding
            for finding in leaks
            if finding.mask_required or self.policy.mode_for(finding.code) == "mask"
        ]
        if verdict != "block" and maskable:
            by_segment: dict[int, list[Finding]] = defaultdict(list)
            for finding in maskable:
                by_segment[finding.segment_idx].append(finding)
            rendered: list[str] = []
            for index, segment in enumerate(inputs):
                masked = self._settled_mask(
                    segment,
                    by_segment.get(index, []),
                    index,
                    segment_types.get(index, "unknown"),
                    issued,
                )
                if masked is None:
                    verdict = "block"
                    degraded = True
                    degraded_reasons.append("mask_unsettled")
                    break
                rendered.append(masked)
            else:
                result_vault = self.vault
                outbound = rendered
                if single_input:
                    masked_text = rendered[0]
                else:
                    masked_segments = rendered

        latency["total"] = (perf_counter() - started) * 1000
        return CheckResult(
            verdict=verdict,
            leaks=leaks,
            attacks=attacks,
            masked_text=masked_text,
            masked_segments=masked_segments,
            vault=result_vault,
            normalization_delta=delta,
            content_types=content_types,
            degraded=degraded,
            latency_ms={key: round(value, 3) for key, value in latency.items()},
            degraded_reasons=sorted(set(degraded_reasons)),
            # 막힌 글은 쥐지 않는다.
            held=None
            if verdict == "block"
            else Held(outbound, single=single_input, tokens=frozenset(issued)),
        )

    async def acheck(
        self, text_or_segments: str | Sequence[Segment], *, mode: str = "interactive"
    ) -> CheckResult:
        """`check` 를 스레드에서 돌린다 — 검사하는 동안 이벤트 루프가 멈추지 않는다.

        같은 `Inspector` 의 검사 둘을 동시에 돌리면 늦은 쪽은 L1 없이 돈다(`l1_busy`). 동시에
        받는 서버는 `Guard.acheck` 를 쓴다.
        """
        return await asyncio.to_thread(self.check, text_or_segments, mode=mode)

    def _settled_mask(
        self,
        segment: Segment,
        findings: list[Finding],
        segment_idx: int,
        content_type: ContentType,
        issued: set[str],
    ) -> str | None:
        """가린 글. 가리고 나서 새 값이 드러나면 그 값까지 가리고, 끝나지 않으면 None 이다.

        가린 글에 쓴 토큰은 `issued` 에 더한다.

        ★ 0.1.6 8차 재검토 — 토큰이 가린 글보다 짧으면, 터미널이 그린 화면에서 그 밑에 덮여 있던
          글자가 드러난다. CR 로 덮어 화면에 없던 전화번호가, 위의 전자우편을 가린 글을 그리면
          나타났다. 터미널이 덮어 그릴 수 있는 글만 다시 검사한다.
        """
        masked, layout = masked_layout(segment.text, findings, vault=self.vault, labels=MASK_LABELS)
        if not findings or not draws_in_terminal(segment.text):
            issued.update(masked[start:end] for start, end, _, _ in layout)
            return masked
        for _ in range(_MASK_ROUNDS):
            try:
                result = self.pipeline.scan(
                    masked,
                    origin=segment.origin,
                    content_type=content_type,
                    segment_idx=segment_idx,
                    use_l0=True,
                    use_l1=False,
                )
            except Exception:
                return None
            revealed: list[Finding] = []
            for finding in result.findings:
                if finding.is_attack:
                    continue
                mode = self.policy.mode_for(finding.code)
                if mode == "block":
                    return None
                if mode == "mask" or finding.mask_required:
                    revealed.append(finding)
            if not revealed:
                issued.update(masked[start:end] for start, end, _, _ in layout)
                return masked
            findings = findings + [
                replace(finding, span=source_span(finding.span, layout)) for finding in revealed
            ]
            masked, layout = masked_layout(
                segment.text, findings, vault=self.vault, labels=MASK_LABELS
            )
        return None

    def _l2_findings(self, job: _L1Job) -> list[Finding]:
        """Judge one chunk on the recovered streams; the first attack label wins.

        스트림 분리(§2.3.4)를 L2 앞단에도 건다. 같은 kanana 에 원문만 줄 때 0.630, 이
        세 스트림(`norm`·`detensified`·`nospace`, 하나라도 걸리면 채택)을 줄 때 0.747
        이었다(RESULTS §1, `bench/judges.py::with_all_streams`). `norm` 하나만은 +0.000
        이었다 — 방어는 정규화가 아니라 스트림을 **나누는** 데 있다. 측정한 구성 그대로
        쓴다. 대가도 같이 온다: 과방어 0.017 → 0.030, 평범한 한국어도 대개 세 번 부른다.
        """
        assert self.l2_backend is not None
        bundle = normalize(job.text)
        streams: list[tuple[str, str]] = []
        for stream, text in (
            ("norm", bundle.norm.text),
            ("detensified", bundle.detensified.text),
            ("nospace", bundle.nospace.text),
        ):
            if text and all(text != seen for _, seen in streams):
                streams.append((stream, text))
        for stream, text in streams:
            judgement = self.l2_backend.judge(text, origin=job.origin)
            if judgement.label not in L2_LABELS:
                raise L2ParseError(f"judge returned an unknown label: {judgement.label!r}")
            if judgement.label == "NONE":
                continue
            code = attack_code_for(
                judgement.label, origin=job.origin, normalized_text=bundle.norm.text
            )
            finding = Finding(
                code,
                (job.source_offset, job.source_offset + len(job.text)),
                judgement.confidence,
                "L2",
                f"judge:{judgement.model}",
                segment_idx=job.segment_idx,
                evasion=[] if text == job.text else _evasion_codes(bundle, stream),
                normalized_only=text != job.text,
                stream=f"l2-{stream}",
            )
            if not self.policy.accepts(finding, job.content_type, origin=job.origin):
                # ★ 처음엔 `return []` 라 첫 스트림이 임계 아래면 더 확신하는 다음 스트림을 묻지
                #   않았다(전수 검토). 다음 스트림으로 넘어간다.
                continue
            return [finding]
        return []


def _finding_key(finding: Finding) -> tuple[int, int, int, str]:
    return (finding.segment_idx, finding.span[0], finding.span[1], finding.code)


def _select_l1_jobs(jobs: list[_L1Job], limit: int) -> list[_L1Job]:
    """Select bounded jobs while giving every source slice deterministic coverage."""
    if len(jobs) <= limit:
        return jobs
    grouped: dict[int, list[int]] = defaultdict(list)
    for index, job in enumerate(jobs):
        grouped[job.group].append(index)

    quotas = {group: 0 for group in grouped}
    remaining = limit
    while remaining:
        progressed = False
        for group in sorted(grouped):
            if quotas[group] >= len(grouped[group]):
                continue
            quotas[group] += 1
            remaining -= 1
            progressed = True
            if remaining == 0:
                break
        if not progressed:
            break

    chosen: set[int] = set()
    for group, indexes in grouped.items():
        quota = quotas[group]
        if quota == 1:
            positions = [len(indexes) // 2]
        else:
            positions = [round(step * (len(indexes) - 1) / (quota - 1)) for step in range(quota)]
        chosen.update(indexes[position] for position in positions)
    return [job for index, job in enumerate(jobs) if index in chosen]


def _merge_across_chunks(findings: list[Finding], mode_for: ModeResolver) -> list[Finding]:
    """Deduplicate overlaps after all findings share original segment coordinates.

    청크 경계를 넘어 합칠 때도 **활성 정책**의 심각도를 따른다. 파이프라인 안쪽만
    고치고 이 자리를 놓치면, 세그먼트가 쪼개진 입력에서만 fail-open 이 남는다.
    """
    grouped: dict[tuple[int, bool], list[Finding]] = defaultdict(list)
    for finding in findings:
        grouped[(finding.segment_idx, finding.is_attack)].append(finding)
    merged: list[Finding] = []
    for group in grouped.values():
        merged.extend(merge_overlaps(group, mode_for))
    return sorted(merged, key=_finding_key)


def _empty_delta() -> dict[str, int]:
    return {
        "nfkc": 0,
        "zero_width": 0,
        "tag_chars": 0,
        "homoglyph": 0,
        "jamo_composed": 0,
        "hanja": 0,
        "space": 0,
        "b64_decoded": 0,
    }


def _empty_latency() -> dict[str, float]:
    return {"normalize": 0.0, "l0": 0.0, "l1": 0.0, "l2": 0.0, "total": 0.0}
