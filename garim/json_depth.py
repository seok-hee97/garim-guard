"""밖에서 온 JSON 의 깊이 제한 — 읽은 값이 너무 깊으면 읽지 못한 JSON 과 같이 다룬다.

거는 곳은 넷이다: 프록시(요청 본문 · 도구 호출 인자 · 상류의 답과 오류 본문), 가드레일 서버(본문 ·
도구 호출 인자), OpenAI SDK 클라이언트(요청과 답), 라이브러리의 요청 검사(`Guard.check_request` 와
그 결과의 `restore`). 걸지 않는 곳은 셋이다:

- 글의 종류를 가를 때(`garim.segment.content_type`) — 메시지의 글은 깊어도 거절하지 않고 검사한다.
  여기에 걸면 깊은 JSON 글이 `structured` 가 아니게 되어 0.3.0 보다 덜 가린다.
- 로컬 L2 판정기의 답(`garim.detect.l2`).
- SDK 클라이언트에서 가린 것이 없는 요청의 답 — 읽지 않고 그대로 넘긴다.

재는 것은 **읽은 뒤의 값**이다. 같은 키가 되풀이되어 버려진 값(`{"a": <깊은 값>, "a": 1}`)은 세지
않는다 — 검사하고 보내는 것도 버린 뒤의 값이다. 다만 옛 파이썬은 그런 값을 읽는 도중에 스스로 포기할
수 있다.

★ 독립 검토(2026-12-26) — 파이썬이 읽는 깊이는 버전마다 다르다: 3.11 은 약 990겹, 3.12 는 1,500겹,
  3.13 은 10,000겹이고 3.14 는 스레드의 C 스택에 달렸다(8MiB 에서 약 37,000겹). 다시 쓰는
  `json.dumps` 와 가림의 재귀 함수는 그보다 먼저 멈춘다. 그래서 읽히지만 걷거나 다시 쓸 수 없는
  입력이 있었고 자리마다 · 버전마다 다르게 끝났다 — 깊은 `role` 은 500, 깊은 상류 답은 응답 없이
  끊긴 연결, 가드레일은 판정이 아니라 HTTP 400(게이트웨이의 `fail_on_error: false` 가 통과시킨다).
"""

from __future__ import annotations

from typing import TypeVar

# 배열 · 객체가 겹친 수의 상한. 실제 요청은 얕다 — 도구 호출이 든 메시지가 6겹, 10겹짜리 스키마를
# 실은 `response_format` 이 25~46겹이다. 설정으로 바꾸지 않는다.
MAX_JSON_DEPTH = 128

_CONTAINERS = (dict, list, tuple)  # `json.dumps` 는 튜플도 배열로 쓴다
_T = TypeVar("_T")


def within_depth(value: _T) -> _T:
    """받은 값을 그대로 돌려준다. `MAX_JSON_DEPTH` 겹보다 깊으면 `RecursionError` 를 올린다.

    `json.loads` 가 스스로 포기할 때와 같은 예외다 — 부르는 쪽은 둘을 가르지 않는다. 재귀하지 않고,
    넘는 순간 멈춘다(자기를 담은 값도 끝난다).
    """
    # 지금 걷는 가지의 층마다 이터레이터 하나 — 길이가 곧 깊이다(맨 앞은 `value` 를 담은 자리).
    levels = [iter((value,))]
    while levels:
        for node in levels[-1]:
            if isinstance(node, _CONTAINERS):
                if len(levels) > MAX_JSON_DEPTH:
                    raise RecursionError(f"JSON is nested deeper than {MAX_JSON_DEPTH} levels")
                levels.append(iter(node.values() if isinstance(node, dict) else node))
                break
        else:
            levels.pop()
    return value
