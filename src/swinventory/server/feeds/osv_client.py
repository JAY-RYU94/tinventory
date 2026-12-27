"""OSV API. 조회(querybatch)는 걸린 공지의 번호와 수정 시각만 주고, 내용은 공지마다 따로 받는다."""
from __future__ import annotations

import sys
from collections import Counter
from collections.abc import Iterable, Iterator
from itertools import batched
from typing import Any
from urllib.parse import quote

from swinventory.server.feeds.base import clean_text, dicts, strings
from swinventory.server.feeds.fetcher import FeedError, JsonFetcher, PatientFetcher, Timer
from swinventory.server.feeds.osv_question import Query

QUERY_URL = "https://api.osv.dev/v1/querybatch"
ADVISORY_URL = "https://api.osv.dev/v1/vulns/"
UBUNTU_SOURCE_URL = "https://api.osv.dev/v1experimental/ubuntu/binary-to-source"

_BATCH = 1000  # OSV 가 한 요청에 받는 질의의 수
# 끝나지 않는 답을 가리는 한도. OSV 는 질의 하나에 1,000건, 요청 하나에 모두 합쳐 3,000건마다 답을 나눈다. 커널은 공지가 1만 건이 넘어
# 버전이 수십 가지면 수백 번 이어지므로 나눈 횟수로는 가리지 못한다.
_MOST_FOUND = 200_000  # 질의 하나에 받은 공지
_MOST_EMPTY = 200      # 공지 없이 잇달아 온 토큰


class OsvClient:
    def __init__(self, web: JsonFetcher, timer: Timer):
        self._queries = PatientFetcher(web, timer)
        self._advisories = PatientFetcher(web, timer, waits=(1, 4))  # 놓친 공지는 다음 실행이 다시 받으니 오래 붙잡지 않는다

    def ubuntu_sources(self, ecosystem: str, names: Iterable[str]) -> dict[str, list[str]]:
        """우분투 바이너리 패키지 → 소스 패키지들. OSV 가 모르는 이름은 빠진다."""
        found: dict[str, list[str]] = {}
        for chunk in batched(names, _BATCH):
            answers = self._ask(UBUNTU_SOURCE_URL, {"ecosystem": ecosystem, "binary_names": list(chunk)}, len(chunk))
            for name, answer in zip(chunk, answers):
                if sources := strings(answer.get("source_names")):
                    found[name] = sources
        return found

    def listed(self, queries: Iterable[Query]) -> Iterator[tuple[Query, dict[str, str]]]:
        """질의에 걸린 공지의 번호 → 수정 시각. 결과가 많은 질의는 여러 번에 나눠 나온다."""
        for chunk in batched(queries, _BATCH):
            waiting, received, empty = dict.fromkeys(chunk, ""), Counter[Query](), 0
            while waiting:
                answers = self._ask(QUERY_URL, {"queries": [_question(query, token) for query, token in waiting.items()]}, len(waiting))
                following, empty = {}, empty + 1
                for query, answer in zip(waiting, answers):
                    # 같은 번호가 질의마다 되풀이된다. 문자열 하나를 함께 쓴다.
                    found = {sys.intern(clean_text(item.get("id"), 128)): clean_text(item.get("modified"), 64) for item in dicts(answer.get("vulns"))}
                    yield query, found
                    received[query] += len(found)
                    if found:
                        empty = 0
                    if token := answer.get("next_page_token"):  # 공지 없이 토큰만 올 때도 있다
                        following[query] = token
                if empty > _MOST_EMPTY or max(received.values()) > _MOST_FOUND:
                    raise _unreadable("답이 끝없이 이어진다")
                waiting = following

    def advisory(self, advisory_id: str) -> dict[str, Any]:
        found = self._advisories.get_json(ADVISORY_URL + quote(advisory_id, safe=""))
        if found.get("id") != advisory_id:
            raise _unreadable(f"{advisory_id} 를 요청했는데 {found.get('id')!r} 가 왔다")
        return found

    def _ask(self, url: str, payload: dict[str, Any], expected: int) -> list[dict[str, Any]]:
        answers = dicts(self._queries.post_json(url, payload).get("results"))
        if len(answers) != expected:  # 답은 질문한 순서로만 짝지을 수 있다
            raise _unreadable(f"{expected}개를 물었는데 답이 {len(answers)}개다")
        return answers


def _question(query: Query, token: str) -> dict[str, Any]:
    ecosystem, name, version = query
    return {"package": {"ecosystem": ecosystem, "name": name}, "version": version, **({"page_token": token} if token else {})}


def _unreadable(detail: str) -> FeedError:
    return FeedError("OSV 의 응답 형식이 달라 읽지 못했습니다. 서버를 최신 버전으로 올려야 할 수 있습니다.", detail=detail)
