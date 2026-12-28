"""Prometheus 가 읽어 가는 지표(텍스트 형식 0.0.4).

서버들의 상태는 개요와 같은 계산에서 얻는다. 요청의 수와 시간은 이 프로세스가 받은 것만 센다.
"""
from __future__ import annotations

import threading
from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, Iterable, Iterator, Mapping

from swinventory.server.observe import RequestObserver, Served
from swinventory.server.overview import Overview

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
FRESH = timedelta(seconds=30)  # 읽어 갈 때마다 모든 서버를 다시 세지 않는다. 보통 15~60초마다 읽어 간다
BOUNDS = (0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
_OTHER = "other"  # 보낸 쪽이 지어낼 수 있는 값은 하나로 모은다. 그러지 않으면 아무나 계열을 끝없이 늘린다

Samples = Iterable[tuple[str, Mapping[str, str], float]]  # 이름의 꼬리, 이름표, 값

_COUNTS = (
    ("hosts", "host_count", "등록된 서버"),
    ("hosts_stale", "stale_count", "수집이 끊긴 서버"),
    ("hosts_failing", "error_count", "마지막 수집에서 실패한 수집기가 있는 서버"),
    ("hosts_reboot_required", "reboot_required_count", "재부팅이 필요한 서버"),
    ("hosts_reboot_unknown", "reboot_unknown_count", "재부팅이 필요한지 판정할 수 없는 서버"),
    ("hosts_noncompliant", "noncompliant_count", "커널 하한선에 못 미치는 서버"),
    ("hosts_clock_skewed", "clock_skew_count", "시계가 어긋난 서버"),
    ("hosts_identity_conflict", "identity_conflict_count", "식별자가 겹친 서버"),
    ("refused_agents", "refused_agent_count", "수집을 거절당하고 있는 에이전트(이 프로세스가 받은 요청만)"),
)
_TOKENS = (
    ("tokens_expiring", "expiring", "곧 만료되는 토큰"),
    ("tokens_expired", "expired", "만료됐는데 회수하지도 새로 발급하지도 않은 토큰"),
    ("tokens_key_changed", "key_changed", "서명 키가 바뀌어 무효가 된 토큰"),
)


def _quoted(value: str) -> str:
    return '"' + value.replace("\\", r"\\").replace('"', r"\"").replace("\n", r"\n") + '"'


def _family(name: str, kind: str, help_text: str, samples: Samples) -> Iterator[str]:
    yield f"# HELP swinventory_{name} {help_text}"
    yield f"# TYPE swinventory_{name} {kind}"
    for suffix, labels, value in samples:
        text = ",".join(f"{key}={_quoted(label)}" for key, label in labels.items())
        yield f"swinventory_{name}{suffix}{'{' + text + '}' if text else ''} {value}"


@dataclass
class _Durations:
    counts: list[int] = field(default_factory=lambda: [0] * (len(BOUNDS) + 1))
    total: float = 0.0

    def samples(self, labels: Mapping[str, str]) -> Samples:
        """버킷의 값은 그 시간 안에 끝난 요청을 모두 센 누적값이다."""
        seen = 0
        for bound, count in zip((*map(str, BOUNDS), "+Inf"), self.counts):
            seen += count
            yield "_bucket", {**labels, "le": bound}, seen
        yield "_sum", labels, round(self.total, 6)
        yield "_count", labels, seen


class RequestMetrics(RequestObserver):
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._answers: Counter[tuple[str, str, int]] = Counter()
        self._durations: dict[tuple[str, str], _Durations] = {}

    def served(self, request: Served) -> None:
        method = request.method if request.method in _METHODS else _OTHER
        route = request.route or _OTHER
        with self._lock:
            self._answers[method, route, request.status] += 1
            spent = self._durations.setdefault((method, route), _Durations())
            spent.counts[bisect_left(BOUNDS, request.seconds)] += 1
            spent.total += request.seconds

    def render(self) -> Iterator[str]:
        with self._lock:
            answers = [("", {"method": method, "route": route, "status": str(status)}, count) for (method, route, status), count in self._answers.items()]
            durations = [sample for (method, route), spent in self._durations.items() for sample in spent.samples({"method": method, "route": route})]
        yield from _family("http_requests_total", "counter", "답한 요청의 수. status 499 는 답을 받기 전에 상대가 끊은 것", answers)
        yield from _family("http_request_duration_seconds", "histogram", "요청을 받아 답을 다 보낼 때까지 걸린 시간", durations)


class FleetMetrics:
    """개요에 보이는 수를 지표로 옮긴다."""

    def __init__(self, overview: Overview, clock: Callable[[], datetime]):
        self._overview, self._clock = overview, clock
        self._lock = threading.Lock()
        self._built: tuple[datetime, dict[str, Any]] | None = None

    def _current(self) -> dict[str, Any]:
        with self._lock:  # 여러 곳이 함께 읽어 가도 한 번만 센다
            now = self._clock()
            if self._built is None or abs(now - self._built[0]) >= FRESH:
                self._built = now, self._overview.build()
            return self._built[1]

    def render(self) -> Iterator[str]:
        data = self._current()
        for source, table in ((data, _COUNTS), (data["tokens"], _TOKENS)):
            for name, key, help_text in table:
                yield from _family(name, "gauge", help_text, [("", {}, source[key])])
        feeds, jobs = data["feeds"], data["jobs"]
        yield from _family("feed_age_seconds", "gauge", "취약점 자료를 마지막으로 다 받은 뒤 지난 시간. 받은 적이 없으면 없다",
                           [("", {"feed": f["source"]}, f["age_seconds"]) for f in feeds if f["age_seconds"] is not None])
        yield from _family("feed_problem", "gauge", "취약점 자료가 실패했거나 오래됐으면 1", [("", {"feed": f["source"]}, int(f["problem"] is not None)) for f in feeds])
        yield from _family("job_last_success_timestamp_seconds", "gauge", "작업이 마지막으로 성공한 시각. 성공한 적이 없으면 없다",
                           [("", {"job": j["name"]}, datetime.fromisoformat(j["last_success_at"]).timestamp()) for j in jobs if j["last_success_at"]])
        yield from _family("job_failures", "gauge", "마지막으로 성공한 뒤 끝까지 하지 못한 실행의 수", [("", {"job": j["name"]}, j["failures"]) for j in jobs])
        yield from _family("job_problem", "gauge", "작업이 실패했거나 끊겼거나 제때 돌지 않으면 1", [("", {"job": j["name"]}, int(j["problem"] is not None)) for j in jobs])
