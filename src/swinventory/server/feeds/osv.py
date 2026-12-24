"""OSV 공지로 설치된 패키지의 취약점을 판정한다. 패키지 이름과 버전이 외부로 나가는 유일한 피드다."""
from __future__ import annotations

from collections.abc import Collection, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from fnmatch import fnmatchcase
from itertools import batched, groupby
from operator import itemgetter
from typing import Any

from swinventory.server.feeds.base import BaseFeed, DownloadFeed, FeedResult, Report, clean_date, clean_links, clean_text, dicts, log, strings
from swinventory.server.feeds.fetcher import FeedError, JsonFetcher, Timer
from swinventory.server.feeds.osv_assessment import Plan, Query, assess, cve_numbers, ecosystem, lacks_source, plan
from swinventory.server.feeds.osv_client import OsvClient

_WORKERS = 12
_SAVED_AT_ONCE = 100
_OUTAGE = 20            # 공지를 연달아 이만큼 받지 못하면 OSV 가 멈춘 것으로 본다
_SHOWN_FAILURES = 10


class OsvDisabled(BaseFeed):
    """OSV 조회를 끈 서버. 통신할 수단을 아예 받지 않는다. 갱신되지 않을 판정을 남겨 두면 새 버전이 안전해 보인다."""

    source, title = "osv", "OSV"

    def _run(self, report: Report) -> FeedResult:
        self._repo.replace_automated_vulnerability_matches((), self._started, self.source)
        return FeedResult("disabled", records=0, data_version="")


class OsvFeed(DownloadFeed[tuple[dict[str, Any], ...], list[dict[str, Any]]]):
    source, title = "osv", "OSV"

    def __init__(self, repo, clock, web: JsonFetcher, timer: Timer, exclude: Collection[str] = ()):
        super().__init__(repo, clock)
        self._client = OsvClient(web, timer)
        self._exclude = [pattern.casefold() for pattern in exclude]
        self._plan: Plan = {}
        self._listed: dict[Query, list[str]] = {}
        self._modified: dict[str, str] = {}             # 걸린 공지 → 조회가 준 수정 시각
        self._refused: dict[str, FeedError] = {}        # OSV 가 거절한 생태계
        self._missed: list[str] = []                    # 받지 못한 공지
        self._cause: FeedError | None = None

    def _fetch(self, report: Report) -> Iterator[tuple[dict[str, Any], ...]]:
        self._plan = self._questions()
        self._ask({query for queries in self._plan.values() for query in queries if query})
        saved = {row["id"]: row["modified"] for row in self._repo.osv_advisories(self._modified, "modified")}
        wanted = [advisory_id for advisory_id, modified in self._modified.items() if not modified or saved.get(advisory_id) != modified]
        done = 0
        for received in batched(self._advisories(wanted), _SAVED_AT_ONCE):
            yield received
            done += len(received)
            report(done, len(wanted))

    def _questions(self) -> Plan:
        """외부로 나갈 이름을 정하는 곳. 제외한 이름은 어느 요청에도 싣지 않는다."""
        rows = [row for row in self._repo.vulnerability_mapping_inputs() if not self._excluded((row["name"], row["source_name"]))]
        binaries = sorted({(ecosystem(row), row["name"]) for row in rows if lacks_source(row)})
        sources = {}
        for release, group in groupby(binaries, key=itemgetter(0)):
            with self._tolerating(release):
                for name, found in self._client.ubuntu_sources(release, [name for _, name in group]).items():
                    sources[release, name] = [source for source in found if not self._excluded((source,))]
        return plan(rows, sources)

    def _excluded(self, names: Iterable[str]) -> bool:
        return any(fnmatchcase(name.casefold(), pattern) for name in names for pattern in self._exclude)

    def _ask(self, queries: Collection[Query]) -> None:
        for name, group in groupby(sorted(queries), key=itemgetter(0)):
            with self._tolerating(name):
                for query, found in self._client.listed(group):
                    self._listed.setdefault(query, []).extend(found)
                    self._modified.update(found)
        if self._refused and not self._listed:
            raise next(iter(self._refused.values()))

    @contextmanager
    def _tolerating(self, name: str) -> Iterator[None]:
        """OSV 가 모르는 배포판이 섞이면 요청 전체가 거절될 수 있다. 생태계마다 따로 물어, 하나가 거절돼도 나머지는 판정한다."""
        try:
            yield
        except FeedError as exc:
            if exc.status not in (400, 404):
                raise
            self._refused[name] = exc

    def _advisories(self, wanted: list[str]) -> Iterator[dict[str, Any]]:
        """받지 못한 공지는 적어 두고 넘어간다. 연달아 실패하면 남은 공지는 요청하지 않는다."""
        streak = 0

        def receive(advisory_id: str) -> dict[str, Any] | None:
            if streak >= _OUTAGE:
                return None
            try:
                return self._client.advisory(advisory_id)
            except FeedError as exc:
                self._cause = self._cause or exc
                return None

        with ThreadPoolExecutor(_WORKERS, thread_name_prefix="swinventory-osv") as pool:
            for advisory_id, found in zip(wanted, pool.map(receive, wanted, buffersize=2 * _WORKERS)):
                if found is None:
                    streak += 1
                    self._missed.append(advisory_id)
                else:
                    streak = 0
                    yield found

    def _parse(self, payload: tuple[dict[str, Any], ...]) -> list[dict[str, Any]]:
        return [_row(advisory, self._modified[advisory["id"]]) for advisory in payload]

    def _store(self, rows: list[dict[str, Any]]) -> None:
        self._repo.store_osv_advisories(rows, self._started)

    def _finish(self) -> FeedResult:
        # 받지 못한 공지라도 예전에 받아 둔 것이 있으면 그것으로 판정한다.
        cves = {row["id"]: cve_numbers(row) for row in self._repo.osv_advisories(self._modified, "withdrawn", "aliases", "upstream")}
        with self._repo.transaction():
            self._repo.fill_vulnerabilities(self._descriptions(cves))
            records = self._repo.replace_automated_vulnerability_matches(assess(self._plan, self._listed, cves), self._started, self.source)
        problems = self._problems()
        return FeedResult("partial" if problems else "ok", records=records, data_version="", error=" ".join(problems))

    def _descriptions(self, cves: dict[str, frozenset[str]]) -> Iterator[dict[str, Any]]:
        """CVE 마다 공지 하나의 설명을 쓴다. 여러 CVE 를 묶은 공지보다 그 CVE 만 다룬 공지가 정확하다."""
        chosen: dict[str, str] = {}
        for advisory_id in sorted(cves, key=lambda advisory_id: (-len(cves[advisory_id]), advisory_id)):
            chosen.update(dict.fromkeys(cves[advisory_id], advisory_id))
        for chunk in batched(sorted(chosen.items()), _SAVED_AT_ONCE):
            texts = {row["id"]: row for row in self._repo.osv_advisories({advisory_id for _, advisory_id in chunk}, "modified", "summary", "links")}
            for cve_id, advisory_id in chunk:
                text = texts[advisory_id]
                yield {"cve_id": cve_id, "description": text["summary"], "modified_at": clean_date(text["modified"]), "references": text["links"]}

    def _problems(self) -> list[str]:
        problems = []
        if self._refused:
            log.warning("OSV 가 조회를 거절했다: %s", {name: f"{exc} {exc.detail}" for name, exc in self._refused.items()})
            problems.append(f"OSV 가 다음 항목의 조회를 거절해 판정하지 못했습니다: {', '.join(self._refused)}.")
        if self._missed:
            log.warning("OSV 공지 %d건을 받지 못했다(%s %s): %s", len(self._missed), self._cause, self._cause.detail, ", ".join(self._missed[:100]))
            rest = f" 외 {len(self._missed) - _SHOWN_FAILURES}건" if len(self._missed) > _SHOWN_FAILURES else ""
            problems.append(f"공지 {len(self._missed)}건을 받지 못했습니다. 다음 실행이 다시 받습니다. {self._cause} "
                            f"공지 번호: {', '.join(self._missed[:_SHOWN_FAILURES])}{rest}")
        return problems


def _row(advisory: dict[str, Any], modified: str) -> dict[str, Any]:
    """modified 는 조회가 준 문자열 그대로 둔다. 다음 조회의 값과 같은지만 본다."""
    specific = advisory.get("database_specific")
    page = {"url": f"https://osv.dev/vulnerability/{advisory['id']}"}
    return {"id": advisory["id"], "modified": modified,
            "aliases": strings(advisory.get("aliases")), "upstream": strings(advisory.get("upstream")),
            "withdrawn": clean_date(advisory.get("withdrawn")), "published": clean_date(advisory.get("published")),
            "severity": [{key: clean_text(item.get(key), 255) for key in ("type", "score")} for item in dicts(advisory.get("severity"))],
            "severity_label": clean_text(specific.get("severity"), 32) if isinstance(specific, dict) else "",
            "summary": clean_text(advisory.get("summary") or advisory.get("details"), 4000),
            "links": clean_links([page, *dicts(advisory.get("references"))], "OSV")[:100]}
