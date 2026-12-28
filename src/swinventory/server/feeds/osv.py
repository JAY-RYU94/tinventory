"""OSV 공지로 설치된 패키지의 취약점을 판정한다. 패키지 이름과 버전이 외부로 나가는 유일한 피드다."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from fnmatch import fnmatchcase
from itertools import batched, chain, groupby
from operator import itemgetter
from typing import Any

from swinventory.server.feeds.base import BaseFeed, DownloadFeed, FeedResult, Report, clean_date, clean_links, clean_text, dicts, log, strings
from swinventory.server.feeds.fetcher import FeedError, JsonFetcher, Timer
from swinventory.server.feeds.osv_assessment import Advisory, assess, from_modules, module_of
from swinventory.server.feeds.osv_client import OsvClient
from swinventory.server.feeds.osv_question import Query, Question, alongside, corrected, everything, installed_products, lacks_source, question
from swinventory.server.impact import Product

_WORKERS = 12
_SAVED_AT_ONCE = 100
_OUTAGE = 20            # 공지를 연달아 이만큼 받지 못하면 OSV 가 멈춘 것으로 본다
_SHOWN_FAILURES = 10
_DISTRIBUTION_NOTICES = ("RLSA-", "RXSA-", "ALSA-", "DSA-", "DLA-", "DTSA-", "USN-")


class OsvDisabled(BaseFeed):
    """OSV 조회를 끈 서버. 통신할 수단을 아예 받지 않는다. 갱신되지 않을 판정을 남겨 두면 새 버전이 안전해 보인다."""

    source, title = "osv", "OSV 자동 매핑"

    def _run(self, report: Report) -> FeedResult:
        self._repo.replace_assessments(self.source, (), self._started)
        return FeedResult("disabled", records=0, data_version="")


class OsvFeed(DownloadFeed[tuple[dict[str, Any], ...], list[dict[str, Any]]]):
    source, title = "osv", "OSV 자동 매핑"

    def __init__(self, repo, clock, web: JsonFetcher, timer: Timer, exclude: Collection[str] = ()):
        super().__init__(repo, clock)
        self._client = OsvClient(web, timer)
        self._exclude = [pattern.casefold() for pattern in exclude]
        self._questions: dict[Product, Question] = {}
        self._unnamed: set[Product] = set()             # 소스 이름을 물었다가 거절당한 제품
        self._listed: dict[Query, tuple[str, ...]] = {}  # 답을 받은 질의 → 걸린 공지. 거절당한 질의는 없다
        self._issued: dict[Query, tuple[str, ...]] = {}  # 스트림을 가려야 하는 패키지 → 그 공지 전부
        self._modified: dict[str, str] = {}             # 조회에 나온 공지 → 수정 시각
        self._read: set[str] = set()                    # 판정에 읽을 공지
        self._refused: dict[str, FeedError] = {}        # OSV 가 거절한 생태계
        self._missed: list[str] = []                    # 받지 못한 공지
        self._cause: FeedError | None = None

    def _fetch(self, report: Report) -> Iterator[tuple[dict[str, Any], ...]]:
        self._questions = self._plan()
        self._listed = self._ask({query for asked in self._questions.values() for query in asked.queries})
        if self._refused and not self._listed:
            raise next(iter(self._refused.values()))
        yield from self._download(self._listed, report)
        # 걸린 공지를 읽어야 그중 rpm 모듈의 공지를 안다.
        modular = {row["id"] for row in self._repo.osv_advisories(self._read, "module") if row["module"]}
        mixed = set(from_modules(self._listed, modular))
        self._issued = self._ask({everything(query) for query in mixed})
        # 스트림을 가리지 못한 답은 받지 못한 것으로 친다. 그대로 쓰면 다른 스트림의 공지로 확정한다.
        self._listed = {query: found for query, found in self._listed.items() if query not in mixed or everything(query) in self._issued}
        yield from self._download(self._issued, report)

    def _plan(self) -> dict[Product, Question]:
        """외부로 나갈 이름을 정하는 곳. 제외한 이름은 어느 요청에도 싣지 않는다.

        소스를 보내지 않은 설치는, 다른 서버들이 그 이름에 적은 소스가 모두 제외한 것이면 함께 뺀다. 판정에는 그 소스를 쓰지 않는다(installed_products)."""
        products = installed_products(self._repo.vulnerability_mapping_inputs())
        told: dict[tuple[str, str], set[str]] = defaultdict(set)
        for (_, source, name, *_), packages in products.items():
            told[source, name].update(built for built, _ in packages)

        def hidden(product: Product) -> bool:
            known = told[product[1:3]]
            return self._excluded(product[2], *(name for name, _ in products[product])) or bool(known) and all(map(self._excluded, known))

        unknown = sorted(product for product, packages in products.items() if lacks_source(product, packages) and not hidden(product))
        for release, group in groupby(unknown, key=itemgetter(0)):
            asked = list(group)
            self._unnamed.update(asked)
            with self._tolerating(release):
                sources = self._client.ubuntu_sources(release, sorted({name for _, _, name, *_ in asked}))
                products.update({product: {(source, product[3]) for source in sources.get(product[2], ())} for product in asked})
                self._unnamed.difference_update(asked)
        return {product: Question() if hidden(product) else question(product, packages, self._started[:10]) for product, packages in products.items()}

    def _excluded(self, *names: str) -> bool:
        return any(fnmatchcase(name.casefold(), pattern) for name in names for pattern in self._exclude)

    def _ask(self, queries: Collection[Query]) -> dict[Query, tuple[str, ...]]:
        """질의마다 걸린 공지. 함께 물어야 하는 것까지 답을 모두 받은 질의만 있다."""
        answers: dict[Query, set[str]] = {}
        for name, group in groupby(sorted({*queries, *chain.from_iterable(map(alongside, queries))}), key=itemgetter(0)):
            received: dict[Query, set[str]] = defaultdict(set)
            with self._tolerating(name):
                for query, found in self._client.listed(group):
                    received[query].update(found)
                    self._modified.update(found)
                answers.update(received)
        return {query: tuple(sorted(corrected(query, answers))) for query in queries if answers.keys() >= {query, *alongside(query)}}

    @contextmanager
    def _tolerating(self, name: str) -> Iterator[None]:
        """OSV 가 모르는 배포판이 섞이면 요청 전체가 거절될 수 있다. 생태계마다 따로 물어, 하나가 거절돼도 나머지는 판정한다."""
        try:
            yield
        except FeedError as exc:
            if exc.status not in (400, 404):
                raise
            self._refused[name] = exc

    def _download(self, listed: Mapping[Query, tuple[str, ...]], report: Report) -> Iterator[tuple[dict[str, Any], ...]]:
        """걸린 공지 가운데 저장된 것과 수정 시각이 다른 것을 받는다."""
        ids = set().union(*listed.values()) - self._read
        self._read |= ids
        saved = {row["id"]: row["modified"] for row in self._repo.osv_advisories(ids, "modified")}
        wanted = sorted(advisory_id for advisory_id in ids if not self._modified[advisory_id] or saved.get(advisory_id) != self._modified[advisory_id])
        done = 0
        for received in batched(self._advisories(wanted), _SAVED_AT_ONCE):
            yield received
            done += len(received)
            report(done, len(wanted))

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
        saved = self._repo.osv_advisories(self._read, "withdrawn", "aliases", "upstream", "severity", "severity_label", "module")
        advisories = {row["id"]: Advisory.read(row) for row in saved}
        found = set().union(*self._listed.values())
        unanswered = {product for product, asked in self._questions.items() if product in self._unnamed or not asked.queries <= self._listed.keys()}
        with self._repo.transaction():
            self._repo.fill_vulnerabilities(self._vulnerabilities({advisory_id: advisories[advisory_id] for advisory_id in found if advisory_id in advisories}))
            records = self._repo.replace_assessments(self.source, assess(self._questions, self._listed, self._issued, advisories), self._started, unanswered)
        problems = self._problems()
        return FeedResult("partial" if problems else "ok", records=records, data_version="", error=" ".join(problems))

    def _vulnerabilities(self, advisories: dict[str, Advisory]) -> Iterator[dict[str, Any]]:
        """취약점마다 설명과 점수를 공지 하나에서 빌려 온다. 여러 취약점을 묶은 공지보다 그것만 다룬 공지가 정확하다."""
        described: dict[str, str] = {}
        scored: dict[str, str] = {}
        malicious = {number for advisory in advisories.values() if advisory.malicious for number in advisory.numbers}
        for advisory_id, advisory in sorted(advisories.items(), key=lambda item: (-len(item[1].numbers), item[0])):
            described.update(dict.fromkeys(advisory.numbers, advisory_id))
        for advisory_id, advisory in sorted(advisories.items(), key=lambda item: (
                item[1].score is not None, -len(item[1].numbers), item[1].score or 0, item[0])):
            if advisory.severity:
                scored.update(dict.fromkeys(advisory.numbers, advisory_id))
        for chunk in batched(sorted(described.items()), _SAVED_AT_ONCE):
            texts = {row["id"]: row for row in self._repo.osv_advisories({advisory_id for _, advisory_id in chunk}, "modified", "summary", "links")}
            for number, advisory_id in chunk:
                text, rating = texts[advisory_id], advisories.get(scored.get(number, ""))
                yield {"cve_id": number, "description": text["summary"], "modified_at": clean_date(text["modified"]), "references": text["links"],
                       "cvss_score": None if rating is None or rating.score is None else str(rating.score),
                       "cvss_severity": rating.severity if rating else None, "cvss_source": scored.get(number, ""), "malicious": number in malicious}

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
    aliases, upstream = strings(advisory.get("aliases")), strings(advisory.get("upstream"))
    if advisory["id"].startswith(_DISTRIBUTION_NOTICES) and not any("CVE-" in name for name in (*aliases, *upstream)):
        upstream += strings(advisory.get("related"))  # 배포판 공지 일부는 고친 CVE 를 여기에만 적는다. GitHub 공지의 related 는 다른 취약점이다
    return {"id": advisory["id"], "modified": modified, "aliases": aliases, "upstream": upstream,
            "withdrawn": clean_date(advisory.get("withdrawn")), "published": clean_date(advisory.get("published")),
            "severity": [{key: clean_text(item.get(key), 255) for key in ("type", "score")} for item in dicts(advisory.get("severity"))],
            "severity_label": clean_text(specific.get("severity"), 32) if isinstance(specific, dict) else "",
            "summary": clean_text(advisory.get("summary") or advisory.get("details"), 4000), "module": module_of(advisory),
            "links": clean_links([page, *dicts(advisory.get("references"))], "OSV")[:100]}
