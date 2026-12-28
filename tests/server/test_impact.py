"""설치가 취약점에 걸렸는지의 판정. 화면마다 답이 같은지, 그 답이 규칙과 맞는지 확인한다."""
from __future__ import annotations

import random
import sys
import threading
import tracemalloc
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, replace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, event, insert

from swinventory.common.models import OsInfo, PackageRecord
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.impact import IMPACTS, Assessment, Finding, ecosystem
from swinventory.server.repo import schema as S, sql_vulnerability
from swinventory.server.repo.errors import TooManyRowsError
from swinventory.server.repo.sql_impact import Impacts
from swinventory.server.services.ingest import IngestService
from tests.server.access import STATIC, bearer, create_user, session
from tests.server.conftest import SYSTEMS, dpkg, make_snapshot
from tests.server.feed_fakes import kev_row
from tests.server.test_v4_read_projections import _nvd

AT = "2026-11-05T00:00:00.000000Z"
READ = bearer(STATIC["read"])


@pytest.fixture
def client(repo, clock):
    settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), read_tokens=(STATIC["read"],), admin_tokens=(STATIC["admin"],))
    return TestClient(create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": "k" * 40}))


@pytest.fixture
def admin(client):
    create_user(client, "impact-admin", "admin")
    return session(client, "impact-admin")


@pytest.fixture
def known(repo):
    """취약점 번호를 등록한다."""
    return lambda *cve_ids: repo.upsert_nvd_vulnerabilities([_nvd(cve_id) for cve_id in cve_ids], AT)


@pytest.fixture
def answers(repo):
    """피드가 준 답. {(생태계, source, 이름, 버전[, 원본]): ({취약점: 판정}, 나머지)}"""
    def run(lookups):
        groups = defaultdict(list)
        for product, (findings, otherwise) in lookups.items():
            groups[tuple(sorted(findings.items())), otherwise].append((*product, "")[:5])
        repo.replace_assessments("osv", [Assessment(products, {cve_id: Finding(status, ("DSA-1",)) for cve_id, status in findings}, otherwise)
                                         for (findings, otherwise), products in groups.items()], AT)
    return run


# ---- 생태계

@pytest.mark.parametrize("source, name, version, expected", [
    ("dpkg", "Debian GNU/Linux 12 (bookworm)", "12", "Debian:12"),
    ("dpkg", "Debian GNU/Linux 12 (bookworm)", "12.5", "Debian:12"),
    ("dpkg", "Ubuntu 22.04.5 LTS", "22.04", "Ubuntu:22.04:LTS"),
    ("dpkg", "Ubuntu 22.04", "22.04", "Ubuntu:22.04:LTS"),  # 이름에 LTS 를 적지 않은 서버도 같은 배포판이다
    ("dpkg", "Ubuntu 22.04.5 LTS", "22.04.5", "Ubuntu:22.04:LTS"),
    ("dpkg", "Ubuntu 6.06 LTS", "6.06", None),
    ("dpkg", "Ubuntu 06.06 LTS", "06.06", "Ubuntu:06.06:LTS"),
    ("dpkg", "Ubuntu 23.10", "23.10", "Ubuntu:23.10"),
    ("dpkg", "Ubuntu 22.10", "22.10", "Ubuntu:22.10"),
    ("dpkg", "Ubuntu 23.04", "23.04", "Ubuntu:23.04"),
    ("dpkg", "Ubuntu Core", "rolling", None),
    ("rpm", "Rocky Linux 9.4 (Blue Onyx)", "9.4", "Rocky Linux:9"),
    ("rpm", "Rocky Linux 8.10 (Green Obsidian)", "8.10", "Rocky Linux:8"),
    ("rpm", "AlmaLinux 9.4 (Seafoam Ocelot)", "9.4", "AlmaLinux:9"),
    ("npm", "Red Hat Enterprise Linux 9.4 (Plow)", "9.4", "npm"),
    ("pypi", "", "", "PyPI"),
    ("windows_os", "Windows Server 2022 Standard", "21H2", "Windows:21H2"),
    ("dpkg", "Debian GNU/Linux trixie/sid", "", None),
    ("rpm", "Red Hat Enterprise Linux 9.4 (Plow)", "9.4", None),
    ("rpm", "Oracle Linux Server 9.4", "9.4", None),
    ("rpm", "CentOS Stream 9", "9", None),
    ("rpm", "Debian GNU/Linux 12 (bookworm)", "12", None),  # 데비안에 rpm 으로 설치한 것은 데비안 공지에 없다
    ("windows_os", "Windows", "", None),
    ("chocolatey", "Windows Server 2022 Standard", "21H2", None),
])
def test_the_ecosystem_comes_from_the_system_of_the_server(source, name, version, expected):
    assert ecosystem(source, name, version) == expected


# ---- 다섯 화면의 답

@dataclass
class Rules:
    """판정 규칙을 반복문으로 그대로 옮긴 계산."""

    installed: list[tuple[str, tuple[str, str], str, str, str, str]]        # (서버, (생태계, 원본), source, 이름, arch, 버전)
    lookups: dict[tuple[str, str, str, str, str], tuple[dict[str, str], str]]  # answers 와 같다
    people: dict[tuple[str, str, str, str], tuple[str, dict[str, str]]]     # (취약점, source, 이름, arch) → (판정, 버전별 판정). edited 는 문구만 고친 것

    def linked(self, source, name, arch):
        by_feed = {cve_id for product, (findings, _) in self.lookups.items() if product[1:3] == (source, name) for cve_id in findings}
        return by_feed | {cve_id for cve_id, *product in self.people if product == [source, name, arch]}

    def unasked(self, place, source, name):
        """조회하지 않은 버전의 답. 피드가 답한 적이 있는 제품이라야 다음 조회를 기다린다."""
        answered = any(product[1:3] == (source, name) and (findings or otherwise != "not_assessed") for product, (findings, otherwise) in self.lookups.items())
        return "pending" if place[0] and answered else "not_assessed"

    def asked(self, place, source, name, version):
        """그 원본으로 물은 답. 원본을 모르는 채로 물은 답은 어느 원본에나 쓴다. 지운 제품(None)에는 모든 원본의 답이 같을 때 그것을 쓴다."""
        found = {key[4]: answer for key, answer in self.lookups.items() if key[:4] == (place[0], source, name, version)}
        same = list(found.values()) if place[1] is None and all(answer == next(iter(found.values())) for answer in found.values()) else []
        return found.get(place[1]) or found.get("") or next(iter(same), None)

    def one(self, cve_id, place, source, name, arch, version):
        """제품 버전 하나와 취약점 하나."""
        findings, otherwise = self.asked(place, source, name, version) or ({}, self.unasked(place, source, name))
        feed = findings.get(cve_id, otherwise)
        status, versions = self.people.get((cve_id, source, name, arch), (None, {}))
        if version in versions:
            return "confirmed" if versions[version] == "affected_confirmed" else versions[version]
        return "pending" if status not in (None, "edited") and feed == "not_assessed" else feed

    def product(self, place, source, name, arch, version):
        """제품 버전 하나의 판정과, 그 판정을 받은 취약점 수."""
        found = Counter(self.one(cve_id, place, source, name, arch, version) for cve_id in self.linked(source, name, arch))
        asked = self.asked(place, source, name, version)
        candidates = set(found)
        if asked and (asked[1] == "pending" or not found):
            candidates.add(asked[1])
        if not asked and found and self.unasked(place, source, name) == "pending":
            candidates.add("pending")
        status = first(candidates)
        return status, 0 if status in ("no_observed_match", "not_assessed") else found[status]

    def request(self, source, name, arch, versions):
        """신청 하나의 판정, 그 판정을 받은 취약점 수, 걸린 취약점. 서버에 있는 모든 버전(과 그 원본)을 합치고 취약점마다 앞선 판정을 쓴다."""
        found = {cve_id: first({self.one(cve_id, place, source, name, arch, version) for place, version in versions}) for cve_id in self.linked(source, name, arch)}
        status = first({self.product(place, source, name, arch, version)[0] for place, version in versions})
        count = 0 if status in ("no_observed_match", "not_assessed") else sum(judged == status for judged in found.values())
        return status, count, {cve_id: judged for cve_id, judged in found.items() if judged not in ("no_observed_match", "not_assessed")}

    def hosts(self, cve_id, **only):
        """취약점 하나에 연결된 서버마다 거기 있는 판정들."""
        found = defaultdict(set)
        for host_id, place, *product in self.installed:
            given = dict(zip(("host", "source", "name", "arch", "version"), (host_id, *product)))
            if cve_id in self.linked(*product[:3]) and only.items() <= given.items():
                found[host_id].add(self.one(cve_id, place, *product))
        return dict(found)

    def waiting(self):
        return {host_id for host_id, place, *product in self.installed
                if self.product(place, *product)[0] == "pending" or (self.asked(place, *product[:2], product[3]) or ("", ""))[1] == "pending"
                or (not self.asked(place, *product[:2], product[3]) and self.unasked(place, *product[:2]) == "pending" and self.linked(*product[:3]))
                or any(self.one(cve_id, place, *product) == "pending" for cve_id in self.linked(*product[:3]))}


def first(statuses):
    return min(statuses, key=IMPACTS.index, default="not_assessed")


def listed(client, **params):
    response = client.get("/v1/vulnerabilities", headers=READ, params={"page_size": 200, **params})
    assert response.status_code == 200, response.text
    page = response.json()
    assert page["total"] == len(page["items"])
    return {row["cve_id"]: row for row in page["items"]}


def summary(client, host_id):
    response = client.get(f"/v1/hosts/{host_id}/software-summary", headers=READ)
    assert response.status_code == 200, response.text
    return {(row["source"], row["name"], row["arch"], row["version"]): (row["impact_status"], row["impact_cve_count"]) for row in response.json()["items"]}


def whys(client, host_id):
    """서버에 설치된 제품마다 평가하지 못한 까닭."""
    return {(row["source"], row["name"]): row["unassessed_reason"] for row in client.get(f"/v1/hosts/{host_id}/software-summary", headers=READ).json()["items"]}


def overview(client):
    return client.get("/v1/overview", headers=READ).json()["vulnerability_summary"]


def random_site(seed):
    """작은 자료를 무작위로 만든다. 지금 설치되지 않은 버전의 답과, 사람의 판정이 섞여 있다."""
    rng = random.Random(seed)
    names, versions, cves = ("openssl", "curl", "perl"), ("1", "2", "3"), [f"CVE-2026-{1000 + n}" for n in range(6)]
    origins = ("", "src 1", "src 2")  # 이름과 버전이 같아도 다른 원본에서 빌드한 패키지가 있다. 옛 에이전트는 원본을 보내지 않는다
    density, asked = (0.02, 0.05, 0.15)[seed % 3], (0.6, 0.6, 0.1)[seed // 3 % 3]  # 취약점이 걸리는 비율과, 조회한 버전의 비율
    hosts = {}
    for n in range(6):
        system = rng.choice(("Debian:12", "Debian:11", "Rocky Linux:9", "RHEL", "Amazon", "Unknown"))
        source = "rpm" if SYSTEMS[system].family == "rhel" else "dpkg"
        packages = {(source, rng.choice(names), arch, rng.choice(versions)) for arch in ("amd64", "amd64", "i386") for _ in range(2)}
        packages = sorted(packages | {("npm", rng.choice(names), "", rng.choice(versions)) for _ in range(rng.randrange(2))})
        hosts[f"h{n}"] = system, {package: "" if package[0] == "npm" else rng.choice(origins) for package in packages}
    places = [("Debian:12", "dpkg"), ("Debian:11", "dpkg"), ("Rocky Linux:9", "rpm"), ("npm", "npm")]
    lookups = {(place, source, name, version, built): (
                   {cve_id: rng.choice(("confirmed", "needs_review")) for cve_id in cves if rng.random() < density},
                   rng.choice(("no_observed_match", "no_observed_match", "no_observed_match", "pending", "not_assessed")))
               for place, source in places for name in names for version in versions if rng.random() < asked
               for built in (("",) if source == "npm" or rng.random() < 0.4 else origins[1:])}
    people = {(cve_id, source, name, arch): rng.choice((("not_affected", {"1": "not_affected", "3": "not_affected"}), ("needs_review", {"2": "needs_review"}), ("edited", {}),
                                                        ("affected_confirmed", {"1": "affected_confirmed", "2": "not_affected"})))
              for cve_id in cves for source, name, arch in sorted({package[:3] for _, packages in hosts.values() for package in packages}) if rng.random() < 0.08}
    return cves, hosts, lookups, people


@pytest.mark.parametrize("seed", range(9))
def test_every_screen_gives_the_same_answer(client, admin, repo, install, known, answers, seed):
    cves, hosts, lookups, people = random_site(seed)
    for host_id, (system, packages) in hosts.items():
        install(host_id, system, *(PackageRecord(source, name, version, arch, source_name=built.partition(" ")[0], source_version=built.partition(" ")[2])
                                   for (source, name, arch, version), built in packages.items()))
    known(*cves)
    answers(lookups)
    with repo.transaction(), repo._conn(write=True) as conn:
        for (cve_id, source, name, arch), (status, versions) in people.items():
            key = {"cve_id": cve_id, "source": source, "name": name, "arch": arch}
            judged, by = ("affected_confirmed", "osv") if status == "edited" else (status, "manual")
            conn.execute(insert(S.vulnerability_product_matches).values(**key, status=judged, evidence="사람의 판정", conditions="", match_source=by, updated_at=AT, revision=1))
            for version, judged in versions.items():
                conn.execute(insert(S.vulnerability_match_versions).values(**key, version=version, status=judged))
    place_of = {(host_id, source): ecosystem(source, SYSTEMS[system].name, SYSTEMS[system].version) or ""
                for host_id, (system, _) in hosts.items() for source in ("dpkg", "rpm", "npm")}
    where = {(host_id, *package): (place_of[host_id, package[0]], built) for host_id, (_, packages) in hosts.items() for package, built in packages.items()}
    rules = Rules([(host_id, place, *package) for (host_id, *package), place in where.items()], lookups, people)
    expected = {cve_id: rules.hosts(cve_id) for cve_id in cves}
    status_of = {cve_id: first(set().union(*statuses.values())) for cve_id, statuses in expected.items()}

    # 목록과 필터
    everything = listed(client, impact="all")
    assert everything.keys() == set(cves)
    for cve_id, row in everything.items():
        counts = Counter(status for statuses in expected[cve_id].values() for status in statuses)
        assert row["impact_status"] == status_of[cve_id]
        assert {status: row[f"{status}_host_count"] for status in IMPACTS} == {status: counts[status] for status in IMPACTS}
        assert row["host_count"] == counts["confirmed"]
    held = {cve_id: set().union(*statuses.values()) or {"not_assessed"} for cve_id, statuses in expected.items()}
    for status in IMPACTS:
        assert listed(client, impact=status).keys() == {cve_id for cve_id in cves if status in held[cve_id]}
    assert listed(client).keys() == {cve_id for cve_id in cves if held[cve_id] & {"confirmed", "needs_review", "pending"}}
    for status in IMPACTS:
        for direction in ("asc", "desc"):
            values = [row[f"{status}_host_count"] for row in listed(client, impact="all", sort=status, direction=direction).values()]
            assert values == sorted(values, reverse=direction == "desc"), (status, direction)

    # 설치마다 한 줄. 목록과 같은 조건, 같은 순서다
    for status in (None, "affected", *IMPACTS):
        wanted = {None: IMPACTS, "affected": ("confirmed", "needs_review", "pending")}.get(status, (status,))
        rows = [(row["cve_id"], row["host_id"], row["source"], row["name"], row["arch"], row["version"], row["impact_status"])
                for row in repo.iter_vulnerability_installations(impact_status=status, sort="cve", direction="asc")]
        assert rows == sorted(((cve_id, host_id, *product, one) for cve_id in cves for host_id, place, *product in rules.installed
                               if cve_id in rules.linked(*product[:3]) and (one := rules.one(cve_id, place, *product)) in wanted),
                              key=lambda row: (row[0], row[1], row[3], row[2], *row[4:])), status
        if rows:  # 엑셀이 열 수 있는 만큼만 내보낸다. 넘으면 몇 줄인지 알려 준다
            assert next(repo.iter_vulnerability_installations(impact_status=status, limit=len(rows)))
            with pytest.raises(TooManyRowsError) as refused:
                next(repo.iter_vulnerability_installations(impact_status=status, limit=len(rows) - 1))
            assert refused.value.count == len(rows)
    for host_id in hosts:
        on_host = {cve_id: found for cve_id in cves if (found := rules.hosts(cve_id, host=host_id))}
        assert {cve_id: row["impact_status"] for cve_id, row in listed(client, impact="all", host=host_id).items()} == {
            cve_id: first(found[host_id]) for cve_id, found in on_host.items()}

    # 개요
    numbers = Counter(status for cve_id in cves for status in held[cve_id])
    totals = overview(client)
    assert [totals[f"{status}_cve_count"] for status in ("confirmed", "needs_review", "pending")] == [numbers[status] for status in ("confirmed", "needs_review", "pending")]
    assert totals["pending_host_count"] == len(rules.waiting())
    answered = {place for (place, *_), (_, otherwise) in lookups.items() if otherwise != "not_assessed"}
    assert totals["unassessed_host_count"] == sum(not {place_of[host_id, "dpkg"], place_of[host_id, "rpm"]} & answered for host_id in hosts)
    unassessed = {tuple(product) for _, place, *product in rules.installed if rules.product(place, *product)[0] == "not_assessed"}
    assert totals["unassessed_software_count"] == len(unassessed)
    assert {row["source"]: row["software_count"] for row in totals["unassessed_sources"]} == Counter(source for source, *_ in unassessed)

    # 취약점마다 서버와 제품
    for status in ("confirmed", "needs_review"):
        places = repo.vulnerable_places(cves, status, 100)
        assert places.keys() == {cve_id for cve_id in cves if expected[cve_id] and status in held[cve_id]}
        for cve_id, found in places.items():
            urgent = {(host_id, source, name, version) for host_id, place, source, name, arch, version in rules.installed
                      if cve_id in rules.linked(source, name, arch) and rules.one(cve_id, place, source, name, arch, version) == status}
            assert found["hosts"] == sorted({host_id for host_id, *_ in urgent})
            assert found["host_count"] == len(found["hosts"]) == everything[cve_id][f"{status}_host_count"]
            products = Counter(tuple(product) for _, *product in urgent)
            assert {(row["source"], row["name"], row["version"]): row["host_count"] for row in found["products"]} == products
            assert found["product_count"] == len(products)

    # 상세
    for cve_id in cves:
        detail = client.get(f"/v1/vulnerabilities/{cve_id}", headers=READ).json()
        shown = {(row["host_id"], row["source"], row["name"], row["arch"], row["version"]): row["impact_status"]
                 for match in detail["matches"] for row in match["observed_installations"]}
        assert shown == {(host_id, *product): rules.one(cve_id, place, *product) for host_id, place, *product in rules.installed
                         if cve_id in rules.linked(*product[:3])}
        for match in detail["matches"]:
            assert match["impact_status"] == first(row["impact_status"] for row in match["observed_installations"])

    # 서버의 소프트웨어 탭. 취약점 수는 같은 조건의 목록과 맞는다.
    for host_id, (_, packages) in hosts.items():
        expected_products = {package: rules.product(where[host_id, *package], *package) for package in packages}
        assert summary(client, host_id) == expected_products
        for (source, name, arch, version), (status, count) in expected_products.items():
            if count:
                assert len(listed(client, impact=status, host=host_id, product_source=source, product_name=name, product_arch=arch, product_version=version)) == count
        blank = Counter()
        for row in client.get("/v1/vulnerabilities", headers=READ, params={"host": host_id}).json()["unjudged"]:
            blank[row["impact_status"], row["source"]] += row["software_count"]
        assert blank == Counter((status, source) for (source, *_), (status, _) in expected_products.items() if status in ("pending", "not_assessed"))

    # 승인 신청. 제품마다 하나이고, 그 서버에 지금 설치된 모든 버전으로 판정한다. 제거한 제품은 신청할 때의 버전으로 본다.
    requested = {}
    for host_id, (_, packages) in hosts.items():
        items = [dict(zip(("source", "name", "arch"), product)) for product in sorted({package[:3] for package in packages if package[0] != "npm"})]
        created = client.post("/v1/software-request-batches", headers=admin, json={"host_id": host_id, "purpose": "업무에 필요합니다.", "items": items})
        assert created.status_code == 201, created.text
        requested[created.json()["id"]] = {row["id"]: (host_id, row["source"], row["name"], row["arch"], row["version"]) for row in created.json()["items"]}
    install("h0", hosts["h0"][0], dpkg("other", "9"))
    now = defaultdict(list)  # (서버, 제품) → 지금 설치된 (생태계와 원본, 버전)
    for (host_id, *package), place in where.items():
        if host_id != "h0":
            now[host_id, *package[:3]].append((place, package[3]))
    queue = {row["id"]: row for row in client.get("/v1/software-request-batches", headers=admin, params={"page_size": 200}).json()["items"]}
    single = {row["id"]: row for row in client.get("/v1/software-requests", headers=admin, params={"page_size": 200}).json()["items"]}
    for batch_id, items in requested.items():
        judged = {item_id: rules.request(*product, now[host_id, *product] or [((place_of[host_id, product[0]], None), version)])  # 지운 제품의 원본은 알 수 없다
                  for item_id, (host_id, *product, version) in items.items()}
        counts = Counter(status for status, *_ in judged.values())
        assert queue[batch_id]["security_impact_counts"] == {status: counts[status] for status in IMPACTS}
        assert queue[batch_id]["security_impact"] == (next(iter(counts)) if len(counts) == 1 else "mixed")
        detail = client.get(f"/v1/software-request-batches/{batch_id}", headers=admin).json()
        assert detail["security_impact_counts"] == queue[batch_id]["security_impact_counts"] and detail["security_impact"] == queue[batch_id]["security_impact"]
        for row in detail["items"]:
            status, count, found = judged[row["id"]]
            assert (row["security_impact"]["status"], row["security_impact"]["cve_count"]) == (status, count)
            assert {cve["cve_id"]: cve["impact_status"] for cve in row["impact_cves"]} == found
            assert (single[row["id"]]["security_impact"], single[row["id"]]["security_cve_count"]) == (status, count)
            alone = client.get(f"/v1/software-requests/{row['id']}", headers=admin).json()
            assert (alone["security_impact"], alone["impact_cves"]) == (row["security_impact"], row["impact_cves"])
    for status in IMPACTS:
        found = client.get("/v1/software-request-batches", headers=admin, params={"security_impact": status, "page_size": 200}).json()
        assert {row["id"] for row in found["items"]} == {batch_id for batch_id, row in queue.items() if row["security_impact_counts"][status]}
        found = client.get("/v1/software-requests", headers=admin, params={"security_impact": status, "page_size": 200}).json()
        assert {row["id"] for row in found["items"]} == {request_id for request_id, row in single.items() if row["security_impact"] == status}
    for direction in ("asc", "desc"):
        found = client.get("/v1/software-requests", headers=admin, params={"sort": "security", "direction": direction, "page_size": 200}).json()["items"]
        assert [row["security_impact"] for row in found] == sorted((row["security_impact"] for row in single.values()), key=IMPACTS.index, reverse=direction == "desc")


# ---- 세는 방법과 목록

def test_one_server_is_counted_once_for_each_judgement(client, install, known, answers):
    """한 소스에서 나온 패키지 셋이 한 서버에서 서로 다른 판정을 받는다. 같은 판정은 한 번만 세고, 다른 판정은 그 판정에서도 찾을 수 있다."""
    install("h1", "Debian:12", dpkg("openssl", "3"), dpkg("libssl3", "3"), dpkg("libssl-dev", "3"))
    known("CVE-2026-1000")
    answers({("Debian:12", "dpkg", "openssl", "3"): ({"CVE-2026-1000": "needs_review"}, "no_observed_match"),
             ("Debian:12", "dpkg", "libssl3", "3"): ({"CVE-2026-1000": "needs_review"}, "no_observed_match"),
             ("Debian:12", "dpkg", "libssl-dev", "3"): ({}, "no_observed_match"), ("Debian:12", "dpkg", "libssl-dev", "2"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match")})
    row = listed(client)["CVE-2026-1000"]
    assert (row["impact_status"], row["host_count"]) == ("needs_review", 0)
    assert {status: row[f"{status}_host_count"] for status in IMPACTS} == {**dict.fromkeys(IMPACTS, 0), "needs_review": 1, "no_observed_match": 1}
    assert listed(client, impact="no_observed_match").keys() == listed(client, impact="needs_review").keys() == {"CVE-2026-1000"}


@pytest.mark.parametrize("answered, shown", [
    (None, ("not_affected", 1)),                 # 조회를 껐거나 아직 동기화하지 않았다. 기다려도 답이 오지 않는다
    ("not_assessed", ("not_affected", 1)),       # 조회에서 제외한 제품
    ("no_observed_match", ("pending", 0)),
])
def test_a_judged_product_waits_only_when_an_answer_will_come(client, admin, install, known, answers, answered, shown):
    install("h1", "Debian:12", dpkg("corp-tool", "2"))
    known("CVE-2026-1000")
    if answered:
        answers({("Debian:12", "dpkg", "corp-tool", "1"): ({}, answered)})
    judgement = {"cve_id": "CVE-2026-1000", "source": "dpkg", "name": "corp-tool", "arch": "amd64", "status": "not_affected", "evidence": "쓰지 않는 기능입니다."}
    assert client.put("/v1/vulnerabilities/matches", headers=admin, json=judgement).status_code == 200
    assert summary(client, "h1") == {("dpkg", "corp-tool", "amd64", "2"): shown}
    assert overview(client)["pending_host_count"] == (shown[0] == "pending")
    assert listed(client, impact="all")["CVE-2026-1000"]["impact_status"] == "not_affected"


def test_what_was_not_judged_is_not_hidden_by_what_needs_no_work(client, admin, install, known, answers):
    """'확정 일치 없음'이나 '영향 없음 판정'으로 합치면 확인이 끝난 것으로 읽혀, 판정하지 못한 것을 아무도 보지 않는다."""
    install("h1", "Debian:12", dpkg("openssl", "1"), dpkg("openssl", "2"), dpkg("curl", "1"))
    known("CVE-2026-1000", "CVE-2026-2000")
    answers({("Debian:12", "dpkg", "openssl", "1"): ({}, "not_assessed"), ("Debian:12", "dpkg", "openssl", "2"): ({}, "no_observed_match"),
             ("Debian:12", "dpkg", "openssl", "3"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match"),
             ("Debian:12", "dpkg", "curl", "1"): ({}, "not_assessed"), ("Debian:12", "dpkg", "curl", "2"): ({"CVE-2026-2000": "confirmed"}, "no_observed_match")})
    # 한 제품의 두 버전
    row = listed(client, impact="all")["CVE-2026-1000"]
    assert (row["impact_status"], row["not_assessed_host_count"], row["no_observed_match_host_count"]) == ("not_assessed", 1, 1)
    assert [match["impact_status"] for match in client.get("/v1/vulnerabilities/CVE-2026-1000", headers=READ).json()["matches"]] == ["not_assessed"]
    created = client.post("/v1/software-request-batches", headers=admin, json={"host_id": "h1", "purpose": "업무에 필요합니다.",
        "items": [{"source": "dpkg", "name": "openssl", "arch": "amd64"}]}).json()
    assert created["items"][0]["security_impact"] == {"status": "not_assessed", "cve_count": 0, "unassessed_reason": "no_answer"}
    # 한 버전의 두 취약점
    judgement = {"source": "dpkg", "name": "curl", "arch": "amd64", "status": "not_affected", "evidence": "쓰지 않는 기능입니다."}
    assert client.put("/v1/vulnerabilities/matches", headers=admin, json={"cve_id": "CVE-2026-1000", **judgement}).status_code == 200
    assert summary(client, "h1")["dpkg", "curl", "amd64", "1"] == ("not_assessed", 0)
    assert overview(client)["unassessed_software_count"] == 2
    assert client.put("/v1/vulnerabilities/matches", headers=admin, json={"cve_id": "CVE-2026-2000", **judgement}).status_code == 200
    assert summary(client, "h1")["dpkg", "curl", "amd64", "1"] == ("not_affected", 2)
    assert overview(client)["unassessed_software_count"] == 1


def test_a_removed_program_is_judged_by_its_architecture(client, admin, install, known, answers):
    """지운 제품의 원본 패키지는 알 수 없지만, Windows 프로그램의 답을 가르는 CPU 구조는 신청에 남아 있다."""
    programs = [PackageRecord("win_registry", "CorpDesk", "1", arch, package_type="application") for arch in ("x64", "x86")]
    install("h1", "Windows", *programs)
    known("CVE-2026-1000")
    answers({("Windows", "win_registry", "CorpDesk", "1", "x64"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match"),
             ("Windows", "win_registry", "CorpDesk", "1", "x86"): ({}, "no_observed_match")})
    items = [{"source": program.source, "name": program.name, "arch": program.arch} for program in programs]
    assert client.post("/v1/software-request-batches", headers=admin, json={"host_id": "h1", "purpose": "업무에 필요합니다.", "items": items}).status_code == 201
    install("h1", "Windows", replace(programs[0], name="Other"))
    judged = {row["arch"]: row["security_impact"] for row in client.get("/v1/software-requests", headers=admin).json()["items"]}
    assert judged == {"x64": "confirmed", "x86": "no_observed_match"}


def test_each_feed_replaces_only_its_own_answers(client, repo, install, known):
    """OSV 만 다시 받아도 NVD 로 한 판정은 그대로다."""
    def judge(feed, name, cve_id):
        repo.replace_assessments(feed, [Assessment([("npm", "npm", name, "1", "")], {cve_id: Finding("confirmed")}, "no_observed_match")], AT)

    install("h1", "Debian:12", *(PackageRecord("npm", name, "1") for name in ("left-pad", "lodash")))
    known("CVE-2026-1000", "CVE-2026-2000", "CVE-2026-3000")
    judge("osv", "left-pad", "CVE-2026-1000"), judge("nvd_cpe", "lodash", "CVE-2026-2000")
    judge("osv", "left-pad", "CVE-2026-3000")
    assert listed(client).keys() == {"CVE-2026-2000", "CVE-2026-3000"}
    judge("nvd_cpe", "lodash", "CVE-2026-1000")
    assert listed(client).keys() == {"CVE-2026-1000", "CVE-2026-3000"}


@pytest.mark.parametrize("narrowed, counted", [
    ({}, {"confirmed": 2, "not_assessed": 1}), ({"product_arch": ""}, {"confirmed": 1}), ({"product_version": ""}, {"not_assessed": 1}),
])
def test_an_empty_architecture_or_version_is_a_value_too(client, install, known, answers, narrowed, counted):
    """gpg-pubkey 에는 arch 가 없고, 버전을 적지 않은 제품도 있다."""
    for host_id, version, arch in (("h1", "1", ""), ("h2", "1", "x86_64"), ("h3", "", "x86_64")):
        install(host_id, "Rocky Linux:9", PackageRecord("rpm", "gpg-pubkey", version, arch))
    known("CVE-2026-1000")
    answers({("Rocky Linux:9", "rpm", "gpg-pubkey", "1"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match"),
             ("Rocky Linux:9", "rpm", "gpg-pubkey", ""): ({}, "not_assessed")})
    row = listed(client, impact="all", product_source="rpm", product_name="gpg-pubkey", **narrowed)["CVE-2026-1000"]
    assert {status: row[f"{status}_host_count"] for status in IMPACTS if row[f"{status}_host_count"]} == counted


def test_installations_are_listed_by_server_name_and_version(client, service, known, answers):
    for host_id, hostname in (("1", "web"), ("2", "app")):
        service.ingest(make_snapshot(host_id=host_id, hostname=hostname, packages=[dpkg("openssl", "3"), dpkg("openssl", "2")]))
    known("CVE-2026-1000")
    answers({("Ubuntu:22.04", "dpkg", "openssl", "2"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match")})
    [match] = client.get("/v1/vulnerabilities/CVE-2026-1000", headers=READ).json()["matches"]
    assert [(row["hostname"], row["version"]) for row in match["observed_installations"]] == [("app", "2"), ("app", "3"), ("web", "2"), ("web", "3")]


def test_a_removed_product_leaves_no_work_behind(client, install, known, answers):
    install("h1", "Debian:12", dpkg("openssl", "3"))
    known("CVE-2026-1000")
    answers({("Debian:12", "dpkg", "openssl", "3"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match")})
    assert listed(client).keys() == {"CVE-2026-1000"} and overview(client)["confirmed_cve_count"] == 1
    install("h1", "Debian:12", dpkg("curl", "8"))
    assert listed(client) == {} and overview(client)["confirmed_cve_count"] == 0
    assert listed(client, impact="all")["CVE-2026-1000"]["impact_status"] == "not_assessed"
    assert client.get("/v1/vulnerabilities/CVE-2026-1000", headers=READ).json()["matches"] == []


def test_a_request_outlives_its_server(client, admin, install, known, answers):
    """서버를 지우면 어느 배포판이었는지 알 수 없다. 프로젝트 의존성은 배포판과 관계없이 판정한다."""
    install("h1", "Debian:12", dpkg("openssl", "3"), PackageRecord("npm", "left-pad", "1", "", package_type="application"))
    known("CVE-2026-1000")
    answers({("Debian:12", "dpkg", "openssl", "3"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match"), ("npm", "npm", "left-pad", "1"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match")})
    items = [{"source": "dpkg", "name": "openssl", "arch": "amd64", "version": "3"}, {"source": "npm", "name": "left-pad", "arch": "", "version": "1"}]
    created = client.post("/v1/software-request-batches", headers=admin, json={"host_id": "h1", "purpose": "업무에 필요합니다.", "items": items})
    assert created.status_code == 201, created.text

    def shown():
        rows = client.get(f"/v1/software-request-batches/{created.json()['id']}", headers=admin).json()["items"]
        return {row["name"]: (row["security_impact"]["status"], row["security_impact"]["cve_count"]) for row in rows}

    assert shown() == {"openssl": ("confirmed", 1), "left-pad": ("confirmed", 1)}
    assert client.delete("/v1/hosts/h1", headers=admin, params={"close_requests": True}).status_code == 200
    assert shown() == {"openssl": ("not_assessed", 0), "left-pad": ("confirmed", 1)}


def test_a_request_shows_the_urgent_vulnerabilities_first(client, admin, repo, install, known, answers):
    """재판정을 기다리는 제품에는 수천 건이 걸리기도 한다. 신청 상세에는 급한 것부터 100건까지만 싣고, 건수는 모두 센다."""
    install("h1", "Debian:12", dpkg("openssl", "2"))
    cves = [f"CVE-2026-{1000 + n}" for n in range(130)]
    known(*cves)
    repo.replace_cisa_kev([kev_row(cves[129]), kev_row(cves[50])], "1", AT)
    answers({("Debian:12", "dpkg", "openssl", "2"): ({cve_id: "confirmed" if n >= 10 else "needs_review" for n, cve_id in enumerate(cves)}, "no_observed_match")})
    created = client.post("/v1/software-request-batches", headers=admin, json={"host_id": "h1", "purpose": "업무에 필요합니다.",
        "items": [{"source": "dpkg", "name": "openssl", "arch": "amd64", "version": "2"}]})
    [item] = client.get(f"/v1/software-request-batches/{created.json()['id']}", headers=admin).json()["items"]
    assert item["security_impact"] == {"status": "confirmed", "cve_count": 120, "unassessed_reason": None}
    shown = [(row["cve_id"], row["is_kev"], row["impact_status"]) for row in item["impact_cves"]]
    assert len(shown) == 100
    assert shown[:4] == [(cves[50], True, "confirmed"), (cves[129], True, "confirmed"), (cves[10], False, "confirmed"), (cves[11], False, "confirmed")]

    answers({("Debian:12", "dpkg", "openssl", "2"): ({cves[0]: "needs_review", cves[1]: "confirmed", cves[50]: "needs_review"}, "no_observed_match")})
    [item] = client.get(f"/v1/software-request-batches/{created.json()['id']}", headers=admin).json()["items"]
    assert [row["cve_id"] for row in item["impact_cves"]] == [cves[1], cves[50], cves[0]]


def test_a_system_is_assessed_only_if_a_clean_answer_can_be_trusted(client, install, known, answers):
    """지원이 끝난 배포판에도 오래된 공지는 걸린다. 그것만으로 판정한 서버로 세면 나머지가 안전해 보인다."""
    install("h1", "Ubuntu:22.04:LTS", dpkg("openssl", "3"))
    install("h2", "Debian:11", dpkg("openssl", "1"))
    known("CVE-2026-1000")
    answers({("Ubuntu:22.04:LTS", "dpkg", "openssl", "3"): ({}, "no_observed_match"),
             ("Debian:11", "dpkg", "openssl", "1"): ({"CVE-2026-1000": "confirmed"}, "not_assessed")})
    totals = overview(client)
    assert totals["unassessed_host_count"] == 1
    assert totals["unassessed_systems"] == [{"os_name": SYSTEMS["Debian:11"].name, "os_version": "11", "host_count": 1}]


@pytest.mark.parametrize("state, succeeded, answered, reason", [
    (None, False, False, "not_synced"),
    ("failed", False, False, "not_synced"),
    ("failed", True, False, "not_asked"),    # 예전에 성공한 동기화 뒤에 설치됐다
    ("partial", False, False, "not_asked"),  # 일부만 받았어도 조회는 끝까지 했다
    ("ok", True, False, "not_asked"),
    ("ok", True, True, "no_answer"),
    ("disabled", True, False, "feed_off"),
])
def test_an_unassessed_product_tells_why(client, admin, repo, install, answers, state, succeeded, answered, reason):
    """동기화할지, 조회를 켤지, 제조사의 공지를 볼지는 까닭에 달렸다. 신청을 검토하는 사람에게도 같은 까닭을 보인다."""
    install("h1", "Debian:12", dpkg("corp-tool", "2"))
    if state:
        repo.record_vulnerability_feed("osv", state, AT, AT if succeeded else None)
    if answered:
        answers({("Debian:12", "dpkg", "corp-tool", "2"): ({}, "not_assessed")})
    created = client.post("/v1/software-request-batches", headers=admin, json={"host_id": "h1", "purpose": "업무에 필요합니다.",
        "items": [{"source": "dpkg", "name": "corp-tool", "arch": "amd64", "version": "2"}]}).json()
    assert whys(client, "h1") == {("dpkg", "corp-tool"): reason}
    [item] = client.get(f"/v1/software-request-batches/{created['id']}", headers=admin).json()["items"]
    assert item["security_impact"] == {"status": "not_assessed", "cve_count": 0, "unassessed_reason": reason}


def test_only_unassessed_installations_have_a_reason(client, repo, install, known, answers):
    """RHEL 의 rpm 은 동기화해도 판정하지 못한다. 같은 서버의 라이브러리는 판정한다."""
    repo.record_vulnerability_feed("osv", "ok", AT, AT)
    install("h1", "RHEL", PackageRecord("rpm", "openssl", "3", "x86_64"), PackageRecord("npm", "left-pad", "1"), PackageRecord("npm", "lodash", "4"))
    install("h2", "Rocky Linux:9", PackageRecord("rpm", "openssl", "3", "x86_64"))
    known("CVE-2026-1000")
    answers({("Rocky Linux:9", "rpm", "openssl", "3"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match"), ("npm", "npm", "lodash", "4"): ({}, "no_observed_match")})
    assert whys(client, "h1") == {("rpm", "openssl"): "unsupported", ("npm", "left-pad"): "not_asked", ("npm", "lodash"): None}
    [match] = client.get("/v1/vulnerabilities/CVE-2026-1000", headers=READ).json()["matches"]
    assert {row["host_id"]: row["unassessed_reason"] for row in match["observed_installations"]} == {"h1": "unsupported", "h2": None}


def test_systems_that_cannot_be_judged_are_listed_from_the_most_common(client, service):
    """줄은 스무 개까지 보이고, 서버 수는 모두 센다."""
    for n in range(27):
        service.ingest(replace(make_snapshot(host_id=f"h{n}"), os=OsInfo("linux", f"Corp Linux {min(n, 24):02}", "1")))
    totals = overview(client)
    assert (totals["unassessed_host_count"], len(totals["unassessed_systems"])) == (27, 20)
    assert [(row["os_name"], row["host_count"]) for row in totals["unassessed_systems"][:2]] == [("Corp Linux 24", 3), ("Corp Linux 00", 1)]


def test_places_are_counted_before_they_are_cut(service, repo, known, answers):
    """이름이 같은 서버도 따로 센다. 한 서버에 여러 아키텍처로 설치된 제품은 한 번만 센다."""
    for n in range(12):
        packages = [dpkg("openssl", "2"), dpkg("openssl", "2", "i386"), dpkg("curl", str(n))]
        service.ingest(replace(make_snapshot(host_id=f"h{n}", hostname=f"web{n // 2}", packages=packages), os=SYSTEMS["Debian:12"]))
    known("CVE-2026-1000", "CVE-2026-2000")
    answers({("Debian:12", "dpkg", "openssl", "2"): ({"CVE-2026-1000": "needs_review"}, "no_observed_match"),
             **{("Debian:12", "dpkg", "curl", str(n)): ({"CVE-2026-1000": "needs_review"}, "no_observed_match") for n in range(12)}})
    assert repo.vulnerable_places(["CVE-2026-1000", "CVE-2026-2000"], "needs_review", 3) == {"CVE-2026-1000": {
        "host_count": 12, "hosts": ["web0", "web0", "web1"], "product_count": 13,
        "products": [{"source": "dpkg", "name": "openssl", "version": "2", "host_count": 12}, {"source": "dpkg", "name": "curl", "version": "0", "host_count": 1},
                     {"source": "dpkg", "name": "curl", "version": "1", "host_count": 1}]}}
    assert repo.vulnerable_places([], "confirmed", 3) == {}


def test_the_overview_counts_severity_and_kev_of_confirmed_ones_only(client, repo, install, known, answers):
    install("h1", "Debian:12", dpkg("openssl", "2"))
    known("CVE-2026-1000", "CVE-2026-2000", "CVE-2026-3000")
    repo.replace_cisa_kev([kev_row("CVE-2026-1000"), kev_row("CVE-2026-2000")], "1", AT)
    answers({("Debian:12", "dpkg", "openssl", "2"): (
        {"CVE-2026-1000": "confirmed", "CVE-2026-2000": "needs_review", "CVE-2026-3000": "confirmed"}, "no_observed_match")})
    totals = overview(client)
    assert (totals["confirmed_cve_count"], totals["needs_review_cve_count"], totals["confirmed_kev_cve_count"]) == (2, 1, 1)
    assert {row["severity"]: row["cve_count"] for row in totals["severity_distribution"]} == {"CRITICAL": 0, "HIGH": 2, "MEDIUM": 0, "LOW": 0, "UNSCORED": 0}


@pytest.fixture
def asker(client, admin, install):
    """openssl 3 이 설치된 mine 서버만 볼 수 있는 요청자."""
    install("mine", "Debian:12", dpkg("openssl", "3"))
    user = create_user(client, "asker", "request")
    assert client.put(f"/v1/software-request-scopes/{user['id']}", headers=admin, json={"host_ids": ["mine"]}).status_code == 200
    return session(client, "asker")


def test_a_requester_sees_only_what_was_found_on_the_assigned_servers(client, repo, asker, install, known, answers):
    """다른 서버의 버전에 걸린 취약점은 '일치 없음'이나 '평가하지 않음'이라고만 해도 어딘가에 그 버전이 있다는 뜻이다."""
    install("mine", "Debian:12", dpkg("openssl", "3"), dpkg("curl", "7"))
    install("other", "Debian:12", dpkg("openssl", "2"), dpkg("curl", "8"))
    known("CVE-2026-1000", "CVE-2026-2000")
    repo.fill_vulnerabilities([{"cve_id": "MAL-2026-1", "description": "", "references": [], "malicious": True}])
    answers({("Debian:12", "dpkg", "openssl", "3"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match"),
             ("Debian:12", "dpkg", "openssl", "2"): ({"CVE-2026-1000": "confirmed", "MAL-2026-1": "confirmed"}, "no_observed_match"),
             ("Debian:12", "dpkg", "curl", "7"): ({}, "not_assessed"), ("Debian:12", "dpkg", "curl", "8"): ({"CVE-2026-2000": "confirmed"}, "no_observed_match")})
    [row] = client.get("/v1/vulnerabilities", headers=asker, params={"host": "mine", "impact": "all"}).json()["items"]
    assert (row["cve_id"], row["impact_status"], row["host_count"], row["confirmed_host_count"]) == ("CVE-2026-1000", "confirmed", 1, 1)
    assert client.get("/v1/vulnerabilities", headers=asker, params={"host": "mine", "impact": "no_observed_match"}).json()["total"] == 0
    assert {cve_id: row["impact_status"] for cve_id, row in listed(client, host="mine", impact="all").items()} == {
        "CVE-2026-1000": "confirmed", "CVE-2026-2000": "not_assessed", "MAL-2026-1": "no_observed_match"}

    def detail(headers, cve_id):
        response = client.get(f"/v1/vulnerabilities/{cve_id}", headers=headers)
        return response.status_code, [(match["affected_versions"], [row["host_id"] for row in match["observed_installations"]])
                                      for match in response.json().get("matches", ())]

    assert detail(asker, "CVE-2026-1000") == (200, [(["3"], ["mine"])]) and detail(READ, "CVE-2026-1000") == (200, [(["2", "3"], ["mine", "other"])])
    assert detail(asker, "CVE-2026-2000") == (404, []) and detail(READ, "CVE-2026-2000") == (200, [(["8"], ["mine", "other"])])
    assert detail(asker, "MAL-2026-1") == (404, []), "담당자의 목록에 없는 번호는 상세도 없다"


def test_a_requester_sees_every_version_of_a_product_that_was_hit(client, asker, install, known, answers):
    """걸린 버전 옆에 고친 버전도 설치되어 있으면 함께 보인다. 하나만 보이면 이미 고친 것인지 알 수 없다."""
    install("mine", "Debian:12", dpkg("openssl", "3"), dpkg("openssl", "9"))
    known("CVE-2026-1000")
    answers({("Debian:12", "dpkg", "openssl", "3"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match"), ("Debian:12", "dpkg", "openssl", "9"): ({}, "no_observed_match")})
    [row] = client.get("/v1/vulnerabilities", headers=asker).json()["items"]
    [match] = client.get("/v1/vulnerabilities/CVE-2026-1000", headers=asker).json()["matches"]
    assert (row["confirmed_host_count"], row["no_observed_match_host_count"]) == (1, 1)
    assert {found["version"]: found["impact_status"] for found in match["observed_installations"]} == {"3": "confirmed", "9": "no_observed_match"}


def test_a_requester_sees_only_the_architecture_that_was_hit(client, asker, install, known, answers):
    """제품은 CPU 구조까지다. 같은 이름의 i386 이 걸리지 않았으면 목록의 수에도 상세와 CSV 에도 없다."""
    install("mine", "Debian:12", dpkg("openssl", "3"), PackageRecord("dpkg", "openssl", "9", "i386"))
    known("CVE-2026-1000")
    answers({("Debian:12", "dpkg", "openssl", "3"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match"), ("Debian:12", "dpkg", "openssl", "9"): ({}, "no_observed_match")})
    [row] = client.get("/v1/vulnerabilities", headers=asker).json()["items"]
    matches = client.get("/v1/vulnerabilities/CVE-2026-1000", headers=asker).json()["matches"]
    exported = client.get("/v1/vulnerabilities", headers=asker, params={"impact": "all", "format": "csv"}).text.splitlines()
    assert (row["confirmed_host_count"], row["no_observed_match_host_count"], [match["arch"] for match in matches], len(exported)) == (1, 0, ["amd64"], 2)


def test_an_empty_list_tells_what_could_not_be_judged(client, repo, asker, install, known, answers):
    """걸린 것이 없다는 목록만으로는 판정하지 못한 서버와 깨끗한 서버가 구분되지 않는다."""
    repo.record_vulnerability_feed("osv", "ok", AT, AT)
    install("mine", "RHEL", *(PackageRecord("rpm", name, "3", "x86_64") for name in ("bash", "curl")), PackageRecord("npm", "lodash", "4"), PackageRecord("npm", "ms", "2"))
    install("other", "Amazon", PackageRecord("rpm", "curl", "3", "x86_64"))
    answers({("npm", "npm", "lodash", "4"): ({}, "no_observed_match"), ("npm", "npm", "ms", "1"): ({}, "no_observed_match")})
    unsupported = {"impact_status": "not_assessed", "unassessed_reason": "unsupported", "source": "rpm"}
    later = {"impact_status": "not_assessed", "unassessed_reason": "not_asked", "source": "npm", "software_count": 1}

    def unjudged(headers, **params):
        page = client.get("/v1/vulnerabilities", headers=headers, params=params).json()
        assert page["total"] == 0
        return page["unjudged"]

    for headers in (READ, asker):
        assert unjudged(headers, host="mine") == [{**unsupported, "software_count": 2}, later]
        assert unjudged(headers, host="mine", product_source="npm", product_name="lodash") == []
    assert unjudged(READ, product_source="rpm", product_name="curl") == [{**unsupported, "software_count": 1}]
    assert unjudged(READ) is None, "전체는 개요가 서버와 소프트웨어 수로 알린다"
    assert unjudged(asker) == unjudged(READ, host="mine"), "담당자의 목록은 서버를 고르지 않아도 좁혀진 목록이다"


@pytest.mark.parametrize("windows, reason", [(None, "not_synced"), ("ok", "not_asked")])
def test_osv_does_not_explain_why_windows_itself_is_not_judged(client, repo, service, windows, reason):
    """Windows 자체는 NVD 자료로 판정한다. OSV 를 켜라고 안내하면 켜도 달라지는 것이 없다."""
    repo.record_vulnerability_feed("osv", "disabled", AT, None)
    if windows:
        repo.record_vulnerability_feed("nvd_cpe", windows, AT, AT)
    service.ingest(replace(make_snapshot(host_id="w1", kernel="10.0.20348.2000", packages=[PackageRecord("npm", "lodash", "4")], sources=["npm"]),
                           os=OsInfo("windows", "Windows Server 2022 Standard", "21H2")))
    unjudged = client.get("/v1/vulnerabilities", headers=READ, params={"host": "w1"}).json()["unjudged"]
    assert {row["source"]: row["unassessed_reason"] for row in unjudged} == {"npm": "feed_off", "windows_os": reason}


def test_a_requester_cannot_tell_which_products_and_versions_others_have(client, admin, asker, install, known, answers):
    install("other", "Debian:12", dpkg("openssl", "2"), dpkg("curl", "8"))
    known("CVE-2026-1000")
    answers({("Debian:12", "dpkg", "openssl", "3"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match")})
    for judged in ({"name": "curl", "status": "needs_review"},
                   {"name": "openssl", "status": "affected_confirmed", "affected_versions": ["2"], "not_affected_versions": ["1", "3"]}):
        matches = {match["name"]: match["revision"] for match in client.get("/v1/vulnerabilities/CVE-2026-1000", headers=admin).json()["matches"]}
        response = client.put("/v1/vulnerabilities/matches", headers=admin, json={"cve_id": "CVE-2026-1000", "source": "dpkg", "arch": "amd64", **judged,
            "evidence": "버전마다 직접 확인했습니다.", "expected_revision": matches.get(judged["name"])})
        assert response.status_code == 200, response.text
    [match] = client.get("/v1/vulnerabilities/CVE-2026-1000", headers=asker).json()["matches"]
    assert (match["name"], match["impact_status"], match["affected_versions"], match["not_affected_versions"]) == ("openssl", "not_affected", [], ["3"])

    def found(headers, **params):
        return client.get("/v1/vulnerabilities", headers=headers, params={"impact": "all", **params}).json()["total"]

    assert [found(headers, host="mine", q="curl") for headers in (asker, READ)] == [0, 0]
    assert (found(asker, host="mine", q="OpenSSL"), found(READ, q="curl")) == (1, 1)


def test_a_requester_still_sees_the_notice_after_someone_rewrites_the_text(client, admin, asker, known, answers):
    """사람이 고친 문구는 다른 서버의 이야기일 수 있어 담당자에게 주지 않는다. 그 자리를 비우지 않고 걸린 공지를 그대로 보인다."""
    known("CVE-2026-1000")
    answers({("Debian:12", "dpkg", "openssl", "3"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match")})

    def match(headers):
        [found] = client.get("/v1/vulnerabilities/CVE-2026-1000", headers=headers).json()["matches"]
        return found

    before = match(asker)
    response = client.put("/v1/vulnerabilities/matches", headers=admin, json={
        "cve_id": "CVE-2026-1000", "source": "dpkg", "name": "openssl", "arch": "amd64", "status": "affected_confirmed", "affected_versions": ["3"],
        "evidence": "other 서버의 담당자와 확인했습니다.", "expected_revision": before["revision"]})
    assert response.status_code == 200, response.text
    assert match(READ)["evidence"] == "other 서버의 담당자와 확인했습니다."
    assert "DSA-1" in before["evidence"] and match(asker) == before


def test_a_server_is_judged_the_same_whoever_looks(client, asker, install, known, answers):
    """아직 묻지 않은 새 버전에는 다른 서버의 버전에 걸린 것이 '재판정 대기'로 붙는다. 담당자에게만 빼면 할 일이 없는 서버로 보인다."""
    install("other", "Debian:12", dpkg("openssl", "2"))
    known("CVE-2026-1000")
    answers({("Debian:12", "dpkg", "openssl", "2"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match")})
    for headers in (asker, READ):
        [row] = client.get("/v1/vulnerabilities", headers=headers, params={"host": "mine"}).json()["items"]
        assert (row["cve_id"], row["impact_status"], row["pending_host_count"]) == ("CVE-2026-1000", "pending", 1)
    assert client.get("/v1/vulnerabilities", headers=asker).json()["items"] == [row], "다른 서버의 판정과 수는 섞이지 않는다"


def test_a_requester_is_not_given_the_totals_of_the_feeds(client, repo, asker, known, answers):
    """모든 서버에서 찾은 수와, 다른 서버의 배포판이 적힌 오류다."""
    refused = "OSV 가 다음 항목의 조회를 거절해 판정하지 못했습니다: Debian:99."
    known("CVE-2026-1000")
    answers({("Debian:12", "dpkg", "openssl", "3"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match")})
    repo.record_vulnerability_feed("osv", "partial", AT, AT, error=refused, records=314)
    for path, key in (("/v1/vulnerabilities?host=mine", "feeds"), ("/v1/vulnerabilities/CVE-2026-1000", "feed_status"), ("/v1/vulnerability-feeds", "feeds")):
        for headers, expected in ((asker, (None, "")), (READ, (314, refused))):
            [feed] = client.get(path, headers=headers).json()[key]
            assert (feed["source"], feed["state"], feed["last_success_at"], feed["records"], feed["last_error"]) == ("osv", "partial", AT, *expected)


@contextmanager
def watched(repo):
    """그동안 실행한 SQL."""
    statements = []
    listen = lambda *event_args: statements.append(event_args[2])  # noqa: E731
    event.listen(repo._engine, "before_cursor_execute", listen)
    try:
        yield statements
    finally:
        event.remove(repo._engine, "before_cursor_execute", listen)


def peak_memory(read):
    """read 의 답과, 그동안 쓴 파이썬 메모리의 최대치."""
    tracemalloc.start()
    try:
        return read(), tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def test_the_overview_scans_the_installations_once(repo, install, known, answers):
    """설치는 서버 수천 대면 수백만 행이다. 숫자마다 다시 훑으면 첫 화면이 그만큼 늦게 열린다."""
    install("h1", "Debian:12", dpkg("openssl", "1"), dpkg("curl", "1"))
    install("h2", "Debian:12", dpkg("openssl", "2"))
    known("CVE-2026-1000")
    answers({("Debian:12", "dpkg", "openssl", "1"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match")})
    for seen in (repo, repo.visible_to({"h1", "h2"})):
        with watched(repo) as statements:
            found = seen.vulnerability_overview()
        assert (found["confirmed_cve_count"], found["pending_host_count"], found["unassessed_software_count"]) == (1, 1, 1)
        assert sum("installed_packages" in statement for statement in statements) == 1


@pytest.mark.parametrize("read", (lambda seen, **asked: seen.list_vulnerabilities(**asked)[1], lambda seen, **asked: list(seen.iter_vulnerability_installations(**asked))),
                         ids=("list", "file"))
def test_a_search_in_some_servers_scans_their_installations_once(repo, install, known, answers, read):
    """검색어를 그 서버들에 설치된 이름에서 찾는다. 목록과 따로 읽으면 서버를 많이 맡은 담당자의 검색이 두 배로 걸린다."""
    install("h1", "Debian:12", dpkg("openssl", "1"), dpkg("curl", "1"))
    install("h2", "Debian:12", dpkg("openssl", "1"))
    known("CVE-2026-1000", "CVE-2026-1001")
    answers({("Debian:12", "dpkg", "openssl", "1"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match"),
             ("Debian:12", "dpkg", "curl", "1"): ({"CVE-2026-1001": "confirmed"}, "no_observed_match")})
    for seen, asked in ((repo.visible_to({"h1"}), {}), (repo, {"host_id": "h1"})):
        with watched(repo) as statements:
            assert [row["cve_id"] for row in read(seen, q="SSL", **asked)] == ["CVE-2026-1000"]
        assert sum("installed_packages" in statement for statement in statements) == 1


def test_what_was_not_judged_is_counted_from_the_scan_of_the_list(client, repo, asker, install, known, answers):
    """목록에 함께 보이는 '판정하지 못한 소프트웨어'도 같은 설치를 센다. 따로 읽으면 서버 천 대를 맡은 담당자의 목록이 1.5초 더 걸린다."""
    install("mine", "Debian:12", dpkg("openssl", "3"), dpkg("curl", "7"))
    known("CVE-2026-1000")
    answers({("Debian:12", "dpkg", "openssl", "3"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match")})
    with watched(repo) as statements:
        found = client.get("/v1/vulnerabilities", headers=asker).json()
    assert ([row["cve_id"] for row in found["items"]], [row["software_count"] for row in found["unjudged"]]) == (["CVE-2026-1000"], [1])
    assert sum("installed_packages" in statement for statement in statements) == 1


def test_the_list_and_what_was_not_judged_do_not_fill_memory_together(client, repo, asker, install, known, answers):
    """목록이 구한 판정을 모두 쥔 채로 세면 둘이 쓰는 메모리가 겹친다. 서버를 많이 맡은 담당자의 요청 하나가 33MB 대신 53MB 를 쓴다."""
    names, numbers = [f"app-{n}" for n in range(1000)], [f"CVE-2026-{1000 + n}" for n in range(1000)]
    install("mine", "Debian:12", *(dpkg(name, "1") for name in names))
    known(*numbers)
    answers({("Debian:12", "dpkg", name, "1"): ({cve_id: "confirmed"}, "no_observed_match") for name, cve_id in zip(names, numbers)})
    mine = repo.visible_to({"mine"})
    reads = lambda: mine.list_vulnerabilities(impact_status="affected"), mine.unjudged_software, lambda: client.get("/v1/vulnerabilities", headers=asker).json()
    for read in reads:
        read()  # 처음 부를 때만 드는 것은 재지 않는다
    (_, listed), (_, counted), (found, asked) = map(peak_memory, reads)
    assert (found["total"], found["unjudged"]) == (1000, [])
    assert asked < 1.3 * max(listed, counted), f"목록 {listed:,}, 세기 {counted:,}, 요청 {asked:,}바이트"


def test_a_judgement_is_used_again_only_while_nothing_can_change(repo, install):
    """한 시점을 읽는 동안에만, 그것도 같은 범위에서만 다시 쓴다. 그 밖에서 다시 쓰면 방금 수집한 것이나 다른 담당자의 서버가 빠지거나 섞인다."""
    openssl = {"product_source": "dpkg", "product_name": "openssl", "product_arch": "amd64"}

    def unjudged():
        """차례로 전체, 서버 하나, 담당자 둘, 제품 하나, 그 제품의 버전 하나에서 판정하지 못한 소프트웨어의 수."""
        looked = ((repo, {}), (repo, {"host_id": "h1"}), (repo.visible_to({"h1"}), {}), (repo.visible_to({"h2"}), {}),
                  (repo, openssl), (repo, {**openssl, "product_version": "1"}))
        return [sum(row["software_count"] for row in seen.unjudged_software(**asked)) for seen, asked in looked]

    def in_a_snapshot():
        with repo.snapshot():
            assert (found := unjudged()) == unjudged()
            return found

    install("h1", "Debian:12", dpkg("openssl", "1"))
    install("h2", "Debian:12", dpkg("openssl", "2"), dpkg("zlib", "1"))
    assert unjudged() == in_a_snapshot() == [3, 1, 1, 2, 2, 1]
    with repo.transaction():
        assert unjudged() == in_a_snapshot() == [3, 1, 1, 2, 2, 1]
        install("h1", "Debian:12", dpkg("openssl", "1"), dpkg("nginx", "1"))
        assert unjudged() == in_a_snapshot() == [4, 2, 2, 2, 2, 1]
    with pytest.raises(ZeroDivisionError), repo.snapshot():
        assert unjudged() and 1 / 0
    install("h2", "Debian:12", dpkg("openssl", "2"))
    assert unjudged() == in_a_snapshot() == [3, 2, 2, 1, 2, 1]


def test_requests_at_the_same_time_judge_for_themselves(file_repo, clock, monkeypatch):
    """모든 요청이 저장소 하나를 함께 쓴다. 겹친 요청의 판정을 받으면 그 요청이 읽기 시작한 때의 답이 나오고, 그 요청이 먼저 끝나면 닫힌 연결로 읽다가 실패한다."""
    IngestService(file_repo, clock).ingest(make_snapshot(packages=[dpkg("openssl", "1")]))
    judged, servers, together = [], Impacts._servers, threading.Barrier(2, timeout=30)
    monkeypatch.setattr(Impacts, "_servers", lambda self, names=None: judged.append(self) or servers(self, names))

    def read(turn):
        """둘 다 읽기 시작한 뒤에 차례로 판정한다."""
        with file_repo.snapshot():
            together.wait()
            for now in range(2):
                if now == turn:
                    found = file_repo.unjudged_software()
                together.wait()
        return found

    with ThreadPoolExecutor(2) as pool:
        first, second = pool.map(read, range(2))
    assert first == second != [] and len(judged) == 2


def test_screens_do_not_query_once_per_row(client, admin, repo, install, known, answers):
    def queries(path, headers=READ):
        with watched(repo) as statements:
            response = client.get(path, headers=headers)
        assert response.status_code == 200, response.text
        return len(statements)

    def grow(size):
        """서버·제품·취약점·신청이 size 개씩 있는 자료를 만들고 화면마다 쿼리 수를 센다."""
        cves = [f"CVE-2026-{1000 + n}" for n in range(size)]
        known(*cves)
        for n in range(size):
            install(f"{size}-{n}", "Debian:12", *(dpkg(f"app-{m}", "1") for m in range(size)))
        answers({("Debian:12", "dpkg", f"app-{n}", "1"): (dict.fromkeys(cves[n:], "confirmed"), "no_observed_match") for n in range(size)})
        for n in range(size):
            created = client.post("/v1/software-request-batches", headers=admin, json={"host_id": f"{size}-{n}", "purpose": "업무에 필요합니다.",
                "items": [{"source": "dpkg", "name": f"app-{m}", "arch": "amd64", "version": "1"} for m in range(size)]})
            assert created.status_code == 201, created.text
        return [queries(*call) for call in (("/v1/vulnerabilities",), ("/v1/vulnerabilities?sort=confirmed",), ("/v1/vulnerabilities/CVE-2026-1001",), ("/v1/overview",),
            (f"/v1/hosts/{size}-0/software-summary",), ("/v1/software-requests", admin), ("/v1/software-request-batches", admin))]

    assert grow(2) == grow(9)


@pytest.fixture
def kernel(install, known, answers):
    """같은 소스에서 나온 하위 패키지 여럿에 같은 취약점이 걸린 서버. 버전 1 의 답만 받았다."""
    def run(binaries, cves, version="1"):
        names, numbers = [f"linux-part-{n}" for n in range(binaries)], [f"CVE-2026-{1000 + n}" for n in range(cves)]
        known(*numbers)
        install("h1", "Debian:12", *(dpkg(name, version) for name in names))
        answers({("Debian:12", "dpkg", name, "1"): (dict.fromkeys(numbers, "confirmed"), "no_observed_match") for name in names})
    return run


@pytest.mark.parametrize("version, status", [("1", "confirmed"), ("2", "pending")])
def test_packages_with_the_same_answer_share_one_list(repo, kernel, version, status):
    """커널 하나에 취약점이 1만 건 넘게 걸리고 하위 패키지 수십 개가 그 답을 함께 쓴다. 패키지마다 목록을 만들면 서버 한 대의 화면이 수백 MB 를 쓴다."""
    kernel(200, 2000, version)
    rows, peak = peak_memory(lambda: repo.host_software_summary("h1", AT))
    assert [(row["impact_status"], row["impact_cve_count"]) for row in rows] == [(status, 2000)] * 200
    assert peak < 5_000_000, f"{peak:,}바이트"


def test_a_search_reads_an_answer_once_however_many_packages_share_it(client, repo, kernel, steps_taken):
    def work(binaries):
        kernel(binaries, 300)
        assert client.get("/v1/vulnerabilities?q=linux-part", headers=READ).json()["total"] == 300
        return steps_taken(lambda: client.get("/v1/vulnerabilities?q=linux-part", headers=READ))

    few, many = work(5), work(100)
    assert many < 2 * few, (few, many)


def test_a_vulnerability_found_in_several_products_is_listed_once(repo, install, known, answers):
    """검색에 맞은 제품은 조인으로 견준다. 제품마다 한 줄이면 취약점 하나가 여러 줄로 실리고 전체 수가 부푼다."""
    known("CVE-2026-1000", "CVE-2026-2000")
    install("h1", "Debian:12", *(dpkg(name, "1") for name in ("libssl3", "openssl", "ssl-cert")))
    answers({("Debian:12", "dpkg", "libssl3", "1"): ({"CVE-2026-1000": "confirmed"}, "no_observed_match"),
             ("Debian:12", "dpkg", "openssl", "1"): ({"CVE-2026-1000": "confirmed", "CVE-2026-2000": "confirmed"}, "no_observed_match")})
    judge(repo, ["CVE-2026-1000"], "dpkg", "ssl-cert", "amd64", "1")
    for looked in (repo.list_vulnerabilities(q="ssl"), repo.list_vulnerabilities(q="ssl", host_id="h1"), repo.visible_to({"h1"}).list_vulnerabilities(q="ssl")):
        assert (looked[0], [row["cve_id"] for row in looked[1]]) == (2, ["CVE-2026-1000", "CVE-2026-2000"])


def test_a_search_does_not_read_the_packages_again_for_every_vulnerability(repo, known, answers, rows_handled):
    """PostgreSQL 은 짧은 검색어가 제품의 다섯에 하나와 맞는다고 어림한다. 그래서 취약점마다 같은 답을 쓰는 제품을 훑으면 금방 하나를 찾는다고 보는데,
    맞는 이름이 없으면 끝까지 훑는다. 하위 패키지를 10만 개 보낸 서버가 있으면 검색 하나에 몇 분이 걸린다."""
    parts, numbers = 5000, [f"CVE-2026-{1000 + n}" for n in range(30)]
    others = {f"lib{n}": [f"CVE-2025-{1000 + 10 * n + m}" for m in range(10)] for n in range(30)}
    known(*numbers, *(number for found in others.values() for number in found))
    answers({("Debian:12", "dpkg", f"linux-part-{n}", "1"): (dict.fromkeys(numbers, "confirmed"), "no_observed_match") for n in range(parts)}
            | {("Debian:12", "dpkg", name, "1"): (dict.fromkeys(found, "confirmed"), "no_observed_match") for name, found in others.items()})
    assert repo.list_vulnerabilities(q="zz") == (0, [])
    assert parts < rows_handled(lambda: repo.list_vulnerabilities(q="zz")) < 10 * parts


@pytest.mark.parametrize("limit", (1, 200))
@pytest.mark.parametrize("asked", ({}, {"q": "li"}, {"impact_status": "not_assessed"}, {"q": "li", "sort": "confirmed"}, {"kev_only": True, "impact_status": "confirmed"}),
                         ids=("all", "search", "filter", "sorted_search", "kev"))
def test_a_list_does_not_go_through_what_it_found_again_for_every_vulnerability(repo, install, known, answers, rows_handled, asked, limit):
    """짧은 말은 제품의 절반과도 맞는다. 찾은 것을 취약점마다 처음부터 훑으면, 취약점이 45만 건일 때 화면에 두 글자를 적거나 필터를 고르는 것만으로
    답을 받지 못한다. 쪽이 작으면 PostgreSQL 은 앞의 몇 줄만 빨리 찾으려고 그 순서를 고르기 쉽다."""
    numbers = [f"CVE-2026-{10000 + n}" for n in range(3000)]
    known(*numbers, *(f"CVE-2025-{10000 + n}" for n in range(3000)))
    repo.replace_cisa_kev([kev_row(number) for number in numbers[::10]], "1", AT)
    install("d1", "Debian:12", *(dpkg(f"libbig{n}", "1") for n in range(3)))
    answers({("Debian:12", "dpkg", f"libbig{n}", "1"): (dict.fromkeys(numbers, "confirmed"), "no_observed_match") for n in range(3)})
    assert len(numbers) < rows_handled(lambda: repo.list_vulnerabilities(**asked, limit=limit)) < 100 * len(numbers)


def apply(client, headers, hosts, products):
    """서버마다 제품(이름, 아키텍처)을 모두 신청한다."""
    created = client.post("/v1/software-request-batches/bulk", headers=headers, json={"purpose": "업무에 필요합니다.", "items": [
        {"host_id": host, "source": "dpkg", "name": name, "arch": arch, "version": "1"} for host in hosts for name, arch in products]})
    assert created.status_code == 201, created.text


@pytest.fixture
def requested(client, admin, install):
    """모든 서버에 설치된 제품들을 서버마다 신청한다. 제품마다 아키텍처가 다르다. 신청하지 않는 패키지도 others 개씩 있다."""
    def run(hosts, products, others=0):
        for host in hosts:
            install(host, "Debian:12", *(dpkg(f"app-{n}", "1", arch=f"arch{n}") for n in range(products)), *(dpkg(f"lib-{n}", "1") for n in range(others)))
        apply(client, admin, hosts, [(f"app-{n}", f"arch{n}") for n in range(products)])
    return run


def test_a_request_is_judged_without_reading_the_other_servers_that_have_the_product(repo, requested, rows_handled):
    """PostgreSQL 은 source·이름·아키텍처가 서로 관계없다고 보고, 제품이 설치된 서버를 실제보다 훨씬 적게 어림한다. 그래서 신청마다 그 제품을 가진 서버를
    모두 훑는 순서를 골랐다. 신청이 8만 건이면 보안 영향으로 거르거나 정렬하는 데 몇 초씩 걸린다."""
    requested([f"h{n}" for n in range(60)], 10, others=30)
    assert rows_handled(lambda: repo.list_software_requests(sort="security"), cpu_tuple_cost="0.01", enable_hashjoin="off", enable_mergejoin="off") < 30 * 600


_ALL_BATCHES = dict.fromkeys(("requester_id", "status", "host_id", "overdue_before", "assignee_id", "sort")) | {"scope": "all", "direction": "desc", "offset": 0, "limit": 50}


@pytest.mark.parametrize("q", ("z", "app-1"))
def test_the_judged_requests_are_not_gone_through_again_for_every_batch(repo, requested, rows_handled, q):
    """묶음마다 보안 영향이 맞는 신청이 들었는지 하위 질의로 찾으면 그때마다 판정한 신청을 처음부터 훑는다. 신청 4만 건에 1분 반이 걸렸다."""
    requested([f"h{n}" for n in range(250)], 20)
    assert rows_handled(lambda: repo.list_software_request_batches(**_ALL_BATCHES, security_impact="not_assessed", q=q)) < 50 * 5000


@pytest.mark.parametrize("asked", ({}, {"q": "z"}, {"scope": "pending"}, {"status": "submitted"}), ids=str)
def test_filtering_batches_by_impact_grows_with_the_requests(repo, requested, steps_taken, asked):
    """SQLite 도 묶음마다 하위 질의로 찾으면 판정한 신청을 모두 찾아본다. 신청 4만 5천 건에 10초, 검색까지 하면 28초가 걸렸다.
    상태도 함께 고르면 그 상태의 신청과 모든 묶음을 하나씩 맞춰 봐 6초가 걸렸다."""
    def work(hosts):
        requested([f"{hosts}-{n}" for n in range(hosts)], 10)
        return steps_taken(lambda: repo.list_software_request_batches(**{**_ALL_BATCHES, "security_impact": "not_assessed", "q": "", **asked}))

    few, many = work(25), work(75)  # 신청이 네 배가 된다
    assert many < 6 * few, (few, many)


@pytest.mark.parametrize("read, users", ((lambda repo: repo.list_software_requests(security_impact="not_assessed", q="app"), 50),
                                         (lambda repo: repo.list_software_request_batches(**_ALL_BATCHES, security_impact="not_assessed", q="app"), 30)),
                         ids=("requests", "batches"))
def test_the_requests_are_not_gone_through_again_for_every_user(repo, requested, rows_handled, read, users):
    """사용자는 좀처럼 바뀌지 않아 PostgreSQL 이 통계를 다시 내지 않는다. 한 명일 때 낸 통계로는 사용자마다 신청을 처음부터 훑는 순서가 싸 보인다.
    그 뒤에 45명이 늘면 신청 8만 건에서 검색 하나가 40초 걸렸다. 표가 한 쪽(8kB)에 담길 만큼만 늘 때와 넘칠 때는 어림하는 사람 수가 다르다."""
    def hire():
        for n in range(users):
            repo.create_user({**repo.get_user("impact-admin", by_name=True), "id": f"later-{n}", "username": f"later-{n}"})

    requested([f"h{n}" for n in range(200)], 20)
    assert rows_handled(lambda: read(repo), later=hire) < 50 * 4000


@pytest.mark.parametrize("asked", ({"scope": "pending"}, {"status": "approved"}, {"security_impact": "not_assessed"}, {"q": "lib"}, {}), ids=str)
def test_the_requests_are_not_counted_again_for_every_batch_of_a_new_requester(repo, client, requested, rows_handled, asked):
    """통계를 낸 뒤 처음 신청한 사람의 묶음은 PostgreSQL 이 하나뿐이라고 어림한다. 모든 신청을 묶음마다 센 결과를 그 사람의 묶음에 이으면,
    묶음마다 센 결과를 다시 훑고 그 결과가 메모리에 담기지 않으면 처음부터 다시 세는 순서를 고른다. 묶음 4만 개에 새로 신청한 300개를 보는 데 17초가 걸렸다."""
    newcomer, headers, hosts = create_user(client, "newcomer", "admin"), session(client, "newcomer"), [f"h{n}" for n in range(200)]
    requested(hosts, 20, others=1)
    asked = {**_ALL_BATCHES, "security_impact": None, "q": "", "requester_id": newcomer["id"], **asked}
    assert rows_handled(lambda: repo.list_software_request_batches(**asked), later=lambda: apply(client, headers, hosts, [("lib-0", "amd64")]),
                        cpu_tuple_cost="0.01") < 20 * 4000


@pytest.mark.parametrize("listed", ("requests", "batches"))
def test_the_judged_requests_are_not_gone_through_again_for_every_request_of_a_new_requester(repo, client, requested, rows_handled, listed):
    """판정한 신청을 이은 뒤에 신청자나 보안 영향의 조건을 걸어도 같은 일이 난다. 새 담당자가 한꺼번에 신청한 7,500건을 보안 영향으로 거르는 데 10초가 걸렸다."""
    newcomer, headers, hosts = create_user(client, "newcomer", "admin"), session(client, "newcomer"), [f"h{n}" for n in range(200)]
    requested(hosts, 1, others=10)
    asked = {"requester_id": newcomer["id"], "security_impact": "not_assessed"}
    read = {"requests": lambda: repo.list_software_requests(**asked), "batches": lambda: repo.list_software_request_batches(**{**_ALL_BATCHES, "q": "", **asked})}[listed]
    assert rows_handled(read, later=lambda: apply(client, headers, hosts, [(f"lib-{n}", "amd64") for n in range(10)]), cpu_tuple_cost="0.01") < 10 * 6000


def test_the_requests_of_a_new_server_are_not_gone_through_for_every_package(repo, requested, rows_handled):
    """통계를 낸 뒤 등록된 서버의 패키지도 PostgreSQL 은 하나뿐이라고 어림한다. 신청을 SQL 로 이으면 패키지마다 그 서버의 신청을 처음부터 훑는다.
    패키지 2만 5천 개를 보낸 새 서버에 신청이 6천 건 있으면 소프트웨어 탭이 1분을 넘겼다."""
    requested([f"h{n}" for n in range(100)], 5)
    assert rows_handled(lambda: repo.host_software_summary("new", AT, include_request_state=True), later=lambda: requested(["new"], 100, others=1000),
                        cpu_tuple_cost="0.01") < 10 * 1100


def test_the_batches_of_others_are_not_gone_through_to_show_mine(repo, client, requested, steps_taken):
    """보안 영향으로 거른 내 묶음을 보는 데 드는 일은 다른 사람의 신청이 쌓여도 늘지 않는다."""
    me, headers = create_user(client, "requester", "admin"), session(client, "requester")
    requested(["mine"], 1, others=1)
    apply(client, headers, ["mine"], [("lib-0", "amd64")])

    def work():
        return steps_taken(lambda: repo.list_software_request_batches(**{**_ALL_BATCHES, "security_impact": "not_assessed", "q": "", "requester_id": me["id"]}))

    alone = work()
    requested([f"h{n}" for n in range(60)], 5)
    assert work() < 5 * alone


@pytest.mark.parametrize("path", ("software-requests?security_impact=not_assessed", "software-requests?sort=security",
                                  "software-request-batches?security_impact=not_assessed"))
def test_only_the_requests_that_can_be_shown_are_judged(client, asker, requested, path):
    """담당자는 자기 신청만 본다. 보안 영향으로 거른다고 다른 사람의 신청까지 모두 판정하면, 신청이 쌓일수록 담당자의 화면이 늦어진다."""
    asked = client.post("/v1/software-request-batches", headers=asker, json={
        "host_id": "mine", "purpose": "업무에 필요합니다.", "items": [{"source": "dpkg", "name": "openssl", "arch": "amd64", "version": "3"}]})
    assert asked.status_code == 201, asked.text

    def judged():
        """판정하느라 읽은 신청의 수."""
        read = []
        original = Impacts.requests
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(Impacts, "requests", lambda self, *args: read.append(found := original(self, *args)) or found)
            assert client.get(f"/v1/{path}", headers=asker).json()["total"] == 1
        return sum(map(len, read))

    alone = judged()
    requested([f"h{n}" for n in range(5)], 10)
    assert judged() == alone


@pytest.mark.parametrize("judged", (False, True), ids=("feed", "person"))
@pytest.mark.parametrize("read", (
    lambda repo: repo.list_vulnerabilities(limit=5),
    lambda repo: repo.vulnerability_overview(),
    lambda repo: pytest.raises(TooManyRowsError, next, repo.iter_vulnerability_installations(impact_status="confirmed", limit=10)),
    lambda repo: list(repo.iter_vulnerability_installations(impact_status="needs_review", limit=300)),
), ids=("list", "overview", "refused_file", "short_file"))
def test_packages_judged_alike_are_read_together(repo, install, known, answers, monkeypatch, read, judged):
    """커널의 취약점은 고친 버전이 저마다 달라 걸린 답의 모양이 수천 가지다. 그때마다 하위 패키지를 모두 훑으면, 서버 한 대가 하위 패키지를
    지어내 보내는 것만으로 모두가 보는 목록과 개요와 CSV 가 수십 초씩 걸린다. 사람이 판정한 취약점도 같다."""
    monkeypatch.setattr(sql_vulnerability, "_CHUNK", 10)  # CSV 는 취약점을 나눠 읽는다
    versions = [f"{n}" for n in range(20)]

    def work(packages, cves):
        """읽는 동안 부른 함수의 수. 버전마다 걸린 취약점이 다르고 하위 패키지는 모두 같은 답을 쓴다. 다른 서버의 other 는 취약점마다 확인할 것이 있다."""
        numbers, names = [f"CVE-2026-{1000 + n}" for n in range(cves)], [f"linux-part-{n}" for n in range(packages)]
        known(*numbers)
        install("h1", "Debian:12", *(dpkg(name, version) for name in names for version in versions))
        install("h2", "Debian:12", dpkg("other", "1"))
        answers({("Debian:12", "dpkg", name, version): ({cve_id: "confirmed" for n, cve_id in enumerate(numbers, 1) if n >> at & 1}, "no_observed_match")
                 for name in names for at, version in enumerate(versions)}
                | {("Debian:12", "dpkg", "other", "1"): (dict.fromkeys(numbers, "needs_review"), "no_observed_match")})
        if judged:
            judge(repo, numbers, "dpkg", "other", "amd64", "0")
        return calls_in(lambda: read(repo))

    added = {cves: work(24, cves) - work(4, cves) for cves in (30, 300)}
    assert added[300] < 2 * added[30], added


def test_vulnerabilities_found_in_the_same_versions_are_counted_once(repo, install, known, answers):
    """커널의 취약점 수천 건은 걸린 버전이 같다. 하나씩 세면, 가진 버전의 조합이 저마다 달라 합칠 수 없는 제품이 많을 때 목록이 수십 초 걸린다."""
    def work(packages, cves):
        numbers, names = [f"CVE-2026-{1000 + n}" for n in range(cves)], [f"linux-part-{n}" for n in range(packages)]
        own = {name: f"CVE-2026-{9000 + n}" for n, name in enumerate(names)}
        known(*numbers, *own.values())
        install("h1", "Debian:12", *(dpkg(name, version) for n, name in enumerate(names, 1) for version in ("0", f"{n}")))
        answers({("Debian:12", "dpkg", name, "0"): (dict.fromkeys(numbers, "confirmed"), "no_observed_match") for name in names}
                | {("Debian:12", "dpkg", name, f"{n}"): ({own[name]: "confirmed"}, "no_observed_match") for n, name in enumerate(names, 1)})
        return calls_in(lambda: repo.list_vulnerabilities(limit=5))

    added = {cves: work(24, cves) - work(4, cves) for cves in (30, 300)}
    assert added[300] < 2 * added[30], added


def calls_in(run):
    """실행하는 동안 부른 함수의 수. 걸린 시간은 기계마다 다르다."""
    calls = []
    sys.setprofile(lambda *_: calls.append(1))
    try:
        run()
    finally:
        sys.setprofile(None)
    return len(calls)


def judge(repo, cve_ids, source, name, arch, version):
    """사람이 제품의 그 버전을 영향 없음으로 판정해 둔다."""
    with repo.transaction(), repo._conn(write=True) as conn:
        for cve_id in cve_ids:
            key = {"cve_id": cve_id, "source": source, "name": name, "arch": arch}
            conn.execute(delete(S.vulnerability_product_matches).where(S.vulnerability_product_matches.c.cve_id == cve_id))
            conn.execute(insert(S.vulnerability_product_matches).values(**key, status="not_affected", evidence="x", conditions="", match_source="manual", updated_at=AT, revision=1))
            conn.execute(delete(S.vulnerability_match_versions).where(S.vulnerability_match_versions.c.cve_id == cve_id))
            conn.execute(insert(S.vulnerability_match_versions).values(**key, version=version, status="not_affected"))


def test_the_work_grows_no_faster_than_the_installations(client, admin, repo, install, known, answers, steps_taken):
    """조인하는 행마다 다른 표를 처음부터 훑으면 설치가 네 배일 때 일은 열여섯 배가 된다."""
    with repo._engine.connect() as conn:  # SQLite 가 그때그때 만드는 색인에 기대지 않는다. 3.40(Debian 12)은 검색에서 만들지 않아 끝나지 않았다
        conn.exec_driver_sql("PRAGMA automatic_index = off")

    def work(path, headers=READ):
        assert client.get(path, headers=headers).status_code == 200
        return steps_taken(lambda: client.get(path, headers=headers))

    def grow(size):
        known(*(f"CVE-2026-{1000 + n}" for n in range(size)))
        for n in range(3):
            install(f"{size}-{n}", "Debian:12", *(dpkg(f"app-{size}-{m}", "1") for m in range(size)))
        answers({("Debian:12", "dpkg", f"app-{size}-{n}", "1"): ({f"CVE-2026-{1000 + n}": "confirmed"}, "no_observed_match") for n in range(size)})
        created = client.post("/v1/software-request-batches", headers=admin, json={"host_id": f"{size}-0", "purpose": "업무에 필요합니다.",
            "items": [{"source": "dpkg", "name": f"app-{size}-{m}", "arch": "amd64", "version": "1"} for m in range(size // 2)]})
        assert created.status_code == 201, created.text
        return [work(*call) for call in (("/v1/vulnerabilities?page_size=200",), ("/v1/vulnerabilities?sort=confirmed",), ("/v1/vulnerabilities?impact=all",),
            ("/v1/vulnerabilities?q=app",), ("/v1/vulnerabilities?q=app&impact=confirmed",), (f"/v1/vulnerabilities?q=app&host={size}-0",),
            (f"/v1/vulnerabilities?host={size}-0",), ("/v1/overview",), (f"/v1/hosts/{size}-0/software-summary",),
            ("/v1/software-requests?sort=security", admin), ("/v1/software-request-batches?security_impact=confirmed", admin))]

    small, large = grow(50), grow(200)
    assert all(after < 6 * before for before, after in zip(small, large)), list(zip(small, large))
