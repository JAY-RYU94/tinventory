"""호스트가 아주 많을 때: 쿼리 하나에 묶을 수 있는 변수 수(SQLite 32,766, PostgreSQL 65,535)를 넘지 않는다."""
import re
import sqlite3

import pytest
from fastapi import routing
from fastapi.testclient import TestClient
from sqlalchemy import literal, select

from swinventory.common.models import PackageRecord
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo import schema as S
from swinventory.server.repo.sql_query import one_of
from swinventory.server.timeutil import normalize_ts
from tests.server.access import STATIC, api_routes, bearer, create_user, session
from tests.server.conftest import T0, TEST_DB_URL, dpkg, iface, make_snapshot, port
from tests.server.test_permissions import _SAMPLE

FLEET, LIMIT = 420, 400  # 한도를 낮춰 적은 호스트로도 같은 오류를 낸다
postgres = (TEST_DB_URL or "").startswith("postgresql")


@pytest.fixture
def client(repo, clock, service):
    for n in range(FLEET):
        address = f"{n // 250}.{n % 250 + 1}"
        service.ingest(make_snapshot(host_id=f"h{n}", hostname=f"web{n:03}", packages=[dpkg("bash", "5.2")],
                                     interfaces=[iface(addresses=(f"10.0.{address}/16",))], ports=[port("tcp", 22), port("tcp", 8125, f"127.0.{address}")]))
    clock.advance(hours=1)
    service.ingest(make_snapshot(host_id="h1", hostname="web001", at=clock(), packages=[dpkg("bash", "5.3")]))
    if not postgres:
        connection = repo._engine.raw_connection().driver_connection
        connection.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, LIMIT)
    settings = ApiSettings(**{f"{role}_tokens": (token,) for role, token in STATIC.items()})
    return TestClient(create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": "k" * 40}), raise_server_exceptions=False)


@pytest.fixture
def everything(client):
    """모든 호스트를 맡은 요청자."""
    create_user(client, "admin-a", "admin")
    user = create_user(client, "requester", "request")
    given = client.put(f"/v1/software-request-scopes/{user['id']}", headers=session(client, "admin-a"), json={"host_ids": [f"h{n}" for n in range(FLEET)]})
    assert given.status_code == 200, given.text
    return session(client, "requester")


def test_every_list_works_for_a_large_fleet(client, everything):
    paths = [re.sub(r"\{([^}]+)\}", lambda name: _SAMPLE[name[1]], path) for method, path in api_routes(client.app) if method == "GET"]
    failed = [(path, response.status_code) for path in paths for headers in (bearer(STATIC["admin"]), everything)
              if (response := client.get(path, headers=headers)).status_code >= 500]
    assert paths and not failed
    for headers in (bearer(STATIC["read"]), everything):
        assert len(client.get("/v1/hosts", headers=headers).json()) == FLEET
        assert [e["host_id"] for e in client.get("/v1/events", headers=headers).json()] == ["h1"]


def test_a_long_list_does_not_stop_other_requests(client, monkeypatch):
    """라우트가 목록을 그대로 돌려주면 FastAPI 가 이벤트 루프에서 값마다 훑는다. 서버 7만 대의 목록이면 그 몇 초 동안 다른 요청이 모두 멈춘다."""
    walked, encoder = [], routing.jsonable_encoder
    monkeypatch.setattr(routing, "jsonable_encoder", lambda content, **options: walked.append(content) or encoder(content, **options))
    sizes = {path: len(client.get(path, headers=bearer(STATIC["read"])).content) for path in (
        "/v1/hosts", "/v1/kernels/hosts", "/v1/network/ips", "/v1/network/listening", "/v1/containers", "/v1/software/bash", "/v1/events", "/v1/assets")}
    assert walked == [] and sizes["/v1/hosts"] > 100_000


def test_one_page_does_not_read_everything_about_every_host(client, repo, monkeypatch):
    """어느 자산의 서버인지 알려면 모든 서버를 봐야 하지만 이름과 IP 면 된다."""
    policy = client.put("/v1/settings/kernel-policy", headers=bearer(STATIC["admin"]), json={"rules": [{"os": "*", "min_kernel": "5.15"}]})
    assert policy.status_code == 200, policy.text
    monkeypatch.setattr(repo, "list_hosts", lambda *args: pytest.fail("모든 서버의 모든 값을 읽는다"))
    for path in ("/v1/hosts/h1", "/v1/events", "/v1/overview"):
        assert client.get(path, headers=bearer(STATIC["read"])).status_code == 200, path


def test_a_question_about_some_ports_does_not_read_every_port(client, repo, monkeypatch):
    """포트는 서버마다 수십 개라 가장 큰 표다. 모두 읽으면 서버 7만 대에서 개요 하나에 20초가 든다."""
    read, list_ports = [], repo.list_ports
    monkeypatch.setattr(repo, "list_ports", lambda *args, **options: read.append(rows := list_ports(*args, **options)) or rows)
    for path in ("/v1/overview", "/v1/network/ports", "/v1/network/port-hosts", "/v1/network/port-hosts?q=ssh", "/v1/network/listening?port=80", "/v1/network/listening?notable=true", "/v1/network/listening?host=h1"):
        assert client.get(path, headers=bearer(STATIC["read"])).status_code == 200, path
    assert [(r["host_id"], r["port"]) for rows in read for r in rows] == [("h1", 22), ("h1", 8125)]


def test_the_assigned_servers_are_not_gone_through_for_every_installation(repo, service, rows_handled):
    """서버 목록을 JSON 으로 넘기면 PostgreSQL 은 몇 대든 100대라고 어림해, 설치마다 목록을 처음부터 훑는 순서를 고른다. 1,000대를 맡은 담당자의
    소프트웨어 검색이 14초 걸렸다."""
    hosts = [f"h{n}" for n in range(200)]
    packages = [*(dpkg(f"lib-{n}", "1") for n in range(10)), *(PackageRecord("registry", f"App {n}", "1", "x64", package_type="application") for n in range(5))]
    for host in hosts:
        service.ingest(make_snapshot(host_id=host, sources=("dpkg", "registry"), packages=packages))
    unapproved = repo.visible_to(hosts).unapproved_software(normalize_ts(T0), category="needs_review", source=None, host=None, q="", sort="name", direction="asc")
    assert rows_handled(lambda: unapproved.page(0, 50), cpu_tuple_cost="0.01") < 30 * len(hosts) * len(packages)


@pytest.mark.skipif(postgres, reason="PostgreSQL 은 자료를 보고 색인을 쓸지 고른다")
def test_the_listed_servers_are_found_by_the_index(repo):
    installed = S.installed_packages.c
    with repo._engine.connect() as c:
        asked = select(installed.name).where(one_of(installed.host_id, ["h1", "h2"])).compile(c)
        steps = [row.detail for row in c.exec_driver_sql(f"EXPLAIN QUERY PLAN {asked}", ('["h1", "h2"]',))]
    assert any(step.startswith("SEARCH installed_packages USING") for step in steps), steps


@pytest.mark.parametrize("values", [[], ["b"], ["한글", "it's", 'quo"te', "back\\slash"], [str(n) for n in range(70_000)]])
def test_any_number_of_values_can_be_matched(repo, values):
    with repo._engine.connect() as c:
        for value in (*values[-1:], "none"):
            assert c.scalar(select(literal(1)).where(one_of(literal(value), values))) == (1 if value in values else None)
