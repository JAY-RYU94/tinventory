"""호스트가 아주 많을 때: 쿼리 하나에 묶을 수 있는 변수 수(SQLite 32,766, PostgreSQL 65,535)를 넘지 않는다."""
import re
import sqlite3

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import literal, select

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.sql_query import one_of
from tests.server.access import STATIC, api_routes, bearer, create_user, session
from tests.server.conftest import TEST_DB_URL, dpkg, iface, make_snapshot, port
from tests.server.test_permissions import _SAMPLE

FLEET, LIMIT = 420, 400  # 한도를 낮춰 적은 호스트로도 같은 오류를 낸다
postgres = (TEST_DB_URL or "").startswith("postgresql")


@pytest.fixture
def client(repo, clock, service):
    for n in range(FLEET):
        service.ingest(make_snapshot(host_id=f"h{n}", hostname=f"web{n:03}", packages=[dpkg("bash", "5.2")],
                                     interfaces=[iface(addresses=(f"10.0.{n // 250}.{n % 250 + 1}/16",))], ports=[port("tcp", 22)]))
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


@pytest.mark.parametrize("values", [[], ["b"], ["한글", "it's", 'quo"te', "back\\slash"], [str(n) for n in range(70_000)]])
def test_any_number_of_values_can_be_matched(repo, values):
    with repo._engine.connect() as c:
        for value in (*values[-1:], "none"):
            assert c.scalar(select(literal(1)).where(one_of(literal(value), values))) == (1 if value in values else None)
