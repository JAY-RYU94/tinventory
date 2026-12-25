"""변경 이력과 감사 기록의 CSV: 몇 해치가 쌓여도 서버의 메모리에 한꺼번에 올리지 않는다."""
from __future__ import annotations

import asyncio
import csv
import io
import tracemalloc

import pytest
from fastapi.testclient import TestClient

from swinventory.server.api.csvutil import csv_response
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.domain import ChangeEvent, EventType
from swinventory.server.services.ingest import IngestService
from swinventory.server.timeutil import normalize_ts
from tests.server.conftest import T0, dpkg, make_snapshot

ADMIN = {"Authorization": "Bearer admin-tok"}
ROWS = 12_000
AT = normalize_ts(T0)


def _site(repo, clock, rows, **options):
    IngestService(repo, clock=clock).ingest(make_snapshot(host_id="h1", hostname="web01", packages=[dpkg("CorpDesk", "1.0")]))
    repo.add_events("h1", None, AT, [ChangeEvent(EventType.PACKAGE_VERSION_CHANGED, "package", f"pkg-{n:05d}", "1.0", "1.1") for n in range(rows)])
    repo.add_audit([{"occurred_at": AT, "actor_kind": "session", "actor_id": "u1", "actor_name": "admin-a", "address": "192.0.2.1", "action": "host.tags",
                     "target_type": "host", "target_id": "h1", "detail": f'{{"after": {{"number": "{n:05d}"}}}}'} for n in range(rows)])
    return TestClient(create_app(repo, ApiSettings(admin_tokens=("admin-tok",)), clock=clock), **options)


@pytest.fixture
def client(repo, clock):
    return _site(repo, clock, ROWS)


@pytest.mark.parametrize("path", ["/v1/events", "/v1/audit"])
def test_an_export_needs_little_more_memory_than_the_file_itself(client, path):
    client.get(f"{path}?format=csv&since=2100-01-01T00:00:00Z", headers=ADMIN)      # 처음 부를 때만 드는 것을 뺀다
    tracemalloc.start()
    try:
        exported = client.get(f"{path}?format=csv", headers=ADMIN)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    rows = list(csv.DictReader(io.StringIO(exported.text.lstrip("\ufeff"))))
    assert len(rows) == len({row["id"] for row in rows}) == ROWS
    assert {row["hostname"] if path == "/v1/events" else row["target_name"] for row in rows} == {"web01"}
    assert exported.headers["Content-Length"] == str(len(exported.content))
    assert peak < 6 * len(exported.content), f"파일 {len(exported.content):,}바이트를 만드는 데 {peak:,}바이트를 썼다"


def test_a_failure_halfway_does_not_become_a_shorter_file():
    def rows():
        yield {"id": 1}
        raise ConnectionError("DB 연결이 끊겼다")
    with pytest.raises(ConnectionError):
        csv_response(rows(), ["id"], "events.csv")


def test_the_rest_of_the_file_is_not_sent_to_a_reader_who_left():
    """끊긴 줄 모르고 계속 보내면 남은 조각마다 asyncio 의 경고가 로그에 남는다."""
    response, sent = csv_response(({"id": "x" * 1000} for _ in range(10_000)), ["id"], "events.csv"), []

    async def download():
        left = asyncio.Event()

        async def send(message):
            sent.append(message)
            asyncio.get_running_loop().call_soon(left.set)

        async def receive():
            await left.wait()
            return {"type": "http.disconnect"}

        await response({"type": "http"}, receive, send)

    asyncio.run(download())
    assert len(sent) < 10


@pytest.mark.parametrize("path", ["/v1/events", "/v1/audit", "/v1/software-approvals/unapproved/hosts"])
def test_a_failed_export_gives_its_db_connection_back(file_repo, clock, monkeypatch, path):
    """만들다 난 예외가 읽던 곳을 붙들고 있다. 닫지 않으면 연결과 열린 트랜잭션이 언제 풀릴지 알 수 없다."""
    client = _site(file_repo, clock, 1, raise_server_exceptions=False)
    monkeypatch.setattr("swinventory.server.api.csvutil._cell", lambda value: 1 / 0)
    assert client.get(f"{path}?format=csv", headers=ADMIN).status_code == 500
    assert file_repo._engine.pool.checkedout() == 0
