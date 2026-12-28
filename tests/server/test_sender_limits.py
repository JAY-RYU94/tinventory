"""수집 토큰 하나가 쓸 수 있는 몫: 함께 보내는 요청, 한 시간의 횟수, 본문을 푸는 데 드는 메모리, 하루에 남기는 이력."""
from __future__ import annotations

import asyncio
import json
from dataclasses import asdict

import pytest
from fastapi.testclient import TestClient
from starlette.datastructures import Headers

from swinventory.common.models import ListeningPort, PackageRecord
from swinventory.server import sender_limits
from swinventory.server.api import models
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.errors import RepositoryBusyError
from swinventory.server.services import ingest as ingest_service
from swinventory.server.services.ingest import IngestService
from tests.server.access import STATIC, bearer
from tests.server.conftest import dpkg, make_snapshot


@pytest.fixture
def app(file_repo, clock):
    settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), admin_tokens=(STATIC["admin"],), max_body_bytes=8 * 1024 * 1024)
    return create_app(file_repo, settings, clock=clock, env={"SWINV_JWT_SECRET": "k" * 40})


@pytest.fixture
def token_of(app):
    """서버 하나에 고정된 수집 토큰. 서버를 정하지 않으면 여러 서버가 함께 쓰는 토큰이다."""
    def issue(host_id: str | None) -> dict[str, str]:
        issued = TestClient(app).post("/v1/tokens", headers=bearer(STATIC["admin"]),
                                      json={"name": "수집", "role": "ingest", "host_id": host_id, "expires_hours": 24})
        assert issued.status_code == 201, issued.text
        return bearer(issued.json()["access_token"])

    return issue


@pytest.fixture(params=["environment", "issued"])
def shared(request, token_of):
    return bearer(STATIC["ingest"]) if request.param == "environment" else token_of(None)


class Upload:
    """본문을 보내기 시작하고 finish 를 부를 때까지 끝맺지 않는 수집 요청."""

    def __init__(self, app, headers, body: bytes, address: str = "192.0.2.7"):
        self.status, self.headers, self.answer, self.started = 0, Headers(), b"", asyncio.Event()
        self.read_first = False  # 답하기 전에 본문을 읽으려 했는가. 거절한 뒤에는 보낸 쪽이 답을 읽을 수 있게 남은 본문을 받아 버린다
        self._body, self._finish = body, asyncio.Event()
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http", "path": "/v1/ingest",
                 "raw_path": b"/v1/ingest", "query_string": b"", "root_path": "", "client": (address, 40000), "server": ("testserver", 80),
                 "headers": Headers({**headers, "content-type": "application/json"}).raw}
        self.task = asyncio.ensure_future(app(scope, self._receive, self._send))

    async def _receive(self):
        self.started.set()
        await self._finish.wait()
        return {"type": "http.request", "body": self._body, "more_body": False}

    async def _send(self, message):
        if message["type"] == "http.response.start":
            self.status, self.headers, self.read_first = message["status"], Headers(raw=message["headers"]), self.started.is_set()
        self.answer += message.get("body", b"")

    async def finish(self) -> int:
        self._finish.set()
        await self.task
        return self.status


def report(host_id: str = "h1", **kw) -> bytes:
    return json.dumps(make_snapshot(host_id=host_id, **kw).to_dict()).encode()


def test_a_sender_waits_its_turn_before_its_body_is_read(app, token_of):
    """본문을 읽고 푸는 메모리도, 그 뒤에 쥐는 DB 연결도 이 자리에 묶인다. 다른 서버는 영향을 받지 않는다."""
    first, other = token_of("h1"), token_of("h2")

    async def scenario():
        held = [Upload(app, first, report()) for _ in range(sender_limits.AT_ONCE)]
        for upload in held:
            await upload.started.wait()
        refused = Upload(app, first, report())
        assert await refused.finish() == 429 and (refused.headers["retry-after"], refused.read_first) == ("30", False)
        assert "잠시 뒤 다시 보내세요" in json.loads(refused.answer)["detail"]
        assert await Upload(app, other, report("h2")).finish() == 200
        assert [await upload.finish() for upload in held] == [200] * len(held)
        assert await Upload(app, first, report()).finish() == 200, "끝난 요청의 자리는 돌아온다"

    asyncio.run(scenario())


def test_the_place_comes_back_when_a_request_fails(app, file_repo, token_of, monkeypatch):
    def broken(*_, **__):
        raise RepositoryBusyError("x")

    token = token_of("h1")
    monkeypatch.setattr(file_repo, "insert_snapshot", broken)

    async def scenario():
        assert [await Upload(app, token, report()).finish() for _ in range(sender_limits.AT_ONCE + 1)] == [503] * (sender_limits.AT_ONCE + 1)
        assert [await Upload(app, token, b"{").finish() for _ in range(sender_limits.AT_ONCE + 1)] == [422] * (sender_limits.AT_ONCE + 1)

    asyncio.run(scenario())


def test_the_shared_token_takes_turns_by_address(app, shared):
    async def scenario():
        held = [Upload(app, shared, report(f"h{n}")) for n in range(sender_limits.AT_ONCE)]
        for upload in held:
            await upload.started.wait()
        assert await Upload(app, shared, report("h9"), address="192.0.2.8").finish() == 200
        assert await Upload(app, shared, report("h9")).finish() == 429
        for upload in held:
            await upload.finish()

    asyncio.run(scenario())


def test_a_token_sends_only_so_many_reports_in_an_hour(app, clock, token_of, shared, monkeypatch):
    monkeypatch.setattr(sender_limits, "PER_HOUR", 3)
    token, other = token_of("h1"), token_of("h2")

    async def scenario():
        def sent(headers, host_id="h1"):
            return Upload(app, headers, report(host_id)).finish()

        assert [await sent(token) for _ in range(3)] == [200] * 3
        refused = Upload(app, token, report())
        assert await refused.finish() == 429 and (refused.headers["retry-after"], refused.read_first) == ("3600", False)
        assert await sent(other, "h2") == 200
        assert [await sent(shared, "h3") for _ in range(5)] == [200] * 5, "한 주소를 여러 서버가 함께 쓸 수 있어 공용 토큰의 횟수는 세지 않는다"
        clock.advance(minutes=59)
        assert await sent(token) == 429
        clock.advance(minutes=1)
        assert await sent(token) == 200

    asyncio.run(scenario())


def test_a_body_that_would_fill_the_memory_is_refused(app, monkeypatch):
    """JSON 을 풀면 값마다 수십 바이트를 쓴다. 빈 항목으로 채우면 원문의 25배다."""
    def refusal(items: str) -> int:
        async def scenario():
            return await Upload(app, bearer(STATIC["ingest"]), report().replace(b'"packages": []', f'"packages": [{items}]'.encode())).finish()
        return asyncio.run(scenario())

    monkeypatch.setattr(sender_limits, "MOST_VALUES", 1000)
    for item, most in (("1", 900), ('""', 900), ("{}", 450), ("[]", 450), ('{"a":1}', 450)):  # 목록과 객체는 그 자체로 하나를 더 센다
        assert (refusal(",".join([item] * most)), refusal(",".join([item] * (most + 150)))) == (200, 413), item


def test_the_fullest_snapshot_the_contract_allows_is_accepted():
    package = PackageRecord("pypi", "name", "1.0", "amd64", "source", "1.0", "library", "runtime")
    assert None not in asdict(package).values()
    fullest = json.dumps({"packages": [asdict(package)] * models.MAX_PACKAGES}).encode()
    assert sender_limits.values_in(fullest) * 1.5 < sender_limits.MOST_VALUES


def test_history_beyond_a_day_of_changes_is_counted_not_stored(repo, clock, monkeypatch):
    """현재 상태는 끝까지 맞고, 이력에는 몇 건이 빠졌는지가 남는다."""
    monkeypatch.setattr(ingest_service, "_EVENTS_PER_DAY", 5)
    service = IngestService(repo, clock)

    def report_versions(version: str, host_id: str = "h1", names: str = "abc"):
        result = service.ingest(make_snapshot(host_id=host_id, at=clock(), packages=[dpkg(name, version) for name in names]))
        clock.advance(minutes=1)
        return result.event_count

    def history(host_id="h1"):
        return [(event["event_type"], event["new_value"]) for event in reversed(repo.list_events(host_id=host_id))]

    for host_id in ("h1", "h2"):
        report_versions("0", host_id)
    changed = "package_version_changed"
    assert (report_versions("1"), report_versions("2")) == (3, 3)
    assert history() == [(changed, "1")] * 3 + [(changed, "2")] * 2 + [("events_omitted", "1")]
    assert report_versions("3") == 1 and history()[6:] == [("events_omitted", "3")]
    assert {package["version"] for package in repo.host_detail("h1")["packages"]} == {"3"}
    assert report_versions("1", "h2") == 3, "다른 서버의 몫은 따로다"
    assert report_versions("1", "h2", "a") == 2 and ("events_omitted", "0") not in history("h2"), "몫을 꼭 채운 것은 빠진 것이 아니다"
    assert report_versions("3") == 0, "바뀐 것이 없으면 빠진 것도 없다"

    clock.advance(hours=23, minutes=57)
    assert report_versions("4") == 3 and history()[7:] == [(changed, "4")] * 3, "하루가 지난 것은 세지 않는다"


@pytest.mark.parametrize(("changes", "theirs"), [
    (12, lambda version: {"packages": [PackageRecord("npm", f"p{n}", version, "") for n in range(12)]}),
    (24, lambda version: {"ports": [ListeningPort("tcp", int(version) * 1000 + n, "0.0.0.0") for n in range(12)]}),
], ids=["lockfiles", "ports"])
def test_changes_any_user_can_make_do_not_crowd_out_the_rest(repo, clock, monkeypatch, changes, theirs):
    """한 사용자가 잠금 파일이나 포트를 회차마다 통째로 바꿔도 OS 패키지와 커널의 이력은 빠지지 않는다."""
    monkeypatch.setattr(ingest_service, "_EVENTS_PER_DAY", 20)
    service = IngestService(repo, clock)
    for version in "1234":
        sent = {"packages": [], **theirs(version)}
        sent["packages"] = [*sent["packages"], dpkg("openssl", version)]
        service.ingest(make_snapshot(at=clock(), kernel=version, sources=("dpkg", "project_dependencies"), **sent))
        clock.advance(hours=1)

    events = repo.list_events(host_id="h1")
    rest = sorted((event["subject_key"], event["new_value"]) for event in events if event["subject_key"] in ("openssl", "running"))
    omitted = [int(event["new_value"]) for event in events if event["event_type"] == "events_omitted"]
    stored = len(events) - len(rest) - len(omitted)
    assert rest == [(subject, version) for subject in ("openssl", "running") for version in "234"]
    assert (stored, stored + sum(omitted)) == (8, 3 * changes), "절반에서 함께 온 두 건을 뺀 만큼 남기고 나머지는 몇 건인지 센다"


def test_a_clock_set_back_does_not_open_a_new_day(repo, clock, monkeypatch):
    """보낸 쪽이 적는 시각으로 세면 스냅샷마다 다른 날짜를 적어 상한을 피할 수 있다."""
    monkeypatch.setattr(ingest_service, "_EVENTS_PER_DAY", 2)
    service = IngestService(repo, clock)
    counts = []
    for day in range(1, 6):
        at = clock().replace(year=2020, month=1, day=day)
        service.ingest(make_snapshot(at=at, packages=[dpkg("a", str(day)), dpkg("b", str(day))]))
        counts.append(sum(event["event_type"] != "events_omitted" for event in repo.list_events(host_id="h1")))
    assert counts == [0, 2, 2, 2, 2]
