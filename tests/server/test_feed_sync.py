"""취약점 자료 동기화 작업: 순서와 실패 처리, 화면의 요청, sync-feeds 명령."""
import json
import re
import threading
import time
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event

from swinventory.common.models import OsInfo, PackageRecord
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.cli import main
from swinventory.server.commands import COMMANDS
from swinventory.server.feeds.fetcher import FeedError
from swinventory.server.feeds.sync import FeedSyncJob
from swinventory.server.impact import Assessment, Finding
from swinventory.server.jobs import JobRunner
from swinventory.server.services.ingest import IngestService
from swinventory.server.timeutil import normalize_ts
from tests.server.access import STATIC, bearer, create_user, session
from tests.server.conftest import make_snapshot
from tests.server.feed_fakes import FakeKev, FakeTimer, FakeWeb, unavailable

FEED_SCREEN = Path(__file__).resolve().parents[2] / "frontend" / "src" / "vulnerability-feeds.jsx"
SOURCES = ["cisa_kev", "nvd", "osv", "nvd_cpe"]
TOKENS = {"ingest_tokens": (STATIC["ingest"],), "read_tokens": (STATIC["read"],), "admin_tokens": (STATIC["admin"],)}


@pytest.fixture
def web(clock):
    fake = FakeWeb(clock, kev=FakeKev("CVE-2026-0001"))
    fake.nvd.put("CVE-2026-0001", modified=clock())
    fake.osv.put("GHSA-1", ("npm", "lodash", "4.17.20"), aliases=["CVE-2026-0001"])
    return fake


@pytest.fixture
def installed(service, clock):
    """npm 패키지를 쓰는 서버와, NVD 자료의 조건에 맞는 Windows 서버."""
    service.ingest(make_snapshot(host_id="app-1", packages=[PackageRecord("npm", "lodash", "4.17.20")], sources=["npm"]))
    service.ingest(replace(make_snapshot(host_id="win-1", kernel="10.0.20348.1"), os=OsInfo("windows", "Windows Server 2022 Standard", "21H2")))


@pytest.fixture
def job(repo, clock, web):
    def build(settings=ApiSettings(), **options):
        return FeedSyncJob(repo, clock, settings, connect=lambda: web, timer=FakeTimer(clock), **options)
    return build


def states(repo):
    return {row["source"]: row["state"] for row in repo.vulnerability_feed_status()}


def feeds_of(detail):
    return {row["source"]: row for row in detail["feeds"]}


# ---- 작업

def test_everything_is_received_before_the_single_judgement(repo, installed, job, web, clock, monkeypatch):
    web.nvd.page_size = 2
    for n in range(2, 8):
        web.nvd.put(f"CVE-2026-000{n}", modified=clock())
    steps, judge = [], repo.replace_assessments
    monkeypatch.setattr(repo, "replace_assessments",
                        lambda source, values, at: steps.append((source, len(web.nvd.requests), web.kev.requests)) or judge(source, values, at))
    result = job().run(lambda detail: None)
    assert result.state == "ok" and result.error == ""
    assert steps == [("osv", 4, 1), ("nvd_cpe", 4, 1)], "NVD 를 네 쪽 받는 동안 판정하지 않고 끝에 한 번씩만 한다"
    assert states(repo) == dict.fromkeys(SOURCES, "ok")
    assert [(row["source"], row["records"]) for row in result.detail["feeds"]] == [("cisa_kev", 1), ("nvd", 7), ("osv", 1), ("nvd_cpe", 7)]
    assert web.closed == 1


@pytest.mark.parametrize("host, broken", [("www.cisa.gov", "cisa_kev"), ("services.nvd.nist.gov", "nvd"), ("api.osv.dev", "osv")])
def test_one_broken_source_does_not_stop_the_others(repo, installed, job, web, host, broken):
    web.down[host] = unavailable(host)
    result = job().run(lambda detail: None)
    rows = feeds_of(result.detail)
    assert result.state == "partial" and rows[broken]["state"] == "failed" and "503" in rows[broken]["error"]
    assert {rows[source]["state"] for source in SOURCES[:3] if source != broken} == {"ok"}
    assert states(repo) == {source: rows[source]["state"] for source in SOURCES}
    assert rows[broken]["title"] in result.error and web.closed == 1


def test_a_run_without_any_source_is_failed(job, web):
    web.down = {host: unavailable(host) for host in ("www.cisa.gov", "services.nvd.nist.gov")}
    assert job(ApiSettings(osv_enabled=False)).run(lambda detail: None).state == "failed"


def test_an_unexpected_error_is_kept_out_of_the_status(repo, job, web, monkeypatch, caplog):
    def fail(*_args, **_kwargs):
        raise RuntimeError("INSERT INTO vulnerability_cves VALUES ('secret-db-value')")

    monkeypatch.setattr(repo, "upsert_nvd_vulnerabilities", fail)
    result = job().run(lambda detail: None)
    assert result.state == "partial" and feeds_of(result.detail)["nvd"]["state"] == "failed"
    assert "secret-db-value" not in str(result) + str(repo.vulnerability_feed_status()) and "secret-db-value" in caplog.text


def test_a_status_that_cannot_be_saved_is_reported_without_its_cause(repo, clock, job, monkeypatch, caplog):
    def fail(*_args, **_kwargs):
        raise RuntimeError("UPDATE vulnerability_feed_status SET secret='private'")

    monkeypatch.setattr(repo, "record_vulnerability_feed", fail)
    runner = JobRunner(repo, clock)
    assert runner.run(job(), "x").state == "failed"
    assert "private" not in str(runner.status()) and "private" in caplog.text


def test_progress_tells_what_is_running_and_what_is_left(job, web, clock, installed):
    web.nvd.page_size = 1
    web.nvd.put("CVE-2026-0002", modified=clock())
    seen = []
    result = job().run(lambda detail: seen.append(json.loads(json.dumps(detail))))
    assert [[row["source"] for row in detail["feeds"]] for detail in seen] == [SOURCES] * len(seen)
    assert [row["state"] for row in seen[0]["feeds"]] == ["running", "waiting", "waiting", "waiting"]
    pages = [feeds_of(detail)["nvd"] for detail in seen if feeds_of(detail)["nvd"]["state"] == "running"]
    assert [(row["done"], row["total"]) for row in pages] == [(0, 0), (1, 2), (2, 2)]
    assert [row["state"] for row in seen[-1]["feeds"]][:3] == ["ok", "ok", "ok"]
    assert all(row["title"] and "error" in row for row in result.detail["feeds"])


@pytest.mark.parametrize("osv_enabled", [True, False])
def test_messages_call_a_feed_what_the_screen_calls_it(job, osv_enabled):
    """실패 문구와 로그와 AI 리포트의 이름이 화면의 카드와 다르면 어느 자료를 말하는지 알 수 없다."""
    names = re.search(r"const TITLES = \{(.+?)\};", FEED_SCREEN.read_text(encoding="utf-8"))[1]
    result = job(ApiSettings(osv_enabled=osv_enabled)).run(lambda detail: None)
    assert {row["source"]: row["title"] for row in result.detail["feeds"]} == dict(re.findall(r'(\w+): "([^"]+)"', names))


@pytest.mark.parametrize("only, contacted, reported", [
    (("kev",), {"kev"}, ["cisa_kev"]), (("nvd",), {"nvd"}, ["nvd", "nvd_cpe"]), (("osv", "kev"), {"kev", "osv"}, ["cisa_kev", "osv"])])
def test_only_the_chosen_sources_are_contacted(repo, installed, job, web, only, contacted, reported):
    result = job(only=only).run(lambda detail: None)
    assert result.state == "ok" and [row["source"] for row in result.detail["feeds"]] == reported
    assert {name for name, used in (("kev", web.kev.requests), ("nvd", web.nvd.requests), ("osv", web.osv.bodies)) if used} == contacted
    assert set(states(repo)) == set(reported)


def test_settings_reach_the_feeds(repo, service, job, web):
    service.ingest(make_snapshot(packages=[PackageRecord("npm", "@corp/billing", "1.0"), PackageRecord("npm", "lodash", "4.17.20")], sources=["npm"]))
    settings = ApiSettings(nvd_api_key="secret-nvd-key", osv_exclude=("@corp/*",))
    result = job(settings).run(lambda detail: None)
    assert web.nvd.headers == [{"apiKey": "secret-nvd-key"}] and web.osv.queried == {("npm", "lodash", "4.17.20")}
    assert "secret-nvd-key" not in str(result) + str(repo.vulnerability_feed_status()) + repr(settings)


def test_disabled_osv_is_not_contacted_and_is_not_a_failure(repo, installed, job, web):
    result = job(ApiSettings(osv_enabled=False)).run(lambda detail: None)
    assert result.state == "ok" and feeds_of(result.detail)["osv"]["state"] == states(repo)["osv"] == "disabled"
    assert web.osv.bodies == [] and web.osv.details == []


# ---- 화면의 요청

@pytest.fixture
def serve(repo, clock, job):
    """작업을 언제 돌릴지 시험이 정하는 서버. 시작한 작업은 started 에 쌓인다."""
    def run(settings=ApiSettings(**TOKENS)):
        started = []
        app = create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": "k" * 40}, jobs=JobRunner(repo, clock, spawn=started.append),
                         feed_sync=job(settings))
        client = TestClient(app)
        create_user(client, "admin-a", "admin")
        return client, session(client, "admin-a"), started
    return run


def test_the_request_returns_before_the_work_and_the_result_can_be_followed(serve, installed, clock):
    client, admin, started = serve()
    assert client.get("/v1/vulnerability-feeds", headers=bearer(STATIC["read"])).json() == {"feeds": [], "job": None, "now": normalize_ts(clock())}
    response = client.post("/v1/vulnerabilities/sync", headers=admin)
    assert response.status_code == 202 and response.json()["started"] is True and response.json()["job"]["state"] == "running"
    [work] = started
    work()
    body = client.get("/v1/vulnerability-feeds", headers=bearer(STATIC["read"])).json()
    assert {row["source"]: row["state"] for row in body["feeds"]} == dict.fromkeys(SOURCES, "ok")
    assert (body["job"]["name"], body["job"]["state"], body["job"]["actor_name"]) == ("vulnerability_feeds", "ok", "admin-a")
    assert [row["source"] for row in body["job"]["detail"]["feeds"]] == SOURCES and "owner" not in body["job"]
    assert isinstance(client.get("/v1/vulnerabilities", headers=bearer(STATIC["read"])).json()["feeds"], list)


def test_a_second_request_joins_the_running_one(serve):
    client, admin, started = serve()
    create_user(client, "admin-b", "admin")
    assert client.post("/v1/vulnerabilities/sync", headers=admin).json()["started"] is True
    second = client.post("/v1/vulnerabilities/sync", headers=session(client, "admin-b"))
    assert second.status_code == 202 and second.json()["started"] is False
    assert (second.json()["job"]["state"], second.json()["job"]["actor_name"]) == ("running", "admin-a") and len(started) == 1
    records = [e for e in client.get("/v1/audit", headers=admin).json()["items"] if e["action"] == "vulnerability.sync"]
    assert [(e["actor_name"], e["target_id"]) for e in records] == [("admin-a", "all")], "시작한 사람만 남긴다"


def test_nothing_starts_when_the_request_cannot_be_recorded(serve, repo, monkeypatch):
    client, admin, started = serve()

    def broken(values):
        raise RuntimeError("감사 기록 실패")

    monkeypatch.setattr(repo, "add_audit", broken)
    assert client.post("/v1/vulnerabilities/sync", headers=admin).status_code == 500
    monkeypatch.undo()
    assert started == [] and client.get("/v1/vulnerability-feeds", headers=admin).json()["job"] is None
    assert client.post("/v1/vulnerabilities/sync", headers=admin).json()["started"] is True


def test_the_server_runs_it_on_its_own_thread(file_repo, clock, web):
    feed_sync = FeedSyncJob(file_repo, clock, ApiSettings(), connect=lambda: web, timer=FakeTimer())
    client = TestClient(create_app(file_repo, ApiSettings(**TOKENS), clock=clock, env={"SWINV_JWT_SECRET": "k" * 40}, feed_sync=feed_sync))
    create_user(client, "admin-a", "admin")
    admin = session(client, "admin-a")
    assert client.post("/v1/vulnerabilities/sync", headers=admin).json()["started"] is True
    deadline, body = time.monotonic() + 20, {"job": {"state": "running"}}
    while body["job"]["state"] == "running" and time.monotonic() < deadline:
        time.sleep(0.02)
        body = client.get("/v1/vulnerability-feeds", headers=admin).json()
    assert body["job"]["state"] == "ok" and {row["state"] for row in body["feeds"]} == {"ok"}


def test_a_finished_run_comes_with_the_results_of_that_run(file_repo, clock, web):
    """화면은 끝난 실행을 보면 더 묻지 않는다. 피드의 결과를 읽은 뒤에 끝난 실행을 함께 주면 그 전의 결과가 계속 보인다."""
    job = FeedSyncJob(file_repo, clock, ApiSettings(), connect=lambda: web, timer=FakeTimer())
    client = TestClient(create_app(file_repo, ApiSettings(**TOKENS), clock=clock, feed_sync=job))
    syncing = threading.Thread(target=JobRunner(file_repo, clock).run, args=(job, "x"))

    @event.listens_for(file_repo._engine, "after_cursor_execute")
    def sync_after_the_results_are_read(_conn, _cursor, statement, *_):
        if "FROM vulnerability_feed_status" in statement and syncing.ident is None:
            syncing.start()
            syncing.join(1)  # SQLite 에서는 읽기가 끝나야 저장된다

    ask = lambda: client.get("/v1/vulnerability-feeds", headers=bearer(STATIC["read"])).json()  # noqa: E731
    body = ask()
    assert (body["feeds"], body["job"]) == ([], None)
    syncing.join(30)
    body = ask()
    assert (body["job"]["state"], [row["state"] for row in body["feeds"]]) == ("ok", ["ok"] * 4)


@pytest.mark.parametrize("role", ["ingest", "read", "admin"])
def test_only_a_signed_in_administrator_can_start(serve, role):
    client, _, started = serve()
    assert client.post("/v1/vulnerabilities/sync", headers=bearer(STATIC[role])).status_code == 403 and started == []


def test_simultaneous_requests_never_report_a_stored_result_as_failed(file_repo, clock, web):
    """두 관리자가 함께 누르거나, 예약 실행과 겹칠 때. 하나만 돌고 결과는 모두 정상이어야 한다."""
    for _ in range(8):
        gate, results = threading.Barrier(4), []

        def run():
            job = FeedSyncJob(file_repo, clock, ApiSettings(), connect=lambda: web, timer=FakeTimer())
            gate.wait()
            results.append(JobRunner(file_repo, clock).run(job, "x"))

        threads = [threading.Thread(target=run) for _ in range(4)]
        [t.start() for t in threads]
        [t.join(30) for t in threads]
        assert len(results) == 4 and {result.state for result in results if result} == {"ok"}
        assert states(file_repo) == dict.fromkeys(SOURCES, "ok")


@pytest.mark.parametrize("in_a_job", [False, True])
def test_judgements_replaced_while_a_screen_reads_them_are_not_mixed(file_repo, clock, in_a_job):
    """답의 번호와 내용은 서로 다른 쿼리로 읽는다. 그 사이에 새 판정이 저장돼도 화면은 바뀌기 전의 답을 온전히 보인다."""
    def judge(cve_id):
        found = Assessment([("npm", "npm", "lodash", "4.17.20", "")], {cve_id: Finding("confirmed")}, "no_observed_match")
        file_repo.replace_assessments("osv", [found], normalize_ts(clock()))

    def shown():
        return [(item["cve_id"], item["confirmed_host_count"]) for item in file_repo.list_vulnerabilities(impact_status="affected")[1]]

    IngestService(file_repo, clock).ingest(make_snapshot(host_id="app-1", packages=[PackageRecord("npm", "lodash", "4.17.20")], sources=["npm"]))
    file_repo.fill_vulnerabilities([{"cve_id": cve_id, "description": "", "references": []} for cve_id in ("CVE-2026-0001", "CVE-2026-0002")])
    judge("CVE-2026-0001")
    writer = threading.Thread(target=judge, args=("CVE-2026-0002",))

    @event.listens_for(file_repo._engine, "after_cursor_execute")
    def replace_after_the_first_answer(_conn, _cursor, statement, *_):
        if "FROM vulnerability_lookups" in statement and writer.ident is None:
            writer.start()
            writer.join(1)  # SQLite 에서는 읽기가 끝나야 저장된다

    with file_repo.without_time_limit() if in_a_job else nullcontext():
        assert shown() == [("CVE-2026-0001", 1)]
    writer.join(30)
    assert shown() == [("CVE-2026-0002", 1)]


# ---- 명령

@pytest.fixture
def sync_feeds(repo, clock, web, monkeypatch):
    [command] = [command for command in COMMANDS if command.name == "sync-feeds"]
    monkeypatch.setattr(command, "_connect", lambda: web)
    monkeypatch.setattr(command, "_timer", FakeTimer(clock))
    return lambda *args, env=None: main(["sync-feeds", *args], repo=repo, now=clock, env=env or {})


def test_the_command_runs_everything_and_prints_the_result(repo, installed, sync_feeds, clock, capsys):
    assert sync_feeds() == 0
    out = json.loads(capsys.readouterr().out)
    assert out["state"] == "ok" and {row["source"]: row["state"] for row in out["feeds"]} == states(repo) == dict.fromkeys(SOURCES, "ok")
    [run] = JobRunner(repo, clock).status()
    assert (run["name"], run["state"], run["actor_name"]) == ("vulnerability_feeds", "ok", "서버 명령")


@pytest.mark.parametrize("host", ["www.cisa.gov", "services.nvd.nist.gov", "api.osv.dev"])
def test_the_exit_code_reports_any_unfinished_source(installed, sync_feeds, web, host, capsys):
    web.down[host] = FeedError("연결하지 못했습니다.")
    assert sync_feeds() == 1
    assert json.loads(capsys.readouterr().out)["state"] == "partial"


def test_an_unfinished_download_is_not_a_success(sync_feeds, web, clock, monkeypatch, capsys):
    """목록이 계속 바뀌어 끝까지 받지 못한 실행. 예약 실행이 성공으로 기록되면 빠진 CVE 를 모른다."""
    from swinventory.server.feeds import nvd
    monkeypatch.setattr(nvd.NvdFeed, "_finish", lambda self: nvd.FeedResult("partial", error="끝까지 받지 못했습니다."))
    assert sync_feeds() == 1 and json.loads(capsys.readouterr().out)["state"] == "partial"


def test_the_command_can_be_limited_to_some_sources(repo, sync_feeds, web, capsys):
    assert sync_feeds("--only", "kev,osv") == 0
    assert set(states(repo)) == {"cisa_kev", "osv"} and web.nvd.requests == []
    assert sync_feeds("--only", "kev,ghsa") == 2
    assert "ghsa" in capsys.readouterr().err


def test_the_command_reads_the_server_settings(repo, service, sync_feeds, web):
    service.ingest(make_snapshot(packages=[PackageRecord("npm", "@corp/billing", "1.0"), PackageRecord("npm", "lodash", "4.17.20")], sources=["npm"]))
    assert sync_feeds(env={"SWINV_NVD_API_KEY": "nvd-secret", "SWINV_OSV_EXCLUDE": "@corp/*"}) == 0
    assert web.nvd.headers[0] == {"apiKey": "nvd-secret"} and web.osv.queried == {("npm", "lodash", "4.17.20")}
    assert sync_feeds(env={"SWINV_OSV_ENABLED": "false"}) == 0 and states(repo)["osv"] == "disabled"
    assert sync_feeds(env={"SWINV_OSV_ENABLED": "아니오"}) == 2


def test_the_command_leaves_a_running_sync_alone(repo, clock, sync_feeds, web, job, capsys):
    began = JobRunner(repo, clock, spawn=lambda work: None).start(job(), "admin-a")
    assert began and sync_feeds() == 0 and web.kev.requests == 0
    assert "이미" in capsys.readouterr().err
