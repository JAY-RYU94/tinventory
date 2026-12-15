"""네트워크 없이 자동 실행과 재시작, 잠금, 설정 API를 검증한다."""
from datetime import datetime
from threading import Event
from unittest.mock import Mock

import pytest

from swinventory.server.repo.sql import SqlInventoryRepository
from swinventory.server.services.feed_schedule import ScheduleConfig, ScheduleUpdate
from swinventory.server.timeutil import normalize_ts
from swinventory.server.vulnerabilities import KEV_URL, NVD_URL
from tests.server.test_api import AD, RD
from tests.server.test_vulnerabilities import FakeFetcher, _client, _nvd, _session, _user

PATH = "/v1/settings/vulnerability-sync"
DEFAULTS = dict(enabled=True, time="03:00", timezone="Asia/Seoul", retries=3)


@pytest.fixture
def schedule(repo, clock):
    instance = _client(repo, clock).app.state.feed_schedule
    instance.feeds.fetcher = FakeFetcher()
    return instance


def test_admin_schedule_api_and_manual_sync_when_disabled(repo, clock):
    client = _client(repo, clock)
    assert client.get(PATH).status_code == 401
    current = client.get(PATH, headers=RD).json()
    assert {k: current[k] for k in DEFAULTS} == DEFAULTS
    assert current["next_run_at"] == "2026-11-05T18:00:00.000000Z"
    assert current["last_success_at"] is None
    payload = dict(DEFAULTS, expected_revision=current["revision"], time="04:15", timezone="UTC")
    for headers in (RD, AD):
        assert client.put(PATH, headers=headers, json=payload).status_code == 403
    _user(client, "schedule-admin", "admin")
    admin = _session(client, "schedule-admin")
    for invalid in ({"time": "24:00"}, {"time": "1:15"}, {"timezone": "Fake/Invalid"},
                    {"timezone": "../private"}, {"retries": -1}, {"retries": 6}, {"retries": True},
                    {"enabled": "yes"}, {"last_success_at": "forged"}):
        assert client.put(PATH, headers=admin, json=payload | invalid).status_code == 422
    saved = client.put(PATH, headers=admin, json=payload)
    assert saved.status_code == 200
    assert saved.json()["next_run_at"] == "2026-11-05T04:15:00.000000Z"
    assert client.put(PATH, headers=admin, json=payload).status_code == 409
    assert _client(repo, clock).get(PATH, headers=RD).json() == saved.json()
    payload.update(expected_revision=saved.json()["revision"], enabled=False)
    assert client.put(PATH, headers=admin, json=payload).json()["next_run_at"] is None
    instance = client.app.state.feed_schedule
    instance.feeds.fetcher = FakeFetcher()
    assert client.post("/v1/vulnerabilities/sync", headers=admin).status_code == 200
    clock.advance(days=5)
    instance.feeds.sync_scheduled = Mock()
    instance.run_due()
    instance.feeds.sync_scheduled.assert_not_called()


def test_run_once_then_catch_up_once_across_workers(schedule, repo, clock):
    schedule.run_due()
    assert not schedule.feeds.fetcher.calls
    clock.advance(hours=18)
    with repo.vulnerability_sync_lock() as held:
        assert held
        schedule.run_due()
        assert schedule.load().state == "idle"
    schedule.run_due()
    assert [call[0] for call in schedule.feeds.fetcher.calls] == [KEV_URL, NVD_URL]
    assert {r["source"] for r in repo.vulnerability_feed_status() if r["state"] == "ok"} == {
        "cisa_kev", "nvd", "osv", "nvd_cpe"}
    assert schedule.load().last_success_at == normalize_ts(clock())
    assert repo.get_setting("vulnerability_sync_requested_by") == "scheduler"
    clock.advance(days=4, hours=1)
    restarted = _client(repo, clock).app.state.feed_schedule
    restarted.feeds.sync_scheduled = Mock(return_value=[])
    restarted.run_due()
    schedule.run_due()
    restarted.feeds.sync_scheduled.assert_called_once()
    assert len(schedule.feeds.fetcher.calls) == 2
    assert schedule.load().next_run_at == "2026-11-10T18:00:00.000000Z"


def test_lifespan_runs_overdue_job_and_waits_for_shutdown(schedule, repo, clock, monkeypatch):
    schedule.load()
    clock.advance(days=2)
    client = _client(repo, clock)
    restarted = client.app.state.feed_schedule
    completed = Event()
    finish = restarted._finish

    def record(*args):
        finish(*args)
        completed.set()

    monkeypatch.setattr(restarted, "_finish", record)
    restarted.feeds.sync_scheduled = Mock(return_value=[])
    with client:
        assert completed.wait(timeout=5)
    assert restarted.stop.is_set()
    assert schedule.load().state == "ok"
    restarted.feeds.sync_scheduled.assert_called_once()


def test_retry_only_failed_sources_until_budget_expires(schedule, clock):
    schedule.load()
    clock.advance(days=1)
    run = schedule.feeds.sync_scheduled = Mock(return_value=["osv"])
    for attempt in range(4):
        schedule.run_due()
        state = schedule.load()
        assert state.failed_sources == ["osv"]
        assert state.retries_used == attempt
        assert state.last_success_at is None
        assert run.call_args.args[0] == (["osv"] if attempt else [])
        if attempt < 3:
            assert state.state == "retry_wait"
            clock.advance(minutes=9, seconds=59)
            schedule.run_due()
            assert run.call_count == attempt + 1
            clock.advance(seconds=1)
    assert state.state == "failed"
    assert state.next_run_at == "2026-11-06T18:00:00.000000Z"
    run.return_value = []
    clock.advance(hours=18)
    schedule.run_due()
    assert run.call_args.args[0] == []
    assert schedule.load().state == "ok"
    assert schedule.load().last_success_at == normalize_ts(clock())


def test_retry_after_restart_and_keep_last_success_on_failure(schedule, repo, clock):
    schedule.load()
    clock.advance(hours=18)
    schedule.run_due()
    success = schedule.load().last_success_at
    clock.advance(days=1)
    schedule.feeds.sync_automated_matches = Mock(return_value={"state": "failed"})
    schedule.run_due()
    assert schedule.load().last_success_at == success
    restarted = _client(repo, clock).app.state.feed_schedule
    restarted.feeds.fetcher = FakeFetcher()
    clock.advance(minutes=10)
    restarted.run_due()
    assert restarted.load().state == "ok"
    assert restarted.load().failed_sources == []
    assert not restarted.feeds.fetcher.calls


def test_restart_after_missing_retry_and_new_day_refreshes_all(schedule, clock):
    schedule.load()
    clock.advance(hours=18)
    run = schedule.feeds.sync_scheduled = Mock(return_value=["osv"])
    schedule.run_due()
    clock.advance(days=2)
    schedule.run_due()
    assert run.call_args.args[0] == []
    assert schedule.load().retries_used == 0


def test_schedule_change_while_running_is_preserved(schedule, repo, clock):
    schedule.load()
    clock.advance(hours=18)

    def disable(*args):
        assert schedule.load().state == "running"
        with repo.auth_lock():
            schedule.update(ScheduleUpdate(**(DEFAULTS | {"enabled": False}), expected_revision=1))
        return ["osv"]

    schedule.feeds.sync_scheduled = disable
    schedule.run_due()
    state = schedule.load()
    assert not state.enabled and state.next_run_at is None
    assert state.state == "failed"


def test_auto_continues_all_pages_and_defers_windows_until_complete(schedule, clock, monkeypatch):
    schedule.load()
    clock.advance(hours=18)
    fetcher = schedule.feeds.fetcher = FakeFetcher(cves=[_nvd(f"CVE-2026-{n}") for n in range(1000, 1201)])
    waits = Mock(return_value=False)
    monkeypatch.setattr(schedule.stop, "wait", waits)
    windows = schedule.feeds.sync_windows_matches = Mock(return_value={"state": "ok"})
    schedule.run_due()
    assert [call[1]["startIndex"] for call in fetcher.calls if call[0] == NVD_URL] == ["0", "200"]
    assert schedule.load().state == "ok"
    waits.assert_called_once()
    windows.assert_called_once()
    fetcher.cves, fetcher.total = [], 1
    clock.advance(days=1)
    schedule.run_due()
    assert schedule.load().failed_sources == ["nvd"]
    windows.assert_called_once()
    clock.advance(minutes=10)
    fetcher.total = 0
    schedule.run_due()
    assert windows.call_count == 2
    assert len([c for c in fetcher.calls if c[0] == KEV_URL]) == 2
    assert schedule.load().state == "ok"


def test_shutdown_mid_page_resumes_saved_cursor(schedule, repo, clock, monkeypatch):
    schedule.load()
    clock.advance(hours=18)
    fetcher = schedule.feeds.fetcher = FakeFetcher(total=2)
    monkeypatch.setattr(schedule.stop, "wait", lambda _: (schedule.stop.set() or True))
    schedule.run_due()
    assert schedule.load().state == "running"
    assert schedule.load().last_success_at is None
    restarted = _client(repo, clock).app.state.feed_schedule
    restarted.feeds.fetcher = fetcher
    fetcher.cves.append(_nvd("CVE-2026-5001"))
    clock.advance(minutes=7)
    monkeypatch.setattr(restarted.stop, "wait", lambda _: False)
    restarted.run_due()
    # 중단 지점에서 남은 페이지를 받고 재시작 시각까지의 새 구간도 받는다.
    assert [call[1]["startIndex"] for call in fetcher.calls if call[0] == NVD_URL] == ["0", "1", "0"]
    assert restarted.load().state == "ok"


def test_sqlite_file_lock_crosses_connections_without_blocking_writes(tmp_path):
    url = f"sqlite:///{tmp_path / 'inventory.db'}"
    first, second = SqlInventoryRepository.from_url(url), SqlInventoryRepository.from_url(url)
    try:
        with first.vulnerability_sync_lock() as acquired:
            assert acquired
            with second.vulnerability_sync_lock() as other:
                assert not other
            second.set_setting("other", "works", "2026-11-05T18:00:00.000000Z")
        with second.vulnerability_sync_lock() as acquired:
            assert acquired
    finally:
        first._engine.dispose()
        second._engine.dispose()


def test_dst_does_not_repeat_daily_run():
    config = ScheduleConfig(enabled=True, time="01:30", timezone="America/New_York", retries=0)
    after_first = datetime.fromisoformat("2026-11-01T05:30:00Z")
    assert config.next_daily(after_first) == "2026-11-02T06:30:00.000000Z"
    config.time = "02:30"
    assert config.next_daily(datetime.fromisoformat("2026-03-08T05:00:00Z")) == "2026-03-08T07:30:00.000000Z"


def test_shutdown_stops_osv_pagination_without_overwriting_success(schedule, repo, clock, monkeypatch):
    original = normalize_ts(clock())
    repo.record_vulnerability_feed("osv", "ok", original, original, "", "last-good", 4)
    monkeypatch.setattr(repo, "vulnerability_mapping_inputs",
                        lambda: [{"source": "npm", "name": "sample", "version": "1.0"}])

    def stop_after_first_page(*args, **kwargs):
        schedule.stop.set()
        return {"results": [{"vulns": [], "next_page_token": "page-2"}]}

    schedule.feeds.fetcher.post_json = Mock(side_effect=stop_after_first_page)
    schedule.load()
    clock.advance(hours=18)
    schedule.run_due()
    schedule.feeds.fetcher.post_json.assert_called_once()
    osv = next(r for r in repo.vulnerability_feed_status() if r["source"] == "osv")
    assert osv["state"] == "ok" and osv["data_version"] == "last-good"
    assert schedule.load().last_success_at is None


def test_no_retries_and_no_private_exception_content(schedule, repo, clock, caplog):
    with repo.auth_lock():
        schedule.update(ScheduleUpdate(**(DEFAULTS | {"retries": 0}), expected_revision=1))
    clock.advance(hours=18)
    schedule.feeds.sync_scheduled = Mock(side_effect=RuntimeError("private-value"))
    schedule.run_due()
    state = schedule.load()
    assert state.state == "failed"
    assert state.next_run_at == "2026-11-06T18:00:00.000000Z"
    assert "private-value" not in caplog.text + state.model_dump_json()
