"""예약 실행: 마지막 실행의 기록으로 다음 때를 정하므로 서버를 다시 띄우거나 여러 대를 띄워도 간격이 지켜진다."""
from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.config import ConfigError, ServerConfig
from swinventory.server.feeds.sync import FeedSyncJob
from swinventory.server.jobs import Job, JobResult, JobRunner
from swinventory.server.main import create_app_from_env, schedules
from swinventory.server.repo.base import RepositoryBusyError
from swinventory.server.repo.sql import SqlInventoryRepository
from swinventory.server.retention import Retention
from swinventory.server.scheduler import Schedule, Scheduler
from swinventory.server.services.ingest import IngestService
from tests.server.conftest import DATA_BOX, DATA_KEY, TEST_DB_URL, make_snapshot

DAY, HOUR, MINUTE = timedelta(days=1), timedelta(hours=1), timedelta(minutes=1)
THREAD = "swinventory-scheduler"


class _Job(Job):
    """states 의 결과를 차례로 낸다. 마지막 것은 되풀이한다."""

    name, title = "sample", "시험 작업"

    def __init__(self, clock, *states):
        self.clock, self.states, self.started = clock, list(states or ("ok",)), []

    def run(self, progress):
        self.started.append(self.clock())
        return JobResult(self.states.pop(0) if len(self.states) > 1 else self.states[0], error="받지 못했다")


@pytest.fixture
def server(repo, clock):
    """서버 하나를 (다시) 띄운다. 작업은 그 자리에서 끝난다."""
    def start(*schedules, spawn=lambda work: work()):
        return Scheduler(JobRunner(repo, clock, spawn=spawn), schedules, clock)

    return start


def minutes_until_next(scheduler, clock, job, *, limit=2000) -> int:
    """다음 실행까지 1분씩 지난 횟수."""
    before = len(job.started)
    for minute in range(1, limit):
        clock.advance(minutes=1)
        scheduler.tick()
        if len(job.started) > before:
            return minute
    raise AssertionError(f"{limit}분 안에 시작하지 않았다")


def test_job_starts_at_once_and_then_keeps_the_interval(server, clock, repo):
    job = _Job(clock)
    scheduler = server(Schedule(job, HOUR))
    scheduler.tick()
    scheduler.tick()
    assert len(job.started) == 1
    assert [minutes_until_next(scheduler, clock, job) for _ in range(2)] == [60, 60]
    assert repo.list_jobs()[0]["actor_name"] == "예약 실행"


def test_restart_does_not_reset_the_interval(server, clock):
    job = _Job(clock)
    server(Schedule(job, HOUR)).tick()
    clock.advance(minutes=50)
    again = server(Schedule(job, HOUR))
    again.tick()
    assert len(job.started) == 1 and minutes_until_next(again, clock, job) == 10


@pytest.mark.parametrize("state", ["failed", "partial"])
def test_failure_is_retried_with_growing_pauses_up_to_the_interval(server, clock, state):
    job = _Job(clock, state)
    scheduler = server(Schedule(job, timedelta(hours=3)))
    scheduler.tick()
    assert [minutes_until_next(scheduler, clock, job) for _ in range(7)] == [10, 20, 40, 80, 160, 180, 180]
    job.states = ["ok", state]
    assert [minutes_until_next(scheduler, clock, job) for _ in range(3)] == [180, 180, 10], "성공하면 처음부터 다시 센다"


def test_first_failure_never_waits_longer_than_the_interval(server, clock):
    job = _Job(clock, "failed")
    scheduler = server(Schedule(job, 5 * MINUTE))
    scheduler.tick()
    assert minutes_until_next(scheduler, clock, job) == 5


def test_run_that_keeps_dying_is_also_slowed_down(server, clock, repo):
    """메모리가 모자라 작업 도중에 서버가 죽는다면, 살아날 때마다 바로 시작해서는 서버를 계속 죽이게 된다."""
    job, started = _Job(clock), []
    scheduler = server(Schedule(job, DAY), spawn=lambda work: started.append(clock()))
    for _ in range(200):
        scheduler.tick()
        clock.advance(minutes=1)
    waits = [int((after - before) / MINUTE) for before, after in zip(started, started[1:])]
    assert waits == [10, 20, 40, 80] and repo.list_jobs()[0]["failures"] == 4
    alive = server(Schedule(job, DAY))
    assert minutes_until_next(alive, clock, job) == 110 and repo.list_jobs()[0]["failures"] == 0


def test_other_servers_do_not_start_what_is_already_running(server, clock):
    job = _Job(clock)
    other, inner = server(Schedule(job, HOUR)), job.run

    def run(progress):
        clock.advance(minutes=3)
        other.tick()
        return inner(progress)

    job.run = run
    server(Schedule(job, HOUR)).tick()
    other.tick()
    assert len(job.started) == 1


def test_run_started_by_a_person_counts(server, clock, repo):
    job = _Job(clock)
    scheduler = server(Schedule(job, HOUR))
    scheduler.tick()
    clock.advance(minutes=30)
    JobRunner(repo, clock).run(job, "admin")
    assert minutes_until_next(scheduler, clock, job) == 60


def test_record_from_a_clock_far_ahead_does_not_stop_the_schedule(server, clock, repo):
    future = "2099-01-01T00:00:00.000000Z"
    assert repo.claim_job("sample", "x", "x", future, future) and repo.finish_job("sample", "x", "ok", future, {}, "")
    job = _Job(clock)
    server(Schedule(job, HOUR)).tick()
    assert len(job.started) == 1


def test_each_job_keeps_its_own_time(server, clock):
    hourly, daily = _Job(clock), _Job(clock)
    daily.name = "daily"
    scheduler = server(Schedule(hourly, HOUR), Schedule(daily, DAY))
    for _ in range(3 * 60):
        scheduler.tick()
        clock.advance(minutes=1)
    assert (len(hourly.started), len(daily.started)) == (3, 1)


# --- 서버에서 도는 모습 ---------------------------------------------------------

@pytest.fixture
def shared(tmp_path, request):
    if TEST_DB_URL:
        return request.getfixturevalue("repo")
    return SqlInventoryRepository.from_url(f"sqlite:///{tmp_path / 'scheduler.db'}")


@pytest.mark.parametrize("trouble, level, traced", [(RepositoryBusyError("could not connect"), logging.WARNING, False),
                                                     (RuntimeError("bug"), logging.ERROR, True)])
def test_one_failed_check_does_not_end_the_schedule(shared, clock, monkeypatch, caplog, trouble, level, traced):
    ran, failed, original = threading.Event(), threading.Event(), shared.list_jobs

    def flaky():
        if not failed.is_set():
            failed.set()
            raise trouble
        return original()

    class Observed(_Job):
        def run(self, progress):
            ran.set()
            return JobResult("ok")

    monkeypatch.setattr(shared, "list_jobs", flaky)
    scheduler = Scheduler(JobRunner(shared, clock, spawn=lambda work: work()), [Schedule(Observed(clock), DAY)], clock, poll=timedelta(milliseconds=10))
    with caplog.at_level(logging.WARNING, logger="swinventory.jobs"):
        scheduler.start()
        assert ran.wait(10)
        scheduler.stop()
    (record,) = [r for r in caplog.records if r.name == "swinventory.jobs"]
    assert (record.levelno, record.exc_info is not None) == (level, traced)
    assert not any(t.name == THREAD for t in threading.enumerate())


def test_schedule_runs_only_while_the_server_is_up(shared, clock):
    ran = threading.Event()

    class Observed(_Job):
        def run(self, progress):
            ran.set()
            return JobResult("ok")

    app = create_app(shared, ApiSettings(admin_tokens=("adm",)), clock=clock, env={"SWINV_JWT_SECRET": "k" * 40}, schedules=[Schedule(Observed(clock), DAY)])
    assert not any(t.name == THREAD for t in threading.enumerate()) and not ran.is_set(), "앱을 만들기만 해서는 시작하지 않는다"
    with TestClient(app) as client:
        assert ran.wait(10) and client.get("/healthz").status_code == 200
    assert not any(t.name == THREAD for t in threading.enumerate())


# --- 설정 ---------------------------------------------------------------------

def planned(repo, clock, **env) -> list[tuple[str, timedelta | None]]:
    """도는 작업과 그 간격. 화면에서 정한 시각에 도는 것은 간격이 없다."""
    return [(s.job.name, s.every if isinstance(s, Schedule) else None) for s in schedules(ServerConfig.from_env(env), repo, clock, _Job(clock))]


def test_nothing_is_removed_unless_the_operator_asks(repo, clock):
    assert planned(repo, clock, SWINV_FEED_SYNC_HOURS="0") == []
    for name in ("SNAPSHOT", "EVENT", "HOST", "TOKEN"):
        assert planned(repo, clock, SWINV_FEED_SYNC_HOURS="0", **{f"SWINV_PRUNE_{name}_DAYS": "90"}) == [("prune", DAY)]


def test_the_feeds_follow_the_screen_unless_the_server_sets_an_interval(repo, clock):
    assert planned(repo, clock) == planned(repo, clock, SWINV_FEED_SYNC_HOURS="") == [("sample", None)]
    assert planned(repo, clock, SWINV_FEED_SYNC_HOURS="6") == [("sample", 6 * HOUR)]


def test_each_period_applies_to_its_own_history():
    env = {"SWINV_PRUNE_SNAPSHOT_DAYS": "2", "SWINV_PRUNE_EVENT_DAYS": "3", "SWINV_PRUNE_HOST_DAYS": "4", "SWINV_PRUNE_TOKEN_DAYS": "5"}
    assert ServerConfig.from_env(env).retention() == Retention(snapshots=2, events=3, hosts=4, tokens=5)


def test_configured_cleanup_removes_only_what_was_named(tmp_path, repo, clock):
    url = TEST_DB_URL or f"sqlite:///{tmp_path / 'app.db'}"
    stored = repo if TEST_DB_URL else SqlInventoryRepository.from_url(url, box=DATA_BOX)
    clock.now = datetime.now(timezone.utc) - timedelta(days=10)  # 서버는 실제 시각을 쓴다
    IngestService(stored, clock).ingest(make_snapshot(host_id="gone", at=clock.now))
    app = create_app_from_env({"SWINV_DB_URL": url, "SWINV_SECRET_KEY": DATA_KEY, "SWINV_READ_TOKENS": "r" * 32,
                               "SWINV_PRUNE_SNAPSHOT_DAYS": "2", "SWINV_PRUNE_EVENT_DAYS": "365", "SWINV_FEED_SYNC_HOURS": "0"})
    with TestClient(app):
        for _ in range(500):
            if (runs := JobRunner(stored, lambda: datetime.now(timezone.utc)).status()) and runs[0]["state"] != "running":
                break
            threading.Event().wait(0.02)
    assert [(run["name"], run["state"], run["detail"]) for run in runs] == [("prune", "ok", {"snapshots": 1, "events": 0, "hosts": 0})]
    assert [host["host_id"] for host in stored.list_hosts()] == ["gone"]


def test_server_downloads_the_feeds_on_the_configured_interval(tmp_path, repo, monkeypatch):
    """화면의 단추와 같은 작업이어야 사람이 시작한 실행도 간격에 들고, 화면이 예약 실행의 진행과 결과를 보인다."""
    monkeypatch.setattr(FeedSyncJob, "run", lambda self, progress: JobResult("ok", {"feeds": []}))
    env = {"SWINV_DB_URL": TEST_DB_URL or f"sqlite:///{tmp_path / 'app.db'}", "SWINV_SECRET_KEY": DATA_KEY, "SWINV_READ_TOKENS": "r" * 32}

    def last_run(**settings):
        with TestClient(create_app_from_env({**env, **settings}), headers={"Authorization": f"Bearer {'r' * 32}"}) as client:
            for _ in range(500):
                job = client.get("/v1/vulnerability-feeds").json()["job"]
                if not settings or job and job["state"] != "running":
                    return job
                threading.Event().wait(0.02)

    assert last_run() is None
    job = last_run(SWINV_FEED_SYNC_HOURS="24")
    assert (job["state"], job["actor_name"]) == ("ok", "예약 실행")


@pytest.mark.parametrize("name, low", [("SWINV_PRUNE_SNAPSHOT_DAYS", 2), ("SWINV_PRUNE_EVENT_DAYS", 1), ("SWINV_PRUNE_HOST_DAYS", 1), ("SWINV_PRUNE_TOKEN_DAYS", 1)])
def test_zero_days_is_not_mistaken_for_off(name, low):
    """0 을 '지우지 않음'으로 적은 운영자의 이력을 모두 지우면 되돌릴 수 없다."""
    with pytest.raises(ConfigError, match="비워 두세요"):
        ServerConfig.from_env({name: "0"})
    with pytest.raises(ConfigError, match=f"{low}~"):
        ServerConfig.from_env({name: str(low - 1)})
    ServerConfig.from_env({name: str(low)})
