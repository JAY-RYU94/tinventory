"""개요 가운데 서버 운영에 필요한 부분: 정리·동기화 작업의 마지막 결과와 취약점 자료의 나이."""
from __future__ import annotations

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.feeds.schedule import DailySync, Plan
from swinventory.server.feeds.sync import FeedSyncJob
from swinventory.server.jobs import Job, JobResult, JobRunner
from swinventory.server.scheduler import Schedule
from swinventory.server.timeutil import normalize_ts

READ = {"Authorization": "Bearer rd"}
T0 = "2026-11-05T00:00:00.000000Z"


class _Job(Job):
    name, title = "prune", "시험 작업"

    def __init__(self, state="ok", error=""):
        self.result = JobResult(state, {"snapshots": 3}, error)

    def run(self, progress):
        return self.result


@pytest.fixture
def overview(repo, clock):
    def read(*schedules) -> dict:
        app = create_app(repo, ApiSettings(read_tokens=("rd",)), clock=clock, env={"SWINV_JWT_SECRET": "k" * 40}, schedules=schedules)
        response = TestClient(app).get("/v1/overview", headers=READ)
        assert response.status_code == 200, response.text
        return response.json()

    return read


def test_nothing_is_shown_before_anything_has_run(overview):
    assert (overview()["jobs"], overview()["feeds"]) == ([], [])


def test_last_result_of_each_job_is_shown(overview, repo, clock):
    runner = JobRunner(repo, clock)
    runner.run(_Job(), "서버 명령")
    assert overview()["jobs"] == [{"name": "prune", "state": "ok", "started_at": T0, "finished_at": T0, "last_success_at": T0,
                                   "detail": {"snapshots": 3}, "error": "", "failures": 0, "problem": None}]
    clock.advance(days=1)
    runner.run(_Job("failed", "DB 가 응답하지 않습니다."), "예약 실행")
    (job,) = overview()["jobs"]
    assert (job["problem"], job["error"], job["last_success_at"], job["failures"]) == ("failed", "DB 가 응답하지 않습니다.", T0, 1)


def test_run_that_died_is_a_problem_but_a_running_one_is_not(overview, repo, clock):
    assert repo.claim_job("prune", "x", "예약 실행", T0, T0)
    assert overview()["jobs"][0]["problem"] is None
    clock.advance(minutes=6)
    assert (overview()["jobs"][0]["state"], overview()["jobs"][0]["problem"]) == ("interrupted", "interrupted")


def test_scheduled_job_that_stopped_succeeding_is_overdue(overview, repo, clock):
    """예약해 둔 정리가 돌지 않으면 실패 기록도 남지 않는다. 마지막으로 성공한 지 얼마나 됐는지로만 알 수 있다."""
    JobRunner(repo, clock).run(_Job(), "예약 실행")
    daily = Schedule(_Job(), timedelta(days=1))
    clock.advance(days=1, hours=23)
    assert overview(daily)["jobs"][0]["problem"] is None
    clock.advance(hours=1)
    assert overview(daily)["jobs"][0]["problem"] == "overdue"
    assert overview()["jobs"][0]["problem"] is None, "예약하지 않은 작업은 언제 다시 돌아야 하는지 알 수 없다"
    now = normalize_ts(clock())
    assert repo.claim_job("prune", "x", "예약 실행", now, now)
    (job,) = overview(daily)["jobs"]
    assert (job["state"], job["problem"]) == ("running", "overdue"), "끝나지 않는 실행도 드러나야 한다"


def test_daily_sync_that_stopped_succeeding_is_overdue_unless_it_is_off(overview, repo, clock):
    """매일 정한 시각에 도는 동기화도 멈추면 실패 기록을 남기지 않는다. 관리자가 끈 것은 멈춘 것이 아니다."""
    class Sync(_Job):
        name = FeedSyncJob.name

    daily = DailySync(repo, clock, Sync())
    JobRunner(repo, clock).run(Sync(), "예약 실행")
    clock.advance(days=1, hours=23)
    assert overview(daily)["jobs"][0]["problem"] is None
    clock.advance(hours=1)
    assert overview(daily)["jobs"][0]["problem"] == "overdue"
    daily.change(Plan(enabled=False), None)
    assert overview(daily)["jobs"][0]["problem"] is None


def test_first_run_that_never_ends_is_overdue(overview, repo, clock):
    assert repo.claim_job("prune", "x", "예약 실행", T0, T0)
    clock.advance(days=2)
    assert repo.touch_job("prune", "x", normalize_ts(clock()))
    (job,) = overview(Schedule(_Job(), timedelta(days=1)))["jobs"]
    assert (job["state"], job["last_success_at"], job["problem"]) == ("running", None, "overdue")


@pytest.mark.parametrize("state, succeeded, problem", [
    ("ok", True, None), ("failed", True, "failed"), ("failed", False, "failed"), ("partial", True, None), ("partial", False, "stale"), ("disabled", False, None)])
def test_feed_that_is_not_arriving_is_a_problem(overview, repo, clock, state, succeeded, problem):
    if succeeded:
        repo.record_vulnerability_feed("nvd", "ok", T0, T0, "", "v1", 10)
    clock.advance(hours=1)
    repo.record_vulnerability_feed("nvd", state, "2026-11-05T01:00:00.000000Z", "2026-11-05T01:00:00.000000Z" if state == "ok" else None, "", "v1", 10)
    (feed,) = overview()["feeds"]
    assert (feed["source"], feed["state"], feed["problem"]) == ("nvd", state, problem)
    assert feed["age_seconds"] == (None if not succeeded else 0 if state == "ok" else 3600)


def test_old_feed_data_is_a_problem_even_if_the_last_attempt_succeeded(overview, repo, clock):
    repo.record_vulnerability_feed("cisa_kev", "ok", T0, T0, "", "v1", 10)
    clock.advance(days=7)
    assert overview()["feeds"] == [{"source": "cisa_kev", "state": "ok", "last_success_at": T0, "last_attempt_at": T0, "last_error": "",
                                    "age_seconds": 7 * 86400, "problem": None}]
    clock.advance(seconds=1)
    assert overview()["feeds"][0]["problem"] == "stale"
