"""화면 요청과 따로 도는 작업: 한 번에 하나만 실행, 결과·실패 기록, 끊긴 실행의 인계."""
from __future__ import annotations

import logging
import queue
import threading
from contextvars import ContextVar
from datetime import timedelta

import pytest
from sqlalchemy import text

from swinventory.server.jobs import Job, JobResult, JobRunner, _in_thread
from swinventory.server.repo.errors import RepositoryBusyError
from swinventory.server.repo.sql import SqlInventoryRepository
from tests.server.conftest import TEST_DB_URL


class _Job(Job):
    name, title = "sample", "시험 작업"

    def __init__(self, body=lambda progress: JobResult("ok")):
        self.body = body

    def run(self, progress):
        return self.body(progress)


@pytest.fixture
def runner(repo, clock):
    return JobRunner(repo, clock, spawn=lambda work: work())


def _only(runner) -> dict:
    (row,) = runner.status()
    return row


def test_result_is_recorded_and_the_last_success_survives_a_failure(runner, clock):
    assert runner.status() == []
    assert runner.run(_Job(lambda p: JobResult("ok", {"records": 3})), "admin-a").state == "ok"
    first = _only(runner)
    assert (first["name"], first["state"], first["actor_name"], first["detail"], first["error"]) == ("sample", "ok", "admin-a", {"records": 3}, "")
    assert first["started_at"] == first["finished_at"] == first["last_success_at"] == "2026-11-05T00:00:00.000000Z"
    clock.advance(hours=1)
    runner.run(_Job(lambda p: JobResult("failed", error="시간 초과")), "서버 명령")
    second = _only(runner)
    assert (second["state"], second["error"], second["actor_name"]) == ("failed", "시간 초과", "서버 명령")
    assert second["last_success_at"] == first["last_success_at"] and second["finished_at"] == "2026-11-05T01:00:00.000000Z"


def test_unexpected_error_is_logged_but_not_shown(runner, caplog):
    def body(progress):
        raise RuntimeError("password=hunter2")

    with caplog.at_level(logging.ERROR):
        assert runner.run(_Job(body), "admin").state == "failed"
    assert "hunter2" not in str(runner.status()), "예외 문구에는 값이 들어 있을 수 있다"
    assert "시험 작업" in caplog.text and "RuntimeError" in caplog.text, "원인은 서버 로그에서 찾을 수 있어야 한다"


def test_second_run_is_refused_while_the_first_is_running(runner):
    seen = []

    def body(progress):
        progress({"done": 1})
        seen.append((runner.run(_Job(), "b"), runner.start(_Job(), "c"), _only(runner)["state"], _only(runner)["detail"]))
        return JobResult("ok")

    assert runner.run(_Job(body), "a").state == "ok"
    assert seen == [(None, False, "running", {"done": 1})]
    assert _only(runner)["actor_name"] == "a" and runner.run(_Job(), "b").state == "ok", "끝나면 다시 실행할 수 있다"


def test_reservation_is_part_of_the_callers_transaction(repo, clock):
    """시작했다는 감사 기록과 실행 권리는 함께 남거나 함께 취소된다."""
    spawned = []
    runner = JobRunner(repo, clock, spawn=spawned.append)
    with pytest.raises(RuntimeError), repo.transaction():
        assert runner.reserve(_Job(), "a") is not None
        raise RuntimeError("감사 기록 실패")
    assert runner.status() == [] and spawned == []
    with repo.transaction():
        begin = runner.reserve(_Job(), "a")
    assert _only(runner)["state"] == "running" and spawned == [], "커밋하기 전에 시작하면 작업이 자기 실행 기록을 찾지 못한다"
    assert runner.reserve(_Job(), "b") is None and runner.start(_Job(), "b") is False
    begin()
    [work] = spawned
    work()
    assert _only(runner)["state"] == "ok"


def test_a_replaced_run_stops_even_inside_a_job_that_handles_errors(repo, clock):
    runner = JobRunner(repo, clock, lease=timedelta(minutes=5), spawn=lambda work: work())
    went_on = []

    def body(progress):
        clock.advance(minutes=6)
        assert runner.run(_Job(), "b").state == "ok"
        try:
            progress({"page": 2})
        except Exception:  # noqa: BLE001 - 단계 하나의 실패를 넘기고 계속하는 작업
            pass
        went_on.append(True)
        return JobResult("ok")

    assert runner.run(_Job(body), "a") is None and went_on == []


def test_a_replaced_run_that_never_reports_progress_has_no_result(repo, clock):
    """정리처럼 진행 상황을 알리지 않는 작업은 다 끝내고서야 다른 실행이 넘겨받은 것을 안다."""
    runner = JobRunner(repo, clock, lease=timedelta(minutes=5))

    def body(progress):
        clock.advance(minutes=6)
        return runner.run(_Job(), "b")

    assert runner.run(_Job(body), "a") is None and _only(runner)["actor_name"] == "b"


def test_long_names_and_errors_are_cut_to_fit(runner):
    """칸보다 길어 저장하지 못하면 끝난 작업이 신호가 끊긴 것으로 남는다."""
    assert runner.run(_Job(lambda p: JobResult("failed", error="가" * 600)), "이름" * 200).state == "failed"
    row = _only(runner)
    assert (row["state"], len(row["actor_name"]), len(row["error"])) == ("failed", 200, 500)


def test_status_does_not_show_the_execution_key(runner):
    runner.run(_Job(), "a")
    assert "owner" not in _only(runner)


def test_run_whose_process_died_is_taken_over_and_can_no_longer_write(repo, clock):
    runner = JobRunner(repo, clock, lease=timedelta(minutes=5), spawn=lambda work: work())
    states = []

    def body(progress):
        clock.advance(minutes=4)
        progress({"page": 1})        # 살아 있다는 신호
        clock.advance(minutes=4)
        states.append((_only(runner)["state"], runner.run(_Job(), "b")))
        clock.advance(minutes=2)     # 신호가 5분 넘게 끊겼다
        states.append((_only(runner)["state"], runner.run(_Job(lambda p: JobResult("ok", {"by": "b"})), "b").state))
        progress({"page": 2})
        raise AssertionError("넘겨준 실행은 계속하지 않는다")

    assert runner.run(_Job(body), "a") is None
    assert states == [("running", None), ("interrupted", "ok")]
    row = _only(runner)
    assert (row["state"], row["actor_name"], row["detail"]) == ("ok", "b", {"by": "b"}), "늦게 끝난 실행이 새 결과를 덮지 않는다"


def test_run_left_by_a_clock_that_was_ahead_does_not_block_the_next(repo, clock):
    """시계가 앞선 채 켜진 서버가 작업 도중에 죽었다. 남은 신호의 시각이 될 때까지 기다리면 그동안 아무도 작업을 시작하지 못한다."""
    dies, runner = JobRunner(repo, clock, spawn=lambda work: None), JobRunner(repo, clock)
    clock.advance(hours=9)
    assert dies.start(_Job(), "a")
    clock.advance(hours=-9)
    assert _only(runner)["state"] == "interrupted" and runner.run(_Job(), "b").state == "ok"


def test_clocks_of_two_servers_may_differ_a_little(repo, clock):
    runner = JobRunner(repo, clock, lease=timedelta(minutes=5), spawn=lambda work: None)
    clock.advance(minutes=4)
    assert runner.start(_Job(), "a")
    clock.advance(minutes=-4)
    assert _only(runner)["state"] == "running" and not runner.start(_Job(), "b")


def test_replaced_run_cannot_write_while_the_new_one_is_running(repo):
    at = [f"2026-11-05T0{hour}:00:00.000000Z" for hour in range(4)]
    assert repo.claim_job("sample", "old", "a", at[0], at[0]) and repo.claim_job("sample", "new", "b", at[2], at[1])
    assert not repo.touch_job("sample", "old", at[3], {"page": 9})
    assert not repo.finish_job("sample", "old", "failed", at[3], {}, "늦은 실패")
    (row,) = repo.list_jobs()
    assert (row["state"], row["owner"], row["detail"], row["heartbeat_at"]) == ("running", "new", {}, at[2])
    assert repo.finish_job("sample", "new", "ok", at[3], {"page": 1}, "")


def test_background_work_does_not_inherit_the_request_context():
    marker, seen = ContextVar("marker", default="없음"), queue.Queue()
    marker.set("요청의 트랜잭션")
    _in_thread(lambda: seen.put(marker.get()))
    assert seen.get(timeout=5) == "없음"


@pytest.fixture
def shared(tmp_path, clock, request):
    """여러 연결이 실제로 경합하는 저장소."""
    if TEST_DB_URL:
        return request.getfixturevalue("repo")
    return SqlInventoryRepository.from_url(f"sqlite:///{tmp_path / 'jobs.db'}")


def test_only_one_of_many_simultaneous_starts_wins(shared, clock):
    for round_ in range(5):
        gate, release, won = threading.Barrier(8), threading.Event(), []

        def start():
            gate.wait()
            result = JobRunner(shared, clock).run(_Job(lambda p: (release.wait(10), JobResult("ok"))[1]), "x")
            if result is None:
                won.append(None)
                if len(won) == 7:
                    release.set()

        threads = [threading.Thread(target=start) for _ in range(8)]
        [t.start() for t in threads]
        [t.join(20) for t in threads]
        assert len(won) == 7, f"{round_}회차: 하나만 실행돼야 한다"


def test_a_long_run_keeps_signalling_even_after_one_signal_fails(shared, clock, monkeypatch, caplog):
    """진행 상황을 알리지 않는 긴 작업도 신호가 이어져야 다른 실행이 넘겨받지 않는다."""
    touch, trouble = shared.touch_job, [RepositoryBusyError("연결이 끊겼다")]

    def flaky(*args):
        if trouble:
            raise trouble.pop()
        return touch(*args)

    def body(progress):
        clock.advance(minutes=1)
        for _ in range(100):  # 2초. 신호는 lease 안에 여러 번 와야 한 번 놓쳐도 빼앗기지 않는다
            if (row := _only(runner))["heartbeat_at"] == "2026-11-05T00:01:00.000000Z":
                return JobResult("ok", {"seen": row["state"]})
            threading.Event().wait(0.02)
        raise AssertionError("신호가 남지 않았다")

    monkeypatch.setattr(shared, "touch_job", flaky)
    runner = JobRunner(shared, clock, lease=timedelta(seconds=2))
    with caplog.at_level(logging.WARNING, logger="swinventory.jobs"):
        assert runner.run(_Job(body), "a") == JobResult("ok", {"seen": "running"})
    assert [record.levelname for record in caplog.records if "실행 신호를 남기지 못했다" in record.message] == ["WARNING"]


def test_background_run_reports_its_result_after_the_caller_returned(shared, clock):
    done = threading.Event()

    def body(progress):
        progress({"step": 1})
        return JobResult("ok", {"step": 2})

    class Observed(_Job):
        def run(self, progress):
            try:
                return super().run(progress)
            finally:
                done.set()

    runner = JobRunner(shared, clock)
    assert runner.start(Observed(body), "admin") is True
    assert done.wait(10)
    for _ in range(200):
        if _only(runner)["state"] == "ok":
            break
        threading.Event().wait(0.02)
    assert _only(runner)["detail"] == {"step": 2}


@pytest.mark.skipif(not (TEST_DB_URL or "").startswith("postgresql"), reason="제한 시간은 PostgreSQL 에만 있다")
def test_jobs_run_without_the_statement_time_limit(repo, clock):
    def limit():
        with repo._conn() as c:
            return c.execute(text("SHOW statement_timeout")).scalar_one()

    seen = []

    def body(progress):
        seen.append(limit())
        with repo.transaction():
            seen.append(limit())
        return JobResult("ok")

    JobRunner(repo, clock).run(_Job(body), "x")
    assert seen == ["0", "0"] and limit() == "30s", "화면 요청의 제한은 그대로다"
