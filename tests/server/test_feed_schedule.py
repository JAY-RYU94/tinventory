"""동기화 일정: 관리자가 화면에서 정한 시각에 하루 한 번 돌고, 실패한 자료만 다시 받는다. 서버가 여럿이거나 도중에 죽어도 한 번만 돈다."""
from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.config import ServerConfig
from swinventory.server.errors import CodedError
from swinventory.server.feeds.schedule import DailySync, Plan, PlanStore
from swinventory.server.feeds.sync import FeedSyncJob
from swinventory.server.jobs import JobResult, JobRunner
from swinventory.server.main import create_app_from_env, schedules
from swinventory.server.repo.sql import SqlInventoryRepository
from swinventory.server.scheduler import Schedule
from tests.server.conftest import DATA_BOX, DATA_KEY, TEST_DB_URL, Clock, put_setting
from tests.server.access import bearer, create_user, session

ALL = ["cisa_kev", "nvd", "osv", "nvd_cpe"]


class Sync(FeedSyncJob):
    """받지 않고 무엇을 받으려 했는지만 남긴다."""

    def run(self, progress):
        world = self._settings
        world.runs.append((self._clock(), tuple(self._only)))
        if world.during:
            world.during()
        return JobResult("partial" if world.failing else "ok", {"feeds": [{"source": s, "state": "failed" if s in world.failing else "ok"} for s in ALL]})


@pytest.fixture
def world():
    return SimpleNamespace(runs=[], failing=(), during=None)


@pytest.fixture
def server(repo, clock, world):
    """서버 하나를 (다시) 띄운다. 돌려주는 것은 1분마다 부르는 확인이다."""
    def start(spawn=lambda work: work(), repo=repo):
        schedule, runner = DailySync(repo, clock, Sync(repo, clock, world)), JobRunner(repo, clock, spawn=spawn)
        last = lambda: next((row for row in runner.status() if row["name"] == schedule.job.name), None)  # noqa: E731
        tick = lambda: schedule.start_if_due(runner, last(), clock())  # noqa: E731
        return SimpleNamespace(tick=tick, view=lambda: schedule.view(last()), schedule=schedule, runner=runner,
                               change=lambda revision=None, **fields: schedule.change(Plan(**fields), revision))
    return start


def test_defaults_wait_for_the_next_three_in_the_morning(server, world, clock):
    one = server()
    before = one.view()
    one.tick()
    assert one.view() == before and world.runs == []
    assert {k: before[k] for k in ("enabled", "time", "timezone", "retries", "state", "last_success_at", "next_run_at")} == {
        "enabled": True, "time": "03:00", "timezone": "Asia/Seoul", "retries": 3, "state": "idle", "last_success_at": None,
        "next_run_at": "2026-11-05T18:00:00.000000Z"}
    clock.advance(hours=17, minutes=59)
    one.tick()
    assert world.runs == []


def test_runs_once_then_catches_up_once_across_servers(server, world, clock):
    one, two = server(), server()
    one.tick()
    clock.advance(hours=18)
    one.tick(), two.tick()
    assert len(world.runs) == 1 and one.view()["state"] == "ok" and one.view()["last_success_at"] == "2026-11-05T18:00:00.000000Z"
    clock.advance(days=4, hours=1)
    again = server()
    again.tick(), two.tick(), one.tick()
    assert len(world.runs) == 2 and one.view()["next_run_at"] == "2026-11-10T18:00:00.000000Z"


def test_a_time_that_comes_during_a_manual_run_is_not_lost(server, world, clock):
    one, manual = server(), []
    one.tick()
    clock.advance(hours=18)
    by_hand = JobRunner(one.schedule._repo, clock, spawn=manual.append)
    assert by_hand.start(one.schedule.job, "admin")
    one.tick()
    assert world.runs == [] and one.view()["state"] == "idle" and one.view()["next_run_at"] == "2026-11-05T18:00:00.000000Z"
    manual.pop()()
    before = one.view()["last_success_at"]
    clock.advance(minutes=1)
    one.tick()
    assert before is None, "사람이 시작한 것은 일정의 상태를 바꾸지 않는다"
    assert len(world.runs) == 2 and one.view()["state"] == "ok"


def test_only_what_failed_is_tried_again_until_the_budget_is_used(server, world, clock):
    one, world.failing = server(), ("osv",)
    one.tick()
    clock.advance(days=1)
    for attempt in range(4):
        one.tick()
        state = one.view()
        assert (state["failed_sources"], state["retries_used"], state["last_success_at"]) == (["osv"], attempt, None)
        assert world.runs[-1][1] == (("osv",) if attempt else ("kev", "nvd", "osv"))
        if attempt < 3:
            assert state["state"] == "retry_wait"
            clock.advance(minutes=9, seconds=59)
            one.tick()
            assert len(world.runs) == attempt + 1
            clock.advance(seconds=1)
    assert (state["state"], state["next_run_at"]) == ("failed", "2026-11-06T18:00:00.000000Z")
    world.failing = ()
    clock.advance(hours=18)
    server().tick()
    assert world.runs[-1][1] == ("kev", "nvd", "osv") and one.view()["state"] == "ok"


def test_windows_judgement_is_retried_with_nvd(server, world, clock):
    one, world.failing = server(), ("nvd_cpe",)
    one.tick(), clock.advance(hours=18), one.tick()
    world.failing = ()
    clock.advance(minutes=10)
    one.tick()
    assert world.runs[-1][1] == ("nvd",) and one.view()["state"] == "ok"


def test_a_new_day_replaces_an_old_retry_with_a_full_run(server, world, clock):
    one, world.failing = server(), ("osv",)
    one.tick(), clock.advance(hours=18), one.tick()
    clock.advance(days=2)
    one.tick()
    assert world.runs[-1][1] == ("kev", "nvd", "osv") and one.view()["retries_used"] == 0


def test_a_failed_run_keeps_the_time_of_the_last_success(server, world, clock):
    """실패한 날에도 관리자는 지금 보이는 판정이 언제 받은 자료인지 알아야 한다."""
    one = server()
    one.tick(), clock.advance(hours=18), one.tick()
    succeeded = one.view()["last_success_at"]
    world.failing = ("osv",)
    clock.advance(days=1)
    one.tick()
    assert succeeded and (one.view()["state"], one.view()["last_success_at"]) == ("retry_wait", succeeded)


def test_what_an_administrator_changes_during_a_run_is_kept(server, world, clock):
    one = server()
    one.tick(), clock.advance(hours=18)

    def disable():
        assert one.view()["state"] == "running"
        one.change(one.view()["revision"], enabled=False)

    world.during, world.failing = disable, ("osv",)
    one.tick()
    after = one.view()
    assert (after["enabled"], after["next_run_at"], after["state"]) == (False, None, "failed")
    clock.advance(days=5)
    one.tick()
    assert len(world.runs) == 1


def test_no_retries_and_an_unexpected_error(server, world, clock):
    one = server()
    one.tick()
    one.change(one.view()["revision"], retries=0)
    clock.advance(hours=18)

    def broken():
        raise RuntimeError("private-value")

    world.during = broken
    one.tick()
    after = one.view()
    assert (after["state"], after["next_run_at"], after["failed_sources"]) == ("failed", "2026-11-06T18:00:00.000000Z", ALL)
    assert "private-value" not in json.dumps(after) + json.dumps(one.runner.status())


def test_a_run_cut_off_by_a_crash_is_taken_over_but_not_every_minute(server, world, clock):
    """main: 죽은 실행은 다음 서버가 이어받는다. 우리: 살아날 때마다 바로 시작하지는 않는다."""
    started = []
    dying = server(spawn=lambda work: started.append(clock()))
    dying.tick()
    clock.advance(hours=18)
    for _ in range(200):
        dying.tick()
        clock.advance(minutes=1)
    waits = [int((after - before) / timedelta(minutes=1)) for before, after in zip(started, started[1:])]
    assert waits == [10, 20, 40, 80]
    alive = server()
    shown = alive.view()
    assert shown["state"] == "failed" and shown["next_run_at"] > "2026-11-05T21:20"
    for _ in range(200):
        alive.tick()
        clock.advance(minutes=1)
    assert len(world.runs) == 1 and alive.view()["state"] == "ok"


@pytest.mark.parametrize("retries", [0, 3])
def test_a_restart_in_the_middle_does_not_use_up_the_retries(server, world, clock, retries):
    dying = server(spawn=lambda work: None)
    dying.tick()
    dying.change(None, retries=retries)
    clock.advance(hours=18)
    dying.tick()
    assert dying.view()["state"] == "running"
    clock.advance(minutes=10)
    alive = server()
    alive.tick()
    assert (alive.view()["state"], alive.view()["retries_used"], len(world.runs)) == ("ok", 0, 1)


def test_a_dead_run_does_not_look_alive_after_the_schedule_is_turned_off(server, world, clock):
    """꺼진 일정은 죽은 실행을 이어받지 않는다. 그래도 화면에 언제까지나 '실행 중'으로 남으면 안 된다."""
    dying = server(spawn=lambda work: None)
    dying.tick(), clock.advance(hours=18), dying.tick()
    dying.change(None, enabled=False)
    clock.advance(days=1)
    assert (dying.view()["state"], dying.view()["next_run_at"]) == ("failed", None)
    dying.change(None, enabled=True)
    dying.tick()
    assert dying.view()["next_run_at"] == "2026-11-07T18:00:00.000000Z"


@pytest.mark.parametrize("raw", ["{", "null", '{"enabled":true,"time":"03:00","timezone":"Mars/Base","retries":3}', '{"enabled":"yes"}'])
def test_a_stored_value_that_cannot_be_read_turns_the_schedule_off(server, world, clock, repo, raw):
    """값 하나가 깨졌다고 서버가 뜨지 않거나 설정 화면이 열리지 않으면 고칠 수도 없다."""
    repo.replace_setting(PlanStore.key, None, raw, "2026-11-05T00:00:00.000000Z")
    one = server()
    assert one.view()["enabled"] is False
    one.tick(), clock.advance(days=2), one.tick()
    assert world.runs == []
    one.change(one.view()["revision"], timezone="UTC")
    assert one.view()["enabled"] and one.view()["next_run_at"] == "2026-11-07T03:00:00.000000Z"


def test_a_plan_that_can_no_longer_be_read_only_stops_the_schedule(server, world, clock, repo):
    """잘 돌던 일정이 나중에 깨져도 때를 보는 일은 실패하지 않는다. 실패하면 1분마다 오류가 쌓인다."""
    one = server()
    one.tick()
    repo.replace_setting(PlanStore.key, None, "{", "2026-11-05T00:00:00.000000Z")
    clock.advance(days=2), one.tick()
    assert world.runs == [] and one.view()["enabled"] is False


def test_a_plan_that_can_be_read_again_gets_its_time_back(server, world, clock, repo):
    """시간대 자료가 없는 이미지로 처음 떴다가 고친 서버가, 켜져 있다고 보이면서 다음 때 없이 영영 돌지 않으면 안 된다."""
    repo.replace_setting(PlanStore.key, None, broken := "{", "2026-11-05T00:00:00.000000Z")
    server().tick()
    repo.replace_setting(PlanStore.key, broken, Plan().model_dump_json(), "2026-11-05T00:00:00.000000Z")
    one = server()
    one.tick()
    assert one.view()["next_run_at"] == "2026-11-05T18:00:00.000000Z"
    clock.advance(hours=18), one.tick()
    assert len(world.runs) == 1


def test_the_value_c9cdf51_stored_is_read(server, clock, repo):
    repo.replace_setting(PlanStore.key, None, json.dumps({"enabled": True, "time": "05:45", "timezone": "UTC", "retries": 1, "revision": 4, "next_run_at": "2026-11-05T05:45:00.000000Z",
                                                "last_attempt_at": None, "last_success_at": None, "state": "idle", "retries_used": 0, "failed_sources": []}), "2026-11-05T00:00:00.000000Z")
    shown = server().view()
    assert (shown["time"], shown["timezone"], shown["retries"], shown["next_run_at"]) == ("05:45", "UTC", 1, "2026-11-05T05:45:00.000000Z")


def test_a_second_administrator_does_not_overwrite_the_first(server):
    one = server()
    revision = one.view()["revision"]
    one.change(revision, time="04:00")
    with pytest.raises(CodedError) as refused:
        one.change(revision, time="05:00")
    assert refused.value.status_code == 409 and one.view()["time"] == "04:00"


def test_the_end_of_a_run_does_not_make_a_screen_stale(server, clock):
    """실행 상태까지 한 값에 두면 새벽에 한 번 돌 때마다, 열어 둔 화면의 저장이 409 가 된다."""
    one = server()
    one.tick()
    revision = one.view()["revision"]
    clock.advance(hours=18)
    one.tick()
    assert one.view()["state"] == "ok"
    one.change(revision, time="04:00")
    assert one.view()["time"] == "04:00"


def test_fewer_retries_end_a_wait_and_other_changes_do_not_move_it(server, world, clock):
    one, world.failing = server(), ("osv",)
    one.tick(), clock.advance(hours=18), one.tick(), clock.advance(minutes=10), one.tick()
    waiting = one.view()
    assert (waiting["state"], waiting["retries_used"]) == ("retry_wait", 1)
    one.change(None, retries=5)
    assert one.view()["next_run_at"] == waiting["next_run_at"] and one.view()["state"] == "retry_wait"
    one.change(None, retries=1)
    assert (one.view()["state"], one.view()["next_run_at"]) == ("failed", "2026-11-06T18:00:00.000000Z")


def test_dst():
    plan = Plan(time="01:30", timezone="America/New_York", retries=0)
    assert plan.next_daily(datetime.fromisoformat("2026-11-01T05:30:00Z")) == "2026-11-02T06:30:00.000000Z"
    assert Plan(time="02:30", timezone="America/New_York").next_daily(datetime.fromisoformat("2026-03-08T05:00:00Z")) == "2026-03-08T07:30:00.000000Z"


def test_servers_that_look_at_the_same_moment_start_one_run(tmp_path, clock, world, repo):
    """진짜 연결 여러 개로 같은 순간에 본다."""
    url = TEST_DB_URL or f"sqlite:///{tmp_path / 'many.db'}"
    repos = [SqlInventoryRepository.from_url(url, box=DATA_BOX) for _ in range(4)]
    schedules = [(DailySync(r, clock, Sync(r, clock, world)), JobRunner(r, clock, spawn=lambda work: work())) for r in repos]
    status = lambda runner: next(iter(runner.status()), None)  # noqa: E731
    for schedule, runner in schedules:
        schedule.start_if_due(runner, status(runner), clock())
    clock.advance(hours=18)
    for day in range(25):
        gate, errors = threading.Barrier(len(schedules)), []

        def look(schedule, runner):
            try:
                last = status(runner)
                gate.wait()
                schedule.start_if_due(runner, last, clock())
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=look, args=pair) for pair in schedules]
        [t.start() for t in threads], [t.join() for t in threads]
        assert not errors, errors
        assert len(world.runs) == day + 1, f"{day}일째에 {len(world.runs) - day}번 돌았다"
        clock.advance(days=1)
    for r in repos:
        r._engine.dispose()


def test_a_time_chosen_during_a_run_is_not_replaced_by_a_retry(server, world, clock):
    one, world.failing = server(), ("osv",)
    one.tick(), clock.advance(hours=18)
    world.during = lambda: one.change(None, time="04:00")
    one.tick()
    assert (one.view()["state"], one.view()["next_run_at"]) == ("failed", "2026-11-05T19:00:00.000000Z")


def test_a_change_made_while_the_ending_is_written_is_not_lost(server, world, clock, repo, monkeypatch):
    """끝난 상태를 읽고 쓰는 사이에 저장한 일정이 덮이면 관리자가 정한 시각에 돌지 않는다."""
    one, read, late = server(), repo.get_setting, []

    def interrupted(key):
        found = read(key)
        if key == PlanStore.key and '"state": "running"' in read(DailySync.KEY) and not late:
            late.append(key)
            one.change(None, time="04:00")
        return found

    one.tick(), clock.advance(hours=18)
    monkeypatch.setattr(repo, "get_setting", interrupted)
    one.tick()
    assert late and (one.view()["state"], one.view()["next_run_at"]) == ("ok", "2026-11-05T19:00:00.000000Z")


def test_a_run_that_ends_just_before_the_next_day_waits_for_that_day(server, world, clock):
    one, world.failing = server(), ("osv",)
    one.tick(), clock.advance(hours=18)
    world.during = lambda: clock.advance(hours=23, minutes=55)
    one.tick()
    assert (one.view()["state"], one.view()["next_run_at"]) == ("failed", "2026-11-06T18:00:00.000000Z")


def test_a_run_that_was_taken_over_does_not_write_its_own_ending(server, world, clock):
    late = []
    old = server(spawn=late.append)
    old.tick(), clock.advance(hours=18), old.tick()
    clock.advance(minutes=10)
    server().tick()
    done = old.view()
    assert done["state"] == "ok"
    world.failing = ("osv",)
    late.pop()()
    assert old.view() == done


@pytest.mark.parametrize("state, runs", [("ok", 1), ("retry_wait", 1), ("running", 2)])  # 도중에 죽은 것은 바로 이어받고, 그날의 때에 또 돈다
def test_a_clock_that_was_ahead_does_not_stop_the_schedule(server, world, clock, state, runs):
    """앞서 있던 시계가 남긴 때와 신호를 그대로 믿으면, 바로잡은 뒤 그날까지 아무 알림 없이 멈춘다."""
    world.failing = ("osv",) if state == "retry_wait" else ()
    ahead = server(spawn=(lambda work: None) if state == "running" else lambda work: work())
    ahead.tick(), clock.advance(days=365), ahead.tick()
    assert ahead.view()["state"] == state
    clock.advance(days=-364)
    before, world.failing = len(world.runs), ()
    one = server()
    for _ in range(24 * 60):
        one.tick(), clock.advance(minutes=1)
    assert [run[1] for run in world.runs[before:]] == [("kev", "nvd", "osv")] * runs
    assert (one.view()["state"], one.view()["next_run_at"]) == ("ok", "2026-11-07T18:00:00.000000Z")


def test_a_wrong_time_that_comes_back_is_corrected_again(server, clock, repo):
    """한 번 고친 때라고 그냥 두면, 같은 때가 다시 남았을 때 서버를 다시 띄울 때까지 멈춘다."""
    one = server()
    one.tick()
    for _ in range(2):
        put_setting(repo, DailySync.KEY, json.dumps({**json.loads(repo.get_setting(DailySync.KEY)), "next_run_at": "2099-01-01T18:00:00.000000Z"}))
        for _ in range(25):
            one.tick(), clock.advance(hours=1)
        assert one.view()["state"] == "ok" and one.view()["next_run_at"] < "2026-11-08"


@pytest.mark.parametrize("behind, failing, most", [
    (timedelta(minutes=1), (), 1), (timedelta(minutes=1), ("nvd",), 4), (timedelta(days=3), (), 3), (timedelta(days=3), ("nvd",), 12)])
def test_servers_whose_clocks_disagree_do_not_keep_restarting_each_other(repo, world, clock, behind, failing, most):
    """느린 서버가 다른 서버의 다음 때를 틀렸다고 고칠 때마다 새로 돌면, 받는 곳에 쉬지 않고 묻게 된다."""
    world.failing = failing
    slow = Clock(clock() - behind)
    servers = [(DailySync(repo, at, Sync(repo, at, world)), JobRunner(repo, at, spawn=lambda work: work()), at) for at in (clock, slow)]
    for _ in range(24 * 60):
        for schedule, runner, at in servers:
            schedule.start_if_due(runner, next(iter(runner.status()), None), at())
            at.advance(minutes=1)
    assert 1 <= len(world.runs) <= most, f"하루에 {len(world.runs)}번 돌았다"


def test_a_time_chosen_while_a_wrong_one_is_corrected_is_kept(server, clock, repo, monkeypatch):
    one, read, late = server(), repo.get_setting, []

    def interrupted(key):
        found = read(key)
        if key == DailySync.KEY and not late:
            late.append(key)
            one.change(None, time="04:00")
        return found

    one.tick(), clock.advance(days=365), one.tick(), clock.advance(days=-364)
    monkeypatch.setattr(repo, "get_setting", interrupted)
    one.tick()
    assert late and one.view()["next_run_at"] == "2026-11-06T19:00:00.000000Z"


@pytest.mark.parametrize("turned_on", [False, True])
@pytest.mark.parametrize("key", [PlanStore.key, DailySync.KEY])
def test_a_switch_thrown_while_the_scheduler_looks_is_not_undone(server, repo, monkeypatch, key, turned_on):
    """일정과 상태를 따로 읽는 사이에 켜거나 끄면 둘이 어긋나 보인다. 그것을 틀린 때로 보고 고치면 꺼진 일정에 다음 실행이 남는다."""
    one, read = server(), repo.get_setting
    one.tick(), one.change(None, enabled=not turned_on)

    def interrupted(wanted):
        found = read(wanted)
        if wanted == key:
            monkeypatch.undo()
            one.change(None, enabled=turned_on)
        return found

    monkeypatch.setattr(repo, "get_setting", interrupted)
    one.tick()
    assert repo.get_setting == read, "바꾸는 일이 끼어들었어야 한다"
    assert one.view()["next_run_at"] == ("2026-11-05T18:00:00.000000Z" if turned_on else None)


# ---- 조회와 저장

URL = "/v1/settings/vulnerability-sync"
PLAN = {"enabled": True, "time": "05:45", "timezone": "UTC", "retries": 1}


@pytest.fixture
def site(repo, clock, world):
    def open_site(**settings):
        settings = ApiSettings(ingest_tokens=("ing",), read_tokens=("rd",), admin_tokens=("ad",), **settings)
        client = TestClient(create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": "k" * 40}, feed_sync=Sync(repo, clock, world)))
        create_user(client, "chief", "admin")
        return client, session(client, "chief")
    return open_site


def test_every_reader_sees_the_plan_and_reading_does_not_store_it(site, repo):
    client, chief = site()
    shown = client.get(URL, headers=bearer("rd")).json()
    assert shown == {"enabled": True, "time": "03:00", "timezone": "Asia/Seoul", "retries": 3, "revision": shown["revision"], "fixed_hours": None,
                     "next_run_at": "2026-11-05T18:00:00.000000Z", "last_attempt_at": None, "last_success_at": None,
                     "state": "idle", "retries_used": 0, "failed_sources": []}
    assert repo.get_setting(PlanStore.key) is repo.get_setting(DailySync.KEY) is None
    create_user(client, "asker", "request")
    for headers in (session(client, "asker"), bearer("ing")):
        assert client.get(URL, headers=headers).status_code == 403


def test_a_run_that_starts_while_the_screen_reads_does_not_look_dead(file_repo, server, clock, world):
    """화면이 실행 기록을 읽은 뒤에 예약 실행이 시작된다. 일정의 상태만 그 뒤의 것으로 읽으면 방금 시작한 것이 '실패' 로 보인다."""
    client = TestClient(create_app(file_repo, ApiSettings(ingest_tokens=("ing",), read_tokens=("rd",), admin_tokens=("ad",)), clock=clock,
                                   env={"SWINV_JWT_SECRET": "k" * 40}, feed_sync=Sync(file_repo, clock, world)))
    other = server(spawn=lambda _: None, repo=file_repo)
    other.tick()
    clock.advance(hours=18)
    starting = threading.Thread(target=other.tick)

    @event.listens_for(file_repo._engine, "after_cursor_execute")
    def start_after_the_runs_are_read(_conn, _cursor, statement, *_):
        if "FROM job_runs" in statement and starting.ident is None:
            starting.start()
            starting.join(1)  # SQLite 에서는 읽기가 끝나야 저장된다

    state = lambda: client.get(URL, headers=bearer("rd")).json()["state"]  # noqa: E731
    assert state() == "idle"
    starting.join(30)
    assert state() == "running"


def test_only_a_signed_in_administrator_changes_the_plan_and_it_is_recorded(site):
    client, chief = site()
    revision = client.get(URL, headers=chief).json()["revision"]
    body = {**PLAN, "expected_revision": revision}
    [user] = client.get("/v1/users", headers=chief).json()
    issued = client.post("/v1/tokens", headers=chief, json={"name": "batch", "role": "admin", "user_id": user["id"]}).json()["access_token"]
    for headers in (bearer("rd"), bearer("ad"), bearer(issued)):
        assert client.put(URL, headers=headers, json=body).status_code == 403
    saved = client.put(URL, headers=chief, json=body)
    assert saved.status_code == 200 and {**PLAN, "next_run_at": "2026-11-05T05:45:00.000000Z"}.items() <= saved.json().items()
    assert client.get(URL, headers=bearer("rd")).json() == saved.json()
    [entry] = [row for row in client.get("/v1/audit", headers=chief).json()["items"] if row["action"] == "settings.vulnerability_sync"]
    assert (entry["actor_name"], entry["target_type"], entry["target_id"]) == ("chief", "setting", "vulnerability_sync")
    stale = client.put(URL, headers=chief, json={**body, "time": "06:00"})
    assert stale.status_code == 409 and stale.json()["code"] == "setting_changed"
    assert client.get(URL, headers=chief).json()["time"] == "05:45"


@pytest.mark.parametrize("field, value", [("time", "24:00"), ("time", "1:15"), ("time", "03:00\n"), ("timezone", "Fake/Invalid"), ("timezone", "../private"), ("timezone", "Asia"),
                                          ("timezone", ""), ("retries", -1), ("retries", 6), ("retries", True), ("enabled", "yes"),
                                          ("last_success_at", "2026-01-01T00:00:00Z"), ("time", None)])
def test_what_cannot_be_a_plan_is_refused(site, field, value):
    client, chief = site()
    body = {**PLAN, field: value}
    if value is None:
        del body[field]
    assert client.put(URL, headers=chief, json=body).status_code == 422
    assert client.get(URL, headers=chief).json()["time"] == "03:00"


# ---- 환경변수로 정한 간격

@pytest.mark.parametrize("raw, expected", [("", DailySync), ("0", None), ("6", Schedule)])
def test_the_interval_in_the_environment_replaces_the_plan(repo, clock, world, raw, expected):
    planned = schedules(ServerConfig.from_env({"SWINV_FEED_SYNC_HOURS": raw}), repo, clock, Sync(repo, clock, world))
    assert [type(schedule) for schedule in planned] == [expected] * (expected is not None)


@pytest.mark.parametrize("hours", [0, 6])
def test_a_plan_that_would_not_be_used_is_not_changed(site, hours):
    client, chief = site(feed_sync_hours=hours)
    shown = client.get(URL, headers=chief).json()
    refused = client.put(URL, headers=chief, json={**PLAN, "expected_revision": shown["revision"]})
    assert shown["fixed_hours"] == hours and (refused.status_code, refused.json()["code"]) == (409, "schedule_fixed")
    assert client.get(URL, headers=chief).json() == shown


def test_a_new_server_does_not_ask_outside_before_the_first_time_comes(tmp_path, repo, monkeypatch):
    """처음 띄우거나 올린 뒤 첫 시각까지는, 밖으로 보내면 안 되는 곳에서 끌 시간이다."""
    ran = threading.Event()
    monkeypatch.setattr(FeedSyncJob, "run", lambda self, progress: ran.set() or JobResult("ok", {"feeds": []}))
    env = {"SWINV_DB_URL": TEST_DB_URL or f"sqlite:///{tmp_path / 'app.db'}", "SWINV_SECRET_KEY": DATA_KEY, "SWINV_READ_TOKENS": "r" * 32}
    stored = SqlInventoryRepository.from_url(env["SWINV_DB_URL"], box=DATA_BOX)
    with TestClient(create_app_from_env(env), headers=bearer("r" * 32)) as client:
        for _ in range(500):
            if stored.get_setting(DailySync.KEY):
                break
            threading.Event().wait(0.02)
        body = client.get("/v1/vulnerability-feeds").json()
        assert client.get(URL).json()["state"] == "idle" and (body["feeds"], body["job"]) == ([], None)
    assert json.loads(stored.get_setting(DailySync.KEY))["next_run_at"] and not ran.is_set()
    stored._engine.dispose()
