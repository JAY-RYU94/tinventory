"""보존 기간 정리: 결과가 실행 기록에 남고, 끝난 토큰과 로그인·로그인 실패 행이 끝없이 쌓이지 않는다."""
from __future__ import annotations

import json
import logging

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.cli import main
from swinventory.server.config import ServerConfig
from swinventory.server.jobs import JobRunner
from swinventory.server.main import schedules
from swinventory.server.repo import schema as S
from swinventory.server.repo.base import RepositoryBusyError
from tests.server.access import PASSWORD, STATIC, bearer, create_user, listed_tokens, session
from tests.server.conftest import dpkg, make_snapshot

ADMIN = bearer(STATIC["admin"])

pytestmark = pytest.mark.usefixtures("quick_passwords")


@pytest.fixture
def client(repo, clock):
    return TestClient(create_app(repo, ApiSettings(admin_tokens=(STATIC["admin"],)), clock=clock, env={"SWINV_JWT_SECRET": "k" * 40}))


def prune(repo, clock, *args) -> int:
    return main(["prune", *args], repo=repo, now=clock)


def last_run(repo, clock) -> dict:
    (row,) = JobRunner(repo, clock).status()
    return row


def test_result_of_the_command_is_recorded(repo, service, clock, capsys, caplog):
    service.ingest(make_snapshot(packages=[dpkg("bash", "1")]))
    clock.advance(days=40)
    with caplog.at_level(logging.INFO, logger="swinventory.jobs"):
        assert prune(repo, clock, "--snapshot-days", "30") == 0
    assert caplog.messages == ["보존 기간 정리: snapshots 1, events 0, hosts 0"], "실행 기록은 다음 실행이 덮어쓴다"
    row = last_run(repo, clock)
    assert (row["name"], row["state"], row["actor_name"], row["error"]) == ("prune", "ok", "서버 명령", "")
    assert row["detail"] == json.loads(capsys.readouterr().out) == {"snapshots": 1, "events": 0, "hosts": 0}


def test_failure_is_recorded_and_reported(repo, clock, capsys, monkeypatch):
    def broken(*_, **__):
        raise RepositoryBusyError("connection to 10.0.0.5 lost, password=hunter2")

    monkeypatch.setattr(repo, "prune", broken)
    assert prune(repo, clock, "--snapshot-days", "30") == 1
    captured, row = capsys.readouterr(), last_run(repo, clock)
    assert captured.out == "" and "서버 로그" in captured.err and "hunter2" not in captured.err
    assert (row["state"], row["finished_at"], row["last_success_at"]) == ("failed", "2026-11-05T00:00:00.000000Z", None)


def test_command_does_not_run_beside_another_cleanup(repo, service, clock, capsys):
    service.ingest(make_snapshot())
    clock.advance(days=40)
    now = "2026-12-15T00:00:00.000000Z"
    assert repo.claim_job("prune", "other", "예약 실행", now, now)
    assert prune(repo, clock, "--snapshot-days", "30") == 0
    captured = capsys.readouterr()
    assert captured.out == "" and "이미 실행 중" in captured.err
    assert count(repo, S.snapshots) == 1 and last_run(repo, clock)["actor_name"] == "예약 실행"


@pytest.mark.parametrize("days", ["nan", "inf", "36501", "-0.5"])
def test_impossible_periods_are_refused_before_anything_is_removed(repo, clock, capsys, days):
    assert prune(repo, clock, "--token-days", days) == 2
    assert "0~36500" in capsys.readouterr().err and JobRunner(repo, clock).status() == []


def test_scheduled_cleanup_waits_until_silent_hosts_had_time_to_come_back(repo, service, clock):
    """이 서버가 꺼져 있었거나 닿지 않았으면 모든 호스트가 함께 조용하다. 다시 켜자마자 지우면 태그와 승인까지 모두 잃는다."""
    periods = {"SWINV_PRUNE_HOST_DAYS": "30", "SWINV_PRUNE_SNAPSHOT_DAYS": "2", "SWINV_FEED_SYNC_HOURS": "0"}
    (cleanup,) = schedules(ServerConfig.from_env(periods), repo, clock, None)

    def day(*reporting) -> list[str]:
        """정리하고, 하루 동안 보고를 받는다. 정리한 뒤에 남은 호스트를 준다."""
        assert JobRunner(repo, clock).run(cleanup.job, "예약 실행").state == "ok"
        left = sorted(host["host_id"] for host in repo.list_hosts())
        clock.advance(hours=12)
        for host in reporting:
            service.ingest(make_snapshot(host_id=host, at=clock()))
        clock.advance(hours=12)
        return left

    day("retired", "hourly", "slow")
    day("hourly", "slow")
    clock.advance(days=40)
    everyone = ["hourly", "retired", "slow"]
    assert [day("hourly"), day("hourly"), day("hourly", "slow")] == [everyone] * 3, "모두가 다시 보고할 때까지 기다려야 한다"
    assert day("hourly") == ["hourly", "slow"], "그 뒤에도 조용한 호스트는 지운다"


# --- 끝난 토큰 ----------------------------------------------------------------

def test_tokens_are_forgotten_some_time_after_they_ended(client, repo, clock, capsys):
    def issue(name, **values):
        response = client.post("/v1/tokens", headers=ADMIN, json={"name": name, "role": "ingest", **values})
        assert response.status_code == 201, response.text
        return response.json()["id"]

    issue("쓰는 중", host_id="h1")
    issue("오래전 만료", host_id="h2", expires_hours=24)
    old = issue("오래전 회수", host_id="h3")
    client.delete(f"/v1/tokens/{old}", headers=ADMIN)
    clock.advance(days=30)
    issue("얼마 전 만료", host_id="h4", expires_hours=24)
    recent = issue("얼마 전 회수", host_id="h5")
    clock.advance(days=2)
    client.delete(f"/v1/tokens/{recent}", headers=ADMIN)
    assert prune(repo, clock, "--event-days", "10") == 0
    assert "tokens" not in json.loads(capsys.readouterr().out) and len(listed_tokens(client)) == 5, "말하지 않은 것은 지우지 않는다"
    assert prune(repo, clock, "--token-days", "10") == 0
    assert json.loads(capsys.readouterr().out) == {"snapshots": 0, "events": 0, "hosts": 0, "tokens": 2}
    assert sorted(row["name"] for row in listed_tokens(client)) == ["쓰는 중", "얼마 전 만료", "얼마 전 회수"]
    entries = client.get("/v1/audit", headers=ADMIN, params={"action": "token.create"}).json()["items"]
    assert "오래전 회수" in [entry["detail"]["after"]["name"] for entry in entries], "이름은 감사 기록에 남는다"


def test_period_starts_when_the_token_actually_ended(client, repo, clock):
    """기간은 발급한 때가 아니라 만료된 때부터 센다."""
    client.post("/v1/tokens", headers=ADMIN, json={"name": "30일", "role": "ingest", "host_id": "h1", "expires_hours": 720})
    clock.advance(days=39, hours=23)
    prune(repo, clock, "--token-days", "10")
    assert len(listed_tokens(client)) == 1
    clock.advance(hours=2)
    prune(repo, clock, "--token-days", "10")
    assert listed_tokens(client) == []


# --- 로그인과 로그인 실패 -------------------------------------------------------

def count(repo, table, *conditions) -> int:
    with repo._conn() as c:
        return c.execute(select(func.count()).select_from(table).where(*conditions)).scalar_one()


def test_old_logins_are_forgotten_as_people_sign_in(client, repo, clock):
    """정리 명령을 돌리지 않는 서버에서도 로그인 행이 로그인한 횟수만큼 쌓이지 않는다."""
    sessions = S.access_tokens.c.kind == "session"
    create_user(client, "viewer", "read")
    client.post("/v1/tokens", headers=ADMIN, json={"name": "만료된 토큰", "role": "ingest", "host_id": "h1", "expires_hours": 1})
    before = count(repo, S.access_tokens, sessions)
    session(client, "viewer")
    clock.advance(days=30)
    session(client, "viewer")
    assert count(repo, S.access_tokens, sessions) == before + 2, "한 달은 남긴다"
    clock.advance(hours=9)
    latest = session(client, "viewer")
    assert count(repo, S.access_tokens, sessions) == 2
    assert client.get("/v1/auth/me", headers=latest).status_code == 200
    assert [row["name"] for row in listed_tokens(client)] == ["만료된 토큰"], "API 토큰은 관리자가 정한 기간에만 지운다"


def test_failed_logins_do_not_pile_up(repo, clock):
    app = create_app(repo, ApiSettings(admin_tokens=(STATIC["admin"],)), clock=clock, env={"SWINV_JWT_SECRET": "k" * 40})
    for number in range(20):
        TestClient(app, client=(f"192.0.2.{number}", 40000)).post("/v1/auth/login", json={"username": f"guess-{number}", "password": PASSWORD})
    assert count(repo, S.login_attempts) >= 40
    clock.advance(minutes=15)
    TestClient(app, client=("192.0.2.200", 40000)).post("/v1/auth/login", json={"username": "another", "password": PASSWORD})
    assert count(repo, S.login_attempts) == 3, "횟수를 세는 15분이 지난 행은 다음 실패 때 지운다"
