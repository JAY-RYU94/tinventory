"""시계가 틀린 서버: 순서와 시각은 모은 뒤 흐른 시간으로 정하고, 오차가 크면 값을 버리지 않고 알린다."""
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.timeutil import normalize_ts
from tests.server.access import STATIC, bearer
from tests.server.conftest import dpkg, make_snapshot

SENT_AT = "X-Swinventory-Sent-At"
DAY, HOUR, MINUTE = timedelta(days=1), timedelta(hours=1), timedelta(minutes=1)


@pytest.fixture
def client(repo, clock):
    settings = ApiSettings(**{f"{role}_tokens": (token,) for role, token in STATIC.items()}, stale_after_hours=3)
    return TestClient(create_app(repo, settings, clock=clock, env={}))


def send(client, body, sent_at=None):
    response = client.post("/v1/ingest", json=body, headers={**bearer(STATIC["ingest"]), **({SENT_AT: sent_at} if sent_at is not None else {})})
    assert response.status_code == 200, response.text
    return response.json()["status"]


@pytest.fixture
def report(client, clock):
    """시계가 skew 만큼 앞선 서버가 age 전에 모은 것을 지금 보낸다. header=False 는 보낸 시각을 알리지 않는 옛 에이전트다."""
    def run(version="1", *, skew=0 * DAY, age=0 * DAY, header=True, host_id="h1"):
        sent = clock() + skew
        body = make_snapshot(host_id=host_id, at=sent - age, packages=[dpkg("bash", version)]).to_dict()
        return send(client, body, sent.isoformat() if header else None)
    return run


def get(client, path):
    return client.get(path, headers=bearer(STATIC["read"])).json()


def host_of(client, host_id="h1"):
    """목록과 상세가 같은 상태를 보여 준다."""
    listed = next(h for h in get(client, "/v1/hosts") if h["host_id"] == host_id)
    shown = get(client, f"/v1/hosts/{host_id}")["host"]
    keys = ("status", "last_seen", "clock_skew_seconds")
    assert {k: listed[k] for k in keys} == {k: shown[k] for k in keys}
    return shown


def bash_version(client):
    return get(client, "/v1/hosts/h1")["packages"][0]["version"]


# --- 시계가 되돌아갔거나 앞선 서버 ---

@pytest.mark.parametrize("skew", [-2 * DAY, 400 * DAY, 6 * MINUTE])
def test_a_host_with_a_wrong_clock_keeps_reporting_and_is_marked(client, clock, report, skew):
    report("1")
    for version in ("2", "3", "4", "5"):
        clock.advance(hours=1)
        assert report(version, skew=skew) == "applied"
    host = host_of(client)
    assert bash_version(client) == "5" and host["status"] == "ok"
    assert (host["last_seen"], host["clock_skew_seconds"]) == (normalize_ts(clock()), skew.total_seconds())
    assert [e["occurred_at"] for e in get(client, "/v1/events")] == [normalize_ts(clock() - n * HOUR) for n in range(4)], "이벤트 시각은 이 서버의 시계다"
    assert not any(row["stale"] for row in get(client, "/v1/hosts/h1")["source_freshness"])
    assert get(client, "/v1/overview")["clock_skew_count"] == 1
    clock.advance(hours=1)
    assert report("6") == "applied" and host_of(client)["clock_skew_seconds"] is None
    assert get(client, "/v1/overview")["clock_skew_count"] == 0


@pytest.mark.parametrize("skew, shown", [(299, None), (-299, None), (300, 300), (-300, -300)])
def test_small_differences_are_not_a_wrong_clock(client, report, skew, shown):
    report(skew=timedelta(seconds=skew))
    assert host_of(client)["clock_skew_seconds"] == shown


# --- 보관했다가 다시 보낸 스냅샷 ---

@pytest.mark.parametrize("skew", [0 * DAY, -2 * DAY, 3 * HOUR])
def test_kept_snapshots_take_their_own_place_in_time(client, clock, report, skew):
    report("1", skew=skew)
    clock.advance(hours=5)
    for version, age in (("2", 3), ("3", 2), ("4", 1)):
        assert report(version, skew=skew, age=age * HOUR) == "applied"
    assert [e["occurred_at"] for e in get(client, "/v1/events")] == [normalize_ts(clock() - n * HOUR) for n in (1, 2, 3)]
    clock.advance(minutes=1)
    assert report("old", skew=skew, age=4 * HOUR) == "stale"
    assert bash_version(client) == "4" and host_of(client)["last_seen"] == normalize_ts(clock()), "늦게 온 것도 서버가 살아 있다는 증거다"


def test_a_slow_upload_does_not_make_an_older_snapshot_the_latest(client, clock, report):
    report("1")
    clock.advance(seconds=20)
    assert report("newer") == "applied"
    slow = make_snapshot(at=clock() - timedelta(seconds=10), packages=[dpkg("bash", "older")]).to_dict()
    clock.advance(minutes=1)
    assert send(client, slow, (clock() - MINUTE).isoformat()) == "stale" and bash_version(client) == "newer"


def test_a_snapshot_kept_from_before_the_clock_was_set_back_is_only_stored(client, clock, report):
    """모은 시각이 보낸 시각보다 뒤면 언제 모은 것인지 알 수 없다. 현재 상태를 덮지 않게 한다."""
    report("1")
    clock.advance(hours=1)
    assert report("2", skew=-DAY, age=-20 * HOUR) == "stale" and bash_version(client) == "1"
    assert report("2", skew=-DAY, age=-4 * MINUTE) == "applied", "보내는 사이에 시계를 조금 맞춘 것이다"
    assert report("2", skew=-DAY, age=-20 * HOUR, host_id="new") == "baseline", "비교할 이전 상태가 없다"


def test_contact_without_newer_data_is_still_an_interruption(client, clock, report):
    """같은 스냅샷만 다시 오면 서버는 살아 있지만 보이는 값은 옛것이다. 통신까지 끊긴 것과는 할 일이 달라 구별한다."""
    def shown():
        facts = get(client, "/v1/reports/facts")
        return (host_of(client)["status"], get(client, "/v1/hosts/h1")["host"]["silent"], get(client, "/v1/overview")["stale_count"],
                [h["host_id"] for h in get(client, "/v1/hosts?status=stale")], facts["stale_hosts"]["count"], facts["outdated_hosts"]["count"])

    body, fine = make_snapshot(at=clock()).to_dict(), ("ok", False, 0, [], 0, 0)
    assert send(client, body, clock().isoformat()) == "baseline" and shown() == fine
    clock.advance(hours=4)
    assert shown() == ("stale", True, 1, ["h1"], 1, 0)
    assert send(client, body, clock().isoformat()) == "duplicate" and get(client, "/v1/events") == []
    assert shown() == ("stale", False, 1, ["h1"], 1, 0)
    host = host_of(client)
    assert (host["last_seen"], host["last_snapshot_at"]) == (normalize_ts(clock()), normalize_ts(clock() - 4 * HOUR))
    assert report("2") == "applied" and shown() == fine
    assert report(age=3 * DAY, host_id="late") == "baseline"                  # 방금 등록됐지만 밀린 스풀의 첫 항목이라 사흘 전의 상태다
    late = host_of(client, "late")
    assert (late["status"], late["silent"], late["last_seen"]) == ("stale", False, normalize_ts(clock()))


# --- 보낸 시각을 알리지 않는 에이전트 ---

def test_without_the_header_the_clock_is_trusted_until_it_cannot_be_right(client, clock, report):
    report("1", header=False)
    clock.advance(hours=5)
    assert report("2", age=2 * HOUR, header=False) == "applied" and host_of(client)["clock_skew_seconds"] is None
    assert get(client, "/v1/events")[0]["occurred_at"] == normalize_ts(clock() - 2 * HOUR)
    assert report("3", skew=-2 * DAY, header=False) == "stale", "보관했던 것인지 시계가 되돌아간 것인지 알 수 없다"
    host = host_of(client)
    assert (host["status"], host["clock_skew_seconds"]) == ("ok", -2 * 86400) and bash_version(client) == "2"
    assert report("4", header=False) == "applied" and host_of(client)["clock_skew_seconds"] is None


def test_a_snapshot_dated_in_the_future_does_not_block_the_next_one(client, clock, report):
    """수집 시각을 앞당겨 적은 스냅샷이 뒤이은 진짜 스냅샷을 옛것으로 만들 수 없다."""
    report("1", header=False)
    assert report("forged", skew=4 * MINUTE, header=False) == "applied"
    clock.advance(minutes=1)
    assert report("1", header=False) == "applied" and bash_version(client) == "1"
    assert report("ahead", skew=DAY, header=False) == "applied" and host_of(client)["clock_skew_seconds"] == 86400
    clock.advance(minutes=1)
    assert report("1", header=False) == "applied" and bash_version(client) == "1"


@pytest.mark.parametrize("sent_at", ["", "yesterday", "9" * 300, "0001-01-01T00:00:00+09:00"])
def test_an_unreadable_header_counts_as_missing(client, clock, sent_at):
    assert send(client, make_snapshot(at=clock()).to_dict(), sent_at) == "baseline"
    assert host_of(client)["clock_skew_seconds"] is None


@pytest.mark.parametrize("sent_at", ["0001-01-01T00:00:00Z", "9999-12-31T23:59:59.999999Z", None])
@pytest.mark.parametrize("collected_at", ["0001-01-01T00:00:00Z", "9999-12-31T23:59:59.999999Z"])
def test_the_ends_of_time_can_be_stored(client, clock, collected_at, sent_at):
    send(client, make_snapshot(at=clock()).to_dict(), clock().isoformat())
    clock.advance(hours=1)
    send(client, {**make_snapshot().to_dict(), "collected_at": collected_at}, sent_at)
    assert host_of(client)["last_seen"] == normalize_ts(clock())
    clock.advance(hours=1)
    assert send(client, make_snapshot(at=clock()).to_dict(), clock().isoformat()) == "applied"


# --- 이 서버의 시계 ---

def test_hosts_are_not_frozen_after_this_server_ran_ahead_for_a_while(client, clock, report):
    report("1")
    clock.advance(days=-3)
    assert report("2") == "applied" and bash_version(client) == "2"
    assert host_of(client)["last_seen"] == normalize_ts(clock())
