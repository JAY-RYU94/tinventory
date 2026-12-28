"""누가 보냈는가: 스냅샷마다 이름·토큰·주소를 남기고, 한 식별자를 여러 서버가 쓰면 알린다."""
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.timeutil import normalize_ts
from tests.server.access import STATIC, bearer
from tests.server.conftest import dpkg, make_snapshot

ADMIN, READ = bearer(STATIC["admin"]), bearer(STATIC["read"])


@pytest.fixture
def client(repo, clock):
    settings = ApiSettings(**{f"{role}_tokens": (token,) for role, token in STATIC.items()})
    return TestClient(create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": "k" * 40}), client=("192.0.2.10", 50000))


@pytest.fixture
def report(client, clock):
    """한 시간 뒤 정기 수집."""
    def run(hostname="web01", version=None, *, token=STATIC["ingest"], hours=1, **snapshot):
        clock.advance(hours=hours)
        body = make_snapshot(at=clock(), hostname=hostname, packages=[dpkg("bash", version or hostname)], **snapshot).to_dict()
        response = client.post("/v1/ingest", json=body, headers={**bearer(token), "X-Swinventory-Sent-At": clock().isoformat()})
        assert response.status_code == 200, response.text
        return response.json()["event_count"]
    return run


@pytest.fixture
def keep(client, clock):
    """현재 상태보다 먼저 모은 스냅샷. 적용하지 않고 보관만 한다."""
    def run(hostname, hours_ago=5):
        body = make_snapshot(at=clock() - timedelta(hours=hours_ago), hostname=hostname).to_dict()
        assert client.post("/v1/ingest", json=body, headers=bearer(STATIC["ingest"])).json()["status"] == "stale"
    return run


def get(client, path, headers=READ):
    response = client.get(path, headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def events(client):
    """처음 일어난 것부터 (종류, 이전, 이후)."""
    return [(e["event_type"], e["old_value"], e["new_value"]) for e in reversed(get(client, "/v1/events"))]


def conflict_of(client):
    listed = next(h for h in get(client, "/v1/hosts") if h["host_id"] == "h1")["identity_conflict"]
    shown = get(client, "/v1/hosts/h1")["host"]["identity_conflict"]
    assert listed == shown and get(client, "/v1/overview")["identity_conflict_count"] == (shown is not None)
    return shown


# --- 스냅샷의 출처 ---

def test_every_snapshot_keeps_who_sent_it(client, clock, report):
    issued = client.post("/v1/tokens", headers=ADMIN, json={"name": "web01 수집", "role": "ingest", "host_id": "h1"})
    assert issued.status_code == 201, issued.text
    token = issued.json()
    report("web01", token=token["access_token"])
    report("db01", errors={"software.rpm": "잠김"})
    newest, oldest = get(client, "/v1/hosts/h1/snapshots", ADMIN)
    assert oldest == {"id": oldest["id"], "collected_at": normalize_ts(clock() - timedelta(hours=1)), "received_at": normalize_ts(clock() - timedelta(hours=1)),
                      "hostname": "web01", "address": "192.0.2.10", "token_id": token["id"], "token_name": "web01 수집",
                      "collected": ["os", "kernel", "software.dpkg"], "errors": {}}
    assert (newest["hostname"], newest["token_id"], newest["token_name"], newest["errors"]) == ("db01", None, None, {"software.rpm": "잠김"})


def test_snapshots_kept_without_applying_have_an_origin_too(client, report, keep):
    report("web01")
    keep("forged")
    assert [(s["hostname"], s["address"]) for s in get(client, "/v1/hosts/h1/snapshots", ADMIN)] == [("forged", "192.0.2.10"), ("web01", "192.0.2.10")]


def test_a_server_cannot_fill_the_history_with_reasons(client, report):
    """받은 기록은 지우지 않으면 계속 쌓인다. 한 시간에 300건씩 사유를 끝까지 채워 보내면 하루에 2GB 가까이 는다. 전체 문구는 수집기마다 마지막 것 하나면 된다."""
    reasons = {f"c{n:02}": f"{n:02} " + "가" * 497 for n in range(64)}
    report(errors=reasons)
    [snapshot] = get(client, "/v1/hosts/h1/snapshots", ADMIN)
    assert snapshot["errors"] == {name: reason[:100] for name, reason in reasons.items()}
    last = {row["source"]: row["last_error"] for row in get(client, "/v1/hosts/h1")["source_freshness"]}
    assert last.items() >= dict(list(reasons.items())[:60]).items()


def test_the_history_is_limited_and_only_for_admins(client, report):
    for _ in range(3):
        report()
    assert len(get(client, "/v1/hosts/h1/snapshots?limit=2", ADMIN)) == 2
    assert client.get("/v1/hosts/h1/snapshots?limit=501", headers=ADMIN).status_code == 422
    assert client.get("/v1/hosts/h1/snapshots", headers=READ).status_code == 403
    assert client.get("/v1/hosts/none/snapshots", headers=ADMIN).status_code == 404


# --- 호스트명 변경 ---

def test_a_renamed_host_leaves_one_event(client, report):
    report("web02", host_id="replaced")  # 이름을 물려준 옛 서버
    report("web01", "1")
    assert report("web02", "1") == 1 and report("web02", "1") == 0
    assert events(client) == [("hostname_changed", "web01", "web02")]
    assert get(client, "/v1/events")[0]["subject_type"] == "host"
    assert conflict_of(client) is None


# --- 한 machine-id 를 여러 서버가 쓸 때 ---

def test_two_hosts_with_one_id_are_reported_once_and_stop_making_noise(client, clock, report):
    report("web01")
    assert report("db01") == 2, "이름이 바뀐 것인지 다른 서버인지 아직 알 수 없다"
    assert conflict_of(client) is None
    assert report("web01") == 1
    first = normalize_ts(clock())
    assert conflict_of(client) == {"hostnames": ["db01", "web01"], "first_detected_at": first, "last_detected_at": first}
    assert [report(name) for name in ("db01", "web01", "db01")] == [0, 0, 0], "다른 서버와 비교한 차이는 변경이 아니다"
    assert events(client)[2:] == [("identity_conflict", "db01", "web01")]
    assert conflict_of(client) == {"hostnames": ["db01", "web01"], "first_detected_at": first, "last_detected_at": normalize_ts(clock())}


def test_changes_between_two_reports_of_the_same_host_are_still_recorded(client, report):
    for name in ("web01", "db01", "web01"):
        report(name)
    assert report("web01", "2") == 1
    assert events(client)[-1] == ("package_version_changed", "web01", "2")


def test_a_third_host_joins_the_same_conflict(client, report):
    assert [report(name) for name in ("web01", "db01", "web01", "app01", "db01", "app01")] == [0, 2, 1, 0, 0, 0]
    assert conflict_of(client)["hostnames"] == ["app01", "db01", "web01"]


def test_the_mark_goes_away_after_two_quiet_days_and_can_come_back(client, report):
    for name in ("web01", "db01", "web01"):
        report(name)
    report("web01", hours=47)
    assert conflict_of(client) is not None
    report("web01", hours=2)
    assert conflict_of(client) is None
    assert [report(name) for name in ("db01", "web01")] == [2, 1]
    assert [e[0] for e in events(client)].count("identity_conflict") == 2


def test_going_back_to_an_old_name_much_later_is_only_a_rename(client, report):
    report("web01", "1")
    report("web02", "1")
    report("web02", "1", hours=48)
    assert report("web01", "1") == 1 and conflict_of(client) is None
    assert events(client) == [("hostname_changed", "web01", "web02"), ("hostname_changed", "web02", "web01")]


def test_short_and_full_names_belong_to_one_host(client, report):
    for name in ("web01", "web01.corp.example", "web01", "WEB01", "web01.corp.example"):
        report(name, "1")
    assert conflict_of(client) is None
    assert {kind for kind, *_ in events(client)} == {"hostname_changed"}


@pytest.mark.parametrize("names", ["db01 web01 db01.corp.example", "db01 web01 ~db01 db01", "web01 ~db01 web01 db01"])
def test_a_host_that_comes_back_is_noticed(client, report, keep, names):
    """~ 는 보관만 한 스냅샷이다."""
    for name in names.split():
        keep(name[1:]) if name.startswith("~") else report(name)
    assert conflict_of(client) is not None


@pytest.mark.parametrize("silent_hours", [0, 49])
def test_a_rename_is_not_a_conflict_because_an_unapplied_snapshot_had_the_new_name(client, clock, report, keep, silent_hours):
    """시계가 틀린 동안 모아 둔 스냅샷은 보관만 한다. 거기에 적힌 새 이름은 원래 이름으로 되돌아왔다는 근거가 아니다."""
    report("web01", "1")
    clock.advance(hours=silent_hours)
    keep("web02", hours_ago=silent_hours + 5)
    assert report("web02", "2") == 2 and conflict_of(client) is None
    assert events(client) == [("hostname_changed", "web01", "web02"), ("package_version_changed", "1", "2")]


def test_a_domain_added_while_marked_is_not_another_host(client, report):
    for name in ("web01", "db01", "web01"):
        report(name, "1")
    marked = conflict_of(client)
    assert report("web01.corp.example", "2") == 2 and conflict_of(client) == marked, "다른 서버가 보고한 것이 아니므로 표시가 길어지지 않는다"
    assert events(client)[-2:] == [("hostname_changed", "web01", "web01.corp.example"), ("package_version_changed", "1", "2")]
    assert report("db01", "2") == 0 and conflict_of(client)["last_detected_at"] > marked["last_detected_at"]


def test_the_number_of_names_kept_is_limited(client, report):
    for name in ("web01", "db01", "web01", *(f"app{n:03}" for n in range(30))):
        report(name)
    assert len(conflict_of(client)["hostnames"]) == 20


# --- 확인할 것이 있는 서버만 고르기 ---

def test_hosts_that_need_a_look_can_be_listed(client, clock, report):
    for name in ("web01", "db01", "web01"):
        report(name)
    report("fine", host_id="fine")
    report("partial", host_id="partial", warnings={"software.dpkg": "못 읽은 폴더 2개"})
    late = make_snapshot(host_id="late", hostname="late", at=clock() - timedelta(hours=3)).to_dict()
    sent = {**bearer(STATIC["ingest"]), "X-Swinventory-Sent-At": (clock() - timedelta(hours=3)).isoformat()}
    assert client.post("/v1/ingest", json=late, headers=sent).status_code == 200
    overview = get(client, "/v1/overview")
    for has, wanted in (("warnings", ["partial"]), ("clock_skew_seconds", ["late"]), ("identity_conflict", ["h1"])):
        assert [h["host_id"] for h in get(client, f"/v1/hosts?has={has}")] == wanted
    assert (overview["clock_skew_count"], overview["identity_conflict_count"]) == (1, 1)
    assert get(client, "/v1/hosts?has=identity_conflict&q=partial") == [], "다른 조건과 함께 건다"
    exported = client.get("/v1/hosts?has=warnings&format=csv", headers=READ).text.splitlines()
    assert len(exported) == 2 and exported[1].startswith("partial,")
    assert client.get("/v1/hosts?has=errors", headers=READ).status_code == 422
