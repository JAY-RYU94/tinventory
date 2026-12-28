"""토큰 목록: 서버가 수천 대일 때의 검색·정렬·쪽 나눔, 살펴봐야 할 토큰, 등록 토큰이 샜을 때의 일괄 회수."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from swinventory.server.app import ApiSettings, create_app
from tests.server.access import STATIC, bearer, create_user, session
from tests.server.conftest import make_snapshot

SHARED, ADMIN, READ = (bearer(STATIC[role]) for role in ("ingest", "admin", "read"))
OLD_KEY, NEW_KEY = "first-signing-key-" + "o" * 40, "second-signing-key-" + "n" * 40

pytestmark = pytest.mark.usefixtures("quick_passwords")


def start(repo, clock, key=OLD_KEY, scoped=True):
    settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), read_tokens=(STATIC["read"],), admin_tokens=(STATIC["admin"],), require_scoped_ingest=scoped)
    return TestClient(create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": key}), client=("192.0.2.7", 40000))


@pytest.fixture
def client(repo, clock):
    return start(repo, clock)


def issue(client, name, role="ingest", **values) -> dict:
    response = client.post("/v1/tokens", headers=ADMIN, json={"name": name, "role": role, **values})
    assert response.status_code == 201, response.text
    return response.json()


def enroll(client, host_id, headers=SHARED, hostname=None) -> dict[str, str]:
    response = client.post("/v1/enroll", headers=headers, json={"host_id": host_id, "hostname": hostname or f"{host_id}.example.com"})
    assert response.status_code == 201, response.text
    return bearer(response.json()["token"])


def report(client, headers, clock, host_id, hostname=None):
    return client.post("/v1/ingest", headers=headers,
                       json=make_snapshot(host_id=host_id, hostname=hostname or f"{host_id}.example.com", at=clock()).to_dict())


def listing(client, **query) -> dict:
    response = client.get("/v1/tokens", headers=ADMIN, params=query)
    assert response.status_code == 200, response.text
    return response.json()


def names(client, **query) -> list[str]:
    return [row["name"] for row in listing(client, **query)["items"]]


# --- 목록 ---------------------------------------------------------------------

@pytest.fixture
def fleet(client, clock):
    """이름·주인·만료·사용이 서로 다른 토큰. 1분 간격으로 발급한다."""
    viewer = create_user(client, "viewer", "read")
    made = {}
    for name, values in (("연동", {"role": "read", "user_id": viewer["id"], "expires_hours": 720}), ("web 수집", {"host_id": "web-1"}),
                         ("DB 수집", {"host_id": "db-1", "expires_hours": 48}), ("10월 설치", {})):
        clock.advance(minutes=1)
        made[name] = issue(client, name, **values)
    clock.advance(minutes=1)
    assert report(client, bearer(made["DB 수집"]["access_token"]), clock, "db-1", "oracle.example.com").status_code == 200
    clock.advance(minutes=1)
    assert report(client, bearer(made["web 수집"]["access_token"]), clock, "web-1", "front.example.com").status_code == 200
    client.delete(f"/v1/tokens/{made['web 수집']['id']}", headers=ADMIN)
    return made


def test_rows_tell_whose_token_it_is_and_keep_internals_out(client, fleet):
    rows = {row["name"]: row for row in listing(client)["items"]}
    assert rows["DB 수집"] == {
        "id": fleet["DB 수집"]["id"], "name": "DB 수집", "role": "ingest", "host_id": "db-1", "hostname": "oracle.example.com", "user_id": None, "username": None,
        "created_at": "2026-11-05T00:03:00.000000Z", "expires_at": fleet["DB 수집"]["expires_at"], "last_used_at": "2026-11-05T00:05:00.000000Z",
        "revoked_at": None, "enrolled": False, "enrolled_with": None, "status": "유효", "alert": "expiring", "previous_key": False, "notice": None}
    assert (rows["연동"]["username"], rows["연동"]["hostname"]) == ("viewer", None)
    assert (rows["web 수집"]["status"], rows["web 수집"]["revoked_at"]) == ("회수됨", "2026-11-05T00:06:00.000000Z")


@pytest.mark.parametrize("query, expected", [
    ({}, ["10월 설치", "DB 수집", "web 수집", "연동"]),
    ({"q": "ORACLE"}, ["DB 수집"]), ({"q": "web-1"}, ["web 수집"]), ({"q": "수집"}, ["DB 수집", "web 수집"]), ({"q": " Viewer "}, ["연동"]), ({"q": "%"}, []),
    ({"role": "read"}, ["연동"]), ({"role": "ingest", "status": "유효"}, ["10월 설치", "DB 수집"]), ({"status": "회수됨"}, ["web 수집"]), ({"status": "만료"}, []),
    ({"host_id": "db-1"}, ["DB 수집"]), ({"host_id": "db"}, []),
    ({"sort": "name", "direction": "asc"}, ["10월 설치", "DB 수집", "web 수집", "연동"]),
    ({"sort": "created_at", "direction": "asc"}, ["연동", "web 수집", "DB 수집", "10월 설치"]),
    ({"sort": "owner", "direction": "asc", "role": "ingest"}, ["10월 설치", "web 수집", "DB 수집"]),
    ({"sort": "expires_at", "direction": "asc"}, ["10월 설치", "DB 수집", "연동", "web 수집"]),
    ({"sort": "last_used_at", "direction": "asc"}, ["10월 설치", "연동", "DB 수집", "web 수집"]),
    ({"sort": "status", "direction": "desc", "role": "ingest"}, ["web 수집", "10월 설치", "DB 수집"]),
])
def test_server_filters_and_sorts(client, fleet, query, expected):
    assert names(client, **query) == expected


def test_names_and_owners_are_sorted_without_regard_to_case(client):
    for name, host_id in (("beta", "x-2"), ("Gamma", "X-3"), ("alpha", "x-1")):
        issue(client, name, host_id=host_id)
    assert names(client, sort="name", direction="asc") == names(client, sort="owner", direction="asc") == ["alpha", "beta", "Gamma"]


def test_token_named_in_an_audit_entry_can_be_found_by_its_number(client, fleet):
    assert names(client, q=fleet["DB 수집"]["id"]) == ["DB 수집"]
    assert names(client, q=fleet["DB 수집"]["id"][:8]) == [], "이름에서 찾는 글자가 번호의 일부와 우연히 맞으면 안 된다"


def test_a_server_is_found_by_the_start_of_its_number(client):
    for name, host_id in (("web 수집", "250244e3bfcf2786db1e5e69340a1e85"), ("DB1 수집", "9C0F44E3-E29B-41D4-A716-446655440000")):
        issue(client, name, host_id=host_id)
    assert names(client, q="db1") == ["DB1 수집"], "서버 이름을 찾는 글자가 다른 서버의 번호 한가운데와 우연히 맞으면 안 된다"
    assert names(client, q="250244E3") == names(client, q="250244e3bfcf2786db1e5e69340a1e85") == ["web 수집"]
    assert names(client, q="9c0f44e3-e29b") == ["DB1 수집"]


def test_pages_cover_every_token_once(client, clock):
    for number in range(7):
        issue(client, f"토큰 {number}")  # 같은 시각에 발급해도 쪽이 겹치지 않아야 한다
    pages = [listing(client, page=page, page_size=3) for page in (1, 2, 3, 4)]
    assert [(len(p["items"]), p["total"], p["page"], p["page_size"]) for p in pages] == [(3, 7, 1, 3), (3, 7, 2, 3), (1, 7, 3, 3), (0, 7, 4, 3)]
    assert sorted(row["name"] for p in pages for row in p["items"]) == [f"토큰 {number}" for number in range(7)]


@pytest.mark.parametrize("query", [{"status": "모름"}, {"role": "root"}, {"alert": "soon"}, {"sort": "token_hash"}, {"direction": "up"}, {"page": 0}, {"page_size": 201}, {"q": "x" * 201}])
def test_unknown_conditions_are_refused(client, query):
    assert client.get("/v1/tokens", headers=ADMIN, params=query).status_code == 422


@pytest.mark.parametrize("scoped, answer", [(True, 403), (False, 200)])
def test_the_list_says_whether_enrollment_tokens_may_report_themselves(repo, clock, scoped, answer):
    """회수하면 무엇이 멈추는지는 이 설정에 달렸다."""
    client = start(repo, clock, scoped=scoped)
    shared = bearer(issue(client, "10월 설치", expires_hours=1)["access_token"])
    assert listing(client)["scoped_required"] is scoped
    assert report(client, shared, clock, "h1").status_code == answer


def test_logins_are_not_listed_as_tokens(client):
    create_user(client, "viewer", "read")
    session(client, "viewer")
    assert listing(client)["total"] == 0


# --- 살펴봐야 할 토큰 ----------------------------------------------------------

def overview(client) -> dict:
    return client.get("/v1/overview", headers=READ).json()["tokens"]


def test_expiry_is_announced_a_week_before_and_until_someone_deals_with_it(client, clock):
    issue(client, "만료 없음", host_id="h1")
    token = issue(client, "30일", host_id="h2", expires_hours=720)
    assert overview(client) == {"expiring": 0, "expired": 0, "key_changed": 0}
    clock.advance(days=22, hours=23)
    assert overview(client)["expiring"] == 0
    clock.advance(hours=1)
    assert overview(client) == {"expiring": 1, "expired": 0, "key_changed": 0} and names(client, alert="expiring") == ["30일"]
    clock.advance(days=7)
    assert overview(client) == {"expiring": 0, "expired": 1, "key_changed": 0} and names(client, alert="expired") == ["30일"]
    clock.advance(days=300)
    assert overview(client)["expired"] == 1, "아무도 손대지 않았으면 계속 알린다"
    client.delete(f"/v1/tokens/{token['id']}", headers=ADMIN)
    assert overview(client)["expired"] == 0 and names(client, alert="expired") == names(client, alert="expiring") == []


def test_short_enrollment_tokens_do_not_raise_alerts(client, clock):
    """설치할 때 잠깐 쓰고 버리는 토큰이다. 알리면 서버를 등록할 때마다 경고가 뜬다. 오래 쓰려고 발급한 것은 끊기면 등록이 멈추므로 알린다."""
    issue(client, "오늘 설치", expires_hours=24)
    issue(client, "배포 도구", expires_hours=720)
    issue(client, "하루짜리 서버 토큰", host_id="h1", expires_hours=24)
    clock.advance(hours=1)
    assert names(client, alert="expiring") == ["하루짜리 서버 토큰"]
    clock.advance(days=25)
    assert (names(client, alert="expiring"), names(client, alert="expired")) == (["배포 도구"], ["하루짜리 서버 토큰"])


def test_enrolling_again_settles_the_alert_of_the_token_it_replaces(client, clock):
    issue(client, "하루짜리 서버 토큰", host_id="h1", expires_hours=24)
    clock.advance(days=2)
    assert overview(client)["expired"] == 1
    enroll(client, "h1")
    assert overview(client)["expired"] == 0 and [(row["status"], row["alert"]) for row in listing(client, host_id="h1")["items"]] == [("유효", None), ("회수됨", None)]


def test_tokens_lost_to_a_key_change_are_announced(repo, clock):
    before = start(repo, clock)
    enroll(before, "h1")
    issue(before, "오늘 설치", expires_hours=24)
    after = start(repo, clock, NEW_KEY)
    assert overview(after) == {"expiring": 0, "expired": 0, "key_changed": 1}
    assert names(after, alert="key_changed") == ["h1.example.com (자동 등록)"]


def test_counting_alerts_reads_only_the_tokens_that_can_raise_one(client, repo, monkeypatch):
    """서버마다 만료 없는 토큰이 하나씩 있고, 회수한 토큰도 쌓인다. 개요를 열 때마다 모두 읽으면 그만큼 느려진다."""
    for number in range(5):
        enroll(client, f"h{number}")
    client.delete(f"/v1/tokens/{issue(client, '회수', host_id='h8', expires_hours=720)['id']}", headers=ADMIN)
    issue(client, "30일", host_id="h9", expires_hours=720)
    read = []
    original = repo.tokens_that_can_end
    monkeypatch.setattr(repo, "tokens_that_can_end", lambda keys: (rows := original(keys), read.extend(rows))[0])
    monkeypatch.setattr(repo, "list_tokens", lambda **_: pytest.fail("모든 토큰을 읽는다"))
    overview(client)
    assert [row["name"] for row in read] == ["30일"]


# --- 일괄 회수 ----------------------------------------------------------------

def revoke(client, headers=ADMIN, **body):
    return client.post("/v1/tokens/revoke", headers=headers, json=body)


def test_everything_enrolled_with_a_leaked_token_can_be_revoked_at_once(client, clock):
    leaked, other = issue(client, "샌 등록 토큰"), issue(client, "다른 등록 토큰")
    stolen = [enroll(client, f"h{number}", bearer(leaked["access_token"])) for number in (1, 2)]
    safe = [enroll(client, "h3", bearer(other["access_token"])), enroll(client, "h4")]
    assert [row["host_id"] for row in listing(client, enrolled_with=leaked["id"], sort="owner", direction="asc")["items"]] == ["h1", "h2"]
    assert [row["host_id"] for row in listing(client, enrolled_with="env")["items"]] == ["h4"], "환경변수의 등록 토큰으로 받은 것도 가려낼 수 있어야 한다"
    assert revoke(client, enrolled_with=leaked["id"]).json() == {"revoked": 3}
    assert [report(client, headers, clock, host).status_code for headers, host in zip(stolen + safe, ("h1", "h2", "h3", "h4"))] == [401, 401, 200, 200]
    assert client.post("/v1/enroll", headers=bearer(leaked["access_token"]), json={"host_id": "h5", "hostname": "h5"}).status_code == 401, "등록 토큰도 함께 회수한다"
    assert enroll(client, "h1", bearer(other["access_token"])), "회수한 서버는 다시 등록할 수 있다"
    assert revoke(client, enrolled_with="env").json() == {"revoked": 1}


def test_chosen_tokens_are_revoked_and_each_is_recorded(client, clock):
    chosen = [issue(client, f"토큰 {number}")["id"] for number in range(3)]
    kept = issue(client, "남길 토큰")["id"]
    client.delete(f"/v1/tokens/{chosen[0]}", headers=ADMIN)
    assert revoke(client, ids=[*chosen, chosen[1], "없는 번호"]).json() == {"revoked": 2}, "이미 회수한 것과 없는 것은 세지 않는다"
    assert [row["id"] for row in listing(client, status="유효")["items"]] == [kept]
    entries = client.get("/v1/audit", headers=ADMIN, params={"action": "token.revoke"}).json()["items"]
    assert sorted(entry["target_id"] for entry in entries) == sorted(chosen)
    assert revoke(client, ids=chosen).json() == {"revoked": 0}


@pytest.mark.parametrize("body", [{}, {"ids": []}, {"ids": ["a"], "enrolled_with": "env"}, {"ids": ["a"] * 1001}, {"enrolled_with": ""}, {"status": "만료"}])
def test_bulk_revocation_needs_exactly_one_clear_target(client, body):
    kept = issue(client, "남길 토큰")
    assert revoke(client, **body).status_code == 422
    assert names(client, status="유효") == [kept and "남길 토큰"]


def test_only_administrators_revoke(client):
    token = issue(client, "남길 토큰")
    for headers, status in ((READ, 403), (SHARED, 403), ({}, 401)):
        assert revoke(client, headers=headers, ids=[token["id"]]).status_code == status
    assert names(client, status="유효") == ["남길 토큰"]
