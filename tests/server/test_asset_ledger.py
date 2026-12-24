"""자산 한 건을 저장하는 규칙: 연결한 서버가 사라진 자산, 수집된 이름 그대로의 등록, 여러 줄 값, 오류 문구."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from swinventory.common.models import HardwareInfo
from swinventory.server.app import ApiSettings, create_app
from tests.server.access import STATIC, bearer
from tests.server.conftest import T0, iface, make_snapshot

ADMIN, READ = bearer(STATIC["admin"]), bearer(STATIC["read"])
AT = "2026-11-05T00:00:00.000000Z"


@pytest.fixture
def client(repo, clock):
    settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), read_tokens=(STATIC["read"],), admin_tokens=(STATIC["admin"],))
    return TestClient(create_app(repo, settings, clock=clock))


def add(client, **values):
    return client.post("/v1/assets", headers=ADMIN, json={"asset_no": "A-1", "kind": "physical", **values})


def row(client, asset_id):
    response = client.get(f"/v1/assets/{asset_id}", headers=READ)
    assert response.status_code == 200, response.text
    return response.json()


# --- 명시 연결한 서버가 사라진 자산 ---
@pytest.fixture
def orphan(client, service):
    """명시 연결한 뒤 서버를 지운 자산."""
    service.ingest(make_snapshot(host_id="h1", hostname="web01"))
    asset = add(client, host_id="h1", note="처음", primary_owner="김담당").json()
    assert client.delete("/v1/hosts/h1", headers=ADMIN).status_code == 200
    return asset


def test_asset_stays_editable_after_its_linked_host_is_deleted(client, service, orphan):
    body = {"asset_no": "A-1", "kind": "physical", "host_id": "h1", "note": "창고로 옮김", "expected_revision": orphan["revision"]}
    saved = client.put(f"/v1/assets/{orphan['id']}", headers=ADMIN, json=body)
    assert saved.status_code == 200, saved.text
    assert (saved.json()["note"], saved.json()["host_id"]) == ("창고로 옮김", "h1"), "다시 수집되면 이어지도록 지정한 서버는 남긴다"
    service.ingest(make_snapshot(host_id="h1", hostname="web01", at=T0.replace(hour=1)))
    linked = row(client, orphan["id"])
    assert (linked["status"], linked["match_by"], linked["missing_host"]) == ("linked", "explicit", None)


def test_response_names_the_linked_host_that_is_gone(client, repo, orphan):
    gone = {"host_id": "h1", "hostname": "web01"}
    assert (row(client, orphan["id"])["status"], row(client, orphan["id"])["missing_host"]) == ("uncollected", gone)
    assert [r["missing_host"] for r in client.get("/v1/assets", headers=READ).json()] == [gone]
    values = {key: orphan[key] for key in ("kind", "serial", "hostname", "domain", "ip", "parent_asset_id", "note")}
    unnamed = repo.create_asset({**values, "asset_no": "A-2", "host_id": "never-recorded"}, AT)
    assert row(client, unnamed)["missing_host"] == {"host_id": "never-recorded", "hostname": ""}
    assert row(client, add(client, asset_no="A-3").json()["id"])["missing_host"] is None


def test_the_missing_host_is_reported_even_when_another_server_matches(client, service, orphan):
    service.ingest(make_snapshot(host_id="h2", hostname="web01"))
    named = client.put(f"/v1/assets/{orphan['id']}", headers=ADMIN, json={"asset_no": "A-1", "kind": "physical", "host_id": "h1", "hostname": "web01"})
    assert named.status_code == 200, named.text
    found = row(client, orphan["id"])
    assert (found["status"], found["host_id"], found["match_by"]) == ("linked", "h2", "hostname")
    assert found["missing_host"] == {"host_id": "h1", "hostname": "web01"}


def test_another_link_to_a_host_that_does_not_exist_is_still_refused(client, orphan):
    body = {"asset_no": "A-1", "kind": "physical", "host_id": "h9"}
    refused = client.put(f"/v1/assets/{orphan['id']}", headers=ADMIN, json=body)
    assert refused.status_code == 422 and "호스트" in refused.json()["detail"]
    assert add(client, asset_no="A-2", host_id="h9").status_code == 422
    assert row(client, orphan["id"])["asset"]["host_id"] == "h1"
    assert [add(client, asset_no=no, host_id="").json()["host_id"] for no in ("A-2", "A-3")] == [None, None], "빈 값은 지정하지 않은 것이다"


# --- 수집된 값은 그대로 등록할 수 있다 ---
@pytest.mark.parametrize("hostname, domain", [
    ("회계서버", ""), ("회계서버.본사.example.com", "본사.example.com"), ("サーバー01", ""), ("WEB_01", "corp-.example"), ("web 01", "bad domain"),
    ("<img src=x onerror=alert(1)>", "-x.com"), ("n" * 255, "d" * 255),
])
def test_collected_names_can_be_registered_as_they_are(client, service, hostname, domain):
    service.ingest(make_snapshot(host_id="h1", hostname=hostname, hardware=HardwareInfo("physical", "", "", "", "S" * 128, hostname, domain),
                                 interfaces=[iface(addresses=("10.0.0.5/24",))]))
    found = client.get("/v1/hosts/h1", headers=READ).json()
    created = add(client, hostname=found["host"]["hostname"], domain=found["hardware"]["domain"], serial=found["hardware"]["serial"], ip="10.0.0.5")
    assert created.status_code == 201, created.text
    linked = row(client, created.json()["id"])
    assert (linked["asset"]["hostname"], linked["host_id"], linked["flags"]) == (hostname, "h1", [])


def test_lengths_are_checked_as_they_will_be_stored(client):
    assert len(("İ" * 200).lower()) > 255
    assert add(client, domain="İ" * 200).status_code == 422
    assert [add(client, asset_no=no).status_code for no in ("n" * 64, "ß" * 32, "ß" * 33)] == [201, 201, 422], "ß 는 비교할 때 ss 가 된다"


# --- 줄바꿈 ---
def test_note_keeps_its_lines_and_other_values_become_one_line(client):
    saved = add(client, note=" 랙 A3\r\n  이관 예정\r3층\t창고\x00\n", primary_owner="홍길동\n(인프라)", serial="SN\t1\x1b\x7f", hostname="web01\r\n").json()
    assert saved["note"] == "랙 A3\n  이관 예정\n3층 창고"
    assert (saved["primary_owner"], saved["serial"], saved["hostname"]) == ("홍길동 (인프라)", "SN 1", "web01")
    entry = client.get("/v1/audit", headers=ADMIN).json()["items"][0]
    assert entry["detail"]["after"]["note"] == saved["note"], "감사 기록에서도 앞뒤 말이 붙지 않는다"


def test_note_length_counts_what_will_be_stored(client):
    assert add(client, asset_no="A-1", note="가\r\n" * 167).json()["note"].count("\n") == 166      # 저장할 글자는 333자다
    assert add(client, asset_no="A-2", note="가" * 501).status_code == 422


# --- 오류 문구 ---
@pytest.mark.parametrize("values, field, words", [
    ({"ip": "10.0.0.999"}, "ip", "IP 주소"), ({"parent_asset_id": 1}, "parent_asset_id", "상위 자산"),
    ({"asset_no": "Straße" + "ß" * 30}, "asset_no", "64자"),      # 36자지만 대소문자를 가리지 않는 열쇠는 67자다
])
def test_validation_errors_are_plain_korean(client, values, field, words):
    error = add(client, **values).json()["detail"][0]
    assert error["loc"] == ["body", field], "화면이 그 입력칸 아래에 문구를 보여 준다"
    assert words in error["msg"] and error["msg"].endswith("요.") and "Value error" not in error["msg"]


def test_rule_errors_name_the_asset_in_the_way(client, service):
    service.ingest(make_snapshot(host_id="h1", hostname="web01"))
    rack = add(client, asset_no="P-1", host_id="h1").json()
    vm = add(client, asset_no="V-1", kind="virtual", parent_asset_id=rack["id"]).json()
    put = lambda asset, **values: client.put(f"/v1/assets/{asset['id']}", headers=ADMIN, json=values)  # noqa: E731
    cases = [
        (add(client, asset_no="p-1"), 409, "P-1"),
        (add(client, asset_no="P-2", host_id="h1"), 409, "P-1"),
        (add(client, asset_no="V-2", kind="virtual", parent_asset_id=vm["id"]), 422, "V-1"),
        (add(client, asset_no="V-2", kind="virtual", parent_asset_id=999), 422, "상위 자산"),
        (put(vm, asset_no="V-1", kind="virtual", parent_asset_id=vm["id"]), 422, "자기 자신"),
        (put(rack, asset_no="P-1", kind="virtual"), 409, "V-1"),
        (client.delete(f"/v1/assets/{rack['id']}", headers=ADMIN), 409, "V-1"),
        (put({"id": 999}, asset_no="P-9", kind="physical"), 404, "자산"),
        (client.delete("/v1/assets/999", headers=ADMIN), 404, "자산"),
    ]
    for response, status, words in cases:
        assert (response.status_code, words in response.json()["detail"]) == (status, True), response.text
        assert response.json()["detail"].endswith("요."), "무엇을 하면 되는지까지 말한다"


def test_a_renamed_asset_gives_up_its_old_number(client):
    renamed = add(client, asset_no="P-1").json()
    assert client.put(f"/v1/assets/{renamed['id']}", headers=ADMIN, json={"asset_no": "P-2", "kind": "physical"}).status_code == 200
    assert [add(client, asset_no=no).status_code for no in ("P-1", "p-2")] == [201, 409]


def test_a_long_list_of_vms_is_sorted_and_cut(client):
    rack = add(client, asset_no="P-1").json()
    for number in range(12, 0, -1):
        add(client, asset_no=f"V-{number:02}", kind="virtual", parent_asset_id=rack["id"])
    refused = client.delete(f"/v1/assets/{rack['id']}", headers=ADMIN)
    assert refused.status_code == 409
    assert ": V-01, V-02, V-03, V-04, V-05, V-06, V-07, V-08, V-09, V-10 외 2개. " in refused.json()["detail"]


# --- 지운 자산 ---
def test_an_open_editor_does_not_save_over_another_asset(client, repo, clock):
    """SQLite 는 마지막 자산을 지우면 그 id 를 다음 자산에 다시 준다."""
    deleted = add(client, asset_no="P-1").json()
    assert client.delete(f"/v1/assets/{deleted['id']}", headers=ADMIN).status_code == 200
    clock.advance(hours=1)
    other = add(client, asset_no="P-2").json()
    body = {"asset_no": "P-1", "kind": "physical", "expected_revision": deleted["revision"]}
    assert client.put(f"/v1/assets/{deleted['id']}", headers=ADMIN, json=body).status_code in (404, 409)
    assert repo.list_assets() == [other]
