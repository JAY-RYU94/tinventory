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


def test_domain_length_is_checked_as_it_will_be_stored(client):
    assert len(("İ" * 200).lower()) > 255
    assert add(client, domain="İ" * 200).status_code == 422


# --- 줄바꿈 ---
def test_note_keeps_its_lines_and_other_values_become_one_line(client):
    saved = add(client, note=" 랙 A3\r\n  이관 예정\r3층\t창고\x00\n", primary_owner="홍길동\n(인프라)", serial="SN\t1", hostname="web01\r\n").json()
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


# --- 검사와 저장 사이의 동시 변경 ---
@pytest.fixture
def meanwhile(client, repo, monkeypatch):
    """다음 요청이 대장을 읽은 직후, 저장하기 전에 다른 사용자의 요청을 끼워 넣는다."""
    def arrange(someone_else):
        read = repo.list_assets

        def read_then_someone_saves():
            found = read()
            monkeypatch.setattr(repo, "list_assets", read)
            assert someone_else().status_code < 300
            return found
        monkeypatch.setattr(repo, "list_assets", read_then_someone_saves)
    return arrange


def test_a_change_made_while_saving_is_not_overwritten(client, meanwhile):
    asset = add(client, note="처음").json()
    save = lambda note: client.put(f"/v1/assets/{asset['id']}", headers=ADMIN, json={"asset_no": "A-1", "kind": "physical", "note": note})  # noqa: E731
    meanwhile(lambda: save("동료의 값"))
    late = save("늦은 값")
    assert late.status_code == 409 and "다른 사용자" in late.json()["detail"]
    assert row(client, asset["id"])["asset"]["note"] == "동료의 값"


def test_changes_that_collide_while_saving_are_refused(client, meanwhile):
    rack = add(client, asset_no="P-1").json()
    meanwhile(lambda: add(client, asset_no="A-1", note="먼저"))
    assert add(client, asset_no="a-1", note="나중").status_code == 409
    meanwhile(lambda: add(client, asset_no="V-1", kind="virtual", parent_asset_id=rack["id"]))
    refused = client.delete(f"/v1/assets/{rack['id']}", headers=ADMIN)
    assert refused.status_code == 409 and refused.json()["detail"].endswith("요.")
    first, vm = (client.get("/v1/assets", headers=READ, params={"q": no}).json()[0]["asset"]["id"] for no in ("A-1", "V-1"))
    meanwhile(lambda: client.delete(f"/v1/assets/{first}", headers=ADMIN))
    assert client.delete(f"/v1/assets/{first}", headers=ADMIN).status_code == 404
    meanwhile(lambda: client.delete(f"/v1/assets/{vm}", headers=ADMIN))
    gone = client.put(f"/v1/assets/{vm}", headers=ADMIN, json={"asset_no": "V-1", "kind": "virtual"})
    assert gone.status_code == 409 and gone.json()["detail"].endswith("요.")
    entries = client.get("/v1/audit", headers=ADMIN).json()["items"]
    assert [e["action"] for e in entries] == ["asset.delete"] * 2 + ["asset.create"] * 3, "거절된 변경은 기록에도 없다"
