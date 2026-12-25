"""IP 대역에 붙이는 지역명. 어떤 길이의 접두사든 받고, 겹치면 가장 좁은 대역을 쓴다."""
import pytest
from fastapi.testclient import TestClient

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.ip_ranges import SETTING_KEY, IpRangeRuleIn, annotate_ip_regions, normalize_rules
from swinventory.server.timeutil import normalize_ts
from tests.server.conftest import T0, iface, make_snapshot

ING, RD, AD = ({"Authorization": f"Bearer {token}"} for token in ("ing", "rd", "adm"))
PATH = "/v1/network/ip-ranges"
RULES = {"10.20.5.64/26": "실험실", "10.20.0.0/16": "본사", "10.20.4.0/22": "연구동", "10.20.5.70/32": "프린터",
         "2001:db8:1::/48": "지사 v6", "2001:db8::/32": "본사 v6"}


def _regions(rules, *addresses):
    rows = [{"ip": address, "internal": False} for address in addresses]
    annotate_ip_regions(rows, normalize_rules([IpRangeRuleIn(cidr=cidr, label=label) for cidr, label in rules.items()]))
    return {row["ip"]: row["region"] for row in rows}


@pytest.mark.parametrize("address, region", [
    ("10.19.255.255", None), ("10.20.0.0", "본사"), ("10.20.3.255", "본사"),
    ("10.20.4.0", "연구동"), ("10.20.5.63", "연구동"), ("10.20.5.64", "실험실"), ("10.20.5.70", "프린터"), ("10.20.5.127", "실험실"), ("10.20.5.128", "연구동"),
    ("10.20.7.255", "연구동"), ("10.20.8.0", "본사"), ("10.21.0.0", None),
    ("2001:db7:ffff::1", None), ("2001:db8::1", "본사 v6"), ("2001:db8:1::5", "지사 v6"), ("2001:db8:2::", "본사 v6"), ("2001:db9::", None),
])
def test_the_narrowest_range_that_holds_the_address_names_it(address, region):
    assert _regions(RULES, address) == {address: region}


def test_a_range_for_everything_names_only_what_no_other_range_does():
    """/0 은 '그 밖의 모든 주소'다. IPv4 대역은 IPv6 주소를, IPv6 대역은 IPv4 주소를 가리키지 않는다."""
    assert _regions({"0.0.0.0/0": "그 밖", **RULES}, "10.20.0.1", "192.0.2.1", "2001:db9::1") == {
        "10.20.0.1": "본사", "192.0.2.1": "그 밖", "2001:db9::1": None}
    assert _regions({"::/0": "그 밖 v6"}, "0.0.0.1", "::1:0") == {"0.0.0.1": None, "::1:0": "그 밖 v6"}


@pytest.fixture
def client(repo, clock):
    return TestClient(create_app(repo, ApiSettings(ingest_tokens=("ing",), read_tokens=("rd",), admin_tokens=("adm",)), clock=clock))


def _save(client, *rules, revision=0):
    return client.put(PATH, headers=AD, json={"expected_revision": revision, "rules": [{"cidr": cidr, "label": label} for cidr, label in rules]})


def test_ranges_are_stored_as_networks_and_shown_with_the_addresses(client):
    saved = _save(client, ("10.20.5.70/26", "실험실"), ("2001:DB8:0:0::1/20", "v6"), ("10.20.4.1/255.255.252.0", "연구동"), ("192.0.2.7", "프린터"))
    assert saved.status_code == 200, saved.text
    assert [(rule["cidr"], rule["label"]) for rule in saved.json()["rules"]] == [
        ("10.20.4.0/22", "연구동"), ("10.20.5.64/26", "실험실"), ("192.0.2.7/32", "프린터"), ("2001::/20", "v6")]
    assert client.get(PATH, headers=RD).json() == saved.json()
    snapshot = make_snapshot(interfaces=[iface(addresses=("10.20.6.1/24", "10.20.5.65/24", "2001:db8::5/64", "198.51.100.1/24"))])
    assert client.post("/v1/ingest", headers=ING, json=snapshot.to_dict()).status_code == 200
    rows = client.get("/v1/network/ips", headers=RD).json()
    assert {(row["ip"], row["region"], row["region_cidr"]) for row in rows} == {
        ("10.20.6.1", "연구동", "10.20.4.0/22"), ("10.20.5.65", "실험실", "10.20.5.64/26"), ("2001:db8::5", "v6", "2001::/20"), ("198.51.100.1", None, None)}


def test_an_address_used_only_inside_the_server_has_no_region(client):
    """사내 대역을 172.16.0.0/12 로 적은 곳에서 docker0 의 172.17.0.1 이 모든 서버를 그 지역에 있는 것으로 만들지 않는다."""
    _save(client, ("172.16.0.0/12", "본사"))
    snapshot = make_snapshot(interfaces=[iface(addresses=("172.20.0.5/24",)), iface("docker0", "", ("172.17.0.1/16",))])
    assert client.post("/v1/ingest", headers=ING, json=snapshot.to_dict()).status_code == 200
    assert {(row["ip"], row["region"]) for row in client.get("/v1/network/ips", headers=RD).json()} == {("172.20.0.5", "본사"), ("172.17.0.1", None)}


@pytest.mark.parametrize("wrong", ["10.0.0.0/33", "2001:db8::/129", "서울", "10.0.0.0/8/9", "10.0.0/24", "010.0.0.0/8", " "])
def test_a_wrong_range_is_refused_with_its_place(client, wrong):
    response = _save(client, ("10.20.0.0/22", "연구동"), (wrong, "어딘가"))
    assert response.status_code == 422 and response.json()["detail"].startswith("2번째 대역"), response.text
    assert client.get(PATH, headers=RD).json() == {"rules": [], "revision": 0}


def test_the_same_network_written_twice_is_refused_with_both_places(client):
    response = _save(client, ("10.20.4.0/22", "연구동"), ("10.20.0.0/16", "본사"), ("10.20.5.9/22", "실험실"))
    assert response.status_code == 422 and response.json()["detail"].startswith("3번째 대역은 1번째 대역과 같습니다(10.20.4.0/22)"), response.text
    assert _save(client, ("10.20.4.0/22", "연구동"), ("10.20.4.0/23", "실험실")).status_code == 200       # 시작 주소가 같아도 길이가 다르면 다른 대역이다


@pytest.mark.parametrize("damaged", ["{", "[]", '{"revision": 3, "rules": [{"cidr": "10.0.0.0/33", "label": "본사"}]}'])
def test_a_damaged_setting_shows_no_region_and_can_be_saved_again(client, repo, damaged):
    repo.set_setting(SETTING_KEY, damaged, normalize_ts(T0))
    assert client.post("/v1/ingest", headers=ING, json=make_snapshot(interfaces=[iface(addresses=("10.20.6.1/24",))]).to_dict()).status_code == 200
    assert [row["region"] for row in client.get("/v1/network/ips", headers=RD).json()] == [None]
    assert client.get(PATH, headers=RD).json() == {"rules": [], "revision": 0}
    assert _save(client, ("10.20.0.0/16", "본사")).status_code == 200
    assert [row["region"] for row in client.get("/v1/network/ips", headers=RD).json()] == ["본사"]


def test_two_admins_saving_at_once_do_not_erase_each_other(client, repo, monkeypatch):
    """둘 다 같은 목록을 읽고 거의 함께 저장한다. 늦은 쪽은 거절되고 먼저 저장한 대역이 남는다."""
    read = repo.get_setting

    def someone_else_saves_right_after(key):
        value = read(key)
        monkeypatch.setattr(repo, "get_setting", read)
        assert _save(client, ("10.20.0.0/16", "본사")).status_code == 200
        return value

    monkeypatch.setattr(repo, "get_setting", someone_else_saves_right_after)
    late = _save(client, ("10.30.0.0/16", "지사"))
    assert late.status_code == 409 and "다시 편집" in late.json()["detail"]
    assert client.get(PATH, headers=RD).json() == {"rules": [{"cidr": "10.20.0.0/16", "label": "본사"}], "revision": 1}


def test_a_range_needs_a_name(client):
    response = _save(client, ("10.20.4.0/22", "  "))
    assert response.status_code == 422 and response.json()["detail"].startswith("1번째 대역"), response.text
