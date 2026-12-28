"""자산 대장 ↔ 수집 호스트 자동 연결 규칙(순수 로직). 우선순위: 명시 연결 > 시리얼 > 호스트명 > IP, 모호하면 연결하지 않는다."""
import sys
import unicodedata

import pytest

from swinventory.common.models import HardwareInfo
from swinventory.server.assetview import AssetBook


def asset(id, no, kind="physical", serial="", hostname="", domain="", ip="", parent=None, host_id=None, note=""):
    return {"id": id, "asset_no": no, "kind": kind, "serial": serial, "hostname": hostname, "domain": domain, "ip": ip,
            "parent_asset_id": parent, "host_id": host_id, "note": note}


def host(host_id, hostname):
    return {"host_id": host_id, "hostname": hostname}


def hw(kind="physical", serial="", fqdn="", virt="", domain=None):
    from swinventory.common.hardware import domain_of
    return HardwareInfo(kind, virt, "", "", serial, fqdn, domain if domain is not None else domain_of(fqdn))


def book(assets, hosts, hardware=None, ips=None):
    return AssetBook(assets, hosts, hardware or {}, ips or {})


def linked(b, asset_id):
    return b.link_of_asset(asset_id)


# --- 연결 규칙 ---
def test_serial_match_ignores_case_spaces_and_hyphens():
    b = book([asset(1, "A-1", serial="vmware-56 4d 5c")], [host("h1", "x")], {"h1": hw(serial="VMWARE-56-4D-5C")})
    assert linked(b, 1) == ("h1", "serial")


def test_hostname_match_short_vs_fqdn_and_case():
    b = book([asset(1, "A-1", hostname="WEB01")], [host("h1", "web01.corp.example.com")], {"h1": hw(fqdn="web01.corp.example.com")})
    assert linked(b, 1) == ("h1", "hostname")
    b = book([asset(1, "A-1", hostname="web01", domain="corp.example.com")], [host("h1", "web01")], {"h1": hw(fqdn="web01.corp.example.com")})
    assert linked(b, 1) == ("h1", "hostname")


def test_hostname_match_rejected_when_domains_differ():
    b = book([asset(1, "A-1", hostname="web01", domain="a.example.com")], [host("h1", "web01")], {"h1": hw(fqdn="web01.b.example.com")})
    assert linked(b, 1) is None


@pytest.mark.parametrize("ledger, collected, matches", [
    (dict(hostname="Web01.Corp.Example.COM"), dict(hostname="web01", fqdn="web01.corp.example.com"), True),
    (dict(hostname="web01.corp.example.com."), dict(hostname="WEB01.corp.example.com"), True),
    (dict(hostname="web01"), dict(hostname="web01.corp.example.com"), True),
    (dict(hostname="web01.corp.example.com"), dict(hostname="web01"), True),                                     # 수집 쪽 도메인을 모른다
    (dict(hostname="web01", domain="Corp.Example.com"), dict(hostname="web01", domain="corp.example.com"), True),
    (dict(hostname="web01.a.example.com", domain="b.example.com"), dict(hostname="web01.a.example.com"), True),  # 호스트명에 적힌 도메인이 먼저다
    (dict(hostname="회계서버"), dict(hostname="회계서버"), True),
    (dict(hostname=unicodedata.normalize("NFD", "회계서버")), dict(hostname="회계서버"), True),                   # 맥에서 온 파일은 자모가 풀려 있다
    (dict(hostname="app.corp.example.com"), dict(hostname="web01", fqdn="app.corp.example.com"), True),           # 호스트명과 FQDN 의 이름이 다른 서버
    (dict(hostname="web01.corp.example.com"), dict(hostname="web01", fqdn="web01.localdomain"), True),           # 배포판이 붙인 localdomain 은 도메인이 아니다
    (dict(hostname="web01.corp.example.com"), dict(hostname="web01.corp.example.com", fqdn="web01.localdomain"), True),
    (dict(hostname="web01.corp.example.com"), dict(hostname="web01..corp.example.com"), True),
    (dict(hostname="web01.a.example.com"), dict(hostname="web01.b.example.com"), False),
    (dict(hostname="web01", domain="a.example.com"), dict(hostname="web01", fqdn="web01.b.example.com"), False),
    (dict(hostname="web01.a.example.com"), dict(hostname="web01", domain="b.example.com"), False),
    (dict(hostname="web01.a.example.com"), dict(hostname="web01", fqdn="web01.b.example.com", domain=""), False),    # 도메인이 이름 한쪽에만 적혀 있다
    (dict(hostname="web01.a.example.com"), dict(hostname="web01.b.example.com", fqdn="web01", domain=""), False),
    (dict(hostname="web1"), dict(hostname="web01"), False),
])
def test_hostname_comparison_considers_case_and_domain(ledger, collected, matches):
    h = hw(fqdn=collected.get("fqdn", ""), domain=collected.get("domain"))
    b = book([asset(1, "A-1", **ledger)], [host("h1", collected["hostname"])], {"h1": h})
    assert linked(b, 1) == (("h1", "hostname") if matches else None)
    explicit = book([asset(1, "A-1", host_id="h1", **ledger)], [host("h1", collected["hostname"])], {"h1": h})
    assert explicit.host_view("h1")["flags"] == ([] if matches else ["hostname_mismatch"]), "연결과 불일치 표시는 같은 기준을 쓴다"


def test_full_name_match_wins_over_a_host_whose_domain_is_unknown():
    named, unknown = host("h1", "web01.corp.example.com"), host("h2", "web01")
    b = book([asset(1, "A", hostname="web01", domain="corp.example.com")], [named, unknown])
    assert linked(b, 1) == ("h1", "hostname")
    b = book([asset(1, "A", hostname="web01.corp.example.com"), asset(2, "B", hostname="web01")], [named])
    assert linked(b, 1) == ("h1", "hostname") and linked(b, 2) is None
    b = book([asset(1, "A", hostname="web01.corp.example.com")], [named, host("h3", "web01.corp.example.com")])
    assert linked(b, 1) is None, "전체 이름까지 같은 호스트가 둘이면 고를 수 없다"
    b = book([asset(1, "A", hostname="web01")], [named, unknown])
    assert linked(b, 1) is None, "도메인을 적지 않으면 둘 다 후보다"


def test_ip_match():
    b = book([asset(1, "A-1", ip="10.0.0.5")], [host("h1", "x")], ips={"h1": {"10.0.0.5", "fe80::1"}})
    assert linked(b, 1) == ("h1", "ip")


def test_ipv6_is_compared_in_canonical_form():
    for ledger, collected in (("2001:DB8:0:0:0:0:0:5", "2001:db8::5"), ("2001:db8::5", "2001:0DB8::0005")):
        b = book([asset(1, "A-1", ip=ledger)], [host("h1", "x")], ips={"h1": {collected}})
        assert linked(b, 1) == ("h1", "ip") and b.host_view("h1")["flags"] == []


@pytest.mark.parametrize("ledger, hostname, serial, linked_by_ip", [
    (dict(serial="OLD-SN"), "new01", "NEW-SN", False),
    (dict(hostname="old01"), "new01", "", False),
    (dict(hostname="old01", domain="a.example.com"), "old01.b.example.com", "", False),       # 첫 이름만 같고 도메인이 다르다
    (dict(serial="OLD-SN", hostname="old01"), "new01", "NEW-SN", False),
    (dict(serial="SAME", hostname="old01"), "new01", "", False),
    (dict(), "new01", "NEW-SN", True),
    (dict(serial="OLD-SN"), "new01", "", True),                                               # 한쪽에만 있는 값은 다르다고 볼 수 없다
    (dict(serial="To Be Filled By O.E.M."), "new01", "NEW-SN", True),                         # 자리표시자는 값이 아니다
])
def test_reused_ip_does_not_link_a_different_server(ledger, hostname, serial, linked_by_ip):
    """폐기한 서버의 IP 를 새 서버가 이어받으면, 옛 자산의 담당자와 비고가 새 서버에 붙으면 안 된다."""
    b = book([asset(1, "OLD", ip="10.0.0.5", **ledger)], [host("h1", hostname)], {"h1": hw(serial=serial)}, {"h1": {"10.0.0.5"}})
    assert linked(b, 1) == (("h1", "ip") if linked_by_ip else None)
    assert b.host_view("h1")["asset_no"] == ("OLD" if linked_by_ip else None)


def test_ip_can_settle_an_ambiguous_serial_or_hostname():
    hosts, ips = [host("h1", "web01"), host("h2", "web01")], {"h1": {"10.0.0.1"}, "h2": {"10.0.0.2"}}
    clone = {"h1": hw(serial="CLONE"), "h2": hw(serial="CLONE")}
    b = book([asset(1, "A", serial="CLONE", hostname="web01", ip="10.0.0.2")], hosts, clone, ips)
    assert linked(b, 1) == ("h2", "ip")


def test_ip_used_by_two_hosts_is_not_evidence_and_a_stale_asset_does_not_block_the_new_one():
    both = {"h1": {"10.0.0.5"}, "h2": {"10.0.0.5"}}
    b = book([asset(1, "A", serial="S1", ip="10.0.0.5")], [host("h1", "a"), host("h2", "b")], {"h1": hw(serial="S2")}, both)
    assert linked(b, 1) is None, "IP 가 충돌하면 시리얼이 다른 쪽을 빼더라도 남은 하나를 고르지 않는다"
    bridge = {"h1": {"10.0.0.5", "172.17.0.1"}, "h2": {"10.0.0.6", "172.17.0.1"}}
    b = book([asset(1, "A", ip="172.17.0.1"), asset(2, "B", ip="10.0.0.5")], [host("h1", "a"), host("h2", "b")], ips=bridge)
    assert linked(b, 1) is None and linked(b, 2) == ("h1", "ip"), "함께 쓰는 주소는 다른 자산의 연결도 막지 않는다"
    b = book([asset(1, "OLD", hostname="old01", ip="10.0.0.5"), asset(2, "NEW", ip="10.0.0.5")], [host("h1", "new01")], ips={"h1": {"10.0.0.5"}})
    assert linked(b, 1) is None and linked(b, 2) == ("h1", "ip")
    b = book([asset(1, "A", ip="10.0.0.5"), asset(2, "B", ip="10.0.0.6")], [host("h1", "x")], ips={"h1": {"10.0.0.5", "10.0.0.6"}})
    assert linked(b, 1) is None and linked(b, 2) is None, "한 서버의 두 주소가 서로 다른 자산을 가리킨다"
    b = book([asset(1, "OLD", serial="S1"), asset(2, "NEW", ip="10.0.0.5")], [host("h1", "a"), host("h2", "b")], {"h1": hw(serial="S1")}, both)
    assert linked(b, 2) == ("h2", "ip"), "다른 자산에 이미 연결된 서버는 후보가 아니다"


def same_ip(b) -> dict[str, list[str]]:
    return {row["asset"]["asset_no"]: [found["hostname"] for found in row["same_ip_hosts"]] for row in b.rows() if row["asset"]}


def test_servers_that_only_share_the_ip_are_named_for_the_admin_to_decide():
    """이어받은 IP 인지, 이름을 바꾼 같은 서버인지는 사람이 안다. 이미 어느 자산의 서버인 것은 후보가 아니다."""
    old, new = asset(1, "A-old", serial="S1", hostname="old01", ip="2001:DB8:0::5"), asset(2, "A-new", hostname="web02", ip="10.0.0.9")
    hosts, hardware = [host("h1", "web01"), host("h2", "web02"), host("h3", "web03")], {"h1": hw(serial="S9")}
    b = book([old, new], hosts, hardware, {"h1": {"2001:db8::5"}, "h2": {"10.0.0.9", "2001:db8::5"}, "h3": {"10.0.0.9"}})
    assert (linked(b, 1), linked(b, 2)) == (None, ("h2", "hostname"))
    assert same_ip(b) == {"A-old": ["web01"], "A-new": []}
    assert b.rows()[0]["same_ip_hosts"] == [{"host_id": "h1", "hostname": "web01"}]
    assert [row["same_ip_hosts"] for row in b.rows() if row["status"] == "unregistered"] == [[], []]
    b = book([old, asset(3, "A-same", ip="2001:db8::5")], hosts[:1], hardware, {"h1": {"2001:db8::5"}})
    assert linked(b, 3) == ("h1", "ip") and same_ip(b) == {"A-old": [], "A-same": []}


def test_an_address_used_everywhere_does_not_list_every_server():
    nat = {f"h{n}": {"10.0.2.15"} for n in range(9)}
    b = book([asset(1, "A", ip="10.0.2.15"), asset(2, "B")], [host(host_id, f"vm{host_id}") for host_id in nat], ips=nat)
    assert same_ip(b) == {"A": ["vmh0", "vmh1", "vmh2", "vmh3", "vmh4"], "B": []}


def test_priority_explicit_then_serial_then_hostname_then_ip():
    assets = [asset(1, "A", host_id="h3", serial="S1", hostname="web01", ip="10.0.0.1")]
    hosts = [host("h1", "web01"), host("h2", "other"), host("h3", "zzz")]
    hardware = {"h2": hw(serial="S1")}
    b = book(assets, hosts, hardware, {"h1": {"10.0.0.1"}})
    assert linked(b, 1) == ("h3", "explicit")
    b = book([asset(1, "A", serial="S1", hostname="web01", ip="10.0.0.1")], hosts, hardware, {"h1": {"10.0.0.1"}})
    assert linked(b, 1) == ("h2", "serial")                       # 시리얼이 호스트명·IP 보다 강한 증거
    b = book([asset(1, "A", hostname="web01", ip="10.0.0.9")], hosts, hardware, {"h2": {"10.0.0.9"}})
    assert linked(b, 1) == ("h1", "hostname")


def test_a_host_is_claimed_by_one_asset_only():
    b = book([asset(1, "A", serial="S1"), asset(2, "B", hostname="web01")], [host("h1", "web01")], {"h1": hw(serial="S1")})
    assert linked(b, 1) == ("h1", "serial") and linked(b, 2) is None
    b = book([asset(1, "A", host_id="h1"), asset(2, "B", host_id="h1")], [host("h1", "web01")])
    assert linked(b, 1) == ("h1", "explicit") and linked(b, 2) is None and b.host_view("h1")["asset_no"] == "A"


def test_ambiguous_serial_is_not_linked_but_hostname_still_can_be():
    """클론된 VM 은 같은 시리얼을 보고한다 — 시리얼로 아무 호스트나 묶으면 오연결이다."""
    hosts = [host("h1", "web01"), host("h2", "web02")]
    hardware = {"h1": hw(serial="CLONE"), "h2": hw(serial="CLONE")}
    b = book([asset(1, "A", serial="CLONE", hostname="web02")], hosts, hardware)
    assert linked(b, 1) == ("h2", "hostname")
    b = book([asset(1, "A", serial="CLONE")], hosts, hardware)
    assert linked(b, 1) is None


def test_two_assets_with_the_same_serial_are_ambiguous():
    b = book([asset(1, "A", serial="S"), asset(2, "B", serial="S")], [host("h1", "x")], {"h1": hw(serial="S")})
    assert linked(b, 1) is None and linked(b, 2) is None


def test_ambiguous_hostname_two_hosts_same_short_name():
    hosts = [host("h1", "web01"), host("h2", "web01")]
    b = book([asset(1, "A", hostname="web01")], hosts, {"h1": hw(fqdn="web01.a.com"), "h2": hw(fqdn="web01.b.com")})
    assert linked(b, 1) is None
    b = book([asset(1, "A", hostname="web01", domain="b.com")], hosts, {"h1": hw(fqdn="web01.a.com"), "h2": hw(fqdn="web01.b.com")})
    assert linked(b, 1) == ("h2", "hostname")               # 도메인을 적어 두면 구분된다


def test_placeholder_serials_never_match():
    b = book([asset(1, "A", serial="To Be Filled By O.E.M.")], [host("h1", "x")], {"h1": hw(serial="To Be Filled By O.E.M.")})
    assert linked(b, 1) is None


def test_dangling_explicit_link_to_a_deleted_host_is_ignored():
    b = book([asset(1, "A", host_id="gone")], [host("h1", "x")])
    assert linked(b, 1) is None
    assert b.rows()[0]["status"] == "uncollected"


# --- 호스트 쪽 보기(다른 목록에 붙는 열) ---
def test_host_without_asset_shows_detected_values():
    b = book([], [host("h1", "web01")], {"h1": hw("virtual", "SN", "web01.corp.local", "vmware")})
    v = b.host_view("h1")
    assert (v["asset_id"], v["asset_no"]) == (None, None)
    assert (v["kind"], v["kind_source"], v["virt"], v["domain"], v["serial"]) == ("virtual", "detected", "vmware", "corp.local", "SN")


def test_host_without_any_hardware_is_unknown():
    v = book([], [host("h1", "x")]).host_view("h1")
    assert v["kind"] == "unknown" and v["kind_source"] == "detected" and v["domain"] == ""


def test_asset_values_override_detected_and_fill_gaps():
    known = asset(1, "A-77", "virtual", serial="LEDGER", domain="corp.example.com", ip="10.0.0.9", host_id="h1")
    b = book([known], [host("h1", "web01")], {"h1": hw("physical", "REAL-SN", "web01.old.example.com")}, {"h1": {"10.0.0.5"}})
    for v in (b.host_view("h1"), b.rows()[0]):
        assert (v["kind"], v["kind_source"], v["domain"], v["serial"]) == ("virtual", "asset", "corp.example.com", "LEDGER")
    assert (b.host_view("h1")["asset_no"], b.rows()[0]["ip"]) == ("A-77", "10.0.0.9")
    b = book([asset(1, "A", hostname="web01")], [host("h1", "web01")], {"h1": hw("physical", "REAL-SN", "web01.corp.example.com")}, {"h1": {"10.0.0.5"}})
    for v in (b.host_view("h1"), b.rows()[0]):
        assert (v["domain"], v["serial"]) == ("corp.example.com", "REAL-SN")
    assert b.rows()[0]["ip"] == "10.0.0.5"


def test_collected_values_are_not_mixed_with_the_ledger():
    known = asset(1, "A", "virtual", serial="LEDGER", hostname="ledger01", domain="ledger.example.com", ip="10.9.9.9", host_id="h1")
    b = book([known], [host("h1", "web01")], {"h1": hw("physical", "REAL-SN", "web01.corp.example.com")}, {"h1": {"10.0.0.6", "10.0.0.5"}})
    assert b.collected("h1") == {"host_id": "h1", "hostname": "web01", "kind": "physical", "virt": "", "domain": "corp.example.com",
                                 "serial": "REAL-SN", "ips": ["10.0.0.5", "10.0.0.6"]}


def test_flags_kind_serial_and_ip_mismatch():
    b = book([asset(1, "A", "physical", serial="LEDGER-SN", hostname="web01", ip="10.9.9.9")], [host("h1", "web01")],
             {"h1": hw("virtual", "OTHER-SN", "web01", "vmware")}, {"h1": {"10.0.0.5"}})
    assert set(b.host_view("h1")["flags"]) == {"kind_mismatch", "serial_mismatch", "ip_mismatch"}


def test_flags_and_summary_report_a_different_hostname():
    b = book([asset(1, "A", serial="S1", hostname="old01")], [host("h1", "new01")], {"h1": hw(serial="S1")})
    assert linked(b, 1) == ("h1", "serial") and b.host_view("h1")["flags"] == ["hostname_mismatch"]
    assert b.summary()["hostname_mismatch"] == 1


def test_no_flags_when_consistent_or_unknowable():
    b = book([asset(1, "A", "virtual", hostname="web01", ip="10.0.0.5")], [host("h1", "web01")],
             {"h1": hw("container", "", "web01")}, {"h1": {"10.0.0.5"}})
    assert b.host_view("h1")["flags"] == []                  # 컨테이너/unknown 은 VM·물리와 비교하지 않는다
    b = book([asset(1, "A", serial="S1", ip="10.0.0.5", host_id="h1")], [host("h1", "web01")])
    assert b.host_view("h1")["flags"] == [], "수집하지 못한 값과는 비교하지 않는다"


# --- VM → 물리 호스트 ---
def test_vm_shows_parent_and_parent_lists_vms():
    assets = [asset(1, "P-1", "physical", hostname="예전 이름", host_id="h1"), asset(2, "V-1", "virtual", hostname="web01", parent=1)]
    b = book(assets, [host("h1", "esx01"), host("h2", "web01")])
    v = b.host_view("h2")
    assert (v["parent_asset_no"], v["parent_hostname"]) == ("P-1", "esx01")
    rows = {r["asset"]["asset_no"]: r for r in b.rows() if r["asset"]}
    assert rows["P-1"]["vm_count"] == 1 and rows["V-1"]["parent_asset_no"] == "P-1"


def test_parent_label_falls_back_to_asset_hostname_when_parent_not_collected():
    assets = [asset(1, "P-1", "physical", hostname="esx01"), asset(2, "V-1", "virtual", hostname="web01", parent=1)]
    v = book(assets, [host("h2", "web01")]).host_view("h2")
    assert v["parent_asset_no"] == "P-1" and v["parent_hostname"] == "esx01"


# --- 통합 목록 ---
def test_rows_cover_linked_uncollected_and_unregistered():
    b = book([asset(1, "A-1", hostname="web01"), asset(2, "A-2", hostname="ghost")], [host("h1", "web01"), host("h2", "stray")])
    by = {r["status"]: r for r in b.rows()}
    assert set(by) == {"linked", "uncollected", "unregistered"}
    assert by["linked"]["host_id"] == "h1" and by["uncollected"]["host_id"] is None and by["unregistered"]["asset"] is None
    assert [by[status]["kind_source"] for status in ("linked", "uncollected", "unregistered")] == ["asset", "asset", "detected"]
    assert b.summary() == {"assets": 2, "linked": 1, "uncollected": 1, "unregistered": 1, "physical": 2, "virtual": 0,
                           "kind_mismatch": 0, "ip_mismatch": 0, "serial_mismatch": 0, "hostname_mismatch": 0}


def test_summary_counts_effective_kind_over_all_hosts():
    b = book([asset(1, "A", "virtual", hostname="web01")], [host("h1", "web01"), host("h2", "db01")],
             {"h2": hw("physical", "S", "db01")})
    s = b.summary()
    assert (s["virtual"], s["physical"]) == (1, 1)           # 등록 자산은 대장 값, 미등록 호스트는 감지 값


# --- 규모 ---
def _calls(build) -> int:
    """함수 호출 횟수. 시간 대신 세면 장비가 바쁠 때도 결과가 같다."""
    count = 0

    def on_event(_frame, event, _arg):
        nonlocal count
        count += event in ("call", "c_call")

    sys.setprofile(on_event)
    try:
        build()
    finally:
        sys.setprofile(None)
    return count


def _ledger_and_hosts(shape: str, size: int):
    """shape 는 어느 값으로 이어지는지다. same 은 모든 값이 같아 하나도 이어지지 않는 최악의 경우다."""
    def value(prefix: str, n: int) -> str:
        return prefix if shape == "same" else f"{prefix}{n}"

    def address(n: int) -> str:
        return "172.17.0.1" if shape == "same" else f"10.{n // 250}.0.{n % 250}"

    on = lambda *shapes: shape in (*shapes, "same")  # noqa: E731
    assets = [asset(n, f"A-{n}", serial=value("SN", n) if on("serial") else "", hostname=value("web", n) if on("hostname", "fqdn") else "",
                    domain="corp.example.com" if on("fqdn") else "", ip=address(n) if on("ip") else "") for n in range(1, size + 1)]
    hosts = [host(f"h{n}", value("web", n)) for n in range(1, size + 1)]
    hardware = {f"h{n}": hw(serial=value("SN", n), fqdn=f"{value('web', n)}.corp.example.com") for n in range(1, size + 1)}
    return assets, hosts, hardware, {f"h{n}": {address(n), "fd00::1"} for n in range(1, size + 1)}


@pytest.mark.parametrize("shape", ["serial", "hostname", "fqdn", "ip", "same", "none"])
def test_linking_work_grows_with_the_number_of_servers_not_its_square(shape):
    small, large = _ledger_and_hosts(shape, 60), _ledger_and_hosts(shape, 240)
    assert len(list(book(*large).linked_assets())) == (0 if shape in ("same", "none") else 240)
    assert _calls(lambda: book(*large).rows()) < 5 * _calls(lambda: book(*small).rows()), "4배 늘면 일도 약 4배여야 한다"
