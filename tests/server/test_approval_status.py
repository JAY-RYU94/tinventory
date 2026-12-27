"""전체 서버에서 승인이 필요한데 없는 소프트웨어와 곧 끝나는 승인을 모아 본다."""
from __future__ import annotations

import csv
import io
import tracemalloc
from datetime import timedelta

import pytest
from sqlalchemy import insert

from swinventory.common.models import PackageRecord
from swinventory.server.repo import schema as S
from swinventory.server.timeutil import normalize_ts
from tests.server.approvals import office, product
from tests.server.conftest import Clock, dpkg

UNAPPROVED, EXPIRING = "/v1/software-approvals/unapproved", "/v1/software-approvals/expiring"
HOSTS = f"{UNAPPROVED}/hosts"
DESK, NOTES = product("CorpDesk"), product("CorpNotes", "2.0")


def app(name, version):
    return PackageRecord("registry", name, version, "x64", package_type="application")


def table(site, path, who="read", **params):
    """CSV 응답의 행."""
    response = site.client.get(path, headers=site.headers(who), params={**params, "format": "csv"})
    assert response.status_code == 200 and response.headers["content-type"].startswith("text/csv")
    return list(csv.DictReader(io.StringIO(response.text.lstrip("\ufeff"))))


def install_many(repo, count):
    """app1 에 앱을 count 개 설치하고 그 제품들을 돌려준다."""
    products = [{"host_id": "app1", "source": "registry", "name": f"App {number:05}", "arch": "x64", "version": "1.0"} for number in range(count)]
    with repo._engine.begin() as connection:
        connection.execute(insert(S.installed_packages), products)
    return products


def heavy_export(site, path, who, **params):
    """CSV 의 행과, 만드는 동안 쓴 메모리가 파일의 몇 배인지."""
    headers = site.headers(who)
    tracemalloc.start()
    try:
        response = site.client.get(path, headers=headers, params={**params, "format": "csv"})
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert response.status_code == 200, response.text
    return list(csv.DictReader(io.StringIO(response.text.lstrip("\ufeff")))), peak / len(response.content)


# --- 승인이 필요한데 없는 설치 ---

@pytest.fixture(scope="module")
def fleet(shared_repo):
    """app1 의 CorpDesk 와 app3 의 CorpMail 을 승인했고, CorpDraw 는 사전 허용했다. win1·win2 에는 분류하지 않은 앱이 있다."""
    site = office(shared_repo, Clock())
    site.install("app3", dpkg("CorpDraw", "3.0"), dpkg("CorpMail", "1.0"), PackageRecord("dpkg", "bash", "5.2", "amd64", package_type="os"),
                 PackageRecord("pypi", "requests", "2.32", "", package_type="library"), sources=("dpkg", "pypi"))
    for name in ("CorpDraw", "CorpMail"):
        site.classify(name)
    site.preapprove(product("CorpDraw"))
    site.install("win1", app("Slack", "4.0"), app("Zoom", "6.0"), sources=("registry",))
    site.install("win2", app("Slack", "4.0"), app("Zoom", "6.1"), sources=("registry",))
    site.allow_hosts("kim", "app1", "app2", "app3")
    site.approved("kim", "app1", DESK, days=20)
    site.approved("kim", "app3", product("CorpMail"), days=40)
    asset = {"asset_no": "IT-0002", "kind": "virtual", "host_id": "app2", "primary_owner": "홍길동", "secondary_owner": "김부관"}
    assert site.post("alice", "/v1/assets", asset).status_code == 201
    return site


def test_unapproved_software_is_listed_once_for_all_its_versions(fleet):
    """승인은 제품에 걸린다. 버전마다 한 줄이면 한 번이면 될 신청을 여러 번 하라는 뜻이 된다."""
    page = fleet.get("read", UNAPPROVED)
    assert [(row["name"], row["category"], row["version_count"], row["host_count"]) for row in page["items"]] == [
        ("CorpDesk", "business_app", 1, 1), ("CorpNotes", "business_app", 1, 2), ("Slack", "needs_review", 1, 2), ("Zoom", "needs_review", 2, 2)]
    assert page["total"] == 4
    assert page["items"][0] == {"source": "dpkg", "name": "CorpDesk", "arch": "amd64", "category": "business_app", "product_name": "CorpDesk",
                                "publisher": "Example", "version": "1.0", "version_count": 1, "host_count": 1}


@pytest.mark.parametrize("params, names", [
    ({"category": "business_app"}, ["CorpDesk", "CorpNotes"]), ({"category": "needs_review"}, ["Slack", "Zoom"]),
    ({"source": "registry"}, ["Slack", "Zoom"]), ({"host": "app1"}, ["CorpNotes"]), ({"q": "corp"}, ["CorpDesk", "CorpNotes"]),
    ({"q": "example"}, ["CorpDesk", "CorpNotes"]), ({"q": "100%"}, []),
    ({"sort": "name", "direction": "desc"}, ["Zoom", "Slack", "CorpNotes", "CorpDesk"]),
    ({"sort": "hosts", "direction": "desc"}, ["CorpNotes", "Slack", "Zoom", "CorpDesk"]),
], ids=lambda value: " ".join(map(str, value.values())) if isinstance(value, dict) else "")
def test_unapproved_software_can_be_filtered_and_sorted(fleet, params, names):
    page = fleet.get("read", UNAPPROVED, **params)
    assert [row["name"] for row in page["items"]] == names and page["total"] == len(names)
    assert [row["name"] for row in table(fleet, UNAPPROVED, **params)] == names, "CSV 도 화면에 보이는 조건 그대로다"


@pytest.mark.parametrize("path", [UNAPPROVED, HOSTS, EXPIRING])
@pytest.mark.parametrize("params", [{"sort": "unknown"}, {"direction": "up"}, {"page": 0}])
def test_unknown_conditions_are_refused(fleet, path, params):
    assert fleet.client.get(path, headers=fleet.headers("read"), params=params).status_code == 422


def test_only_categories_that_need_an_approval_can_be_chosen(fleet):
    for path in (UNAPPROVED, HOSTS):
        assert fleet.client.get(path, headers=fleet.headers("read"), params={"category": "os_package"}).status_code == 422


def test_pages_keep_the_total_even_past_the_end(fleet):
    pages = [fleet.get("read", UNAPPROVED, page=number, page_size=3) for number in (1, 2, 3)]
    assert [[row["name"] for row in page["items"]] for page in pages] == [["CorpDesk", "CorpNotes", "Slack"], ["Zoom"], []]
    assert [page["total"] for page in pages] == [4, 4, 4]
    assert len(table(fleet, UNAPPROVED, page_size=1)) == 4, "CSV 는 쪽으로 나누지 않는다"


def test_servers_using_unapproved_software_are_listed_with_their_owners(fleet):
    page = fleet.get("read", HOSTS, source="dpkg", name="CorpDesk", arch="amd64")
    assert page["total"] == 1
    row = page["items"][0]
    assert {key: row[key] for key in ("host_id", "hostname", "name", "versions", "category", "asset_no", "primary_owner", "secondary_owner")} == {
        "host_id": "app2", "hostname": "app2.example", "name": "CorpDesk", "versions": ["1.0"], "category": "business_app",
        "asset_no": "IT-0002", "primary_owner": "홍길동", "secondary_owner": "김부관"}
    assert [(row["host_id"], row["name"], row["asset_no"], row["primary_owner"]) for row in table(fleet, HOSTS, host="app2")] == [
        ("app2", "CorpDesk", "IT-0002", "홍길동"), ("app2", "CorpNotes", "IT-0002", "홍길동")]


@pytest.mark.parametrize("params, installed", [
    ({"category": "business_app"}, ["app1 CorpNotes", "app2 CorpDesk", "app2 CorpNotes"]),
    ({"category": "needs_review", "sort": "name"}, ["win1 Slack", "win2 Slack", "win1 Zoom", "win2 Zoom"]),
    ({"name": "Slack", "direction": "desc"}, ["win2 Slack", "win1 Slack"]), ({"name": "Zoom"}, ["win1 Zoom", "win2 Zoom"]),
    ({"q": "win1.example"}, ["win1 Slack", "win1 Zoom"]), ({"host": "app1"}, ["app1 CorpNotes"]), ({"source": "pypi"}, []),
], ids=lambda value: " ".join(map(str, value.values())) if isinstance(value, dict) else "")
def test_servers_using_unapproved_software_can_be_filtered_and_sorted(fleet, params, installed):
    page = fleet.get("read", HOSTS, **params)
    assert [f"{row['host_id']} {row['name']}" for row in page["items"]] == installed and page["total"] == len(installed)
    assert [f"{row['host_id']} {row['name']}" for row in table(fleet, HOSTS, **params)] == installed


def test_the_lists_agree_with_the_software_shown_on_every_server(fleet):
    for host_id in ("app1", "app2", "app3", "win1", "win2"):
        shown = {(row["source"], row["name"], row["arch"], row["version"]) for row in fleet.get("read", f"/v1/hosts/{host_id}/software-summary")["items"]
                 if row["approval_status"] in ("not_active", "classification_required")}
        listed = {(row["source"], row["name"], row["arch"], version) for row in fleet.get("read", HOSTS, host=host_id)["items"] for version in row["versions"]}
        assert listed == shown, host_id
    assert sum(row["host_count"] for row in fleet.get("read", UNAPPROVED)["items"]) == fleet.get("read", HOSTS)["total"]


def test_the_overview_counts_software_and_servers(fleet):
    assert fleet.get("read", "/v1/overview")["software_approvals"] == {
        "unapproved": {"software": 2, "hosts": 2}, "unclassified": {"software": 2, "hosts": 2}, "expiring": {"approvals": 1, "within_days": 30}}


def test_an_approval_covers_every_version_of_that_product_on_that_server_only(repo, clock):
    site = office(repo, clock)
    until = site.approved("kim", "app1", DESK, days=20)["approval_until"]
    newer, others = product("CorpDesk", "1.1"), [product("CorpDesk", arch="arm64"), product("CorpDesk", source="rpm")]
    site.install("app1", *(PackageRecord(i["source"], i["name"], i["version"], i["arch"]) for i in (DESK, newer, *others)), sources=("dpkg", "rpm"))
    site.classify("CorpDesk", arch="arm64")
    site.classify("CorpDesk", source="rpm")

    def shown(host_id):
        items = site.get("alice", f"/v1/hosts/{host_id}/software-summary")["items"]
        return {tuple(row[key] for key in DESK): (row["approval_status"], row["approval_until"], row["request_status"]) for row in items if row["name"] == "CorpDesk"}

    assert shown("app1") == {**{tuple(item.values()): ("active", until, "approved") for item in (DESK, newer)},
                             **{tuple(item.values()): ("not_active", None, None) for item in others}}
    assert shown("app2") == {tuple(DESK.values()): ("not_active", None, None)}
    assert site.submit("kim", "app1", *others).status_code == site.submit("kim", "app2", DESK).status_code == 201, "승인한 것이 아니므로 새로 신청한다"


def test_a_request_approved_while_the_software_is_read_does_not_mix_two_moments(file_repo, clock):
    """서버의 설치와 승인을 읽은 뒤에 신청을 읽는다. 그 사이에 승인하면, 신청은 승인됐는데 승인은 없는 것으로 보인다."""
    site = office(file_repo, clock)
    waiting = site.requested("kim", "app1", DESK)
    site.assign(waiting["id"])
    approving = site.approve_after("AS approval_until", waiting["id"], days=30)

    def shown():
        (row,) = (row for row in site.get("alice", "/v1/hosts/app1/software-summary")["items"] if row["name"] == "CorpDesk")
        return row["approval_status"], row["request_status"]

    assert shown() == ("not_active", "reviewing")
    approving.join(30)
    assert shown() == ("active", "approved")


def test_software_returns_to_the_list_when_its_approval_ends(repo, clock):
    site = office(repo, clock)
    site.approved("kim", "app1", DESK, days=20)
    assert [row["host_id"] for row in site.get("read", HOSTS, name="CorpDesk")["items"]] == ["app2"]
    site.clock.advance(days=20)
    assert [row["host_id"] for row in site.get("read", HOSTS, name="CorpDesk")["items"]] == ["app1", "app2"]


def test_a_large_export_does_not_hold_every_row_in_memory(repo, clock):
    """행은 서버 수만큼 늘어난다. 모두 올려 두면 내보내기 한 번에 서버의 메모리가 모자란다."""
    site = office(repo, clock)
    install_many(repo, 20_000)
    exported, times = heavy_export(site, HOSTS, "read", category="needs_review")
    assert len(exported) == 20_000 and times < 10


# --- 곧 끝나는 승인 ---

@pytest.fixture
def site(repo, clock):
    return office(repo, clock)


def expiring(site, who="alice", **params):
    return [(row["host_id"], row["name"]) for row in site.get(who, EXPIRING, **params)["items"]]


def test_approvals_are_listed_from_thirty_days_before_the_expiry_until_they_are_renewed(site):
    site.approved("kim", "app1", DESK, days=40)
    soon = site.approved("kim", "app2", NOTES, days=10)
    assert expiring(site) == [("app2", "CorpNotes")] and expiring(site, days=60) == [("app2", "CorpNotes"), ("app1", "CorpDesk")]
    assert expiring(site, days=60, sort="name") == [("app1", "CorpDesk"), ("app2", "CorpNotes")]
    assert expiring(site, days=60, host="app1") == expiring(site, days=60, q="corpdesk") == expiring(site, days=60, q="app1.example") == [("app1", "CorpDesk")]
    row = site.get("alice", EXPIRING)["items"][0]
    assert row["approval_until"] == soon["approvals"][0]["valid_until"]
    assert (row["request_id"], row["request_no"], row["request_status"]) == (soon["id"], soon["request_no"], "approved")

    renewal = site.requested("kim", "app2", NOTES)
    row = site.get("alice", EXPIRING)["items"][0]
    assert (row["request_id"], row["request_status"]) == (renewal["id"], "submitted"), "갱신 신청이 진행 중인지 보인다"
    site.assign(renewal["id"])
    assert site.approve("alice", renewal["id"], days=300).status_code == 200
    assert expiring(site) == []
    site.clock.advance(days=10)
    assert expiring(site) == [("app1", "CorpDesk")]
    site.clock.advance(days=30)
    assert expiring(site) == [], "끝난 승인은 승인이 없는 소프트웨어 목록에 나온다"
    assert ("app1", "CorpDesk") in [(row["host_id"], row["name"]) for row in site.get("alice", HOSTS)["items"]]


def _uninstall(site):
    site.install("app1", dpkg("CorpNotes", "2.0"))


def _reclassify(site):
    site.classify("CorpDesk", "os_package")


def _allow_centrally(site):
    site.preapprove(DESK)


@pytest.mark.parametrize("change", [_uninstall, _reclassify, _allow_centrally])
def test_approvals_that_are_no_longer_needed_are_not_listed(site, change):
    site.approved("kim", "app1", DESK, days=10)
    assert expiring(site) == [("app1", "CorpDesk")]
    change(site)
    assert expiring(site) == [] and site.get("read", "/v1/overview")["software_approvals"]["expiring"]["approvals"] == 0


def test_an_approval_still_ends_after_the_software_was_updated(site):
    """승인은 버전을 올려도 이어진다. 목록에서 빠지면 끝나는 것을 모른다."""
    site.approved("kim", "app1", DESK, days=10)
    site.install("app1", dpkg("CorpDesk", "1.10"), dpkg("CorpDesk", "1.9"), dpkg("CorpNotes", "2.0"))
    (row,) = site.get("alice", EXPIRING)["items"]
    assert (row["host_id"], row["name"], row["versions"]) == ("app1", "CorpDesk", ["1.9", "1.10"])
    assert [row["host_id"] for row in site.get("alice", HOSTS, name="CorpDesk")["items"]] == ["app2"]


def test_request_details_are_limited_to_people_who_may_see_them(site):
    site.approved("kim", "app1", DESK, days=10)
    site.approved("kim", "app2", NOTES, days=10)
    assert expiring(site, "kim") == [("app1", "CorpDesk"), ("app2", "CorpNotes")]
    assert expiring(site, "lee") == [("app1", "CorpDesk")], "요청자는 지정된 서버만 본다"
    (seen_by_lee,), (seen_by_kim, _) = (site.get(who, EXPIRING)["items"] for who in ("lee", "kim"))
    assert seen_by_lee["request_id"] is None and seen_by_kim["request_id"] is not None, "다른 사람의 신청 번호는 보이지 않는다"
    assert not {"request_id", "request_no", "request_status", "batch_id"} & site.get("read", EXPIRING)["items"][0].keys()


def test_a_request_is_shown_only_for_its_own_software(site):
    """이름만 같은 다른 아키텍처·출처나 다른 서버의 신청이 붙으면, 갱신하지 않은 것이 갱신하는 중으로 보인다."""
    others = [*(product("CorpDesk", arch=arch) for arch in ("aarch64", "x64")), *(product("CorpDesk", source=source) for source in ("apk", "rpm"))]
    site.install("app1", *(PackageRecord(i["source"], i["name"], i["version"], i["arch"]) for i in (DESK, *others)), sources=("apk", "dpkg", "rpm"))
    for item in others:
        site.classify("CorpDesk", source=item["source"], arch=item["arch"])
    site.install("app0", dpkg("CorpDesk", "1.0"))
    site.allow_hosts("kim", "app0", "app1", "app2")
    approved = site.approved("kim", "app1", DESK, days=10)
    for host_id, items in (("app0", [DESK]), ("app1", others), ("app2", [DESK])):
        assert site.submit("kim", host_id, *items).status_code == 201
    (row,) = site.get("alice", EXPIRING)["items"]
    assert (row["request_id"], row["request_status"]) == (approved["id"], "approved")


def test_a_renewal_approved_while_the_list_is_read_does_not_mix_two_moments(file_repo, clock):
    """곧 끝나는 승인을 고른 뒤에 신청의 상태를 읽는다. 그 사이에 갱신을 승인하면, 이미 갱신한 것이 곧 끝난다고 보인다."""
    site = office(file_repo, clock)
    site.approved("kim", "app1", DESK, days=10)
    renewal = site.requested("kim", "app1", DESK)
    site.assign(renewal["id"])
    approving = site.approve_after("AS expiring", renewal["id"], days=300)
    assert [(row["name"], row["request_status"]) for row in site.get("alice", EXPIRING)["items"]] == [("CorpDesk", "reviewing")]
    approving.join(30)
    assert expiring(site) == []


def test_expiring_approvals_are_exported_with_owners(site):
    approved = site.approved("kim", "app1", DESK, days=10)
    assert site.post("alice", "/v1/assets", {"asset_no": "IT-0001", "kind": "virtual", "host_id": "app1", "primary_owner": "홍길동"}).status_code == 201
    (row,) = table(site, EXPIRING)
    assert (row["hostname"], row["name"], row["asset_no"], row["primary_owner"]) == ("app1.example", "CorpDesk", "IT-0001", "홍길동")
    assert row["approval_until"].startswith("2026-11-15T") and "request_no" not in row
    numbers = {who: [exported["request_no"] for exported in table(site, EXPIRING, who)] for who in ("alice", "kim", "lee")}
    assert numbers == {"alice": [approved["request_no"]], "kim": [approved["request_no"]], "lee": [""]}


def test_a_large_export_with_requests_does_not_hold_every_row_in_memory(repo, site):
    """신청은 서버마다 한 번만 읽는다. 앞에서 읽은 서버와 뒤에 처음 나오는 서버가 섞여도 행마다 제 신청이 보여야 한다."""
    first, second, last = (site.approved("kim", host_id, item, days=days) for host_id, item, days in (("app1", DESK, 10), ("app2", NOTES, 20), ("app1", NOTES, 25)))
    approval = {"request_id": first["id"], "state": "active", "valid_from": normalize_ts(site.clock.now),
                "valid_until": normalize_ts(site.clock.now + timedelta(days=15)), "decided_by": site.ids["alice"], "reason": ""}
    products = install_many(repo, 20_000)
    with repo._engine.begin() as connection:
        connection.execute(insert(S.software_approvals), [{**item, **approval} for item in products])
    exported, times = heavy_export(site, EXPIRING, "alice")
    assert [row["request_no"] for row in exported] == [first["request_no"], *[""] * 20_000, second["request_no"], last["request_no"]]
    assert times < 10


def test_twice_the_servers_and_requests_take_twice_the_work_to_export(repo, site, steps_taken):
    """담당자의 신청마다 맡은 서버를 모두 찾아보면 서버와 신청이 두 배일 때 네 배가 된다. 신청 8천 건에 서버 700대로 1초가 걸렸다."""
    apps, hosts = [product(f"App {number}", source="registry", arch="x64") for number in range(10)], []
    approval = {"request_id": site.approved("kim", "app1", DESK, days=60)["id"], "state": "active", "valid_from": normalize_ts(site.clock.now),
                "valid_until": normalize_ts(site.clock.now + timedelta(days=15)), "decided_by": site.ids["alice"], "reason": ""}

    def work_with_more_servers():
        more = [f"s{len(hosts) + number}" for number in range(50)]
        hosts.extend(more)
        for host_id in more:
            site.install(host_id, *(PackageRecord(package_type="application", **app) for app in apps), sources=("registry",))
        site.allow_hosts("kim", *hosts)
        items = [{"host_id": host_id, **app} for host_id in more for app in apps]
        assert site.post("kim", "/v1/software-request-batches/bulk", {"items": items, "purpose": "업무에 필요한 앱입니다."}).status_code == 201
        with repo._engine.begin() as connection:
            connection.execute(insert(S.software_approvals), [{"host_id": host_id, **apps[0], **approval} for host_id in more])
        headers, answers = site.headers("kim"), []
        steps = steps_taken(lambda: answers.append(site.client.get(EXPIRING, headers=headers, params={"format": "csv"})))
        assert answers[0].text.count(",submitted,") == len(hosts), answers[0].text[:500]
        return steps

    before, after = work_with_more_servers(), work_with_more_servers()
    assert after < before * 2.5, (before, after)
