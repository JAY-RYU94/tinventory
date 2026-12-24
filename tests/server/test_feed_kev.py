"""CISA KEV 동기화."""
import pytest

from swinventory.server.feeds.kev import KevFeed
from swinventory.server.feeds.nvd import NvdFeed
from tests.server.feed_fakes import FakeTimer, FakeWeb, kev_item, unavailable

CVE = "CVE-2026-4242"


@pytest.fixture
def web(clock):
    return FakeWeb(clock)


@pytest.fixture
def sync(repo, clock, web):
    return lambda feed=KevFeed: feed(repo, clock, web, FakeTimer(clock)).sync(lambda done, total: None)


def status(repo):
    return next(row for row in repo.vulnerability_feed_status() if row["source"] == "cisa_kev")


def test_catalog_is_stored_with_openable_links(repo, web, sync):
    web.kev.items = [kev_item(CVE, notes="https://sourceware.org/git/?p=glibc.git;a=commitdiff;h=1056e5 ;https://vendor.example/a, "
                                         "; ADP: https://vendor.example/a ; 주소 없음 ; http://old.example/b.")]
    result = sync()
    assert (result.state, result.records, result.data_version) == ("ok", 1, "2026.11.05")
    row = repo.vulnerability_detail(CVE)
    assert row["description"] == "CISA short description." and row["modified_at"] is None
    assert [link["url"] for link in row["references"]] == [
        "https://sourceware.org/git/?p=glibc.git;a=commitdiff;h=1056e5", "https://vendor.example/a", "http://old.example/b"]
    kev = row["kev"]
    assert (kev["vendor"], kev["product"], kev["date_added"], kev["due_date"], kev["ransomware_use"], kev["catalog_version"]) == (
        "Example", "CorpDesk", "2026-11-04", "2026-11-25", "Unknown", "2026.11.05")
    assert (status(repo)["state"], status(repo)["records"], status(repo)["data_version"]) == ("ok", 1, "2026.11.05")


def test_values_from_nvd_survive_later_kev_syncs(repo, clock, web, sync):
    web.nvd.put(CVE, modified=clock())
    sync(NvdFeed)
    before = repo.vulnerability_detail(CVE)
    sync()
    after = repo.vulnerability_detail(CVE)
    assert after["kev"]["vendor"] == "Example"
    assert {**after, "kev": None, "feed_status": None} == {**before, "kev": None, "feed_status": None}


def test_nvd_values_replace_the_kev_summary_when_they_arrive(repo, clock, web, sync):
    sync()
    web.nvd.put(CVE, modified=clock())
    sync(NvdFeed)
    row = repo.vulnerability_detail(CVE)
    assert row["description"] == "NVD description" and row["references"][0]["url"] == f"https://vendor.example/{CVE}"
    assert row["kev"]["vulnerability_name"] == "CorpDesk Remote Code Execution Vulnerability"


def test_a_changed_catalog_replaces_the_old_one(repo, web, sync):
    web.kev.items = [kev_item(CVE), kev_item("CVE-2026-1000")]
    sync()
    web.kev.items, web.kev.version = [kev_item(CVE, dueDate="2026-12-01", shortDescription="고친 설명")], "2026.11.06"
    sync()
    row = repo.vulnerability_detail(CVE)
    assert (row["kev"]["due_date"], row["description"], row["kev"]["catalog_version"]) == ("2026-12-01", "고친 설명", "2026.11.06")
    assert repo.vulnerability_detail("CVE-2026-1000")["kev"] is None
    assert status(repo)["records"] == 1


@pytest.mark.parametrize("change", [
    lambda kev: setattr(kev, "count", 5), lambda kev: setattr(kev, "items", []), lambda kev: setattr(kev, "version", ""),
    lambda kev: setattr(kev, "version", None), lambda kev: setattr(kev, "items", None) or setattr(kev, "count", 1),
    lambda kev: kev.items.append(None), lambda kev: kev.items.append(kev_item(CVE)),
    lambda kev: kev.items.append(kev_item("CVE-26-1")), lambda kev: kev.items.append(kev_item("CVE-2026-1000", dateAdded="어제")),
    lambda kev: kev.items.append(kev_item("CVE-2026-1000", dueDate="2026-11-25T00:00:00"))])
def test_an_incomplete_catalog_keeps_the_old_one(repo, web, sync, change):
    sync()
    web.kev.version = "2026.11.06"
    change(web.kev)
    result = sync()
    assert result.state == "failed" and "기존 자료" in result.error
    assert repo.vulnerability_detail(CVE)["kev"]["catalog_version"] == "2026.11.05"
    saved = status(repo)
    assert (saved["state"], saved["last_error"], saved["data_version"], saved["records"]) == ("failed", result.error, "2026.11.05", 1)
    assert saved["last_success_at"] is not None


def test_an_outage_is_retried_and_then_reported(repo, clock, web):
    timer = FakeTimer(clock)
    web.down["www.cisa.gov"] = unavailable("www.cisa.gov")
    result = KevFeed(repo, clock, web, timer).sync(lambda done, total: None)
    assert result.state == "failed" and "503" in result.error
    assert timer.waits == [2, 8, 30]


def test_values_the_database_cannot_hold_are_cleaned(repo, web, sync):
    web.kev.items = [kev_item(CVE, vendorProject="널\x00\ud800" + "가" * 300, knownRansomwareCampaignUse=None, notes=None)]
    assert sync().state == "ok"
    kev = repo.vulnerability_detail(CVE)["kev"]
    assert kev["vendor"] == "널" + "가" * 254 and kev["ransomware_use"] == "" and kev["notes"] == ""
