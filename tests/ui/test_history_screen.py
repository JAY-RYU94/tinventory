"""변경 이력: 모든 변경을 알아볼 수 있게 적고, 기간과 정렬은 쪽이 아니라 전체에 적용되며 주소와 CSV 에 그대로 실린다."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from swinventory.server.domain import EventType
from swinventory.server.services import ingest
from tests.server.conftest import dpkg, iface
from tests.ui.browser import choose_grid_option, csv_query, expect, fresh_url, grid_trigger, hash_query, open_route, settle
from tests.ui.checks import assert_usable
from tests.ui.fleet import ROCKY, UBUNTU, running_fleet

MINUTE, SPREE = timedelta(minutes=1), 120                              # 한 쪽(50·100건)을 넘는 변경
NIGHTS = {"evening": "2026-11-05T14:30", "midnight": "2026-11-05T15:30",  # 서울의 11-05 23:30, 11-06 00:30
          "long-day": "2026-11-02T07:30"}                                 # 로스앤젤레스의 11-01 23:30. 서머타임이 끝나 25시간인 날이다


@pytest.fixture(scope="module")
def history(tmp_path_factory):
    with pytest.MonkeyPatch.context() as patch, running_fleet(tmp_path_factory.mktemp("history")) as fleet:
        for age, name in ((3, "web01"), (2, "db01"), (1, "web01")):
            fleet.report("cloned", name, ago=age * MINUTE)
        fleet.report("off", ago=MINUTE)
        fleet.report("off", collected=(), disabled=("software.dpkg",))
        fleet.report("upgraded", ago=MINUTE, os=UBUNTU, kernel="5.15-91", interfaces=[iface("eth0")])
        fleet.report("upgraded", os=ROCKY, kernel="5.14.0-427", interfaces=[iface("eth0", addresses=("2001:db8:1234:5678:9abc:def0:1234:5678/64",))])
        packages = [dpkg(f"pkg{n:03}", "1") for n in range(SPREE)]
        fleet.report("spree", ago=MINUTE, packages=packages[:1])
        fleet.report("spree", packages=packages)
        asset = fleet.call("/v1/assets", "POST", {"asset_no": "A-1", "kind": "virtual", "host_id": "spree"})
        fleet.spree_asset = f"#/assets/{asset['id']}?tab=history"
        patch.setattr(ingest, "_EVENTS_PER_DAY", 2)
        fleet.report("capped", ago=MINUTE)
        fleet.report("capped", packages=[dpkg(name, "1") for name in "abcdefg"])
        now, seen = datetime.now(timezone.utc), []
        for name, at in sorted(NIGHTS.items(), key=lambda item: item[1]):
            moment = datetime.fromisoformat(at).replace(tzinfo=timezone.utc)
            if not seen:
                fleet.report("dated", ago=now - moment + MINUTE)
            seen.append(dpkg(name, "1"))
            fleet.report("dated", packages=seen, ago=now - moment)
        yield fleet


def options(page, label: str) -> list[str]:
    grid_trigger(page, label).click()
    return page.get_by_role("listbox", name=f"{label} 선택지").locator("[role=option] > span:first-child").all_inner_texts()


def cells(page, *titles: str) -> list[tuple[str, ...]]:
    """보이는 행마다 titles 열의 글자"""
    heads = [head.strip(" ↑↓\n") for head in page.locator("#app thead th").all_inner_texts()]
    columns = [heads.index(title) for title in titles]
    return [tuple(row.locator("td").nth(i).inner_text().strip() for i in columns) for row in page.locator("#app tbody tr").all()]


def shown_page(page):
    return page.get_by_role("group", name="페이지 이동").get_by_role("status")


# --- 이름과 설명 ---

def test_every_kind_of_change_has_its_own_name(history, make_page):
    rows = [{"id": n, "occurred_at": "2026-12-01T00:00:00Z", "host_id": "h", "hostname": "h", "event_type": kind.value, "subject_type": "host",
             "subject_key": "k", "old_value": "1", "new_value": "2"} for n, kind in enumerate(EventType)]
    page = make_page()
    page.route("**/v1/events?*", lambda route: route.fulfill(json={"items": rows, "total": len(rows)}))
    open_route(page, history.base, "#/events")
    names = [name for name, in cells(page, "유형")]
    assert len(set(names)) == len(EventType) and not any("알 수 없음" in name for name in names), names
    assert sorted(options(page, "이벤트 유형")) == sorted(["모든 유형", *names])


@pytest.mark.parametrize("kind, shown", [
    ("hostname_changed", ("호스트명 변경", "호스트명", "web01 → db01")),
    ("identity_conflict", ("식별자 중복 의심", "식별자(host_id)", "db01, web01 이름으로 번갈아 보고함")),
    ("collector_disabled", ("수집 꺼짐", "software.dpkg", "수집하지 않게 되어 이전 값을 지움")),
    ("events_omitted", ("이력 생략", "변경 이력", "하루 한도를 넘어 5건 생략. 현재 상태는 맞음")),
    ("kernel_changed", ("커널 변경", "실행 중 커널", "5.15-91 → 5.14.0-427")),
    ("os_changed", ("OS 변경", "OS", "Ubuntu 22.04.5 LTS (22.04) → Rocky Linux 9.4 (Blue Onyx) (9.4)")),
])
def test_a_change_says_what_happened(history, make_page, kind, shown):
    page = make_page()
    open_route(page, history.base, f"#/events?type={kind}")
    assert cells(page, "유형", "대상", "변경") == [shown]
    expect(grid_trigger(page, "이벤트 유형", shown[0])).to_be_visible()


def test_host_and_asset_screens_describe_changes_the_same_way(history, make_page):
    page = make_page()
    open_route(page, history.base, "#/hosts/cloned?section=events")
    recent = page.get_by_role("region", name="변경 이력", exact=True)
    assert [row.split("\n")[0] for row in recent.locator("tbody td:nth-child(2)").all_inner_texts()] == ["식별자 중복 의심", "호스트명 변경"]
    expect(recent).to_contain_text("db01, web01 이름으로 번갈아 보고함")
    expect(recent.get_by_role("columnheader")).to_have_text(["시각", "유형", "대상", "변경"])      # 한 서버의 화면이라 서버 열이 없다


# --- 기간 ---

@pytest.mark.parametrize("zone, day, until", [
    ("Asia/Seoul", "2026-11-05", "2026-11-05T15:00:00Z"),
    ("Asia/Seoul", "2026-12-31", "2026-12-31T15:00:00Z"),
    ("America/Los_Angeles", "2026-11-01", "2026-11-02T08:00:00Z"),         # 25시간인 날
    ("America/Los_Angeles", "2026-03-08", "2026-03-09T07:00:00Z"),         # 23시간인 날
])
def test_the_last_day_is_included_to_its_end(history, make_page, zone, day, until):
    page = make_page(timezone_id=zone)
    with page.expect_request(lambda r: urlparse(r.url).path == "/v1/events") as asked:
        page.goto(fresh_url(history.base, f"#/events?until={day}"))
    assert parse_qs(urlparse(asked.value.url).query)["until"] == [until]
    expect(page.get_by_label("종료일")).to_have_value(day)


@pytest.mark.parametrize("zone, since, until, found", [
    ("Asia/Seoul", "", "2026-11-05", ["evening", "long-day"]),
    ("Asia/Seoul", "2026-11-05", "2026-11-05", ["evening"]),
    ("Asia/Seoul", "2026-11-06", "2026-11-06", ["midnight"]),
    ("America/Los_Angeles", "2026-11-01", "2026-11-01", ["long-day"]),
])
def test_a_period_shows_only_the_changes_in_it(history, make_page, zone, since, until, found):
    page = make_page(timezone_id=zone)
    open_route(page, history.base, f"#/events?host=dated&since={since}&until={until}")
    assert [name for name, in cells(page, "대상")] == found
    expect(shown_page(page)).to_contain_text(f"전체 {len(found)}건")


def test_the_period_and_the_order_stay_in_the_address_and_go_to_the_export(history, make_page):
    page = make_page(timezone_id="Asia/Seoul")
    open_route(page, history.base, "#/events?host=dated")
    page.get_by_label("시작일").fill("2026-11-01")
    page.get_by_label("종료일").fill("2026-11-05")
    choose_grid_option(page, "표 정렬 기준", "대상 ↓")
    expect(page.get_by_role("columnheader", name="대상")).to_have_attribute("aria-sort", "descending")
    exported = {"host": ["dated"], "since": ["2026-10-31T15:00:00Z"], "until": ["2026-11-05T15:00:00Z"],
                "sort": ["subject_key"], "direction": ["desc"], "format": ["csv"]}
    assert csv_query(page) == exported
    page.reload()
    expect(page.get_by_label("종료일")).to_have_value("2026-11-05")
    assert [name for name, in cells(page, "대상")] == ["long-day", "evening"]
    assert csv_query(page) == exported


def test_an_exported_file_has_the_rows_of_the_screen_in_the_same_order(history, make_page):
    page = make_page(timezone_id="Asia/Seoul")
    open_route(page, history.base, "#/events?host=spree&sort=subject_key&direction=asc&page_size=50")
    with page.expect_download() as download:
        page.get_by_role("button", name="CSV 내보내기").click()
    lines = Path(download.value.path()).read_text(encoding="utf-8-sig").splitlines()
    keys = [line.split(",")[lines[0].split(",").index("subject_key")] for line in lines[1:]]
    assert keys[0] == "pkg001" and keys[:50] == [name for name, in cells(page, "대상")] and len(keys) == SPREE - 1


def test_a_period_that_ends_before_it_starts_is_explained(history, make_page):
    page = make_page()
    open_route(page, history.base, "#/events?since=2026-11-06&until=2026-11-05")
    expect(page.locator(".empty")).to_have_text("종료일이 시작일보다 빠릅니다. 날짜를 확인하세요.")


def test_a_missing_host_list_is_not_blamed_on_the_name(history, make_page):
    """호스트 목록을 받지 못하면 맞는 이름도 찾을 수 없다. 이름이 틀렸다고 하면 안 된다."""
    page = make_page()
    page.route("**/v1/hosts", lambda route: route.abort())
    open_route(page, history.base, "#/events")
    expect(page.locator("#app tbody tr").first).to_be_visible()          # 이력은 그대로 보인다
    name = page.get_by_label("호스트 (이름으로 선택)")
    name.fill("db01")
    name.press("Enter")
    expect(name).to_have_accessible_description("호스트 목록을 받지 못해 이름으로 찾을 수 없습니다. 화면을 새로 고치세요.")
    expect(page.locator("#app")).not_to_contain_text("목록에 없는 호스트")
    page.unroute("**/v1/hosts")
    page.reload()
    settle(page)
    name.fill("없는-서버")
    name.press("Enter")
    expect(name).to_have_accessible_description("목록에 없는 호스트입니다. 이름을 목록에서 고르세요.")


# --- 전체 정렬 ---

def test_sorting_orders_every_page_not_only_the_one_on_screen(history, make_page):
    page = make_page()
    open_route(page, history.base, "#/events?host=spree&page_size=50&page=2")
    assert cells(page, "대상")[0] == ("pkg069",)                         # 기본은 최근 것부터다
    choose_grid_option(page, "표 정렬 기준", "대상 ↑")
    expect(shown_page(page)).to_have_text(f"전체 {SPREE - 1}건 · 1–50건 · 1페이지")
    assert cells(page, "대상") == [(f"pkg{n:03}",) for n in range(1, 51)]
    expect(page.get_by_role("columnheader", name="대상")).to_have_attribute("aria-sort", "ascending")
    page.get_by_role("button", name="다음").click()
    expect(shown_page(page)).to_have_text(f"전체 {SPREE - 1}건 · 51–100건 · 2페이지")
    assert cells(page, "대상")[0] == ("pkg051",)
    assert (hash_query(page)["sort"], hash_query(page)["direction"]) == (["subject_key"], ["asc"])
    page.go_back()
    expect(shown_page(page)).to_contain_text("1페이지")
    assert cells(page, "대상")[0] == ("pkg001",)


def test_the_page_shown_stays_with_the_rows_until_the_answer_comes(history, make_page):
    """답이 늦으면 아직 앞의 행이 보이는데 1쪽의 1–50건이라고 하고, 화면을 읽어 주는 프로그램도 그렇게 읽었다."""
    page, waiting = make_page(), []
    open_route(page, history.base, "#/events?host=spree&page_size=50&page=2")
    page.route("**/v1/events?*", waiting.append)
    with page.expect_request("**/v1/events?*"):
        choose_grid_option(page, "표 정렬 기준", "대상 ↑")
    expect(shown_page(page)).to_have_text(f"전체 {SPREE - 1}건 · 51–100건 · 2페이지")
    assert cells(page, "대상")[0] == ("pkg069",)
    waiting.pop().continue_()
    expect(shown_page(page)).to_contain_text("1–50건 · 1페이지")
    assert cells(page, "대상")[0] == ("pkg001",)


def test_a_page_counted_from_the_last_answer_cannot_be_opened_under_a_new_condition(history, make_page):
    """기간을 좁히고 바로 '다음'을 누르면, 앞의 답으로 센 쪽 수로는 있지만 새 기간에는 없는 쪽이 열렸다."""
    page, waiting = make_page(), []
    open_route(page, history.base, "#/events?host=spree&page_size=50&page=3")
    turn = page.get_by_role("group", name="페이지 이동").get_by_role("button")
    page.route("**/v1/events?*", waiting.append)
    with page.expect_request("**/v1/events?*"):
        page.get_by_label("시작일").fill("2026-01-01")
    for button in turn.all():
        expect(button).to_be_disabled()
    waiting.pop().continue_()
    expect(shown_page(page)).to_contain_text("1페이지")
    expect(turn.filter(has_text="다음")).to_be_enabled()


def test_only_columns_the_server_can_order_offer_sorting(history, make_page):
    page = make_page()
    open_route(page, history.base, "#/events")
    assert page.locator("#app thead").get_by_role("button").all_inner_texts() == ["시각", "호스트", "유형", "대상"]
    assert options(page, "표 정렬 기준") == ["기본 순서", *(f"{name} {arrow}" for name in ("시각", "호스트", "유형", "대상") for arrow in "↑↓")]


def test_an_unknown_order_in_the_address_falls_back_to_the_newest_first(history, make_page):
    page = make_page()
    open_route(page, history.base, "#/events?host=spree&sort=old_value&direction=asc")
    assert cells(page, "대상")[0] == (f"pkg{SPREE - 1:03}",)
    expect(grid_trigger(page, "표 정렬 기준", "기본 순서")).to_be_visible()


def test_the_history_of_an_asset_is_ordered_as_a_whole(history, make_page):
    page = make_page()
    open_route(page, history.base, history.spree_asset)
    page.get_by_role("button", name="다음").click()
    expect(shown_page(page)).to_contain_text("2페이지")
    page.get_by_role("columnheader", name="대상").get_by_role("button").click()
    expect(shown_page(page)).to_contain_text("1페이지")
    assert cells(page, "유형", "대상")[0] == ("설치", "pkg001")
    page.get_by_role("navigation", name="자산 상세 보기").get_by_role("link", name="기본 정보", exact=True).click()
    page.get_by_role("navigation", name="자산 상세 보기").get_by_role("link", name="변경 이력", exact=True).click()
    expect(page.get_by_role("columnheader", name="대상")).to_have_attribute("aria-sort", "ascending")      # 다른 탭에 다녀와도 남는다
    page.reload()
    settle(page)
    assert cells(page, "대상")[0] == ("pkg001",)


# --- 배치 ---

def test_a_long_address_does_not_push_the_change_out_of_sight(history, make_page):
    page = make_page()
    open_route(page, history.base, "#/events")
    expect(page.locator("#app tbody")).to_contain_text("2001:db8:1234:5678:9abc:def0:1234:5678")
    assert page.locator("#app .scroll").evaluate("(el) => el.scrollWidth - el.clientWidth") == 0


@pytest.mark.parametrize("scheme", ["light", "dark"])
@pytest.mark.parametrize("width", [390, 1360])
def test_the_history_screen_is_usable(history, make_page, width, scheme):
    page = make_page(width=width, scheme=scheme)
    for route in ("#/events?since=2026-11-06&until=2026-11-05", "#/events?sort=event_type&direction=desc", "#/hosts/cloned?section=events", history.spree_asset):
        open_route(page, history.base, route)
        assert_usable(page)
