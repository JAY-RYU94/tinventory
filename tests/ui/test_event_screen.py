"""변경 이력 화면의 날짜: 키보드로 쳐도 치려던 날짜가 적용된다."""
from __future__ import annotations

import os
import re

import pytest

from tests.ui.browser import choose_grid_option, csv_query, expect, hash_query, launch_chromium, open_route, settle  # 먼저 가져와야 playwright 가 없는 환경에서 모듈이 건너뛰어진다
from playwright.sync_api import sync_playwright


@pytest.fixture(scope="module", params=["ko", "en"])
def chrome(request):
    """날짜 칸이 받는 자리의 순서는 브라우저의 언어를 따른다(한국어 연·월·일, 영어 월·일·연)."""
    with sync_playwright() as pw:
        browser = launch_chromium(pw, env={**os.environ, "LANGUAGE": request.param})
        yield browser
        browser.close()


def type_date(page, day: str) -> None:
    """이미 들어와 있던 칸은 치던 자리를 기억하므로 나갔다가 들어온다."""
    page.get_by_label("시작일").blur()
    page.get_by_label("시작일").focus()
    type_digits(page, day)


def type_digits(page, day: str) -> None:
    """초점이 있는 칸에 사람처럼 첫 자리부터 숫자만 이어서 친다."""
    parts = dict(zip(("year", "month", "day"), day.split("-")))
    order = page.evaluate("() => new Intl.DateTimeFormat(navigator.language).formatToParts(0).map((part) => part.type).filter((type) => type !== 'literal')")
    page.keyboard.type("".join(parts[name] for name in order), delay=40)


@pytest.mark.parametrize("before, day", [("", "2026-12-05"), ("", "2026-12-31"), ("2026-12-05", "2026-11-25"), ("2026-12-05", "2026-12-31")])
def test_a_typed_date_is_applied_only_when_it_is_finished(site, make_page, before, day):
    """치는 도중에도 값은 완성된 날짜가 된다(12-05 를 12-31 로 고치면 12-03 을 지난다). 그때마다 다시 그리면 남은 숫자가 다른 칸으로 들어간다."""
    page = make_page()
    open_route(page, site.base, f"#/events?since={before}" if before else "#/events")
    opened, since = page.url, page.get_by_label("시작일")
    type_date(page, day)
    expect(since).to_have_value(day)
    assert page.url == opened                                             # 치는 동안에는 적용하지 않는다
    page.keyboard.press("Enter")
    expect(page).to_have_url(re.compile(f"since={day}"))
    expect(since).to_have_value(day)
    expect(since).to_be_focused()


@pytest.mark.parametrize("address", ["#/events", "#/audit"])
def test_a_second_date_typed_right_after_the_first_goes_to_its_own_box(site, make_page, address):
    """앞 칸을 벗어나면 그 날짜를 적용한다. 그 답을 기다리는 동안에도 다음 칸에 이어서 칠 수 있어야 한다."""
    page, late = make_page(), []
    open_route(page, site.base, address)
    page.route("**/v1/*since=*", late.append)
    type_date(page, "2026-12-05")
    page.keyboard.press("Tab")                                            # 달력 단추를 지나 다음 칸으로
    page.keyboard.press("Tab")
    expect(page.get_by_label("종료일")).to_be_focused()
    page.wait_for_timeout(100)
    type_digits(page, "2026-12-24")
    page.keyboard.press("Enter")
    page.wait_for_timeout(100)
    for request in late:
        request.continue_()
    expect(page.get_by_label("종료일")).to_have_value("2026-12-24")
    expect(page.get_by_label("시작일")).to_have_value("2026-12-05")
    applied = hash_query(page)
    assert (applied["since"], applied["until"]) == (["2026-12-05"], ["2026-12-24"])


def test_going_back_returns_to_the_date_box_that_was_in_use(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/events")
    choose_grid_option(page, "이벤트 유형", "설치")
    expect(page).to_have_url(re.compile("type=package_installed"))
    settle(page)
    page.get_by_label("종료일").focus()
    page.go_back()
    expect(page).not_to_have_url(re.compile("type=package_installed"))
    settle(page)
    expect(page.get_by_label("종료일")).to_be_focused()                    # 시작일이 먼저 있어도 이름을 보고 찾는다


def test_the_export_right_after_typing_a_date_has_that_date(site, make_page):
    page = make_page(timezone_id="Asia/Seoul")
    open_route(page, site.base, "#/events")
    type_date(page, "2026-12-05")
    assert csv_query(page) == {"since": ["2026-12-04T15:00:00Z"], "format": ["csv"]}


def test_leaving_the_date_box_applies_the_typed_date(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/events")
    type_date(page, "2026-12-10")
    page.get_by_role("heading", name="변경 이력").click()
    expect(page).to_have_url(re.compile("since=2026-12-10"))
    expect(page.get_by_label("시작일")).to_have_value("2026-12-10")


def test_a_date_picked_or_cleared_without_typing_applies_at_once(site, make_page):
    """달력에서 고르면 키 입력 없이 값이 바뀐다."""
    page = make_page()
    open_route(page, site.base, "#/events")
    page.get_by_label("시작일").fill("2026-12-10")
    expect(page).to_have_url(re.compile("since=2026-12-10"))
    page.get_by_label("시작일").fill("")
    expect(page).not_to_have_url(re.compile("since"))
    type_date(page, "2026-12-11")
    page.get_by_label("시작일").click()                                     # 치다가 마음을 바꿔 달력을 연다
    page.get_by_label("시작일").fill("2026-12-20")
    expect(page).to_have_url(re.compile("since=2026-12-20"))


@pytest.mark.parametrize("before", ["", "2026-12-05"])
def test_a_date_long_before_any_record_is_refused_with_a_reason(site, make_page, before):
    page = make_page()
    open_route(page, site.base, f"#/events?since={before}" if before else "#/events")
    opened, since = page.url, page.get_by_label("시작일")
    type_date(page, "0201-12-03")
    page.keyboard.press("Enter")
    expect(since).to_have_accessible_description("2000년부터 조회할 수 있습니다. 연도를 확인하세요.")
    expect(since).to_have_attribute("aria-invalid", "true")
    assert page.url == opened
    type_date(page, "2026-12-03")
    expect(since).not_to_have_attribute("aria-invalid", "true")           # 고치기 시작하면 안내를 거둔다
    page.keyboard.press("Enter")
    expect(page).to_have_url(re.compile("since=2026-12-03"))


def test_an_unfinished_date_neither_applies_nor_clears_the_filter(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/events?since=2026-12-05")
    since = page.get_by_label("시작일")
    since.focus()
    page.keyboard.press("Backspace")                                      # 첫 자리만 지운다
    page.keyboard.press("Enter")
    expect(since).to_have_accessible_description("날짜를 끝까지 입력하세요.")
    assert hash_query(page)["since"] == ["2026-12-05"]
    for key in ("ArrowRight", "Backspace", "ArrowRight", "Backspace", "Enter"):
        page.keyboard.press(key)
    expect(page).not_to_have_url(re.compile("since"))                     # 모두 지우면 조건을 푼다
