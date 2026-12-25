"""변경 이력 화면의 날짜: 키보드로 쳐도 치려던 날짜가 적용된다."""
from __future__ import annotations

import os
import re

import pytest
from playwright.sync_api import sync_playwright
from tests.ui.browser import expect, hash_query, launch_chromium, open_route


@pytest.fixture(scope="module", params=["ko", "en"])
def chrome(request):
    """날짜 칸이 받는 자리의 순서는 브라우저의 언어를 따른다(한국어 연·월·일, 영어 월·일·연)."""
    with sync_playwright() as pw:
        browser = launch_chromium(pw, env={**os.environ, "LANGUAGE": request.param})
        yield browser
        browser.close()


def type_date(page, day: str) -> None:
    """사람처럼 첫 자리부터 숫자만 이어서 친다. 이미 들어와 있던 칸은 치던 자리를 기억하므로 나갔다가 들어온다."""
    page.get_by_label("시작일").blur()
    page.get_by_label("시작일").focus()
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
