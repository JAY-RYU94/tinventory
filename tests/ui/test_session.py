"""로그인과 로그아웃: 역할과 로그인 종류를 읽는 동안, 서버에 연결할 수 없을 때."""
from __future__ import annotations

import pytest
from tests.ui.browser import expect, fresh_url, log_in, open_route, settle
from tests.ui.site import ADM, PASSWORD, call, sign_in

NOT_REVOKED = ("이 탭에서는 로그아웃했지만 서버의 로그인은 끝내지 못했습니다. 만료될 때까지 남아 있으니, "
               "바로 끝내려면 서버에 다시 연결됐을 때 로그인해 비밀번호를 바꾸세요.")
TOKEN_IN_TAB = "() => sessionStorage.getItem('swinv.token')"


@pytest.fixture(scope="module")
def personal(site) -> str:
    return sign_in(site.base, "session-admin", "admin")


@pytest.mark.parametrize("fail, wait", [
    (lambda route: route.abort(), 5_000),
    (lambda route: route.fulfill(status=503, json={"detail": "잠시 뒤 다시 시도하세요."}), 5_000),
    (lambda route: None, 15_000),
], ids=["unreachable", "unavailable", "never-answers"])
def test_logging_out_always_clears_the_tab_and_says_what_is_left_on_the_server(site, make_page, personal, fail, wait):
    page = make_page(token=personal)
    open_route(page, site.base, "#/hosts")
    page.route("**/v1/auth/logout", fail)
    page.get_by_role("button", name="로그아웃").click()
    expect(page.locator(".login > .error")).to_have_text(NOT_REVOKED, timeout=wait)
    assert page.evaluate(TOKEN_IN_TAB) is None
    expect(page.get_by_role("navigation", name="주 메뉴")).to_be_hidden()


def test_a_shared_token_has_nothing_left_on_the_server(site, make_page):
    page = make_page(token=ADM)
    open_route(page, site.base, "#/hosts")
    page.route("**/v1/auth/logout", lambda route: route.abort())
    page.get_by_role("button", name="로그아웃").click()
    expect(page.locator(".login")).to_be_visible()
    expect(page.locator(".login > .error")).to_have_count(0)
    assert page.evaluate(TOKEN_IN_TAB) is None


def test_logging_out_of_a_login_that_already_ended_is_not_an_error(site, make_page):
    token = sign_in(site.base, "ended-admin", "admin")
    page = make_page(token=token)
    open_route(page, site.base, "#/hosts")
    call(site.base, "/v1/auth/logout", token, "POST")
    page.get_by_role("button", name="로그아웃").click()
    expect(page.locator(".login")).to_be_visible()
    expect(page.locator(".login > .error")).to_have_count(0)


def test_a_screen_opened_while_the_login_is_being_read_still_knows_who_it_is(site, make_page, personal):
    page = make_page(token=personal)
    held = []
    page.route("**/v1/auth/me", lambda route: route.continue_() if held else held.append(route))
    page.goto(fresh_url(site.base, "#/hosts"))
    expect(page.get_by_text("불러오는 중…")).to_be_visible()
    page.wait_for_timeout(300)                                   # 역할은 이미 왔고 로그인 종류만 오지 않은 때
    page.evaluate("() => { location.hash = '#/business-apps/allowlist'; }")
    page.wait_for_timeout(300)
    held.pop().continue_()
    settle(page)
    expect(page.get_by_role("button", name="허용 등록")).to_be_visible()


def test_a_late_answer_about_the_previous_login_does_not_change_the_next_one(site, make_page, personal):
    sign_in(site.base, "next-reader", "read")
    page = make_page(token=personal)
    held = []
    page.route("**/v1/auth/me", lambda route: route.continue_() if held else held.append((route, route.fetch())))
    page.goto(fresh_url(site.base, "#/hosts"))
    expect(page.get_by_text("불러오는 중…")).to_be_visible()
    page.get_by_role("button", name="로그아웃").click()
    log_in(page, "next-reader", PASSWORD)
    settle(page)
    route, answer = held[0]
    route.fulfill(response=answer)
    page.evaluate("() => { location.hash = '#/kernels'; }")
    settle(page)
    expect(page.locator("#role")).to_have_text("조회 전용")
    expect(page.get_by_role("link", name="사용자 관리", exact=True)).to_have_count(0)
