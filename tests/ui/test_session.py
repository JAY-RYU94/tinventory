"""로그인과 로그아웃: 역할과 로그인 종류를 읽는 동안, 서버에 연결할 수 없을 때."""
from __future__ import annotations

from urllib.error import HTTPError

import pytest
from tests.ui.browser import expect, fresh_url, log_in, open_route, settle
from tests.ui.site import ADM, PASSWORD, call, sign_in

UNCONFIRMED = ("이 탭에서는 로그아웃했지만 서버의 로그인도 끝났는지는 확인하지 못했습니다. 끝나지 않았으면 만료될 때까지 남습니다. "
               "바로 끝내려면 서버에 다시 연결됐을 때 로그인해 내 계정의 '로그인한 곳'에서 끝내세요.")
UNCONFIRMED_TOKEN = "이 탭에서는 로그아웃했지만 토큰이 회수됐는지는 확인하지 못했습니다. 더 쓰지 않을 토큰이면 관리자가 API 토큰 화면에서 확인하고 회수해야 합니다."
TOKEN_IN_TAB = "() => sessionStorage.getItem('swinv.token')"


@pytest.fixture(scope="module")
def personal(site) -> str:
    return sign_in(site.base, "session-admin", "admin")


def test_logging_in_opens_the_wanted_screen_and_logging_out_ends_it_on_the_server(site, make_page):
    sign_in(site.base, "commuter", "read")
    page = make_page(token=None, width=390)
    page.goto(site.base + "/#/kernels")
    expect(page.get_by_label("ID", exact=True)).to_be_focused()
    expect(page.get_by_label("비밀번호", exact=True)).to_have_attribute("autocomplete", "current-password")
    log_in(page, " commuter ", PASSWORD)                          # 옮겨 붙인 ID 에는 공백이 섞인다
    expect(page.get_by_role("heading", name="커널 버전", exact=True)).to_be_visible()
    expect(page.locator("#role")).to_have_text("조회 전용")
    token = page.evaluate(TOKEN_IN_TAB)
    assert call(site.base, "/v1/auth/me", token)["username"] == "commuter"
    page.get_by_role("button", name="로그아웃").click()
    expect(page.get_by_label("ID", exact=True)).to_be_visible()
    assert page.evaluate(TOKEN_IN_TAB) is None
    with pytest.raises(HTTPError, match="401"):
        call(site.base, "/v1/auth/me", token)


@pytest.mark.parametrize("fail, wait", [
    (lambda route: route.abort(), 5_000),
    (lambda route: route.fulfill(status=503, json={"detail": "잠시 뒤 다시 시도하세요."}), 5_000),
    (lambda route: None, 15_000),
    (lambda route: route.fetch() and route.abort(), 5_000),       # 서버의 로그인은 끝났고 답만 잃었다
], ids=["unreachable", "unavailable", "never-answers", "answer-lost"])
def test_logging_out_always_clears_the_tab_and_says_what_is_left_on_the_server(site, make_page, personal, fail, wait):
    page = make_page(token=call(site.base, "/v1/auth/login", method="POST", body={"username": "session-admin", "password": PASSWORD})["access_token"])
    open_route(page, site.base, "#/hosts")
    page.route("**/v1/auth/logout", fail)
    page.get_by_role("button", name="로그아웃").click()
    expect(page.locator(".login > .error")).to_have_text(UNCONFIRMED, timeout=wait)
    assert page.evaluate(TOKEN_IN_TAB) is None
    expect(page.get_by_role("navigation", name="주 메뉴")).to_be_hidden()


def test_logging_out_before_the_login_could_be_read_still_says_what_is_left(site, make_page, personal):
    page = make_page(token=personal)
    page.route("**/v1/**", lambda route: route.abort())
    page.goto(fresh_url(site.base, "#/hosts"))
    expect(page.get_by_role("button", name="다시 시도")).to_be_visible()
    page.get_by_role("button", name="로그아웃").click()
    expect(page.locator(".login > .error")).to_have_text(UNCONFIRMED)


@pytest.fixture
def issued(site, personal) -> str:
    owner = call(site.base, "/v1/auth/me", personal)["user_id"]
    return call(site.base, "/v1/tokens", personal, "POST", {"name": "logout-check", "role": "read", "user_id": owner, "expires_hours": 1})["access_token"]


def test_an_issued_token_that_could_not_be_revoked_is_named_as_a_token(site, make_page, issued):
    page = make_page(token=issued)
    open_route(page, site.base, "#/hosts")
    page.route("**/v1/auth/logout", lambda route: route.abort())
    page.once("dialog", lambda dialog: dialog.accept())
    page.get_by_role("button", name="로그아웃").click()
    expect(page.locator(".login > .error")).to_have_text(UNCONFIRMED_TOKEN)


def test_logging_out_with_an_issued_token_asks_first_because_it_revokes_the_token(site, make_page, issued):
    """토큰을 붙여 넣어 화면을 잠깐 본 사람이, 그 토큰을 쓰는 프로그램까지 끊는 줄 모르고 누른다."""
    page = make_page(token=issued)
    open_route(page, site.base, "#/hosts")
    asked = []
    page.once("dialog", lambda dialog: (asked.append(dialog.message), dialog.dismiss()))
    page.get_by_role("button", name="로그아웃").click()
    assert "이 토큰이 회수되어" in asked[0] and "이 탭을 닫으세요" in asked[0]
    expect(page.get_by_role("button", name="로그아웃")).to_be_enabled()
    assert call(site.base, "/v1/auth/me", issued)["kind"] == "api"
    page.once("dialog", lambda dialog: dialog.accept())
    page.get_by_role("button", name="로그아웃").click()
    expect(page.locator(".login")).to_be_visible()
    with pytest.raises(HTTPError, match="401"):
        call(site.base, "/v1/auth/me", issued)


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


@pytest.mark.parametrize("answered_while", ["typing", "logged-in"])
def test_a_late_answer_to_logging_out_does_not_disturb_the_next_login(site, make_page, answered_while):
    """다른 요청이 먼저 로그인이 끝난 것을 알면 로그인 화면이 뜬다. 그 뒤에 온 로그아웃의 답이 입력하던 것과 새 로그인을 지웠다."""
    def answer() -> None:
        route = held.pop()
        route.continue_()
        route.request.response()
        page.wait_for_timeout(200)

    successor = f"successor-{answered_while}"
    sign_in(site.base, successor, "read")
    page = make_page(token=sign_in(site.base, f"leaver-{answered_while}", "read"))
    open_route(page, site.base, "#/hosts")
    held = []
    page.route("**/v1/auth/logout", held.append)
    page.route("**/v1/kernels*", lambda route: route.fulfill(status=401, json={"detail": "invalid token"}), times=1)
    page.get_by_role("button", name="로그아웃").click()
    page.get_by_role("link", name="커널", exact=True).click()
    if answered_while == "typing":
        username = page.get_by_label("ID", exact=True)
        username.fill("success")
        answer()
        expect(username).to_have_value("success")
    log_in(page, successor, PASSWORD)
    expect(page.locator("#role")).to_have_text("조회 전용")
    if answered_while == "logged-in":
        answer()
        expect(page.locator("#role")).to_have_text("조회 전용")
    assert page.evaluate(TOKEN_IN_TAB)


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


def test_moving_between_screens_does_not_read_the_login_again(site, make_page, personal):
    page = make_page(token=personal)
    open_route(page, site.base, "#/hosts")
    asked = []
    page.on("request", lambda request: asked.append(request.url) if request.url.endswith(("/v1/whoami", "/v1/auth/me")) else None)
    page.evaluate("() => { location.hash = '#/kernels'; }")
    expect(page.get_by_role("heading", name="커널 버전", exact=True)).to_be_visible()
    assert asked == []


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
