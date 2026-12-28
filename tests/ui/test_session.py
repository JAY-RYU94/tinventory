"""로그인과 로그아웃: 역할과 로그인 종류를 읽는 동안, 서버에 연결할 수 없을 때."""
from __future__ import annotations

import re
from urllib.error import HTTPError

import pytest
from tests.ui.browser import expect, fresh_url, log_in, open_route, settle, wait_until
from tests.ui.site import ADM, PASSWORD, TEMPORARY, call, sign_in

UNCONFIRMED = ("이 탭에서는 로그아웃했지만 서버의 로그인도 끝났는지는 확인하지 못했습니다. 끝나지 않았으면 만료될 때까지 남습니다. "
               "바로 끝내려면 서버에 다시 연결됐을 때 로그인해 내 계정의 '로그인한 곳'에서 끝내세요.")
UNCONFIRMED_TOKEN = "이 탭에서는 로그아웃했지만 토큰이 회수됐는지는 확인하지 못했습니다. 더 쓰지 않을 토큰이면 관리자가 API 토큰 화면에서 확인하고 회수해야 합니다."
ENDED = "토큰이 올바르지 않거나 만료되었습니다. 다시 로그인하세요."
NEW = "another-long-secret-42!"
KEPT_TOKEN = "이 탭에서는 로그아웃했습니다. 접속에 쓴 토큰은 회수하지 않았습니다. 더 쓰지 않을 토큰이면 관리자에게 회수를 요청하세요."
TOKEN_IN_TAB = "() => sessionStorage.getItem('swinv.token')"


def hold_first(page, paths: str) -> dict:
    """고른 API 의 첫 요청을 붙잡아 주소의 끝 마디로 담는다. 그 뒤의 요청은 지나간다."""
    def hold(route) -> None:
        name = route.request.url.rsplit("/", 1)[1]
        if name in held:
            route.continue_()
        else:
            held[name] = route

    held = {}
    page.route(re.compile(f"/v1/({paths})$"), hold)
    return held


def send_new_password(page, held: dict):
    """내 계정에서 비밀번호를 바꾸고, 붙잡은 요청을 돌려준다."""
    page.get_by_label("현재 비밀번호").first.fill(PASSWORD)
    page.get_by_label("새 비밀번호", exact=True).fill(NEW)
    page.get_by_role("button", name="비밀번호 변경").click()
    wait_until(page, lambda: "password" in held)
    return held["password"]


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
    page.route("**/v1/auth/logout?revoke=true", lambda route: route.abort())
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


@pytest.mark.parametrize("kind", ["issued", "session"])
def test_leaving_before_the_kind_of_login_is_known_ends_a_login_but_not_a_token(site, make_page, issued, kind):
    """새로 고친 직후에는 무엇으로 접속했는지 아직 모른다. 묻지 않고 회수하면 같은 토큰을 쓰는 프로그램이 끊긴다."""
    token = issued if kind == "issued" else sign_in(site.base, "hurried", "read")
    page = make_page(token=token)
    page.route("**/v1/auth/me", lambda route: None)
    page.goto(fresh_url(site.base, "#/hosts"))
    expect(page.get_by_text("불러오는 중…")).to_be_visible()
    page.get_by_role("button", name="로그아웃").click()
    expect(page.get_by_label("ID", exact=True)).to_be_visible()
    if kind == "issued":
        expect(page.locator(".login > .error")).to_have_text(KEPT_TOKEN)
        assert call(site.base, "/v1/auth/me", token)["kind"] == "api"
    else:
        expect(page.locator(".login > .error")).to_have_count(0)
        with pytest.raises(HTTPError, match="401"):
            call(site.base, "/v1/auth/me", token)


@pytest.mark.parametrize("answered", [True, False])
def test_a_shared_token_has_nothing_left_on_the_server(site, make_page, answered):
    page = make_page(token=ADM)
    open_route(page, site.base, "#/hosts")
    page.route("**/v1/auth/logout", lambda route: route.continue_() if answered else route.abort())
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


def test_a_request_refused_because_of_logging_out_is_not_an_error(site, make_page):
    """서버가 로그아웃을 처리하면 그때 나가 있던 다른 요청은 거절된다. 그것이 먼저 오면 로그아웃한 사람에게 토큰이 틀렸다고 했다."""
    page = make_page(token=sign_in(site.base, "quick-leaver", "read"))
    open_route(page, site.base, "#/hosts")
    held = []
    page.route("**/v1/auth/logout", held.append)
    page.get_by_role("button", name="로그아웃").click()
    page.route("**/v1/kernels*", lambda route: route.fulfill(status=401, json={"detail": "invalid token"}))
    with page.expect_response("**/v1/kernels"):
        page.get_by_role("link", name="커널", exact=True).click()
    page.wait_for_timeout(200)
    expect(page.locator(".login")).to_have_count(0)
    held.pop().continue_()
    expect(page.locator(".login")).to_be_visible()
    expect(page.locator(".login > .error")).to_have_count(0)
    page.unroute("**/v1/auth/logout")
    log_in(page, "quick-leaver", PASSWORD)                          # 다시 로그인한 뒤의 거절은 로그인이 끝난 것이다
    expect(page.locator(".login > .error")).to_have_text(ENDED)


@pytest.mark.parametrize("leave_first", [True, False])
def test_a_password_changed_while_logging_out_leaves_no_login_behind(site, make_page, leave_first):
    """비밀번호를 바꾼 답에는 새 로그인이 들어 있다. 로그아웃한 탭이 그것을 받아, 로그인 화면에서 뒤로 가면 다시 들어가졌다."""
    name = f"hasty-{leave_first}".lower()
    page = make_page(token=sign_in(site.base, name, "read"))
    open_route(page, site.base, "#/accounts")
    held = hold_first(page, "auth/password|auth/logout")
    changed = send_new_password(page, held).fetch()                         # 서버는 바꿨고 답은 아직 오지 않았다
    with page.expect_request("**/v1/auth/logout"):
        page.locator("#logout").click()
    expect(page.locator("#logout")).to_be_disabled()
    username = page.get_by_label("ID", exact=True)
    if leave_first:
        held["logout"].continue_()
        username.fill("typing-next")
    with page.expect_response(lambda answer: answer.url.endswith("/logout") and answer.status == 200):     # 새 로그인도 끝낸다
        held["password"].fulfill(response=changed)
    if leave_first:
        page.wait_for_timeout(200)
        expect(username).to_have_value("typing-next")
    else:
        held["logout"].continue_()
    expect(page.locator(".login")).to_be_visible()
    expect(page.locator(".login .error")).to_have_count(0)
    assert page.evaluate(TOKEN_IN_TAB) is None
    login = call(site.base, "/v1/auth/login", method="POST", body={"username": name, "password": NEW})["access_token"]
    assert len(call(site.base, "/v1/auth/sessions", login)) == 1


@pytest.mark.parametrize("order", [("password", "overview"), ("overview", "password")], ids=["change-first", "refusal-first"])
def test_a_screen_opened_while_the_password_is_changing_is_read_with_the_new_login(site, make_page, order):
    """비밀번호를 바꾸면 그때 나가 있던 다른 요청은 옛 토큰이라 거절된다. 그것으로 로그인이 끝났다고 보면 방금 바꾼 사람을 내보내고, 버리기만 하면 화면이 열리다 만다."""
    page = make_page(token=sign_in(site.base, f"restless-{order[0]}", "read"))
    open_route(page, site.base, "#/accounts")
    held = hold_first(page, "auth/password|overview")
    answers = {"password": send_new_password(page, held).fetch()}           # 서버는 바꿨고 답은 아직 오지 않았다
    page.get_by_role("link", name="개요", exact=True).click()
    wait_until(page, lambda: "overview" in held)
    answers["overview"] = held["overview"].fetch()
    assert answers["overview"].status == 401
    for name in order:
        held[name].fulfill(response=answers[name])
        page.wait_for_timeout(200)
    expect(page.get_by_role("heading", name="개요", exact=True)).to_be_visible()


@pytest.mark.parametrize("lost", [False, True], ids=["refused", "lost"])
def test_a_login_that_ends_while_the_password_is_changing_is_still_noticed(site, make_page, lost):
    """바꾸지 못했으면 다른 요청이 거절된 까닭은 로그인이 끝난 것이다. 바뀌고 답만 잃었으면 양식은 이미 없으므로 어느 비밀번호를 쓸지 로그인 화면이 알린다."""
    token = sign_in(site.base, f"locked-out-{lost}".lower(), "read")
    page = make_page(token=token)
    open_route(page, site.base, "#/accounts")
    change = send_new_password(page, hold_first(page, "auth/password"))
    if lost:
        change.fetch()
    else:
        call(site.base, "/v1/auth/logout", token, "POST")
    with page.expect_response("**/v1/overview"):
        page.get_by_role("link", name="개요", exact=True).click()
    if lost:
        change.abort()
    else:
        change.fulfill(status=503, json={"detail": "요청이 몰려 있습니다.", "code": "busy"})
    expect(page.locator(".login > .error")).to_have_text(ENDED + " 비밀번호는 이미 바뀌었을 수 있습니다. 새 비밀번호부터 써 보세요." * lost)


@pytest.mark.parametrize("next_login", [False, True])
def test_an_answer_that_arrives_after_logging_out_does_not_erase_what_is_being_typed(site, make_page, next_login):
    """늦게 온 답 뒤에 화면을 다시 읽으면 로그인 화면이나, 이어서 로그인한 사람의 첫 비밀번호 화면을 다시 그렸다."""
    name = f"two-places-{next_login}".lower()
    token = sign_in(site.base, name, "read")
    call(site.base, "/v1/auth/login", method="POST", body={"username": name, "password": PASSWORD})
    page = make_page(token=token)
    open_route(page, site.base, "#/accounts")
    held = []
    page.route("**/v1/auth/sessions", lambda route: held.append((route, route.fetch())) if route.request.method == "DELETE" else route.fallback())
    page.get_by_role("button", name="다른 로그인 모두 끝내기").click()
    wait_until(page, lambda: held)
    page.locator("#logout").click()
    field = page.get_by_label("ID", exact=True)
    if next_login:
        call(site.base, "/v1/users", method="POST", body={"username": "first-timer", "password": TEMPORARY, "role": "read"})
        log_in(page, "first-timer", TEMPORARY)
        field = page.get_by_label("새 비밀번호", exact=True)
    field.fill("typing-next")
    route, answer = held.pop()
    route.fulfill(response=answer)
    page.wait_for_timeout(500)                                              # 다시 읽어 그린다면 요청 셋이 이어진다
    if not next_login:
        page.evaluate("() => window.dispatchEvent(new HashChangeEvent('hashchange'))")  # 저장한 뒤 화면을 다시 그리는 곳도 있다
        page.wait_for_timeout(200)
    expect(field).to_have_value("typing-next")
    expect(page.locator(".login .error")).to_have_count(0)


def test_a_screen_opened_while_the_login_is_being_read_still_knows_who_it_is(site, make_page, personal):
    page = make_page(token=personal)
    held = []
    page.route("**/v1/auth/me", lambda route: route.continue_() if held else held.append(route))
    page.goto(fresh_url(site.base, "#/hosts"))
    expect(page.get_by_text("불러오는 중…")).to_be_visible()
    page.wait_for_timeout(300)                                   # 역할은 이미 왔고 로그인 종류만 오지 않은 때
    page.evaluate("() => { location.hash = '#/business-apps/allowlist'; }")
    page.wait_for_timeout(300)
    held[0].continue_()                                          # 비우면 늦게 온 다음 요청이 첫 요청으로 붙잡힌다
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
    page.route("**/v1/auth/me", lambda route: route.continue_() if held else held.append(route))
    with page.expect_request("**/v1/auth/me"):
        page.goto(fresh_url(site.base, "#/hosts"))
    expect(page.get_by_text("불러오는 중…")).to_be_visible()
    previous = held[0].fetch()
    page.get_by_role("button", name="로그아웃").click()
    log_in(page, "next-reader", PASSWORD)
    settle(page)
    held[0].fulfill(response=previous)
    page.wait_for_timeout(200)
    page.evaluate("() => { location.hash = '#/kernels'; }")
    settle(page)
    expect(page.locator("#role")).to_have_text("조회 전용")
    expect(page.get_by_role("link", name="사용자 관리", exact=True)).to_have_count(0)
