"""내 계정: 비밀번호 바꾸기, 다중 인증 켜고 끄기, 로그인한 곳 보기와 끝내기."""
from __future__ import annotations

import re
from datetime import datetime

import pytest
from tests.server.access import PASSWORD
from tests.ui.account_site import heading, keep_recovery_codes, phone, register_app, running_accounts, turn_on_mfa
from tests.ui.browser import expect, open_route
from tests.ui.checks import assert_usable
from tests.ui.qr import read_qr
from tests.ui.site import ADM, call, sign_in

NEW = "another battery staple horse"
TOKEN_IN_TAB = "() => sessionStorage.getItem('swinv.token')"


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    with running_accounts(tmp_path_factory.mktemp("mine")) as running:
        yield running


def me(server, token: str) -> dict:
    return call(server.base, "/v1/auth/me", token)


def another_login(server, username: str, password: str = PASSWORD) -> str:
    return call(server.base, "/v1/auth/login", method="POST", body={"username": username, "password": password})["access_token"]


def works(server, token: str) -> bool:
    try:
        return bool(me(server, token))
    except Exception as refused:
        assert getattr(refused, "code", None) == 401, refused
        return False


def section(page, name: str):
    return page.get_by_role("region", name=name, exact=True)


def notice(page):
    return page.locator(".feedback")


def open_account(page, server) -> None:
    open_route(page, server.base, "#/accounts")
    expect(heading(page, "내 계정")).to_be_visible()


# --- 비밀번호 ---

def test_changing_my_password_keeps_this_browser_and_ends_the_rest(server, make_page):
    token = sign_in(server.base, "changer", "read")
    elsewhere = another_login(server, "changer")
    page = make_page(token=token)
    open_account(page, server)
    logins = section(page, "로그인한 곳")
    expect(logins.locator("tbody tr")).to_have_count(2)
    page.get_by_label("현재 비밀번호").fill(PASSWORD)
    page.get_by_label("새 비밀번호", exact=True).fill(NEW)
    page.get_by_role("button", name="비밀번호 변경").click()
    expect(notice(page)).to_contain_text("비밀번호를 바꿨습니다.")
    expect(logins.locator("tbody tr")).to_have_count(1)
    expect(page.get_by_label("새 비밀번호", exact=True)).to_have_value("")
    now = page.evaluate(TOKEN_IN_TAB)
    assert [works(server, t) for t in (token, elsewhere, now)] == [False, False, True]
    page.get_by_role("link", name="호스트", exact=True).first.click()
    expect(page.locator("#role")).to_have_text("조회 전용")
    expect(heading(page, "호스트 (0)")).to_be_visible()
    assert page.problems == []


def test_the_screen_promises_only_this_tab(server, make_page):
    """로그인은 탭마다 따로다. 같은 브라우저의 다른 탭도 끊긴다."""
    page = make_page(token=sign_in(server.base, "two-tabs", "read"))
    open_account(page, server)
    expect(section(page, "다중 인증")).to_contain_text("켜면 이 탭을 뺀 다른 로그인은 모두 끝납니다.")
    passwords = section(page, "내 비밀번호 변경")
    expect(passwords).to_contain_text("이 탭에서는 이어서 쓸 수 있습니다.")
    other = page.context.new_page()
    open_route(other, server.base, "#/hosts")
    passwords.get_by_label("현재 비밀번호").fill(PASSWORD)
    passwords.get_by_label("새 비밀번호", exact=True).fill(NEW)
    passwords.get_by_role("button", name="비밀번호 변경").click()
    expect(notice(page)).to_contain_text("비밀번호를 바꿨습니다.")
    other.get_by_role("link", name="커널", exact=True).click()
    expect(other.get_by_role("button", name="로그인", exact=True)).to_be_visible()


def test_the_password_rules_do_not_forbid_what_the_server_takes(server, make_page):
    """흔한 말도 나머지가 충분하면 받는다. 거절하는 것은 흔한 말이나 이어지는 숫자로만 된 것이다."""
    page = make_page(token=sign_in(server.base, "word-lover", "read"))
    open_account(page, server)
    new = page.get_by_label("새 비밀번호", exact=True)
    expect(new).to_have_accessible_description(re.compile("흔히 쓰는 말, 이어지는 숫자나 자판, 되풀이한 글자만으로는 정할 수 없습니다"))
    for password, answer in (("password 1234567", "쉽게 맞힐 수 있는 비밀번호입니다."), ("password of my green house", "비밀번호를 바꿨습니다.")):
        page.get_by_label("현재 비밀번호").fill(PASSWORD)
        new.fill(password)
        page.get_by_role("button", name="비밀번호 변경").click()
        expect(page.locator("#app")).to_contain_text(answer)


# --- 로그인한 곳 ---

def test_i_can_see_where_i_am_signed_in_and_end_the_others(server, make_page):
    page = make_page(token=sign_in(server.base, "traveler", "read"), width=390)
    others = [another_login(server, "traveler") for _ in range(3)]
    open_account(page, server)
    rows = section(page, "로그인한 곳").locator("tbody tr")
    expect(rows).to_have_count(4)
    current = rows.filter(has_text="지금 쓰는 로그인")
    expect(current).to_have_count(1)
    expect(current.get_by_role("button")).to_have_count(0)                      # 지금 것은 로그아웃으로 끝낸다
    first = rows.filter(has=page.get_by_role("button")).first
    expect(first).to_contain_text("127.0.0.1")
    expect(first).to_contain_text("알 수 없는 프로그램")                             # urllib 로 로그인했다
    assert re.search(datetime.now().strftime("%Y-%m-%d"), first.inner_text())

    first.get_by_role("button").click()
    expect(notice(page)).to_have_text(re.compile("^알 수 없는 프로그램\\(127.0.0.1\\) 로그인을 끝냈습니다."))
    expect(rows).to_have_count(3)
    assert sorted(works(server, token) for token in others) == [False, True, True]

    page.get_by_role("button", name="다른 로그인 모두 끝내기").click()
    expect(notice(page)).to_contain_text("다른 로그인 2개를 끝냈습니다.")
    expect(rows).to_have_count(1)
    expect(page.get_by_role("button", name="다른 로그인 모두 끝내기")).to_be_disabled()
    assert not any(works(server, token) for token in others)
    assert page.problems == []


def test_a_login_that_ended_meanwhile_is_not_an_error(server, make_page):
    page = make_page(token=sign_in(server.base, "late-ender", "read"))
    other = another_login(server, "late-ender")
    open_account(page, server)
    page.get_by_label("새 비밀번호", exact=True).fill("half-typed-value")
    call(server.base, "/v1/auth/logout", other, "POST")
    section(page, "로그인한 곳").get_by_role("button", name=re.compile("로그인 끝내기$")).click()
    expect(notice(page)).to_contain_text("이미 끝난 로그인입니다. 목록을 새로 불러왔습니다.")
    expect(section(page, "로그인한 곳").locator("tbody tr")).to_have_count(1)
    expect(page.get_by_label("새 비밀번호", exact=True)).to_have_value("half-typed-value")


def test_an_unreadable_origin_is_shown_as_unknown(server, make_page):
    page = make_page(token=sign_in(server.base, "nowhere", "read"), width=390)
    strange = {"id": "a/b?c", "address": "", "browser": "", "created_at": "2026-12-24T00:00:00Z", "last_used_at": None,
               "expires_at": 1_798_000_000, "current": False}
    hostile = {**strange, "id": "x", "address": "::ffff:203.0.113.7", "browser": "<img src=x onerror=alert(1)>" + "긴" * 90}
    page.route("**/v1/auth/sessions", lambda route: route.fulfill(json=[strange, hostile]))
    open_account(page, server)
    rows = section(page, "로그인한 곳").locator("tbody tr")
    expect(rows.nth(0).get_by_text("알 수 없음")).to_have_count(3)
    expect(rows.nth(1)).to_contain_text("<img src=x onerror=alert(1)>")
    assert page.locator("#app img").count() == 0
    assert_usable(page)
    with page.expect_request(lambda r: r.method == "DELETE") as ended:
        rows.nth(0).get_by_role("button", name="알 수 없는 프로그램 로그인 끝내기", exact=True).click()
    assert ended.value.url.endswith("/v1/auth/sessions/a%2Fb%3Fc")


# --- 다중 인증 ---

@pytest.mark.parametrize("width, scheme", [(1360, "light"), (390, "dark")])
def test_mfa_can_be_turned_on_with_a_scanned_code_and_off_again(server, make_page, width, scheme):
    username = f"scanner-{width}"
    token = sign_in(server.base, username, "read")
    another_login(server, username)
    page = make_page(token=token, width=width, scheme=scheme)
    open_account(page, server)
    mfa = section(page, "다중 인증")
    expect(mfa).to_contain_text("꺼져 있습니다.")
    mfa.get_by_role("button", name="다중 인증 켜기").click()
    expect(mfa.get_by_label("현재 비밀번호")).to_be_focused()
    assert_usable(page)
    secret = register_app(page)
    expect(page.get_by_text("1. 휴대전화의 인증 앱")).to_be_focused()             # 앞 단계의 단추가 사라져도 이어서 읽는다
    uri = page.get_by_role("link", name="이 기기의 인증 앱에서 여세요").get_attribute("href")
    assert uri.startswith(f"otpauth://totp/swinventory:{username}?secret={secret.replace(' ', '')}&")
    assert read_qr(page.get_by_role("img", name="인증 앱으로 찍을 QR 코드")) == uri
    assert_usable(page)

    mfa.get_by_label("인증 코드").fill(phone(secret).wrong())
    page.keyboard.press("Enter")
    expect(mfa.get_by_role("alert")).to_contain_text("코드가 올바르지 않거나 이미 쓴 코드입니다.")
    expect(mfa.get_by_label("인증 코드")).to_be_focused()
    mfa.get_by_label("인증 코드").fill(phone(secret).code())
    page.keyboard.press("Enter")
    codes = mfa.get_by_role("list", name="복구 코드").get_by_role("listitem")
    expect(codes).to_have_count(10)
    expect(page.get_by_text("다중 인증을 켰습니다. 인증 앱을 쓸 수 없을 때는")).to_be_focused()
    spare = codes.first.inner_text()
    assert_usable(page, refused=True)
    keep_recovery_codes(page)
    expect(mfa).to_contain_text("켜져 있습니다.")
    expect(mfa).to_contain_text("남은 복구 코드 10개")
    expect(section(page, "로그인한 곳").locator("tbody tr")).to_have_count(1)          # 비밀번호만으로 열린 다른 로그인은 끝난다
    assert me(server, token)["mfa"]["enabled"]

    off = mfa.get_by_role("button", name="다중 인증 끄기")
    expect(off).to_be_focused()
    off.click()
    mfa.get_by_label("현재 비밀번호").fill("wrong battery staple horse")
    mfa.get_by_label("인증 코드").fill(spare)
    page.keyboard.press("Enter")
    expect(mfa.get_by_role("alert")).to_have_text("현재 비밀번호가 올바르지 않습니다.")
    expect(mfa.get_by_label("현재 비밀번호")).to_be_focused()
    mfa.get_by_label("현재 비밀번호").fill(PASSWORD)
    mfa.get_by_label("인증 코드").fill("000000")
    page.keyboard.press("Enter")
    expect(mfa.get_by_role("alert")).to_contain_text("코드가 올바르지 않거나")
    expect(mfa.get_by_label("인증 코드")).to_be_focused()
    expect(mfa.get_by_label("현재 비밀번호")).to_have_value(PASSWORD)
    assert_usable(page, refused=True)
    mfa.get_by_label("인증 코드").fill(spare)
    page.keyboard.press("Enter")
    expect(mfa).to_contain_text("꺼져 있습니다.")
    assert not me(server, token)["mfa"]["enabled"]


def test_recovery_codes_stay_while_other_parts_of_the_screen_are_used(server, make_page):
    """켜면 다른 로그인이 끝나므로 아래 목록의 '끝내기'를 이어서 누르기 쉽다. 코드는 다시 볼 수 없다."""
    token = sign_in(server.base, "tidy", "read")
    another_login(server, "tidy")
    page = make_page(token=token)
    open_account(page, server)
    mfa = section(page, "다중 인증")
    mfa.get_by_role("button", name="다중 인증 켜기").click()
    _, codes = turn_on_mfa(page)
    shown = mfa.get_by_role("list", name="복구 코드").get_by_role("listitem")
    section(page, "로그인한 곳").get_by_role("button", name=re.compile("로그인 끝내기$")).click()
    expect(notice(page)).to_contain_text("이미 끝난 로그인입니다.")
    expect(section(page, "로그인한 곳").locator("tbody tr")).to_have_count(1)
    assert shown.all_inner_texts() == codes
    page.get_by_label("현재 비밀번호").fill(PASSWORD)
    page.get_by_label("새 비밀번호", exact=True).fill(NEW)
    page.get_by_role("button", name="비밀번호 변경").click()
    expect(notice(page)).to_contain_text("비밀번호를 바꿨습니다.")
    assert shown.all_inner_texts() == codes
    keep_recovery_codes(page)
    expect(mfa).to_contain_text("남은 복구 코드 10개")


def test_leaving_the_forms_changes_nothing_and_returns_to_the_button(server, make_page):
    token = sign_in(server.base, "hesitant", "read")
    page = make_page(token=token)
    open_account(page, server)
    turn_on = page.get_by_role("button", name="다중 인증 켜기")
    turn_on.click()
    register_app(page)
    page.get_by_role("button", name="취소").click()
    expect(turn_on).to_be_focused()
    assert not me(server, token)["mfa"]["enabled"]


@pytest.mark.parametrize("left, warned", [(3, True), (4, False)])
def test_few_recovery_codes_say_how_to_get_new_ones(server, make_page, left, warned):
    page = make_page(token=sign_in(server.base, f"spender-{left}", "read"))
    page.route("**/v1/auth/me", lambda route: route.fulfill(json={
        **route.fetch().json(), "mfa": {"enabled": True, "required": False, "recovery_codes_left": left}}))
    open_account(page, server)
    expect(section(page, "다중 인증")).to_contain_text(f"남은 복구 코드 {left}개")
    expect(page.get_by_text("새 복구 코드를 받으세요")).to_have_count(int(warned))


def test_turning_off_a_required_mfa_goes_straight_to_setting_it_up_again(tmp_path, make_page):
    with running_accounts(tmp_path, require_mfa="all") as strict:
        page = make_page(token=sign_in(strict.base, "phone-changer", "read"))
        page.goto(strict.base + "/#/accounts")
        expect(heading(page, "다중 인증 켜기")).to_be_visible()
        _, codes = turn_on_mfa(page)
        keep_recovery_codes(page)
        mfa = section(page, "다중 인증")
        expect(mfa).to_contain_text("이 서버에서는 다중 인증이 필요합니다.")
        mfa.get_by_role("button", name="다중 인증 끄기").click()
        mfa.get_by_label("현재 비밀번호").fill(PASSWORD)
        mfa.get_by_label("인증 코드").fill(codes[0])
        page.keyboard.press("Enter")
        expect(page.get_by_role("button", name="인증 앱 등록")).to_be_visible()
        expect(page.get_by_role("navigation", name="주 메뉴")).to_be_hidden()
        turn_on_mfa(page)
        keep_recovery_codes(page)
        expect(section(page, "다중 인증")).to_contain_text("남은 복구 코드 10개")
        assert page.problems == []


def test_a_lost_answer_does_not_leave_the_person_stuck(server, make_page):
    """켜는 요청은 닿았는데 답이 끊긴 경우. 다시 눌러도 막히지 않고 지금 상태가 보인다."""
    page = make_page(token=sign_in(server.base, "unlucky", "read"))
    open_account(page, server)
    mfa = section(page, "다중 인증")
    mfa.get_by_role("button", name="다중 인증 켜기").click()
    secret = register_app(page)
    page.route("**/v1/auth/mfa/enable", lambda route: (route.fetch(), route.abort()))
    mfa.get_by_label("인증 코드").fill(phone(secret).code())
    page.keyboard.press("Enter")
    expect(mfa.get_by_role("alert")).to_have_text("서버에 연결할 수 없습니다(잠시 후 다시 시도).")
    page.unroute("**/v1/auth/mfa/enable")
    page.keyboard.press("Enter")
    expect(mfa.get_by_role("alert")).to_contain_text("인증 앱부터 등록하세요.")
    mfa.get_by_label("현재 비밀번호").fill(PASSWORD)
    page.keyboard.press("Enter")
    expect(notice(page)).to_contain_text("다중 인증이 이미 켜져 있습니다. 기기를 바꾸거나 복구 코드를 적어 두지 못했으면 껐다가 다시 켜세요.")
    expect(mfa).to_contain_text("켜져 있습니다. 로그인할 때")


def test_a_lost_answer_to_turning_it_off_does_not_leave_it_shown_as_on(server, make_page):
    """다른 탭에서 먼저 껐을 때도 같은 답이 온다. 켜져 있다고 남으면 비밀번호만으로 로그인되는 것을 모른다."""
    page = make_page(token=sign_in(server.base, "unprotected", "read"))
    open_account(page, server)
    mfa = section(page, "다중 인증")
    mfa.get_by_role("button", name="다중 인증 켜기").click()
    _, codes = turn_on_mfa(page)
    keep_recovery_codes(page)
    mfa.get_by_role("button", name="다중 인증 끄기").click()
    page.route("**/v1/auth/mfa/disable", lambda route: (route.fetch(), route.abort()))
    mfa.get_by_label("현재 비밀번호").fill(PASSWORD)
    mfa.get_by_label("인증 코드").fill(codes[0])
    page.keyboard.press("Enter")
    expect(mfa.get_by_role("alert")).to_have_text("서버에 연결할 수 없습니다(잠시 후 다시 시도).")
    page.unroute("**/v1/auth/mfa/disable")
    page.keyboard.press("Enter")
    expect(notice(page)).to_contain_text("다중 인증이 켜져 있지 않습니다.")
    expect(mfa).to_contain_text("꺼져 있습니다.")


def test_a_change_that_was_made_is_not_shown_as_failed_when_the_screen_cannot_be_read_again(server, make_page):
    page = make_page(token=sign_in(server.base, "disconnected", "read"))
    open_account(page, server)
    page.route("**/v1/auth/me", lambda route: route.abort())
    page.get_by_label("현재 비밀번호").fill(PASSWORD)
    page.get_by_label("새 비밀번호", exact=True).fill(NEW)
    page.get_by_role("button", name="비밀번호 변경").click()
    alert = notice(page).and_(page.get_by_role("alert"))
    expect(alert).to_contain_text("비밀번호를 바꿨습니다. 다른 곳의 로그인은 모두 끝났습니다. 화면은 새로 불러오지 못했습니다. 서버에 연결할 수 없습니다")
    assert alert.evaluate("(el) => getComputedStyle(el).borderLeftColor") == page.evaluate(
        "() => { const probe = document.body.appendChild(document.createElement('i')); probe.style.color = 'var(--err)'; return getComputedStyle(probe).color; }")


# --- 토큰으로 접속했을 때 ---

def test_a_token_login_says_what_logging_out_does(server, make_page):
    owner = server.invite("token-owner")
    sign_in(server.base, "issuer", "admin")
    admin = another_login(server, "issuer")
    issued = call(server.base, "/v1/tokens", admin, "POST", {"name": "script", "role": "read", "user_id": owner, "expires_hours": 1})
    call(server.base, f"/v1/users/{owner}/sessions", ADM, "DELETE")      # 공용 관리자 토큰으로 계정은 바꿀 수 있다
    for token, words in ((issued["access_token"], "로그아웃하면 이 토큰이 회수되어"), (ADM, "승인·사전 허용·취약점 판정처럼 누가 했는지 남겨야 하는 일은 할 수 없습니다.")):
        page = make_page(token=token, width=390)
        open_account(page, server)
        expect(page.locator("#app")).to_contain_text(words)
        expect(page.get_by_role("button", name="비밀번호 변경")).to_have_count(0)
        assert_usable(page)
        assert page.problems == []
