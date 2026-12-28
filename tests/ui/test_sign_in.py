"""로그인: 첫 비밀번호 바꾸기, 다중 인증, 거절된 로그인의 안내. 먼저 끝낼 일이 남은 사람에게는 그 화면만 보인다."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from urllib.error import HTTPError

import pytest
from tests.server.access import PASSWORD, TEMPORARY
from tests.ui.account_site import heading, keep_recovery_codes, phone, register_app, running_accounts, turn_on_mfa
from tests.ui.browser import expect, open_route, pick, settle, wait_until
from tests.ui.browser import log_in as fill_and_send
from tests.ui.checks import assert_usable
from tests.ui.qr import read_qr
from tests.ui.site import call, sign_in

TOKEN_IN_TAB = "() => sessionStorage.getItem('swinv.token')"
WRONG = "wrong battery staple horse"


@pytest.fixture(scope="module")
def strict(tmp_path_factory):
    """모두 다중 인증을 켜야 하는 서버."""
    with running_accounts(tmp_path_factory.mktemp("strict"), require_mfa="all") as running:
        yield running


@pytest.fixture(scope="module")
def relaxed(tmp_path_factory):
    with running_accounts(tmp_path_factory.mktemp("relaxed")) as running:
        yield running


def menu(page):
    return page.get_by_role("navigation", name="주 메뉴")


def problem(page):
    return page.locator("#app").get_by_role("alert")


def log_in(page, username: str, password: str) -> None:
    """답이 올 때까지 기다린다. 비밀번호를 계산하는 데는 바쁜 기계에서 몇 초가 걸리기도 한다."""
    with page.expect_response("**/v1/auth/login"):
        fill_and_send(page, username, password)


def change_password(page, current: str = TEMPORARY, new: str = PASSWORD) -> None:
    page.get_by_label("현재 비밀번호").fill(current)
    page.get_by_label("새 비밀번호", exact=True).fill(new)
    with page.expect_response("**/v1/auth/password"):
        page.get_by_role("button", name="비밀번호 변경").click()


# --- 첫 비밀번호 ---

def test_a_first_login_asks_only_for_a_new_password_and_then_goes_on(relaxed, make_page):
    relaxed.invite("newcomer")
    page = make_page(token=None)
    page.goto(relaxed.base + "/#/kernels")
    held = []
    page.route("**/v1/auth/me", lambda route: route.continue_() if held else held.append(route))
    log_in(page, "newcomer", TEMPORARY)
    expect(page.get_by_label("ID", exact=True)).to_have_count(0)
    expect(menu(page)).to_be_hidden()                                # 무엇이 남았는지는 로그인의 답으로 이미 안다. 메뉴가 잠깐 비치지 않는다
    wait_until(page, lambda: held)
    held[0].continue_()
    expect(heading(page, "새 비밀번호 정하기")).to_be_visible()
    expect(menu(page)).to_be_hidden()
    expect(page.locator("#role")).to_be_hidden()
    first = page.evaluate(TOKEN_IN_TAB)
    page.keyboard.press("Control+k")
    expect(page.get_by_role("dialog")).to_have_count(0)

    page.reload()
    expect(heading(page, "새 비밀번호 정하기")).to_be_visible()
    expect(menu(page)).to_be_hidden()
    assert page.title() == "새 비밀번호 정하기 · swinventory"

    change_password(page)
    expect(heading(page, "커널 버전")).to_be_visible()               # 처음 열려던 화면으로 이어진다
    expect(page.locator("#role")).to_have_text("조회 전용")
    assert page.evaluate(TOKEN_IN_TAB) != first
    page.reload()
    expect(heading(page, "커널 버전")).to_be_visible()
    assert page.problems == [], "먼저 끝낼 일이 남은 로그인으로 다른 API 를 불렀다"


def test_a_person_can_leave_instead_of_choosing_a_new_password(relaxed, make_page):
    relaxed.invite("undecided")
    page = make_page(token=None)
    page.goto(relaxed.base + "/")
    log_in(page, "undecided", TEMPORARY)
    expect(heading(page, "새 비밀번호 정하기")).to_be_visible()
    token = page.evaluate(TOKEN_IN_TAB)
    page.get_by_role("button", name="로그아웃").click()
    expect(page.get_by_label("ID", exact=True)).to_be_visible()
    with pytest.raises(HTTPError, match="401"):
        call(relaxed.base, "/v1/auth/me", token)


@pytest.mark.parametrize("username, current, new, reason, field", [
    ("wrong-current", WRONG, PASSWORD, "현재 비밀번호가 올바르지 않습니다.", "현재 비밀번호"),
    ("easy", TEMPORARY, "password-123456", "쉽게 맞힐 수 있는 비밀번호입니다.", "새 비밀번호"),
    ("same", TEMPORARY, TEMPORARY, "지금 비밀번호와 다른 비밀번호를 입력하세요.", "새 비밀번호"),
])
def test_a_refused_change_says_why_and_puts_the_cursor_on_the_field_to_fix(relaxed, make_page, username, current, new, reason, field):
    page = make_page(token=None)
    page.goto(relaxed.base + "/")
    relaxed.invite(username)
    log_in(page, username, TEMPORARY)
    change_password(page, current, new)
    expect(problem(page)).to_contain_text(reason)
    expect(problem(page)).not_to_contain_text("바뀌었을 수")
    expect(page.get_by_label(field, exact=True)).to_be_focused()
    expect(page.get_by_label("새 비밀번호", exact=True)).to_have_value(new)
    page.keyboard.insert_text(TEMPORARY if current == WRONG else PASSWORD)      # 틀린 값이 골라져 있어 지우지 않고 바로 고친다
    page.keyboard.press("Enter")
    expect(page.locator("#role")).to_be_visible()


@pytest.mark.parametrize("status, code, told", [
    (503, "busy", "요청이 몰려 있습니다."),
    (500, "unexpected", "예상하지 못한 오류가 났습니다. 비밀번호는 이미 바뀌었을 수 있습니다. 로그인 화면이 나오면 새 비밀번호를 쓰세요."),
    (504, 504, "시간이 초과됐습니다. 비밀번호는 이미 바뀌었을 수 있습니다. 로그인 화면이 나오면 새 비밀번호를 쓰세요."),
])
def test_only_a_change_that_may_have_been_made_is_called_that(relaxed, make_page, status, code, told):
    """계산할 차례가 오지 않은 것은 바뀌지 않았다. 서버가 예상하지 못한 오류와 앞단이 대신 준 답은 저장한 뒤의 것일 수도 있다."""
    relaxed.invite(f"told-{code}")
    page = make_page(token=None)
    page.goto(relaxed.base + "/")
    log_in(page, f"told-{code}", TEMPORARY)
    page.route("**/v1/auth/password", lambda route: route.fulfill(status=status, json={"detail": told.split(" 비밀번호는")[0], "code": code}))
    change_password(page, TEMPORARY, PASSWORD)
    expect(problem(page)).to_have_text(told)


def test_a_lost_answer_to_the_new_password_says_which_one_to_use(relaxed, make_page):
    """바뀌었는데 답만 잃으면 쓰던 로그인은 이미 끝났다. 실패한 줄 알고 임시 비밀번호로 다시 로그인하면 몇 번 만에 잠긴다."""
    relaxed.invite("cut-off")
    page = make_page(token=None)
    page.goto(relaxed.base + "/")
    log_in(page, "cut-off", TEMPORARY)
    page.route("**/v1/auth/password", lambda route: (route.fetch(), route.abort()))
    page.get_by_label("현재 비밀번호").fill(TEMPORARY)
    page.get_by_label("새 비밀번호", exact=True).fill(PASSWORD)
    change = page.get_by_role("button", name="비밀번호 변경")
    change.click()
    expect(problem(page)).to_have_text("서버에 연결할 수 없습니다(잠시 후 다시 시도). 비밀번호는 이미 바뀌었을 수 있습니다. 로그인 화면이 나오면 새 비밀번호를 쓰세요.")
    page.unroute("**/v1/auth/password")
    change.click()
    expect(page.locator(".login > .error")).to_contain_text("비밀번호는 이미 바뀌었을 수 있습니다. 새 비밀번호부터 써 보세요.")
    log_in(page, "cut-off", PASSWORD)
    expect(page.locator("#role")).to_have_text("조회 전용")


def test_a_new_password_answered_after_the_next_login_does_not_touch_that_screen(relaxed, make_page):
    """답을 기다리지 않고 나간 사람의 답이 늦게 온다. 화면을 다시 읽으면 이어서 로그인한 사람이 입력하던 것이 사라진다."""
    for username in ("left-early", "came-next"):
        relaxed.invite(username)
    page = make_page(token=None)
    page.goto(relaxed.base + "/")
    log_in(page, "left-early", TEMPORARY)
    held = []
    page.route("**/v1/auth/password", lambda route: held.append((route, route.fetch())))
    page.get_by_label("현재 비밀번호").fill(TEMPORARY)
    page.get_by_label("새 비밀번호", exact=True).fill(PASSWORD)
    page.get_by_role("button", name="비밀번호 변경").click()
    wait_until(page, lambda: held)                                              # 서버는 바꿨고 답은 아직 오지 않았다
    page.get_by_role("button", name="로그아웃").click()
    log_in(page, "came-next", TEMPORARY)
    page.get_by_label("새 비밀번호", exact=True).fill("half typed")
    route, changed = held.pop()
    with page.expect_response("**/v1/auth/logout"):                             # 쓰지 않을 새 로그인은 서버에서도 끝낸다
        route.fulfill(response=changed)
    page.wait_for_timeout(200)
    expect(page.get_by_label("새 비밀번호", exact=True)).to_have_value("half typed")


# --- 다중 인증 ---

def test_required_mfa_follows_the_new_password_and_the_next_login_asks_for_a_code(strict, make_page):
    strict.invite("careful", "admin")
    page = make_page(token=None, width=390)
    page.goto(strict.base + "/#/users")
    log_in(page, "careful", TEMPORARY)
    change_password(page)
    expect(heading(page, "다중 인증 켜기")).to_be_visible()
    expect(menu(page)).to_be_hidden()
    page.reload()
    expect(heading(page, "다중 인증 켜기")).to_be_visible()
    secret, recovery = turn_on_mfa(page)
    assert all(re.fullmatch(r"([A-Z2-7]{4}-){3}[A-Z2-7]{4}", code) for code in recovery)
    keep_recovery_codes(page)
    expect(heading(page, "사용자 관리")).to_be_visible()
    assert page.problems == []

    page.locator("#logout").click()
    app = phone(secret)
    log_in(page, "careful", PASSWORD)
    code = page.get_by_label("인증 코드")
    expect(code).to_be_focused()
    expect(code).to_have_attribute("autocomplete", "one-time-code")
    expect(page.get_by_text("인증 앱에 보이는 6자리 코드나 복구 코드를 입력하세요.")).to_be_visible()
    expect(problem(page)).to_have_count(0)                         # 아직 틀린 것이 없다
    expect(page.get_by_label("비밀번호", exact=True)).to_have_value(PASSWORD)

    code.fill(app.wrong())
    page.keyboard.press("Enter")
    expect(problem(page)).to_contain_text("코드가 올바르지 않거나 이미 쓴 코드입니다.")
    expect(code).to_be_focused()
    expect(code).to_have_value("")
    expect(page.get_by_label("비밀번호", exact=True)).to_have_value(PASSWORD)
    code.fill(app.code(1))
    page.keyboard.press("Enter")
    expect(page.locator("#role")).to_have_text("관리자")

    page.locator("#logout").click()
    log_in(page, "careful", PASSWORD)
    code.fill(recovery[0].lower())
    page.keyboard.press("Enter")
    expect(page.locator("#role")).to_have_text("관리자")


def test_recovery_codes_stay_until_the_person_says_they_are_kept(strict, make_page):
    strict.invite("keeper")
    page = make_page(token=None)
    page.goto(strict.base + "/#/kernels")
    log_in(page, "keeper", TEMPORARY)
    change_password(page)
    _, codes = turn_on_mfa(page)
    go_on = page.get_by_role("button", name="계속")
    expect(go_on).to_be_disabled()
    with page.expect_download() as download:
        page.get_by_role("button", name="파일로 저장").click()
    assert download.value.suggested_filename == "swinventory-recovery-codes.txt"
    saved = download.value.path().read_text(encoding="utf-8")
    assert all(code in saved for code in codes) and "keeper" in saved
    keep_recovery_codes(page)
    expect(heading(page, "커널 버전")).to_be_visible()
    expect(page.get_by_text(codes[0])).to_have_count(0)
    assert not any(code in page.evaluate("() => JSON.stringify([{...sessionStorage}, {...localStorage}])") for code in codes)


def test_a_step_that_is_needed_again_starts_over(strict, make_page):
    """복구 코드를 적는 사이 같은 로그인의 다른 탭에서 다중 인증을 껐다."""
    strict.invite("two-tabs")
    page = make_page(token=None)
    page.goto(strict.base + "/")
    log_in(page, "two-tabs", TEMPORARY)
    change_password(page)
    _, codes = turn_on_mfa(page)
    call(strict.base, "/v1/auth/mfa/disable", page.evaluate(TOKEN_IN_TAB), method="POST", body={"password": PASSWORD, "code": codes[0]})
    keep_recovery_codes(page)
    expect(page.get_by_role("button", name="인증 앱 등록")).to_be_visible()


def test_going_back_keeps_the_step_and_what_was_typed(strict, make_page):
    """로그인과 그 뒤에 남은 일의 화면은 주소와 상관없이 같다. 휴대전화에서는 뒤로 가기가 손가락에 자주 걸린다."""
    strict.invite("swiper")
    page = make_page(token=None, width=390)
    page.goto(strict.base + "/#/kernels")
    for route in ("#/hosts", "#/events", "#/network"):
        page.evaluate("(route) => { location.hash = route; }", route)
    username = page.get_by_label("ID", exact=True)
    username.fill("swiper")
    page.go_back()
    page.wait_for_url("**/#/events")
    page.wait_for_timeout(200)
    expect(username).to_have_value("swiper")
    log_in(page, "swiper", TEMPORARY)
    page.get_by_label("현재 비밀번호").fill(TEMPORARY)
    page.go_back()
    page.wait_for_url("**/#/hosts")
    page.wait_for_timeout(200)
    expect(page.get_by_label("현재 비밀번호")).to_have_value(TEMPORARY)
    change_password(page)
    _, codes = turn_on_mfa(page)
    page.go_back()
    page.wait_for_url("**/#/kernels")
    page.wait_for_timeout(200)
    assert page.get_by_role("list", name="복구 코드").get_by_role("listitem").all_inner_texts() == codes
    keep_recovery_codes(page)
    expect(heading(page, "커널 버전")).to_be_visible()
    page.go_forward()
    expect(heading(page, "호스트 (0)")).to_be_visible()


def test_leaving_a_step_twice_does_not_reach_the_next_login(relaxed, make_page):
    relaxed.invite("impatient")
    page = make_page(token=None)
    page.goto(relaxed.base + "/")
    log_in(page, "impatient", TEMPORARY)
    held = []
    page.route("**/v1/auth/logout", held.append)
    leave = page.get_by_role("button", name="로그아웃")
    leave.dblclick()
    wait_until(page, lambda: held)
    page.wait_for_timeout(200)
    assert len(held) == 1
    expect(leave).to_be_disabled()
    held.pop().continue_()
    expect(page.get_by_label("ID", exact=True)).to_be_focused()


def test_the_code_question_stays_until_the_id_changes(relaxed, make_page):
    page = make_page(token=None)
    page.goto(relaxed.base + "/")
    answers = [{"status": 401, "json": {"detail": "인증 앱에 보이는 6자리 코드나 복구 코드를 입력하세요.", "code": "mfa_required"}},
               {"status": 503, "json": {"detail": "지금은 확인할 수 없습니다. 잠시 뒤 다시 시도하세요."}}]
    page.route("**/v1/auth/login", lambda route: route.fulfill(**answers.pop(0)))
    fill_and_send(page, "somebody", PASSWORD)
    username, code = page.get_by_label("ID", exact=True), page.get_by_label("인증 코드")
    code.fill("123456")
    page.keyboard.press("Enter")
    expect(problem(page)).to_have_text("지금은 확인할 수 없습니다. 잠시 뒤 다시 시도하세요.")
    expect(code).to_have_value("123456")
    username.press("End")
    username.press_sequentially("-else")
    expect(username).to_have_value("somebody-else")
    expect(code).to_have_count(0)


def test_a_late_refusal_does_not_interrupt_the_step(relaxed, make_page):
    """떠난 화면의 요청도 거절된다. 그 답이 늦게 와도 입력하던 칸에서 초점을 빼앗지 않는다."""
    refused = {"status": 403, "json": {"detail": "이 서버에서는 다중 인증을 켜야 합니다. 인증 앱을 등록한 뒤 계속하세요.", "code": "mfa_setup_required"}}
    page = make_page(token=sign_in(relaxed.base, "slow-refusal", "read"))
    open_route(page, relaxed.base, "#/hosts")
    held = []
    page.route("**/v1/k8s/clusters", held.append)
    page.route("**/v1/network/*", lambda route: route.fulfill(**refused))
    page.get_by_role("link", name="컨테이너", exact=True).click()
    page.get_by_role("link", name="네트워크", exact=True).click()
    password = page.get_by_label("현재 비밀번호")
    password.fill("half typed")
    held.pop().fulfill(**refused)
    page.wait_for_timeout(200)
    expect(password).to_be_focused()
    expect(password).to_have_value("half typed")


def test_a_server_that_starts_requiring_mfa_shows_only_that_step_to_people_already_in(relaxed, make_page):
    token = sign_in(relaxed.base, "already-in", "read")
    page = make_page(token=token)
    open_route(page, relaxed.base, "#/hosts")
    with relaxed.restarted(require_mfa="all") as base:
        page.route(f"{relaxed.base}/v1/**", lambda route: route.continue_(url=route.request.url.replace(relaxed.base, base)))
        page.get_by_role("link", name="커널", exact=True).click()
        expect(heading(page, "다중 인증 켜기")).to_be_visible()
        expect(menu(page)).to_be_hidden()
        turn_on_mfa(page)
        keep_recovery_codes(page)
        expect(heading(page, "커널 버전")).to_be_visible()
        expect(menu(page)).to_be_visible()


def test_what_was_being_typed_survives_a_step_that_interrupts_it(relaxed, make_page):
    """편집하는 사이 관리자가 다중 인증을 초기화했거나 서버가 필수로 바뀐 경우."""
    page = make_page(token=sign_in(relaxed.base, "interrupted", "admin"))
    page.goto(relaxed.base + "/#/assets/new")
    page.get_by_label("자산번호 *").fill("P-2024")
    pick(page, "구분 *", "물리")
    page.route("**/v1/assets", lambda route: route.fulfill(status=403, json={
        "detail": "이 서버에서는 다중 인증을 켜야 합니다. 인증 앱을 등록한 뒤 계속하세요.", "code": "mfa_setup_required"}))
    page.get_by_role("button", name="저장", exact=True).click()
    expect(heading(page, "다중 인증 켜기")).to_be_visible()
    expect(page.get_by_text("입력하던 자산 정보는 남아 있습니다.")).to_be_visible()
    turn_on_mfa(page)
    keep_recovery_codes(page)
    expect(page.get_by_label("자산번호 *")).to_have_value("P-2024")


def test_a_step_this_screen_does_not_know_is_not_shown_as_signed_in(relaxed, make_page):
    page = make_page(token=sign_in(relaxed.base, "from-the-future", "read"))
    page.route("**/v1/auth/me", lambda route: route.fulfill(json={**route.fetch().json(), "pending": "constructor"}))
    page.goto(relaxed.base + "/#/kernels")
    expect(heading(page, "로그인 마치기")).to_be_visible()
    expect(menu(page)).to_be_hidden()
    page.get_by_role("button", name="로그아웃").click()
    expect(page.get_by_label("ID", exact=True)).to_be_visible()


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_every_sign_in_step_is_usable_on_a_phone(strict, make_page, scheme):
    username = "z9._-" * 12 + scheme[:4]                                 # 받을 수 있는 가장 긴 ID
    strict.invite(username)
    page = make_page(token=None, width=390, scheme=scheme)
    page.goto(strict.base + "/")
    log_in(page, username, WRONG)
    expect(problem(page)).to_be_visible()
    assert_usable(page, refused=True)
    log_in(page, username, TEMPORARY)
    change_password(page, new="password-123456")
    expect(problem(page)).to_be_visible()
    assert_usable(page, refused=True)
    change_password(page)
    expect(heading(page, "다중 인증 켜기")).to_be_visible()
    assert_usable(page, refused=True)
    register_app(page)
    assert_usable(page, refused=True)
    assert username in read_qr(page.get_by_role("img", name="인증 앱으로 찍을 QR 코드"))
    page.reload()
    turn_on_mfa(page)
    assert_usable(page, refused=True)
    keep_recovery_codes(page)
    page.locator("#logout").click()
    log_in(page, username, PASSWORD)
    expect(page.get_by_label("인증 코드")).to_be_visible()
    assert_usable(page, refused=True)


# --- 거절과 끊김 ---

def test_a_blocked_login_says_when_to_try_again(relaxed, make_page):
    sign_in(relaxed.base, "mistaken", "read")
    page = make_page(token=None)
    page.goto(relaxed.base + "/")
    log_in(page, "mistaken", WRONG)
    expect(problem(page)).to_have_text("ID 또는 비밀번호가 올바르지 않습니다.")
    expect(page.get_by_label("비밀번호", exact=True)).to_have_value("")
    expect(page.get_by_label("비밀번호", exact=True)).to_be_focused()
    for _ in range(4):
        with pytest.raises(HTTPError, match="401"):
            call(relaxed.base, "/v1/auth/login", method="POST", body={"username": "mistaken", "password": WRONG})
    with page.expect_response("**/v1/auth/login") as refused:
        log_in(page, "mistaken", PASSWORD)
    wait = int(refused.value.headers["retry-after"])
    clock = {(datetime.now() + timedelta(seconds=wait - late)).strftime("%H:%M") for late in (0, 5)}
    expect(problem(page)).to_have_text(re.compile(
        rf"^본인 확인에 여러 번 실패했습니다\. 1[45]분 뒤 다시 시도하세요\. \(({'|'.join(clock)})부터\)$"))
    expect(page.get_by_label("비밀번호", exact=True)).to_have_value(PASSWORD)


@pytest.mark.parametrize("answer, message", [
    (lambda route: route.abort(), "서버에 연결할 수 없습니다(잠시 후 다시 시도)."),
    (lambda route: route.fulfill(status=502, content_type="text/html", body="<h1>Bad Gateway</h1>"), "서버에 연결할 수 없습니다(잠시 후 다시 시도)."),
    (lambda route: route.fulfill(status=503, headers={"Retry-After": "5"}, json={"detail": "비밀번호를 확인할 요청이 몰려 있습니다. 잠시 뒤 다시 시도하세요."}),
     "비밀번호를 확인할 요청이 몰려 있습니다. 잠시 뒤 다시 시도하세요."),
    (lambda route: route.fulfill(status=500, json={"code": "unexpected", "error_id": "0f9e8d7c6b5a",
                                                   "detail": "서버에서 예상하지 못한 오류가 났습니다. 다시 해도 같으면 관리자에게 오류 번호 0f9e8d7c6b5a 를 알려 주세요."}),
     "서버에서 예상하지 못한 오류가 났습니다. 다시 해도 같으면 관리자에게 오류 번호 0f9e8d7c6b5a 를 알려 주세요."),
], ids=["unreachable", "proxy", "busy", "unexpected"])
def test_a_login_the_server_could_not_judge_keeps_what_was_typed(relaxed, make_page, answer, message):
    page = make_page(token=None)
    page.goto(relaxed.base + "/")
    page.route("**/v1/auth/login", answer)
    fill_and_send(page, "somebody", PASSWORD)
    expect(problem(page)).to_have_text(message)
    expect(page.get_by_label("ID", exact=True)).to_have_value("somebody")
    expect(page.get_by_label("비밀번호", exact=True)).to_have_value(PASSWORD)
    expect(page.get_by_role("button", name="로그인", exact=True)).to_be_focused()     # Enter 만 누르면 다시 시도한다

    page.route("**/v1/whoami", answer)
    page.locator("details.token-login > summary").click()
    page.get_by_label("토큰").fill("some-token")
    page.get_by_role("button", name="토큰으로 접속").click()
    expect(problem(page).first).to_have_text(message)
    expect(page.get_by_label("토큰")).to_have_value("some-token")


def test_a_slow_login_shows_that_it_is_being_checked(relaxed, make_page):
    page = make_page(token=None)
    page.goto(relaxed.base + "/")
    held = []
    page.route("**/v1/auth/login", held.append)
    fill_and_send(page, "patient", PASSWORD)
    waiting = page.get_by_role("button", name="확인하는 중…")
    expect(waiting).to_be_disabled()
    wait_until(page, lambda: held)
    held.pop().fulfill(status=401, json={"detail": "ID 또는 비밀번호가 올바르지 않습니다."})
    expect(page.get_by_role("button", name="로그인", exact=True)).to_be_enabled()


def test_an_answer_to_an_ended_login_does_not_end_the_next_one(relaxed, make_page):
    sign_in(relaxed.base, "successor", "read")
    page = make_page(token=sign_in(relaxed.base, "predecessor", "read"))
    held = []
    page.route("**/v1/kernels*", held.append)
    page.goto(relaxed.base + "/#/kernels")
    expect(page.locator("#role")).to_be_visible()
    wait_until(page, lambda: held)
    page.locator("#logout").click()
    log_in(page, "successor", PASSWORD)
    expect(page.locator("#role")).to_be_visible()
    held[0].fulfill(status=401, json={"detail": "invalid token"})
    page.wait_for_timeout(200)
    expect(menu(page)).to_be_visible()
    assert page.evaluate(TOKEN_IN_TAB)


def test_an_unexpected_error_shows_its_number_on_every_kind_of_screen(site, make_page):
    broken = {"code": "unexpected", "error_id": "0f9e8d7c6b5a",
              "detail": "서버에서 예상하지 못한 오류가 났습니다. 다시 해도 같으면 관리자에게 오류 번호 0f9e8d7c6b5a 를 알려 주세요."}
    page = make_page()
    page.route("**/v1/kernels*", lambda route: route.fulfill(status=500, json=broken))
    page.goto(site.base + "/#/kernels")
    expect(problem(page)).to_contain_text("오류 번호 0f9e8d7c6b5a")
    open_route(page, site.base, "#/users")
    page.route("**/v1/users", lambda route: route.fulfill(status=500, json=broken) if route.request.method == "POST" else route.continue_())
    page.get_by_role("button", name="사용자 추가").click()
    page.get_by_label("새 사용자 ID").fill("unlucky")
    page.get_by_label("임시 비밀번호").fill(TEMPORARY)
    page.get_by_role("button", name="사용자 생성").click()
    dialog = page.get_by_role("dialog")
    expect(dialog.get_by_role("alert")).to_contain_text("오류 번호 0f9e8d7c6b5a")
    expect(dialog.get_by_label("임시 비밀번호")).to_have_value(TEMPORARY)   # 다시 누르기만 하면 된다


@pytest.mark.parametrize("status, message", [
    (403, "토큰으로는 할 수 없는 작업입니다. ID·비밀번호로 로그인한 뒤 다시 시도하세요."),
    (503, "DB 가 요청을 처리하지 못했습니다. 잠시 뒤 다시 시도하세요."),
    (502, "서버에 연결할 수 없습니다(잠시 후 다시 시도)."),
])
def test_a_refused_screen_says_what_to_do_and_offers_a_retry(site, make_page, status, message):
    page = make_page()
    body = {"json": {"detail": message, "code": "personal_login_required"}} if status != 502 else {"body": "<html>", "content_type": "text/html"}
    page.route("**/v1/software-catalog*", lambda route: route.fulfill(status=status, **body))
    page.goto(site.base + "/#/software")
    expect(problem(page)).to_have_text(f"불러오지 못했습니다: {message}")
    page.unroute("**/v1/software-catalog*")
    page.get_by_role("button", name="다시 시도").click()
    settle(page)
    expect(page.locator("#app table")).to_be_visible()


def test_nothing_secret_is_left_in_the_tab(strict, make_page):
    strict.invite("private")
    page = make_page(token=None)
    page.goto(strict.base + "/")
    log_in(page, "private", TEMPORARY)
    change_password(page)
    secret, codes = turn_on_mfa(page)
    kept = json.dumps(page.evaluate("() => [{...sessionStorage}, {...localStorage}, location.href, history.state]"))
    for value in (TEMPORARY, PASSWORD, secret, secret.replace(" ", ""), *codes):
        assert value not in kept
