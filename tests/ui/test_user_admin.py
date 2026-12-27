"""사용자 관리: 임시 비밀번호 전달, 권한 변경과 서버 할당, 잠긴 계정, 로그인 끝내기와 다중 인증 초기화."""
from __future__ import annotations

import re
from datetime import datetime
from urllib.error import HTTPError

import pytest
from tests.server.access import PASSWORD, TEMPORARY
from tests.ui.account_site import heading, now, phone, running_accounts
from tests.ui.browser import (choose_grid_option, dialog_removed, expect, grid_trigger, hash_query, held_answer, intercept, log_in, open_route,
                              wait_until)
from tests.ui.checks import assert_usable
from tests.ui.site import ADM, ING, call, host_snapshot, sign_in

NET_DOWN = "서버에 연결할 수 없습니다(잠시 후 다시 시도)."
MERGED = "저장하지 않았습니다. 그사이 범위나 호스트 목록이 바뀌어, 지금 상태에 여기서 넣고 뺀 것을 합쳤습니다. 확인하고 다시 저장하세요."


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    with running_accounts(tmp_path_factory.mktemp("users")) as running:
        yield running


def user_of(base: str, username: str) -> dict:
    return next(user for user in call(base, "/v1/users") if user["username"] == username)


def attempt(base: str, username: str, password: str, code: str | None = None) -> dict:
    return call(base, "/v1/auth/login", method="POST", body={"username": username, "password": password, "code": code})


def lock(base: str, username: str) -> None:
    for _ in range(5):
        with pytest.raises(HTTPError, match="401"):
            attempt(base, username, "wrong battery staple horse")
    with pytest.raises(HTTPError, match="429"):
        attempt(base, username, PASSWORD)


def works(base: str, token: str) -> bool:
    try:
        return bool(call(base, "/v1/auth/me", token))
    except HTTPError as refused:
        assert refused.code == 401
        return False


def row_of(page, username: str):
    return page.locator("tbody tr").filter(has=page.get_by_text(username, exact=True))


def dialog(page):
    return page.get_by_role("dialog")


def handed_over(page) -> str:
    """창에 보인, 본인에게 전할 임시 비밀번호."""
    return dialog(page).locator("dt:text-is('임시 비밀번호') + dd").inner_text()


def edit(page, username: str) -> None:
    row_of(page, username).get_by_role("button", name="권한·계정 변경").click()


def visit_elsewhere(page) -> None:
    page.evaluate("() => { location.hash = '#/kernels'; }")
    expect(heading(page, "커널 버전")).to_be_visible()
    page.evaluate("() => { location.hash = '#/users'; }")
    expect(heading(page, "사용자 관리")).to_be_visible()


def enable_mfa(base: str, token: str) -> None:
    secret = call(base, "/v1/auth/mfa/setup", token, "POST", {"password": PASSWORD})["secret"]
    call(base, "/v1/auth/mfa/enable", token, "POST", {"code": phone(secret).code()})


# --- 임시 비밀번호 ---

@pytest.mark.parametrize("width, scheme", [(1360, "light"), (390, "dark")])
def test_a_new_user_starts_with_a_password_the_admin_can_hand_over(server, make_page, width, scheme):
    username = "n" * 58 + str(width)                                       # 가장 긴 ID 는 64자다
    page = make_page(width=width, scheme=scheme)
    open_route(page, server.base, "#/users")
    page.get_by_role("button", name="사용자 추가").click()
    offered = dialog(page).get_by_label("임시 비밀번호")
    first = offered.input_value()
    assert_usable(page)
    page.keyboard.press("Escape")
    page.get_by_role("button", name="사용자 추가").click()
    assert re.fullmatch(r"([a-z2-9]{4}-){3}[a-z2-9]{4}", offered.input_value()) and offered.input_value() != first
    dialog(page).get_by_label("새 사용자 ID").fill(username)
    password = offered.input_value()
    dialog(page).get_by_role("button", name="사용자 생성").click()

    expect(dialog(page)).to_contain_text("임시 비밀번호는 지금만 볼 수 있습니다.")
    expect(dialog(page)).to_contain_text("로그인하면 새 비밀번호부터 정하게 됩니다.")
    expect(dialog(page)).to_contain_text(username)
    assert handed_over(page) == password
    expect(dialog(page).get_by_role("button", name="ID와 임시 비밀번호 복사")).to_be_focused()
    assert_usable(page)
    dialog(page).get_by_role("button", name="닫기").click()
    dialog_removed(page)
    expect(row_of(page, username)).to_contain_text("임시 비밀번호")
    assert password not in page.content()
    assert_usable(page)
    assert page.problems == []

    theirs = make_page(token=None)
    theirs.goto(server.base + "/")
    log_in(theirs, username, password)
    expect(heading(theirs, "새 비밀번호 정하기")).to_be_visible()


def test_the_admin_may_choose_the_password(server, make_page):
    page = make_page()
    open_route(page, server.base, "#/users")
    page.get_by_role("button", name="사용자 추가").click()
    dialog(page).get_by_label("새 사용자 ID").fill("chosen-one")
    dialog(page).get_by_label("임시 비밀번호").fill("password-123456")
    dialog(page).get_by_role("button", name="사용자 생성").click()
    expect(dialog(page).get_by_role("alert")).to_contain_text("쉽게 맞힐 수 있는")
    expect(dialog(page).get_by_label("새 사용자 ID")).to_have_value("chosen-one")
    dialog(page).get_by_label("임시 비밀번호").fill(TEMPORARY)
    dialog(page).get_by_role("button", name="사용자 생성").click()
    expect(dialog(page)).to_contain_text("지금만 볼 수 있습니다.")
    assert handed_over(page) == TEMPORARY


def test_an_unfinished_new_user_survives_a_visit_elsewhere_without_the_password(server, make_page):
    page = make_page()
    open_route(page, server.base, "#/users")
    create = page.get_by_role("button", name="사용자 추가")
    create.click()
    dialog(page).get_by_label("새 사용자 ID").fill("draft-user")
    dialog(page).get_by_label("초기 권한").select_option("admin")
    dialog(page).get_by_label("임시 비밀번호").fill("private-password-1234")
    visit_elsewhere(page)
    create.click()
    expect(dialog(page).get_by_label("새 사용자 ID")).to_have_value("draft-user")
    expect(dialog(page).get_by_label("초기 권한")).to_have_value("admin")
    assert "private-password-1234" not in dialog(page).get_by_label("임시 비밀번호").input_value()
    assert "private-password-1234" not in str(page.evaluate("() => ({...sessionStorage, ...localStorage})"))
    page.keyboard.press("Escape")
    expect(dialog(page)).to_have_count(0)
    expect(create).to_be_focused()
    create.click()
    expect(dialog(page).get_by_label("새 사용자 ID")).to_have_value("")
    expect(dialog(page).get_by_label("초기 권한")).to_have_value("read")


def test_a_finished_change_is_not_offered_again(server, make_page):
    """임시 비밀번호를 보여 주는 창을 닫지 않고 다른 화면으로 간 경우."""
    page = make_page()
    open_route(page, server.base, "#/users")
    page.get_by_role("button", name="사용자 추가").click()
    dialog(page).get_by_label("새 사용자 ID").fill("left-open")
    dialog(page).get_by_role("button", name="사용자 생성").click()
    expect(dialog(page)).to_contain_text("지금만 볼 수 있습니다.")
    visit_elsewhere(page)
    page.get_by_role("button", name="사용자 추가").click()
    expect(dialog(page).get_by_label("새 사용자 ID")).to_have_value("")
    page.keyboard.press("Escape")

    edit(page, "left-open")
    dialog(page).get_by_label("사용자 권한").select_option("request")
    dialog(page).get_by_label("비밀번호 초기화").check()
    dialog(page).get_by_role("button", name="변경 적용").click()
    expect(dialog(page)).to_contain_text("지금만 볼 수 있습니다.")
    call(server.base, f"/v1/users/{user_of(server.base, 'left-open')['id']}", method="PATCH", body={"role": "read"})
    visit_elsewhere(page)
    edit(page, "left-open")
    expect(dialog(page).get_by_label("사용자 권한")).to_have_value("read")
    expect(dialog(page).get_by_role("button", name="변경 적용")).to_be_disabled()


def test_a_draft_does_not_undo_what_another_admin_changed_meanwhile(server, make_page):
    """초안에는 고친 칸만 남긴다. 고치지 않은 칸까지 남기면, 그 사이에 막은 계정을 권한만 바꾸려다 다시 연다."""
    user_id = server.invite("shut-out")
    page = make_page()
    open_route(page, server.base, "#/users")
    edit(page, "shut-out")
    dialog(page).get_by_label("사용자 권한").select_option("request")
    dialog(page).get_by_label("계정 활성").uncheck()
    dialog(page).get_by_label("계정 활성").check()                          # 마음을 바꿔 되돌린 칸은 고친 것이 아니다
    call(server.base, f"/v1/users/{user_id}", method="PATCH", body={"active": False})
    visit_elsewhere(page)
    edit(page, "shut-out")
    expect(dialog(page).get_by_label("사용자 권한")).to_have_value("request")
    expect(dialog(page).get_by_label("계정 활성")).not_to_be_checked()
    dialog(page).get_by_role("button", name="변경 적용").click()
    expect(dialog(page)).to_contain_text("아직 할당된 서버가 없습니다.")
    user = user_of(server.base, "shut-out")
    assert (user["role"], user["active"]) == ("request", False)


@pytest.mark.parametrize("refuse, words", [
    (lambda route: route.fulfill(status=409, json={"detail": "이미 사용 중인 ID입니다."}), "이미 사용 중인 ID입니다."),
    (lambda route: route.fulfill(status=403, json={"detail": "admin token required"}), "관리자 권한으로 로그인해야 합니다"),
    (lambda route: route.fulfill(status=403, json={"detail": "토큰으로는 할 수 없는 작업입니다. ID·비밀번호로 로그인한 뒤 다시 시도하세요.", "code": "personal_login_required"}),
     "토큰으로는 할 수 없는 작업입니다. ID·비밀번호로 로그인한 뒤 다시 시도하세요."),
    (lambda route: route.fulfill(status=503, json={"detail": "지금은 저장할 수 없습니다. 잠시 뒤 다시 시도하세요."}), "잠시 뒤 다시 시도하세요."),
    (lambda route: route.abort(), NET_DOWN),
], ids=["taken", "role", "personal", "unavailable", "unreachable"])
def test_a_refused_change_keeps_what_was_typed(server, make_page, request, refuse, words):
    username = f"again-{request.node.callspec.id}"
    page = make_page()
    open_route(page, server.base, "#/users")
    page.get_by_role("button", name="사용자 추가").click()
    dialog(page).get_by_label("새 사용자 ID").fill(username)
    password = dialog(page).get_by_label("임시 비밀번호").input_value()
    page.route("**/v1/users", lambda route: refuse(route) if route.request.method == "POST" else route.fallback())
    dialog(page).get_by_role("button", name="사용자 생성").click()
    expect(dialog(page).get_by_role("alert")).to_contain_text(words)
    expect(dialog(page).get_by_label("새 사용자 ID")).to_have_value(username)
    expect(dialog(page).get_by_label("임시 비밀번호")).to_have_value(password)
    page.unroute("**/v1/users")
    dialog(page).get_by_role("button", name="사용자 생성").click()
    expect(dialog(page)).to_contain_text("지금만 볼 수 있습니다.")
    assert handed_over(page) == password


def test_escape_works_from_the_moment_the_result_is_shown(server, make_page):
    """화면을 그린 뒤에야 글쇠의 처리를 바꾸면, 바쁜 컴퓨터에서는 그 사이에 누른 Escape 가 사라진다."""
    page = make_page()
    open_route(page, server.base, "#/users")
    page.get_by_role("button", name="사용자 추가").click()
    dialog(page).get_by_label("새 사용자 ID").fill("closed-at-once")
    page.evaluate("""() => new MutationObserver((_, watching) => {
      if (!document.querySelector("dialog.editor-dialog").textContent.includes("지금만 볼 수 있습니다")) return;
      watching.disconnect();
      document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
    }).observe(document.body, { subtree: true, childList: true })""")
    dialog(page).get_by_role("button", name="사용자 생성").click()
    expect(row_of(page, "closed-at-once")).to_be_visible()
    expect(dialog(page)).to_have_count(0)


def test_a_password_that_was_set_is_shown_before_the_list_is_read_again(server, make_page):
    page = make_page()
    open_route(page, server.base, "#/users")
    page.get_by_role("button", name="사용자 추가").click()
    dialog(page).get_by_label("새 사용자 ID").fill("no-refresh")
    held = []
    page.route("**/v1/users", lambda route: held.append(route) if route.request.method == "GET" else route.fallback())
    dialog(page).get_by_role("button", name="사용자 생성").click()
    expect(dialog(page)).to_contain_text("지금만 볼 수 있습니다.")
    assert attempt(server.base, "no-refresh", handed_over(page))["pending"] == "password_change_required"
    wait_until(page, lambda: held)
    held.pop().abort()
    dialog(page).get_by_role("button", name="닫기").click()
    expect(page.locator(".feedback")).to_contain_text("no-refresh 사용자를 생성했습니다. 목록은 새로 불러오지 못했습니다. 서버에 연결할 수 없습니다")


def test_a_lost_answer_is_settled_by_the_list_once_the_window_is_closed(server, make_page):
    """처리됐는데 답만 잃으면 창에는 실패로 보인다. 닫은 뒤의 목록까지 그대로면 만든 사용자가 없는 줄 알고, 막은 계정이 아직 되는 줄 안다."""
    lost = lambda route: (route.fetch(), route.abort()) if route.request.method != "GET" else route.fallback()
    failed = lambda: expect(dialog(page).get_by_role("alert")).to_have_text(NET_DOWN)
    page = make_page()
    open_route(page, server.base, "#/users")
    page.route(re.compile("/v1/users"), lost)
    page.get_by_role("button", name="사용자 추가").click()
    dialog(page).get_by_label("새 사용자 ID").fill("answer-lost")
    dialog(page).get_by_role("button", name="사용자 생성").click()
    failed()
    expect(row_of(page, "answer-lost")).to_have_count(0)
    dialog(page).get_by_role("button", name="취소").click()
    expect(row_of(page, "answer-lost")).to_contain_text("임시 비밀번호")
    edit(page, "answer-lost")
    dialog(page).get_by_label("계정 활성").uncheck()
    dialog(page).get_by_role("button", name="변경 적용").click()
    failed()
    page.keyboard.press("Escape")
    expect(row_of(page, "answer-lost")).to_contain_text("비활성")
    edit(page, "answer-lost")
    dialog(page).get_by_label("계정 활성").check()
    dialog(page).get_by_role("button", name="변경 적용").click()
    failed()
    intercept(page, "**/v1/users", lambda route: route.abort())     # 아직 끊겨 있다
    page.keyboard.press("Escape")
    expect(page.locator(".feedback")).to_have_text("목록은 새로 불러오지 못했습니다. " + NET_DOWN + "닫기")


@pytest.mark.parametrize("change", ["비활성", "잠금 해제", "다중 인증 초기화"])
def test_the_place_in_the_list_is_kept_when_the_pressed_button_is_gone(server, make_page, change):
    """거른 조건에서 벗어난 계정은 행째로, 끈 다중 인증은 단추만 사라진다. 초점이 문서의 처음으로 떨어지면 메뉴부터 다시 지나와야 한다."""
    name = {"비활성": "gone-active", "잠금 해제": "gone-locked", "다중 인증 초기화": "gone-device"}[change]
    token, state = sign_in(server.base, name, "read"), "active"
    page = make_page()
    if change == "잠금 해제":
        lock(server.base, name)
        state = "locked"
    elif change == "다중 인증 초기화":
        enable_mfa(server.base, token)
    open_route(page, server.base, f"#/users?q={name}&state={state}")
    if change == "다중 인증 초기화":
        reset = row_of(page, name).get_by_role("button", name="다중 인증 초기화")
        reset.click()
        dialog(page).get_by_role("button", name="다중 인증 초기화").click()
        expect(reset).to_have_count(0)
    else:
        edit(page, name)
        toggle = dialog(page).get_by_label("계정 활성" if change == "비활성" else "비밀번호 초기화")
        toggle.uncheck() if change == "비활성" else toggle.check()
        apply = dialog(page).get_by_role("button", name="변경 적용")
        if change == "비활성":                                                 # 창이 닫혀 초점이 그 단추로 돌아온 뒤에 목록이 온다
            with held_answer(page, "**/v1/users") as release:
                apply.click()
                dialog_removed(page)
            release()
        else:                                                                  # 임시 비밀번호를 옮겨 적는 동안 목록이 먼저 바뀌었다
            apply.click()
            expect(row_of(page, name)).to_have_count(0)
            dialog(page).get_by_role("button", name="닫기").click()
    dialog_removed(page)
    expect(row_of(page, name)).to_have_count(1 if change == "다중 인증 초기화" else 0)
    expect(page.get_by_role("region", name="표 데이터")).to_be_focused()


def test_reading_the_list_again_does_not_take_the_focus_from_the_search(server, make_page):
    sign_in(server.base, "typing-meanwhile", "read")
    page = make_page()
    open_route(page, server.base, "#/users")
    with held_answer(page, "**/v1/users") as release:
        edit(page, "typing-meanwhile")
        dialog(page).get_by_label("계정 활성").uncheck()
        dialog(page).get_by_role("button", name="변경 적용").click()
    dialog_removed(page)
    search = page.get_by_role("searchbox", name="사용자 검색")
    search.press_sequentially("typing")
    release()
    expect(row_of(page, "typing-meanwhile")).to_contain_text("비활성")
    expect(search).to_be_focused()
    expect(search).to_have_value("typing")


def test_a_late_list_does_not_bring_back_what_was_just_changed(server, make_page):
    """계정 둘을 이어서 막을 때 앞의 목록이 늦게 오면, 방금 막은 계정이 다시 활성으로 보였다."""
    for name in ("late-first", "late-second"):
        sign_in(server.base, name, "read")
    page = make_page()
    open_route(page, server.base, "#/users?q=late-")
    with held_answer(page, "**/v1/users") as release:
        for name in ("late-first", "late-second"):
            edit(page, name)
            dialog(page).get_by_label("계정 활성").uncheck()
            dialog(page).get_by_role("button", name="변경 적용").click()
            dialog_removed(page)
    states = page.locator("tbody .user-status")
    expect(states).to_have_text(["비활성", "비활성"])
    release()
    expect(states).to_have_text(["비활성", "비활성"])


# --- 잠긴 계정 ---

def test_a_locked_account_is_shown_with_the_way_to_open_it(server, make_page):
    sign_in(server.base, "forgetful", "read")
    lock(server.base, "forgetful")
    until = datetime.fromtimestamp(user_of(server.base, "forgetful")["locked_until"]).strftime("%H:%M")
    page = make_page(width=390)
    open_route(page, server.base, "#/users?state=locked")
    expect(page.locator("tbody tr")).to_have_count(1)
    expect(row_of(page, "forgetful")).to_contain_text(f"잠김 · {until}까지")
    expect(page.locator(".notice")).to_contain_text("비밀번호를 초기화하면 바로 풀립니다.")
    assert_usable(page)
    edit(page, "forgetful")
    expect(dialog(page)).to_contain_text(f"{until}까지 로그인하거나 비밀번호를 바꾸지 못할 수 있습니다. 비밀번호를 초기화하면 바로 풀립니다.")
    save = dialog(page).get_by_role("button", name="변경 적용")
    expect(save).to_be_disabled()
    dialog(page).get_by_label("비밀번호 초기화").check()
    assert_usable(page)
    save.click()
    expect(dialog(page)).to_contain_text("로그인 제한도 풀렸습니다.")
    password = handed_over(page)
    dialog(page).get_by_role("button", name="닫기").click()
    expect(page.locator("tbody tr")).to_have_count(0)
    expect(page.locator(".notice")).to_have_count(0)
    assert attempt(server.base, "forgetful", password)["pending"] == "password_change_required"


def test_a_locked_account_that_can_still_log_in_is_not_said_to_be_shut_out(server, make_page):
    """로그인한 사람이 현재 비밀번호를 여러 번 틀려도 잠김으로 보인다. 막힌 것은 비밀번호 변경이고 로그인은 된다."""
    signed_in = sign_in(server.base, "guesser", "read")
    for _ in range(5):
        with pytest.raises(HTTPError, match="400"):
            call(server.base, "/v1/auth/password", signed_in, "POST", {"current_password": "wrong battery staple horse", "new_password": "another battery staple horse"})
    assert user_of(server.base, "guesser")["locked_until"] and attempt(server.base, "guesser", PASSWORD)["access_token"]
    page = make_page()
    open_route(page, server.base, "#/users?q=guesser")
    expect(page.locator(".notice")).to_contain_text("로그인하거나 비밀번호를 바꾸지 못할 수 있습니다.")
    expect(page.locator(".notice")).not_to_contain_text("로그인할 수 없습니다")


def test_my_own_locked_account_does_not_offer_a_reset_that_is_not_there(server, make_page):
    admin = sign_in(server.base, "locked-admin", "admin")
    lock(server.base, "locked-admin")
    page = make_page(token=admin)
    open_route(page, server.base, "#/users?q=locked-admin")
    expect(row_of(page, "locked-admin")).to_contain_text("잠김")
    expect(page.locator(".notice")).to_contain_text("비밀번호나 인증 코드를 여러 번 틀려")
    expect(page.locator(".notice")).not_to_contain_text("초기화")
    edit(page, "locked-admin")
    expect(dialog(page)).to_contain_text("까지 로그인하거나 비밀번호를 바꾸지 못할 수 있습니다.")
    expect(dialog(page)).not_to_contain_text("초기화")


# --- 권한과 서버 할당 ---

def test_a_reader_becomes_a_requester_and_gets_a_host_scope(site, make_page):
    admin = sign_in(site.base, "scope-admin", "admin")
    reader = sign_in(site.base, "future-requester", "read")
    page = make_page(token=admin, width=390)
    open_route(page, site.base, "#/users?q=future-requester")
    edit(page, "future-requester")
    expect(dialog(page)).not_to_contain_text("할당한 서버도 비워집니다.")
    dialog(page).get_by_label("사용자 권한").select_option("request")
    dialog(page).get_by_role("button", name="변경 적용").click()
    expect(dialog(page)).to_contain_text("담당자는 할당된 서버만 볼 수 있습니다.")
    assert_usable(page)
    dialog(page).get_by_role("button", name="서버 할당").click()
    expect(dialog(page).get_by_role("heading", name="future-requester · 서버 할당")).to_be_visible()
    host = call(site.base, "/v1/hosts")[0]
    first, second = (dialog(page).locator(".scope-row").nth(position).bounding_box() for position in (0, 1))
    assert round(second["y"] - first["y"] - first["height"]) == 1          # 구분선 한 줄
    dialog(page).get_by_label("호스트 범위 검색").fill("없는 서버")
    page.keyboard.press("Escape")                                          # 검색칸의 글자만 지운다
    expect(dialog(page).get_by_label("호스트 범위 검색")).to_have_value("")
    dialog(page).get_by_label("호스트 범위 검색").fill(host["host_id"])
    dialog(page).get_by_role("checkbox").check()
    dialog(page).get_by_role("button", name="범위 저장").click()
    expect(page.locator(".feedback")).to_contain_text("서버 할당을 저장했습니다.")
    expect(row_of(page, "future-requester")).to_contain_text("담당자")
    assert not works(site.base, reader)
    theirs = attempt(site.base, "future-requester", PASSWORD)["access_token"]
    assert [row["host_id"] for row in call(site.base, "/v1/hosts", theirs)] == [host["host_id"]]

    edit(page, "future-requester")
    dialog(page).get_by_label("사용자 권한").select_option("read")
    expect(dialog(page)).to_contain_text("할당한 서버도 비워집니다.")
    dialog(page).get_by_role("button", name="변경 적용").click()
    expect(dialog(page)).to_have_count(0)
    expect(row_of(page, "future-requester")).to_contain_text("조회")
    assert page.problems == []


def open_scope(page, base: str, username: str):
    """서버 할당 창을 열고 저장 단추를 돌려준다."""
    open_route(page, base, f"#/users?q={username}")
    row_of(page, username).get_by_role("button", name="서버 할당").click()
    return dialog(page).get_by_role("button", name="범위 저장")


def scope_choice(page, host_id: str):
    return dialog(page).get_by_role("checkbox", name=re.compile(rf"\({re.escape(host_id)}\)$"))


def test_a_scope_window_left_open_does_not_undo_another_admins_change(site, make_page):
    """저장이 거절되면 여기서 넣고 뺀 것만 지금 범위에 합친다. 창을 다시 열게 하면 고르던 것을 모두 잃는다."""
    other = sign_in(site.base, "quicker-admin", "admin")
    sign_in(site.base, "shared-scope", "request")
    path = f"/v1/software-request-scopes/{user_of(site.base, 'shared-scope')['id']}"
    removed, kept, dropped, wanted = (host["host_id"] for host in call(site.base, "/v1/hosts")[:4])

    def quicker_admin_gives(*host_ids: str) -> None:
        call(site.base, path, other, "PUT", {"host_ids": list(host_ids)})

    quicker_admin_gives(removed, kept, dropped)
    page = make_page(token=sign_in(site.base, "slower-admin", "admin"))
    save = open_scope(page, site.base, "shared-scope")
    scope_choice(page, wanted).check()
    scope_choice(page, dropped).uncheck()
    quicker_admin_gives(kept, dropped)
    save.click()
    expect(dialog(page).get_by_role("alert")).to_have_text(MERGED)
    assert [scope_choice(page, host_id).is_checked() for host_id in (removed, kept, dropped, wanted)] == [False, True, False, True]
    assert call(site.base, path, other)["host_ids"] == sorted([kept, dropped])
    dialog(page).get_by_text("권한 변경 이력 보기").click()
    expect(dialog(page).locator("tbody tr")).to_have_count(2)               # 누가 바꿨는지 여기서 본다

    quicker_admin_gives(removed, kept, dropped)
    save.click()
    expect(scope_choice(page, removed)).to_be_checked()
    save.click()
    expect(page.locator(".feedback")).to_contain_text("서버 할당을 저장했습니다.")
    assert call(site.base, path, other)["host_ids"] == sorted([removed, kept, wanted])


def register(base: str, name: str) -> str:
    """수집을 한 번 보낸 서버의 host_id."""
    token = call(base, "/v1/enroll", ING, "POST", {"host_id": name, "hostname": name})["token"]
    call(base, "/v1/ingest", token, "POST", host_snapshot(name, name, now()).to_dict())
    return name


def test_a_scope_window_follows_hosts_that_came_and_went(server, make_page):
    """지워진 호스트가 하나라도 섞이면 서버는 범위를 받지 않는다. 창이 옛 목록을 쥐고 있으면 몇 번을 눌러도 저장되지 않는다."""
    admin = sign_in(server.base, "scope-keeper", "admin")
    sign_in(server.base, "moving-scope", "request")
    path = f"/v1/software-request-scopes/{user_of(server.base, 'moving-scope')['id']}"
    kept, gone, picked_but_gone, picked = (register(server.base, f"scope-{number}") for number in range(4))
    call(server.base, path, admin, "PUT", {"host_ids": [kept, gone]})
    page = make_page(token=admin)
    save = open_scope(page, server.base, "moving-scope")
    for host_id in (picked_but_gone, picked):
        scope_choice(page, host_id).check()
    for host_id in (gone, picked_but_gone):
        call(server.base, f"/v1/hosts/{host_id}?close_requests=true", method="DELETE")
    save.click()
    expect(dialog(page).get_by_role("alert")).to_have_text(MERGED)
    expect(dialog(page).get_by_role("checkbox")).to_have_count(2)

    newer = register(server.base, "scope-newer")
    call(server.base, path, admin, "PUT", {"host_ids": [kept, newer]})
    save.click()
    expect(scope_choice(page, newer)).to_be_checked()
    save.click()
    expect(page.locator(".feedback")).to_contain_text("서버 할당을 저장했습니다.")
    assert call(server.base, path, admin)["host_ids"] == sorted([kept, picked, newer])


def test_a_scope_whose_answer_was_lost_is_not_called_someone_elses_change(site, make_page):
    manager = sign_in(site.base, "unlucky-admin", "admin")
    sign_in(site.base, "lost-scope", "request")
    path = f"/v1/software-request-scopes/{user_of(site.base, 'lost-scope')['id']}"
    host_id = call(site.base, "/v1/hosts")[0]["host_id"]
    page = make_page(token=manager)
    save = open_scope(page, site.base, "lost-scope")
    scope_choice(page, host_id).check()
    page.route("**" + path, lambda route: (route.fetch(), route.abort()), times=1)
    save.click()
    expect(dialog(page).get_by_role("alert")).to_have_text(NET_DOWN)
    save.click()
    expect(page.locator(".feedback")).to_contain_text("서버 할당을 저장했습니다.")
    assert call(site.base, path, manager)["host_ids"] == [host_id]
    assert len(call(site.base, path + "/history", manager)) == 1


def test_a_host_taken_out_after_the_answer_was_lost_does_not_come_back(site, make_page):
    """넣고 저장한 답만 잃은 뒤 마음을 바꿔 빼면 서버에는 그 호스트가 들어 있다. 다른 관리자가 넣은 것으로 보고 합치면 뺀 호스트가 다시 골라진다."""
    manager = sign_in(site.base, "undoing-admin", "admin")
    sign_in(site.base, "undone-scope", "request")
    path = f"/v1/software-request-scopes/{user_of(site.base, 'undone-scope')['id']}"
    undone, wanted = (host["host_id"] for host in call(site.base, "/v1/hosts")[:2])
    page = make_page(token=manager)
    save = open_scope(page, site.base, "undone-scope")
    scope_choice(page, undone).check()
    page.route("**" + path, lambda route: (route.fetch(), route.abort()), times=1)
    save.click()
    expect(dialog(page).get_by_role("alert")).to_have_text(NET_DOWN)
    scope_choice(page, undone).uncheck()
    scope_choice(page, wanted).check()
    save.click()
    expect(dialog(page).get_by_role("alert")).to_have_text(MERGED)
    assert [scope_choice(page, host_id).is_checked() for host_id in (undone, wanted)] == [False, True]
    save.click()
    expect(page.locator(".feedback")).to_contain_text("서버 할당을 저장했습니다.")
    assert call(site.base, path, manager)["host_ids"] == [wanted]


def test_picks_changed_after_a_lost_answer_survive_another_admins_change(site, make_page):
    """닿았지만 답을 잃은 저장 위에 다른 관리자의 변경이 얹혀도, 그 뒤에 여기서 뺀 것은 빠지고 다시 고른 것은 남는다."""
    other = sign_in(site.base, "stacking-admin", "admin")
    sign_in(site.base, "stacked-scope", "request")
    path = f"/v1/software-request-scopes/{user_of(site.base, 'stacked-scope')['id']}"
    put_back, taken_out, theirs = (host["host_id"] for host in call(site.base, "/v1/hosts")[:3])
    call(site.base, path, other, "PUT", {"host_ids": [put_back]})
    page = make_page(token=sign_in(site.base, "wavering-admin", "admin"))
    save = open_scope(page, site.base, "stacked-scope")
    scope_choice(page, put_back).uncheck()
    scope_choice(page, taken_out).check()
    page.route("**" + path, lambda route: (route.fetch(), route.abort()), times=1)
    save.click()
    expect(dialog(page).get_by_role("alert")).to_have_text(NET_DOWN)
    call(site.base, path, other, "PUT", {"host_ids": [taken_out, theirs]})
    scope_choice(page, put_back).check()
    scope_choice(page, taken_out).uncheck()
    save.click()
    expect(dialog(page).get_by_role("alert")).to_have_text(MERGED)
    assert [scope_choice(page, host_id).is_checked() for host_id in (put_back, taken_out, theirs)] == [True, False, True]


def test_a_scope_that_never_arrived_keeps_what_was_picked(site, make_page):
    """보낸 것이 닿지 않았으면, 지금 범위가 보낸 것의 일부와 같아도 다른 관리자가 정한 것이다."""
    other = sign_in(site.base, "partial-admin", "admin")
    sign_in(site.base, "never-arrived", "request")
    path = f"/v1/software-request-scopes/{user_of(site.base, 'never-arrived')['id']}"
    given, wanted, taken_back = (host["host_id"] for host in call(site.base, "/v1/hosts")[:3])
    page = make_page(token=sign_in(site.base, "cut-off-admin", "admin"))
    save = open_scope(page, site.base, "never-arrived")
    for host_id in (given, wanted):
        scope_choice(page, host_id).check()
    page.route("**" + path, lambda route: route.abort(), times=1)
    save.click()
    expect(dialog(page).get_by_role("alert")).to_have_text(NET_DOWN)
    call(site.base, path, other, "PUT", {"host_ids": [given, taken_back]})
    save.click()
    expect(dialog(page).get_by_role("alert")).to_have_text(MERGED)
    picked = lambda: [scope_choice(page, host_id).is_checked() for host_id in (given, wanted, taken_back)]
    assert picked() == [True, True, True]

    call(site.base, path, other, "PUT", {"host_ids": [given, wanted]})      # 여기서 처음 보낸 것과 같아졌지만 다른 관리자가 정했다
    save.click()
    expect(scope_choice(page, taken_back)).not_to_be_checked()
    assert picked() == [True, True, False]


def test_a_shared_admin_token_is_told_who_can_set_the_scope(server, make_page):
    page = make_page()
    open_route(page, server.base, "#/users")
    page.get_by_role("button", name="사용자 추가").click()
    dialog(page).get_by_label("새 사용자 ID").fill("scopeless")
    dialog(page).get_by_label("초기 권한").select_option("request")
    dialog(page).get_by_role("button", name="사용자 생성").click()
    expect(dialog(page)).to_contain_text("개인 관리자 계정으로 로그인하면 서버를 할당할 수 있습니다.")
    expect(dialog(page).get_by_role("button", name="서버 할당")).to_have_count(0)
    assert handed_over(page)
    dialog(page).get_by_role("button", name="닫기").click()
    expect(row_of(page, "scopeless")).to_contain_text("담당자")
    expect(row_of(page, "scopeless").get_by_role("button", name="서버 할당")).to_have_count(0)


def test_a_scope_lists_the_chosen_hosts_first_and_stops_at_what_the_server_takes(server, make_page):
    server.invite("many-hosts", "request")
    hosts = [{"host_id": f"node-{number:04d}", "hostname": f"node-{number:04d}.example.com", "asset_no": None, "ips": ["10.0.0.1"]} for number in range(1_002)]
    hosts[2]["ips"] = []                                                   # 네트워크 정보를 보내지 않는 서버
    page = make_page(token=sign_in(server.base, "scope-setter", "admin"))
    page.route("**/v1/hosts", lambda route: route.fulfill(json=hosts))
    many = [host["host_id"] for host in hosts[1:]]
    page.route("**/v1/software-request-scopes/*", lambda route: route.fulfill(json={"host_ids": many}))
    page.route("**/v1/software-request-scopes/*/history", lambda route: route.fulfill(json=[
        {"occurred_at": "2026-12-24T00:00:00Z", "actor_name": "scope-setter", "old_host_ids": [], "new_host_ids": many}]))
    save, found = open_scope(page, server.base, "many-hosts"), dialog(page).get_by_role("checkbox")
    expect(dialog(page)).to_contain_text("선택 1,001대 · 1,000대까지 지정할 수 있습니다")
    expect(dialog(page)).to_contain_text("1,002대 중 200대 표시")
    expect(save).to_be_disabled()
    expect(found.first).to_have_attribute("aria-label", "node-0001.example.com (node-0001)")
    expect(dialog(page).locator(".scope-row .muted").nth(0)).to_have_text("미등록 자산 · node-0001 · 10.0.0.1")
    expect(dialog(page).locator(".scope-row .muted").nth(1)).to_have_text("미등록 자산 · node-0002")
    found.first.uncheck()
    expect(save).to_be_enabled()
    dialog(page).get_by_text("권한 변경 이력 보기").click()
    expect(dialog(page).locator("tbody tr")).to_contain_text("scope-setter0대1,001대")


def test_a_search_for_a_host_name_does_not_bring_hosts_whose_number_happens_to_hold_it(server, make_page):
    server.invite("db-requester", "request")
    hosts = [{"host_id": host_id, "hostname": f"{name}.example.com", "asset_no": None, "ips": [address]} for name, host_id, address in (
        ("web1", "250244E3BFCF2786DB1E5E69340A1E85", "10.0.0.1"), ("db1", "9c0f44e3bfcf2786e5e69340a1e8250e", "10.0.0.2"))]
    page = make_page(token=sign_in(server.base, "host-finder", "admin"))
    page.route("**/v1/hosts", lambda route: route.fulfill(json=hosts))
    open_scope(page, server.base, "db-requester")
    for term, name in (("DB1", "db1"), ("250244E3", "web1"), ("0.0.2", "db1")):
        dialog(page).get_by_label("호스트 범위 검색").fill(term)
        expect(dialog(page).get_by_role("checkbox")).to_have_count(1)
        expect(dialog(page).get_by_role("checkbox")).to_have_accessible_name(re.compile(rf"^{name}\.example\.com"))


def test_a_window_that_opens_late_does_not_cover_the_next_screen(server, make_page):
    server.invite("slow-scope", "request")
    page = make_page(token=sign_in(server.base, "impatient", "admin"))
    held = []
    page.route("**/v1/software-request-scopes/*", held.append)
    open_route(page, server.base, "#/users?q=slow-scope")
    with page.expect_request("**/v1/software-request-scopes/*/history"):
        row_of(page, "slow-scope").get_by_role("button", name="서버 할당").click()
    page.evaluate("() => { location.hash = '#/kernels'; }")
    expect(heading(page, "커널 버전")).to_be_visible()
    with page.expect_response("**/v1/software-request-scopes/*"):
        held.pop().continue_()
    page.wait_for_timeout(200)
    expect(dialog(page)).to_have_count(0)


def test_a_late_answer_opens_nothing_over_the_window_in_use(server, make_page):
    """창 두 개를 이어 누르면, 나중 창이 앞 사람에게서 고른 호스트를 담은 채 열려 그대로 저장됐다."""
    admin = sign_in(server.base, "hurried", "admin")
    hosts = [{"host_id": "only-theirs", "hostname": "only-theirs.example.com", "asset_no": None, "ips": []}]
    for username in ("scoped-one", "scoped-two"):
        server.invite(username, "request")
    chosen = {f"/v1/software-request-scopes/{user_of(server.base, 'scoped-one')['id']}": ["only-theirs"]}
    page = make_page(token=admin)
    page.route("**/v1/hosts", lambda route: route.fulfill(json=hosts))
    held = []
    page.route("**/v1/software-request-scopes/*", held.append)
    open_route(page, server.base, "#/users?q=scoped-")

    def answer() -> None:
        route = held.pop(0)
        with page.expect_response(route.request.url):
            route.fulfill(json={"host_ids": chosen.get(route.request.url.removeprefix(server.base), [])})
        page.wait_for_timeout(200)

    for username in ("scoped-one", "scoped-two"):
        with page.expect_request("**/v1/software-request-scopes/*/history"):
            row_of(page, username).get_by_role("button", name="서버 할당").click()
    answer()
    answer()
    expect(dialog(page).get_by_role("heading").first).to_have_text("scoped-one · 서버 할당")
    expect(dialog(page).get_by_role("checkbox")).to_be_checked()
    page.keyboard.press("Escape")

    with page.expect_request("**/v1/software-request-scopes/*/history"):
        row_of(page, "scoped-two").get_by_role("button", name="서버 할당").click()
    page.get_by_role("button", name="사용자 추가").click()
    dialog(page).get_by_label("새 사용자 ID").fill("typing")
    answer()
    expect(dialog(page).get_by_label("새 사용자 ID")).to_have_value("typing")


def test_a_scope_that_cannot_be_read_is_explained_in_the_window(server, make_page):
    page = make_page(token=sign_in(server.base, "next-step", "admin"))
    open_route(page, server.base, "#/users")
    page.get_by_role("button", name="사용자 추가").click()
    dialog(page).get_by_label("새 사용자 ID").fill("fresh-asker")
    dialog(page).get_by_label("초기 권한").select_option("request")
    dialog(page).get_by_role("button", name="사용자 생성").click()
    password = handed_over(page)
    onward = dialog(page).get_by_role("button", name="서버 할당")
    page.route("**/v1/software-request-scopes/*", lambda route: route.abort())
    onward.click()
    expect(dialog(page).get_by_role("alert")).to_have_text(NET_DOWN)
    assert handed_over(page) == password
    held = []
    page.unroute("**/v1/software-request-scopes/*")
    page.route("**/v1/software-request-scopes/*", held.append)
    with page.expect_request("**/v1/software-request-scopes/*/history"):
        onward.click()
    expect(onward).to_be_disabled()
    dialog(page).get_by_role("button", name="닫기").click()
    dialog_removed(page)
    with page.expect_response("**/v1/software-request-scopes/*"):
        held.pop().continue_()
    page.wait_for_timeout(200)
    expect(dialog(page)).to_have_count(0)


def test_cancelling_changes_nothing_and_the_search_stays(server, make_page):
    sign_in(server.base, "stay-active", "read")
    page = make_page()
    open_route(page, server.base, "#/users")
    page.get_by_label("사용자 검색").fill("STAY-active")
    save = dialog(page).get_by_role("button", name="변경 적용")
    edit(page, "stay-active")
    expect(save).to_be_disabled()
    dialog(page).get_by_label("계정 활성").uncheck()
    expect(save).to_be_enabled()
    dialog(page).get_by_role("button", name="취소").click()
    expect(dialog(page)).to_have_count(0)
    assert user_of(server.base, "stay-active")["active"]
    edit(page, "stay-active")
    dialog(page).get_by_label("계정 활성").uncheck()
    save.click()
    expect(dialog(page)).to_have_count(0)
    expect(row_of(page, "stay-active")).to_contain_text("비활성")
    expect(row_of(page, "stay-active").get_by_role("button", name="로그인 끝내기")).to_have_count(0)
    expect(page.locator(".feedback")).to_contain_text("stay-active 계정을 변경했습니다.")
    expect(page.get_by_label("사용자 검색")).to_have_value("STAY-active")
    choose_grid_option(page, "계정 상태", "비활성")
    assert hash_query(page) == {"q": ["STAY-active"], "state": ["inactive"]}
    page.reload()
    expect(grid_trigger(page, "계정 상태", "비활성")).to_be_visible()
    expect(page.locator("tbody tr")).to_have_count(1)
    open_route(page, server.base, "#/users?q=stay-active&state=constructor")
    expect(grid_trigger(page, "계정 상태", "전체")).to_be_visible()
    expect(page.locator("tbody tr")).to_have_count(1)


# --- 본인 ---

def test_my_own_row_leads_to_my_account(server, make_page):
    token = sign_in(server.base, "self-admin", "admin")
    enable_mfa(server.base, token)
    page = make_page(token=token)
    open_route(page, server.base, "#/users?q=self-admin")
    mine = row_of(page, "self-admin")
    expect(mine.get_by_role("button")).to_have_text(["권한·계정 변경"])
    edit(page, "self-admin")
    expect(dialog(page)).to_contain_text("본인 계정입니다.")
    expect(dialog(page).get_by_label("비밀번호 초기화")).to_have_count(0)
    dialog(page).get_by_role("link", name="내 계정").click()
    expect(heading(page, "내 계정")).to_be_visible()
    expect(dialog(page)).to_have_count(0)


# --- 로그인 끝내기와 다중 인증 초기화 ---

def test_an_admin_can_end_logins_and_reset_a_lost_device(server, make_page):
    token = sign_in(server.base, "lost-phone", "read")
    enable_mfa(server.base, token)
    page = make_page(width=390)
    open_route(page, server.base, "#/users?q=lost-phone")
    row = row_of(page, "lost-phone")
    row.get_by_role("button", name="로그인 끝내기").click()
    expect(dialog(page)).to_contain_text("API 토큰은 그대로입니다.")
    assert_usable(page)
    assert works(server.base, token)
    dialog(page).get_by_role("button", name="로그인 끝내기").click()
    expect(page.locator(".feedback")).to_contain_text("lost-phone 사용자의 로그인 1개를 끝냈습니다.")
    assert not works(server.base, token)

    expect(row).to_contain_text("켜짐")
    row.get_by_role("button", name="다중 인증 초기화").click()
    expect(dialog(page)).to_contain_text("본인이 요청한 것이 맞는지 먼저 확인하세요.")
    assert_usable(page)
    dialog(page).get_by_role("button", name="다중 인증 초기화").click()
    expect(row).to_contain_text("꺼짐")
    expect(row.get_by_role("button", name="다중 인증 초기화")).to_have_count(0)
    assert attempt(server.base, "lost-phone", PASSWORD)["pending"] is None
    assert page.problems == []


def test_an_api_token_sees_why_account_changes_are_off(server, make_page):
    owner = sign_in(server.base, "token-admin", "admin")
    call(server.base, "/v1/users", method="POST", body={"username": "someone-else", "password": TEMPORARY, "role": "read"})
    issued = call(server.base, "/v1/tokens", owner, "POST", {
        "name": "ops", "role": "admin", "user_id": call(server.base, "/v1/auth/me", owner)["user_id"], "expires_hours": 1})
    page = make_page(token=issued["access_token"])
    open_route(page, server.base, "#/users?q=someone-else")
    reason = "API 토큰으로는 할 수 없습니다. ID·비밀번호로 로그인하세요."
    for button in (page.get_by_role("button", name="사용자 추가"), row_of(page, "someone-else").get_by_role("button", name="권한·계정 변경")):
        expect(button).to_be_disabled()
        expect(button).to_have_attribute("title", reason)
    expect(page.locator("#app")).to_contain_text(reason)
    row_of(page, "someone-else").get_by_role("button", name="로그인 끝내기").click()
    dialog(page).get_by_role("button", name="로그인 끝내기").click()
    expect(page.locator(".feedback")).to_contain_text("로그인한 곳이 없었습니다.")
    assert page.problems == []


@pytest.mark.parametrize("role, words", [("read", "관리자 권한으로 로그인해야 합니다"), ("request", "내 현황")])
def test_others_are_told_that_it_is_for_admins(server, make_page, role, words):
    page = make_page(token=sign_in(server.base, f"curious-{role}", role))
    page.goto(server.base + "/#/users")
    expect(page.locator("#app")).to_contain_text(words)
    assert page.problems == []


def test_an_admin_whose_login_ended_meanwhile_is_asked_to_sign_in_again(server, make_page):
    page = make_page(token=sign_in(server.base, "ended-admin", "admin"))
    server.invite("bystander")
    open_route(page, server.base, "#/users?q=bystander")
    edit(page, "bystander")
    dialog(page).get_by_label("사용자 권한").select_option("admin")
    call(server.base, f"/v1/users/{user_of(server.base, 'ended-admin')['id']}/sessions", ADM, "DELETE")
    dialog(page).get_by_role("button", name="변경 적용").click()
    expect(heading(page, "로그인")).to_be_visible()
    expect(dialog(page)).to_have_count(0)
    assert user_of(server.base, "bystander")["role"] == "read"
