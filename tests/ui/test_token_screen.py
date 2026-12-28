"""API 토큰: 상태가 다른 토큰을 알아보고, 서버가 찾고 나눠 주는 목록에서 골라 회수하고, 등록 토큰과 서버 전용 토큰을 발급한다."""
from __future__ import annotations

import re
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Iterator
from urllib.error import HTTPError
from urllib.parse import parse_qs, quote, urlparse

import pytest

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.sql import SqlInventoryRepository
from tests.ui.account_site import now, running_accounts
from tests.ui.browser import choose_grid_option, cut_lines, dialog_removed, expect, grid_trigger, hash_query, held_answer, open_route, settle, spilled_cells
from tests.ui.checks import ROW_METRICS_JS, assert_usable, rows_over_two_lines
from tests.ui.site import ADM, ING, RD, call, host_snapshot, serving, sign_in

NET_DOWN = "서버에 연결할 수 없습니다(잠시 후 다시 시도)."
CURRENT, PREVIOUS, LOST = (f"ui-{name}-signing-key-" + "x" * 40 for name in ("current", "previous", "lost"))
FLEET = 60          # 한 쪽(50개)을 넘긴다
ONLY_ENROLLS = "이 토큰으로는 수집 정보를 보낼 수 없습니다."
REVOKE_FIRST = "이 서버가 이미 전용 토큰을 쓰고 있으면 먼저 그것을 회수하세요."     # 여러 서버가 함께 쓰는 등록 토큰은 회수하지 않아도 새 토큰으로 바뀐다


@dataclass
class TokenSite:
    base: str
    installer: dict[str, str]       # 서버 셋을 등록한 등록 토큰(발급한 응답)

    def issue(self, name: str, role: str = "ingest", **values) -> dict:
        return call(self.base, "/v1/tokens", method="POST", body={"name": name, "role": role, **values})

    def enroll(self, host_id: str, token: str = ING, hostname: str | None = None) -> str:
        """등록해서 받은 그 서버의 수집 토큰. 첫 수집까지 마친다."""
        hostname = hostname or f"{host_id}.example.com"
        issued = call(self.base, "/v1/enroll", token, "POST", {"host_id": host_id, "hostname": hostname})["token"]
        assert self.report(host_id, issued, hostname)
        return issued

    def report(self, host_id: str, token: str, hostname: str | None = None) -> bool:
        """이 토큰으로 이 서버의 수집을 보낼 수 있는가."""
        return allowed(self.base, "/v1/ingest", token, host_snapshot(host_id, hostname or f"{host_id}.example.com", now()).to_dict())

    def listed(self, **query) -> list[dict]:
        return call(self.base, "/v1/tokens?" + "&".join(f"{key}={quote(str(value))}" for key, value in query.items()))["items"]


def allowed(base: str, path: str, token: str, body=None) -> bool:
    try:
        call(base, path, token, "POST" if body else "GET", body)
        return True
    except HTTPError as refused:
        assert refused.code in (401, 403), refused
        return False


@contextmanager
def running_tokens(root: Path) -> Iterator[TokenSite]:
    agents = root / "agents"
    agents.mkdir()

    def server(key: str = CURRENT, days_ago: int = 0):
        """같은 DB 를 다른 서명 키나 지난 시각으로 여는 서버."""
        return serving(create_app(SqlInventoryRepository.from_url(f"sqlite:///{root / 'tokens.db'}"),
                                  ApiSettings(ingest_tokens=(ING,), read_tokens=(RD,), admin_tokens=(ADM,), require_scoped_ingest=True), lambda: now() - timedelta(days=days_ago),
                                  env={"SWINV_JWT_SECRET": key, "SWINV_JWT_SECRET_PREVIOUS": PREVIOUS}, agent_dir=agents))

    with server(days_ago=26) as base:
        past = TokenSite(base, {})
        past.issue("DB 서버", host_id="db-01", expires_hours=720)
        past.issue("배포 도구", expires_hours=720)
    with server(days_ago=10) as base:
        past = TokenSite(base, {})
        past.issue("옛 서버", host_id="old-01", expires_hours=24)
        call(base, "/v1/enroll", past.issue("지난 설치", expires_hours=24)["access_token"], "POST", {"host_id": "past-01", "hostname": "past-01.example.com"})
    with server(LOST) as base:
        TokenSite(base, {}).issue("키를 잃은 서버", host_id="lost-01")
    with server(PREVIOUS) as base:
        TokenSite(base, {}).issue("키를 바꾸기 전 서버", host_id="before-01")
    with server() as base:
        site = TokenSite(base, {})
        site.installer = site.issue("10월 설치", expires_hours=24)
        for number in (1, 2, 3):
            site.enroll(f"web-0{number}", site.installer["access_token"])
        site.enroll("env-01")
        yield site


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    with running_tokens(tmp_path_factory.mktemp("tokens")) as running:
        yield running


@pytest.fixture(scope="module")
def fleet(tmp_path_factory):
    """한 쪽에 다 들어가지 않는 수의 토큰만 있는 서버."""
    with running_accounts(tmp_path_factory.mktemp("fleet")) as accounts:
        running = TokenSite(accounts.base, {})
        for number in range(FLEET):
            running.issue(f"수집 {number:02d}", host_id=f"node-{number:02d}")
        yield running


def row_of(page, name: str):
    return page.locator("tbody tr").filter(has=page.get_by_text(name, exact=True))


def dialog(page):
    return page.get_by_role("dialog")


def feedback(page):
    return page.locator(".feedback")


def pick(page, name: str) -> None:
    page.get_by_role("checkbox", name=f"{name} 선택", exact=True).check()


# --- 목록 ---

def test_each_row_says_whose_token_it_is_and_whether_it_works(server, make_page):
    viewer = sign_in(server.base, "leaving", "read")
    owner = call(server.base, "/v1/auth/me", viewer)["user_id"]
    server.issue("연동 도구", "read", user_id=owner, expires_hours=720)
    server.issue("한 번도 안 쓴 서버", host_id="never-01")
    page = make_page()
    open_route(page, server.base, "#/tokens")
    enrolled = row_of(page, "web-01.example.com (자동 등록)")
    for words in ("등록으로 받음", "수집 전용", "만료 없음", "web-01.example.com", "방금 전", "유효"):
        expect(enrolled).to_contain_text(words)
    expect(enrolled.get_by_role("link", name="web-01.example.com", exact=True)).to_have_attribute("href", re.compile(r"^#/hosts/web-01(\?return=|$)"))
    installer = row_of(page, "10월 설치")
    expect(installer).to_contain_text("등록 토큰")
    expect(installer).to_contain_text("여러 서버")
    expect(row_of(page, "DB 서버")).to_contain_text("곧 만료")
    expect(row_of(page, "DB 서버")).to_contain_text("3일 남음")
    expect(row_of(page, "옛 서버").get_by_text("만료", exact=True)).to_be_visible()
    expect(row_of(page, "키를 잃은 서버")).to_contain_text("키 변경으로 무효")
    never = row_of(page, "한 번도 안 쓴 서버")
    for words in ("never-01", "수집 기록 없음", "사용한 적 없음"):
        expect(never).to_contain_text(words)
    expect(row_of(page, "키를 바꾸기 전 서버")).to_contain_text("이전 키")
    expect(page.locator(".notice p")).to_have_text([re.compile("^키 변경으로 무효: 서명 키가 바뀌어 .*SWINV_JWT_SECRET_PREVIOUS"),
                                                    re.compile("^이전 키: 이전 서명 키로 만든 토큰입니다. .*지우면 끊깁니다. 지우기 전에 서버의 토큰은 회수한 뒤 다시 등록하고")])
    personal = row_of(page, "연동 도구")
    expect(personal).to_contain_text("leaving")
    expect(personal).to_contain_text("조회")
    call(server.base, f"/v1/users/{owner}", method="PATCH", body={"active": False})
    page.reload()
    expect(personal).to_contain_text("계정 변경으로 무효")
    assert page.problems == []


def test_a_token_that_cannot_be_used_explains_what_to_do(server, make_page):
    """요청자 토큰과 화면이 모르는 상태. 지금은 발급되지 않으므로 응답을 바꿔 끼운다."""
    def answer(route):
        reply = route.fetch()
        body = reply.json()
        body["items"] = body["items"][:2]
        body["items"][0] |= {"name": "예전 토큰", "role": "request", "username": "asker", "status": "유효", "notice": "회수하고 로그인해서 신청하세요."}
        body["items"][1] |= {"name": "내일 생길 상태", "role": "auditor", "status": "잠시 멈춤", "alert": "paused"}
        route.fulfill(response=reply, json=body)
    page = make_page()
    page.route("**/v1/tokens?*", answer)
    open_route(page, server.base, "#/tokens")
    expect(row_of(page, "예전 토큰")).to_contain_text("회수하고 로그인해서 신청하세요.")
    unknown = row_of(page, "내일 생길 상태")
    expect(unknown).to_contain_text("알 수 없음(잠시 멈춤)")
    expect(unknown).to_contain_text("알 수 없음(auditor)")
    assert page.problems == []


@pytest.mark.parametrize("alert, option, name, advice", [
    ("expiring", "7일 안에 만료", "DB 서버", "서버의 토큰은 회수한 뒤 그 서버를 다시 등록하면 만료 없는 토큰을 받습니다."),     # 설치 명령은 저장된 토큰이 유효하면 바꾸지 않는다
    ("expired", "만료 뒤 회수하지 않음", "옛 서버", "회수하면 이 목록에서 빠집니다"),
    ("key_changed", "키 변경으로 무효", "키를 잃은 서버", "이전 키를 잃었으면 서버는 다시 등록하고, 조회·관리자 토큰은 새로 발급하세요."),
])
def test_tokens_that_need_attention_come_with_advice(server, make_page, alert, option, name, advice):
    page = make_page(width=390)
    open_route(page, server.base, f"#/tokens?alert={alert}")
    expect(row_of(page, name)).to_be_visible()
    expect(row_of(page, "10월 설치")).to_have_count(0)
    expect(grid_trigger(page, "살펴볼 토큰", option)).to_be_visible()
    expect(page.locator(".notice")).to_contain_text(advice)
    assert_usable(page)
    choose_grid_option(page, "살펴볼 토큰", "모두")
    expect(row_of(page, "10월 설치")).to_be_visible()
    assert hash_query(page) == {}


def test_the_advice_stays_with_the_tokens_it_is_about_until_the_answer_comes(server, make_page):
    """답이 늦으면 아직 쓰고 있는 토큰이 보이는데, 그 위에서 '만료돼 쓸 수 없는 토큰입니다. 회수하세요'라고 했다."""
    page = make_page()
    open_route(page, server.base, "#/tokens?alert=expiring")
    advice = page.locator(".notice")
    with held_answer(page, "**/v1/tokens?*") as release:
        choose_grid_option(page, "살펴볼 토큰", "만료 뒤 회수하지 않음")
    expect(row_of(page, "DB 서버")).to_be_visible()
    expect(advice).to_contain_text("만료되면 이 토큰을 쓰는 서버나 프로그램이 바로 끊깁니다.")
    expect(advice).not_to_contain_text("쓸 수 없는 토큰입니다")
    release()
    expect(row_of(page, "옛 서버")).to_be_visible()
    expect(advice).to_contain_text("만료돼 쓸 수 없는 토큰입니다.")


def test_an_enrollment_token_about_to_end_does_not_cut_the_servers_it_enrolled(server, make_page):
    goes_on = "등록 토큰이 만료되면 새 서버를 등록할 수 없고, 등록하면서 전용 토큰을 받은 서버는 계속 보고합니다."
    page = make_page()
    open_route(page, server.base, "#/tokens?alert=expiring")
    expect(row_of(page, "배포 도구")).to_contain_text("등록 토큰")
    expect(page.locator(".notice")).to_contain_text(goes_on)
    page.get_by_label("토큰 검색", exact=True).fill("DB 서버")
    expect(row_of(page, "배포 도구")).to_have_count(0)
    expect(page.locator(".notice")).to_contain_text("만료되면 이 토큰을 쓰는 서버나 프로그램이 바로 끊깁니다.")
    expect(page.locator(".notice")).not_to_contain_text(goes_on)


def test_the_server_searches_sorts_and_pages(fleet, make_page):
    page = make_page()
    asked = []
    page.on("request", lambda request: asked.append(parse_qs(urlparse(request.url).query)) if urlparse(request.url).path == "/v1/tokens" else None)
    open_route(page, fleet.base, "#/tokens")
    names = page.locator("tbody .token-name > div:first-child")
    expect(names).to_have_count(50)
    assert names.first.inner_text() == f"수집 {FLEET - 1:02d}"                      # 나중에 발급한 것이 먼저
    expect(page.locator(".grid-toolbar-count")).to_have_text(f"{FLEET}개")
    first = names.all_inner_texts()
    page.get_by_role("button", name="다음").click()
    expect(names).to_have_count(FLEET - 50)
    assert sorted(first + names.all_inner_texts()) == [f"수집 {number:02d}" for number in range(FLEET)]
    assert hash_query(page) == {"page": ["2"]}
    page.reload()
    settle(page)
    expect(names).to_have_count(FLEET - 50)

    page.get_by_role("button", name="이름 정렬").click()
    expect(names.first).to_have_text("수집 00")
    assert hash_query(page) == {"sort": ["name"], "direction": ["asc"]}             # 정렬을 바꾸면 첫 쪽부터 본다
    page.get_by_label("토큰 검색", exact=True).fill("node-07")
    expect(names).to_have_text(["수집 07"])
    assert hash_query(page) == {"q": ["node-07"], "sort": ["name"], "direction": ["asc"]}
    assert asked[-1] == {"q": ["node-07"], "sort": ["name"], "direction": ["asc"], "page": ["1"], "page_size": ["50"]}
    page.get_by_label("토큰 검색", exact=True).fill("없는 토큰")
    expect(page.locator("#app .empty")).to_have_text("조건에 맞는 API 토큰이 없습니다.")
    assert page.problems == []


def test_filters_stay_after_a_revocation_and_a_reload(server, make_page):
    server.issue("거른 토큰", host_id="filter-01")
    page = make_page()
    open_route(page, server.base, "#/tokens")
    page.get_by_label("토큰 검색", exact=True).fill("거른 토큰")
    choose_grid_option(page, "토큰 상태", "유효")
    choose_grid_option(page, "토큰 권한", "수집 전용")
    row = row_of(page, "거른 토큰")
    row.get_by_role("button", name="회수", exact=True).click()
    dialog(page).get_by_role("button", name="회수", exact=True).click()
    expect(dialog(page)).to_have_count(0)
    expect(row).to_have_count(0)
    assert hash_query(page) == {"q": ["거른 토큰"], "status": ["유효"], "role": ["ingest"]}
    page.reload()
    expect(page.get_by_label("토큰 검색", exact=True)).to_have_value("거른 토큰")
    expect(grid_trigger(page, "토큰 상태", "유효")).to_be_visible()
    choose_grid_option(page, "토큰 상태", "모든 상태")
    expect(row).to_contain_text("회수됨")
    expect(row.get_by_role("button", name="회수", exact=True)).to_have_count(0)


def test_a_search_that_fails_can_be_tried_again(server, make_page):
    page = make_page()
    open_route(page, server.base, "#/tokens")
    page.route("**/v1/tokens?*", lambda route: route.abort())
    page.get_by_label("토큰 검색", exact=True).fill("db-01")
    alert = page.locator("#app .error")
    expect(alert).to_contain_text(NET_DOWN)
    page.unroute("**/v1/tokens?*")
    alert.get_by_role("button", name="다시 시도").click()
    expect(row_of(page, "DB 서버")).to_be_visible()
    expect(page.get_by_label("토큰 검색", exact=True)).to_have_value("db-01")


# --- 회수 ---

def test_revoking_the_token_of_a_server_tells_what_happens_to_it(server, make_page):
    """서버 화면에서 넘어온 주소로 그 서버의 토큰만 본다."""
    token = server.enroll("shop-01")
    page = make_page(width=390)
    open_route(page, server.base, "#/tokens?host_id=shop-01")
    expect(page.locator("tbody tr")).to_have_count(1)
    expect(page.locator(".chip")).to_contain_text("서버 shop-01.example.com")
    revoke = row_of(page, "shop-01.example.com (자동 등록)").get_by_role("button", name="회수", exact=True)
    revoke.click()
    expect(dialog(page)).to_contain_text("shop-01.example.com")
    expect(dialog(page)).to_contain_text("다시 등록할 때까지 수집 결과를 보내지 못합니다.")
    expect(dialog(page).get_by_role("link", name="서버 등록")).to_have_attribute("href", "#/enroll")
    assert_usable(page)
    dialog(page).get_by_role("button", name="취소").click()
    expect(revoke).to_be_focused()
    assert server.report("shop-01", token)
    revoke.click()
    dialog(page).get_by_role("button", name="회수", exact=True).click()
    expect(feedback(page)).to_contain_text("토큰 1개를 회수했습니다.")
    expect(row_of(page, "shop-01.example.com (자동 등록)")).to_contain_text("회수됨")
    assert not server.report("shop-01", token)
    assert server.enroll("shop-01")
    page.get_by_role("button", name="서버 shop-01.example.com 필터 해제").click()
    expect(row_of(page, "10월 설치")).to_be_visible()
    assert hash_query(page) == {} and page.problems == []


def test_chosen_tokens_are_revoked_together_across_pages(fleet, make_page):
    chosen = ["수집 58", "수집 57", "수집 03"]
    page = make_page()
    open_route(page, fleet.base, "#/tokens")
    toolbar = page.get_by_role("group", name="고른 토큰")
    expect(toolbar.get_by_role("button", name="고른 토큰 회수")).to_be_disabled()
    for name in chosen[:2]:
        pick(page, name)
    page.get_by_role("button", name="다음").click()
    pick(page, chosen[2])
    expect(toolbar.get_by_role("status")).to_have_text("3개를 골랐습니다. 이 가운데 2개는 이 쪽에 없습니다.")
    toolbar.get_by_role("button", name="고른 토큰 회수").click()
    for name in chosen:
        expect(dialog(page)).to_contain_text(name)
    already = fleet.listed(q=chosen[0])[0]["id"]
    call(fleet.base, "/v1/tokens/revoke", method="POST", body={"ids": [already]})     # 그 사이 다른 관리자가 회수했다
    dialog(page).get_by_role("button", name="회수", exact=True).click()
    expect(feedback(page)).to_have_text(re.compile("^토큰 2개를 회수했습니다. 나머지 1개는 이미 회수된 토큰입니다."))
    expect(toolbar.get_by_role("status")).to_have_text("고른 토큰이 없습니다.")
    expect(row_of(page, chosen[2])).to_contain_text("회수됨")
    assert {row["status"] for name in chosen for row in fleet.listed(q=name)} == {"회수됨"}
    expect(page.get_by_role("checkbox", name=f"{chosen[2]} 선택", exact=True)).to_have_count(0)


def test_everything_on_the_page_can_be_picked_and_dropped(fleet, make_page):
    call(fleet.base, "/v1/tokens/revoke", method="POST", body={"ids": [fleet.listed(q="수집 10")[0]["id"]]})
    page = make_page(width=390)
    open_route(page, fleet.base, "#/tokens?q=" + quote("수집 1"))
    expect(page.locator("tbody tr")).to_have_count(10)
    toolbar = page.get_by_role("group", name="고른 토큰")
    toolbar.get_by_role("button", name="이 쪽 모두 고르기").click()
    expect(toolbar.get_by_role("status")).to_have_text("9개를 골랐습니다.")       # 이미 회수된 것은 고르지 않는다
    expect(page.locator("tbody input:checked")).to_have_count(9)
    page.get_by_role("checkbox", name="수집 12 선택", exact=True).uncheck()
    toolbar.get_by_role("button", name="고른 토큰 회수").click()
    expect(dialog(page)).to_contain_text("외 3개")
    assert_usable(page)
    page.keyboard.press("Escape")
    toolbar.get_by_role("button", name="고르기 취소").click()
    expect(page.locator("tbody input:checked")).to_have_count(0)
    assert [row["status"] for row in fleet.listed(q="수집 1")].count("유효") == 9


def test_picks_stay_while_other_tokens_are_revoked_and_the_list_is_narrowed(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/tokens")
    status = page.get_by_role("group", name="고른 토큰").get_by_role("status")
    for name in ("수집 40", "수집 41"):
        pick(page, name)
    row_of(page, "수집 41").get_by_role("button", name="회수", exact=True).click()
    dialog(page).get_by_role("button", name="회수", exact=True).click()
    expect(row_of(page, "수집 41")).to_contain_text("회수됨")
    expect(status).to_have_text("1개를 골랐습니다.")
    page.get_by_role("button", name="다음").click()
    expect(status).to_have_text("1개를 골랐습니다. 이 가운데 1개는 이 쪽에 없습니다.")
    choose_grid_option(page, "토큰 권한", "수집 전용")
    expect(status).to_have_text("1개를 골랐습니다.")                          # 조건을 바꾸면 첫 쪽부터 본다
    assert hash_query(page) == {"role": ["ingest"]}


def test_no_more_are_revoked_at_once_than_the_server_takes(fleet, make_page):
    one = fleet.listed(q="수집 20")[0]

    def answer(route):
        number = int(parse_qs(urlparse(route.request.url).query)["page"][0])
        items = [{**one, "id": f"{number}-{n}", "name": f"{number}쪽 {n}"} for n in range(200)]
        route.fulfill(json={"items": items, "total": 1_200, "page": number})
    page = make_page()
    page.route("**/v1/tokens?*", answer)
    open_route(page, fleet.base, "#/tokens")
    toolbar = page.get_by_role("group", name="고른 토큰")
    revoke = toolbar.get_by_role("button", name="고른 토큰 회수")
    expect(page.locator(".pagination").get_by_role("status")).to_have_text("전체 1,200건 · 1–50건 · 1페이지")
    for number in range(1, 7):
        expect(page.get_by_text(f"{number}쪽 0", exact=True)).to_be_visible()
        toolbar.get_by_role("button", name="이 쪽 모두 고르기").click()
        if number == 5:
            expect(toolbar.get_by_role("status")).to_have_text("1,000개를 골랐습니다. 이 가운데 800개는 이 쪽에 없습니다.")
            expect(revoke).to_be_enabled()
        if number < 6:
            page.get_by_role("button", name="다음").click()
    expect(toolbar.get_by_role("status")).to_have_text(
        "1,200개를 골랐습니다. 이 가운데 1,000개는 이 쪽에 없습니다. 한 번에 1,000개까지 회수할 수 있습니다.")
    expect(revoke).to_be_disabled()


def test_a_leaked_enrollment_token_is_revoked_with_the_servers_it_enrolled(server, make_page):
    leaked = server.issue("샌 등록 토큰", expires_hours=24)
    tokens = {host: server.enroll(host, leaked["access_token"]) for host in ("leak-01", "leak-02", "leak-gone")}
    call(server.base, "/v1/tokens/revoke", method="POST", body={"ids": [server.listed(q="leak-gone")[0]["id"]]})     # 세지 않는다
    page = make_page(width=390)
    open_route(page, server.base, "#/tokens?q=leak-01")
    pick(page, "leak-01.example.com (자동 등록)")
    page.get_by_label("토큰 검색", exact=True).fill("샌 등록 토큰")
    row = row_of(page, "샌 등록 토큰")
    revoke = row.get_by_role("button", name="회수", exact=True)
    revoke.click()
    expect(dialog(page)).to_contain_text("이미 등록한 서버는 계속 보고합니다.")
    together = dialog(page).get_by_label("이 토큰으로 등록한 서버 2대의 토큰도 함께 회수")
    expect(together).not_to_be_checked()
    together.check()
    expect(dialog(page)).to_contain_text("다시 등록할 때까지 수집 결과를 보내지 못합니다.")
    assert_usable(page)
    dialog(page).get_by_role("button", name="회수", exact=True).click()
    expect(feedback(page)).to_contain_text("토큰 3개를 회수했습니다.")
    expect(row).to_contain_text("회수됨")
    expect(page.get_by_role("group", name="고른 토큰")).to_have_count(0)            # 고른 서버의 토큰도 함께 회수됐다
    assert not any(server.report(host, token) for host, token in tokens.items())
    assert not allowed(server.base, "/v1/enroll", leaked["access_token"], {"host_id": "leak-03", "hostname": "leak-03"})


def test_only_the_enrollment_token_is_revoked_unless_asked(server, make_page):
    kept = server.issue("끝난 설치", expires_hours=24)
    token = server.enroll("kept-01", kept["access_token"])
    page = make_page()
    open_route(page, server.base, "#/tokens?q=" + quote("끝난 설치"))
    row_of(page, "끝난 설치").get_by_role("button", name="회수", exact=True).click()
    expect(dialog(page).get_by_label("이 토큰으로 등록한 서버 1대의 토큰도 함께 회수")).to_be_visible()
    dialog(page).get_by_role("button", name="회수", exact=True).click()
    expect(feedback(page)).to_contain_text("토큰 1개를 회수했습니다.")
    assert server.report("kept-01", token)
    assert not allowed(server.base, "/v1/enroll", kept["access_token"], {"host_id": "kept-02", "hostname": "kept-02"})


def test_a_token_someone_else_revoked_meanwhile_is_not_an_error(server, make_page):
    token = server.issue("먼저 회수됨", expires_hours=24)
    page = make_page()
    open_route(page, server.base, "#/tokens?q=" + quote("먼저 회수됨"))
    with page.expect_response(re.compile("enrolled_with=")):
        row_of(page, "먼저 회수됨").get_by_role("button", name="회수", exact=True).click()
    page.wait_for_timeout(100)
    expect(dialog(page).get_by_role("checkbox")).to_have_count(0)                  # 등록한 서버가 없으면 함께 회수할지 묻지 않는다
    call(server.base, "/v1/tokens/revoke", method="POST", body={"ids": [token["id"]]})
    dialog(page).get_by_role("button", name="회수", exact=True).click()
    expect(feedback(page)).to_have_text(re.compile("^이미 회수된 토큰입니다."))          # '0개를 회수했습니다'라고 하지 않는다
    expect(row_of(page, "먼저 회수됨")).to_contain_text("회수됨")


STOPS = {"installs": "더 이상 서버를 등록할 수 없습니다.", "programs": "이 토큰을 쓰는 프로그램은 바로 연결이 끊깁니다.", "servers": "다른 토큰으로 바꾸지 않았으면 다시 등록할 때까지 수집 결과를 보내지 못합니다.",
         "nothing": "이미 쓸 수 없는 토큰이라 지금 하는 일에는 영향이 없습니다.", "for good": "회수하면 이전 키를 되돌려도 다시 쓸 수 없습니다.",
         "unused": "한 번도 쓰지 않은 수집 토큰은 아직 서버에 넣지 않았다면 회수해도 영향이 없습니다.",
         "sharers": "전용 토큰으로 바꾸지 않고 이 등록 토큰을 그대로 쓰는 서버가 있으면 그 서버는 수집 결과를 보내지 못합니다."}


@pytest.mark.parametrize("name, expected", [
    ("env-01.example.com (자동 등록)", {"servers"}), ("DB 서버", {"unused"}), ("10월 설치", {"installs"}), ("옛 서버", {"nothing"}), ("키를 잃은 서버", {"nothing", "for good"}), ("개인 토큰", {"programs"}),
])
def test_the_dialog_says_only_what_really_stops(server, make_page, name, expected):
    if name == "개인 토큰":
        server.issue(name, "read", user_id=call(server.base, "/v1/auth/me", sign_in(server.base, "tool-owner", "read"))["user_id"], expires_hours=1)
    page = make_page()
    open_route(page, server.base, "#/tokens?q=" + quote(name))
    row_of(page, name).get_by_role("button", name="회수", exact=True).click()
    said = dialog(page).inner_text()
    assert {effect for effect, words in STOPS.items() if words in said} == expected


def test_the_dialog_counts_the_servers_that_stop_not_the_tokens(server, make_page):
    """쓰지 않는 토큰을 정리하는 사람에게 돌고 있는 서버가 끊긴다고 하면 정리하지 못한다."""
    assert server.report("web-02", server.issue("바꿔 넣은 토큰", host_id="web-02")["access_token"])
    page = make_page()
    open_route(page, server.base, "#/tokens")
    for query, name in (("DB 서버", "DB 서버"), ("바꿔 넣은", "바꿔 넣은 토큰"), ("web-02", "web-02.example.com (자동 등록)"),
                        ("web-03", "web-03.example.com (자동 등록)")):
        page.get_by_label("토큰 검색", exact=True).fill(query)
        pick(page, name)
    page.get_by_role("button", name="고른 토큰 회수").click()
    expect(dialog(page)).to_contain_text("서버 2대는 " + STOPS["servers"])
    expect(dialog(page)).to_contain_text(STOPS["unused"])


def test_revoking_the_old_token_of_a_server_that_already_moved_to_another(server, make_page):
    server.enroll("moved-01")
    token = server.issue("옮겨 간 토큰", host_id="moved-01")["access_token"]
    assert server.report("moved-01", token)
    page = make_page()
    open_route(page, server.base, "#/tokens?q=moved-01")
    row_of(page, "moved-01.example.com (자동 등록)").get_by_role("button", name="회수", exact=True).click()
    expect(dialog(page)).to_contain_text("서버 1대는 " + STOPS["servers"])
    dialog(page).get_by_role("button", name="회수", exact=True).click()
    expect(row_of(page, "moved-01.example.com (자동 등록)")).to_contain_text("회수됨")
    assert server.report("moved-01", token)


def test_the_dialog_never_says_that_a_server_it_stops_goes_on(server, make_page):
    """등록 토큰은 하루면 만료된다. 샌 것을 알았을 때는 대개 그 토큰은 이미 쓸 수 없고, 그것으로 등록한 서버만 돌고 있다."""
    page = make_page()
    open_route(page, server.base, "#/tokens?q=" + quote("지난 설치"))
    row_of(page, "지난 설치").get_by_role("button", name="회수", exact=True).click()
    expect(dialog(page)).to_contain_text(STOPS["nothing"])
    dialog(page).get_by_label("이 토큰으로 등록한 서버 1대의 토큰도 함께 회수").check()
    expect(dialog(page)).to_contain_text("서버 1대는 " + STOPS["servers"])
    expect(dialog(page)).not_to_contain_text(STOPS["nothing"])
    dialog(page).get_by_role("button", name="취소").click()
    for query, name in (("10월 설치", "10월 설치"), ("web-01", "web-01.example.com (자동 등록)")):
        page.get_by_label("토큰 검색", exact=True).fill(query)
        pick(page, name)
    page.get_by_role("button", name="고른 토큰 회수").click()
    expect(dialog(page)).to_contain_text(STOPS["installs"])
    expect(dialog(page)).to_contain_text("서버 1대는 " + STOPS["servers"])
    expect(dialog(page)).not_to_contain_text("계속 보고합니다")


@pytest.mark.parametrize("scoped", [True, False])
def test_servers_that_use_the_enrollment_token_itself_are_mentioned_where_they_can_exist(tmp_path, make_page, scoped):
    """SWINV_REQUIRE_SCOPED_INGEST 를 끄고 --no-enroll 로 설치하면 등록 토큰으로 수집한다. 그런 서버가 몇 대인지는 관리 서버도 모른다."""
    with running_accounts(tmp_path, require_scoped_ingest=scoped) as accounts:
        site = TokenSite(accounts.base, {})
        shared = site.issue("함께 쓰는 토큰", expires_hours=24)
        site.enroll("own-01", shared["access_token"])
        site.enroll("env-01")
        assert site.report("direct-01", shared["access_token"]) is not scoped
        page = make_page()
        form = issue_dialog(page, site.base)
        form.get_by_label("발급 권한").select_option("ingest")
        expect(form).to_contain_text("여러 서버를 등록하는 데 쓰는 등록 토큰입니다.")
        assert (ONLY_ENROLLS in form.inner_text()) is scoped
        form.get_by_role("button", name="취소").click()

        def mentioned(query: str, revoke: str) -> bool:
            open_route(page, site.base, "#/tokens?" + query)
            page.get_by_role("button", name=revoke, exact=True).click()
            said = dialog(page).inner_text()
            dialog(page).get_by_role("button", name="취소").click()
            return STOPS["sharers"] in said

        assert mentioned("q=" + quote("함께 쓰는 토큰"), "회수") is not scoped
        assert mentioned("enrolled_with=" + shared["id"], "모두 회수") is not scoped
        assert not mentioned("enrolled_with=env", "모두 회수"), "설정에 적은 토큰은 회수되지 않는다"
        assert not mentioned("q=own-01", "회수"), "그 서버만 쓰는 토큰이다"
        call(site.base, "/v1/tokens/revoke", method="POST", body={"enrolled_with": shared["id"]})
        assert not site.report("direct-01", shared["access_token"])


def test_servers_enrolled_with_the_configured_token_can_be_found_and_revoked(server, make_page):
    """설정에 적은 등록 토큰은 목록에 없다. 그 토큰으로 등록한 서버에서 찾아간다."""
    token = server.enroll("env-02")
    enrolled = server.listed(enrolled_with="env", page_size=200)
    working = [row for row in enrolled if row["status"] == "유효"]
    assert len(working) >= 2
    page = make_page()
    open_route(page, server.base, "#/tokens?q=env-02")
    row_of(page, "env-02.example.com (자동 등록)").get_by_role("link", name="등록으로 받음").click()
    expect(row_of(page, "env-01.example.com (자동 등록)")).to_be_visible()
    expect(page.locator("tbody tr")).to_have_count(len(enrolled))
    assert hash_query(page) == {"enrolled_with": ["env"]}
    notice = page.locator(".notice")
    expect(notice).to_contain_text("SWINV_INGEST_TOKENS")
    notice.get_by_role("button", name="모두 회수").click()
    expect(dialog(page)).to_contain_text(f"서버 {len(working)}대")
    expect(dialog(page)).to_contain_text("설정에 적은 토큰은 그대로입니다.")
    dialog(page).get_by_role("button", name="회수", exact=True).click()
    expect(feedback(page)).to_contain_text(f"토큰 {len(working)}개를 회수했습니다.")
    assert not server.report("env-02", token)


def test_servers_enrolled_with_an_issued_token_lead_back_to_it(server, make_page):
    page = make_page()
    open_route(page, server.base, f"#/tokens?enrolled_with={server.installer['id']}")
    expect(page.locator("tbody tr")).to_have_count(3)
    page.locator(".notice").get_by_role("link", name="등록 토큰 보기").click()
    expect(row_of(page, "10월 설치")).to_be_visible()
    expect(page.locator("tbody tr")).to_have_count(1)


def test_an_enrollment_token_that_enrolled_nothing_stops_no_server(server, make_page):
    token = server.issue("쓰지 않은 설치", expires_hours=24)
    page = make_page()
    open_route(page, server.base, f"#/tokens?enrolled_with={token['id']}")
    page.get_by_role("button", name="모두 회수", exact=True).click()
    expect(dialog(page)).to_contain_text("서버 0대의 토큰을 등록 토큰과 함께 회수합니다.")
    expect(dialog(page)).to_contain_text(STOPS["installs"])
    expect(dialog(page)).not_to_contain_text(STOPS["servers"])
    dialog(page).get_by_role("button", name="회수", exact=True).click()
    expect(feedback(page)).to_contain_text("토큰 1개를 회수했습니다.")
    assert not allowed(server.base, "/v1/enroll", token["access_token"], {"host_id": "zero-01", "hostname": "zero-01"})


@pytest.mark.parametrize("refuse, words", [
    (lambda route: route.fulfill(status=503, json={"detail": "지금은 회수할 수 없습니다. 잠시 뒤 다시 시도하세요."}), "잠시 뒤 다시 시도하세요."),
    (lambda route: route.abort(), NET_DOWN),
], ids=["unavailable", "unreachable"])
def test_a_failed_revocation_can_be_tried_again(server, make_page, request, refuse, words):
    name = f"다시 회수 {request.node.callspec.id}"
    server.issue(name, host_id=f"retry-{request.node.callspec.id}")
    page = make_page()
    open_route(page, server.base, "#/tokens?q=" + quote(name))
    page.route("**/v1/tokens/revoke", refuse)
    row_of(page, name).get_by_role("button", name="회수", exact=True).click()
    revoke = dialog(page).get_by_role("button", name="회수", exact=True)
    revoke.click()
    expect(dialog(page).get_by_role("alert")).to_contain_text(words)
    expect(revoke).to_be_enabled()
    page.unroute("**/v1/tokens/revoke")
    revoke.click()
    expect(row_of(page, name)).to_contain_text("회수됨")


def test_a_lost_answer_is_settled_by_the_list_once_the_window_is_closed(server, make_page):
    """처리됐는데 답만 잃으면 창에는 실패로 보인다. 닫은 뒤의 목록까지 그대로면 값을 잃은 토큰이 남은 것을 모르고, 회수한 토큰이 아직 되는 줄 안다."""
    def lose(answer: str) -> None:
        dialog(page).get_by_role("button", name=answer, exact=True).click()
        expect(dialog(page).get_by_role("alert")).to_have_text(NET_DOWN)
        page.keyboard.press("Escape")

    page = make_page()
    issue_dialog(page, server.base, "#/tokens?q=" + quote("답을 잃은"))
    page.route("**/v1/tokens", lambda route: (route.fetch(), route.abort()))
    page.route("**/v1/tokens/revoke", lambda route: (route.fetch(), route.abort()))
    dialog(page).get_by_label("토큰 이름").fill("답을 잃은 토큰")
    dialog(page).get_by_label("발급 권한").select_option("ingest")
    lose("토큰 발급")
    expect(row_of(page, "답을 잃은 토큰")).to_contain_text("유효")
    row_of(page, "답을 잃은 토큰").get_by_role("button", name="회수", exact=True).click()
    lose("회수")
    expect(row_of(page, "답을 잃은 토큰")).to_contain_text("회수됨")

    installer = server.issue("답을 잃은 설치", expires_hours=24)
    server.enroll("lost-01", installer["access_token"])
    open_route(page, server.base, f"#/tokens?enrolled_with={installer['id']}")
    page.get_by_role("button", name="모두 회수", exact=True).click()
    lose("회수")
    expect(row_of(page, "lost-01.example.com (자동 등록)")).to_contain_text("회수됨")


# --- 발급 ---

def issue_dialog(page, base: str, route: str = "#/tokens"):
    open_route(page, base, route)
    page.get_by_role("button", name="API 토큰 발급").click()
    return dialog(page)


def issued(page) -> str:
    """창에 한 번 보이는 새 토큰."""
    expect(dialog(page)).to_contain_text("토큰은 지금만 볼 수 있습니다.")
    return dialog(page).get_by_label("발급한 토큰").input_value()


@pytest.mark.parametrize("width, scheme", [(1360, "light"), (390, "dark")])
def test_a_collection_token_without_a_host_enrolls_servers(server, make_page, width, scheme):
    host = f"new-{width}"
    page = make_page(width=width, scheme=scheme)
    form = issue_dialog(page, server.base)
    form.get_by_label("토큰 이름").fill(f"12월 설치 {width}")
    form.get_by_label("발급 권한").select_option("ingest")
    expect(form.get_by_label("토큰 사용자")).to_have_count(0)
    expect(form).to_contain_text("비우면 여러 서버를 등록하는 등록 토큰이 됩니다.")
    expect(form).to_contain_text(ONLY_ENROLLS)
    expires = form.get_by_label("만료 기간")
    expect(expires.locator("option")).to_have_text(["1일", "7일", "30일", "직접 입력"])
    expect(expires).to_have_value("24")
    expect(form).to_contain_text("에 만료됩니다.")
    assert_usable(page)
    form.get_by_role("button", name="토큰 발급").click()
    token = issued(page)
    expect(form.get_by_role("button", name="토큰 복사")).to_be_focused()
    expect(form.get_by_role("link", name="서버 등록")).to_have_attribute("href", "#/enroll")
    assert_usable(page)
    expect(form).not_to_contain_text(REVOKE_FIRST)
    assert not server.report(host, token), "등록 토큰으로는 수집을 보낼 수 없다"
    assert server.enroll(host, token)
    form.get_by_role("button", name="닫기").click()
    dialog_removed(page)
    row = row_of(page, f"12월 설치 {width}")
    expect(row).to_contain_text("등록 토큰")
    assert token not in page.content() and token not in str(page.evaluate("() => ({...sessionStorage, ...localStorage})"))
    assert page.problems == []


def test_a_token_for_one_host_does_not_expire_unless_asked(server, make_page):
    page = make_page()
    form = issue_dialog(page, server.base)
    form.get_by_label("토큰 이름").fill("전용 토큰")
    form.get_by_label("발급 권한").select_option("ingest")
    form.get_by_label("호스트 ID").fill("fixed-01")
    expires = form.get_by_label("만료 기간")
    expect(expires.locator("option")).to_have_text(["만료 없음", "1일", "7일", "30일", "직접 입력"])
    expect(expires).to_have_value("")
    expect(form).to_contain_text("이 호스트의 수집 정보만 보낼 수 있습니다.")
    expect(form).not_to_contain_text(ONLY_ENROLLS)
    form.get_by_role("button", name="토큰 발급").click()
    token = issued(page)
    expect(form).to_contain_text(REVOKE_FIRST)
    assert server.report("fixed-01", token) and not server.report("fixed-02", token)
    form.get_by_role("button", name="닫기").click()
    row = row_of(page, "전용 토큰")
    expect(row).to_contain_text("fixed-01")
    expect(row).to_contain_text("만료 없음")
    assert server.listed(q="전용 토큰")[0]["expires_at"] is None

    page.get_by_role("button", name="API 토큰 발급").click()
    form.get_by_label("토큰 이름").fill("이틀짜리")
    form.get_by_label("발급 권한").select_option("ingest")
    form.get_by_label("호스트 ID").fill("fixed-02")
    expires.select_option("custom")
    form.get_by_label("유효 시간(시간)").fill("721")
    expect(form).to_contain_text("유효 시간은 1~720시간입니다.")
    form.get_by_label("유효 시간(시간)").fill("48")
    expect(form).to_contain_text("에 만료됩니다.")
    form.get_by_role("button", name="토큰 발급").click()
    issued(page)
    listed = server.listed(q="이틀짜리")[0]
    assert abs(listed["expires_at"] - now().timestamp() - 48 * 3600) < 60


def test_an_api_token_stays_within_what_its_user_may_do(server, make_page):
    accounts = {name: sign_in(server.base, name, role) for name, role in (("api-admin", "admin"), ("api-reader", "read"), ("api-asker", "request"), ("api-gone", "read"))}
    ids = {name: call(server.base, "/v1/auth/me", token)["user_id"] for name, token in accounts.items()}
    call(server.base, f"/v1/users/{ids['api-gone']}", method="PATCH", body={"active": False})
    page = make_page()
    form = issue_dialog(page, server.base)
    name = '<img src=x onerror=alert(1)> "따옴표"'
    form.get_by_label("토큰 이름").fill(name)
    expect(form).to_contain_text("이 사용자가 비밀번호를 바꾸거나 권한이 바뀌거나 계정이 비활성이 되면 토큰도 끊깁니다.")
    owner = form.get_by_label("토큰 사용자")
    offered = owner.locator("option").all_inner_texts()
    assert {"api-admin", "api-reader", "api-asker"} <= set(offered) and "api-gone" not in offered
    role = form.get_by_label("발급 권한")
    owner.select_option(ids["api-asker"])
    expect(role.locator("option[value=admin]")).to_be_disabled()
    expect(form).to_contain_text("이 담당자에게 할당된 서버만 조회할 수 있습니다.")
    owner.select_option(ids["api-reader"])
    expect(role.locator("option[value=admin]")).to_be_disabled()
    owner.select_option(ids["api-admin"])
    role.select_option("admin")
    expect(form).to_contain_text("계정을 바꾸는 일은 이 토큰으로 할 수 없습니다.")
    owner.select_option(ids["api-reader"])
    expect(role).to_have_value("read")
    form.get_by_role("button", name="토큰 발급").click()
    token = issued(page)
    assert allowed(server.base, "/v1/hosts", token)
    form.get_by_role("button", name="닫기").click()
    row_of(page, name).get_by_role("button", name="회수", exact=True).click()
    expect(dialog(page)).to_contain_text("이 토큰을 쓰는 프로그램은 바로 연결이 끊깁니다.")
    dialog(page).get_by_role("button", name="회수", exact=True).click()
    expect(row_of(page, name)).to_contain_text("회수됨")
    assert not allowed(server.base, "/v1/hosts", token)
    assert page.locator("#app img").count() == 0 and page.problems == []


def test_an_admin_api_token_issues_only_collection_tokens(server, make_page):
    owner = call(server.base, "/v1/auth/me", sign_in(server.base, "robot-owner", "admin"))["user_id"]
    page = make_page(token=server.issue("자동화", "admin", user_id=owner, expires_hours=1)["access_token"])
    form = issue_dialog(page, server.base)
    role = form.get_by_label("발급 권한")
    expect(role).to_have_value("ingest")
    for value in ("read", "admin"):
        expect(role.locator(f"option[value={value}]")).to_be_disabled()
    expect(form).to_contain_text("조회·관리자 토큰을 발급하는 일은 API 토큰으로는 할 수 없습니다. ID·비밀번호로 로그인하세요.")
    form.get_by_label("토큰 이름").fill("자동화가 만든 등록 토큰")
    form.get_by_role("button", name="토큰 발급").click()
    assert issued(page)
    assert page.problems == []


@pytest.mark.parametrize("refuse, words", [
    (lambda route: route.fulfill(status=422, json={"detail": "토큰 이름에 제어문자를 넣을 수 없습니다."}), "제어문자를 넣을 수 없습니다."),
    (lambda route: route.fulfill(status=503, json={"detail": "지금은 저장할 수 없습니다. 잠시 뒤 다시 시도하세요."}), "잠시 뒤 다시 시도하세요."),
    (lambda route: route.abort(), NET_DOWN),
], ids=["invalid", "unavailable", "unreachable"])
def test_a_refused_issue_keeps_what_was_typed(server, make_page, request, refuse, words):
    page = make_page()
    form = issue_dialog(page, server.base)
    form.get_by_label("토큰 이름").fill("다시 발급")
    form.get_by_label("발급 권한").select_option("ingest")
    form.get_by_label("호스트 ID").fill(f"again-{request.node.callspec.id}")
    page.route("**/v1/tokens", lambda route: refuse(route) if route.request.method == "POST" else route.fallback())
    form.get_by_role("button", name="토큰 발급").click()
    expect(form.get_by_role("alert")).to_contain_text(words)
    expect(form.get_by_label("토큰 이름")).to_have_value("다시 발급")
    page.unroute("**/v1/tokens")
    form.get_by_role("button", name="토큰 발급").click()
    assert issued(page)


def test_escape_does_not_close_the_window_before_the_token_is_shown(server, make_page):
    """토큰은 한 번만 보인다. Chromium 은 Escape 를 이어서 누르면 창이 닫기를 막아도 닫는다."""
    page, held = make_page(), []
    form = issue_dialog(page, server.base)
    form.get_by_label("토큰 이름").fill("성급한 발급")
    form.get_by_label("발급 권한").select_option("ingest")
    page.route("**/v1/tokens", lambda route: held.append(route) if route.request.method == "POST" else route.fallback())
    form.get_by_role("button", name="토큰 발급").click()
    expect(form.get_by_role("button", name="토큰 발급")).to_be_disabled()
    for _ in range(6):
        page.keyboard.press("Escape")
        page.wait_for_timeout(50)
    expect(form).to_be_visible()
    held.pop().continue_()
    assert issued(page)
    page.keyboard.press("Escape")
    dialog_removed(page)
    expect(row_of(page, "성급한 발급")).to_be_visible()


def test_an_unfinished_token_survives_a_visit_elsewhere(server, make_page):
    page = make_page()
    form = issue_dialog(page, server.base)
    form.get_by_label("토큰 이름").fill("쓰다 만 토큰")
    form.get_by_label("발급 권한").select_option("ingest")
    form.get_by_label("호스트 ID").fill("draft-01")
    page.evaluate("() => { location.hash = '#/users'; }")
    expect(page.get_by_role("heading", name="사용자 관리", exact=True)).to_be_visible()
    page.evaluate("() => { location.hash = '#/tokens'; }")
    page.get_by_role("button", name="API 토큰 발급").click()
    expect(form.get_by_label("토큰 이름")).to_have_value("쓰다 만 토큰")
    expect(form.get_by_label("호스트 ID")).to_have_value("draft-01")
    form.get_by_role("button", name="취소").click()
    page.get_by_role("button", name="API 토큰 발급").click()
    expect(form.get_by_label("토큰 이름")).to_have_value("")
    form.get_by_label("토큰 이름").fill("발급을 마친 토큰")
    form.get_by_label("발급 권한").select_option("ingest")
    form.get_by_role("button", name="토큰 발급").click()
    issued(page)
    page.evaluate("() => { location.hash = '#/users'; }")
    expect(page.get_by_role("heading", name="사용자 관리", exact=True)).to_be_visible()
    page.evaluate("() => { location.hash = '#/tokens'; }")
    page.get_by_role("button", name="API 토큰 발급").click()
    expect(form.get_by_label("토큰 이름")).to_have_value("")


def test_a_window_that_opens_late_does_not_cover_the_next_screen(server, make_page):
    page = make_page()
    open_route(page, server.base, "#/tokens")
    held = []
    page.route("**/v1/users", held.append)
    with page.expect_request("**/v1/users"):
        page.get_by_role("button", name="API 토큰 발급").click()
    page.evaluate("() => { location.hash = '#/kernels'; }")
    expect(page.get_by_role("heading", name="커널 버전", exact=True)).to_be_visible()
    with page.expect_response("**/v1/users"):
        held.pop().continue_()
    page.wait_for_timeout(200)
    expect(dialog(page)).to_have_count(0)


# --- 뜻밖의 값과 좁은 화면 ---

@pytest.mark.parametrize("width", [1360, 1280, 390])
def test_tokens_of_real_servers_take_two_lines_each(server, make_page, width):
    """실제 서버의 ID 는 Linux 가 32자, Windows 가 36자이고 이름은 도메인까지 길다. 목록의 대부분이 이런 행이다."""
    mine = f"cafe{width:04d}"        # 폭만으로 찾으면 이름에 폭을 쓰는 다른 시험의 토큰이 섞인다
    common = {f"{mine}74bf20f876ffc474c0251908": f"web-{width}.corp.example.com", f"{mine}-7190-2316-d984-1aabdd311ca8": f"WIN-{width}K2L9QX4B"}
    long_name = f"db-primary-{width}.seoul.datacenter.corp.example.com"
    for host_id, hostname in {**common, f"{mine}0123456789abcdef01234567": long_name}.items():
        server.enroll(host_id, hostname=hostname)
    server.issue(f"점검용 {width}", host_id=f"{mine}-check", expires_hours=72)      # 다른 열도 가장 넓을 때
    page = make_page(width=width)
    open_route(page, server.base, f"#/tokens?q={mine}")
    shown = page.locator("#app tbody tr")
    expect(shown).to_have_count(4)
    metrics = page.evaluate(ROW_METRICS_JS)
    assert rows_over_two_lines(metrics) == []
    if width >= 1280:
        assert metrics["fits"], "표가 옆으로 넘치면 오른쪽 끝의 회수 단추가 화면 밖에 있다"
    if width == 1360:
        cut = {text for line in cut_lines(shown) for text in line}
        assert long_name in cut and not cut & {*common, *common.values()}, "ID 와 흔한 서버 이름은 다 보인다"
    long_row = row_of(page, f"{long_name} (자동 등록)")
    for text in (long_name, f"{long_name} (자동 등록)"):               # 잘린 이름은 마우스를 올리거나, 회수 창과 서버 화면에서 본다
        expect(long_row.locator(f'[title="{text}"]')).to_have_text(text)
    expect(long_row.get_by_role("link", name=long_name)).to_have_css("display", "inline")    # inline-block 은 말줄임표 없이 글자 가운데서 잘린다
    long_row.get_by_role("button", name="회수", exact=True).click()
    expect(page.locator(".picked-tokens")).to_contain_text(f"{long_name} (자동 등록) 수집 전용 · {long_name}")
    assert cut_lines(page.locator(".picked-tokens li")) == [[]]


@pytest.mark.parametrize("width, scheme", [(1360, "dark"), (390, "light")])
def test_hostile_and_long_names_stay_inside_the_table(server, make_page, width, scheme):
    host = f"<b>x</b>'\"-{width}"
    long_name = f"{width}" + "긴" * 90
    server.enroll(f"odd-{width}", hostname=host)
    server.issue(long_name, host_id="h" * 100 + str(width))
    page = make_page(width=width, scheme=scheme)
    open_route(page, server.base, "#/tokens")
    expect(page.get_by_role("link", name=host, exact=True)).to_be_visible()
    assert page.locator("#app tbody b").count() == 0
    assert spilled_cells(page) == []
    metrics = page.evaluate(ROW_METRICS_JS)
    assert rows_over_two_lines(metrics) == [] and (metrics["fits"] or width < 1280)
    assert_usable(page)
    row_of(page, long_name).get_by_role("button", name="회수", exact=True).click()
    assert_usable(page)
    assert page.problems == []


def test_the_screen_is_for_admins(server, make_page):
    page = make_page(token=RD)
    open_route(page, server.base, "#/tokens")
    expect(page.locator("#app")).to_contain_text("관리자 권한으로 로그인해야 합니다")
    assert page.problems == []
