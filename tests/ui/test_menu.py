"""메뉴: 역할마다 보이는 것, 본문 위의 탭, 현재 위치, 메뉴 검색. 넷은 한 표(menu.js)에서 나온다."""
from __future__ import annotations

import re

import pytest
from tests.ui.browser import LOADING, expect, held_answer, open_route, settle
from tests.ui.checks import assert_usable
from tests.ui.site import ADM, RD, call, sign_in

EVERYTHING = ["개요", "호스트·자산", "소프트웨어", "컨테이너", "네트워크", "취약점", "SW 사용 승인", "설정"]
TABS = {
    "overview": [("overview", "현황"), ("events", "변경 이력"), ("reports", "AI 리포트")],
    "hosts": [("hosts", "호스트"), ("assets", "자산대장"), ("kernels", "커널")],
    "software": [("software", "설치 현황"), ("business-apps", "업무용 앱"), ("business-apps/allowlist", "중앙 허용 목록")],
    "settings": [("settings", "일반"), ("settings/feeds", "취약점 동기화"), ("settings/ai", "AI 연결"), ("users", "사용자 관리"),
                 ("tokens", "API 토큰"), ("audit", "감사 기록")],
}


@pytest.fixture(scope="module")
def logins(site) -> dict[str, str]:
    """역할마다 로그인 토큰 하나. 담당자(request)는 서버 두 대를 맡았고, script 는 그 담당자 명의의 조회 토큰이다."""
    person, manager = sign_in(site.base, "menu-kim", "request"), sign_in(site.base, "menu-manager", "admin")
    hosts, owner = [host["host_id"] for host in call(site.base, "/v1/hosts")][:2], call(site.base, "/v1/auth/me", person)["user_id"]
    call(site.base, f"/v1/software-request-scopes/{owner}", manager, "PUT", {"host_ids": hosts})
    script = call(site.base, "/v1/tokens", manager, "POST", {"name": "menu-script", "role": "read", "user_id": owner, "expires_hours": 1})["access_token"]
    return {"admin": ADM, "read": RD, "request": person, "script": script}


def menu(page):
    return page.get_by_role("navigation", name="주 메뉴")


def tabs(page, section: str):
    return page.get_by_role("navigation", name=f"{section} 하위 메뉴")


@pytest.mark.parametrize("role, names, badge", [
    ("admin", EVERYTHING, "관리자"),
    ("read", [name for name in EVERYTHING if name != "SW 사용 승인"], "조회 전용"),
    ("request", ["내 현황", "내 서버", "취약점", "SW 사용 신청"], "담당자"),
    ("script", ["내 현황", "내 서버", "취약점"], "조회 전용"),       # 신청은 로그인한 본인만 한다
])
def test_each_role_sees_its_own_menu_without_scrolling(site, make_page, logins, role, names, badge):
    page = make_page(logins[role], height=700)
    open_route(page, site.base, "#/hosts", expand_inventory=False)
    expect(menu(page).get_by_role("link")).to_have_text(names)
    assert page.locator("#nav").evaluate("(nav) => nav.scrollHeight <= nav.clientHeight && nav.scrollWidth <= nav.clientWidth")
    expect(page.locator("#role")).to_have_text(badge)
    assert page.problems == []


def test_the_tabs_above_each_page_open_the_screens_of_that_menu(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/containers", expand_inventory=False)
    for section, screens in TABS.items():
        entry = menu(page).locator(f'a[href="#/{section}"]')
        label = entry.inner_text()
        entry.click()
        expect(tabs(page, label).get_by_role("link")).to_have_text([title for _, title in screens])
        for path, title in [*screens[1:], screens[0]]:  # 첫 탭은 메뉴를 누를 때 이미 열렸다
            tabs(page, label).get_by_role("link", name=title, exact=True).click()
            expect(page).to_have_url(re.compile(rf"#/{path}$"))
            settle(page)
            expect(tabs(page, label).locator("[aria-current=page]")).to_have_text(title)
            expect(page.locator("#nav [aria-current=page]")).to_have_text(label)
            expect(page.locator(".workspace-path")).to_have_text(title if title == label else f"{label}/{title}")
            expect(page.locator("#app h1").first).to_be_focused()
    assert page.problems == []


def test_the_tabs_stay_in_place_while_a_screen_loads(site, make_page):
    """'불러오는 중…' 이 탭을 밀어내면 잇달아 누를 때 다른 탭이 눌린다."""
    page = make_page()
    open_route(page, site.base, "#/events", expand_inventory=False)
    place = tabs(page, "개요").bounding_box()
    with held_answer(page, "**/v1/overview") as release:
        tabs(page, "개요").get_by_role("link", name="현황", exact=True).click()
        expect(page.locator(LOADING)).to_be_visible()
        assert tabs(page, "개요").bounding_box() == place
    release()
    settle(page)
    assert tabs(page, "개요").bounding_box() == place


def test_a_menu_with_one_screen_has_no_tabs(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/network", expand_inventory=False)
    expect(page.locator(".section-links")).to_have_count(0)
    expect(page.locator(".workspace-path")).to_have_text("네트워크")


@pytest.mark.parametrize("path, section, name", [
    ("enroll", "호스트·자산", "서버 등록"), ("business-apps/unapproved", "소프트웨어", "승인 없이 사용"),
    ("business-apps/expiring", "소프트웨어", "곧 끝나는 승인"), ("containers/images", "컨테이너", None),
])
def test_a_screen_without_a_tab_still_shows_where_it_belongs(site, make_page, path, section, name):
    page = make_page()
    open_route(page, site.base, f"#/{path}", expand_inventory=False)
    expect(page.locator("#nav [aria-current=page]")).to_have_text(section)
    expect(page.locator(".workspace-path")).to_have_text(f"{section}/{name}" if name else section)
    expect(page.locator(".section-links [aria-current]")).to_have_count(0)


def test_the_personal_account_belongs_to_no_menu(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/accounts", expand_inventory=False)
    expect(page.locator("#nav [aria-current]")).to_have_count(0)
    expect(page.locator(".workspace-path")).to_have_text("내 계정")
    expect(page.locator("#my-account")).to_have_attribute("aria-current", "page")


@pytest.mark.parametrize("role, typed, found, address", [
    ("admin", "AI 연결", ["AI 연결설정"], "#/settings/ai"),
    ("admin", "서버 등록", ["서버 등록호스트·자산"], "#/enroll"),
    ("admin", "감사", ["감사 기록설정"], "#/audit"),
    ("admin", "승인 없이", ["승인 없이 사용소프트웨어"], "#/business-apps/unapproved"),
    ("read", "내 계정", ["내 계정"], "#/accounts"),
    ("request", "변경", ["변경 이력내 서버"], "#/events"),
], ids=["tab", "related", "admin-only", "ours", "account", "assigned"])
def test_the_menu_search_finds_every_screen_the_reader_can_open(site, make_page, logins, role, typed, found, address):
    page = make_page(logins[role])
    open_route(page, site.base, "#/cves", expand_inventory=False)
    page.keyboard.press("Control+k")
    page.locator("#picker-query").fill(typed)
    expect(page.locator("#picker-results a")).to_have_text(found)
    page.keyboard.press("Enter")
    expect(page).to_have_url(re.compile(re.escape(address) + "$"))
    settle(page)
    assert page.problems == []


@pytest.mark.parametrize("role, missing", [("read", ["AI 연결", "사용자 관리", "API 토큰", "감사 기록", "SW 사용 승인"]),
                                           ("request", ["자산", "커널", "컨테이너", "설정", "AI 리포트"])])
def test_the_menu_search_leaves_out_what_the_reader_cannot_open(site, make_page, logins, role, missing):
    page = make_page(logins[role])
    open_route(page, site.base, "#/cves", expand_inventory=False)
    page.keyboard.press("Control+k")
    for name in missing:
        page.locator("#picker-query").fill(name)
        expect(page.locator("#picker-results a").filter(has_text=re.compile(rf"^{name}"))).to_have_count(0)


def test_reading_the_settings_does_not_offer_what_only_an_administrator_sees(site, make_page):
    page = make_page(RD)
    open_route(page, site.base, "#/settings", expand_inventory=False)
    expect(tabs(page, "설정").get_by_role("link")).to_have_text(["일반", "취약점 동기화"])


@pytest.mark.parametrize("scheme", ["light", "dark"])
@pytest.mark.parametrize("path", ["settings", "hosts", "events"])
def test_the_menu_and_its_tabs_work_on_a_phone(site, make_page, path, scheme):
    page = make_page(width=390, height=844, scheme=scheme)
    open_route(page, site.base, "#/overview", expand_inventory=False)
    button = page.get_by_role("button", name="메뉴", exact=True)
    expect(page.locator("#nav")).to_be_hidden()
    button.click()
    expect(button).to_have_attribute("aria-expanded", "true")
    expect(menu(page).get_by_role("link")).to_have_text(EVERYTHING)
    page.keyboard.press("Escape")
    expect(page.locator("#nav")).to_be_hidden()
    expect(button).to_be_focused()
    open_route(page, site.base, f"#/{path}", expand_inventory=False)
    assert_usable(page)
    assert page.problems == []


CLOSED = ["reports", "assets", "kernels", "enroll", "software", "business-apps", "business-apps/allowlist", "business-apps/unapproved",
          "containers/list", "network/ports", "settings", "settings/ai", "users", "tokens", "audit"]


@pytest.mark.parametrize("role, path", [*(("request", path) for path in CLOSED), ("script", "sw-requests"), ("script", "sw-requests/new"), ("script", "business-apps/expiring")])
def test_an_address_the_assignee_cannot_open_leads_to_the_own_overview(site, make_page, logins, role, path):
    """옛 주소나 남이 보낸 링크로 들어와도 막다른 오류가 아니라 볼 수 있는 화면이 나온다."""
    page = make_page(logins[role])
    page.goto(f"{site.base}/#/{path}")
    expect(page).to_have_url(re.compile("#/overview$"))
    expect(page.locator("#app h1")).to_have_text("내 현황")
    page.go_back()
    expect(page).not_to_have_url(re.compile(f"#/{path}$"))   # 돌아가기로 닫힌 주소에 다시 걸리지 않는다
    assert page.problems == []


def test_an_address_below_a_tab_still_belongs_to_that_tab(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/settings/ai/x", expand_inventory=False)
    expect(tabs(page, "설정").locator("[aria-current=page]")).to_have_text("AI 연결")
    expect(page.locator(".workspace-path")).to_have_text("설정/AI 연결")


@pytest.mark.parametrize("path, title", [("business-apps", "업무용 앱"), ("business-apps/allowlist", "중앙 허용 목록"),
                                         ("business-apps/unapproved", "승인 없이 쓰는 소프트웨어"), ("business-apps/expiring", "곧 끝나는 승인")])
def test_the_screens_under_business_apps_have_their_own_titles_and_a_way_back(site, make_page, path, title):
    page = make_page()
    open_route(page, site.base, f"#/{path}", expand_inventory=False)
    expect(page.locator("#app h1")).to_contain_text(title)
    expect(page.locator(".view-tabs")).to_have_count(0)      # 메뉴의 하위 탭과 겹친다
    back = page.get_by_role("link", name="← 업무용 앱")
    if path == "business-apps":
        expect(back).to_have_count(0)
        for name in ("승인 없이 사용", "곧 끝나는 승인"):
            expect(page.get_by_role("link", name=name, exact=True)).to_be_visible()
    else:
        expect(back).to_have_attribute("href", "#/business-apps")
