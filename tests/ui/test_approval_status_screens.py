"""승인 현황: 승인 없이 쓰는 소프트웨어와 곧 끝나는 승인을 모든 호스트에서 찾고, 거기서 신청·중앙 허용·분류로 이어지는가."""
from __future__ import annotations

import csv
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

import pytest
from tests.server.approvals import product
from tests.server.conftest import dpkg
from tests.ui.approval_site import HTML, LONG, QUOTED, catch_up, past_office, token, unclassified
from tests.ui.browser import (choose_grid_option, csv_query, expect, fresh_url, grid_trigger, hash_query, held_answer, hidden_details, open_route, settle,
                              spilled_cells, wait_until)
from tests.ui.site import serving

UNAPPROVED, EXPIRING = "#/business-apps/unapproved", "#/business-apps/expiring"
DESK, NOTES = product("CorpDesk"), product("CorpNotes", "2.0")
TOOLS = 55
UNCLASSIFIED, BUSINESS = TOOLS + 5, 3                    # tool-00 은 출처마다 한 줄이고, 버전이 둘이어도 한 줄이다


@pytest.fixture(scope="module")
def office(tmp_path_factory):
    """CorpDesk 는 app1(kim, 10일 남음)·app2(kim, 20일 남음, 갱신 신청 중)에서, CorpNotes 는 app1(lee, 5일 남음)·app2(200일 남음)에서 승인됐다.
    app3 에는 둘 다 승인 없이 있다. win1 에는 분류하지 않은 앱이 두 쪽을 채우고, 그 가운데 tool-54 와 tool-00 만 win2 에도 있다.
    win2 의 tool-00 은 버전이 다르고, app3 에는 출처가 다른 tool-00 이 있다."""
    site = past_office(tmp_path_factory.mktemp("office"), days_ago=40)
    site.approved("kim", "app1", DESK, days=50.5)
    site.approved("kim", "app2", DESK, days=60.5)
    site.approved("lee", "app1", NOTES, days=45.5)
    site.approved("kim", "app2", NOTES, days=240)
    catch_up(site)
    site.install("app3", dpkg("CorpDesk", "1.0"), dpkg("CorpNotes", "2.0"), dpkg("CorpDraw", "3.0"), dpkg("CorpCalc", "1.0"), dpkg("CorpPaint", "1.0"),
                 unclassified("tool-00", source="dpkg"))
    for name, category in (("CorpDraw", "business_app"), ("CorpCalc", "business_app"), ("CorpPaint", "business_app"), ("CorpPaint", "needs_review")):
        site.classify(name, category)
    site.preapprove(product("CorpDraw"))
    tools = [unclassified(f"tool-{number:02d}") for number in range(TOOLS)]
    site.install("win1", *tools, unclassified(HTML), unclassified(QUOTED), unclassified(LONG, "9" * 250), sources=("win_registry",))
    site.install("win2", tools[-1], unclassified("tool-00", "2.0"), sources=("win_registry",))
    asset = {"asset_no": "IT-0003", "kind": "virtual", "host_id": "app3", "primary_owner": "홍길동", "secondary_owner": "김부관"}
    assert site.post("alice", "/v1/assets", asset).status_code == 201
    site.requested("kim", "app2", DESK)
    with serving(site.client.app) as site.base:
        yield site


def rows(page, table: str):
    return page.get_by_role("region", name=table, exact=True).locator("tbody > tr:not(.expanded-detail-row)")


def unapproved(page):
    return rows(page, "승인 없이 쓰는 소프트웨어 집계")


def expiring(page):
    return rows(page, "곧 끝나는 승인 목록")


def total(page):
    return page.locator(".grid-toolbar-count").first


def rewrite(page, path: str, **fields) -> None:
    """목록의 행마다 이 값을 넣어 보낸다."""
    def answer(route):
        response = route.fetch()
        found = response.json()
        route.fulfill(response=response, json={**found, "items": [{**item, **fields} for item in found["items"]]})

    page.route(f"**/v1/{path}?*", answer)


def host_chooser(page):
    """제품 목록에 하나만 남은 제품의 '사용 승인 요청'을 눌러 연, 신청할 호스트를 고르는 창"""
    page.get_by_role("button", name="사용 승인 요청", exact=True).click()
    return page.get_by_role("dialog", name="호스트별 사용 승인 요청")


def expand(page, name: str):
    """소프트웨어 한 줄을 펼쳐 나온 설치 호스트의 행들"""
    unapproved(page).get_by_role("button", name=name, exact=True).click()
    return rows(page, f"{name} 설치 호스트")


def test_a_reader_finds_every_host_that_uses_software_without_an_approval(office, make_page):
    page = make_page(token(office, "read"))
    open_route(page, office.base, f"{UNAPPROVED}?category=business_app")
    expect(unapproved(page).locator("td:first-child")).to_have_text(["CorpCalc", "CorpDesk", "CorpNotes"])       # 사전 허용한 CorpDraw 는 없다
    expect(page.locator(".hint").first).to_have_text(re.compile("행을 펼치면 설치된 호스트가 나옵니다.$"))              # 조회 역할은 신청할 수 없다
    expect(unapproved(page).nth(1).locator("td")).to_have_text(["CorpDesk", "dpkg · amd64", "Example", "업무용 앱", "1", "1"])
    hosts = expand(page, "CorpDesk")
    expect(hosts.locator("td")).to_have_text(["app3.example", "IT-0003", "정홍길동부김부관", "1.0"])
    expect(hosts.get_by_role("link", name="app3.example")).to_have_attribute(
        "href", "#/hosts/app3?section=software&software_q=CorpDesk&return=%23%2Fbusiness-apps%2Funapproved%3Fcategory%3Dbusiness_app")
    expect(page.locator("#app").get_by_role("button", name=re.compile("중앙 허용|분류 편집"))).to_have_count(0)  # 조회 역할이 할 수 없는 일은 보이지 않는다
    assert page.problems == []


def test_unapproved_software_is_filtered_and_exported_as_shown(office, make_page):
    page = make_page(token(office, "read"))
    open_route(page, office.base, UNAPPROVED)
    expect(total(page)).to_have_text(f"{UNCLASSIFIED + BUSINESS}개")
    choose_grid_option(page, "분류 필터", "분류 확인 필요")
    expect(total(page)).to_have_text(f"{UNCLASSIFIED}개")
    choose_grid_option(page, "서버 필터", "win2.example")
    settle(page)
    page.get_by_role("searchbox", name="승인 없이 쓰는 소프트웨어 검색").fill(f"tool-{TOOLS - 1}")
    expect(unapproved(page).locator("td")).to_have_text([f"tool-{TOOLS - 1}", "win_registry · x64", "미기록", "분류 확인 필요", "1", "1"])
    expect(expand(page, f"tool-{TOOLS - 1}").locator("td:first-child")).to_have_text(["win2.example"])           # 고른 서버만 펼친다
    assert hash_query(page) == {"category": ["needs_review"], "host": ["win2"], "q": [f"tool-{TOOLS - 1}"]}
    for button, filename, column, value in (("CSV 내보내기", "unapproved-software.csv", "host_count", "1"),
                                            ("호스트별 CSV", "unapproved-software-hosts.csv", "hostname", "win2.example")):
        with page.expect_download() as saved:
            page.get_by_role("button", name=button).click()
        assert saved.value.suggested_filename == filename
        [row] = csv.DictReader(Path(saved.value.path()).read_text(encoding="utf-8-sig").splitlines())           # 화면의 조건과 같은 한 줄
        assert (row["name"], row[column]) == (f"tool-{TOOLS - 1}", value)


def test_the_same_name_from_another_source_lists_its_own_hosts(office, make_page):
    """출처가 다르면 다른 제품이고, 버전만 다르면 같은 제품이다."""
    page = make_page(token(office, "read"))
    open_route(page, office.base, f"{UNAPPROVED}?q=tool-00")
    expect(unapproved(page).locator("td:nth-child(2)")).to_have_text(["dpkg · x64", "win_registry · x64"])
    expect(unapproved(page).locator("td:nth-child(5)")).to_have_text(["1", "2"])
    for toggle, installed in zip(unapproved(page).get_by_role("button").all(), (["app3.example", "1.0"], ["win1.example", "1.0", "win2.example", "2.0"])):
        toggle.click()
        expect(page.locator(".expanded-detail-row").locator("td:first-child, td:nth-child(4)").filter(has_not=page.locator("table"))).to_have_text(installed)
        toggle.click()


def test_sorting_unapproved_software_covers_every_page(office, make_page):
    page = make_page(token(office, "read"))
    open_route(page, office.base, f"{UNAPPROVED}?category=needs_review")
    expect(unapproved(page)).to_have_count(50)
    choose_grid_option(page, "표 정렬 기준", "호스트 수 ↓")
    expect(unapproved(page).nth(1)).to_contain_text(f"tool-{TOOLS - 1}")                                        # 이름순으로는 둘째 쪽에 있다
    page.get_by_role("button", name="다음", exact=True).click()
    expect(unapproved(page)).to_have_count(UNCLASSIFIED - 50)
    asked = {"category": ["needs_review"], "sort": ["hosts"], "direction": ["desc"], "page": ["2"]}
    assert hash_query(page) == asked
    page.reload()
    expect(unapproved(page)).to_have_count(UNCLASSIFIED - 50)
    expect(grid_trigger(page, "표 정렬 기준", "호스트 수 ↓")).to_be_visible()


def test_sorting_the_products_covers_every_page(office, make_page):
    page = make_page(token(office, "read"))
    open_route(page, office.base, "#/business-apps")
    products = rows(page, "표 데이터")
    expect(products).to_have_count(50)
    expect(page.locator("thead button.sort")).to_have_text(["제품", "분류", "설치 / 호스트 / 버전"])
    choose_grid_option(page, "표 정렬 기준", "설치 / 호스트 / 버전 ↓")
    expect(products.locator("td:first-child")).to_contain_text(["CorpDesk", "CorpNotes", "tool-00", f"tool-{TOOLS - 1}"])  # 이름순으로는 둘째 쪽에 있다
    page.get_by_role("button", name="다음", exact=True).click()
    expect(products).not_to_have_count(50)
    assert hash_query(page) == {"sort": ["installs"], "direction": ["desc"], "page": ["2"]}


def test_sorting_the_allowed_software_covers_every_page(tmp_path, make_page):
    site = past_office(tmp_path, days_ago=1)
    for number in range(55):
        site.clock.advance(seconds=1)
        site.preapprove(product(f"kit-{number:02d}"))
    with serving(site.client.app) as base:
        page = make_page(token(site, "read"))
        open_route(page, base, "#/business-apps/allowlist")
        allowed = rows(page, "표 데이터")
        expect(allowed).to_have_count(50)
        expect(page.locator("thead button.sort")).to_have_text(["패키지명", "출처", "아키텍처", "등록자", "등록일"])
        page.get_by_role("button", name=re.compile("^등록일 정렬")).click()
        expect(allowed.first).to_contain_text("kit-54")                                                         # 이름순으로는 둘째 쪽에 있다
        page.get_by_role("button", name="다음", exact=True).click()
        expect(allowed.locator("td:first-child")).to_have_text([f"kit-{number:02d}" for number in range(4, -1, -1)])
        assert hash_query(page) == {"sort": ["registered_at"], "direction": ["desc"], "page": ["2"]}


def test_an_administrator_goes_on_to_request_the_software_on_that_host(office, make_page):
    page = make_page(token(office, "alice"))
    open_route(page, office.base, UNAPPROVED)
    expect(page.locator(".hint").first).to_contain_text("거기서 승인을 신청할 수 있습니다.")
    expand(page, "CorpNotes").get_by_role("link", name="app3.example에서 CorpNotes 승인 신청").click()
    expect(page.get_by_role("heading", name="app3.example")).to_be_visible()
    shown = page.locator(".software-table tbody tr")
    expect(shown).to_have_count(1)
    shown.get_by_role("checkbox", name="CorpNotes 2.0 선택", exact=True).check()
    page.get_by_role("button", name="선택 항목 승인 요청").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_label("요청 사유").fill("회의록 작성에 필요합니다.")
    dialog.get_by_role("button", name="승인 요청 제출").click()
    expect(page.locator(".batch-item-table")).to_contain_text("CorpNotes")
    assert page.problems == []


def test_software_without_a_version_can_be_requested(tmp_path, make_page):
    """승인은 제품에 붙으므로 버전을 몰라도 신청한다. 막으면 버전을 적지 않는 앱은 영영 승인을 받지 못한다."""
    site = past_office(tmp_path, days_ago=1)
    site.install("win1", unclassified("Portable", ""), sources=("win_registry",))
    with serving(site.client.app) as base:
        page = make_page(token(site, "alice"))
        open_route(page, base, f"{UNAPPROVED}?q=Portable")
        hosts = expand(page, "Portable")
        expect(hosts.locator("td:nth-child(4)")).to_have_text("버전 미기록")
        expect(hosts.get_by_role("link", name="win1.example에서 Portable 승인 신청")).to_be_visible()
        open_route(page, base, "#/business-apps?q=Portable")
        chooser = host_chooser(page)
        expect(chooser.get_by_role("listitem")).to_have_text(["win1.example · 자산 미등록 · 설치 버전 미기록"])
        chooser.get_by_role("link", name="win1.example").click()
        expect(page.get_by_role("heading", name="win1.example")).to_be_visible()
        expect(page.locator(".software-table").get_by_role("checkbox", name=re.compile("^Portable"))).to_be_enabled()


def test_allowing_a_product_takes_it_off_the_list(office, make_page):
    page = make_page(token(office, "alice"))
    open_route(page, office.base, f"{UNAPPROVED}?q=CorpCalc")
    page.get_by_role("button", name="CorpCalc 중앙 허용 등록", exact=True).click()
    dialog = page.get_by_role("dialog", name="중앙 사전 허용 등록")
    for label, value in (("패키지명", "CorpCalc"), ("출처", "dpkg"), ("아키텍처", "amd64")):
        expect(dialog.get_by_label(label, exact=True)).to_have_value(value)
        expect(dialog.get_by_label(label, exact=True)).not_to_be_editable()          # 고른 행이 아닌 다른 제품을 허용하지 않는다
    expect(dialog).to_contain_text("CorpCalc · 현재 설치된 호스트 1대")
    dialog.get_by_role("button", name="사전 허용 등록").click()
    expect(page.locator(".empty")).to_have_text("조건에 맞는 소프트웨어가 없습니다.")
    expect(page.locator(".feedback")).to_contain_text("CorpCalc 제품을 중앙 허용 목록에 등록했습니다.")
    expect(page.get_by_role("region", name="승인 없이 쓰는 소프트웨어 집계")).to_be_focused()    # 누른 단추는 행과 함께 사라졌다
    assert hash_query(page) == {"q": ["CorpCalc"]}


def test_classifying_a_product_does_not_move_the_focus_to_the_next_one(office, make_page):
    """분류로 거른 목록에서 그 분류를 바꾸면 행이 사라진다. 다음 제품의 '분류 편집'에 초점이 있으면 이어서 누를 때 다른 제품을 고친다."""
    office.install("next1", *(unclassified(f"CorpNext-{number}") for number in range(2)), sources=("win_registry",))
    page = make_page(token(office, "alice"))
    open_route(page, office.base, "#/business-apps?q=CorpNext&category=needs_review")
    page.locator("tbody tr", has_text="CorpNext-0").get_by_role("button", name="분류 편집").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_label("분류", exact=True).select_option("업무용 앱")
    dialog.get_by_label("관리자 분류 근거").fill("설계팀이 쓰는 앱입니다.")
    dialog.get_by_role("button", name="분류 저장").click()
    expect(page.locator("tbody tr")).to_have_count(1)
    expect(page.get_by_role("region", name="표 데이터")).to_be_focused()


def test_a_lost_answer_is_settled_by_the_list_once_the_window_is_closed(office, make_page):
    """저장됐는데 답만 잃으면 창에는 실패로 보인다. 닫은 뒤의 목록까지 그대로면 모든 호스트에 허용한 것을 모른다."""
    def lose(answer: str) -> None:
        page.get_by_role("dialog").get_by_role("button", name=answer).click()
        expect(page.get_by_role("dialog").get_by_role("alert")).to_contain_text("서버에 연결할 수 없습니다")
        page.keyboard.press("Escape")

    page = make_page(token(office, "alice"))
    page.on("dialog", lambda question: question.accept())             # 쓰던 근거를 지우고 닫는다
    for address in ("**/v1/software-preapprovals", "**/v1/software-products/classification"):
        page.route(address, lambda route: (route.fetch(), route.abort()))
    office.install("lost1", unclassified("CorpSketch"), unclassified("CorpDraft"), sources=("win_registry",))
    open_route(page, office.base, f"{UNAPPROVED}?host=lost1&sort=name")
    expect(unapproved(page)).to_have_count(2)
    page.get_by_role("button", name="CorpDraft 분류 편집", exact=True).click()
    page.get_by_role("dialog").get_by_label("분류", exact=True).select_option("업무용 앱")
    page.get_by_role("dialog").get_by_label("관리자 분류 근거").fill("설계팀이 쓰는 앱입니다.")
    lose("분류 저장")
    expect(unapproved(page).first.locator("td").nth(3)).to_have_text("업무용 앱")
    page.get_by_role("button", name="CorpDraft 중앙 허용 등록", exact=True).click()
    lose("사전 허용 등록")
    expect(unapproved(page)).to_have_count(1)
    expect(page.get_by_role("region", name="승인 없이 쓰는 소프트웨어 집계")).to_be_focused()

    open_route(page, office.base, "#/business-apps/allowlist?q=CorpLost")
    page.get_by_role("button", name="사전 허용 등록").click()
    for label, value in (("패키지명", "CorpLost"), ("출처", "dpkg")):
        page.get_by_role("dialog").get_by_label(label, exact=True).fill(value)
    lose("사전 허용 등록")
    expect(page.locator("tbody tr")).to_contain_text("CorpLost")

    open_route(page, office.base, "#/hosts/lost1?section=software")
    sketch = page.locator("tbody tr", has_text="CorpSketch")
    allow = sketch.get_by_role("button", name=re.compile("중앙 사전 허용$"))
    page.route("**/software-summary", lambda route: route.abort(), times=1)
    allow.click()
    with page.expect_event("requestfailed", lambda request: "software-summary" in request.url):
        lose("사전 허용 등록")
    settle(page)
    expect(allow).to_be_focused()                                     # 창을 닫을 때도 끊겨 있으면 보던 화면을 그대로 둔다
    allow.click()
    lose("사전 허용 등록")
    expect(sketch).to_contain_text("중앙 사전 허용")
    expect(allow).to_have_count(0)


def test_a_button_that_went_away_behind_the_window_does_not_break_what_follows(office, make_page):
    """답을 잃고 닫은 뒤 목록이 오기 전에 같은 단추를 다시 누르면, 창이 열린 사이에 그 단추가 사라진다. 이어서 창을 닫으면 오류로 멈추고 초점을 잃었다."""
    def refused(why: str) -> None:
        page.get_by_role("dialog").get_by_role("button", name="사전 허용 등록").click()
        expect(page.get_by_role("dialog").get_by_role("alert")).to_contain_text(why)
        with page.expect_request("**/software-summary"):
            page.keyboard.press("Escape")
        expect(page.get_by_role("dialog")).to_have_count(0)

    page, waiting = make_page(token(office, "alice")), []
    page.route("**/v1/software-preapprovals", lambda route: (route.fetch(), route.abort()), times=1)
    office.install("lost3", unclassified("CorpModel"), sources=("win_registry",))
    open_route(page, office.base, "#/hosts/lost3?section=software")
    row = page.locator("tbody tr", has_text="CorpModel")
    allow = row.get_by_role("button", name=re.compile("중앙 사전 허용$"))
    page.route("**/software-summary", waiting.append)
    allow.click()
    refused("서버에 연결할 수 없습니다")
    allow.click()
    waiting.pop().continue_()                                         # 앞의 창을 닫을 때 물은 답이 이제야 왔다
    expect(row).to_contain_text("중앙 사전 허용")
    refused("이미 중앙 허용 목록에 등록된 소프트웨어입니다.")
    waiting.pop().continue_()
    expect(row.get_by_role("link", name="CorpModel")).to_be_focused()


def test_a_late_answer_does_not_take_back_what_was_allowed_after_it(office, make_page):
    """허용할 때마다 그 서버의 목록을 다시 묻는다. 앞에 물은 답이 늦게 오면 그사이 허용한 제품이 허용 전으로 보인다."""
    def allow(name: str) -> None:
        buttons(name).click()
        page.get_by_role("dialog").get_by_role("button", name="사전 허용 등록").click()

    def buttons(name: str):
        return page.locator("tbody tr", has_text=name).get_by_role("button", name=re.compile("중앙 사전 허용$"))

    page = make_page(token(office, "alice"))
    office.install("late1", unclassified("CorpFirst"), unclassified("CorpSecond"), sources=("win_registry",))
    open_route(page, office.base, "#/hosts/late1?section=software")
    with held_answer(page, "**/software-summary") as release:
        allow("CorpFirst")
    allow("CorpSecond")
    expect(buttons("CorpSecond")).to_have_count(0)
    release()
    expect(buttons("CorpSecond")).to_have_count(0)


@pytest.mark.parametrize("meanwhile", ["lost", "released"])
def test_an_entry_that_is_no_longer_allowed_leaves_the_list(office, make_page, meanwhile):
    """해제되고 답만 잃었거나 다른 관리자가 먼저 해제했다. 실패했다고만 하고 줄을 남기면 아직 모든 호스트에 허용된 줄 안다."""
    entry = office.preapprove(product("CorpGone"))
    page = make_page(token(office, "alice"))
    page.on("dialog", lambda question: question.accept())
    open_route(page, office.base, "#/business-apps/allowlist?q=CorpGone")
    if meanwhile == "lost":
        page.route(f"**/v1/software-preapprovals/{entry}", lambda route: (route.fetch(), route.abort()))
    else:
        assert office.client.delete(f"/v1/software-preapprovals/{entry}", headers=office.headers("bob")).status_code == 200
    page.get_by_role("button", name="허용 해제").click()
    expect(page.locator(".feedback")).to_contain_text("서버에 연결할 수 없습니다" if meanwhile == "lost" else "유효한 중앙 허용 항목을 찾을 수 없습니다.")
    expect(page.locator(".empty")).to_have_text("조건에 맞는 중앙 사전 허용 항목이 없습니다.")
    expect(page.get_by_role("region", name="표 데이터")).to_be_focused()


def test_a_classification_whose_answer_was_lost_is_finished_by_another_try(office, make_page):
    """저장은 됐고 답만 잃었다. 다시 누르면 다른 관리자가 바꿨다고 해, 창을 닫고 다시 써야 하는 줄 알았다."""
    page = make_page(token(office, "alice"))
    page.route("**/v1/software-products/classification", lambda route: (route.fetch(), route.abort()), times=1)
    office.install("lost2", unclassified("CorpPaint"), sources=("win_registry",))
    open_route(page, office.base, f"{UNAPPROVED}?host=lost2")
    page.get_by_role("button", name="CorpPaint 분류 편집", exact=True).click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_label("분류", exact=True).select_option("업무용 앱")
    dialog.get_by_label("관리자 분류 근거").fill("설계팀이 쓰는 앱입니다.")
    dialog.get_by_role("button", name="분류 저장").click()
    expect(dialog.get_by_role("alert")).to_contain_text("서버에 연결할 수 없습니다")
    dialog.get_by_role("button", name="분류 저장").click()
    expect(dialog).to_have_count(0)
    expect(page.locator(".feedback")).to_contain_text("CorpPaint 분류를 저장했습니다.")
    expect(unapproved(page).first.locator("td").nth(3)).to_have_text("업무용 앱")


def test_a_late_answer_does_not_replace_the_classification_being_written(office, make_page):
    """앞서 누른 단추의 답이 늦게 오면, 그사이 연 다른 제품의 창이 바뀌어 적던 분류와 근거가 앞 제품에 저장될 뻔했다."""
    page, waiting = make_page(token(office, "alice")), []
    open_route(page, office.base, "#/business-apps?q=tool-0")
    page.route("**/v1/software-products/classification?*name=tool-01&*", waiting.append)

    def edit(name: str) -> None:
        page.locator("tbody tr", has=page.get_by_role("link", name=name, exact=True)).get_by_role("button", name="분류 편집").click()

    edit("tool-01")
    edit("tool-02")
    evidence = page.get_by_role("dialog", name="tool-02 분류", exact=True).get_by_label("관리자 분류 근거")
    evidence.fill("tool-02 는 회계팀이 쓰는 앱입니다.")
    wait_until(page, lambda: waiting)
    with page.expect_response(waiting[0].request.url):
        waiting[0].continue_()
    page.wait_for_timeout(300)
    expect(page.get_by_role("dialog")).to_have_count(1)
    expect(evidence).to_have_value("tool-02 는 회계팀이 쓰는 앱입니다.")


def test_an_unclassified_app_is_classified_in_place(office, make_page):
    """이미 분류한 적이 있는 제품도 저장된다. 창을 열 때 읽은 개정을 보내지 않으면 서버가 충돌로 거절한다."""
    page = make_page(token(office, "alice"))
    open_route(page, office.base, f"{UNAPPROVED}?q=CorpPaint")
    expect(unapproved(page).locator("td").nth(3)).to_have_text("분류 확인 필요")
    page.get_by_role("button", name="CorpPaint 분류 편집", exact=True).click()
    dialog = page.get_by_role("dialog", name="CorpPaint 분류")
    expect(dialog.get_by_label("관리자 분류 근거")).to_have_value("제품과 사용 범위를 확인했습니다.")
    expect(dialog).to_contain_text("최근 변경 alice")
    dialog.get_by_label("분류", exact=True).select_option("업무용 앱")
    dialog.get_by_role("button", name="분류 저장").click()
    expect(dialog).to_have_count(0)
    expect(unapproved(page).locator("td").nth(3)).to_have_text("업무용 앱")


def test_a_shared_administrator_token_is_told_why_it_cannot_preapprove(office, make_page):
    page = make_page(token(office, "admin"))
    for address, work in (("#/business-apps", "분류와 버전 정책, 중앙 허용은"), ("#/business-apps/allowlist", "등록·해제는"), (f"{UNAPPROVED}?q=CorpDesk", "중앙 허용과 분류는")):
        open_route(page, office.base, address)
        expect(page.locator("#app").get_by_role("button", name=re.compile("허용 등록|허용 해제|분류 편집|버전 정책"))).to_have_count(0)
        expect(page.locator("#app")).to_contain_text(f"{work} 관리자 개인 계정으로 로그인한 뒤 할 수 있습니다.")
    expect(expand(page, "CorpDesk").get_by_role("link", name=re.compile("승인 신청$"))).to_have_count(1)          # 신청은 공용 토큰으로도 할 수 있다


def test_an_assignee_opens_only_the_ending_approvals_of_assigned_hosts(office, make_page):
    page = make_page(token(office, "kim"))
    open_route(page, office.base, "#/sw-requests")
    page.get_by_role("link", name="곧 끝나는 승인", exact=True).click()
    settle(page)
    expect(page.get_by_label("현재 위치")).to_have_text("SW 사용 신청/곧 끝나는 승인")
    expect(page.get_by_role("link", name="← SW 사용 신청")).to_have_attribute("href", "#/sw-requests")
    for closed in (UNAPPROVED, "#/business-apps", "#/business-apps/allowlist"):
        page.goto(fresh_url(office.base, closed))
        expect(page).to_have_url(re.compile("#/overview$"))


def test_the_soonest_ending_approvals_come_first_and_show_what_to_do(office, make_page):
    page = make_page(token(office, "alice"), timezone_id="Asia/Seoul")
    open_route(page, office.base, EXPIRING)
    expect(expiring(page).locator("td:first-child")).to_have_text(["app1.example", "app1.example", "app2.example"])
    expect(expiring(page).locator("td:nth-child(2)")).to_contain_text(["CorpNotes", "CorpDesk", "CorpDesk"])
    ends = expiring(page).locator("td:nth-child(4)")
    expect(ends).to_contain_text(["5일 남음", "10일 남음", "20일 남음"])
    until = office.get("alice", "/v1/software-approvals/expiring")["items"][0]["approval_until"]
    shown = datetime.fromisoformat(until).astimezone(ZoneInfo("Asia/Seoul")).strftime("%Y-%m-%d %H:%M")
    expect(ends.nth(0).locator("time")).to_have_text(shown)
    actions = expiring(page).locator("td:last-child")
    expect(actions.nth(0).get_by_role("link")).to_have_text(["갱신 신청"])
    expect(actions.nth(2).get_by_role("link")).to_have_text([re.compile(r"^접수 · SW-\d{6}$")])                  # 이미 신청한 것은 다시 신청하지 않는다
    actions.nth(2).get_by_role("link").click()
    expect(page.locator(".batch-item-table")).to_contain_text("CorpDesk")
    assert page.problems == []


@pytest.mark.parametrize("later, left", [(5, "하루 안에 끝남"), (6, "끝남")])
def test_an_approval_that_is_about_to_end_does_not_show_zero_days(office, make_page, later, left):
    page = make_page(token(office, "read"))
    page.clock.set_fixed_time(datetime.now(timezone.utc) + timedelta(days=later))                               # 서버의 시각은 그대로다
    open_route(page, office.base, EXPIRING)
    expect(expiring(page).first.locator("td:nth-child(4) .batch-item-sub")).to_have_text(left)


def test_a_requester_sees_only_the_state_of_their_own_request(office, make_page):
    """lee 가 신청한 CorpNotes 도 kim 의 호스트에 있어 목록에 나오지만, 누가 어떻게 신청했는지는 보이지 않는다."""
    page = make_page(token(office, "kim"))
    open_route(page, office.base, EXPIRING)
    expect(expiring(page)).to_have_count(3)
    expect(expiring(page).nth(0).locator("td:last-child")).to_have_text("갱신 신청")
    expect(expiring(page).nth(2).locator("td:last-child")).to_have_text(re.compile("^접수 · SW-"))
    expect(page.locator("#app").get_by_role("link", name="IT-0003")).to_have_count(0)
    page = make_page(token(office, "lee"))
    open_route(page, office.base, EXPIRING)
    expect(expiring(page).locator("td:first-child")).to_have_text(["app1.example", "app1.example"])


def test_a_reader_sees_when_approvals_end_but_no_request_controls(office, make_page):
    page = make_page(token(office, "read"))
    open_route(page, office.base, EXPIRING)
    expect(expiring(page)).to_have_count(3)
    expect(page.get_by_role("columnheader")).to_have_text(["호스트", "소프트웨어", "설치 버전", "승인 만료", "담당자(정/부)"])
    expect(page.get_by_role("link", name=re.compile("갱신 신청"))).to_have_count(0)


def test_expiring_approvals_are_filtered_sorted_and_exported_as_shown(office, make_page):
    page = make_page(token(office, "alice"))
    open_route(page, office.base, EXPIRING)
    choose_grid_option(page, "기간 필터", "14일 안")
    expect(expiring(page)).to_have_count(2)
    choose_grid_option(page, "표 정렬 기준", "소프트웨어 ↑")
    expect(expiring(page).locator("td:nth-child(2)")).to_contain_text(["CorpDesk", "CorpNotes"])
    page.get_by_role("searchbox", name="곧 끝나는 승인 검색").fill("notes")
    expect(expiring(page)).to_have_count(1)
    asked = {"days": ["14"], "sort": ["name"], "direction": ["asc"], "q": ["notes"]}
    assert hash_query(page) == asked
    assert csv_query(page) == {**asked, "format": ["csv"]}
    page.reload()
    expect(expiring(page)).to_have_count(1)
    expect(grid_trigger(page, "기간 필터", "14일 안")).to_be_visible()


@pytest.mark.parametrize("address, chosen", [
    *((f"{EXPIRING}?{query}", ("기간 필터", "30일 안")) for query in ("days=0", "days=abc", "days=3650", "sort=owner&direction=desc")),
    (f"{UNAPPROVED}?category=os_package&q=Corp", ("분류 필터", "모든 분류")), ("#/business-apps?category=nope&q=Corp", ("업무용 앱 분류", "모든 분류"))])
def test_an_address_with_an_unknown_filter_or_order_opens_the_usual_list(office, make_page, address, chosen):
    page = make_page(token(office, "alice"))
    open_route(page, office.base, address)
    expect(page.locator(".data-grid tbody tr").first).to_be_visible()
    expect(grid_trigger(page, *chosen)).to_be_visible()


def test_the_renewal_link_leads_to_a_request_that_can_be_sent(office, make_page):
    page = make_page(token(office, "kim"))
    open_route(page, office.base, EXPIRING)
    page.get_by_role("link", name="app1.example CorpDesk 갱신 신청", exact=True).click()
    expect(page.get_by_role("heading", name="app1.example")).to_be_visible()
    chosen = page.get_by_role("checkbox", name="CorpDesk 1.0 선택", exact=True)
    expect(page.locator(".software-table tbody tr")).to_have_count(1)
    expect(chosen).to_be_enabled()


def test_a_period_in_which_no_approval_ends_says_so(site, make_page):
    page = make_page()
    open_route(page, site.base, EXPIRING)
    expect(page.locator(".empty")).to_have_text("이 기간에 끝나는 승인이 없습니다.")


def test_hosts_to_choose_from_come_by_name_and_those_with_the_same_name_are_told_apart(office, make_page):
    def same_name(route):
        response = route.fetch()
        detail = response.json()
        route.fulfill(response=response, json={**detail, "hosts": [{**row, "hostname": "web02" if row["host_id"] == "app1" else "web01"} for row in detail["hosts"]]})

    page = make_page(token(office, "alice"))
    page.route("**/v1/software/CorpDesk?*", same_name)
    open_route(page, office.base, "#/business-apps?q=CorpDesk")
    expect(host_chooser(page).get_by_role("link")).to_have_text(["web01 (app2)", "web01 (app3)", "web02"])         # 받은 순서는 기계 ID 순이다


def test_choosing_a_host_shows_progress_and_can_be_tried_again(office, make_page):
    """많은 호스트에 설치된 제품은 답이 늦다. 아무 표시가 없으면 단추가 듣지 않는 줄 알고 다시 누른다."""
    page, waiting, asked = make_page(token(office, "alice")), [], []
    open_route(page, office.base, "#/business-apps?q=CorpDesk")
    page.on("request", lambda request: asked.append(urlparse(request.url).path))
    page.route("**/v1/software/CorpDesk?*", waiting.append)
    chooser = host_chooser(page)
    expect(chooser.get_by_role("status")).to_have_text("설치된 호스트를 불러오는 중…")
    wait_until(page, lambda: waiting)
    waiting.pop().fulfill(status=503, json={"detail": "잠시 뒤 다시 시도하세요."})
    expect(chooser.get_by_role("alert")).to_contain_text("설치된 호스트를 불러오지 못했습니다: 잠시 뒤 다시 시도하세요.")
    page.unroute("**/v1/software/CorpDesk?*")
    chooser.get_by_role("button", name="다시 시도").click()
    expect(chooser.get_by_role("listitem")).to_have_text(["app1.example · 자산 미등록 · 설치 버전 1.0", "app2.example · 자산 미등록 · 설치 버전 1.0",
                                                          "app3.example · IT-0003 · 설치 버전 1.0"])
    expect(chooser.get_by_role("link", name="app1.example")).to_be_focused()     # 창이 열린 채로 '취소'에 남으면 Enter 가 창을 닫는다
    assert "/v1/hosts" not in asked                                          # 서버가 많으면 몇 MB 다
    chooser.get_by_role("link", name="app3.example").click()
    expect(page.get_by_role("heading", name="app3.example")).to_be_visible()
    expect(page.get_by_role("checkbox", name="CorpDesk 1.0 선택", exact=True)).to_be_enabled()


def test_blanks_are_not_taken_for_values(office, make_page):
    page = make_page(token(office, "alice"))
    open_route(page, office.base, "#/business-apps/allowlist")
    page.get_by_role("button", name="사전 허용 등록").click()
    dialog = page.get_by_role("dialog", name="중앙 사전 허용 등록")
    for label, value in (("패키지명", "corp-tool"), ("출처", "  "), ("아키텍처", " ")):
        dialog.get_by_label(label, exact=True).fill(value)
    dialog.get_by_role("button", name="사전 허용 등록").click()
    expect(dialog.get_by_role("alert")).to_have_text("빈칸만 적은 칸이 있습니다: 출처")


@pytest.mark.parametrize("width", [1360, 390])
def test_hostile_names_stay_inside_their_cells(office, make_page, width):
    page = make_page(token(office, "alice"), width=width)
    open_route(page, office.base, f"{UNAPPROVED}?host=win1&sort=name&direction=desc")
    for name in (LONG, HTML, QUOTED):
        page.get_by_role("searchbox", name="승인 없이 쓰는 소프트웨어 검색").fill(name[:200])
        expect(unapproved(page)).to_have_count(1)
        hosts = expand(page, name)
        expect(hosts).to_have_count(1)
        assert spilled_cells(page) == [] and hidden_details(page) == []
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert page.locator("#app img").count() == 0 and page.problems == []


@pytest.mark.parametrize(("address", "path"), [
    ("#/business-apps", "software-products"), (EXPIRING, "software-approvals/expiring"), ("#/business-apps/allowlist", "software-preapprovals"),
], ids=["products", "expiring", "allowlist"])
def test_one_long_name_does_not_push_the_other_columns_away(office, make_page, address, path):
    """이름과 버전은 호스트가 보낸 대로 512자, 256자까지 온다. 띄어쓰기가 없으면 줄을 바꿀 자리도 없다."""
    page = make_page(token(office, "alice"))
    rewrite(page, path, name="n" * 512, versions=["9" * 256], product_name="")
    open_route(page, office.base, address)
    expect(page.locator("#app tbody").first).to_contain_text("n" * 512)
    assert page.locator("#app .table-wrap > .scroll").evaluate("(box) => box.scrollWidth - box.clientWidth") == 0
    assert spilled_cells(page) == []


@pytest.mark.parametrize("route, path, title", [(UNAPPROVED, "**/software-approvals/unapproved?*", "승인 없이 쓰는 소프트웨어"),
                                                (EXPIRING, "**/software-approvals/expiring?*", "곧 끝나는 승인")])
def test_a_list_that_fails_while_refreshing_says_so_and_keeps_the_controls(office, make_page, route, path, title):
    page = make_page(token(office, "alice"))
    open_route(page, office.base, route)
    page.route(path, lambda call: call.abort())
    page.get_by_role("searchbox", name=f"{title} 검색").fill("corp")
    expect(page.locator("#app").get_by_role("alert")).to_contain_text("서버에 연결할 수 없습니다")
    expect(total(page)).to_have_count(0)                                        # 앞의 검색어로 센 수다
    page.unroute(path)
    page.get_by_role("searchbox", name=f"{title} 검색").fill("corpdesk")
    expect(page.locator("#app").get_by_role("alert")).to_have_count(0)


def test_asking_again_shows_that_it_is_being_asked(office, make_page):
    """실패한 문구가 그대로 있으면 눌리지 않은 줄 알고 또 누른다. 누를 때마다 처음부터 다시 물어 늦은 답을 영영 받지 못한다."""
    page, waiting, path = make_page(token(office, "alice")), [], "**/software-approvals/unapproved?*"
    open_route(page, office.base, UNAPPROVED)
    page.route(path, waiting.append)
    page.route(path, lambda call: call.abort(), times=1)
    page.get_by_role("searchbox", name="승인 없이 쓰는 소프트웨어 검색").fill("corpdesk")
    alert = page.locator("#app").get_by_role("alert")
    for answer in (lambda call: call.abort(), lambda call: call.continue_()):
        expect(alert).to_contain_text("서버에 연결할 수 없습니다")
        with page.expect_request(path):
            alert.get_by_role("button", name="다시 시도").click()
        expect(page.locator("#app").get_by_text("불러오는 중…", exact=True)).to_be_visible()
        expect(alert).to_have_count(0)
        answer(waiting.pop())
        # 기다리는 동안 누른 단추가 사라졌다. 그 자리에 온 것에서 이어서 쓴다
        expect(alert.get_by_role("button").or_(page.get_by_role("region", name="승인 없이 쓰는 소프트웨어 집계"))).to_be_focused()
    expect(unapproved(page)).to_have_count(1)
    expect(total(page)).to_have_text("1개")


@pytest.mark.parametrize(("address", "path", "change"), [
    (f"{UNAPPROVED}?q=없는-이름", "software-approvals/unapproved",
     lambda page: page.get_by_role("searchbox", name="승인 없이 쓰는 소프트웨어 검색").fill("")),
    (f"{EXPIRING}?days=7&q=CorpDesk", "software-approvals/expiring", lambda page: choose_grid_option(page, "기간 필터", "30일 안")),
], ids=["cleared", "widened"])
def test_an_empty_answer_says_nothing_about_the_next_condition(office, make_page, address, path, change):
    """검색을 지우거나 기간을 늘리면, 답이 오기 전까지 앞의 빈 결과를 두고 '승인 없이 쓰는 소프트웨어가 없습니다' 라고 했다."""
    page, waiting = make_page(token(office, "alice")), []
    open_route(page, office.base, address)
    empty = page.locator("#app .empty")
    expect(empty).to_contain_text("조건에 맞는")
    page.route(f"**/v1/{path}?*", waiting.append)
    with page.expect_request(f"**/v1/{path}?*"):
        change(page)
    expect(page.locator("#app").get_by_text("불러오는 중…", exact=True)).to_be_visible()
    expect(empty).to_have_count(0)
    expect(total(page)).to_have_count(0)
    waiting.pop().continue_()
    expect(page.locator("#app tbody tr").first).to_be_visible()
    expect(total(page)).to_be_visible()


def test_pages_of_an_unfolded_row_are_turned_without_waiting_for_each_answer(office, make_page):
    """제자리에서 바뀌는 쪽이라 기다리는 동안 단추를 막으면, 키보드로 넘기던 사람의 초점이 사라진다."""
    page, waiting = make_page(token(office, "read")), []
    rewritten = lambda route, number: route.fulfill(json={"total": 150, "items": [  # noqa: E731
        {"host_id": f"h{number}", "hostname": f"page{number}.example", "asset_id": None, "asset_no": None, "primary_owner": "", "secondary_owner": "",
         "versions": ["1.0"]}]})
    page.route("**/software-approvals/unapproved/hosts?*", lambda route: rewritten(route, 1))
    open_route(page, office.base, f"{UNAPPROVED}?q=CorpDesk")
    hosts, following = expand(page, "CorpDesk"), page.locator(".expanded-detail-row").get_by_role("button", name="다음", exact=True)
    expect(hosts).to_contain_text("page1.example")
    page.route("**/software-approvals/unapproved/hosts?*", waiting.append)
    following.focus()
    with page.expect_request("**/unapproved/hosts?page=2&*"):
        page.keyboard.press("Enter")
    expect(following).to_be_focused()
    with page.expect_request("**/unapproved/hosts?page=3&*"):
        page.keyboard.press("Enter")
    expect(following).to_be_disabled()                                           # 마지막 쪽이다
    rewritten(waiting.pop(), 3)
    expect(hosts).to_contain_text("page3.example")


def test_hosts_that_cannot_be_read_do_not_look_like_no_hosts(office, make_page):
    page = make_page(token(office, "alice"))
    open_route(page, office.base, f"{UNAPPROVED}?q=CorpDesk")
    page.route("**/software-approvals/unapproved/hosts?*", lambda call: call.fulfill(status=503, json={"detail": "데이터베이스에 연결하지 못했습니다."}))
    unapproved(page).get_by_role("button", name="CorpDesk", exact=True).click()
    expect(page.locator("#app").get_by_role("alert")).to_contain_text("호스트 목록을 불러오지 못했습니다: 데이터베이스에 연결하지 못했습니다.")


@pytest.mark.parametrize(("address", "path", "row", "said"), [
    ("#/business-apps", "software-products", {"install_count": 12_345, "host_count": 2_345, "version_count": 1_234}, "12,345설치 · 2,345대 · 1,234개 버전"),
    (UNAPPROVED, "software-approvals/unapproved", {"host_count": 12_345}, "12,345"),
], ids=["products", "unapproved"])
def test_large_counts_are_written_so_they_can_be_read(office, make_page, address, path, row, said):
    page = make_page(token(office, "read"))
    rewrite(page, path, **row)
    open_route(page, office.base, address)
    expect(page.locator("#app tbody").first).to_contain_text(said)
