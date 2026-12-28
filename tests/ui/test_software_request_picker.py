"""SW 목록에서 신청: 소프트웨어를 골라 여러 서버에 한 번에 신청하고, 이미 승인됐거나 신청한 것은 빼고, 답을 잃어도 두 번 신청하지 않는가."""
from __future__ import annotations

import re

import pytest
from tests.server.approvals import product
from tests.server.conftest import dpkg
from tests.ui.approval_site import HTML, LONG, QUOTED, catch_up, past_office, token, unclassified
from tests.ui.browser import expect, fresh_url, hash_query, held_answer, open_route, settle, spilled_cells
from tests.ui.checks import assert_usable
from tests.ui.site import serving

QUEUE, PICKER = "#/sw-requests", "#/sw-requests/new?view=software"
INSTALLATIONS, BULK = "**/v1/software-request-batches/installations", "**/v1/software-request-batches/bulk"
DESK, NOTES = product("CorpDesk"), product("CorpNotes", "2.0")
PURPOSE = "구매팀이 계약서를 만드는 데 씁니다."


@pytest.fixture
def office(tmp_path):
    """kim 은 app1·app2·win1 을 맡고 app3 는 맡지 않았다. CorpDesk 의 승인은 app1 에서 10일, app2 에서 200일 남았고 app3 에는 없다.
    CorpNotes 는 app1 에서 신청할 수 있고 app2 의 것은 kim 이 신청해 두었다. CorpCalc 는 중앙에서 허용했다.
    Runtime 은 win1 에 두 버전이 있고 그 가운데 1.0 은 제한 버전이다. Draw 와 Runtime 은 아직 분류하지 않았다."""
    site = past_office(tmp_path, days_ago=40)
    site.approved("kim", "app1", DESK, days=50.5)
    site.approved("kim", "app2", DESK, days=240)
    catch_up(site)
    site.install("app1", dpkg("CorpDesk", "1.0"), dpkg("CorpNotes", "2.0"), dpkg("CorpCalc", "1.0"), dpkg("bash", "5.2"))
    site.install("app3", dpkg("CorpDesk", "1.0"))
    site.install("win1", unclassified("Runtime", "1.0"), unclassified("Runtime", "2.0"), unclassified("Draw"), sources=("win_registry",))
    site.allow_hosts("kim", "app1", "app2", "win1")
    site.classify("CorpCalc")
    site.preapprove(product("CorpCalc"))
    site.requested("kim", "app2", NOTES)
    policy = {"source": "win_registry", "name": "Runtime", "arch": "x64", "minimum_versions": [], "blocked_versions": ["1.0"], "expected_revision": None}
    assert site.client.put("/v1/software-products/version-policy", json=policy, headers=site.headers("alice")).status_code == 200
    with serving(site.client.app) as site.base:
        yield site


def opened(site, make_page, who: str = "kim", route: str = PICKER, **options):
    page = make_page(token(site, who), **options)
    open_route(page, site.base, route)
    return page


def product_row(page, name: str):
    return page.locator(".sw-picker-table > tbody > tr:not(.expanded-detail-row)").filter(has=page.get_by_role("button", name=name, exact=True))


def cells(page, name: str) -> list[str]:
    return [" ".join(text.split()) for text in product_row(page, name).locator("td, th").all_inner_texts()]


def server_line(page, host: str):
    return page.locator(".sw-picker-hosts li").filter(has_text=host)


def chosen(page):
    return page.locator(".sw-picker-actions").get_by_role("status")


def ask(page, purpose: str = PURPOSE):
    """고른 것을 신청하는 창을 열고 사유를 쓴다."""
    page.get_by_role("button", name="선택 항목 일괄 신청").click()
    dialog = page.get_by_role("dialog", name="SW 사용 신청 확인")
    reason = dialog.get_by_role("textbox", name="공통 요청 사유")
    expect(reason).to_be_focused()                                      # 창이 열리면 바로 사유를 적을 수 있다
    reason.fill(purpose)
    return dialog


def send(dialog) -> None:
    dialog.get_by_role("button", name="승인 요청 제출").click()


def requests_of(site, who: str = "kim") -> set[tuple[str, str, str]]:
    """아직 처리하지 않은 신청의 (서버, 제품, 사유)"""
    rows = site.get(who, "/v1/software-requests", status="submitted", page_size=50)["items"]
    return {(site.request(row["id"])["hosts"][0]["host_id"], row["name"], row["purpose"]) for row in rows}


def test_every_install_that_can_be_requested_is_listed_by_software(office, make_page):
    page = opened(office, make_page, route=QUEUE)
    expect(page.get_by_role("heading", level=1)).to_have_text("SW 사용 신청")
    page.get_by_role("link", name="SW 목록에서 신청").click()
    expect(page.get_by_role("heading", name="SW 목록에서 신청", level=1)).to_be_visible()
    table = page.get_by_role("region", name="소프트웨어별 설치 서버와 신청 상태")
    expect(table.locator("thead th")).to_have_text([re.compile(title) for title in ("소프트웨어", "설치 버전", "설치 서버", "신청 가능", "신청 목록")])
    assert cells(page, "CorpCalc") == ["CorpCalc dpkg amd64", "1.0", "1대", "승인됨 1대", "—"]
    assert cells(page, "CorpDesk") == ["CorpDesk dpkg amd64", "1.0", "2대", "1대 승인됨 2대 · 갱신 가능 1대", "추가"]     # app3 의 것은 세지 않는다
    assert cells(page, "CorpNotes") == ["CorpNotes dpkg amd64", "2.0", "2대", "1대 신청 진행 중 1대", "추가"]
    assert cells(page, "Draw") == ["Draw win_registry x64 · 분류 확인 필요", "1.0", "1대", "1대", "추가"]
    assert cells(page, "Runtime") == ["Runtime 버전 위반 1대 win_registry x64 · 분류 확인 필요", "1.0, 2.0", "1대", "1대", "추가"]
    expect(table).not_to_contain_text("bash")                       # OS 패키지는 신청 대상이 아니다
    for name in ("CorpCalc", "CorpDesk", "CorpNotes", "Runtime"):
        page.get_by_role("button", name=name, exact=True).click()
    lines = [" ".join(text.split()) for text in page.locator(".sw-picker-hosts li").all_inner_texts()]
    assert [re.sub(r"\d+일", "<며칠>", line) for line in lines] == [
        "app1.example 1.0 중앙 사전 허용", "app1.example 1.0 승인됨 · <며칠> 남음", "app2.example 1.0 승인됨", "app1.example 2.0 신청 가능",
        "app2.example 2.0 신청 진행 중", "win1.example 1.0 버전 위반 · 제한 버전 2.0 버전 준수 신청 가능 · 분류 확인 필요"]
    assert [box.is_enabled() for box in page.locator(".sw-picker-hosts input").all()] == [False, True, False, True, False, True]
    assert page.problems == []


@pytest.mark.parametrize("width", [1440, 390])
def test_software_chosen_on_several_servers_is_requested_at_once(office, make_page, width):
    page = opened(office, make_page, width=width)
    page.get_by_role("button", name="전체 추가", exact=True).click()
    expect(chosen(page)).to_have_text("선택한 서버 2대 · 설치 3건")       # 승인된 것과 신청한 것, 맡지 않은 서버의 것은 빠진다
    page.get_by_role("button", name="Draw 1.0 제외", exact=True).click()
    expect(chosen(page)).to_have_text("선택한 서버 2대 · 설치 2건")
    assert_usable(page)
    dialog = ask(page)
    expect(dialog).to_contain_text("서버 2대 · 설치 2건을 서버별로 묶어 신청합니다.")
    expect(dialog.get_by_role("listitem")).to_have_text([re.compile("^CorpNotes 2.0 · dpkg amd64.*app1.example$"), re.compile("^Runtime 1.0, 2.0 · win_registry x64.*win1.example$")])
    assert_usable(page)
    send(dialog)
    done = page.get_by_role("dialog", name="SW 사용 신청 접수 완료")
    expect(done.get_by_role("status")).to_have_text("서버 2대의 설치 2건을 접수했습니다.")
    receipts = done.get_by_role("link", name=re.compile("^SWB-"))
    expect(receipts).to_have_count(2)
    expect(receipts.first).to_be_focused()                              # 누른 단추가 사라졌다
    assert requests_of(office) == {("app1", "CorpNotes", PURPOSE), ("app2", "CorpNotes", "업무에 필요한 앱입니다."), ("win1", "Runtime", PURPOSE)}
    done.get_by_role("link", name="신청 내역 보기").click()
    settle(page)
    expect(page.get_by_role("region", name="호스트별 승인 요청").locator("tbody tr").filter(has_text="win1.example")).to_contain_text("접수 1건")
    open_route(page, office.base, "#/hosts/win1?section=software&software_q=Runtime")
    expect(page.locator(".software-table tbody tr").filter(has_text="Runtime")).to_contain_text(["접수", "접수"])        # 신청은 제품에 붙어 두 버전이 같은 상태다
    open_route(page, office.base, PICKER)
    page.get_by_role("button", name="전체 추가", exact=True).click()
    expect(chosen(page)).to_have_text("선택한 서버 1대 · 설치 1건")
    assert page.problems == []


def test_closing_the_receipt_leads_to_the_requests(office, make_page):
    page = opened(office, make_page)
    page.get_by_role("button", name="Draw 1.0 추가", exact=True).click()
    send(ask(page))
    expect(page.get_by_role("dialog", name="SW 사용 신청 접수 완료")).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.get_by_role("heading", name="SW 사용 신청", level=1)).to_be_visible()
    assert page.evaluate("() => location.hash") == QUEUE


def test_a_search_finds_servers_versions_and_software(office, make_page):
    page = opened(office, make_page)
    search, products = page.get_by_role("searchbox", name="설치 SW 검색"), page.locator(".sw-picker-table > tbody > tr:not(.expanded-detail-row) .row-expand-toggle")
    for typed, names in (("app2", ["CorpDesk", "CorpNotes"]), ("2.0", ["CorpNotes", "Runtime"]), ("DRAW", ["Draw"]), ("registry", ["Draw", "Runtime"])):
        search.fill(typed)
        expect(products).to_have_text(names)
    search.fill("app2")
    expect(page.get_by_role("button", name="검색 결과 전체 추가")).to_be_disabled()      # app2 에는 새로 신청할 것이 없다
    search.fill("app1")
    page.get_by_role("button", name="검색 결과 전체 추가").click()
    expect(chosen(page)).to_have_text("선택한 서버 1대 · 설치 1건")
    search.fill("없는 이름")
    expect(page.locator(".empty")).to_have_text("조건에 맞는 소프트웨어가 없습니다.")
    expect(chosen(page)).to_have_text("선택한 서버 1대 · 설치 1건")       # 숨은 것도 고른 채로 남는다
    search.fill("")
    page.get_by_role("checkbox", name="신청 가능만").check()
    expect(products).to_have_text(["CorpDesk", "CorpNotes", "Draw", "Runtime"])
    page.get_by_role("button", name="CorpNotes", exact=True).click()
    expect(page.locator(".sw-picker-hosts li")).to_have_count(1)
    page.get_by_role("button", name="전체 해제").click()
    expect(chosen(page)).to_have_text("선택한 서버 0대 · 설치 0건")


def test_an_approval_near_its_end_is_renewed_only_when_it_is_chosen(office, make_page):
    page = opened(office, make_page)
    page.get_by_role("button", name="전체 추가", exact=True).click()
    page.get_by_role("button", name="CorpDesk", exact=True).click()
    renewal = server_line(page, "app1.example").get_by_role("checkbox")
    expect(renewal).not_to_be_checked()
    page.get_by_role("button", name="전체 해제").click()
    renewal.check()
    expect(product_row(page, "CorpDesk")).to_contain_text("1대 선택")
    dialog = ask(page)
    expect(dialog.get_by_role("listitem")).to_have_text(re.compile(r"^CorpDesk 1.0 · dpkg amd64.*app1.example \(갱신\)$"))
    send(dialog)
    expect(page.get_by_role("dialog", name="SW 사용 신청 접수 완료")).to_be_visible()
    open_route(page, office.base, PICKER)
    page.get_by_role("button", name="CorpDesk", exact=True).click()
    expect(server_line(page, "app1.example")).to_contain_text("승인됨 · 신청 진행 중")
    expect(server_line(page, "app1.example").get_by_role("checkbox")).to_be_disabled()


def test_a_lost_answer_is_not_called_a_refusal(office, make_page):
    """접수됐는데 답만 잃었다. 다시 눌러 거절됐을 때 '접수된 항목이 없습니다' 라고 하면 신청하지 못한 줄 안다."""
    page = opened(office, make_page)
    page.get_by_role("button", name="Draw 1.0 추가", exact=True).click()
    page.route(BULK, lambda route: (route.fetch(), route.abort()), times=1)
    dialog = ask(page)
    send(dialog)
    expect(dialog.get_by_role("alert")).to_contain_text("서버에 연결할 수 없습니다")
    expect(dialog.get_by_role("alert")).to_contain_text("신청 내역을 확인한 후 다시 시도하세요.")
    send(dialog)
    expect(dialog.get_by_role("alert")).to_contain_text("앞서 보낸 신청이 이미 접수됐을 수 있습니다. 신청 내역을 확인하세요.")
    expect(dialog.get_by_role("alert").get_by_role("link", name="신청 내역")).to_have_attribute("href", QUEUE)
    expect(dialog.get_by_role("alert")).not_to_contain_text("접수된 항목이 없습니다")
    dialog.get_by_role("button", name="목록 새로고침").click()
    expect(dialog).to_contain_text("신청할 항목이 남아 있지 않습니다. 이미 접수됐거나 설치·승인 상태가 바뀌었습니다.")
    expect(dialog.get_by_role("alert")).to_have_count(0)
    expect(dialog.get_by_role("button", name="승인 요청 제출")).to_be_disabled()
    expect(dialog.get_by_role("textbox", name="공통 요청 사유")).to_have_value(PURPOSE)
    page.on("dialog", lambda question: question.accept())
    page.keyboard.press("Escape")
    expect(page.get_by_role("dialog")).to_have_count(0)
    expect(product_row(page, "Draw")).to_contain_text("신청 진행 중 1대")
    assert len([row for row in requests_of(office) if row[1] == "Draw"]) == 1


def test_reading_the_list_again_keeps_the_choices_that_are_still_possible(office, make_page):
    page = opened(office, make_page)
    page.get_by_role("button", name="전체 추가", exact=True).click()
    page.get_by_role("button", name="Runtime", exact=True).click()
    office.requested("kim", "win1", product("Draw", source="win_registry", arch="x64"))         # 다른 창에서 먼저 신청했다
    dialog = ask(page)
    send(dialog)
    expect(dialog.get_by_role("alert")).to_contain_text("접수된 항목이 없습니다. 목록을 새로고침한 뒤 다시 선택하세요.")
    assert ("app1", "CorpNotes", PURPOSE) not in requests_of(office)        # 하나라도 받을 수 없으면 아무것도 접수하지 않는다
    dialog.get_by_role("button", name="목록 새로고침").click()
    expect(dialog.get_by_role("alert")).to_have_count(0)
    expect(dialog).to_contain_text("서버 2대 · 설치 2건")
    send(dialog)
    expect(page.get_by_role("dialog", name="SW 사용 신청 접수 완료")).to_be_visible()
    assert {row[:2] for row in requests_of(office) if row[2] == PURPOSE} == {("app1", "CorpNotes"), ("win1", "Runtime")}


def test_the_list_behind_a_failed_window_is_read_again(office, make_page):
    page = opened(office, make_page)
    page.get_by_role("button", name="전체 추가", exact=True).click()
    page.get_by_role("button", name="Runtime", exact=True).click()
    page.route(BULK, lambda route: (route.fetch(), route.abort()), times=1)
    dialog = ask(page)
    send(dialog)
    expect(dialog.get_by_role("alert")).to_be_visible()
    page.on("dialog", lambda question: question.accept())
    page.keyboard.press("Escape")
    expect(chosen(page)).to_have_text("선택한 서버 0대 · 설치 0건")
    expect(server_line(page, "win1.example")).to_contain_text("신청 진행 중")          # 펼쳐 둔 것은 그대로다


def test_a_late_answer_does_not_offer_again_what_was_requested_after_it(office, make_page):
    """실패한 창을 닫을 때마다 목록을 다시 묻는다. 앞에 물은 답이 늦게 오면 그사이 신청한 것을 다시 고를 수 있어 보인다."""
    page = opened(office, make_page)
    page.on("dialog", lambda question: question.accept())
    page.get_by_role("button", name="Draw 1.0 추가", exact=True).click()
    page.route(BULK, lambda route: route.abort(), times=1)
    send(ask(page))
    expect(page.get_by_role("alert")).to_be_visible()
    with held_answer(page, INSTALLATIONS) as release:
        page.keyboard.press("Escape")
    page.route(BULK, lambda route: (route.fetch(), route.abort()))
    send(ask(page))
    expect(page.get_by_role("alert")).to_be_visible()
    page.keyboard.press("Escape")
    expect(product_row(page, "Draw")).to_contain_text("신청 진행 중 1대")
    release()
    expect(product_row(page, "Draw")).to_contain_text("신청 진행 중 1대")


def test_a_list_that_cannot_be_read_again_says_so_and_stays(office, make_page):
    page = opened(office, make_page)
    page.get_by_role("button", name="Draw 1.0 추가", exact=True).click()
    office.requested("kim", "win1", product("Draw", source="win_registry", arch="x64"))
    dialog = ask(page)
    send(dialog)
    page.route(INSTALLATIONS, lambda route: route.abort())
    dialog.get_by_role("button", name="목록 새로고침").click()
    expect(dialog.get_by_role("alert")).to_contain_text("목록을 불러오지 못했습니다: 서버에 연결할 수 없습니다")
    expect(dialog.get_by_role("button", name="목록 새로고침")).to_be_enabled()
    expect(dialog).to_contain_text("서버 1대 · 설치 1건")


def test_a_written_purpose_is_asked_about_before_it_is_thrown_away(office, make_page):
    page, asked = opened(office, make_page), []
    page.get_by_role("button", name="Draw 1.0 추가", exact=True).click()
    dialog = ask(page)

    def answer(question) -> None:
        asked.append(question.message)
        question.dismiss() if len(asked) == 1 else question.accept()

    page.on("dialog", answer)
    dialog.get_by_role("button", name="취소").click()
    expect(dialog.get_by_role("textbox", name="공통 요청 사유")).to_have_value(PURPOSE)
    dialog.get_by_role("button", name="취소").click()
    expect(page.get_by_role("dialog")).to_have_count(0)
    assert asked == ["쓰던 글을 지우고 닫을까요?"] * 2
    expect(page.get_by_role("button", name="선택 항목 일괄 신청")).to_be_focused()
    expect(chosen(page)).to_have_text("선택한 서버 1대 · 설치 1건")


def test_a_purpose_of_blanks_is_refused_before_it_is_sent(office, make_page):
    page = opened(office, make_page)
    page.get_by_role("button", name="Draw 1.0 추가", exact=True).click()
    page.route(BULK, lambda route: pytest.fail("짧은 사유를 보냈다"))
    dialog = ask(page, "계약      ")
    send(dialog)
    expect(dialog.get_by_role("alert")).to_have_text("요청 사유를 5자 이상 입력하세요.")
    expect(dialog.get_by_role("button", name="목록 새로고침")).to_have_count(0)           # 다시 읽어서 풀리는 일이 아니다


def test_more_than_the_server_takes_at_once_is_told_before_sending(office, make_page):
    page = make_page(token(office, "kim"))
    items = [{"host_id": f"h{number:04d}", "hostname": f"h{number:04d}.example", "source": "win_registry", "name": name, "arch": "x64", "version": "1.0",
              "category": "business_app", "product_name": "", "centrally_allowed": False, "approval_status": "not_active", "approval_until": None,
              "has_pending": False, "renewable": False} for name, servers in (("Zoom", 5000), ("Slack", 1)) for number in range(servers)]
    page.route(INSTALLATIONS, lambda route: route.fulfill(json={"items": items}))
    open_route(page, office.base, PICKER)
    page.get_by_role("button", name="전체 추가", exact=True).click()
    footer, submit = page.locator(".sw-picker-actions"), page.get_by_role("button", name="선택 항목 일괄 신청")
    expect(chosen(page)).to_have_text("선택한 서버 5,000대 · 설치 5,001건")
    expect(footer.get_by_role("alert")).to_have_text("한 번에 5,000건까지 신청할 수 있습니다. 검색으로 나누어 신청하세요.")
    expect(submit).to_be_disabled()
    page.get_by_role("button", name="Slack 1.0 제외", exact=True).click()
    expect(footer.get_by_role("alert")).to_have_count(0)
    expect(submit).to_be_enabled()


def test_servers_with_the_same_name_can_be_told_apart(office, make_page):
    page = make_page(token(office, "kim"))
    page.route(INSTALLATIONS, lambda route: route.fulfill(json={"items": [
        {**row, "hostname": "web" if row["host_id"] != "win1" else "win1"} for row in route.fetch().json()["items"]]}))
    open_route(page, office.base, PICKER)
    page.get_by_role("button", name="CorpNotes", exact=True).click()
    expect(page.locator(".sw-picker-hosts label")).to_have_text(["web (app1)", "web (app2)"])
    page.get_by_role("button", name="Draw", exact=True).click()
    expect(page.locator(".sw-picker-hosts label").last).to_have_text("win1")


def test_an_administrator_requests_for_any_server(office, make_page):
    page = opened(office, make_page, "alice")
    expect(page.get_by_role("link", name="← 호스트별 승인 요청")).to_have_attribute("href", QUEUE)
    page.get_by_role("button", name="CorpDesk", exact=True).click()
    expect(page.locator(".sw-picker-hosts li")).to_have_count(3)
    page.get_by_role("checkbox", name="app3.example").check()
    send(ask(page))
    expect(page.get_by_role("dialog", name="SW 사용 신청 접수 완료")).to_contain_text("app3.example · 1개")


def test_nobody_is_offered_a_list_they_cannot_send(office, make_page):
    page = make_page(token(office, "read"))
    page.route(INSTALLATIONS, lambda route: pytest.fail("신청할 수 없는 사람이 목록을 물었다"))
    page.goto(fresh_url(office.base, PICKER))
    expect(page.get_by_role("heading", level=1)).to_have_text("SW 목록에서 신청")
    expect(page.locator("#app")).to_contain_text("SW 사용 승인을 신청하려면 담당자 또는 관리자 계정으로 접속하세요.")


def test_an_empty_list_says_what_would_be_there(office, make_page):
    office.allow_hosts("lee")
    page = opened(office, make_page, "lee")
    expect(page.locator(".empty")).to_have_text("신청 범위에 설치된 업무용 앱이나 분류 확인 대상이 없습니다.")
    expect(page.get_by_role("button", name="전체 추가", exact=True)).to_be_disabled()


@pytest.mark.parametrize("width, scheme", [(1360, "light"), (1360, "dark"), (390, "light"), (390, "dark")])
def test_the_screen_is_readable_with_hostile_names(tmp_path, make_page, width, scheme):
    site = past_office(tmp_path, days_ago=0)
    site.install("win1", unclassified(HTML), unclassified(QUOTED), unclassified(LONG, "9" * 250), unclassified("Portable", ""),
                 *(unclassified("Many", f"{number}.0") for number in range(30)), sources=("win_registry",))
    with serving(site.client.app) as base:
        page = make_page(token(site, "alice"), width=width, scheme=scheme)
        page.on("dialog", lambda dialog: pytest.fail(f"이름에 든 코드가 실행됐다: {dialog.message}"))
        open_route(page, base, PICKER)
        assert page.locator("#app img").count() == 0
        assert_usable(page)
        tallest = max(page.locator(".sw-picker-table tbody tr").evaluate_all("(rows) => rows.map((row) => row.getBoundingClientRect().height)"))
        assert tallest < 130, f"긴 이름과 버전이 행을 {tallest}px 로 늘린다"
        expect(product_row(page, "Portable")).to_contain_text("버전 미기록")
        for name in (LONG, "Many"):
            page.get_by_role("button", name=name, exact=True).click()
        assert spilled_cells(page) == []
        assert_usable(page)
        page.get_by_role("button", name="전체 추가", exact=True).click()
        page.get_by_role("button", name="선택 항목 일괄 신청").click()
        expect(page.get_by_role("dialog").get_by_role("listitem").filter(has_text="Portable")).to_have_text(re.compile("^Portable · win_registry x64.*win1.example$"))
        assert_usable(page)
        assert page.locator("dialog img").count() == 0


def test_the_choice_of_the_screen_stays_in_the_address(office, make_page):
    page = opened(office, make_page)
    assert hash_query(page) == {"view": ["software"]}
    page.get_by_role("link", name="호스트에서 신청").click()
    settle(page)
    expect(page.get_by_role("heading", name="신청할 호스트 선택", level=1)).to_be_visible()
    page.get_by_role("link", name="← SW 사용 신청").click()
    settle(page)
    expect(page.get_by_role("heading", name="SW 사용 신청", level=1)).to_be_visible()
