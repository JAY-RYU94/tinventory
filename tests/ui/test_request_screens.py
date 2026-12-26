"""승인 신청의 처리: 큐에서 찾고, 보완을 거쳐 다시 내고, 막힌 까닭과 지나온 과정을 우리말로 읽는가."""
from __future__ import annotations

import re
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest
from tests.server.approvals import product
from tests.server.conftest import dpkg
from tests.ui.approval_site import HTML, LONG, QUOTED, catch_up, past_office, token, unclassified
from tests.ui.browser import choose_grid_option, expect, fresh_url, hash_query, held_answer, open_and_stop_timers, open_route, settle
from tests.ui.checks import assert_usable
from tests.ui.site import serving

DESK, NOTES = product("CorpDesk"), product("CorpNotes", "2.0")
CODES = re.compile(r"\b(submit(ted)?|assign|reviewing|needs_changes|request_changes|resubmit|approved?|reject(ed)?|withdraw(n)?|host_deleted|split|active|expired)\b")


def build(root):
    """desk: kim 이 app1 의 CorpDesk 를 신청해 보완·담당 변경·재제출을 거쳐 승인받았다. own: alice 가 신청해 스스로 승인했다.
    gone: lee 가 app9 의 CorpNotes 를 신청한 뒤 app9 를 지웠다. waiting: kim 이 app2 의 CorpDesk 를 신청했고 보완을 기다린다(기한은 지났다).
    single: lee 가 app1 의 CorpNotes 를 신청했고 아직 아무도 맡지 않았다. hostile: alice 가 win1 의 앱 셋을 한 묶음으로 신청했다."""
    site = past_office(root, days_ago=20)
    site.install("app9", dpkg("CorpNotes", "2.0"))
    site.install("win1", unclassified(HTML), unclassified(QUOTED), unclassified(LONG, "9" * 250), sources=("win_registry",))
    site.allow_hosts("lee", "app1", "app9")

    def alone(who: str, host_id: str, item: dict) -> int:
        """외부 도구가 쓰는 단건 API 로 낸 신청"""
        response = site.post(who, "/v1/software-requests", {**item, "host_ids": [host_id], "purpose": "업무 문서를 만드는 데 씁니다."})
        assert response.status_code == 201, response.text
        return response.json()["requests"][0]["id"]

    def act(who: str, request_id: int, action: str, **fields) -> None:
        response = site.act(who, request_id, action, **fields)
        assert response.status_code == 200, response.text

    site.desk, site.own, site.gone = alone("kim", "app1", DESK), site.requested("alice", "app2", NOTES)["id"], alone("lee", "app9", NOTES)
    site.assign(site.gone, "bob")
    site.assign(site.desk, "alice", days=3)
    act("alice", site.desk, "request_changes", reason="어느 부서에서 쓰는지 적어 주세요.")
    site.assign(site.desk, "bob", days=2)
    site.clock.advance(days=5)
    act("kim", site.desk, "resubmit", purpose="구매팀이 계약서를 만드는 데 씁니다.")
    site.assign(site.desk, "bob", days=4)
    assert site.approve("bob", site.desk, days=60).status_code == 200
    site.assign(site.own, "alice")
    assert site.approve("alice", site.own, days=90).status_code == 200
    site.waiting = alone("kim", "app2", DESK)
    site.assign(site.waiting, "alice", days=1)
    act("alice", site.waiting, "request_changes", reason="대상 업무를 구체적으로 적어 주세요.")
    assert site.client.delete("/v1/hosts/app9", headers=site.headers("alice"), params={"close_requests": True}).status_code == 200
    catch_up(site)
    site.single = alone("lee", "app1", NOTES)
    submitted = site.submit("alice", "win1", *(product(name, version, "win_registry", "x64") for name, version in ((HTML, "1.0"), (QUOTED, "1.0"), (LONG, "9" * 250))))
    assert submitted.status_code == 201, submitted.text
    site.hostile = submitted.json()["id"]
    return site


@pytest.fixture(scope="module")
def office(tmp_path_factory):
    site = build(tmp_path_factory.mktemp("requests"))
    with serving(site.client.app) as site.base:
        yield site


@pytest.fixture
def desk(tmp_path):
    """시험마다 새로 만드는 같은 자료. 요청을 처리하는 시험이 쓴다."""
    site = build(tmp_path)
    with serving(site.client.app) as site.base:
        yield site


def number(request_id: int) -> str:
    return f"SW-{request_id:06d}"


def queue(page):
    return page.get_by_role("region", name="호스트별 승인 요청").locator("tbody tr")


def history(page):
    return page.get_by_role("region", name="변경 이력").locator("tbody tr")


def history_rows(page) -> list[list[str]]:
    """이력 한 줄의 (변경자, 작업, 상태, 내용). 시각은 숫자를 가린다."""
    rows = [[" ".join(cell.split()) for cell in row.locator("td").all_inner_texts()] for row in history(page).all()]
    return [[*cells[1:4], re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d", "<시각>", cells[4])] for cells in rows]


def dialog_of(page):
    return page.get_by_role("dialog")


def opened(site, make_page, who: str, route: str, **options):
    page = make_page(token(site, who), **options)
    open_route(page, site.base, route)
    return page


def batch_route(site, request_id: int) -> str:
    return f"#/sw-requests/batches/{site.request(request_id)['batch_id']}"


def test_a_request_from_another_tool_waits_in_the_queue(office, make_page):
    """단건 API 로 낸 신청도 관리자가 여는 첫 화면에 있어야 처리된다."""
    page = opened(office, make_page, "alice", "#/sw-requests")
    row = queue(page).filter(has_text="app1.example")
    expect(row).to_have_count(1)
    expect(row).to_contain_text("접수 1건")
    expect(row.locator(".batch-queue-security")).to_have_text(re.compile("^미평가 1개$"))
    row.get_by_role("link").first.click()
    settle(page)
    expect(page.get_by_role("link", name=number(office.single))).to_be_visible()
    expect(page).to_have_title(re.compile("^SWB-"))
    expect(page.locator(".batch-detail-context").get_by_role("link", name="app1.example")).to_have_attribute("href", re.compile(r"^#/hosts/app1\?section=software&return="))


@pytest.mark.parametrize("typed", ["SW-{:06d}", "sw-{}"])
def test_the_number_given_to_the_requester_finds_the_request(office, make_page, typed):
    page = opened(office, make_page, "alice", "#/sw-requests?scope=all")
    page.get_by_role("searchbox", name="승인 요청 검색").fill(typed.format(office.desk))
    expect(page.locator(".table-toolbar-result")).to_have_text("전체 1건")
    expect(queue(page)).to_have_count(1)
    expect(queue(page)).to_contain_text("app1.example")


HISTORY = [
    ["kim", "신청", "접수", "-"],
    ["alice", "담당 배정", "접수 → 검토 중", "담당자 alice · 처리 기한 <시각>"],
    ["alice", "보완 요청", "검토 중 → 보완 요청", "어느 부서에서 쓰는지 적어 주세요."],
    ["alice", "담당 배정", "보완 요청", "담당자 bob · 처리 기한 <시각>"],
    ["kim", "보완 후 재제출", "보완 요청 → 접수", "요청 사유: 구매팀이 계약서를 만드는 데 씁니다. 지난 처리 기한을 지웠습니다. 담당자를 배정할 때 다시 정합니다."],
    ["alice", "담당 배정", "접수 → 검토 중", "담당자 bob · 처리 기한 <시각>"],
    ["bob", "승인", "검토 중 → 승인", "업무상 필요를 확인했습니다. 승인 기간 <시각> – <시각>"],
]


@pytest.mark.parametrize("who", ["alice", "kim"])
def test_the_history_can_be_read_without_knowing_the_codes(office, make_page, who):
    page = opened(office, make_page, who, f"#/sw-requests/{office.desk}")
    expect(page).to_have_title(re.compile(f"^{number(office.desk)} "))
    assert history_rows(page) == HISTORY
    assert not CODES.search(page.locator("#app").inner_text())


def test_a_request_closed_by_removing_its_host_says_so(office, make_page):
    page = opened(office, make_page, "alice", f"#/sw-requests/{office.gone}")
    assert history_rows(page)[-1] == ["서버", "호스트 삭제로 종료", "검토 중 → 철회", "대상 서버가 삭제되었습니다."]
    expect(page.locator(".detail-list")).to_contain_text("app9.example (삭제됨)")
    expect(page.locator(".detail-list")).not_to_contain_text("보안 영향")           # 어느 OS 였는지 모르므로 판정할 수 없다
    assert page.locator('#app a[href*="/hosts/app9"]').count() == 0        # 열 화면이 없다
    open_route(page, office.base, batch_route(office, office.gone))
    expect(page.locator(".batch-detail-context")).to_contain_text("app9.example (삭제됨)")
    expect(page.get_by_text("취약점 정보 보기 (참고)")).to_have_count(0)
    assert page.locator('#app a[href*="/hosts/app9"]').count() == 0
    open_route(page, office.base, "#/sw-requests?scope=all")
    expect(queue(page).filter(has_text="app9.example")).to_contain_text("삭제된 호스트")


def test_an_approval_of_ones_own_request_is_marked(office, make_page):
    page = opened(office, make_page, "bob", f"#/sw-requests/{office.own}")
    expect(history(page).last.locator(".badge")).to_have_text("본인 승인")
    open_route(page, office.base, f"#/sw-requests/{office.desk}")
    expect(history(page)).to_have_count(len(HISTORY))
    expect(history(page).locator(".badge")).to_have_count(0)


def test_values_this_screen_does_not_know_do_not_break_it(office, make_page):
    page = make_page(token(office, "alice"))

    def newer(route):
        item = route.fetch().json()
        item["history"].append({**item["history"][-1], "action": "archive", "to_status": "archived", "detail": {"keeper": {"id": 1}}})
        item["approvals"][0]["effective_state"] = "paused"
        route.fulfill(json={**item, "status": "archived", "allowed_actions": ["restore"], "blocked_actions": {}})

    page.route(re.compile(r"/v1/software-requests/\d+$"), newer)
    open_route(page, office.base, f"#/sw-requests/{office.desk}")
    expect(page.locator(".action-bar")).to_have_text("알 수 없음(archived)")
    assert history_rows(page)[-1][1:3] == ["알 수 없음(archive)", "검토 중 → 알 수 없음(archived)"]
    expect(page.get_by_role("region", name="유효 승인 범위")).to_contain_text("알 수 없음(paused)")
    assert page.problems == []


def test_a_requester_is_not_led_to_screens_that_do_not_open(office, make_page):
    page = opened(office, make_page, "kim", f"#/sw-requests/{office.desk}")
    expect(page.locator(".detail-list")).to_contain_text("CorpDesk · dpkg · amd64")
    links = page.locator("#app a").evaluate_all("(links) => links.map((link) => link.hash)")
    assert any(link.startswith("#/software/CorpDesk") for link in links)
    for link in links:
        open_route(page, office.base, link)
        expect(page.locator("#app .error")).to_have_count(0)
    page.goto(fresh_url(office.base, f"#/sw-requests/{office.single}"))        # 남의 신청은 있는지도 알리지 않는다
    expect(page.get_by_role("alert")).to_contain_text("신청을 찾을 수 없습니다")


def test_changing_the_reviewer_leaves_the_request_with_the_requester(desk, make_page):
    """보완을 요청한 뒤 담당을 바꿔도 신청자가 다시 낼 수 있고, 관리자는 답을 받기 전에 승인하지 못한다."""
    admin = opened(desk, make_page, "alice", batch_route(desk, desk.waiting))
    admin.get_by_role("button", name="CorpDesk 담당 배정").click()
    dialog = dialog_of(admin)
    dialog.get_by_label("담당 관리자").select_option(label="bob")
    dialog.get_by_role("button", name="3일 후").click()
    dialog.get_by_role("button", name="담당 배정").click()
    expect(admin.get_by_role("status").filter(has_text="담당자를 지정했습니다")).to_be_visible()
    expect(admin.locator(".batch-item-status")).to_contain_text(["요청 상태", "보완 요청"])
    expect(admin.locator(".batch-item-assignment").last).to_contain_text("bob")
    expect(admin.get_by_role("button", name="CorpDesk 담당 배정")).to_be_focused()
    expect(admin.get_by_role("button", name="CorpDesk 승인")).to_have_count(0)

    page = opened(desk, make_page, "kim", f"#/sw-requests/{desk.waiting}")
    page.get_by_role("button", name="보완 후 재제출").click()
    dialog = dialog_of(page)
    expect(dialog.get_by_label("요청 사유")).to_have_value("업무 문서를 만드는 데 씁니다.")
    dialog.get_by_label("요청 사유").fill("구매팀이 계약서를 만드는 데 씁니다.")
    dialog.get_by_role("button", name="보완 후 재제출").click()
    expect(page.get_by_role("status").filter(has_text="다시 제출했습니다")).to_be_visible()      # 처리한 결과를 그 자리에서 본다
    expect(page.locator(".action-bar")).to_contain_text("접수")
    expect(page.locator(".detail-list")).to_contain_text("구매팀이 계약서를 만드는 데 씁니다.")
    expect(history(page).last).to_contain_text("보완 요청 → 접수")
    assert page.problems == [] == admin.problems


def test_a_deadline_that_passed_meanwhile_does_not_make_the_new_request_late(desk, make_page):
    page = opened(desk, make_page, "kim", f"#/sw-requests/{desk.waiting}")
    late = page.locator(".detail-list time").first.inner_text()
    page.get_by_role("button", name="보완 후 재제출").click()
    dialog_of(page).get_by_role("button", name="보완 후 재제출").click()
    expect(page.locator(".detail-list")).to_contain_text("alice · 미지정")
    expect(page.locator(".detail-list")).not_to_contain_text(late)
    admin = opened(desk, make_page, "alice", "#/sw-requests?scope=overdue")
    expect(admin.locator(".empty")).to_have_text("조건에 맞는 승인 요청이 없습니다.")


def test_the_latest_reason_is_offered_when_it_has_to_be_improved_again(desk, make_page):
    """처음에 묶음으로 낸 사유가 아니라, 그 소프트웨어에 마지막으로 적은 사유에서 이어 쓴다."""
    assert desk.act("kim", desk.waiting, "resubmit", purpose="구매팀이 계약서를 만드는 데 씁니다.").status_code == 200
    desk.assign(desk.waiting, "alice")
    assert desk.act("alice", desk.waiting, "request_changes", reason="언제까지 쓰는지 적어 주세요.").status_code == 200
    page = opened(desk, make_page, "kim", batch_route(desk, desk.waiting))
    page.get_by_role("button", name="CorpDesk 보완 후 재제출").click()
    expect(dialog_of(page).get_by_label("요청 사유")).to_have_value("구매팀이 계약서를 만드는 데 씁니다.")


def test_an_approval_that_was_withdrawn_says_when_and_why(desk, make_page):
    page = opened(desk, make_page, "bob", f"#/sw-requests/{desk.desk}")
    record = page.get_by_role("region", name="유효 승인 범위")
    expect(record.locator("tbody td")).to_have_text(["app1.example", "모든 버전", re.compile(" – "), "유효", "bob · 업무상 필요를 확인했습니다."])
    expect(record.get_by_role("link", name="app1.example")).to_have_attribute("href", re.compile(r"^#/hosts/app1\?"))
    page.get_by_role("button", name="승인 취소").click()
    dialog_of(page).get_by_label("취소 사유").fill("보안 문제가 확인됐습니다.")
    dialog_of(page).get_by_role("button", name="승인 취소").click()
    expect(page.get_by_role("status").filter(has_text="승인을 취소했습니다")).to_be_visible()
    expect(record.locator("tbody tr")).to_contain_text("취소 · 보안 문제가 확인됐습니다.")
    expect(record.locator(".badge")).to_have_text("취소됨")
    assert history_rows(page)[-1][1] == "승인 취소"
    requester = opened(desk, make_page, "kim", f"#/sw-requests/{desk.desk}")
    expect(requester.locator("dt:text-is('승인 유효 기한') + dd .badge")).to_have_text("취소됨")    # 기한만 적으면 아직 쓸 수 있는 줄 안다


def expect_login_hint(site, page, request_id: int, count: int) -> None:
    """묶음과 신청 하나의 화면에 개인 로그인을 하라는 안내가 count 번 있다."""
    for route in (batch_route(site, request_id), f"#/sw-requests/{request_id}"):
        open_route(page, site.base, route)
        expect(page.get_by_text("승인 처리는 관리자 개인 계정으로 로그인한 뒤 할 수 있습니다.")).to_have_count(count)


@pytest.mark.parametrize("who, hinted", [("admin", 1), ("alice", 0), ("kim", 0)])
def test_an_administrator_without_a_personal_login_is_told_why_there_is_nothing_to_press(office, make_page, who, hinted):
    """공용 토큰으로는 승인할 수 없다. 단추만 없으면 이미 끝난 신청으로 읽는다."""
    page = make_page(token(office, who))
    for request_id in (office.waiting, office.desk):
        expect_login_hint(office, page, request_id, hinted)


def test_nothing_is_said_about_logging_in_when_nothing_is_left_to_do(desk, make_page):
    page = make_page(token(desk, "admin"))
    expect_login_hint(desk, page, desk.gone, 0)
    assert desk.act("alice", desk.desk, "revoke_approval", reason="보안 문제가 확인됐습니다.").status_code == 200
    expect_login_hint(desk, page, desk.desk, 0)


@pytest.mark.parametrize("who, said", [("kim", "진행 중인 본인 요청을 상세에서 보완·철회할 수 있습니다."),
                                       *((who, "이 호스트에서 해당 제품의 요청을 처리하고 있습니다.") for who in ("alice", "admin"))])
def test_only_the_requester_is_told_the_request_is_their_own(office, make_page, who, said):
    """admin 은 공용 관리자 토큰이다. 남의 신청까지 보이지만 보완하거나 철회할 수는 없다."""
    page = opened(office, make_page, who, "#/hosts/app2?section=software")
    chosen = page.get_by_role("checkbox", name="CorpDesk 1.0 선택", exact=True)
    expect(chosen).to_be_disabled()
    expect(chosen).to_have_attribute("title", said)


def test_what_cannot_be_done_now_says_why(desk, make_page):
    desk.install("app2", dpkg("CorpNotes", "2.0"))                             # 신청한 CorpDesk 를 지웠다
    page = opened(desk, make_page, "kim", batch_route(desk, desk.waiting))
    refused = page.get_by_role("button", name="CorpDesk 보완 후 재제출")
    expect(refused).to_be_disabled()
    expect(page.locator(".batch-item-actions").last).to_contain_text("등록된 서버에 이 소프트웨어가 설치되어 있어야 합니다.")
    desk.restart(allow_self_approval=False)
    [first, *_] = desk.get("alice", f"/v1/software-request-batches/{desk.hostile}")["items"]
    desk.assign(first["id"], "alice")
    with serving(desk.client.app) as base:
        admin = make_page(token(desk, "alice"))
        for route in (f"#/sw-requests/batches/{desk.hostile}", f"#/sw-requests/{first['id']}"):
            open_route(admin, base, route)
            expect(admin.get_by_role("button", name=re.compile("승인$"), disabled=True)).to_have_count(1)
            expect(admin.get_by_text("본인이 신청한 요청은 승인할 수 없습니다. 다른 관리자에게 승인을 요청하세요.")).to_be_visible()


def test_requests_for_a_server_taken_away_disappear_with_it(desk, make_page):
    desk.allow_hosts("kim", "app1")
    page = opened(desk, make_page, "kim", "#/sw-requests")
    expect(queue(page)).to_have_count(1)
    expect(queue(page)).to_contain_text("app1.example")
    page.goto(fresh_url(desk.base, f"#/sw-requests/{desk.waiting}"))
    expect(page.get_by_role("alert")).to_contain_text("신청을 찾을 수 없습니다")


def screen_of(site, screen: str) -> str:
    return batch_route(site, site.single) if screen == "batch" else f"#/sw-requests/{site.single}"


def reject(page):
    """하나뿐인 요청의 반려 창에 사유를 적고 누른다."""
    page.get_by_role("button", name=re.compile("반려$")).click()
    dialog = dialog_of(page)
    dialog.get_by_label("반려 사유").fill("다른 제품으로 표준화했습니다.")
    dialog.get_by_role("button", name="반려").click()
    return dialog


@pytest.mark.parametrize("arrives", [True, False])
@pytest.mark.parametrize("screen", ["batch", "request"])
def test_a_request_handled_meanwhile_is_shown_and_the_reason_is_kept(desk, make_page, screen, arrives):
    """내 처리가 서버에 닿지도 못한 때에는 답을 잃은 것과 구별하지 못해, 남이 한 처리를 두고 '요청은 처리됐습니다' 라고 했다."""
    page = opened(desk, make_page, "alice", screen_of(desk, screen))
    desk.assign(desk.single, "bob")                                            # 그사이 다른 관리자가 배정했다
    if not arrives:
        page.route("**/actions", lambda route: route.abort(), times=1)
    dialog = reject(page)
    expect(dialog.get_by_role("alert")).to_have_text("그사이 다른 곳에서 요청을 처리했습니다. 뒤의 화면에 지금 상태를 불러왔습니다. 확인하고 다시 누르세요.")
    expect(dialog.get_by_label("반려 사유")).to_have_value("다른 제품으로 표준화했습니다.")
    expect(page.locator("#app")).to_contain_text("검토 중")
    dialog.get_by_role("button", name="반려").click()
    expect(dialog).to_have_count(0)
    assert desk.request(desk.single)["status"] == "rejected"


def test_an_earlier_decision_of_the_same_kind_is_not_taken_for_this_one(desk, make_page):
    """이력에 남은 내 처리로 답만 잃은 것을 알아본다. 전에 한 배정을 이번 것으로 알면 바뀌지 않은 담당자를 바꿨다고 한다."""
    desk.assign(desk.single, "bob")                                            # alice 가 배정했다
    page = opened(desk, make_page, "alice", screen_of(desk, "request"))
    page.get_by_role("button", name="담당 배정").click()
    dialog = dialog_of(page)
    dialog.get_by_role("button", name="나에게 배정").click()
    dialog.get_by_role("button", name="7일 후").click()
    assert desk.act("bob", desk.single, "request_changes", reason="어느 부서에서 쓰는지 적어 주세요.").status_code == 200
    page.route("**/actions", lambda route: route.abort(), times=1)
    dialog.get_by_role("button", name="담당 배정").click()
    expect(dialog.get_by_role("alert")).to_contain_text("그사이 다른 곳에서 요청을 처리했습니다.")


@pytest.mark.parametrize("screen", ["batch", "request"])
def test_a_decision_whose_answer_was_lost_is_finished_as_usual(desk, make_page, screen):
    """처리됐는데 답만 잃으면 창에는 실패로 보인다. 이미 반려한 요청을 다시 처리하려 하고, 닫을 때는 보낸 사유를 지울지 묻는다."""
    page = opened(desk, make_page, "alice", screen_of(desk, screen))
    page.route("**/actions", lambda route: (route.fetch(), route.abort()))
    reject(page)
    expect(dialog_of(page)).to_have_count(0)
    expect(page.locator(".feedback")).to_contain_text("요청 1건을 반려했습니다.")
    expect(page.locator("tbody").get_by_role("link") if screen == "batch" else page.get_by_role("heading", level=1)).to_be_focused()
    assert desk.request(desk.single)["status"] == "rejected"


def cut_off(page, request_id: int) -> re.Pattern:
    """처리는 서버에 닿지만 그 답도, 지금 상태도 받지 못하게 한다. 돌려준 주소로 unroute 하면 다시 이어진다."""
    address = re.compile(rf"/v1/software-requests/{request_id}(/actions)?$")
    page.route(address, lambda route: (route.request.method == "POST" and route.fetch(), route.abort()))
    return address


@pytest.mark.parametrize("ending", ["다시 누름", "닫음"])
def test_a_decision_is_found_once_the_connection_is_back(desk, make_page, ending):
    """끊긴 동안에는 지금 상태도 읽지 못한다. 다시 누르면 내가 한 처리를 남이 했다고 했고, 창을 닫으면 반려한 요청이 처리 전으로 보였다."""
    page = opened(desk, make_page, "alice", screen_of(desk, "request"))
    page.on("dialog", lambda question: question.accept())
    address = cut_off(page, desk.single)
    dialog = reject(page)
    expect(dialog.get_by_role("alert")).to_contain_text("서버에 연결할 수 없습니다")
    page.unroute(address)
    if ending == "닫음":
        page.keyboard.press("Escape")
    else:
        dialog.get_by_role("button", name="반려").click()
        expect(page.locator(".feedback")).to_contain_text("요청 1건을 반려했습니다.")
    expect(dialog).to_have_count(0)
    expect(page.locator(".action-bar")).to_have_text("반려")                    # 상태만 남고 처리할 단추는 없다
    expect(page.get_by_role("heading", level=1)).to_be_focused()


def test_a_late_answer_does_not_take_back_the_decision_made_after_it(desk, make_page):
    """실패한 창을 닫으며 물은 답이 다음 처리보다 늦게 오면, 반려했다고 알린 요청이 처리 전으로 보였다."""
    page = opened(desk, make_page, "alice", screen_of(desk, "request"))
    page.on("dialog", lambda question: question.accept())
    page.route("**/actions", lambda route: route.abort(), times=1)
    expect(reject(page).get_by_role("alert")).to_contain_text("서버에 연결할 수 없습니다")
    with held_answer(page, re.compile(rf"/v1/software-requests/{desk.single}$")) as release:
        page.keyboard.press("Escape")
    reject(page)
    expect(page.locator(".action-bar")).to_have_text("반려")
    release()
    expect(page.locator(".action-bar")).to_have_text("반려")


def unanswered(site, make_page, action: str, *, indefinite: bool = False):
    """창을 채워 눌렀고 처리됐지만 답을 받지 못한 채 다시 이어졌다."""
    who, request_id = ("kim", site.waiting) if action == "보완 후 재제출" else ("alice", site.single)
    if action == "승인":
        site.assign(request_id, "alice")
    page = opened(site, make_page, who, f"#/sw-requests/{request_id}")
    address = cut_off(page, request_id)
    page.get_by_role("button", name=action, exact=True).click()
    dialog = dialog_of(page)
    if action == "담당 배정":
        dialog.get_by_role("button", name="나에게 배정").click()
        dialog.get_by_role("button", name="7일 후").click()
    elif action == "승인":
        dialog.get_by_label("승인 사유").fill("회의록 표준 도구입니다.")
        dialog.get_by_label("무기한 승인").set_checked(indefinite)
        if not indefinite:
            dialog.get_by_role("button", name="30일 후").click()
    else:
        dialog.get_by_label("요청 사유").fill("구매팀이 계약서를 만드는 데 씁니다.")
    dialog.get_by_role("button", name=action, exact=True).click()
    expect(dialog.get_by_role("alert")).to_contain_text("서버에 연결할 수 없습니다")
    page.unroute(address)
    return page, dialog


@pytest.mark.parametrize("action, indefinite, said", [("담당 배정", False, "담당자를 지정했습니다."), ("승인", False, "승인했습니다."), ("승인", True, "승인했습니다."),
                                                      ("보완 후 재제출", False, "다시 제출했습니다.")])
def test_pressing_again_finishes_what_was_already_saved(desk, make_page, action, indefinite, said):
    """이력에는 담당자가 이름으로, 시각이 더 자세히 적힌다. 글자 그대로 견주면 저장된 것을 저장하지 않았다고 한다."""
    page, dialog = unanswered(desk, make_page, action, indefinite=indefinite)
    dialog.get_by_role("button", name=action, exact=True).click()
    expect(page.locator(".feedback")).to_contain_text(said)
    expect(dialog).to_have_count(0)


def set_a_deadline(dialog) -> None:
    dialog.get_by_label("무기한 승인").uncheck()
    dialog.get_by_role("button", name="90일 후").click()


@pytest.mark.parametrize("action, indefinite, change", [
    pytest.param("담당 배정", False, lambda dialog: dialog.get_by_label("담당 관리자").select_option(label="bob"), id="담당자"),
    pytest.param("담당 배정", False, lambda dialog: dialog.get_by_role("button", name="3일 후").click(), id="처리 기한"),
    pytest.param("승인", False, lambda dialog: dialog.get_by_label("승인 사유").fill("올해까지만 씁니다."), id="승인 사유"),
    pytest.param("승인", False, lambda dialog: dialog.get_by_role("button", name="90일 후").click(), id="승인 유효 기한"),
    pytest.param("승인", False, lambda dialog: dialog.get_by_label("무기한 승인").check(), id="기한을 없앰"),
    pytest.param("승인", True, set_a_deadline, id="기한을 둠"),
    pytest.param("보완 후 재제출", False, lambda dialog: dialog.get_by_label("요청 사유").fill("총무팀이 계약서를 만드는 데 씁니다."), id="요청 사유"),
])
def test_what_was_changed_before_pressing_again_is_not_said_to_be_saved(desk, make_page, action, indefinite, change):
    """답을 잃은 뒤 고쳐서 다시 누르면 고친 것은 저장되지 않는다. 이력에 앞의 처리가 있다고 고친 것까지 저장했다고 했다."""
    page, dialog = unanswered(desk, make_page, action, indefinite=indefinite)
    change(dialog)
    dialog.get_by_role("button", name=action, exact=True).click()
    expect(dialog.get_by_role("alert")).to_have_text("앞서 보낸 처리가 이미 저장돼 있어 이번에 적은 내용은 저장하지 않았습니다. "
                                                     "뒤의 화면에 지금 상태를 불러왔습니다. 확인하고 다시 누르세요.")
    expect(page.locator(".feedback")).to_have_count(0)


def test_the_screen_that_could_not_be_read_again_says_so(desk, make_page):
    page = opened(desk, make_page, "alice", screen_of(desk, "request"))
    page.on("dialog", lambda question: question.accept())
    page.route(re.compile(rf"/v1/software-requests/{desk.single}(/actions)?$"), lambda route: route.abort())
    expect(reject(page).get_by_role("alert")).to_contain_text("서버에 연결할 수 없습니다")
    page.keyboard.press("Escape")
    expect(page.locator(".feedback")).to_contain_text("화면을 새로 불러오지 못했습니다. 서버에 연결할 수 없습니다")
    expect(page.get_by_role("button", name="반려")).to_be_focused()


@pytest.mark.parametrize("screen", ["batch", "request"])
def test_closing_the_window_does_not_lose_the_place(desk, make_page, screen):
    """그사이 다른 관리자가 처리해 누른 단추가 사라졌으면, 창을 닫을 때 초점이 화면 처음으로 돌아갔다."""
    page = opened(desk, make_page, "alice", screen_of(desk, screen))
    page.on("dialog", lambda question: question.accept())
    assert desk.act("bob", desk.single, "reject", reason="업무와 관련이 없습니다.").status_code == 200
    dialog = reject(page)
    expect(dialog.get_by_role("alert")).to_contain_text("그사이 다른 곳에서 요청을 처리했습니다.")
    page.keyboard.press("Escape")
    expect(dialog).to_have_count(0)
    expect(page.get_by_role("button", name=re.compile("반려$"))).to_have_count(0)
    expect(page.locator("tbody").get_by_role("link") if screen == "batch" else page.get_by_role("heading", level=1)).to_be_focused()


def test_a_request_that_is_not_accepted_says_why_and_keeps_the_purpose(desk, make_page):
    purpose = "구매팀 회의록을 적는 데 씁니다."
    page = opened(desk, make_page, "kim", "#/hosts/app1?section=software")
    page.get_by_role("checkbox", name="CorpNotes 2.0 선택", exact=True).check()
    page.get_by_role("button", name="선택 항목 승인 요청").click()
    dialog_of(page).get_by_label("요청 사유").fill(purpose)

    def refused(said: str) -> None:
        dialog_of(page).get_by_role("button", name="승인 요청 제출").click()
        expect(dialog_of(page).get_by_role("alert")).to_contain_text(said)
        expect(dialog_of(page).get_by_label("요청 사유")).to_have_value(purpose)

    page.route("**/v1/software-request-batches", lambda route: route.abort())
    refused("서버에 연결할 수 없습니다")
    page.unroute("**/v1/software-request-batches")
    elsewhere = desk.requested("kim", "app1", NOTES)["id"]                      # 그사이 같은 사람이 다른 창에서 냈다
    refused("이미 진행 중인 신청이 있습니다. 결과를 기다리거나 그 신청을 철회한 뒤 다시 신청하세요.")
    assert desk.act("kim", elsewhere, "withdraw").status_code == 200
    dialog_of(page).get_by_role("button", name="승인 요청 제출").click()
    expect(page.locator(".batch-item-table")).to_contain_text("CorpNotes")
    expect(page.locator("#app")).to_contain_text(purpose)


@pytest.mark.parametrize("answer", ["lost", "in-use", "offline"])
def test_the_list_behind_the_window_follows_a_request_that_was_accepted(desk, make_page, answer):
    """접수됐는데 답만 잃었다. 닫은 뒤에도 '요청 없음'이고 고른 것이 남아 있으면 신청하지 못한 줄 안다."""
    page = opened(desk, make_page, "kim", "#/hosts/app1?section=software")
    page.on("dialog", lambda question: question.accept())                          # 쓰던 사유를 지우고 닫는다
    table = page.get_by_role("region", name="설치 소프트웨어 및 승인·취약점 상태")
    notes, ask = table.locator("tbody tr", has_text="CorpNotes"), page.get_by_role("button", name="선택 항목 승인 요청")
    notes.get_by_role("checkbox").check()
    ask.click()
    dialog_of(page).get_by_label("요청 사유").fill("구매팀 회의록을 적는 데 씁니다.")
    if answer == "in-use":
        desk.requested("kim", "app1", NOTES)
    else:
        page.route("**/v1/software-request-batches", lambda route: (route.fetch(), route.abort()))
    dialog_of(page).get_by_role("button", name="승인 요청 제출").click()
    expect(dialog_of(page).get_by_role("alert")).to_contain_text("이미 진행 중인 신청이 있습니다" if answer == "in-use" else "서버에 연결할 수 없습니다")
    if answer == "offline":
        page.route("**/software-summary", lambda route: route.abort())
    with page.expect_request("**/software-summary"):
        page.keyboard.press("Escape")
    settle(page)
    if answer == "offline":                                                         # 닫을 때도 끊겨 있으면 보던 화면을 그대로 둔다
        expect(notes.get_by_role("checkbox")).to_be_checked()
        expect(ask).to_be_focused()
    else:
        expect(notes.get_by_role("link", name="접수")).to_be_visible()
        expect(page.locator(".batch-selection-count")).to_contain_text("선택 0개")
        expect(table).to_be_focused()                                               # 고른 것이 없어 신청 단추가 꺼졌다


@pytest.mark.parametrize("reason", ["도면수정", "도면수정    "])
def test_a_short_reason_for_one_product_is_refused_by_its_name(desk, make_page, reason):
    """접어 둔 칸의 잘못은 브라우저가 가리키지 못한다. 맡겨 두면 제출을 눌러도 아무 일이 없는 창이 된다."""
    desk.install("win2", unclassified("CorpDraw"), unclassified("CorpPaint"), sources=("win_registry",))
    page = opened(desk, make_page, "alice", "#/hosts/win2?section=software")
    page.get_by_role("button", name="현재 화면에 보이는 항목 선택").click()
    page.get_by_role("button", name="선택 항목 승인 요청").click()
    dialog = dialog_of(page)
    dialog.get_by_role("textbox", name="요청 사유", exact=True).fill("설계팀 업무에 씁니다.")
    dialog.get_by_role("radio", name="SW별로 신청").check()
    unfold = dialog.get_by_text("SW별 사유 입력 (선택)", exact=True)
    unfold.click()
    own = dialog.get_by_role("textbox", name="CorpPaint 1.0 개별 사유")
    own.press_sequentially(reason)
    unfold.click()
    dialog.get_by_role("button", name="승인 요청 제출").click()
    expect(dialog.get_by_role("alert")).to_have_text("CorpPaint의 개별 사유는 5자 이상 적거나 비워 두세요. 앞뒤 빈칸은 세지 않습니다.")
    unfold.click()
    own.fill("도면 수정")
    dialog.get_by_role("button", name="승인 요청 제출").click()
    expect(page.get_by_role("dialog", name="SW별 신청 2건 접수")).to_be_visible()
    sent = desk.get("alice", "/v1/software-requests", q="Corp", page_size=50)["items"]
    assert {row["name"]: row["purpose"] for row in sent if row["source"] == "win_registry"} == {
        "CorpDraw": "설계팀 업무에 씁니다.", "CorpPaint": "도면 수정"}


def test_a_typed_reason_is_kept_however_often_escape_is_pressed(office, make_page):
    """Chromium 은 Escape 를 이어서 누르면 창이 닫기를 막아도 닫는다. 닫을지 물을 때마다 답한 대로 한다."""
    page, asked = opened(office, make_page, "alice", batch_route(office, office.single)), []
    page.get_by_role("button", name=re.compile("반려$")).click()
    reason = dialog_of(page).get_by_label("반려 사유")
    reason.fill("다른 제품으로 표준화했습니다.")

    def answer(accept: bool) -> None:
        page.once("dialog", lambda question: (asked.append(question.message), question.accept() if accept else question.dismiss()))
        page.keyboard.press("Escape")
        page.wait_for_timeout(50)

    for _ in range(5):
        answer(False)
    expect(reason).to_have_value("다른 제품으로 표준화했습니다.")
    answer(True)
    expect(dialog_of(page)).to_have_count(0)
    assert asked == ["쓰던 글을 지우고 닫을까요?"] * 6
    expect(page.get_by_role("button", name=re.compile("반려$"))).to_be_focused()


@pytest.mark.parametrize(("status", "said"), [
    (403, "관리자 권한이 필요합니다."), (404, "승인 요청을 찾을 수 없습니다."), (409, "승인하려면 제품을 업무용 앱으로 분류하세요."), (422, "처리 사유를 입력하세요."),
    (503, "서버가 바쁩니다. 잠시 뒤 다시 시도하세요."), (None, "서버에 연결할 수 없습니다"),
])
def test_a_refused_decision_says_what_to_do_and_keeps_the_reason(office, make_page, status, said):
    page = opened(office, make_page, "alice", batch_route(office, office.single))
    page.route("**/actions", lambda route: route.fulfill(status=status, json={"detail": said}) if status else route.abort())
    page.get_by_role("button", name=re.compile("반려$")).click()
    dialog = dialog_of(page)
    dialog.get_by_label("반려 사유").fill("다른 제품으로 표준화했습니다.")
    dialog.get_by_role("button", name="반려").click()
    expect(dialog.get_by_role("alert")).to_contain_text(said)
    expect(dialog.get_by_role("alert")).not_to_contain_text("관리자 전용")
    expect(dialog.get_by_label("반려 사유")).to_have_value("다른 제품으로 표준화했습니다.")
    expect(dialog.get_by_role("button", name="반려")).to_be_enabled()


def test_a_refusal_is_not_hidden_when_the_request_cannot_be_read_again(office, make_page):
    page = opened(office, make_page, "alice", f"#/sw-requests/{office.single}")
    page.route(re.compile(rf"/v1/software-requests/{office.single}(/actions)?$"), lambda route: route.fulfill(
        status=409 if route.request.method == "POST" else 503, json={"detail": "최신 상태에서 다시 시도하세요." if route.request.method == "POST" else "서버가 바쁩니다."}))
    page.get_by_role("button", name="반려").click()
    dialog_of(page).get_by_label("반려 사유").fill("다른 제품으로 표준화했습니다.")
    dialog_of(page).get_by_role("button", name="반려").click()
    expect(dialog_of(page).get_by_role("alert")).to_have_text("최신 상태에서 다시 시도하세요.")


@pytest.mark.parametrize("screen", ["batch", "request"])
def test_a_request_can_be_read_when_the_reviewers_cannot(office, make_page, screen):
    page = make_page(token(office, "alice"))
    page.route("**/v1/users", lambda route: route.fulfill(status=503, json={"detail": "서버가 바쁩니다."}))
    open_route(page, office.base, batch_route(office, office.single) if screen == "batch" else f"#/sw-requests/{office.single}")
    page.get_by_role("button", name=re.compile("담당 배정$")).click()
    expect(dialog_of(page)).to_contain_text("관리자 목록을 불러오지 못했습니다. 화면을 새로고침한 뒤 다시 시도하세요.")


def test_the_place_in_a_long_request_is_kept_after_a_decision(desk, make_page):
    """처리하면 누른 단추가 사라진다. 초점이 화면 처음으로 돌아가면 키보드로는 다음 항목까지 다시 내려와야 한다."""
    page = opened(desk, make_page, "alice", f"#/sw-requests/batches/{desk.hostile}")
    page.get_by_role("button", name=f"{QUOTED} 반려").click()
    dialog_of(page).get_by_label("반려 사유").fill("업무와 관련이 없습니다.")
    dialog_of(page).get_by_role("button", name="반려").click()
    expect(page.get_by_role("status").filter(has_text="반려했습니다")).to_be_visible()
    rejected = page.locator(".batch-item-table tbody tr").filter(has_text=QUOTED)
    expect(rejected.get_by_role("link")).to_be_focused()
    expect(rejected.get_by_role("button")).to_have_count(0)


def test_only_the_handled_items_leave_the_selection(desk, make_page):
    page = opened(desk, make_page, "alice", f"#/sw-requests/batches/{desk.hostile}")
    page.get_by_role("button", name="현재 처리할 수 있는 요청 모두 선택").click()
    page.get_by_role("button", name=f"{QUOTED} 반려").click()
    dialog_of(page).get_by_label("반려 사유").fill("업무와 관련이 없습니다.")
    dialog_of(page).get_by_role("button", name="반려").click()
    expect(page.locator(".batch-selection-count").first).to_have_text("선택 2개")
    page.get_by_role("button", name="선택한 요청 담당 배정").click()
    dialog_of(page).get_by_role("button", name="나에게 배정").click()
    dialog_of(page).get_by_role("button", name="7일 후").click()
    dialog_of(page).get_by_role("button", name="담당 배정").click()
    expect(page.get_by_role("status").filter(has_text="요청 2건의 담당자를 지정했습니다")).to_be_visible()
    expect(page.locator(".batch-item-selection:checked")).to_have_count(0)
    expect(page.locator(".batch-item-status").filter(has_text="검토 중")).to_have_count(2)
    expect(page.get_by_role("heading", level=1)).to_be_focused()                # 누른 일괄 단추가 사라졌다


def test_what_suits_only_some_of_the_chosen_requests_cannot_be_pressed(desk, make_page):
    """하나에만 되는 처리를 켜 두면 눌러서 사유까지 적은 뒤에 모두 거절된다. 끝난 요청은 '모두 선택'에도 들지 않는다."""
    finished, returned, waiting = [item["id"] for item in desk.get("alice", f"/v1/software-request-batches/{desk.hostile}")["items"]]
    for request_id, action in ((finished, "reject"), (returned, "request_changes")):
        assert desk.act("alice", request_id, action, reason="업무를 구체적으로 적어 주세요.").status_code == 200
    page = opened(desk, make_page, "alice", f"#/sw-requests/batches/{desk.hostile}")
    box = lambda request_id: page.locator(f'.batch-item-selection[data-request-id="{request_id}"]')
    expect(box(finished)).to_be_disabled()
    page.get_by_role("button", name="현재 처리할 수 있는 요청 모두 선택").click()
    expect(page.locator(".batch-selection-count").first).to_have_text("선택 2개")
    expect(page.get_by_role("button", name="선택한 요청 반려")).to_be_enabled()
    expect(page.get_by_role("button", name="선택한 요청 보완 요청")).to_be_disabled()   # 하나는 이미 보완을 기다린다
    box(returned).uncheck()
    expect(page.get_by_role("button", name="선택한 요청 보완 요청")).to_be_enabled()


def scopes(page):
    return page.get_by_role("navigation", name="승인 요청 범위").get_by_role("link")


def test_a_reviewer_has_a_list_of_their_own_work(office, make_page):
    """담당자가 정해진 신청은 셋이다(desk 는 bob, own 과 waiting 은 alice). 내 검토에는 내 것만 있어야 한다."""
    page = opened(office, make_page, "alice", "#/sw-requests?scope=all")
    expect(scopes(page)).to_have_text(["검토 대기", "전체", "내 검토", "기한 초과"])
    expect(queue(page)).to_have_count(6)
    scopes(page).filter(has_text="내 검토").click()
    settle(page)
    expect(queue(page)).to_have_count(2)                                        # own 과 waiting
    assert hash_query(page) == {"scope": ["assigned"]}
    page.reload()
    expect(queue(page)).to_have_count(2)
    page.get_by_role("searchbox", name="승인 요청 검색").fill("CorpDesk")
    expect(queue(page)).to_have_count(1)
    page.get_by_role("button", name="초기화").click()
    expect(queue(page)).to_have_count(2)                                        # 초기화는 고른 목록을 바꾸지 않는다


def test_a_request_is_not_given_to_an_administrator_who_left(desk, make_page):
    """맡고 있던 관리자가 그만두면 새로 골라야 한다. 이름이 남아 있으면 그대로 저장해 거절되고, 말없이 다른 사람이 골라져 있으면 엉뚱한 사람에게 간다."""
    desk.assign(desk.single, "bob")
    assert desk.client.patch(f"/v1/users/{desk.ids['bob']}", headers=desk.headers("alice"), json={"active": False}).status_code == 200
    page = opened(desk, make_page, "alice", f"#/sw-requests/{desk.single}")
    page.get_by_role("button", name="담당 배정", exact=True).click()
    reviewer = dialog_of(page).get_by_label("담당 관리자", exact=True)
    expect(reviewer).to_have_value("")
    expect(reviewer.locator("option")).to_have_text(["담당 관리자 선택", "alice"])


def test_the_requests_of_one_host_are_the_only_ones_listed(office, make_page):
    """서버 화면에서 넘어온 주소다. 조건 표시만 있고 거르지 않으면 다른 서버의 신청을 이 서버의 것으로 읽는다."""
    page = opened(office, make_page, "alice", "#/sw-requests?scope=all&host=app2")
    expect(page.get_by_text("호스트: app2.example")).to_be_visible()
    expect(queue(page)).to_have_count(2)
    expect(queue(page).filter(has_text="app2.example")).to_have_count(2)
    page.get_by_role("button", name="호스트 필터 해제").click()
    expect(queue(page)).to_have_count(6)
    expect(page.get_by_role("searchbox", name="승인 요청 검색")).to_be_focused()         # 누른 단추는 사라졌다


def test_the_order_is_of_all_results_except_for_what_only_this_page_knows(office, make_page):
    """화살표가 가리키는 차례가 서버가 준 차례와 다르면, 여러 쪽일 때 처음 것이 아니라 끝의 것부터 보인다."""
    page = opened(office, make_page, "alice", "#/sw-requests?scope=all")
    numbers, order = queue(page).locator("td:last-child"), page.get_by_text("현재 페이지", exact=False)
    waiting, rest = ["SWB-000005", "SWB-000006"], ["SWB-000001", "SWB-000002", "SWB-000003", "SWB-000004"]   # 검토할 것이 남은 신청이 언제나 먼저다
    choose_grid_option(page, "표 정렬 기준", "요청 번호 ↓")
    expect(numbers).to_have_text(waiting[::-1] + rest[::-1])
    choose_grid_option(page, "표 정렬 기준", "요청 번호 ↑")
    expect(numbers).to_have_text(waiting + rest)
    expect(order).to_contain_text("전체 결과 기준 정렬")
    choose_grid_option(page, "표 정렬 기준", "소프트웨어 수 ↓")                    # 서버가 차례를 정하지 않는 열이다
    expect(queue(page).first).to_contain_text("win1.example")
    expect(order).to_contain_text("현재 페이지 안에서 정렬")


def test_a_finished_status_is_looked_for_among_all_requests(office, make_page):
    """'검토 대기'에는 끝난 요청이 없다. 거기서만 찾으면 '승인'을 골라도 늘 0건이라, 승인한 적이 없는 것으로 읽힌다."""
    page = opened(office, make_page, "alice", "#/sw-requests")
    expect(scopes(page).filter(has_text="검토 대기")).to_have_attribute("aria-current", "page")
    choose_grid_option(page, "요청 상태 필터", "승인")
    expect(page.locator(".table-toolbar-result")).to_have_text("전체 2건")
    expect(scopes(page).filter(has_text="전체")).to_have_attribute("aria-current", "page")
    open_route(page, office.base, "#/sw-requests?scope=pending&status=approved")   # 예전에 저장해 둔 주소
    expect(queue(page)).to_have_count(2)


def test_a_late_answer_does_not_replace_the_list_asked_for_after_it(office, make_page):
    """앞에서 고른 상태의 답이 늦게 와서 뒤의 답을 덮으면, 보이던 목록이 사라지고 '불러오는 중…'에서 멈춘다."""
    page = opened(office, make_page, "alice", "#/sw-requests?scope=all")
    with held_answer(page, re.compile(r"/v1/software-request-batches\?.*status=submitted")) as release:
        choose_grid_option(page, "요청 상태 필터", "접수")
    choose_grid_option(page, "요청 상태 필터", "승인")
    expect(page.locator(".table-toolbar-result")).to_have_text("전체 2건")
    release()
    expect(page.locator(".table-toolbar-result")).to_have_text("전체 2건")
    expect(queue(page)).to_have_count(2)


def test_a_queue_that_could_not_be_read_can_be_asked_again(office, make_page):
    page = opened(office, make_page, "alice", "#/sw-requests?scope=all")
    everything = queue(page).count()
    page.route("**/v1/software-request-batches?*", lambda route: route.abort())
    page.get_by_role("searchbox", name="승인 요청 검색").fill("app1")
    failed = page.locator("#app .error")
    expect(failed).to_contain_text("서버에 연결할 수 없습니다")
    page.unroute("**/v1/software-request-batches?*")
    failed.get_by_role("button", name="다시 시도").click()
    expect(queue(page).first).to_contain_text("app1.example")
    expect(page.get_by_role("region", name="호스트별 승인 요청")).to_be_focused()       # 누른 단추는 사라졌다
    assert 0 < queue(page).count() < everything
    expect(failed).to_have_count(0)
    expect(page.get_by_role("searchbox", name="승인 요청 검색")).to_have_value("app1")


def test_a_page_that_is_gone_is_not_called_the_first_page_while_a_search_is_typed(office, make_page):
    """검색어를 치면 답을 받기 전까지, 앞의 쪽에서 받은 것을 두고 '1페이지' 라고 했다."""
    page = make_page(token(office, "alice"))
    open_and_stop_timers(page, office.base, "#/sw-requests?scope=all&page=2")
    expect(page.locator(".empty")).to_have_text("이 페이지에는 표시할 항목이 없습니다. 이전 페이지로 이동하세요.")
    page.get_by_role("searchbox", name="승인 요청 검색").fill("app1")
    expect(page.locator(".table-toolbar-result")).to_have_text("불러오는 중…")
    expect(page.get_by_role("group", name="페이지 이동")).to_have_count(0)
    page.clock.run_for(300)
    expect(queue(page).first).to_contain_text("app1.example")


@pytest.mark.parametrize("who, own", [("kim", ["전체", "검토 대기"]), ("admin", ["검토 대기", "전체", "기한 초과"])])
def test_only_a_person_who_can_review_has_work_of_their_own(office, make_page, who, own):
    """공용 관리자 토큰에는 담당한 것이 없다. 물으면 거절되므로 주소에 적혀 있어도 보내지 않는다."""
    page = make_page(token(office, who))
    open_route(page, office.base, "#/sw-requests?scope=assigned")
    expect(queue(page).first).to_be_visible()
    expect(scopes(page)).to_have_text(own)
    expect(page.get_by_role("alert")).to_have_count(0)


@pytest.mark.parametrize("width, scheme", [(1360, "light"), (1360, "dark"), (390, "light"), (390, "dark")])
def test_requests_are_readable_with_hostile_names(office, make_page, width, scheme):
    page = make_page(token(office, "alice"), width=width, scheme=scheme)
    page.on("dialog", lambda dialog: pytest.fail(f"이름에 든 코드가 실행됐다: {dialog.message}"))
    items = office.get("alice", f"/v1/software-request-batches/{office.hostile}")["items"]
    for route in ("#/sw-requests?scope=all", f"#/sw-requests/batches/{office.hostile}", *(f"#/sw-requests/{item['id']}" for item in items), f"#/sw-requests/{office.desk}"):
        open_route(page, office.base, route)
        assert page.locator("#app img").count() == 0
        assert_usable(page)
        beyond = page.locator("#app .table-wrap > .scroll").evaluate_all("(boxes) => boxes.map((box) => box.scrollWidth - box.clientWidth)")
        assert width == 390 or not any(beyond), f"넓은 화면에서는 표를 옆으로 밀지 않아도 다 보인다: {route} {beyond}"
        tallest = max(page.locator("#app tbody tr").evaluate_all("(rows) => rows.map((row) => row.getBoundingClientRect().height)"))
        assert width == 390 or tallest < 120, f"이름 하나가 행을 몇 줄씩 늘리지 않는다: {route} {tallest}"
    page.get_by_role("button", name="승인 취소").click()
    assert_usable(page)


@pytest.mark.parametrize("zone", ["Asia/Seoul", "America/New_York"])
def test_times_in_the_history_follow_the_clock_of_the_reader(office, make_page, zone):
    until = datetime.fromisoformat(office.request(office.desk)["approvals"][0]["valid_until"])
    page = opened(office, make_page, "alice", f"#/sw-requests/{office.desk}", timezone_id=zone)
    expect(history(page).last).to_contain_text(until.astimezone(ZoneInfo(zone)).strftime("%Y-%m-%d %H:%M"))


def test_hosts_with_the_same_name_can_be_told_apart(office, make_page):
    """복제해 만든 서버는 이름이 같다. 이름만 보고 고르면 다른 서버에 신청한다."""
    page = make_page(token(office, "alice"))
    page.route("**/v1/hosts", lambda route: route.fulfill(json=[{**host, "hostname": "web"} for host in route.fetch().json()][:2]))
    open_route(page, office.base, "#/sw-requests/new")
    ids = [host["host_id"] for host in office.client.get("/v1/hosts", headers=office.headers("read")).json()][:2]
    expect(page.get_by_role("region", name="신청할 호스트 선택", exact=True).get_by_role("link")).to_have_text([f"web ({host_id})" for host_id in sorted(ids)])
