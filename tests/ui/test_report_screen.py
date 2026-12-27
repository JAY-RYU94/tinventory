"""AI 리포트 화면. 글의 모양은 모델이 정하므로 어떤 글이 와도 화면이 멈추지 않아야 한다."""
from __future__ import annotations

import re

import pytest
from tests.ui.browser import expect, fresh_url, open_route, settle, wait_until
from tests.ui.checks import assert_usable
from tests.ui.site import ADM, RD, call


def open_report(page, site, markdown: str = "# 요약", **changes):
    report = call(site.base, f"/v1/reports/{site.report_id}")
    page.route(f"**/v1/reports/{site.report_id}", lambda route: route.fulfill(json={**report, "markdown": markdown, **changes}))
    page.goto(fresh_url(site.base, site.route("report")))
    return page.locator(".md")


def test_markdown_becomes_headings_tables_lists_and_plain_link_text(site, make_page):
    page = make_page()
    body = open_report(page, site, "\n".join([
        "# 요약", "**두 대**는 [공지](https://example.test/notice)를 보고 `apt upgrade` 를 실행하세요.\u2028다음 줄입니다.", "",
        "| 호스트 | 건수 |", " | :--- | ---: | ", "| web01 | 3 |", "", "---", "1. 첫째", "2. 둘째"]))
    expect(body.get_by_role("heading", name="요약", level=2)).to_be_visible()
    expect(body.locator("p")).to_have_text("두 대는 공지를 보고 apt upgrade 를 실행하세요. 다음 줄입니다.")
    expect(body.locator("a")).to_have_count(0)                            # 모델이 쓴 주소로 가는 링크는 만들지 않는다
    expect(body.locator("tbody tr")).to_have_text(["web013"])
    expect(body.locator("hr")).to_have_count(1)
    expect(body.locator("ol li")).to_have_text(["첫째", "둘째"])


@pytest.mark.parametrize(("markdown", "code"), [
    ("```\na\n```python\nb\n```", "a\n```python\nb"), ("~~~~ sh\n~~~\n```\n  ~~~~~  ", "~~~\n```"), ("```sh\na", "a\n\n## 끝")],
    ids=["language", "tildes", "left-open"])
def test_a_code_block_ends_where_the_server_thinks_it_does(site, make_page, markdown, code):
    """서버는 AI 가 닫지 않은 코드 블록을 닫고 그 뒤에 판정하지 못한 부분을 적는다. 화면이 다른 곳에서 닫으면 그 부분이 코드로 보인다."""
    body = open_report(make_page(), site, f"앞의 문장\n{markdown}\n\n## 끝")
    expect(body.locator("p")).to_have_text("앞의 문장")
    assert body.locator("pre").all_text_contents() == [code]
    expect(body.get_by_role("heading", name="끝")).to_have_count(0 if "끝" in code else 1)


def test_lists_keep_their_numbers_and_what_belongs_to_each_item(site, make_page):
    """번호를 새로 세면 본문에서 '2번'이라고 부르는 항목과 화면의 번호가 다르다."""
    body = open_report(make_page(), site, "\n".join([
        "1. 커널", "   - 규모: 3대", "   - 대상", "     - `web01`", "   설명입니다.", "", "2. 재부팅", "- 규모: 1대", "3. 수집", "   10. 포트"]))
    assert body.evaluate("""(md) => {
        const read = (list) => [list.tagName, ...[...list.children].map((li) => [li.value || "", li.firstChild.textContent, ...[...li.querySelectorAll(":scope > ul, :scope > ol")].map(read)])];
        return [...md.querySelectorAll(":scope > ul, :scope > ol")].map(read);
    }""") == [
        ["OL", [1, "커널", ["UL", ["", "규모: 3대"], ["", "대상", ["UL", ["", "web01"]]]]]],
        ["OL", [2, "재부팅"]], ["UL", ["", "규모: 1대"]], ["OL", [3, "수집", ["OL", [10, "포트"]]]]]


def test_the_header_decides_the_columns_of_a_table(site, make_page):
    body = open_report(make_page(), site, "| 호스트 | 조치 |\n|---|---|\n| web01 | 재부팅 | 업데이트 |\n| db01 |\n")
    expect(body.locator("th")).to_have_text(["호스트", "조치"])
    expect(body.locator("tbody td")).to_have_text(["web01", "재부팅 | 업데이트", "db01", ""])       # 남는 칸도 버리지 않는다


def test_a_header_that_repeats_itself_does_not_make_thousands_of_columns(site, make_page):
    body = open_report(make_page(), site, f"{'| 열 ' * 20_000}|\n|---|\n{'| 1 ' * 20_000}|\n")
    expect(body.locator("th")).to_have_count(30)
    expect(body.locator("tbody td")).to_have_count(30)


@pytest.mark.parametrize("line", [
    f"| 열 |\n{' ' * 4_000}x",
    "[" * 400_000,
    "[a](" * 200_000,
    f"- {' ' * 100_000}x\u2028y",
    f"# {' ' * 100_000}x\u2028y",
], ids=["blank-after-a-table-row", "open-brackets", "open-links", "list-item", "heading"])
def test_a_line_that_repeats_itself_does_not_freeze_the_screen(site, make_page, line):
    """줄을 해석하는 시간은 길이에 비례해야 한다. 제곱으로 느려지는 식은 이 길이에서 CPU 를 5초 넘게 쓰고, 지금은 0.2초 안에 끝난다."""
    page = make_page()
    page.add_init_script("const sheet = new CSSStyleSheet(); sheet.replaceSync('.md { display: none }'); document.adoptedStyleSheets = [sheet];")
    cdp = page.context.new_cdp_session(page)
    cdp.send("Performance.enable", {"timeDomain": "threadTicks"})         # 다른 프로그램이 바쁜 컴퓨터에서도 흔들리지 않게 CPU 시간으로 잰다
    expect(open_report(page, site, f"{line}\n\n끝")).to_contain_text("끝", timeout=120_000)      # 긴 글을 배치하는 브라우저의 시간은 뺀다
    busy = next(metric["value"] for metric in cdp.send("Performance.getMetrics")["metrics"] if metric["name"] == "TaskDuration")
    assert busy < 1, busy


def test_a_long_table_does_not_run_into_the_text_after_it_on_paper(site, make_page):
    """화면에서는 긴 표를 그 자리에서 스크롤한다. 종이에서 표의 높이를 막으면 넘친 행 위에 다음 글이 겹쳐 찍힌다."""
    page = make_page()
    body = open_report(page, site, "| 호스트 |\n|---|\n" + "| web01 |\n" * 60 + "\n표 다음의 글")
    after = body.get_by_text("표 다음의 글")
    expect(after).to_be_visible()
    page.emulate_media(media="print")
    table, text = body.locator("table").bounding_box(), after.bounding_box()
    assert table["y"] + table["height"] <= text["y"]


def test_only_the_report_is_printed(site, make_page):
    """메뉴와 탭은 종이에서 누를 수 없다. 넘겨주는 문서의 첫 줄에 다른 화면의 이름이 찍힌다."""
    page = make_page()
    expect(open_report(page, site, "본문")).to_be_visible()
    expect(page.locator("nav:visible")).not_to_have_count(0)
    page.emulate_media(media="print")
    expect(page.locator(":is(nav, header.app-header, button, summary):visible")).to_have_count(0)


def test_paper_is_white_for_a_person_who_uses_the_dark_colours_too(site, make_page):
    """어두운 배경에 맞춘 옅은 글자는 흰 종이에서 읽히지 않는다."""
    colours = []
    for scheme in ("light", "dark"):
        page = make_page(scheme=scheme)
        body = open_report(page, site, "`openssl`\n\n| 호스트 |\n|---|\n| web01 |")
        expect(body).to_be_visible()
        page.emulate_media(media="print")
        colours.append(body.locator(":is(code, th, td)").evaluate_all(
            "(nodes) => nodes.map((node) => { const { color, borderBottomColor, borderInlineEndColor } = getComputedStyle(node); return [color, borderBottomColor, borderInlineEndColor]; })"))
    assert colours[0] == colours[1]


def test_a_table_longer_than_a_page_starts_under_the_text_before_it(site, make_page):
    """표를 통째로 다음 쪽에 넘기면 첫 쪽이 제목만 남고 빈다. 한 쪽에 다 들어가지 않는 표는 어차피 나뉜다."""
    page = make_page()
    expect(open_report(page, site, "## 할 일\n| 호스트 |\n|---|\n" + "| web01 |\n" * 40)).to_be_visible()
    assert len(re.findall(rb"/Type\s*/Page\b", page.pdf(prefer_css_page_size=True))) == 2


def test_a_long_command_is_not_cut_off_on_paper(site, make_page):
    """화면에서는 옆으로 밀어 보지만 종이에서는 잘린 뒷부분을 볼 길이 없다."""
    page = make_page()
    code = open_report(page, site, f"```\n{'sudo apt-get install --only-upgrade openssl ' * 8}\n```").locator("pre")
    expect(code).to_be_visible()
    page.emulate_media(media="print")
    assert code.evaluate("(pre) => pre.scrollWidth <= pre.clientWidth")


def test_the_list_tells_how_much_was_sent_and_received(site, make_page):
    """AI 를 부르지 않은 리포트에는 토큰 수가 없고, 받은 토큰을 세지 않는 AI 서버도 있다."""
    page = make_page()
    [report] = call(site.base, "/v1/reports")
    counts = [(12_345, 6_789), (12_345, None), (None, None)]
    page.route("**/v1/reports", lambda route: route.fulfill(json=[
        {**report, "id": number, "prompt_tokens": sent, "completion_tokens": received} for number, (sent, received) in enumerate(counts, 1)]))
    open_route(page, site.base, "#/reports")
    expect(page.locator("tbody td:last-child")).to_have_text(["12,345 / 6,789", "12,345 / -", "-"])


@pytest.mark.parametrize(("token", "said"), [(ADM, "생성된 리포트가 없습니다. 위 버튼으로 첫 리포트를 만드세요."), (RD, "생성된 리포트가 없습니다.")],
                         ids=["admin", "reader"])
def test_only_a_person_who_can_make_a_report_is_told_to_make_one(site, make_page, token, said):
    page = make_page(token)
    page.route("**/v1/reports", lambda route: route.fulfill(json=[]))
    open_route(page, site.base, "#/reports")
    expect(page.locator("#app .empty")).to_have_text(said)


# ---------------------------------------------------------------------------- 만들기

SETTINGS = "ai_settings"            # 설정을 고쳐야 풀리는 실패에 서버가 붙이는 이름
CUT_OFF = "리포트를 만들지 못했습니다. AI 의 답이 최대 출력 토큰(4096)에 걸려 중간에 잘렸습니다. 설정에서 최대 출력 토큰을 늘리세요."
UNUSABLE = "저장된 AI 설정을 쓸 수 없습니다. 엔드포인트는 /chat/completions 앞까지만 입력하세요."


def generate(page, site, **answer):
    """만들기만 정해진 답을 받게 하고, 목록은 서버가 준 것을 보인다."""
    page.route("**/v1/reports", lambda route: route.fulfill(**answer) if route.request.method == "POST" else route.continue_())
    open_route(page, site.base, "#/reports")
    page.get_by_role("button", name="AI 리포트 생성").click()
    alert = page.locator("#app [role=alert]")
    expect(alert).to_be_visible()
    expect(page.get_by_role("button", name="AI 리포트 생성")).to_be_enabled()
    return alert


def test_a_server_without_an_ai_leads_to_its_settings(site, make_page):
    page = make_page(ADM)
    open_route(page, site.base, "#/reports")
    page.get_by_role("button", name="AI 리포트 생성").click()
    alert = page.locator("#app [role=alert]")
    expect(alert).to_have_text("AI 연결이 설정되지 않았습니다. 설정 화면에서 엔드포인트와 모델을 입력하세요. AI 설정 열기")     # 할 일을 두 번 적지 않는다
    alert.get_by_role("link", name="AI 설정 열기").click()
    settle(page)
    expect(page.get_by_role("heading", name="AI 연결")).to_be_visible()


@pytest.mark.parametrize(("status", "detail"), [(502, CUT_OFF), (409, UNUSABLE)], ids=["cut-off", "unusable"])
@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_a_failure_the_settings_can_mend_leads_to_them(site, make_page, scheme, status, detail):
    page = make_page(ADM, width=390, height=800, scheme=scheme)
    alert = generate(page, site, status=status, json={"detail": detail, "code": SETTINGS})
    expect(alert).to_have_text(f"{detail} AI 설정 열기")
    expect(alert.get_by_role("link")).to_have_attribute("href", "#/settings/ai")
    page.problems.clear()                                                # 만들기가 거절됐다는 브라우저의 기록
    assert_usable(page)


def test_a_report_still_being_made_is_waited_for_instead_of_made_again(site, make_page):
    """답을 잃은 리포트를 서버가 아직 만드는 동안 다시 누르면 429 가 온다. 끝난 뒤 다시 시도하라고만 하면 같은 것을 또 만든다."""
    page, reports, busy = make_page(ADM), call(site.base, "/v1/reports"), "다른 리포트를 만드는 중입니다. 끝난 뒤 다시 시도하세요."
    alert = generate(page, site, status=429, json={"detail": busy})
    expect(alert).to_have_text(f"{busy} 다시 만들기 전에 생성 이력을 확인하세요. 새로 고침")      # 설정과 관계없는 실패라 설정으로 보내지 않는다
    page.route("**/v1/reports", lambda route: route.fulfill(json=[{**reports[0], "id": reports[0]["id"] + 1}, *reports]))
    alert.get_by_role("button", name="새로 고침").click()
    expect(page.locator("tbody tr")).to_have_count(len(reports) + 1)


def test_a_report_whose_answer_was_lost_is_looked_for_before_making_another(site, make_page):
    """AI 의 답은 몇 분씩 걸려 앞의 프록시가 먼저 끊기도 한다. 서버는 리포트를 마저 만드는데, 실패했다고만 하면 같은 것을 또 만든다."""
    def answer(route) -> None:
        if route.request.method == "POST":
            finish()
            route.fulfill(status=504, body="<html>Gateway Time-out</html>")
        else:
            route.fulfill(json=reports)

    page, reports = make_page(ADM, width=390, height=800), call(site.base, "/v1/reports")
    finish = lambda: reports.insert(0, {**reports[0], "id": reports[0]["id"] + 1})
    page.route("**/v1/reports", answer)
    open_route(page, site.base, "#/reports")
    rows, alert, before = page.locator("tbody tr"), page.locator("#app [role=alert]"), len(reports)
    page.get_by_role("button", name="AI 리포트 생성").click()
    expect(alert).to_contain_text("서버에 연결할 수 없습니다(잠시 후 다시 시도). 리포트는 아직 만드는 중이거나 이미 만들어졌을 수 있습니다. 다시 만들기 전에 생성 이력을 확인하세요.")
    expect(alert.get_by_role("link")).to_have_count(0)
    expect(rows).to_have_count(before + 1)
    page.problems.clear()                                                # 만들기가 실패했다는 브라우저의 기록
    assert_usable(page)
    finish()
    alert.get_by_role("button", name="새로 고침").click()
    expect(rows).to_have_count(before + 2)


def test_trying_again_takes_the_last_failure_away(site, make_page):
    page, held = make_page(ADM), []
    alert = generate(page, site, status=502, json={"detail": CUT_OFF, "code": SETTINGS})
    page.route("**/v1/reports", lambda route: held.append(route))
    page.get_by_role("button", name="AI 리포트 생성").click()
    expect(page.get_by_text("생성 중…")).to_be_visible()
    expect(alert).to_have_count(0)
    wait_until(page, lambda: held)
    held[0].abort()


def test_the_screen_says_what_leaves_the_server(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/reports")
    notice = page.locator("#app .notice").first
    for part in ("조치할 항목", "호스트 이름", "IP 주소", "소프트웨어", "취약점", "열린 포트", "사용 승인", "토큰의 수", "오류",
                 "조치할 항목이 없으면 AI 를 부르지 않습니다", "판정하지 못한 부분은 서버가 리포트 끝에 적습니다"):
        expect(notice).to_contain_text(part)


# ---------------------------------------------------------------------------- 근거

HOSTILE = "<img src=x onerror=alert(1)>\n'\"" + "가" * 300
SENT = {"generated_at": "2026-12-01T00:00:00Z", "action_items": [
    {"type": "something_new", "title": HOSTILE, "count": 1, "targets": {"count": 1, "items": [HOSTILE], "truncated": False}}]}
UNKNOWN = {"generated_at": "2026-12-01T00:00:00Z", "newer": {"nested": [None, True, 1.5, [], {"name": HOSTILE}]}, "empty": None}


def assert_whole(page) -> None:
    expect(page.locator("#app img")).to_have_count(0)
    assert page.evaluate("() => document.documentElement.scrollWidth <= innerWidth"), page.url
    assert page.problems == []


def evidence(page, title: str):
    section = page.locator(".report-evidence").filter(has=page.get_by_text(title, exact=True))
    section.locator("summary").click()
    return section.locator("pre")


def test_a_report_shows_what_was_sent_to_the_ai(site, make_page):
    page = make_page(width=390, height=800)
    open_report(page, site, facts={**UNKNOWN, "ai_input": SENT})
    expect(page.get_by_text("AI 분석 작성")).to_be_visible()
    sent = evidence(page, "AI 에 보낸 조치 항목")
    expect(sent).to_contain_text("something_new")
    expect(sent).not_to_contain_text("newer")                            # 보내지 않은 것은 섞지 않는다
    everything = evidence(page, "근거 집계 전체")
    expect(everything).to_contain_text("newer")
    expect(everything).not_to_contain_text("ai_input")
    assert_whole(page)


def test_a_report_made_without_the_ai_says_nothing_was_sent(site, make_page):
    page = make_page()
    open_report(page, site, model="규칙 판정 (AI 미호출)", facts={**UNKNOWN, "ai_input": {"generated_at": "2026-12-01T00:00:00Z", "action_items": []}})
    expect(page.get_by_text("규칙 기반 판정")).to_be_visible()
    expect(page.locator(".report-evidence summary")).to_have_text(["근거 집계 전체"])


def test_an_old_report_does_not_claim_that_nothing_was_sent(site, make_page):
    page = make_page()
    open_report(page, site, facts=UNKNOWN)                               # 보낸 항목을 함께 남기지 않던 때의 리포트
    expect(page.get_by_text("AI 분석 작성")).to_be_visible()
    expect(page.locator(".report-evidence summary")).to_have_text(["근거 집계 전체"])


def test_the_current_facts_open_whatever_they_hold(site, make_page):
    page = make_page(width=390, height=800)
    page.route("**/v1/reports/facts", lambda route: route.fulfill(json=UNKNOWN))
    open_route(page, site.base, "#/reports/facts")
    expect(page.locator("pre.json")).to_contain_text("newer")
    assert_whole(page)
