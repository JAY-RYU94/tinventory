"""AI 리포트 화면. 글의 모양은 모델이 정하므로 어떤 글이 와도 화면이 멈추지 않아야 한다."""
from __future__ import annotations

import pytest
from tests.ui.browser import expect, fresh_url
from tests.ui.site import call


def open_report(page, site, markdown: str):
    report = call(site.base, f"/v1/reports/{site.report_id}")
    page.route(f"**/v1/reports/{site.report_id}", lambda route: route.fulfill(json={**report, "markdown": markdown}))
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
