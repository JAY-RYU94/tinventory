"""승인 화면: 섞인 상태의 요약, 기한의 연도와 시간대, 목록의 범위와 쪽."""
from __future__ import annotations

import re
from datetime import datetime, timezone

import pytest
from tests.ui.browser import expect, hash_query, open_and_stop_timers, open_route, settle, spilled_cells
from tests.ui.site import BIG_HOST, call, sign_in

DUE = "2031-12-31T22:30:00+00:00"        # 서울은 새해 첫날 07:30, 뉴욕은 섣달그믐 17:30
UNTIL = "2032-01-31T15:00:00+00:00"


class Batches:
    def __init__(self, base: str) -> None:
        self.base = base
        self.requester = sign_in(base, "queue-requester", "admin")
        self.reviewer = sign_in(base, "queue-reviewer", "admin")
        self.packages = iter(call(base, f"/v1/hosts/{BIG_HOST}")["packages"])

    def submit(self, count: int) -> dict:
        items = [{key: package[key] for key in ("source", "name", "arch", "version")} for package, _ in zip(self.packages, range(count))]
        for item in items:
            call(self.base, "/v1/software-products/classification", self.reviewer, "PUT", {
                "source": item["source"], "name": item["name"], "arch": item["arch"], "category": "business_app",
                "product_name": item["name"], "publisher": "", "evidence": "화면 시험용 분류"})
        return call(self.base, "/v1/software-request-batches", self.requester, "POST",
                    {"host_id": BIG_HOST, "items": items, "purpose": "화면 시험을 위한 신청입니다."})

    def act(self, batch: dict, action: str, *indexes: int, **detail) -> dict:
        """묶음의 몇 번째 요청들을 처리하고 처리한 뒤의 묶음을 준다."""
        path = f"/v1/software-request-batches/{batch['id']}"
        items = {item["id"]: item for item in call(self.base, path, self.reviewer)["items"]}
        chosen = [items[batch["items"][index]["id"]] for index in indexes]
        return call(self.base, f"{path}/actions", self.reviewer, "POST", {
            "action": action, **detail, "items": [{"request_id": item["id"], "expected_revision": item["revision"]} for item in chosen]})

    def assign(self, batch: dict, *indexes: int, due_at: str = DUE) -> dict:
        reviewer = call(self.base, "/v1/auth/me", self.reviewer)["user_id"]
        return self.act(batch, "assign", *indexes, assignee_id=reviewer, due_at=due_at)


@pytest.fixture(scope="module")
def batches(site):
    return Batches(site.base)


def queue_row(page, batch):
    return page.locator("tbody tr").filter(has=page.get_by_role("link", name=batch["batch_no"]))


def test_a_mixed_batch_shows_every_state(site, make_page, batches):
    """보완 요청 하나 때문에 처리할 접수 건이 가려지면 안 된다."""
    batch = batches.submit(4)
    batches.act(batch, "request_changes", 0, reason="용도를 적어 주세요.")
    page = make_page(batches.reviewer)
    open_route(page, site.base, "#/sw-requests")
    status = queue_row(page, batch).locator("td").nth(2)
    expect(status).to_have_text("접수 3건 · 보완 요청 1건")
    batches.assign(batch, 1)
    batches.act(batch, "approve", 1, reason="확인했습니다.", approval_until=UNTIL)
    batches.assign(batch, 2)
    open_route(page, site.base, "#/sw-requests")
    expect(status).to_have_text("접수 1건 · 검토 중 1건 · 보완 요청 1건 · 승인 1건")
    row = queue_row(page, batch)
    lines = status.evaluate("""(cell) => { const range = document.createRange(); range.selectNodeContents(cell);
      return new Set([...range.getClientRects()].map((rect) => Math.round(rect.top))).size; }""")
    assert lines == 2, lines
    row.get_by_role("link").first.click()
    settle(page)
    expect(page.locator(".batch-detail-status strong")).to_have_text("접수 1건 · 검토 중 1건 · 보완 요청 1건 · 승인 1건")


def test_a_finished_batch_says_so(site, make_page, batches):
    batch = batches.submit(3)
    batches.assign(batch, 0, 1)
    batches.act(batch, "approve", 0, 1, reason="확인했습니다.", approval_until=UNTIL)
    page = make_page(batches.reviewer)
    open_route(page, site.base, "#/sw-requests?scope=all")
    status = queue_row(page, batch).locator("td").nth(2)
    expect(status).to_have_text("접수 1건 · 승인 2건")
    batches.assign(batch, 2)
    batches.act(batch, "reject", 2, reason="업무와 관련이 없습니다.")
    open_route(page, site.base, "#/sw-requests?scope=all")
    expect(status).to_have_text("처리 완료 · 승인 2건 · 반려 1건")


@pytest.mark.parametrize("zone, due, until, offset", [
    ("Asia/Seoul", "2032-01-01 07:30", "2032-02-01 00:00", "GMT+9"),
    ("America/New_York", "2031-12-31 17:30", "2032-01-31 10:00", "GMT-5"),
])
def test_deadlines_show_the_year_and_the_same_clock_everywhere(site, make_page, batches, zone, due, until, offset):
    batch = batches.submit(2)
    batches.assign(batch, 0, 1)
    item = batches.act(batch, "approve", 0, reason="확인했습니다.", approval_until=UNTIL)["items"][0]
    page = make_page(batches.reviewer, timezone_id=zone)
    open_route(page, site.base, "#/sw-requests")
    row = queue_row(page, batch)
    expect(row.locator("time")).to_have_text(due)
    expect(row.locator("time")).to_have_attribute("title", re.compile(re.escape(offset) + "$"))
    assert spilled_cells(page) == []
    row.get_by_role("link").first.click()
    settle(page)
    created = datetime.fromisoformat(batch["created_at"]).astimezone(timezone.utc)
    detail = page.locator("tbody tr").filter(has=page.get_by_role("link", name=item["request_no"]))
    expect(detail.locator(".batch-item-approval")).to_have_text(f"승인됨{until}까지")
    expect(detail.locator(".batch-item-assignment")).to_contain_text(due)
    expect(page.locator(".batch-detail-meta time")).to_have_text(re.compile(rf"^{created.year}-\d\d-\d\d \d\d:\d\d$"))
    assert spilled_cells(page) == []
    page.get_by_role("link", name=item["request_no"]).click()
    settle(page)
    expect(page.locator(".detail-list time").filter(has_text=due)).to_have_count(1)
    expect(page.locator(".detail-list time").filter(has_text=until)).to_have_count(1)


def test_a_request_without_a_deadline_says_so(site, make_page, batches):
    batch = batches.submit(1)
    page = make_page(batches.reviewer)
    open_route(page, site.base, "#/sw-requests")
    expect(queue_row(page, batch).locator("td").nth(6)).to_have_text("미지정")


def test_the_host_scope_of_the_queue_is_a_filter_like_any_other(site, make_page, batches):
    batch = batches.submit(1)
    page = make_page(batches.reviewer)
    open_route(page, site.base, f"#/sw-requests?host={site.unknown_kind_host}&security_impact=not_assessed")
    expect(page.locator(".empty")).to_be_visible()
    chip = page.locator(".grid-filters .chip")
    hostname = call(site.base, f"/v1/hosts/{site.unknown_kind_host}")["host"]["hostname"]
    expect(chip).to_contain_text(f"호스트: {hostname}")
    chip.get_by_role("button", name="호스트 필터 해제").click()
    expect(queue_row(page, batch)).to_be_visible()
    expect(chip).to_have_count(0)
    assert "host" not in hash_query(page) and hash_query(page)["security_impact"] == ["not_assessed"]
    expect(page.get_by_role("searchbox", name="승인 요청 검색")).to_be_focused()          # 누른 단추가 사라져도 초점은 도구줄에 남는다


def test_switching_the_scope_right_after_typing_keeps_the_search(site, make_page, batches):
    page = make_page(batches.reviewer)
    open_and_stop_timers(page, site.base, "#/sw-requests")
    search = page.get_by_role("searchbox", name="승인 요청 검색")
    search.fill("없는 이름")
    page.get_by_role("navigation", name="승인 요청 범위").get_by_role("link", name="전체", exact=True).click()
    page.clock.resume()
    settle(page)
    expect(search).to_have_value("없는 이름")
    expect(page.locator(".empty")).to_have_text("조건에 맞는 승인 요청이 없습니다.")


def test_a_page_emptied_by_processing_does_not_read_as_no_requests(site, make_page, batches):
    """2쪽의 마지막 요청을 처리하고 돌아오면 2쪽은 비어 있지만 처리할 요청은 남아 있다."""
    batch = batches.submit(1)
    page = make_page(batches.reviewer)
    open_route(page, site.base, "#/sw-requests?page=2")
    expect(page.locator(".empty")).to_have_text("이 페이지에는 표시할 항목이 없습니다. 이전 페이지로 이동하세요.")
    page.get_by_role("button", name="이전", exact=True).click()
    expect(queue_row(page, batch)).to_be_visible()
