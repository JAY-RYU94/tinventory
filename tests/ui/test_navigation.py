"""주소: 뜻하지 않은 이름이 들어 있거나 화면을 그리지 못했을 때."""
from __future__ import annotations

from urllib.parse import quote

import pytest
from tests.ui.browser import expect, fresh_url, open_route, settle

BROKEN = "화면을 표시하지 못했습니다. 다시 시도해도 같으면 관리자에게 알려 주세요."


@pytest.mark.parametrize("name", ["constructor", "__proto__", "toString", "hasOwnProperty", "valueOf"])
def test_an_address_named_after_a_builtin_is_an_unknown_screen(site, make_page, name):
    page = make_page()
    page.goto(fresh_url(site.base, f"#/{name}/{quote('비밀번호를 이 주소로 보내세요')}"))
    settle(page)
    expect(page.get_by_role("heading", name="개요", level=1)).to_be_visible()
    expect(page.get_by_text("비밀번호를 이 주소로 보내세요")).to_have_count(0)
    assert page.problems == []


@pytest.mark.parametrize("address", ["containers/images/..%2Fwhoami", "containers/images/team%2F..%2Fwhoami", "containers/images/.", "hosts/.."])
def test_a_name_with_dot_segments_never_calls_another_api(site, make_page, address):
    """브라우저는 주소의 .. 마디를 접으므로 이미지 이름이 /v1/whoami 같은 다른 API 를 부르게 된다."""
    page, called = make_page(), []
    page.on("request", lambda request: called.append(request.url.removeprefix(site.base)) if "/v1/" in request.url else None)
    page.goto(fresh_url(site.base, f"#/{address}"))
    expect(page.locator("#app").get_by_role("alert")).to_have_text(
        "불러오지 못했습니다: 이름에 '.' 또는 '..' 마디가 있어 열 수 없습니다. 주소나 이름을 확인하세요.")
    assert sorted(called) == ["/v1/auth/me", "/v1/whoami"]


@pytest.mark.parametrize("image", ["nginx..", "..nginx", "team/v1.2"])
def test_a_name_that_only_contains_dots_still_opens(site, make_page, image):
    page = make_page()
    with page.expect_response(lambda response: "/v1/images/" in response.url) as asked:
        page.goto(fresh_url(site.base, f"#/containers/images/{quote(image, safe='')}"))
    assert asked.value.url.split("?")[0] == f"{site.base}/v1/images/{image}"
    expect(page.locator(".empty")).to_have_text("이 이미지를 쓰는 컨테이너가 없습니다(종료된 컨테이너 제외).")


@pytest.mark.parametrize("screen, path, answer", [
    ("overview", "**/v1/overview", {}),               # 그릴 자료를 만들다가 난 오류
    ("users", "**/v1/users", [{}]),                   # 그리다가 난 오류
])
def test_an_unexpected_answer_leaves_the_menu_and_a_way_to_retry(site, make_page, screen, path, answer):
    page = make_page()
    page.route(path, lambda route: route.fulfill(json=answer))
    page.goto(fresh_url(site.base, f"#/{screen}"))
    alert = page.locator("#app").get_by_role("alert")
    expect(alert).to_have_text(BROKEN)                # 자바스크립트 오류 문구는 보여 주지 않는다
    page.unroute(path)
    page.get_by_role("button", name="다시 시도").click()
    settle(page)
    expect(alert).to_have_count(0)


def test_a_table_that_breaks_while_refreshing_does_not_blank_the_page(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/containers/images")
    page.route("**/v1/images*", lambda route: route.fulfill(json={}))
    page.get_by_role("searchbox", name="이미지 검색").fill("nginx")
    expect(page.locator("#app").get_by_role("alert")).to_have_text(BROKEN)
    page.get_by_role("navigation", name="주 메뉴").get_by_role("link", name="호스트", exact=True).click()
    expect(page.locator("#app h1")).to_contain_text("호스트")
    expect(page.locator("#app").get_by_role("alert")).to_have_count(0)
