"""주소: 뜻하지 않은 값이 들어 있거나 화면을 그리지 못했을 때, 그리고 화면을 옮긴 뒤에도 주소가 보이는 화면과 맞는가."""
from __future__ import annotations

import re
from urllib.parse import parse_qs, quote, urlparse

import pytest
from tests.ui.browser import expect, fresh_url, open_and_stop_timers, open_route, press_menu, settle
from tests.ui.site import ADM, RD, call, sign_in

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
    expect(page.locator(".section-links")).to_be_visible()    # 같은 메뉴의 다른 화면으로 갈 수 있다
    page.unroute(path)
    page.get_by_role("button", name="다시 시도").click()
    settle(page)
    expect(alert).to_have_count(0)


@pytest.mark.parametrize("address, box", [("#/hosts", "호스트 검색"), ("#/network", "IP·MAC 검색")])
def test_a_long_line_pasted_into_a_search_box_is_searched_for(site, make_page, address, box):
    """서버는 200자까지 받는다. 넘겨 보내면 까닭을 알 수 없는 오류만 남고 목록이 사라진다."""
    page = make_page()
    open_route(page, site.base, address)
    page.get_by_role("searchbox", name=box).focus()
    with page.expect_response(lambda response: "q=" in response.url) as asked:
        page.evaluate("(text) => document.execCommand('insertText', false, text)", "web01 " * 60)
    assert asked.value.status == 200
    expect(page.get_by_role("alert")).to_have_count(0)


FIXED = {"ai", "allowlist", "batches", "clusters", "edit", "expiring", "facts", "feeds", "images", "list", "new", "ports", "refused", "unapproved"}
REFUSED = re.compile("^(관리자 권한으로 로그인해야 합니다|이 계정에는 승인 요청 권한이 없습니다.)$")


def kind_of(address: str) -> str:
    """이름과 번호를 뺀 주소. 같은 화면의 같은 탭은 하나만 열어 본다."""
    path, _, query = address.removeprefix("#/").partition("?")
    first, *rest = path.split("/")
    tabs = [value for name in ("section", "tab") for value in parse_qs(query).get(name, [])]
    return "?".join(["/".join([first, *(part if part in FIXED else ":id" for part in rest)]), *tabs])


def assigned(site) -> str:
    """모든 서버를 할당받은 담당자."""
    kim, manager = sign_in(site.base, "links-kim", "request"), sign_in(site.base, "links-manager", "admin")
    hosts = [host["host_id"] for host in call(site.base, "/v1/hosts")]
    call(site.base, f"/v1/software-request-scopes/{call(site.base, '/v1/auth/me', kim)['user_id']}", manager, "PUT", {"host_ids": hosts})
    return kim


@pytest.mark.parametrize("sign_in_as, opened", [
    (assigned, {"overview", "hosts/:id", "events", "cves", "sw-requests/new", "business-apps/expiring", "accounts"}),
    (lambda site: RD, {"hosts/:id", "assets/:id", "software/:id", "containers/clusters/:id", "network/ports/:id/:id", "reports/:id", "settings", "settings/feeds"}),
], ids=["assigned", "read"])
def test_no_link_leads_to_a_screen_that_refuses_the_reader(site, make_page, sign_in_as, opened):
    page = make_page(sign_in_as(site))
    node = next(host["host_id"] for host in call(site.base, "/v1/hosts")
                if (detail := call(site.base, f"/v1/hosts/{host['host_id']}"))["k8s"] and detail["asset"]["asset_id"])
    seen, waiting = {}, [("주소창", "#/hosts"), ("주소창", f"#/hosts/{node}")]
    while waiting:
        found_on, address = waiting.pop()
        if kind_of(address) in seen:
            continue
        seen[kind_of(address)] = address
        open_route(page, site.base, address)
        assert page.evaluate("location.hash").split("?")[0] == address.split("?")[0], f"{found_on} 에 닫힌 화면 {address} 로 가는 링크가 있다"
        expect(page.locator("#app").get_by_text(REFUSED), f"{found_on} 에 {address} 로 가는 링크가 있다").to_have_count(0)
        page.evaluate("() => document.querySelectorAll('#app details').forEach((section) => { section.open = true; })")
        waiting += [(address, href) for href in page.locator('a[href^="#/"]').evaluate_all("(links) => links.map((link) => link.getAttribute('href'))")]
    assert opened <= seen.keys()
    assert page.problems == []


def test_a_table_that_breaks_while_refreshing_does_not_blank_the_page(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/containers/images")
    page.route("**/v1/images*", lambda route: route.fulfill(json={}))
    page.get_by_role("searchbox", name="이미지 검색").fill("nginx")
    expect(page.locator("#app").get_by_role("alert")).to_have_text(BROKEN)
    press_menu(page, "호스트·자산")
    expect(page.locator("#app h1")).to_contain_text("호스트")
    expect(page.locator("#app").get_by_role("alert")).to_have_count(0)


PAGED = ("#/cves?page={}", "#/software?page={}", "#/business-apps?page={}", "#/business-apps/unapproved?page={}",
         "#/business-apps/expiring?page={}", "#/business-apps/allowlist?page={}", "#/sw-requests?page={}",
         "#/assets/{asset}?tab=cves&asset_cve_page={}", "#/assets/{asset}?tab=history&history_page={}")


@pytest.mark.parametrize("address, number", [*(("#/events?page={}", number) for number in ("abc", "0", "-3", "1.5", "99999999999999999999")),
                                             *((address, "abc") for address in PAGED)])
def test_a_page_number_that_makes_no_sense_opens_the_first_page(site, make_page, address, number):
    page, sent = make_page(), []
    page.on("request", lambda request: sent.extend(parse_qs(urlparse(request.url).query).get("page", [])))
    open_route(page, site.base, address.format(number, asset=site.linked_asset), expand_inventory=False)
    assert sent == ["1"]
    expect(page.locator("#app").get_by_role("alert")).to_have_count(0)


@pytest.mark.parametrize("address", ["#/hosts?status=nope&has=nope", "#/kernels?platform=nope&compliant=nope&reboot=nope", "#/events?type=nope",
                                     "#/network/ports?proto=nope&exposure=nope", "#/containers/list?state=nope&active=nope&runtime=nope",
                                     "#/assets?kind=nope&status=nope", "#/sw-requests?status=nope&security_impact=nope&sort=nope&direction=nope",
                                     "#/sw-requests?sort=due&direction=nope"])
def test_a_condition_the_screen_does_not_offer_is_not_sent(site, make_page, address):
    page, sent = make_page(), []
    page.on("request", lambda request: sent.append(urlparse(request.url).query))
    open_route(page, site.base, address, expand_inventory=False)
    assert "nope" not in "&".join(sent)
    expect(page.locator("#app").get_by_role("alert")).to_have_count(0)
    assert page.locator(".grid-select-value").all_inner_texts() and "nope" not in page.locator("#app").inner_text()


@pytest.mark.parametrize("address, name", [("#/assets/P-1001", "asset_id"), ("#/network/ports/tcp/ssh", "port"), ("#/network/ports/sctp/22", "proto")])
def test_an_address_the_server_cannot_read_is_explained_in_korean(site, make_page, address, name):
    page = make_page()
    page.goto(fresh_url(site.base, address))
    expect(page.locator("#app").get_by_role("alert")).to_have_text(f"불러오지 못했습니다: {name}: 값의 형식이나 범위가 맞지 않습니다. 확인하고 다시 시도하세요.")


@pytest.mark.parametrize("purpose, reason", [("점검\x07 도구", "purpose: 제어문자를 사용할 수 없습니다."), ("점검", "요청 사유는 5자 이상 입력하세요.")])
def test_a_reason_the_server_wrote_is_shown_as_it_is(site, make_page, purpose, reason):
    page = make_page()
    product = {"source": "dpkg", "name": "bash", "arch": "", "version": "1"}
    refused = page.request.post(f"{site.base}/v1/software-request-batches", headers={"Authorization": f"Bearer {ADM}"},
                                data={"host_id": "h", "items": [product], "purpose": purpose})
    page.route("**/v1/assets?*", lambda route: route.fulfill(status=refused.status, content_type="application/json", body=refused.body()))
    page.goto(fresh_url(site.base, "#/assets"))
    expect(page.locator("#app").get_by_role("alert")).to_have_text(f"불러오지 못했습니다: {reason}")


@pytest.mark.parametrize("address, last_request", [("#/assets/{asset}?saved=1", "**/v1/hosts/*"),
                                                   ("#/business-apps/allowlist?page=5", "**/v1/software-preapprovals?page=1&*")])
def test_a_screen_left_while_loading_does_not_change_the_address(site, make_page, address, last_request):
    """늦게 끝난 조회가 '저장됨' 표시나 없어진 쪽을 고치려고 주소를 바꾸면, 그 사이 옮겨 간 화면의 주소가 바뀐다."""
    page, held = make_page(), []
    page.route(last_request, held.append)
    with page.expect_request(last_request):
        page.goto(fresh_url(site.base, address.format(asset=site.linked_asset)))
    press_menu(page, "컨테이너")
    settle(page)
    with page.expect_response(last_request) as late:
        held[0].continue_()
    late.value.finished()
    page.evaluate("() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))")
    assert page.evaluate("location.hash") == "#/containers"


SEARCHES = pytest.mark.parametrize("address, box", [("#/hosts", "호스트 검색"), ("#/business-apps", "업무용 앱 검색"), ("#/sw-requests", "승인 요청 검색")])


@SEARCHES
def test_typing_a_search_asks_the_server_once_after_a_pause(site, make_page, address, box):
    page, asked = make_page(), []
    open_and_stop_timers(page, site.base, address)
    page.on("request", lambda request: asked.append(parse_qs(urlparse(request.url).query).get("q")))
    page.get_by_role("searchbox", name=box).press_sequentially("ssl")
    page.clock.run_for(240)
    assert asked == []
    with page.expect_response(lambda response: "q=ssl" in response.url):
        page.clock.run_for(20)
    assert asked == [["ssl"]]


@SEARCHES
def test_a_search_typed_just_before_leaving_is_still_there_on_return(site, make_page, address, box):
    """검색은 입력이 잠시 멎은 뒤에 서버에 묻는다. 그 전에 다른 곳으로 옮겨도 친 글자는 돌아왔을 때 남아 있어야 한다."""
    page = make_page()
    open_and_stop_timers(page, site.base, address)
    page.get_by_role("searchbox", name=box).fill("ssl")
    press_menu(page, "컨테이너")
    page.clock.resume()
    settle(page)
    page.go_back()
    settle(page)
    expect(page.get_by_role("searchbox", name=box)).to_have_value("ssl")


@pytest.mark.parametrize("address, box, path", [("#/hosts", "호스트 검색", "**/v1/hosts?*"), ("#/assets", "자산 검색", "**/v1/assets?*"), ("#/kernels", "호스트 검색", "**/v1/kernels/hosts?*")])
def test_a_list_that_could_not_be_searched_can_be_asked_again(site, make_page, address, box, path):
    page = make_page()
    open_route(page, site.base, address)
    rows, search, failed = page.locator("#app tbody tr"), page.get_by_role("searchbox", name=box), page.locator("#app .error")
    all_rows = rows.count()
    page.route(path, lambda route: route.abort())
    search.fill("web")
    expect(failed).to_contain_text("서버에 연결할 수 없습니다")
    page.unroute(path)
    search.fill("")                                                   # 앞의 검색어로 되돌려도 다시 묻는다
    expect(rows).to_have_count(all_rows)
    page.route(path, lambda route: route.abort())
    search.fill("web")
    expect(failed).to_contain_text("서버에 연결할 수 없습니다")
    page.unroute(path)
    failed.get_by_role("button", name="다시 시도").click()
    expect(rows.first).to_contain_text("web")
    assert 0 < rows.count() < all_rows
    expect(failed).to_have_count(0)
    expect(search).to_have_value("web")
