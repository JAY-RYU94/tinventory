"""컨테이너 화면: 이미지에서 컨테이너로 이어지는 링크가 종료된 컨테이너까지 같은 범위를 지키고, 누른 숫자와 열린 목록의 수가 같다."""
from __future__ import annotations

import json
import re

import pytest
from tests.server.conftest import ctr, k8s
from tests.ui.browser import csv_query, expand_groups, expect, grid_trigger, hash_query, open_route, settle
from tests.ui.checks import assert_usable
from tests.ui.fleet import running_fleet
from tests.ui.site import CLUSTER_A, RD, call


@pytest.fixture(scope="module")
def stopped(site):
    """종료된 컨테이너만 남은 이미지. 도커 서버의 alpine 과 클러스터 노드의 team/migrate 다."""
    rows = call(site.base, "/v1/containers")
    running = {row["image"] for row in rows if row["state"] != "exited"}
    found = {row["image"]: row for row in rows if row["image"] not in running}
    assert set(found) == {"alpine:3.18", "team/migrate:0.9"}, found
    return found


def listed_images(page) -> set[str]:
    expand_groups(page)
    column = page.locator("thead").first.locator("th").all_inner_texts().index("이미지") + 1
    return set(page.locator(f"tbody td:nth-child({column})").all_inner_texts())


@pytest.mark.parametrize("image", ["alpine:3.18", "team/migrate:0.9"])
def test_the_image_of_a_stopped_container_opens_from_its_host(site, make_page, stopped, image):
    page = make_page()
    open_route(page, site.base, f"#/hosts/{stopped[image]['host_id']}?section=containers")
    page.get_by_role("link", name=image, exact=True).click()
    settle(page)
    expect(page.get_by_role("heading", level=1)).to_have_text(image.split(":")[0])
    assert listed_images(page) == {image}
    expect(page.locator("tbody").first).to_contain_text("종료")
    assert page.problems == []


def test_the_images_list_keeps_stopped_containers_in_every_link(site, make_page, stopped):
    page = make_page()
    open_route(page, site.base, "#/containers/images?all=1")
    page.get_by_role("link", name=re.compile(r"^3\.18 ×")).click()                      # 태그 → 컨테이너 목록
    settle(page)
    assert listed_images(page) == {"alpine:3.18"}
    page.go_back()
    page.get_by_role("link", name="alpine", exact=True).click()                         # 이름 → 이미지 상세
    settle(page)
    assert listed_images(page) == {"alpine:3.18"}
    page.get_by_role("link", name="목록에서 검색·CSV 내보내기 →").click()               # 상세 → 컨테이너 목록
    settle(page)
    assert listed_images(page) == {"alpine:3.18"}
    page.go_back()
    page.get_by_role("button", name="3.18").click()                                     # 태그 막대 → 컨테이너 목록
    settle(page)
    assert listed_images(page) == {"alpine:3.18"}
    page.go_back()
    page.get_by_role("link", name="← 이미지").click()
    settle(page)
    assert hash_query(page) == {"all": ["1"]}


def test_an_image_without_running_containers_says_so_and_can_show_the_stopped_ones(site, make_page, stopped):
    """즐겨찾기한 이미지의 컨테이너가 모두 종료되면 오류 화면이 아니라 이유가 나와야 한다."""
    page = make_page()
    open_route(page, site.base, "#/containers/images/alpine")
    expect(page.get_by_role("heading", level=1)).to_have_text("alpine")
    expect(page.locator(".empty")).to_have_text("이 이미지를 쓰는 컨테이너가 없습니다(종료된 컨테이너 제외).")
    page.get_by_label("종료된 컨테이너 포함").click()       # 표시는 새 목록이 오면 바뀐다. check() 는 누른 즉시 바뀌기를 기대한다
    settle(page)
    assert hash_query(page) == {"all": ["1"]}
    expect(page.get_by_label("종료된 컨테이너 포함")).to_be_focused()
    assert listed_images(page) == {"alpine:3.18"}


def test_the_cluster_scope_and_the_stopped_scope_combine(site, make_page, stopped):
    page = make_page()
    open_route(page, site.base, f"#/containers/images/team%2Fmigrate?cluster={CLUSTER_A}")
    expect(page.locator(".empty")).to_have_text(
        "이 클러스터에는 이 이미지를 쓰는 컨테이너가 없습니다(종료된 컨테이너 제외). 클러스터 범위를 해제하면 전체를 볼 수 있습니다.")
    page.get_by_label("종료된 컨테이너 포함").click()       # 표시는 새 목록이 오면 바뀐다. check() 는 누른 즉시 바뀌기를 기대한다
    settle(page)
    assert hash_query(page) == {"cluster": [CLUSTER_A], "all": ["1"]}
    assert listed_images(page) == {"team/migrate:0.9"}
    page.get_by_role("button", name="클러스터 필터 해제").click()
    settle(page)
    assert hash_query(page) == {"all": ["1"]}
    assert listed_images(page) == {"team/migrate:0.9"}


def test_running_images_still_open_without_stopped_containers(site, make_page):
    page = make_page()
    host = next(row["host_id"] for row in call(site.base, "/v1/containers?active=true") if row["image"].startswith("nginx:"))
    open_route(page, site.base, f"#/hosts/{host}?section=containers")
    page.get_by_role("link", name=re.compile("^nginx:")).first.click()
    settle(page)
    assert hash_query(page) == {}
    expect(page.get_by_label("종료된 컨테이너 포함")).not_to_be_checked()


# --- 숫자와 그 숫자로 여는 목록 ---

A, B = "a1" * 32, "b2" * 32


@pytest.fixture(scope="module")
def mixed(tmp_path_factory):
    """모든 상태의 컨테이너를 클러스터 둘, 클러스터를 못 알아낸 노드, 도커 서버에 나눠 둔다. 클러스터 B 는 주소를 읽을 수 없는 노드뿐이다."""
    with running_fleet(tmp_path_factory.mktemp("containers")) as fleet:
        fleet.report("n1", "k8s-a1", k8s=k8s(A), containers=[
            ctr("web", "nginx:1.2", pod="web-1", namespace="prod"), ctr("proxy", "nginx:1.25", pod="web-1", namespace="prod", state="created"),
            ctr("job", "busybox:1.36", pod="job-1", namespace="batch", state="exited"),
            ctr("shell", "team/nginx:1.2", runtime="docker", state="paused"), ctr("lost", "team/nginx:1.2", pod="lost-1", namespace="tools", state="unknown")])
        fleet.report("n2", "k8s-a2", k8s=k8s(A), containers=[
            ctr("web", "nginx:1.2", pod="web-1", namespace="dev"), ctr("job", "busybox:1.36", pod="job-2", namespace="prod", state="exited")])
        fleet.report("n3", "k8s-b1", k8s=k8s(B), containers=[ctr("web", "nginx:1.2-alpine", pod="web-9", namespace="prod")])
        fleet.repo.save_k8s("n3", k8s(B, api="https://[bad"), fleet.clock().isoformat())
        fleet.report("n4", "k8s-x1", k8s=k8s("", ""), containers=[ctr("web", "nginx:1.2", pod="web-9", namespace="prod")])
        fleet.report("d1", "docker01", containers=[
            ctr("a", "localhost:5000/nginx", runtime="docker"), ctr("b", "nginx@sha256:" + "d" * 64, runtime="docker"),
            ctr("c", "nginx", runtime="docker", state="paused"), ctr("d", "nginx:1.2", runtime="docker", state="exited")])
        yield fleet


NUMBERS_JS = r"""() => {
  const found = [...document.querySelectorAll('#app a.card')].map((card) => [card.querySelector('.value').textContent, card.getAttribute('href')]);
  for (const link of document.querySelectorAll('#app a.button-link, #app a.badge, #app td a')) {
    const number = /컨테이너 (\d+)개/.exec(link.getAttribute('aria-label') || link.title || link.textContent);
    if (number) found.push([number[1], link.getAttribute('href')]);
  }
  return found;
}"""


@pytest.mark.parametrize("route, links", [
    ("#/containers", 2 + 3), (f"#/containers/clusters/{A}", 1 + 2 + 3 + 2 + 3), (f"#/containers/clusters/{B}", 1 + 1 + 1 + 1 + 1),
    ("#/containers/clusters/unknown", 1 + 1 + 1 + 1 + 1), ("#/containers/images", 3 + 7), ("#/containers/images?all=1", 4 + 8)])
def test_every_number_opens_a_list_of_that_size(mixed, make_page, route, links):
    """실행 중 6개를 눌렀는데 생성됨·일시정지까지 9개가 나오면 어느 쪽이 맞는지 알 수 없다."""
    page = make_page(token=RD)
    open_route(page, mixed.base, route)
    numbers = page.evaluate(NUMBERS_JS)
    assert len(numbers) == links, numbers
    for number, href in numbers:
        open_route(page, mixed.base, href, expand_inventory=False)
        assert page.locator("#app .grid-toolbar-count").first.inner_text() == f"{number}개", href
    assert page.problems == []


def test_the_running_card_lists_only_the_running_ones(mixed, make_page):
    page = make_page()
    open_route(page, mixed.base, "#/containers")
    page.locator("a.card", has_text="실행 중 컨테이너").click()
    settle(page)
    expect(grid_trigger(page, "상태 필터")).to_have_text(re.compile("실행 중"))
    expand_groups(page)
    states = page.locator("details.server-group tbody tr td:last-child").all_inner_texts()
    assert states == ["실행 중"] * 6
    assert csv_query(page) == {"state": ["running"], "format": ["csv"]}


def test_the_list_asks_only_for_the_containers_of_the_opened_server(mixed, make_page):
    page, asked = make_page(token=RD), []
    page.on("request", lambda request: asked.append(request.url.partition("/v1/")[2]) if "/v1/container" in request.url else None)
    open_route(page, mixed.base, "#/containers/list?q=nginx&active=1", expand_inventory=False)
    groups = page.locator("details.server-group")
    expect(groups).to_have_count(5)
    expect(page.locator(".grid-toolbar-count")).to_have_text("10개")
    docker = groups.filter(has_text="docker01").locator("summary")
    expect(docker).to_contain_text("3개")
    expect(docker).to_contain_text("외 2종")
    assert asked == ["container-hosts?active=1&q=nginx"]
    docker.click()
    expect(groups.filter(has_text="docker01").locator("tbody tr")).to_have_count(3)
    assert asked[1:] == ["containers?active=1&host=d1&q=nginx"]
    assert page.problems == []


def test_one_node_with_an_unreadable_address_does_not_hide_the_clusters(mixed, make_page):
    page = make_page()
    open_route(page, mixed.base, "#/containers")
    names = page.locator("tbody tr td:first-child").all_inner_texts()
    assert names == ["a1a1a1a1 (10.0.0.1)", "b2b2b2b2", "(클러스터 미확인)"]
    for name, node in (("a1a1a1a1 (10.0.0.1)", "k8s-a2"), ("b2b2b2b2", "k8s-b1")):
        open_route(page, mixed.base, "#/containers")
        page.get_by_role("link", name=name, exact=True).click()
        settle(page)
        expect(page.get_by_role("heading", level=1)).to_have_text(name)
        expect(page.get_by_role("link", name=node, exact=True)).to_be_visible()
    assert page.problems == []


def test_containers_outside_kubernetes_are_explained_in_the_namespaces(mixed, make_page):
    """네임스페이스별 수를 더해도 클러스터의 수가 되지 않는 까닭을 알려 준다."""
    page = make_page()
    note = page.get_by_text("네임스페이스가 없어 이 표에 없습니다", exact=False)
    open_route(page, mixed.base, f"#/containers/clusters/{A}")
    expect(note).to_contain_text("1개")
    assert_usable(page)
    open_route(page, mixed.base, f"#/containers/clusters/{B}")
    expect(note).to_have_count(0)


def test_every_state_can_be_chosen(mixed, make_page):
    page = make_page()
    open_route(page, mixed.base, "#/containers/list?state=unknown", expand_inventory=False)
    expect(grid_trigger(page, "상태 필터")).to_have_text(re.compile("알 수 없음"))
    expect(page.locator(".grid-toolbar-count")).to_have_text("1개")


def test_a_new_cluster_name_is_shown_at_once(mixed, make_page):
    page = make_page()
    open_route(page, mixed.base, f"#/containers/clusters/{B}")
    heading, name, save = page.get_by_role("heading", level=1), page.get_by_label("이름", exact=True), page.get_by_role("button", name="저장", exact=True)
    name.fill("<b>개발</b>")
    page.route("**/v1/k8s/clusters/*/name", lambda route: route.fulfill(status=409, content_type="application/json", body=json.dumps(
        {"detail": "다른 관리자가 방금 클러스터 이름을 바꿨습니다. 다시 저장하세요."})))
    save.click()
    expect(page.get_by_role("alert").filter(has_text="다시 저장하세요")).to_be_visible()
    expect(name).to_have_value("<b>개발</b>")
    page.unroute("**/v1/k8s/clusters/*/name")
    save.click()
    expect(heading).to_have_text("<b>개발</b>")
    expect(page.get_by_role("status").filter(has_text="저장했습니다.")).to_be_visible()
    expect(page.get_by_role("alert").filter(visible=True)).to_have_count(0)
    page.reload()
    expect(heading).to_have_text("<b>개발</b>")
    name.fill("")
    page.keyboard.press("Enter")
    expect(heading).to_have_text("b2b2b2b2")                             # 비우면 기본 이름으로 돌아간다
    expect(name).to_have_value("")
    expect(name).to_have_attribute("placeholder", "b2b2b2b2")
