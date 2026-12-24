"""컨테이너 화면: 이미지에서 컨테이너로 이어지는 링크가 종료된 컨테이너까지 같은 범위를 지킨다."""
from __future__ import annotations

import re

import pytest
from tests.ui.browser import expand_groups, expect, hash_query, open_route, settle
from tests.ui.site import CLUSTER_A, call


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
    open_route(page, site.base, f"#/hosts/{stopped[image]['host_id']}")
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
    open_route(page, site.base, f"#/hosts/{host}")
    page.get_by_role("link", name=re.compile("^nginx:")).first.click()
    settle(page)
    assert hash_query(page) == {}
    expect(page.get_by_label("종료된 컨테이너 포함")).not_to_be_checked()
