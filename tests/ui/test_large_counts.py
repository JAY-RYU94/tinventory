"""서버와 컨테이너가 수천 개일 때의 수도 읽을 수 있다. 어느 화면에서나 천 단위로 끊어 적는다."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

import pytest

from tests.server.conftest import ctr, dpkg, hw, iface, k8s, port
from tests.ui.browser import expect, grid_trigger, open_route
from tests.ui.fleet import running_fleet

CLUSTER, NO_PODS = "b2" * 32, "c3" * 32
MANY = 12_000       # 서버가 센 수에 더하는 값
ROWS = 1_234        # 화면이 세는 목록의 길이


@pytest.fixture(scope="module")
def fleet(tmp_path_factory):
    with running_fleet(tmp_path_factory.mktemp("counts")) as running:
        for host in ("a", "b"):
            running.report(host, f"node-{host}", packages=[dpkg("openssl", "3.0.2")], hardware=hw("physical", "SN-SAME"),
                           interfaces=[iface(addresses=("10.0.0.5/24",))], ports=[port("tcp", 23)], k8s=k8s(CLUSTER),
                           containers=[ctr("web", "nginx:1.25", pod="web-1", namespace="prod"), ctr("tool", "busybox:1")])
        running.report("c", "node-c", k8s=k8s(NO_PODS), containers=[ctr("tool", "busybox:1", runtime="docker")])
        running.asset = running.call("/v1/assets", "POST", {"asset_no": "P-1", "kind": "virtual", "host_id": "a"})["id"]
        physical = running.call("/v1/assets", "POST", {"asset_no": "P-2", "kind": "physical"})["id"]
        running.call(f"/v1/assets/{running.asset}", "PUT", {"asset_no": "P-1", "kind": "virtual", "host_id": "a", "parent_asset_id": physical})
        yield running


COUNT = re.compile(r"_count$|^(total|assets|linked|uncollected|unregistered|physical|virtual|\w+_mismatch)$")


def many(value):
    if isinstance(value, dict):
        return {key: item + MANY if type(item) is int and COUNT.search(key) else many(item) for key, item in value.items()}
    return [many(item) for item in value] if isinstance(value, list) else value


# 보이는 글자와, 가리키거나 화면을 읽어 줄 때 쓰는 이름
WORDS_JS = """() => [document.querySelector('#app').innerText,
  ...[...document.querySelectorAll('#app [title], #app [aria-label]')].flatMap((node) => [node.title, node.getAttribute('aria-label')])].filter(Boolean).join('\\n')"""


@pytest.mark.parametrize("route", [
    "#/kernels", "#/network/ports", "#/containers", f"#/containers/clusters/{CLUSTER}", f"#/containers/clusters/{NO_PODS}",
    "#/containers/images", "#/containers/images/nginx", "#/containers/list", "#/assets", "#/assets/{asset}?tab=cves", "#/assets/{asset}?tab=history", "#/events"])
def test_large_counts_are_written_so_they_can_be_read(fleet, make_page, route):
    def answer(asked):
        response = asked.fetch()
        asked.fulfill(response=response, json=many(response.json()))

    page = make_page()
    page.route("**/v1/**", answer)
    open_route(page, fleet.base, route.format(asset=fleet.asset))
    if route == "#/kernels":
        grid_trigger(page, "실행 중 커널").click()
    words = page.evaluate(WORDS_JS)
    assert re.search(r"12,0\d\d", words), "부풀린 수가 화면에 없다"
    assert re.findall(r".*(?<![\dA-Za-z.,:-])\d{5}(?![\dA-Za-z.,:-]).*", words) == []
    assert page.problems == []


def test_long_lists_are_counted_so_the_number_can_be_read(fleet, make_page):
    def copies(row, key, **changes):
        return [{**row, key: f"{row[key]}-{number}", **changes} for number in range(ROWS)]

    host, detail, software = fleet.call("/v1/hosts")[0], fleet.call("/v1/hosts/a"), fleet.call("/v1/hosts/a/software-summary")
    detail |= {key: copies(detail[key][0], name) for key, name in (("containers", "container_id"), ("interfaces", "name"), ("ports", "bind"))}
    answers = {
        "/v1/hosts": copies(host, "host_id", ips=[f"10.0.{number // 250}.{number % 250}" for number in range(ROWS + 2)]),
        "/v1/hosts/a": detail, "/v1/hosts/a/software-summary": {**software, "items": copies(software["items"][0], "name")},
        "/v1/network/ips": copies(fleet.call("/v1/network/ips")[0], "ip", duplicate=True)}
    page = make_page()
    page.route("**/v1/**", lambda asked: asked.fulfill(json=answers[path]) if (path := urlsplit(asked.request.url).path) in answers else asked.fallback())
    open_route(page, fleet.base, "#/hosts", expand_inventory=False)
    expect(page.get_by_role("heading", level=1)).to_have_text("호스트 (1,234)")
    expect(page.locator("#app tbody tr").first).to_contain_text("10.0.0.0, 10.0.0.1 +1,234")
    for section, shown in (("software", ["설치 항목 1,234개"]), ("containers", ["수집된 컨테이너 1,234개"]), ("network", ["인터페이스 1,234개", "포트 1,234개"])):
        open_route(page, fleet.base, f"#/hosts/a?section={section}", expand_inventory=False)
        assert [" ".join(heading.split()) for heading in page.locator("#app .grid-heading").all_inner_texts()] == shown
    open_route(page, fleet.base, "#/network", expand_inventory=False)
    expect(page.locator(".conflict-notice strong")).to_have_text("IP 충돌 1,234건")
    assert page.problems == []
