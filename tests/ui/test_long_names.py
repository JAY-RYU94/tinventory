"""서버 한 대가 한도까지 긴 이름을 보내도, 목록의 다른 열이 화면 밖으로 밀려나지 않는다."""
from __future__ import annotations

import re
from datetime import timedelta

import pytest

from swinventory.common.models import OsInfo
from tests.server.conftest import ctr, dpkg, hw, iface, k8s, port
from tests.ui.browser import expect, open_route, settle, spilled_cells
from tests.ui.fleet import assert_usable, running_fleet

CLUSTER = "b2" * 32
NAME = "w" * 255        # 띄어쓰기도 붙임표도 없어 줄을 바꿀 자리가 없다


@pytest.fixture(scope="module")
def fleet(tmp_path_factory):
    with running_fleet(tmp_path_factory.mktemp("long")) as running:
        for ago, build in ((timedelta(hours=1), "1"), (timedelta(0), "2")):
            running.report(
                "wide", NAME, ago=ago, os=OsInfo("debian", "O" * 255, "8" * 64), kernel="9" * 128,
                packages=[dpkg("openssl", "3" * 250 + build)], hardware=hw("physical", "S" * 128, "h." + "d" * 250),
                interfaces=[iface("n" * 64)], ports=[port("tcp", 8080)], k8s=k8s(CLUSTER, f"https://{'a' * 240}:6443", "v" * 64),
                containers=[ctr("c" * 255, "registry.example/" + "i" * 490 + build, pod="p" * 255, namespace="s" * 255)])
        ledger = {"kind": "physical", "hostname": NAME, "domain": "d" * 255}
        running.asset = running.call("/v1/assets", "POST", {"asset_no": "P-1", "host_id": "wide", **ledger})["id"]
        running.call("/v1/assets", "POST", {"asset_no": "P-2", **ledger, "hostname": "u" * 255})      # 수집하지 않는 장비
        yield running


# 표가 자리에 다 들어가지 않을 때, 혼자서 자리의 많은 부분을 쓰는 열
PUSHING_JS = """() => [...document.querySelectorAll('#app .table-wrap > .scroll')].filter((box) => box.offsetParent && box.scrollWidth > box.clientWidth)
  .flatMap((box) => [...box.querySelectorAll('thead th')].map((cell) => [cell.textContent, Math.round(cell.offsetWidth)])).filter(([, width]) => width > 450)"""


@pytest.mark.parametrize("route", [
    "#/overview", "#/hosts", "#/hosts/wide", "#/kernels", "#/events", "#/network", "#/network/ports", "#/containers", f"#/containers/clusters/{CLUSTER}",
    "#/containers/images", "#/containers/list", "#/assets", "#/assets/{asset}/edit", "#/software/openssl"])
def test_one_server_with_long_names_does_not_push_the_other_columns_away(fleet, make_page, route):
    page = make_page()
    open_route(page, fleet.base, route.format(asset=fleet.asset))
    page.evaluate("() => document.querySelectorAll('#app details:not([open]) > summary, #app .row-expand-toggle[aria-expanded=false]').forEach((node) => node.click())")
    settle(page)
    expect(page.locator("#app").get_by_text("불러오는 중")).to_have_count(0)
    assert re.search(r"(\w)\1{99}", page.locator("#app").inner_text()), "긴 값이 화면에 없다"
    assert page.evaluate(PUSHING_JS) == []
    assert spilled_cells(page) == []
    assert_usable(page)
