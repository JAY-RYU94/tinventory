"""서버 한 대가 한도까지 긴 이름을 보내도, 목록의 다른 열이 화면 밖으로 밀려나지 않는다."""
from __future__ import annotations

import re
from datetime import timedelta

import pytest

from swinventory.common.models import OsInfo, PackageRecord
from tests.server.conftest import ctr, dpkg, hw, iface, k8s, port
from tests.ui.browser import expect, open_route, settle, spilled_cells
from tests.ui.checks import assert_usable
from tests.ui.fleet import running_fleet
from tests.ui.site import HOST_SECTIONS

CLUSTER = "b2" * 32
NAME = "w" * 255        # 띄어쓰기도 붙임표도 없어 줄을 바꿀 자리가 없다
APPS = [{"source": "win_registry", "name": letter * 512, "arch": "x" * 32, "version": "7" * 256} for letter in "abc"]


@pytest.fixture(scope="module")
def fleet(tmp_path_factory):
    with running_fleet(tmp_path_factory.mktemp("long")) as running:
        for ago, build in ((timedelta(hours=1), "1"), (timedelta(0), "2")):
            running.report(
                "wide", NAME, ago=ago, os=OsInfo("debian", "O" * 255, "8" * 64), kernel="9" * 128,
                packages=[dpkg("openssl", "3" * 250 + build), *(PackageRecord(**app, package_type="application") for app in APPS)],
                sources=("dpkg", "win_registry"), hardware=hw("physical", "S" * 128, "h." + "d" * 250),
                interfaces=[iface("n" * 64)], ports=[port("tcp", 8080)], k8s=k8s(CLUSTER, f"https://{'a' * 240}:6443", "v" * 64),
                containers=[ctr("c" * 255, "registry.example/" + "i" * 490 + build, pod="p" * 255, namespace="s" * 255)])
        ledger = {"kind": "physical", "hostname": NAME, "domain": "d" * 255}
        running.asset = running.call("/v1/assets", "POST", {"asset_no": "P-1", "host_id": "wide", **ledger})["id"]
        running.call("/v1/assets", "POST", {"asset_no": "P-2", **ledger, "hostname": "u" * 255})      # 수집하지 않는 장비
        running.batch = running.call("/v1/software-request-batches", "POST", {"host_id": "wide", "items": APPS[:1], "purpose": "p" * 2000})
        yield running


# 표가 자리에 다 들어가지 않을 때, 혼자서 자리의 많은 부분을 쓰는 열
PUSHING_JS = """() => [...document.querySelectorAll('#app .table-wrap > .scroll')].filter((box) => box.offsetParent && box.scrollWidth > box.clientWidth)
  .flatMap((box) => [...box.querySelectorAll('thead th')].map((cell) => [cell.textContent, Math.round(cell.offsetWidth)])).filter(([, width]) => width > 450)"""


@pytest.mark.parametrize("route", [
    "#/overview", "#/hosts", *(f"#/hosts/wide?section={section}" for section in ("", *HOST_SECTIONS)), "#/kernels", "#/events", "#/network", "#/network/ports", "#/containers", f"#/containers/clusters/{CLUSTER}",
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


@pytest.mark.parametrize("width", [390, 1360])
@pytest.mark.parametrize("route", [
    "#/sw-requests?scope=all&host=wide", "#/sw-requests/batches/{batch[id]}", "#/sw-requests/{batch[items][0][id]}", "#/business-apps", "#/business-apps/unapproved"])
def test_long_names_do_not_widen_the_approval_screens(fleet, make_page, route, width):
    page = make_page(width=width)
    open_route(page, fleet.base, route.format(batch=fleet.batch))
    expect(page.locator("#app")).to_contain_text("w" * 255 if "sw-requests" in route else "a" * 512)
    assert spilled_cells(page) == []
    assert_usable(page)


@pytest.mark.parametrize("width", [390, 1360])
def test_a_long_software_name_does_not_widen_the_request_form(fleet, make_page, width):
    page = make_page(width=width)
    open_route(page, fleet.base, "#/hosts/wide?section=software&software_filter=requestable")
    page.get_by_role("button", name="현재 화면에 보이는 항목 선택").click()
    page.get_by_role("button", name="선택 항목 승인 요청").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_role("radio", name="SW별로 신청").check()
    dialog.get_by_text("SW별 사유 입력 (선택)", exact=True).click()
    expect(dialog.get_by_role("textbox", name="개별 사유")).to_have_count(2)
    assert dialog.evaluate("(el) => el.scrollWidth - el.clientWidth") <= 0
    assert_usable(page)
