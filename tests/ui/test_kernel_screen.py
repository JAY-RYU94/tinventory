"""커널 화면: 어느 기준으로 판정했는지, 판정하지 못한 서버와 재부팅을 확인하지 못한 서버가 준수·최신으로 보이지 않는지."""
from __future__ import annotations

import pytest
from tests.ui.browser import choose_grid_option, csv_query, expect, grid_trigger, hash_query, open_route, settle
from tests.ui.fleet import ROCKY, UBUNTU, WINDOWS, running_fleet

RULES = [{"os": "rhel:9", "min_kernel": "5.14.0-427"}, {"os": "ubuntu", "min_kernel": "5.15.0-100"}, {"os": "windows:2022", "min_kernel": "10.0.20348.2322"}]
KERNELS = {  # 호스트: (OS, 실행 중 커널, 재부팅, 표의 [하한선, 적용 기준, 준수, 재부팅])
    "rocky-old": (ROCKY, "5.14.0-362.8.1.el9_3.x86_64", True, ["5.14.0-427", "rhel:9", "미달", "필요"]),
    "ubuntu-new": (UBUNTU, "5.15.0-105-generic", False, ["5.15.0-100", "ubuntu", "준수", "필요 없음"]),
    "ubuntu-aws": (UBUNTU, "5.15.0-1004-aws", None, ["-", "-", "적용할 기준 없음", "확인하지 못함"]),
    "windows-no-ubr": (WINDOWS, "10.0.20348", False, ["10.0.20348.2322", "windows:2022", "판정할 수 없음 (수정 번호를 모름)", "필요 없음"]),
    "rocky-no-number": (ROCKY, "generic", None, ["5.14.0-427", "rhel:9", "판정할 수 없음 (커널 버전을 모름)", "확인하지 못함"]),
}


@pytest.fixture(scope="module")
def fleet(tmp_path_factory):
    with running_fleet(tmp_path_factory.mktemp("kernels")) as fleet:
        for host_id, (os, running, reboot, _) in KERNELS.items():
            fleet.report(host_id, os=os, kernel=running, reboot=reboot)
        fleet.call("/v1/settings/kernel-policy", "PUT", {"rules": RULES})
        yield fleet


def column(page, title: str) -> int:
    """제목이 title 인 열의 차례(1부터)."""
    return page.locator("#app thead th").all_inner_texts().index(title) + 1


def shown(page, *titles: str) -> dict[str, list[str]]:
    """호스트마다 고른 열의 글자."""
    host, places = column(page, "호스트"), [column(page, title) for title in titles]
    return {row.locator(f"td:nth-child({host})").inner_text(): [row.locator(f"td:nth-child({place})").inner_text() for place in places]
            for row in page.locator("#app tbody tr").all()}


def test_every_host_says_which_rule_judged_it_and_why_it_was_not_judged(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/kernels")
    assert shown(page, "하한선", "적용 기준", "준수", "재부팅") == {host: wanted for host, (*_, wanted) in KERNELS.items()}
    assert page.problems == []


@pytest.mark.parametrize("query, count, hosts", [
    ("compliant=unknown", "kernel_unjudged_count", {"ubuntu-aws", "windows-no-ubr", "rocky-no-number"}),
    ("compliant=false", "noncompliant_count", {"rocky-old"}),
    ("reboot=1", "reboot_required_count", {"rocky-old"}),
    ("reboot=unknown", "reboot_unknown_count", {"ubuntu-aws", "rocky-no-number"}),
])
def test_the_addresses_the_overview_counts_open_list_the_same_hosts(fleet, make_page, query, count, hosts):
    page = make_page()
    open_route(page, fleet.base, f"#/kernels?{query}")
    assert set(shown(page)) == hosts
    assert fleet.call("/v1/overview")[count] == len(hosts)


@pytest.mark.parametrize("label, option, sent, hosts", [
    ("하한선 준수 여부", "판정하지 않은 호스트만", {"compliant": ["unknown"]}, {"ubuntu-aws", "windows-no-ubr", "rocky-no-number"}),
    ("재부팅 여부", "필요", {"reboot_required": ["1"]}, {"rocky-old"}),
    ("재부팅 여부", "필요 없음", {"reboot_required": ["0"]}, {"ubuntu-new", "windows-no-ubr"}),
    ("재부팅 여부", "확인하지 못함", {"reboot_required": ["unknown"]}, {"ubuntu-aws", "rocky-no-number"}),
])
def test_filters_offer_every_state_and_the_export_follows(fleet, make_page, label, option, sent, hosts):
    page = make_page()
    open_route(page, fleet.base, "#/kernels")
    choose_grid_option(page, label, option)
    expect(grid_trigger(page, label, option)).to_be_visible()
    settle(page)
    assert set(shown(page)) == hosts
    assert csv_query(page) == {**sent, "format": ["csv"]}
    page.reload()
    settle(page)
    expect(grid_trigger(page, label, option)).to_be_visible()
    assert set(shown(page)) == hosts


def test_another_distribution_can_be_chosen_without_clearing_the_first(fleet, make_page):
    page = make_page()
    open_route(page, fleet.base, "#/kernels")
    for name, hosts in ((ROCKY.name, {"rocky-old", "rocky-no-number"}), (UBUNTU.name, {"ubuntu-new", "ubuntu-aws"})):
        choose_grid_option(page, "배포판 및 제품 필터", name)
        expect(grid_trigger(page, "배포판 및 제품 필터", name)).to_be_visible()
        settle(page)
        assert set(shown(page)) == hosts


@pytest.mark.parametrize("title, unknown", [("준수", {"ubuntu-aws", "windows-no-ubr", "rocky-no-number"}), ("재부팅", {"ubuntu-aws", "rocky-no-number"})])
def test_hosts_without_a_verdict_sort_last_in_both_directions(fleet, make_page, title, unknown):
    page = make_page()
    open_route(page, fleet.base, "#/kernels")
    firsts = set()
    for _ in range(2):
        page.get_by_role("button", name=f"{title} 정렬").click()
        order = list(shown(page))
        firsts.add(order[0])
        assert set(order[-len(unknown):]) == unknown, order
    assert len(firsts) == 2 and "rocky-old" in firsts, firsts


def test_a_rule_for_every_os_is_named_in_words(fleet, make_page):
    fleet.call("/v1/settings/kernel-policy", "PUT", {"rules": [{"os": "*", "min_kernel": "4.18"}]})
    try:
        page = make_page()
        open_route(page, fleet.base, "#/kernels")
        assert set(cells[0] for cells in shown(page, "적용 기준").values()) == {"* (나머지 모든 OS)", "-"}
    finally:
        fleet.call("/v1/settings/kernel-policy", "PUT", {"rules": RULES})
    assert hash_query(page) == {}
