"""커널 하한선 편집: OS 와 버전마다 정하는 규칙, 줄마다 보이는 오류, 저장한 뒤의 판정."""
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from tests.ui.browser import open_route  # 먼저 가져와야 playwright 가 없는 환경에서 모듈이 건너뛰어진다
from playwright.sync_api import expect
from swinventory.common.models import KernelInfo, OsInfo
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.sql import SqlInventoryRepository
from tests.ui.checks import assert_usable
from tests.ui.site import ADM, ING, RD, call, host_snapshot, serving

POLICY = "/v1/settings/kernel-policy"
FLEET = {  # 서버: (계열, OS 이름, 버전, 실행 중인 커널)
    "rocky8-old": ("rhel", "Rocky Linux 8.6", "8.6", "4.18.0-372.el8.x86_64"), "rocky8-new": ("rhel", "Rocky Linux 8.10", "8.10", "4.18.0-553.el8_10.x86_64"),
    "rocky9-old": ("rhel", "Rocky Linux 9.0", "9.0", "5.14.0-70.el9.x86_64"), "rocky9-new": ("rhel", "Rocky Linux 9.4", "9.4", "5.14.0-427.el9.x86_64"),
    "ubuntu-aws": ("debian", "Ubuntu 22.04.4 LTS", "22.04", "5.15.0-1004-aws"),
}


@pytest.fixture(scope="module")
def fleet(tmp_path_factory):
    repo = SqlInventoryRepository.from_url(f"sqlite:///{tmp_path_factory.mktemp('policy') / 'policy.db'}")
    app = create_app(repo, ApiSettings(ingest_tokens=(ING,), read_tokens=(RD,), admin_tokens=(ADM,)), env={"SWINV_JWT_SECRET": "k" * 40})
    with serving(app) as base:
        for name, (family, title, version, kernel) in FLEET.items():
            snapshot = replace(host_snapshot(name, name, datetime.now(timezone.utc)), os=OsInfo(family, title, version),
                               kernel=KernelInfo(kernel, (kernel,), False))
            call(base, "/v1/ingest", ING, "POST", snapshot.to_dict())
        yield base


@pytest.fixture
def settings(fleet, make_page):
    """저장된 규칙을 정하고 설정 화면을 연다."""
    def open_page(*rules, token=ADM, **options):
        put(fleet, *rules)
        page = make_page(token=token, **options)
        open_route(page, fleet, "#/settings")
        return page
    return open_page


def put(base: str, *rules: tuple[str, str]) -> None:
    call(base, POLICY, method="PUT", body={"rules": [dict(zip(("os", "min_kernel"), rule)) for rule in rules]})


def field(page, row: int, name: str):
    return page.get_by_label(f"규칙 {row} {name}", exact=True)


def fill(page, row: int, os: str, version: str, kernel: str) -> None:
    field(page, row, "OS").select_option(os)
    if version:
        field(page, row, "버전").fill(version)
    field(page, row, "최소 커널").fill(kernel)


def add(page):
    page.get_by_role("button", name="+ 규칙 추가").click()


def save(page):
    page.locator("form", has=page.locator(".rules")).get_by_role("button", name="저장", exact=True).click()


def saved(base: str) -> list[tuple[str, str]]:
    return [(rule["os"], rule["min_kernel"]) for rule in call(base, POLICY)["rules"]]


def rows(page) -> list[tuple[str, str, str]]:
    count = page.locator(".rule").count()
    return [tuple(field(page, row, name).input_value() for name in ("OS", "버전", "최소 커널")) for row in range(1, count + 1)]


# --------------------------------------------------------------------------- 규칙

def test_generations_of_one_family_get_their_own_minimum(fleet, settings):
    page = settings()
    for row, rule in enumerate([("rhel", "8", "4.18.0-553"), ("rhel", "9", "5.14.0-427"), ("ubuntu", "22.04", "5.15.0-100"),
                                ("ubuntu", "22.04", "5.15.0-1050-aws")], 1):
        add(page)
        fill(page, row, *rule)
    save(page)
    told = page.get_by_role("status").filter(has_text="저장했습니다")
    expect(told).to_contain_text("미달 3대")                       # rocky8-old, rocky9-old, ubuntu-aws
    expect(told).not_to_contain_text("판정하지 않은")
    assert saved(fleet) == [("rhel:8", "4.18.0-553"), ("rhel:9", "5.14.0-427"), ("ubuntu:22.04", "5.15.0-100"), ("ubuntu:22.04", "5.15.0-1050-aws")]
    expect(told.get_by_role("link", name="미달 3대")).to_have_attribute("href", "#/kernels?compliant=false")
    page.locator(".rule").nth(3).get_by_role("button", name="규칙 4 삭제").click()
    save(page)
    expect(told).to_contain_text("미달 2대")
    expect(told.get_by_role("link", name="판정하지 않은 호스트 1대")).to_have_attribute("href", "#/kernels?compliant=unknown")
    assert page.problems == []


def test_large_counts_are_grouped_by_thousands(settings):
    page = settings(("rhel", "5.14.0-427"))
    page.route("**/v1/overview", lambda route: route.fulfill(json={**route.fetch().json(), "noncompliant_count": 12345, "kernel_unjudged_count": 6789}))
    save(page)
    expect(page.get_by_role("status").filter(has_text="저장했습니다")).to_have_text("저장했습니다. 하한선 미달 12,345대, 판정하지 않은 호스트 6,789대")


def test_saved_rules_are_shown_as_they_were_saved(fleet, settings):
    page = settings(("ubuntu:22.04", "5.15.0-100"), ("windows:2012r2", "6.3.9600.21972"), ("rocky", "5.14.0-427"), ("*", "4.18"))
    assert rows(page) == [("ubuntu", "22.04", "5.15.0-100"), ("windows", "2012r2", "6.3.9600.21972"), ("rocky", "", "5.14.0-427"), ("*", "", "4.18")]
    before = saved(fleet)
    save(page)
    expect(page.get_by_role("status").filter(has_text="저장했습니다")).to_be_visible()
    assert saved(fleet) == before


def test_a_version_is_read_the_way_people_write_it_and_the_rest_of_all_systems_has_none(fleet, settings):
    page = settings()
    add(page)
    fill(page, 1, "windows", " 2012 R2 ", " 6.3.9600.21972 ")
    add(page)
    fill(page, 2, "rhel", "9", "4.18")
    field(page, 2, "OS").select_option("*")
    expect(field(page, 2, "버전")).to_be_disabled()
    expect(field(page, 2, "버전")).to_have_value("")
    save(page)
    expect(page.get_by_role("status").filter(has_text="저장했습니다")).to_be_visible()
    assert saved(fleet) == [("windows:2012r2", "6.3.9600.21972"), ("*", "4.18")]


def test_clearing_every_rule_says_that_nothing_is_judged(fleet, settings):
    page = settings(("*", "4.18"))
    page.get_by_role("button", name="규칙 1 삭제").click()
    expect(page.get_by_text("하한선이 없습니다")).to_be_visible()
    save(page)
    expect(page.get_by_role("status").filter(has_text="하한선이 해제됐습니다")).to_be_visible()
    assert saved(fleet) == []


# --------------------------------------------------------------------------- 오류

@pytest.mark.parametrize("wrong, name, told, right", [
    (("ubuntu", "22.04", "v5.15.0-100"), "최소 커널", "숫자로 시작하게", "5.15.0-100"),
    (("ubuntu", "22.04", ""), "최소 커널", "숫자로 시작하게", "5.15.0-100"),
    (("ubuntu", "22.04 LTS", "5.15.0-100"), "버전", "비우면 모든 버전에 적용합니다", "22.04"),
    (("rhel", "9", "5.14.0-70"), "OS", "1번째 규칙과 대상이 같습니다", None),
])
def test_a_wrong_rule_is_pointed_out_in_its_row_and_nothing_typed_is_lost(fleet, settings, wrong, name, told, right):
    page = settings()
    for row, rule in enumerate([("rhel", "9", "5.14.0-427"), wrong, ("*", "", "4.18")], 1):
        add(page)
        fill(page, row, *rule)
    save(page)
    alert = page.locator(".rule").nth(1).get_by_role("alert")
    expect(alert).to_contain_text(told)
    expect(field(page, 2, name)).to_have_attribute("aria-invalid", "true")
    expect(field(page, 2, name)).to_be_focused()
    expect(field(page, 2, name)).to_have_attribute("aria-describedby", alert.get_attribute("id"))
    expect(page.locator(".rule [aria-invalid=true]")).to_have_count(1)
    assert rows(page) == [("rhel", "9", "5.14.0-427"), wrong, ("*", "", "4.18")] and saved(fleet) == []
    if right:
        field(page, 2, name).fill(right)
    else:
        page.get_by_role("button", name="규칙 2 삭제").click()
    expect(page.locator(".rule").get_by_role("alert").filter(has_text=told)).to_have_count(0)      # 고친 뒤에도 남아 있으면 아직 틀린 줄 안다
    save(page)
    expect(page.get_by_role("status").filter(has_text="저장했습니다")).to_be_visible()
    expect(page.locator(".rule [aria-invalid=true]")).to_have_count(0)


@pytest.mark.parametrize("answer, told", [
    (lambda route: route.fulfill(status=503, json={"detail": "DB 가 요청을 처리하지 못했습니다. 잠시 뒤 다시 시도하세요."}), "잠시 뒤 다시 시도하세요"),
    (lambda route: route.abort(), "서버에 연결할 수 없습니다")])
def test_a_failed_save_keeps_the_rules_and_can_be_repeated(fleet, settings, answer, told):
    page = settings()
    add(page)
    fill(page, 1, "rhel", "9", "5.14.0-427")
    page.route(f"**{POLICY}", answer)
    save(page)
    expect(page.get_by_role("alert").filter(has_text=told)).to_be_visible()
    page.unroute(f"**{POLICY}")
    assert rows(page) == [("rhel", "9", "5.14.0-427")]
    save(page)
    expect(page.get_by_role("status").filter(has_text="저장했습니다")).to_be_visible()
    assert saved(fleet) == [("rhel:9", "5.14.0-427")]


def test_saving_again_after_a_lost_answer_does_not_blame_another_administrator(fleet, settings):
    page = settings()
    add(page)
    fill(page, 1, "rhel", "9", "5.14.0-427")
    page.route(f"**{POLICY}", lambda route: (route.fetch(), route.abort()), times=1)      # 저장은 됐고 답만 잃었다
    save(page)
    expect(page.get_by_role("alert").filter(has_text="서버에 연결할 수 없습니다")).to_be_visible()
    save(page)
    expect(page.get_by_role("status").filter(has_text="저장했습니다")).to_be_visible()
    expect(page.get_by_role("alert").filter(has_text="다른 관리자")).to_have_count(0)
    assert rows(page) == [("rhel", "9", "5.14.0-427")] and saved(fleet) == [("rhel:9", "5.14.0-427")]


def test_a_rule_that_another_admin_already_added_is_not_called_unsaved(fleet, settings):
    page = settings()
    add(page)
    fill(page, 1, "rhel", "9", "5.14.0-427")
    put(fleet, ("rhel:9", "5.14.0-427"), ("debian", "6.1"))
    save(page)
    expect(page.get_by_role("status").filter(has_text="이미 저장돼 있습니다")).to_be_visible()
    assert len(rows(page)) == 2 and saved(fleet) == [("rhel:9", "5.14.0-427"), ("debian", "6.1")]


def test_what_two_admins_changed_at_once_is_shown_together_before_it_is_saved(fleet, settings):
    """먼저 저장한 관리자의 규칙이 말없이 사라지지 않고, 여기서 고친 것도 다시 입력하지 않는다."""
    page = settings(("rhel:8", "4.18.0-553"), ("rhel:9", "5.14.0-427"), ("debian", "6.1"))
    field(page, 1, "최소 커널").fill("4.18.0-560")
    page.get_by_role("button", name="규칙 3 삭제").click()
    for row, rule in enumerate([("ubuntu", "22.04", "5.15.0-100"), ("windows", "2022", "10.0.20348.2322")], 3):
        add(page)
        fill(page, row, *rule)
    theirs = [("rhel:8", "4.18.0-553"), ("rhel:9", "5.14.0-500"), ("debian", "6.1"), ("windows:2022", "10.0.20348.2322")]
    put(fleet, *theirs)
    save(page)
    expect(page.get_by_role("alert").filter(has_text="다른 관리자가")).to_be_visible()
    assert saved(fleet) == theirs
    assert rows(page) == [("rhel", "9", "5.14.0-500"), ("windows", "2022", "10.0.20348.2322"), ("rhel", "8", "4.18.0-560"), ("ubuntu", "22.04", "5.15.0-100")]
    save(page)
    expect(page.get_by_role("status").filter(has_text="저장했습니다")).to_be_visible()
    assert saved(fleet) == [("rhel:9", "5.14.0-500"), ("windows:2022", "10.0.20348.2322"), ("rhel:8", "4.18.0-560"), ("ubuntu:22.04", "5.15.0-100")]


def test_a_target_that_both_admins_changed_is_left_to_choose(fleet, settings):
    page = settings(("rhel:8", "4.18.0-553"))
    field(page, 1, "최소 커널").fill("4.18.0-560")
    put(fleet, ("rhel:8", "4.18.0-555"))
    page.route(f"**{POLICY}", lambda route: route.abort() if route.request.method == "GET" else route.continue_())
    save(page)
    expect(page.get_by_role("alert").filter(has_text="서버에 연결할 수 없습니다")).to_be_visible()      # 최신 규칙을 읽지 못해도 적던 것은 남는다
    assert rows(page) == [("rhel", "8", "4.18.0-560")]
    page.unroute(f"**{POLICY}")
    save(page)
    expect(page.locator(".rule")).to_have_count(2)
    assert rows(page) == [("rhel", "8", "4.18.0-555"), ("rhel", "8", "4.18.0-560")]
    save(page)
    expect(page.locator(".rule").nth(1).get_by_role("alert")).to_contain_text("대상이 같습니다")
    page.get_by_role("button", name="규칙 1 삭제").click()
    save(page)
    expect(page.get_by_role("status").filter(has_text="저장했습니다")).to_be_visible()
    assert saved(fleet) == [("rhel:8", "4.18.0-560")]


def test_rules_that_were_saved_are_not_reported_as_failed_when_only_the_counts_are_missing(fleet, settings):
    page = settings()
    add(page)
    fill(page, 1, "rhel", "9", "5.14.0-427")
    page.route("**/v1/overview", lambda route: route.fulfill(status=503, json={"detail": "DB 가 요청을 처리하지 못했습니다."}))
    save(page)
    expect(page.get_by_role("status").filter(has_text="저장했습니다")).to_be_visible()
    expect(page.get_by_role("alert").filter(has_text="DB")).to_have_count(0)
    assert saved(fleet) == [("rhel:9", "5.14.0-427")]


# --------------------------------------------------------------------------- 조작과 읽기

def test_adding_and_deleting_rows_keeps_the_others_and_the_keyboard_position(settings):
    page = settings(("rhel:8", "4.18.0-553"), ("rhel:9", "5.14.0-427"), ("*", "4.18"))
    field(page, 3, "최소 커널").fill("4.19")
    page.get_by_role("button", name="규칙 2 삭제").press("Enter")
    assert rows(page) == [("rhel", "8", "4.18.0-553"), ("*", "", "4.19")]
    expect(page.get_by_role("button", name="+ 규칙 추가")).to_be_focused()
    page.keyboard.press("Enter")
    expect(field(page, 3, "OS")).to_be_focused()


def test_correcting_a_row_that_was_just_added_does_not_move_the_keyboard(settings):
    page = settings()
    add(page)
    fill(page, 1, "rhel", "9", "v5")
    save(page)
    expect(field(page, 1, "최소 커널")).to_be_focused()
    page.keyboard.press("End")
    page.keyboard.type(".14")
    expect(field(page, 1, "최소 커널")).to_have_value("v5.14")
    expect(field(page, 1, "최소 커널")).to_be_focused()


def test_the_number_of_rules_stops_where_the_server_does(settings):
    page = settings(*((f"rhel:{version}", "4.18") for version in range(1, 100)))
    add(page)
    expect(page.locator(".rule")).to_have_count(100)
    expect(page.get_by_role("button", name="+ 규칙 추가")).to_be_disabled()
    expect(page.get_by_role("button", name="+ 규칙 추가")).to_have_attribute("title", "규칙은 100개까지 저장할 수 있습니다")


def test_a_reader_sees_the_rules_but_cannot_change_them(settings):
    page = settings(("ubuntu:22.04", "5.15.0-100"), token=RD)
    assert rows(page) == [("ubuntu", "22.04", "5.15.0-100")]
    for name in ("OS", "버전", "최소 커널", "삭제"):
        expect(field(page, 1, name)).to_be_disabled()
        expect(field(page, 1, name)).to_have_attribute("title", "관리자 권한으로 로그인해야 합니다")


@pytest.mark.parametrize("scheme", ["light", "dark"])
@pytest.mark.parametrize("width", [390, 1360])
def test_the_rows_and_their_errors_are_readable_named_and_fit(settings, width, scheme):
    page = settings(("ubuntu:22.04", "5.15.0-1050-aws"), ("rhel:9", "5.14.0-427"), width=width, height=900, scheme=scheme)
    field(page, 2, "최소 커널").fill("v" + "5" * 100)
    save(page)
    expect(page.locator(".rule").nth(1).get_by_role("alert")).to_contain_text("숫자로 시작하게")
    assert_usable(page, refused=True)
