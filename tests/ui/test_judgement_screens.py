"""취약점 상세: 자동 판정과 사람의 판정을 구분하는가, 고치면 무엇이 달라지는지 저장하기 전에 알리는가, 되돌릴 수 있는가."""
from __future__ import annotations

import itertools
import re
from dataclasses import dataclass

import pytest

from tests.ui.browser import expect, held_answer, intercept, open_route, settle, spilled_cells
from tests.ui.checks import assert_usable
from tests.ui.security_site import deb, npm, running_security_site
from tests.ui.site import ADM, RD
from swinventory.common.models import PackageRecord
from tests.server.feed_fakes import kev_row
from tests.server.test_v4_read_projections import _nvd

HTML = "<img src=x onerror=alert(1)>"
NOTE = "운영팀이 재시작 일정을 잡는 중입니다."
WINDOWS = "Windows Server 2022 Standard"
numbers = itertools.count(30_001)


@dataclass
class Product:
    """시험마다 따로 쓰는 제품. 1.0 은 공지에 걸렸고 1.1 과 1.2 는 아니다. 버전마다 서버가 한 대씩 있다."""

    cve: str
    name: str
    host: str

    @property
    def advisory(self) -> str:
        return f"DSA-{self.name}"


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    with running_security_site(tmp_path_factory.mktemp("judgement")) as site:
        site.judge_token, site.rival = site.person("judge"), site.person("rival")
        yield site


@pytest.fixture
def product(site):
    number = next(numbers)
    product = Product(f"CVE-2026-{number}", f"tool{number}", f"h{number}")
    site.web.osv.put(product.advisory, ("Debian:12", product.name, "1.0"), upstream=[product.cve])
    for version in ("1.0", "1.1", "1.2"):
        site.install(f"{product.host}-{version}", "Debian:12", deb(product.name, version))
    site.sync()
    return product


@pytest.fixture
def opened(site, make_page, product):
    def run(token: str | None = None, **options):
        page = make_page(token or site.judge_token, **options)
        open_route(page, site.base, f"#/cves/{product.cve}")
        return page
    return run


def card(page, name: str):
    return page.locator(".match-card").filter(has=page.locator("strong", has_text=re.compile(rf"^{re.escape(name)} · ")))


def edit(page, name: str):
    card(page, name).get_by_role("button", name="판정 근거 편집").click()
    return page.get_by_role("dialog")


def save(dialog, evidence: str = NOTE) -> None:
    dialog.get_by_label("근거").fill(evidence)
    dialog.get_by_role("button", name="판정 저장").click()


def notice(dialog, text: str):
    """저장하기 전에 무엇이 달라지는지 알리는 문구"""
    return dialog.get_by_role("status").filter(has_text=text)


def version_of(dialog, version: str):
    return dialog.get_by_role("combobox", name=f"{version} 판정", exact=True)


def installed_on(page, host_id: str):
    panel = page.locator("section.panel").filter(has=page.get_by_role("heading", name=re.compile("설치 호스트 영향 판정")))
    return panel.locator("tbody tr").filter(has=page.get_by_role("link", name=f"{host_id}.example", exact=True))


# --------------------------------------------------------------------------- 자동 판정과 사람의 판정

def test_a_note_alone_keeps_the_judgement_automatic(site, opened, product):
    """문구만 고쳤는데 자동 갱신이 꺼지면, 뒤에 들어온 취약한 서버가 보이지 않는다."""
    page = opened()
    expect(card(page, product.name)).to_contain_text("OSV 자동 매핑")
    dialog = edit(page, product.name)
    expect(notice(dialog, "판정은 계속 자동으로 갱신됩니다")).to_be_visible()
    expect(dialog.get_by_label("근거")).to_have_value("")                    # 피드의 문구를 사람이 쓴 근거로 저장하지 않는다
    save(dialog)
    expect(dialog).to_have_count(0)
    for text in ("OSV 자동 매핑", NOTE, "judge", product.advisory):        # 자동 판정의 근거도 계속 볼 수 있다
        expect(card(page, product.name)).to_contain_text(text)
    match = site.matches(product.cve)[product.name, "amd64"]
    assert (match["match_source"], match["evidence"], match["affected_versions"]) == ("osv", NOTE, ["1.0"])


@pytest.mark.parametrize("label", ["확인 필요", "영향 없음 판정"])
def test_a_judgement_that_stops_following_the_feed_says_so_and_can_be_undone(site, opened, product, label):
    page = opened()
    dialog = edit(page, product.name)
    dialog.get_by_label("판정", exact=True).select_option(label=label)
    expect(notice(dialog, "자동 판정이 바뀌어도 그대로입니다")).to_be_visible()
    save(dialog)
    shown = card(page, product.name)
    for text in ("수동 판정", label, "judge", "자동 판정과 다릅니다"):
        expect(shown).to_contain_text(text)
    shown.get_by_role("button", name="자동 판정으로 되돌리기").click()
    confirm = page.get_by_role("dialog", name="자동 판정으로 되돌리기")
    for text in (NOTE, product.advisory):                                    # 지워질 근거와 돌아올 근거
        expect(confirm).to_contain_text(text)
    confirm.get_by_role("button", name="자동 판정으로 되돌리기").click()
    expect(confirm).to_have_count(0)
    expect(shown).to_contain_text("OSV 자동 매핑")
    expect(shown).not_to_contain_text(NOTE)
    expect(page.get_by_role("heading", name="제품 영향 판정", exact=True)).to_be_focused()    # 누른 단추가 사라졌다
    assert not site.matches(product.cve)[product.name, "amd64"]["edited"]


def test_a_note_can_be_removed_without_touching_the_judgement(site, opened, product):
    site.judge(site.judge_token, product.cve, product.name, "affected_confirmed", evidence=NOTE, affected_versions=["1.0"])
    page = opened()
    card(page, product.name).get_by_role("button", name="근거 문구 되돌리기").click()
    confirm = page.get_by_role("dialog", name="근거 문구 되돌리기")
    expect(confirm).to_contain_text("판정은 그대로입니다")
    confirm.get_by_role("button", name="근거 문구 되돌리기").click()
    expect(confirm).to_have_count(0)
    expect(card(page, product.name)).not_to_contain_text(NOTE)
    assert site.matches(product.cve)[product.name, "amd64"]["status"] == "affected_confirmed"


def test_the_evidence_being_written_is_not_lost_without_asking(opened, product):
    """근거를 쓰다가 Escape 나 '취소'를 누르면 묻지 않고 닫혀 글이 사라졌다."""
    page, asked = opened(), []
    dialog = edit(page, product.name)
    page.once("dialog", lambda question: (asked.append(question.message), question.dismiss()))
    page.keyboard.press("Escape")                       # 쓴 것이 없으면 묻지 않는다
    expect(dialog).to_have_count(0)
    assert asked == []
    edit(page, product.name).get_by_label("근거").fill(NOTE)
    page.keyboard.press("Escape")
    expect(dialog.get_by_label("근거")).to_have_value(NOTE)
    page.once("dialog", lambda question: (asked.append(question.message), question.accept()))
    dialog.get_by_role("button", name="취소").click()
    expect(dialog).to_have_count(0)
    assert asked == ["쓰던 글을 지우고 닫을까요?"] * 2


def test_an_untouched_automatic_judgement_has_nothing_to_undo(opened, product):
    page = opened()
    expect(card(page, product.name).get_by_role("button", name="판정 근거 편집")).to_be_visible()
    expect(page.get_by_role("button", name=re.compile("되돌리기"))).to_have_count(0)


# --------------------------------------------------------------------------- 버전마다의 판정

def test_each_installed_version_is_judged_on_its_own(site, opened, product):
    page = opened()
    dialog = edit(page, product.name)
    found, other = version_of(dialog, "1.0"), version_of(dialog, "1.1")
    expect(found.locator("option")).to_have_text(["영향 확인", "영향 없음"])     # 공지에 걸린 버전은 영향 없음으로 정해야만 빠진다
    expect(found.locator("option:checked")).to_have_text("영향 확인")
    expect(other.locator("option:checked")).to_have_text("자동 판정을 따름")
    found.select_option(label="영향 없음")
    other.select_option(label="영향 확인")
    expect(notice(dialog, "새로 설치되는 버전은 자동 판정을 따릅니다")).to_be_visible()
    save(dialog)
    expect(dialog).to_have_count(0)
    expect(card(page, product.name)).to_contain_text("영향 없음 판정 버전: 1.0")

    dialog = edit(page, product.name)                                        # 근거만 고쳐도 정해 둔 버전이 남는다
    assert [version_of(dialog, version).locator("option:checked").inner_text() for version in ("1.0", "1.1", "1.2")] == [
        "영향 없음", "영향 확인", "자동 판정을 따름"]
    save(dialog, "공급자의 답을 받아 다시 적었습니다.")
    expect(dialog).to_have_count(0)
    match = site.matches(product.cve)[product.name, "amd64"]
    assert (match["evidence"], match["affected_versions"], match["not_affected_versions"]) == ("공급자의 답을 받아 다시 적었습니다.", ["1.1"], ["1.0"])

    dialog = edit(page, product.name)                                        # 공지에 걸리지 않은 버전도 영향 없음으로 정할 수 있다
    version_of(dialog, "1.2").select_option(label="영향 없음")
    save(dialog)
    expect(dialog).to_have_count(0)
    assert site.matches(product.cve)[product.name, "amd64"]["not_affected_versions"] == ["1.0", "1.2"]


def test_a_personal_judgement_the_feed_caught_up_with_is_not_called_automatic(site, opened, product):
    """공지가 뒤늦게 사람의 판정과 같아져도 사람의 판정이다. 공지가 또 바뀌면 따라가지 않는다."""
    site.judge(site.judge_token, product.cve, product.name, "affected_confirmed", affected_versions=["1.0", "1.1"])
    site.web.osv.put(product.advisory, ("Debian:12", product.name, "1.1"), upstream=[product.cve])
    site.sync()
    assert site.matches(product.cve)[product.name, "amd64"]["feed"]["affected_versions"] == ["1.0", "1.1"]
    dialog = edit(opened(), product.name)
    expect(notice(dialog, "자동 판정이 바뀌어도 그대로입니다")).to_be_visible()
    expect(notice(dialog, "계속 자동으로 갱신됩니다")).to_have_count(0)


def test_all_versions_can_be_confirmed_at_once(site, opened, product):
    page = opened()
    dialog = edit(page, product.name)
    dialog.get_by_role("button", name="모두 영향 확인으로").click()
    save(dialog)
    expect(dialog).to_have_count(0)
    assert site.matches(product.cve)[product.name, "amd64"]["affected_versions"] == ["1.0", "1.1", "1.2"]


def choose(dialog, name: str, term: str | None = None) -> None:
    dialog.get_by_role("searchbox", name="제품 검색").fill(term or name)
    dialog.get_by_label("설치 제품").select_option(label=name)


def test_a_new_product_offers_the_versions_that_are_installed(site, opened, product):
    site.install("corp1", "Debian:12", deb("corp-agent", "2.10"), deb("corp-single", "7"))
    site.install("corp2", "Debian:12", deb("corp-agent", "2.10"), deb("corp-agent", "2.9", "arm64"))
    page = opened()
    page.get_by_role("button", name="제품 영향 판정 추가").click()
    dialog = page.get_by_role("dialog", name="제품 영향 판정 추가")
    dialog.get_by_label("판정", exact=True).select_option(label="영향 확인")
    choose(dialog, "corp-agent · dpkg · amd64", "corp-agent")
    expect(dialog.get_by_role("group", name="버전별 판정")).to_contain_text("호스트 2대")
    expect(dialog.get_by_role("combobox", name="2.9 판정", exact=True)).to_have_count(0)      # 다른 아키텍처에만 있는 버전이다
    expect(version_of(dialog, "2.10").locator("option:checked")).to_have_text("영향 확인")     # 하나뿐이면 고를 것이 없다
    save(dialog)
    expect(dialog).to_have_count(0)
    assert site.matches(product.cve)["corp-agent", "amd64"]["affected_versions"] == ["2.10"]


def test_confirming_no_version_is_refused_and_the_input_stays(site, opened, product):
    site.install("two1", "Debian:12", deb("two-versions", "1"), deb("two-versions", "2"))
    page = opened()
    page.get_by_role("button", name="제품 영향 판정 추가").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_label("판정", exact=True).select_option(label="영향 확인")
    choose(dialog, "two-versions · dpkg · amd64", "two-versions")
    save(dialog)
    expect(dialog.get_by_role("alert").filter(has_text="정확한 설치 버전을 한 개 이상")).to_be_visible()
    expect(dialog.get_by_label("근거")).to_have_value(NOTE)
    version_of(dialog, "2").select_option(label="영향 확인")
    dialog.get_by_role("button", name="판정 저장").click()
    expect(dialog).to_have_count(0)
    assert site.matches(product.cve)["two-versions", "amd64"]["affected_versions"] == ["2"]


def test_a_product_without_a_version_is_not_led_to_a_dead_end(site, opened, product):
    """버전을 남기지 않는 설치 프로그램이 있다. 고를 버전이 없는데 버전을 입력하라고만 하면 할 수 있는 일이 없다."""
    site.install("legacy", "Debian:12", deb("legacy-app", ""))
    page = opened()
    page.get_by_role("button", name="제품 영향 판정 추가").click()
    dialog = page.get_by_role("dialog")
    choose(dialog, "legacy-app · dpkg · amd64", "legacy-app")
    dialog.get_by_label("판정", exact=True).select_option(label="영향 확인")
    expect(notice(dialog, "설치 버전이 기록되지 않아 영향 확인으로 저장할 수 없습니다")).to_be_visible()
    expect(dialog.get_by_role("button", name="판정 저장")).to_be_disabled()
    dialog.get_by_label("판정", exact=True).select_option(label="확인 필요")
    save(dialog)
    expect(dialog).to_have_count(0)
    assert site.matches(product.cve)["legacy-app", "amd64"]["status"] == "needs_review"


def test_another_product_does_not_inherit_the_versions_chosen_before(site, opened, product):
    site.install("twin", "Debian:12", *(deb(name, version) for name in ("twin-a", "twin-b") for version in ("1", "2")))
    page = opened()
    page.get_by_role("button", name="제품 영향 판정 추가").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_label("판정", exact=True).select_option(label="영향 확인")
    choose(dialog, "twin-a · dpkg · amd64", "twin")
    version_of(dialog, "1").select_option(label="영향 확인")
    dialog.get_by_label("설치 제품").select_option(label="twin-b · dpkg · amd64")
    expect(version_of(dialog, "1").locator("option:checked")).to_have_text("자동 판정을 따름")


def test_adding_a_product_that_is_already_judged_shows_what_will_be_replaced(site, opened, product):
    page = opened()
    page.get_by_role("button", name="제품 영향 판정 추가").click()
    dialog = page.get_by_role("dialog")
    expect(dialog.get_by_role("group", name="지금 판정")).to_have_count(0)
    choose(dialog, f"{product.name} · dpkg · amd64", product.name)
    expect(dialog.get_by_role("group", name="지금 판정")).to_contain_text(product.advisory)
    dialog.get_by_label("판정", exact=True).select_option(label="영향 없음 판정")
    save(dialog)
    expect(dialog).to_have_count(0)                                          # 이미 판정이 있다고 거절당하지 않는다
    assert site.matches(product.cve)[product.name, "amd64"]["status"] == "not_affected"


def test_a_search_that_is_cut_says_how_many_there_are(site, opened):
    site.install("many", "Debian:12", *(deb(f"many{number:03d}", "1") for number in range(130)))
    page = opened()
    page.get_by_role("button", name="제품 영향 판정 추가").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_role("searchbox", name="제품 검색").fill("many")
    expect(dialog.get_by_text("130개 가운데 처음 100개만 표시합니다. 이름을 더 입력해 좁히세요.")).to_be_visible()


def test_a_long_name_pasted_into_the_search_is_found(site, opened):
    """서버는 검색어를 200자까지 받는다. 넘겨 보내면 까닭을 알 수 없는 오류만 남고 제품을 고를 수 없다."""
    name = "긴이름" * 80
    site.install("long-name", "Debian:12", deb(name, "1"))
    page = opened()
    page.get_by_role("button", name="제품 영향 판정 추가").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_role("searchbox", name="제품 검색").focus()
    page.evaluate("(text) => document.execCommand('insertText', false, text)", name)
    expect(dialog.get_by_label("설치 제품").locator("option")).to_have_text(["제품을 선택하세요", f"{name} · dpkg · amd64"])


# --------------------------------------------------------------------------- 그사이 바뀐 것과 실패

def test_a_change_made_meanwhile_is_shown_and_the_input_is_kept(site, opened, product):
    page = opened()
    dialog = edit(page, product.name)
    dialog.get_by_label("판정", exact=True).select_option(label="영향 없음 판정")
    site.judge(site.rival, product.cve, product.name, "needs_review", evidence="공급자의 답을 기다립니다.")
    save(dialog)
    expect(dialog.get_by_role("alert").filter(has_text="그사이 이 제품의 판정이 바뀌어 저장하지 않았습니다.")).to_be_visible()
    now = dialog.get_by_role("group", name="지금 판정")
    for text in ("수동 판정", "rival", "공급자의 답을 기다립니다."):
        expect(now).to_contain_text(text)
    expect(dialog.get_by_label("근거")).to_have_value(NOTE)
    expect(dialog.get_by_label("판정", exact=True).locator("option:checked")).to_have_text("영향 없음 판정")
    assert site.matches(product.cve)[product.name, "amd64"]["evidence"] == "공급자의 답을 기다립니다."
    dialog.get_by_role("button", name="판정 저장").click()
    expect(dialog).to_have_count(0)
    match = site.matches(product.cve)[product.name, "amd64"]
    assert (match["status"], match["evidence"]) == ("not_affected", NOTE)


def test_a_lost_answer_is_settled_by_the_page_once_the_window_is_closed(site, opened, product):
    """저장됐는데 답만 잃으면 창에는 실패로 보인다. 닫은 뒤의 화면까지 그대로면 '영향 없음'으로 정한 것을 '영향 확인'으로 읽는다."""
    def closed_after_failure() -> None:
        expect(page.get_by_role("dialog").get_by_role("alert")).to_contain_text("서버에 연결할 수 없습니다")
        page.keyboard.press("Escape")

    page = opened()
    page.on("dialog", lambda question: question.accept())               # 쓰던 근거를 지우고 닫는다
    page.route(re.compile("/v1/vulnerabilities/matches"), lambda route: (route.fetch(), route.abort()))
    dialog = edit(page, product.name)
    dialog.get_by_label("판정", exact=True).select_option(label="영향 없음 판정")
    save(dialog)
    closed_after_failure()
    expect(card(page, product.name)).to_contain_text("영향 없음 판정")
    card(page, product.name).get_by_role("button", name="자동 판정으로 되돌리기").click()
    page.get_by_role("dialog").get_by_role("button", name="자동 판정으로 되돌리기").click()
    closed_after_failure()
    expect(card(page, product.name)).to_contain_text("OSV 자동 매핑")
    expect(page.get_by_role("heading", name="제품 영향 판정", exact=True)).to_be_focused()    # 누른 단추가 사라졌다

    dialog = edit(page, product.name)
    dialog.get_by_label("판정", exact=True).select_option(label="영향 없음 판정")
    save(dialog)
    expect(dialog.get_by_role("alert")).to_be_visible()
    intercept(page, f"**/v1/vulnerabilities/{product.cve}*", lambda route: route.abort())    # 아직 끊겨 있다
    page.keyboard.press("Escape")
    expect(page.locator(".feedback")).to_contain_text("화면을 새로 불러오지 못했습니다. 서버에 연결할 수 없습니다")


def test_a_late_answer_does_not_take_back_the_judgement_made_after_it(site, opened, product):
    """실패한 창을 닫으며 물은 답이 다음 저장보다 늦게 오면, 저장했다고 알린 판정이 저장하기 전으로 보였다."""
    def judge() -> None:
        dialog = edit(page, product.name)
        dialog.get_by_label("판정", exact=True).select_option(label="영향 없음 판정")
        save(dialog)

    page = opened()
    page.on("dialog", lambda question: question.accept())
    page.route("**/v1/vulnerabilities/matches", lambda route: route.abort(), times=1)
    judge()
    expect(page.get_by_role("dialog").get_by_role("alert")).to_contain_text("서버에 연결할 수 없습니다")
    with held_answer(page, f"**/v1/vulnerabilities/{product.cve}") as release:
        page.keyboard.press("Escape")
    judge()
    expect(card(page, product.name)).to_contain_text("영향 없음 판정")
    release()
    expect(card(page, product.name)).to_contain_text("영향 없음 판정")


def test_a_judgement_whose_answer_was_lost_is_finished_by_another_try(site, opened, product):
    page = opened()
    page.route("**/v1/vulnerabilities/matches", lambda route: (route.fetch(), route.abort()), times=1)
    dialog = edit(page, product.name)
    dialog.get_by_label("판정", exact=True).select_option(label="영향 없음 판정")
    save(dialog)
    expect(dialog.get_by_role("alert")).to_contain_text("서버에 연결할 수 없습니다")
    dialog.get_by_role("button", name="판정 저장").click()
    expect(dialog).to_have_count(0)
    expect(page.locator(".feedback")).to_contain_text("판정을 저장했습니다.")
    expect(card(page, product.name)).to_contain_text("영향 없음 판정")


def test_a_conflict_does_not_change_what_was_left_as_it_was(site, opened, product):
    """근거만 고치던 창의 판정이 다른 사람의 것으로 바뀌면, 다시 저장할 때 내 근거가 반대되는 판정에 붙는다."""
    site.judge(site.judge_token, product.cve, product.name, "affected_confirmed", affected_versions=["1.0", "1.1"])
    page = opened()
    dialog = edit(page, product.name)
    site.judge(site.rival, product.cve, product.name, "not_affected")
    save(dialog)
    expect(dialog.get_by_role("group", name="지금 판정")).to_contain_text("영향 없음 판정")
    expect(dialog.get_by_label("판정", exact=True).locator("option:checked")).to_have_text("영향 확인")
    assert [version_of(dialog, version).locator("option:checked").inner_text() for version in ("1.0", "1.1", "1.2")] == [
        "영향 확인", "영향 확인", "자동 판정을 따름"]
    dialog.get_by_role("button", name="판정 저장").click()
    expect(dialog).to_have_count(0)
    match = site.matches(product.cve)[product.name, "amd64"]
    assert (match["status"], match["affected_versions"], match["evidence"]) == ("affected_confirmed", ["1.0", "1.1"], NOTE)


def revert(site, token: str, cve: str, name: str) -> None:
    match = site.matches(cve)[name, "amd64"]
    site.call("/v1/vulnerabilities/matches/revert", "POST", {**{key: match[key] for key in ("cve_id", "source", "name", "arch")},
                                                             "expected_revision": match["revision"]}, token)


def test_a_judgement_undone_meanwhile_can_be_saved_again(site, opened, product):
    """공지에 걸리지 않은 제품은 되돌리면 목록에서 빠진다. 그래도 고치던 창과 입력은 남는다."""
    site.install(f"{product.host}-corp", "Debian:12", deb("corp-tool", "1"), deb("corp-tool", "2"))
    site.judge(site.judge_token, product.cve, "corp-tool", "affected_confirmed", affected_versions=["1"])
    page = opened()
    dialog = edit(page, "corp-tool")
    revert(site, site.rival, product.cve, "corp-tool")
    save(dialog)
    expect(dialog.get_by_role("alert").filter(has_text="그사이 이 제품의 판정이 바뀌어 저장하지 않았습니다.")).to_be_visible()
    expect(dialog.get_by_role("group", name="지금 판정")).to_contain_text("없음")
    assert [version_of(dialog, version).locator("option:checked").inner_text() for version in ("1", "2")] == ["영향 확인", "자동 판정을 따름"]
    dialog.get_by_role("button", name="판정 저장").click()
    expect(dialog).to_have_count(0)
    match = site.matches(product.cve)["corp-tool", "amd64"]
    assert (match["status"], match["affected_versions"], match["evidence"]) == ("affected_confirmed", ["1"], NOTE)


def test_undoing_what_somebody_else_already_undid_shows_the_result(site, opened, product):
    site.judge(site.judge_token, product.cve, product.name, "not_affected")
    page = opened()
    card(page, product.name).get_by_role("button", name="자동 판정으로 되돌리기").click()
    revert(site, site.rival, product.cve, product.name)
    dialog = page.get_by_role("dialog")
    dialog.get_by_role("button", name="자동 판정으로 되돌리기").click()
    expect(dialog.get_by_role("alert").filter(has_text="이미 자동 판정을 따르고 있습니다")).to_be_visible()
    expect(dialog.get_by_role("button", name="자동 판정으로 되돌리기")).to_be_disabled()
    dialog.get_by_role("button", name="취소").click()
    expect(card(page, product.name)).to_contain_text("OSV 자동 매핑")
    expect(page.get_by_role("heading", name="제품 영향 판정", exact=True)).to_be_focused()


def test_a_saved_judgement_is_not_called_a_failure_when_the_screen_cannot_be_read_again(site, opened, product):
    """저장에 실패했다고 읽으면 같은 것을 다시 저장하려고 한다."""
    page = opened()
    dialog = edit(page, product.name)
    page.route(f"**/v1/vulnerabilities/{product.cve}", lambda route: route.fulfill(status=503, json={"detail": "잠시 뒤 다시 시도하세요."}))
    save(dialog)
    expect(dialog).to_have_count(0)
    expect(page.get_by_role("alert").filter(has_text="판정을 저장했습니다. 화면은 새로 불러오지 못했습니다.")).to_contain_text("잠시 뒤 다시 시도하세요.")
    assert site.matches(product.cve)[product.name, "amd64"]["evidence"] == NOTE


@pytest.mark.parametrize("answer, message", [
    (lambda route: route.abort(), "서버에 연결할 수 없습니다(잠시 후 다시 시도)."),
    (lambda route: route.fulfill(status=403, json={"detail": "개인 관리자 로그인 세션이 필요합니다."}), "관리자 권한으로 로그인해야 합니다"),
    (lambda route: route.fulfill(status=404, json={"detail": "지금 설치된 서버가 없는 소프트웨어입니다. 제품을 다시 검색해 고르세요."}), "제품을 다시 검색해 고르세요."),
    (lambda route: route.fulfill(status=422, json={"detail": [{"loc": ["body", "evidence"], "msg": "제어문자를 사용할 수 없습니다."}]}), "evidence: 제어문자를 사용할 수 없습니다."),
    (lambda route: route.fulfill(status=503, json={"detail": "DB 가 요청을 처리하지 못했습니다. 잠시 뒤 다시 시도하세요."}), "잠시 뒤 다시 시도하세요."),
], ids=["disconnected", "forbidden", "gone", "invalid", "busy"])
def test_a_judgement_that_was_not_saved_says_why_and_keeps_the_input(opened, product, answer, message):
    page = opened()
    page.route("**/v1/vulnerabilities/matches", answer)
    dialog = edit(page, product.name)
    save(dialog)
    expect(dialog.get_by_role("alert").filter(has_text=message)).to_be_visible()
    expect(dialog.get_by_label("근거")).to_have_value(NOTE)
    expect(dialog.get_by_role("button", name="판정 저장")).to_be_enabled()


@pytest.mark.parametrize("evidence", [" " * 8, "   짧은 근거   "], ids=["blank", "padded"])
def test_spaces_do_not_count_as_evidence(opened, product, evidence):
    """브라우저는 빈칸까지 세어 통과시키고 서버는 빼고 세어 거절한다."""
    dialog = edit(opened(), product.name)
    save(dialog, evidence)
    expect(dialog.get_by_role("alert").filter(has_text="근거를 8자 이상 적으세요.")).to_be_visible()


# --------------------------------------------------------------------------- 설치가 없는 제품, Windows

def test_a_judgement_without_an_installation_can_only_be_undone(site, opened, product):
    site.install("brief", "Debian:12", deb("brief-tool", "1"))
    site.judge(site.judge_token, product.cve, "brief-tool", "not_affected", evidence=NOTE)
    site.install("brief", "Debian:12")
    page = opened()
    shown = card(page, "brief-tool")
    expect(shown).to_contain_text("지금 이 제품이 설치된 호스트가 없습니다.")
    expect(shown).to_contain_text("영향 없음 판정")
    expect(shown.get_by_role("button", name="판정 근거 편집")).to_have_count(0)      # 서버가 받지 않는다
    shown.get_by_role("button", name="자동 판정으로 되돌리기").click()
    dialog = page.get_by_role("dialog")
    expect(dialog).to_contain_text("이 목록에서 빠집니다")
    dialog.get_by_role("button", name="자동 판정으로 되돌리기").click()
    expect(dialog).to_have_count(0)
    expect(shown).to_have_count(0)
    expect(card(page, product.name)).to_be_visible()


def test_windows_itself_is_judged_by_its_build(site, opened, product):
    site.windows("win1", WINDOWS, "10.0.20348.2402")
    site.judge(site.judge_token, product.cve, WINDOWS, "affected_confirmed", source="windows_os", arch="", affected_versions=["10.0.20348.2402"])
    page = opened()
    heading = card(page, WINDOWS).locator("strong")
    expect(heading).to_have_text(f"{WINDOWS} · Windows OS")
    expect(heading.get_by_role("link")).to_have_count(0)                     # 소프트웨어 목록에 없는 제품이다
    dialog = edit(page, WINDOWS)
    version_of(dialog, "10.0.20348.2402").select_option(label="영향 없음")
    expect(dialog.get_by_role("group", name="지금 판정")).to_contain_text("10.0.20348.2402")


# --------------------------------------------------------------------------- 설치마다의 근거

def test_every_installation_explains_its_verdict(site, opened, product):
    """'일치 없음'이나 '미평가'만 적어 두면 안전하다고 읽거나, 무엇을 해야 하는지 모른다."""
    site.install(f"{product.host}-later", "Debian:12", deb(product.name, "9"))
    site.judge(site.judge_token, product.cve, product.name, "affected_confirmed", evidence="1.2 는 직접 시험해 보았습니다.",
               affected_versions=["1.0"], not_affected_versions=["1.2"])
    page = opened()
    for suffix, label, summary, text in [
        ("1.0", "영향 확인", "근거 보기", "1.2 는 직접 시험해 보았습니다."), ("1.2", "영향 없음 판정", "근거 보기", "1.2 는 직접 시험해 보았습니다."),
        ("1.1", "확정 일치 없음", "이유 보기", "안전하다는 뜻은 아닙니다"), ("later", "재판정 대기", "이유 보기", "동기화하면 다시 판정합니다"),
    ]:
        row = installed_on(page, f"{product.host}-{suffix}")
        expect(row.locator(".badge", has_text=re.compile(f"^{label}$"))).to_be_visible()
        row.get_by_text(summary, exact=True).click()
        expect(row).to_contain_text(text)


def test_the_reason_stays_on_one_line_when_the_table_is_narrow(opened):
    """표가 좁으면 이 칸부터 눌려, 글자 네댓 개가 세 줄이 되고 모든 행이 그만큼 높아졌다."""
    page = opened(width=768)
    heights = page.locator(".evidence-disclosure > summary").evaluate_all("(all) => all.map((one) => one.getBoundingClientRect().height)")
    assert heights and max(heights) < 30, heights


def test_an_unassessed_installation_says_what_to_do(site, opened, product):
    site.install(f"{product.host}-odd", "Unknown", deb(product.name, "1.1"))
    page = opened()
    row = installed_on(page, f"{product.host}-odd")
    expect(row.locator(".badge", has_text=re.compile("^미평가$"))).to_be_visible()
    row.get_by_text("이유 보기", exact=True).click()
    expect(row).to_contain_text("설치된 OS 는 자동 판정을 지원하지 않습니다. 제조사의 보안 공지를 직접 확인하세요.")


def test_a_version_left_to_the_feed_shows_the_evidence_of_the_feed(site, opened, product):
    """사람이 정하지 않은 버전에 사람이 쓴 근거를 붙이면, 그 사람이 확인한 것으로 읽힌다."""
    site.web.osv.put(f"{product.advisory}-2", ("Debian:12", product.name, "1.1"), upstream=[product.cve])
    site.judge(site.judge_token, product.cve, product.name, "affected_confirmed", evidence="1.2 만 직접 확인했습니다.",
               affected_versions=["1.0", "1.2"])
    site.sync()
    page = opened()
    row = installed_on(page, f"{product.host}-1.1")
    row.get_by_text("근거 보기", exact=True).click()
    expect(row).to_contain_text(f"{product.advisory}-2")
    expect(row).not_to_contain_text("직접 확인했습니다")


def test_each_installation_shows_the_advisory_of_its_own_system(site, opened, product):
    """제품의 근거에는 모든 배포판의 공지가 있다. 그대로 보이면 이 서버와 관계없는 공지를 읽게 된다."""
    site.install(f"{product.host}-ubuntu", "Ubuntu:22.04:LTS", deb(product.name, "1.0"))
    site.web.osv.put(f"USN-{product.name}", ("Ubuntu:22.04:LTS", product.name, "1.0"), upstream=[product.cve])
    site.sync()
    page = opened()
    for suffix, own, other in (("1.0", product.advisory, f"USN-{product.name}"), ("ubuntu", f"USN-{product.name}", product.advisory)):
        row = installed_on(page, f"{product.host}-{suffix}")
        row.get_by_text("근거 보기", exact=True).click()
        expect(row).to_contain_text(own)
        expect(row).not_to_contain_text(other)


@pytest.mark.parametrize("width", [1360, 390])
def test_the_assigned_see_whether_the_affected_kernel_is_running(site, opened, product, width):
    """고친 커널을 설치하고 다시 시작하지 않은 서버를 가려낸다."""
    host = f"{product.host}-kernel"
    site.install(host, "Debian:12", *(PackageRecord("dpkg", f"linux-image-{release}", version, "amd64", "linux", version)
                                      for release, version in (("6.1.0-10-amd64", "6.1.10-1"), ("6.1.0-11-amd64", "6.1.11-1"))),
                 kernels=("6.1.0-10-amd64", "6.1.0-11-amd64"))
    for version in ("6.1.10-1", "6.1.11-1"):
        site.web.osv.put(f"DSA-{product.name}-{version}", ("Debian:12", "linux", version), upstream=[product.cve])
    site.sync()
    page = opened(site.requester(site.judge_token, f"kernel-{width}-{product.name}", host), width=width, height=800)
    expect(page.get_by_text("실행 커널과 릴리스 일치 · 6.1.0-10-amd64", exact=True)).to_be_visible()
    expect(page.get_by_text("다른 커널 실행 중 · 6.1.0-11-amd64", exact=True)).to_be_visible()
    expect(page.get_by_role("button", name="판정 근거 편집")).to_have_count(0)
    assert page.problems == []


# --------------------------------------------------------------------------- 역할

def test_only_a_signed_in_administrator_is_offered_the_editor(site, opened, product):
    asker = site.requester(site.judge_token, f"asker-{product.name}", f"{product.host}-1.0")
    site.judge(site.judge_token, product.cve, product.name, "needs_review")
    for token, hint in ((RD, False), (ADM, True), (asker, False)):
        page = opened(token)
        expect(card(page, product.name)).to_contain_text("수동 판정")
        expect(page.get_by_role("button", name=re.compile("판정 근거 편집|판정 추가|되돌리기"))).to_have_count(0)
        expect(page.get_by_text("제품 영향 판정은 관리자 개인 계정으로 로그인한 뒤 할 수 있습니다.")).to_have_count(int(hint))
        assert page.problems == []


def test_the_assigned_see_the_own_hosts_and_open_the_software(site, opened, product):
    page = opened(site.requester(site.judge_token, f"own-{product.name}", f"{product.host}-1.0"))
    expect(page.get_by_role("heading", name="설치 호스트 영향 판정 (1)")).to_be_visible()
    card(page, product.name).get_by_role("link").click()
    settle(page)
    expect(page.locator("#app h1")).to_contain_text(product.name)
    expect(page.locator("#app .error")).to_have_count(0)


def test_the_assigned_learn_the_verdict_but_not_the_note_behind_it(site, opened, product):
    """근거와 조건에는 다른 서버의 사정이 적히기도 한다. 대신 판정의 뜻을 보이고, 이름이 없다고 '알 수 없는 계정'의 판정으로 적지 않는다."""
    site.judge(site.judge_token, product.cve, product.name, "affected_confirmed", evidence="secret-db01 에서 재현했습니다.", conditions="결제망 안쪽",
               affected_versions=["1.0", "1.2"])
    page = opened(site.requester(site.judge_token, f"note-{product.name}", f"{product.host}-1.0"))
    judged = card(page, product.name)
    for shown in ("수동 판정", "관리자가 영향이 있다고 판정했습니다.", "영향 확정 버전: 1.0", "근거 갱신 수동 판정 · "):
        expect(judged).to_contain_text(shown)
    for hidden in ("secret-db01", "결제망", "judge", "알 수 없는 계정", "1.2"):
        expect(page.locator("#app")).not_to_contain_text(hidden)
    assert page.problems == []


# --------------------------------------------------------------------------- 공지의 내용

@pytest.mark.parametrize("fields, severity, origin", [
    ({"cvss_score": "9.8", "cvss_severity": "CRITICAL", "cvss_source": "nvd"}, "9.8 · CRITICAL", None),
    ({"cvss_severity": "HIGH", "cvss_source": "GHSA-35jh-r3h4-6jhm"}, "HIGH", "공지 GHSA-35jh-r3h4-6jhm"),
    ({}, "점수 없음", None)], ids=["nvd", "advisory", "nothing"])
def test_the_severity_names_where_it_came_from(site, make_page, fields, severity, origin):
    cve_id = f"CVE-2026-{next(numbers)}"
    site.published(cve_id, **fields)
    page = make_page()
    open_route(page, site.base, f"#/cves/{cve_id}")
    expect(page.locator(".detail-list dd").first).to_have_text(f"{severity} · {origin}" if origin else severity)


def test_what_nvd_did_not_give_is_not_shown_as_missing_values(site, make_page):
    known, advised = f"CVE-2026-{next(numbers)}", f"GHSA-{next(numbers)}"
    at = site.clock().isoformat()
    site.repo.upsert_nvd_vulnerabilities([{**_nvd(known), "modified_at": at, "published_at": at}], at)
    site.published(advised)
    page = make_page()
    open_route(page, site.base, f"#/cves/{known}")
    expect(page.locator(".page-heading")).to_contain_text("NVD 상태 Analyzed")
    expect(page.get_by_text("NVD CVSS 메트릭과 CPE 적용 조건")).to_be_visible()
    open_route(page, site.base, f"#/cves/{advised}")
    expect(page.locator(".page-heading")).not_to_contain_text("NVD 상태")
    expect(page.locator(".detail-list").first).to_contain_text("NVD 자료 없음")
    expect(page.get_by_text("NVD CVSS 메트릭과 CPE 적용 조건")).to_have_count(0)


def test_a_malicious_package_tells_what_to_do_with_the_host(site, make_page):
    site.published("MAL-2026-77", malicious=True)
    page = make_page()
    open_route(page, site.base, "#/cves/MAL-2026-77")
    banner = page.locator(".kev-banner")
    expect(banner).to_contain_text("악성 패키지")
    expect(banner).to_contain_text("비밀번호·토큰·키를 모두 바꾸세요")


@pytest.mark.parametrize("given, shown", [("Known", "확인됨"), ("Unknown", "확인되지 않음"), ("", "알 수 없음")])
def test_the_kev_entry_is_explained_in_korean(site, make_page, given, shown):
    cve_id = f"CVE-2026-{next(numbers)}"
    site.published(cve_id)
    site.repo.replace_cisa_kev([{**kev_row(cve_id, "2026-11-20"), "due_date": "2026-12-11", "ransomware_use": given}], "1", site.clock().isoformat())
    page = make_page()
    open_route(page, site.base, f"#/cves/{cve_id}")
    expect(page.locator(".kev-banner")).to_contain_text(f"추가일 2026-11-20 · CISA 조치 기한 2026-12-11 · 랜섬웨어 사용 {shown}")


def test_the_state_of_the_feeds_is_explained_in_korean(site, opened, product):
    at = site.clock().isoformat()
    site.repo.record_vulnerability_feed("nvd", "partial", at, None, "NVD 가 응답하지 않습니다.")
    page = opened()
    expect(page.get_by_role("status").filter(has_text="판정 자료 확인 필요")).to_contain_text("NVD 일부 완료")
    table = page.locator("section").filter(has=page.get_by_role("heading", name="피드 상태")).get_by_role("table")
    expect(table.get_by_role("row").filter(has_text="NVD")).to_contain_text("일부 완료")
    expect(page.locator("#app")).not_to_contain_text("partial")


def test_values_this_screen_does_not_know_are_not_taken_for_others(site, opened, product, make_page):
    page = make_page(site.judge_token)

    def newer(route):
        answer = route.fetch().json()
        for match in answer["matches"]:
            match.update(match_source="vex", impact_status="deferred")
            for row in match["observed_installations"]:
                row.update(impact_status="deferred" if row["version"] == "1.0" else "not_assessed", unassessed_reason="moon_phase")
        route.fulfill(json=answer)

    page.route(f"**/v1/vulnerabilities/{product.cve}", newer)
    open_route(page, site.base, f"#/cves/{product.cve}")
    expect(card(page, product.name)).to_contain_text("알 수 없음(vex)")
    expect(installed_on(page, f"{product.host}-1.0")).to_contain_text("알 수 없음(deferred)")
    row = installed_on(page, f"{product.host}-1.1")
    row.get_by_text("이유 보기", exact=True).click()
    expect(row).to_contain_text("자동으로 판정하지 못했습니다. 안전하다는 뜻은 아닙니다.")
    assert page.problems == []


# --------------------------------------------------------------------------- 화면 전체

@pytest.fixture(scope="module")
def crowded(site):
    """이름과 근거에 HTML 과 아주 긴 글이 들고, 버전이 많은 제품이 걸린 취약점"""
    cve_id, long = "CVE-2026-39999", "긴이름" * 60
    site.web.osv.put("DSA-crowded", ("npm", HTML, "1.0"), ("npm", long, "9" * 200), *(("Debian:12", "kernel", f"6.1.{n}-1") for n in range(12)), upstream=[cve_id])
    site.install("crowded", "Debian:12", npm(HTML, "1.0"), npm(long, "9" * 200), *(deb("kernel", f"6.1.{n}-1") for n in range(30)))
    site.sync()
    for name in (HTML, long):
        site.judge(site.judge_token, cve_id, name, "not_affected", source="npm", arch="", evidence=f"{HTML} {long}", conditions=f"{HTML}\n{long}")
    site.judge(site.judge_token, cve_id, "kernel", "affected_confirmed", affected_versions=[f"6.1.{n}-1" for n in range(12)], not_affected_versions=["6.1.20-1"])
    return cve_id


@pytest.mark.parametrize("width, scheme", [(1360, "light"), (1360, "dark"), (390, "light"), (390, "dark")])
def test_the_screen_and_its_dialogs_are_usable_everywhere(site, crowded, make_page, width, scheme):
    site.repo.replace_cisa_kev([{**kev_row(crowded, "2026-11-20"), "vendor": "V" * 200, "product": HTML, "vulnerability_name": "N" * 400}], "1", site.clock().isoformat())
    page = make_page(site.judge_token, width=width, scheme=scheme)
    page.on("dialog", lambda dialog: pytest.fail(f"이름에 든 코드가 실행됐다: {dialog.message}"))
    open_route(page, site.base, f"#/cves/{crowded}")
    page.get_by_text("판정의 뜻", exact=True).click()
    assert_usable(page)
    assert spilled_cells(page) == [] and page.locator("#app img").count() == 0
    dialog = edit(page, "kernel")
    expect(dialog.get_by_role("group", name="버전별 판정").get_by_role("combobox")).to_have_count(30)
    assert_usable(page)
    assert dialog.evaluate("(node) => node.scrollWidth <= node.clientWidth"), "창 안에서 가로로 넘친다"
    page.keyboard.press("Escape")
    card(page, HTML).get_by_role("button", name="자동 판정으로 되돌리기").click()
    assert_usable(page)
    assert dialog.evaluate("(node) => node.scrollWidth <= node.clientWidth"), "창 안에서 가로로 넘친다"


def test_a_judgement_is_made_with_the_keyboard_alone(site, opened, product):
    page = opened()
    button = card(page, product.name).get_by_role("button", name="판정 근거 편집")
    button.focus()
    page.keyboard.press("Enter")
    expect(page.get_by_role("dialog")).to_be_visible()
    visited = []
    while (visited or [""])[-1] != "판정 저장":
        visited.append(page.evaluate("() => { const at = document.activeElement; return at.labels?.[0]?.textContent || at.ariaLabel || at.textContent; }"))
        assert len(visited) < 12, visited
        if visited[-1] == "근거":
            page.keyboard.type(NOTE)
        if visited[-1] != "판정 저장":
            page.keyboard.press("Tab")
    assert visited == ["판정", "근거", "적용 조건", "모두 영향 확인으로", "1.2 판정", "1.1 판정", "1.0 판정", "취소", "판정 저장"]
    page.keyboard.press("Enter")
    expect(page.get_by_role("dialog")).to_have_count(0)
    expect(button).to_be_focused()
    assert site.matches(product.cve)[product.name, "amd64"]["evidence"] == NOTE
