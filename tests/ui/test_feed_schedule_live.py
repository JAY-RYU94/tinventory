"""설정의 자동 동기화 일정을 실제 서버에 저장하고 다시 읽는다. 상태마다의 표시는 test_feed_schedule_screen.py 가 본다."""
import pytest

from tests.ui.browser import fresh_url, held_answer, open_route  # 먼저 가져와야 playwright 가 없는 환경에서 모듈이 건너뛰어진다
from playwright.sync_api import expect
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.sql import SqlInventoryRepository
from tests.ui.checks import assert_usable
from tests.ui.site import ADM, RD, call, serving, sign_in

PATH = "/v1/settings/vulnerability-sync"
ROUTE = "#/settings/feeds"


@pytest.fixture
def launch(tmp_path):
    running = []

    def start(**settings) -> tuple[str, str]:
        repo = SqlInventoryRepository.from_url(f"sqlite:///{tmp_path / 'schedule.db'}")
        app = create_app(repo, ApiSettings(read_tokens=(RD,), admin_tokens=(ADM,), **settings), env={"SWINV_JWT_SECRET": "k" * 40})
        running.append(serving(app))
        base = running[-1].__enter__()
        return base, sign_in(base, "admin-a", "admin")

    yield start
    for served in running:
        served.__exit__(None, None, None)


def form(page):
    return page.get_by_role("form", name="자동 동기화 일정")


def fields(page):
    return [form(page).get_by_label(label) for label in ("매일 자동 동기화", "실행 시각", "시간대", "실패 시 재시도")]


def test_the_schedule_of_the_day_is_kept_by_the_server(launch, make_page):
    base, admin = launch()
    page = make_page(admin, width=390, height=844)
    open_route(page, base, ROUTE)
    save = form(page).get_by_role("button", name="일정 저장")
    form(page).get_by_label("실행 시각").fill("05:45")
    form(page).get_by_label("시간대").fill("UTC")
    form(page).get_by_label("실패 시 재시도").select_option("1")
    save.click()
    expect(form(page)).to_contain_text("일정을 저장했습니다.")
    page.goto(fresh_url(base, ROUTE))
    summary = form(page).locator(".schedule-summary")
    expect(summary).to_contain_text("UTC 기준")
    expect(summary.locator("dl")).to_contain_text("05:45")
    expect(form(page).get_by_label("실패 시 재시도")).to_have_value("1")
    form(page).get_by_label("매일 자동 동기화").uncheck()
    save.click()
    expect(form(page).locator(".schedule-state")).to_contain_text("꺼짐")
    expect(page.get_by_role("button", name="피드 동기화")).to_be_enabled()
    assert_usable(page)


@pytest.mark.parametrize("token", [RD, ADM])
def test_a_shared_token_cannot_change_it(launch, make_page, token):
    """누가 바꿨는지 남아야 한다. 화면에서 막고, 화면을 거치지 않으면 서버가 막는다."""
    base, _ = launch()
    page = make_page(token)
    open_route(page, base, ROUTE)
    for field in fields(page):
        expect(field).to_be_disabled()
    expect(form(page).get_by_role("button", name="일정 저장")).to_have_count(0)
    expect(page.get_by_role("button", name="피드 동기화")).to_be_disabled()
    expect(page.get_by_text("개인 관리자 계정으로 로그인하면 동기화할 수 있습니다.")).to_be_visible()


def test_a_save_that_met_another_admins_keeps_both_changes(launch, make_page):
    base, admin = launch()
    page = make_page(admin)
    open_route(page, base, ROUTE)
    form(page).get_by_label("실패 시 재시도").select_option("5")
    plan = {key: value for key, value in call(base, PATH).items() if key in ("enabled", "time", "timezone", "retries")}
    call(base, PATH, admin, "PUT", {**plan, "time": "04:30", "expected_revision": None})
    save = form(page).get_by_role("button", name="일정 저장")
    save.click()
    expect(form(page).get_by_role("alert")).to_contain_text("저장하지 않았습니다.")
    expect(form(page).get_by_label("실행 시각")).to_have_value("04:30")
    save.click()
    expect(form(page)).to_contain_text("일정을 저장했습니다.")
    now = call(base, PATH)
    assert (now["time"], now["retries"]) == ("04:30", 5)


def test_a_slow_answer_does_not_bring_back_the_schedule_of_before_the_save(launch, make_page):
    """되풀이해 묻던 것의 답이 저장한 뒤에 오면, 방금 바꾼 일정이 예전 것으로 돌아가 저장되지 않은 것처럼 보였다."""
    base, admin = launch()
    page = make_page(admin)
    page.clock.install()
    open_route(page, base, ROUTE)
    with held_answer(page, f"**{PATH}") as arrive:
        page.clock.run_for(60_000)
    form(page).get_by_label("실행 시각").fill("05:45")
    form(page).get_by_role("button", name="일정 저장").click()
    expect(form(page)).to_contain_text("일정을 저장했습니다.")
    arrive()
    expect(form(page).get_by_label("실행 시각")).to_have_value("05:45")
    expect(form(page).locator(".schedule-summary dl")).to_contain_text("05:45")


def test_nothing_is_asked_while_a_save_is_on_its_way(launch, make_page):
    """저장을 보낸 뒤에 물은 답은 저장보다 새것으로 친다. 서버가 저장하기 전에 답했으면 저장했다는 글 옆에 예전 시각이 남는다."""
    base, admin = launch()
    page, asked = make_page(admin), []
    page.clock.install()
    open_route(page, base, ROUTE)
    page.on("request", lambda request: asked.append(request.method) if request.url.endswith(PATH) else None)
    form(page).get_by_label("실행 시각").fill("05:45")
    with held_answer(page, f"**{PATH}") as release:
        form(page).get_by_role("button", name="일정 저장").click()
    page.clock.fast_forward(60_000)
    release()
    expect(form(page).get_by_role("status")).to_have_text("일정을 저장했습니다.")
    assert asked == ["PUT"]


def test_a_time_zone_the_server_refuses_is_explained(launch, make_page):
    base, admin = launch()
    page = make_page(admin)
    open_route(page, base, ROUTE)
    form(page).get_by_label("시간대").fill("Mars/Base")
    form(page).get_by_role("button", name="일정 저장").click()
    expect(form(page).get_by_role("alert")).to_have_text("실행 시각과 시간대를 확인하세요. 예시 시간대는 Asia/Seoul입니다.")


@pytest.mark.parametrize("hours, told", [(6, "6시간마다 동기화하도록 정합니다."), (0, "자동 동기화를 끕니다.")])
def test_an_interval_set_on_the_server_is_told_instead_of_the_schedule(launch, make_page, hours, told):
    """서버가 따르지 않는 일정을 함께 보이면, 스스로 받지 않는 서버의 '매일 자동 동기화' 가 켜진 것으로 읽힌다."""
    base, admin = launch(feed_sync_hours=hours)
    page = make_page(admin)
    open_route(page, base, ROUTE)
    expect(form(page)).to_contain_text(told)
    expect(form(page)).not_to_contain_text("매일 자동 동기화")
    expect(form(page).locator("input, select, button, .schedule-summary")).to_have_count(0)
    assert_usable(page)
