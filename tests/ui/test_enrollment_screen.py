"""서버 등록 화면: 등록 토큰과 재등록 안내, 바꿔야 하는 경로, 방금 등록한 서버."""
from datetime import datetime, timedelta, timezone

import pytest

from tests.ui.browser import fresh_url, open_route, poll_once, press_menu, wait_until  # 먼저 가져와야 playwright 가 없는 환경에서 모듈이 건너뛰어진다
from playwright.sync_api import expect
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.sql import SqlInventoryRepository
from tests.ui.checks import assert_usable
from tests.ui.site import ADM, ING, RD, call, host_snapshot, serving

NEWCOMERS = "**/v1/enrollment/hosts*"
SETTINGS_TOKEN = "settings-registration-token"
HOSTILE = '<img src=x onerror="document.title=1">' + "a-very-long-host-name." * 8


def report(site, host_id: str, hostname: str, minutes: int = 0) -> None:
    """에이전트가 보내는 것과 같은 스냅샷을 서버에 넣는다."""
    snapshot = host_snapshot(host_id, hostname, datetime.now(timezone.utc) + timedelta(minutes=minutes))
    call(site.base, "/v1/ingest", ING, "POST", snapshot.to_dict())


@pytest.fixture
def open_enroll(site, make_page):
    """등록 화면을 연 뒤에는 page.clock.run_for 로만 시간이 흐른다."""
    def open_page(token: str = ADM, **options):
        page = make_page(token=token, **options)
        page.clock.install()
        page.goto(fresh_url(site.base_with_agents, "#/enroll"))
        expect(page.locator(".enroll-grid")).to_be_visible()
        page.clock.pause_at((page.evaluate("() => Date.now()") + 500) / 1000)     # 파이썬 API 의 숫자 시각은 초 단위
        return page
    return open_page


def poll(page) -> None:
    poll_once(page, "/v1/enrollment/hosts", 5_000)


# --------------------------------------------------------------------------- 방금 등록한 서버

def test_only_servers_reported_after_the_screen_opened_are_listed_without_loading_every_host(site, open_enroll):
    report(site, "enroll-before", "before01")
    page = open_enroll()
    asked = []
    page.on("request", lambda request: asked.append(request.url.split("/v1/", 1)[1]) if "/v1/" in request.url else None)
    expect(page.get_by_text("등록 대기 중")).to_be_visible()
    report(site, "enroll-new", "new01")
    report(site, "enroll-before", "before01", minutes=1)        # 이미 등록된 서버의 다음 수집
    poll(page)
    found = page.get_by_role("region", name="방금 등록한 서버")
    expect(found.get_by_role("link", name="new01")).to_have_attribute("href", "#/hosts/enroll-new?return=%23%2Fenroll")
    expect(found.locator("tbody tr")).to_have_count(1)
    expect(found.locator("tbody tr")).to_contain_text("Ubuntu 22.04.4 LTS")
    expect(page.get_by_text("등록 대기 중")).to_have_count(0)
    report(site, "enroll-next", "next01")
    poll(page)
    expect(found.locator("tbody tr")).to_have_count(2)          # 커서를 옮기지 않으므로 먼저 찾은 서버도 남는다
    assert len(asked) == 2 and len(set(asked)) == 1 and asked[0].startswith("enrollment/hosts?after="), asked
    assert page.problems == []


def test_more_newcomers_than_the_answer_holds_are_counted(open_enroll):
    page = open_enroll()
    page.route(NEWCOMERS, lambda route: route.fulfill(json={"cursor": 1, "total": 1240, "hosts": [
        {"host_id": f"h{number}", "hostname": f"web{number}", "os_name": None} for number in range(100)]}))
    poll(page)
    found = page.get_by_role("region", name="방금 등록한 서버")
    expect(found).to_contain_text("1,240대")
    expect(page.get_by_text("서버 1,240대가 등록됐습니다.")).to_have_role("status")
    expect(found).to_contain_text("최근 100대만 보여 줍니다")
    expect(found.locator("tbody tr").first).to_contain_text("-")


def test_hostile_server_names_stay_text_and_fit_a_phone(site, open_enroll):
    page = open_enroll(width=390)
    report(site, "enroll-?#%2F&", HOSTILE)
    poll(page)
    name = page.get_by_role("region", name="방금 등록한 서버").get_by_role("link").first
    expect(name).to_have_text(HOSTILE)
    expect(name).to_have_attribute("href", "#/hosts/enroll-%3F%23%252F%26?return=%23%2Fenroll")
    assert page.evaluate("() => document.documentElement.scrollWidth <= innerWidth")
    assert page.locator("#app img").count() == 0 and page.title() != "1" and page.problems == []


def test_failed_checks_are_reported_after_three_in_a_row_and_clear_by_themselves(site, open_enroll):
    page = open_enroll(token=RD)
    page.route(NEWCOMERS, lambda route: route.fulfill(status=503, json={"detail": "DB 가 요청을 처리하지 못했습니다. 잠시 뒤 다시 시도하세요."}))
    failing = page.get_by_role("alert").filter(has_text="등록된 서버를 확인하지 못했습니다")
    poll(page)
    poll(page)
    expect(failing).to_have_count(0)
    report(site, "enroll-during-outage", "outage01")
    poll(page)
    expect(failing).to_contain_text("DB 가 요청을 처리하지 못했습니다")
    expect(failing).to_contain_text("5초마다 다시 확인합니다")
    expect(page.get_by_text("등록 대기 중")).to_be_visible()
    page.unroute(NEWCOMERS)
    poll(page)
    expect(failing).to_have_count(0)
    expect(page.get_by_role("link", name="outage01")).to_be_visible()


def test_the_starting_point_is_asked_again_when_the_first_answer_failed(site, make_page):
    page = make_page()
    page.route(NEWCOMERS, lambda route: route.abort())
    page.clock.install()
    page.goto(fresh_url(site.base_with_agents, "#/enroll"))
    expect(page.get_by_text("등록 대기 중")).to_be_visible()
    page.clock.pause_at((page.evaluate("() => Date.now()") + 500) / 1000)
    page.unroute(NEWCOMERS)
    poll(page)
    report(site, "enroll-late-cursor", "late01")
    poll(page)
    expect(page.get_by_role("region", name="방금 등록한 서버").locator("tbody tr")).to_have_count(1)
    page.reload()
    expect(page.get_by_role("region", name="방금 등록한 서버").locator("tbody tr")).to_have_count(1)


def test_newcomers_are_still_there_after_looking_at_one_or_refreshing(site, open_enroll):
    page = open_enroll()
    report(site, "enroll-looked-at", "looked01")
    poll(page)
    found = page.get_by_role("region", name="방금 등록한 서버")
    found.get_by_role("link", name="looked01").click()
    expect(page.get_by_role("heading", name="looked01", level=1)).to_be_visible()
    report(site, "enroll-meanwhile", "meanwhile01")
    page.go_back()
    expect(found.locator("tbody tr")).to_have_count(2)          # 시계를 멈췄으므로 다음 확인을 기다리지 않고 보인 것이다
    page.reload()
    expect(found.locator("tbody tr")).to_have_count(2)
    page.get_by_role("link", name="설정", exact=True).click()
    expect(page.get_by_role("heading", name="설정", level=1)).to_be_visible()
    press_menu(page, "호스트·자산")
    page.get_by_role("link", name="서버 등록", exact=True).click()
    expect(page.get_by_text("등록 대기 중")).to_be_visible()    # 새로 열면 그때부터 센다
    assert page.problems == []


def test_a_day_old_starting_point_is_not_used(site, open_enroll):
    """며칠 전의 번호로 계속 세면 '방금'이 아니고, 그 사이 스냅샷을 정리했으면 모든 서버가 새로 등록한 것으로 보인다."""
    page = open_enroll()
    found, waiting = page.get_by_role("region", name="방금 등록한 서버"), page.get_by_text("등록 대기 중")
    report(site, "enroll-yesterday", "yesterday01")
    poll(page)
    expect(found.locator("tbody tr")).to_have_count(1)
    page.clock.fast_forward("24:00:00")                         # 열어 둔 화면
    poll(page)
    expect(waiting).to_be_visible()
    report(site, "enroll-today", "today01")
    poll(page)
    expect(found.locator("tbody tr")).to_have_count(1)
    expect(found).to_contain_text("today01")
    page.clock.fast_forward("24:00:00")                         # 다음 날 새로 고친 화면
    page.reload()
    expect(waiting).to_be_visible()


def test_leaving_before_the_starting_point_arrives_does_not_touch_the_next_screen(site, make_page):
    page = make_page()
    held = []
    page.route(NEWCOMERS, held.append)
    with page.expect_request(NEWCOMERS):
        page.goto(fresh_url(site.base_with_agents, "#/enroll"))
    page.evaluate("() => { location.hash = '#/settings'; }")
    expect(page.get_by_role("heading", name="설정", level=1)).to_be_visible()
    held[0].fulfill(json={"cursor": 7, "total": 0, "hosts": []})
    page.wait_for_timeout(100)
    assert page.evaluate("() => history.state") is None and page.problems == []


def test_a_slow_server_is_asked_once_at_a_time_and_not_at_all_after_leaving(open_enroll):
    page = open_enroll()
    asked = []
    page.route(NEWCOMERS, asked.append)
    page.clock.run_for(20_000)
    wait_until(page, lambda: asked)
    page.wait_for_timeout(100)
    assert len(asked) == 1, asked
    asked[0].fulfill(json={"cursor": 1, "total": 0, "hosts": []})
    for _ in range(100):                                        # 답을 처리한 뒤에야 다음 물음을 예약한다
        page.clock.run_for(5_000)
        page.wait_for_timeout(50)
        if len(asked) > 1:
            break
    assert len(asked) == 2, asked
    page.evaluate("() => { location.hash = '#/settings'; }")
    expect(page.get_by_role("heading", name="설정", level=1)).to_be_visible()     # 시계를 멈췄으므로 settle 을 쓸 수 없다
    asked[1].fulfill(json={"cursor": 1, "total": 0, "hosts": []})
    page.clock.run_for(20_000)
    page.wait_for_timeout(100)
    assert len(asked) == 2, asked


# --------------------------------------------------------------------------- 안내와 명령

def test_the_guide_covers_the_token_exchange_and_enrolling_again(open_enroll):
    page = open_enroll()
    guide = page.get_by_role("region", name="등록 순서")
    expect(guide.get_by_role("link", name="API 토큰")).to_have_attribute("href", "#/tokens")
    expect(guide).to_contain_text("그 서버만 쓸 수 있는 수집 토큰으로 바꿔")
    again = page.locator("details", has_text="이미 등록한 서버")
    expect(again.get_by_text("수집 토큰을 회수")).to_be_hidden()
    again.locator("summary").click()
    expect(again).to_contain_text("이미 등록된 서버입니다")       # 설치 스크립트가 보여 주는 문구 그대로다
    expect(again.get_by_text("수집 토큰을 회수")).to_be_visible()
    expect(again).to_contain_text("저장된 수집 토큰을 그대로 쓰므로")
    expect(again).to_contain_text("원본의 수집이 멈춥니다")
    expect(again).to_contain_text("sudo rm -f /etc/machine-id /var/lib/dbus/machine-id")
    expect(again).to_contain_text("sysprep /generalize")


def test_the_guide_upgrades_without_the_token_file_it_had_the_user_delete(open_enroll):
    """등록이 끝나면 토큰 파일을 지우게 한다. 그 파일을 가리키는 명령은 다시 실행해도 파일이 없어 끝난다."""
    page = open_enroll()
    again = page.locator("details", has_text="이미 등록한 서버")
    again.locator("summary").click()
    upgrade = again.get_by_role("listitem").filter(has_text="새 버전으로 바꿀 때")
    expect(upgrade).to_contain_text("빼고 실행합니다")
    for command, option in zip(page.locator(".enroll-grid pre.cmd").all(), upgrade.locator("code").all_inner_texts(), strict=True):
        expect(command).to_contain_text(f" {option} ")      # 명령에 있는 글자 그대로여야 찾아서 뺄 수 있다


def test_a_reader_is_told_to_ask_an_administrator_for_the_token(open_enroll):
    page = open_enroll(token=RD)
    expect(page.get_by_role("region", name="등록 순서")).to_contain_text("관리자에게 등록 토큰을 요청")
    expect(page.locator("#app a[href='#/tokens']")).to_have_count(0)       # 열 수 없는 화면으로 보내지 않는다
    expect(page.get_by_label("등록 토큰 조회(관리자)")).to_be_disabled()


def test_the_command_is_copied_as_the_server_made_it_and_points_out_every_path_to_replace(site, open_enroll):
    page = open_enroll()
    page.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=site.base_with_agents)
    page.get_by_label("사설 CA 사용").check()
    commands = call(site.base_with_agents, "/v1/enrollment?ca=true")["commands"]
    expected = {"Linux": ["/path/to/ingest-token", "/path/to/ca.pem"], "Windows Server": [r"C:\path\to\ingest-token", r"C:\path\to\ca.pem"]}
    for (platform, paths), command in zip(expected.items(), (commands["linux"], commands["windows"]), strict=True):
        card = page.locator(".enroll-grid .panel", has=page.get_by_role("heading", name=platform))
        expect(card.locator("pre.cmd")).to_have_text(command)
        expect(card.locator("pre.cmd mark")).to_have_text(paths)
        token_file, ca_file = paths
        expect(card.locator(".placeholders li")).to_have_text([
            f"{token_file} 등록 토큰을 저장한 파일입니다.",
            f"{ca_file} 사설 CA 인증서 파일입니다. 명령을 실행하는 계정이 읽을 수 있어야 합니다."])
        card.get_by_role("button", name="복사").click()
        expect(card.get_by_role("status")).to_contain_text("복사했습니다")
        assert page.evaluate("() => navigator.clipboard.readText()") == command
    page.get_by_label("사설 CA 사용").uncheck()
    expect(page.locator("pre.cmd mark")).to_have_text([expected["Linux"][0], expected["Windows Server"][0]])


def test_a_command_about_to_be_replaced_cannot_be_copied(site, open_enroll):
    """새 명령을 기다리는 동안에는 앞의 주소로 만든 명령이 남아 있다. 그것을 복사하면 대상 서버가 다른 곳으로 접속한다."""
    page = open_enroll()
    page.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=site.base_with_agents)
    copies = page.locator(".enroll-grid").get_by_role("button", name="복사", exact=True)
    expect(copies).to_have_count(2)
    held = []
    page.route("**/v1/enrollment?*", held.append)
    page.get_by_label("서버 주소").fill("https://other.example.test")
    page.get_by_label("사설 CA 사용").check()
    for copy in copies.all():
        expect(copy).to_be_disabled()
    wait_until(page, lambda: held and "ca=true" in held[-1].request.url)
    for request in held:
        request.continue_()
    copies.first.click()
    expect(page.locator(".enroll-grid").get_by_role("status").first).to_contain_text("복사했습니다")
    copied = page.evaluate("() => navigator.clipboard.readText()")
    assert "https://other.example.test" in copied and "/path/to/ca.pem" in copied, copied


def test_the_registration_token_of_the_server_settings_can_be_copied(site, open_enroll):
    page = open_enroll()
    page.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=site.base_with_agents)
    page.get_by_label("등록 토큰 조회(관리자)").check()
    page.get_by_role("button", name="등록 토큰 복사").click()
    expect(page.get_by_role("status").filter(has_text="복사했습니다")).to_be_visible()
    assert page.evaluate("() => navigator.clipboard.readText()") == ING


def test_without_a_clipboard_the_command_is_selected_and_the_token_has_another_way(site, open_enroll):
    """https 가 아닌 주소에서는 브라우저가 클립보드를 주지 않는다. 토큰은 화면에 보이지 않아 선택할 것이 없다."""
    page = open_enroll()
    page.evaluate("() => Object.defineProperty(navigator, 'clipboard', { value: undefined })")
    command = call(site.base_with_agents, "/v1/enrollment")["commands"]["windows"]
    card = page.locator(".enroll-grid .panel", has=page.get_by_role("heading", name="Windows Server"))
    card.get_by_role("button", name="복사").click()
    expect(card.get_by_role("status")).to_contain_text("Ctrl+C")
    assert page.evaluate("() => getSelection().toString()") == command
    page.get_by_label("등록 토큰 조회(관리자)").check()
    page.get_by_role("button", name="등록 토큰 복사").click()
    expect(page.locator("#app")).to_contain_text("API 토큰 화면에서 새 등록 토큰을 발급하세요")


def test_a_token_being_looked_up_is_not_said_to_be_missing(open_enroll):
    """답이 오기 전에 '등록 토큰이 없습니다'가 한순간이라도 보이면, 설정에 적어 둔 토큰을 두고 새로 발급하러 간다."""
    page = open_enroll()
    page.evaluate("""() => {
      const app = document.querySelector("#app");
      window.shown = [];
      new MutationObserver(() => window.shown.push(app.innerText)).observe(app, { childList: true, subtree: true, characterData: true });
    }""")
    page.get_by_label("등록 토큰 조회(관리자)").check()
    expect(page.get_by_role("button", name="등록 토큰 복사")).to_be_visible()
    shown = page.evaluate("() => window.shown")
    assert any("불러오는 중" in text for text in shown)
    assert not [text for text in shown if "등록 토큰이 없습니다" in text]


def test_without_a_registration_token_in_the_settings_the_token_screen_is_suggested(site, open_enroll):
    page = open_enroll()
    page.route("**/v1/enrollment?*", lambda route: route.fulfill(json={**route.fetch().json(), "ingest_token": None}))
    page.get_by_label("등록 토큰 조회(관리자)").check()
    expect(page.locator(".notice", has_text="SWINV_INGEST_TOKENS")).to_contain_text("API 토큰")
    expect(page.get_by_role("button", name="등록 토큰 복사")).to_have_count(0)


# --------------------------------------------------------------------------- 오류

def test_a_wrong_address_is_explained_in_the_words_of_the_screen_and_kept(open_enroll):
    page = open_enroll()
    address = page.get_by_label("서버 주소")
    address.fill("http://inventory.example.test/?a=1")
    address.press("Enter")
    problem = page.get_by_role("alert").filter(has_text="서버 주소")
    expect(problem).to_contain_text("https://inventory.example.com 처럼")
    expect(problem).not_to_contain_text("base_url")
    expect(address).to_have_value("http://inventory.example.test/?a=1")
    expect(page.locator(".enroll-grid")).to_have_count(0)        # 앞의 주소로 만든 명령을 남겨 두면 그것을 복사한다
    address.fill("https://other.example.test")
    address.press("Enter")
    expect(page.locator(".enroll-grid pre.cmd").first).to_contain_text("https://other.example.test")


@pytest.mark.parametrize("key", ["Enter", "Tab"])
def test_an_emptied_address_goes_back_to_the_one_the_server_uses(site, open_enroll, key):
    """비우면 서버가 정한 주소로 명령을 만든다. 칸이 빈 채로 남으면 어느 주소의 명령인지 알 수 없다."""
    page = open_enroll()
    address, command = page.get_by_label("서버 주소"), page.locator(".enroll-grid pre.cmd").first
    usual = address.input_value()
    address.fill("https://other.example.test")
    address.press("Enter")
    expect(command).to_contain_text("https://other.example.test")
    address.fill("  ")
    address.press(key)
    expect(command).to_contain_text(usual)
    expect(address).to_have_value(usual)


@pytest.mark.parametrize("failure, reason", [
    (lambda route: route.abort(), "서버에 연결할 수 없습니다"),
    (lambda route: route.fulfill(status=503, json={"detail": "DB 가 요청을 처리하지 못했습니다. 잠시 뒤 다시 시도하세요."}), "잠시 뒤 다시 시도하세요"),
])
def test_a_lost_connection_keeps_the_choices_and_can_be_tried_again(open_enroll, failure, reason):
    page = open_enroll()
    page.route("**/v1/enrollment?*", failure)
    page.get_by_label("사설 CA 사용").check()
    expect(page.get_by_role("alert").filter(has_text=reason)).to_be_visible()
    page.unroute("**/v1/enrollment?*")
    page.get_by_role("button", name="다시 시도").click()
    expect(page.locator("pre.cmd mark")).to_have_count(4)
    expect(page.get_by_label("사설 CA 사용")).to_be_checked()
    expect(page.get_by_role("button", name="다시 시도")).to_have_count(0)


def test_without_agent_files_nothing_is_polled_and_the_reason_is_shown(site, make_page):
    page = make_page()
    polls = []
    page.on("request", lambda request: polls.append(request.url) if "/v1/enrollment/hosts" in request.url else None)
    page.clock.install()
    open_route(page, site.base, "#/enroll")
    expect(page.get_by_role("alert").filter(has_text="배포용 에이전트 파일이 하나도 없어")).to_be_visible()
    expect(page.get_by_text("등록 대기 중")).to_have_count(0)
    expect(page.get_by_role("region", name="등록 순서")).to_have_count(0)
    page.clock.run_for(16_000)
    page.wait_for_timeout(100)
    assert len(polls) == 1, polls                       # 화면을 열 때 시작 위치를 물은 것뿐이다


# --------------------------------------------------------------------------- 접근성과 배치

@pytest.mark.parametrize("scheme", ["light", "dark"])
@pytest.mark.parametrize("width", [390, 1360])
def test_the_opened_guide_is_readable_named_and_fits(open_enroll, scheme, width):
    page = open_enroll(scheme=scheme, width=width)
    page.get_by_label("사설 CA 사용").check()
    expect(page.locator("pre.cmd mark")).to_have_count(4)
    for summary in page.locator("#app summary").all():
        summary.click()
    assert_usable(page)
    assert page.locator("#app h3").count() == 0


def test_a_new_installation_waits_for_its_first_server_and_never_draws_the_settings_token(tmp_path, make_page):
    agents = tmp_path / "agents"
    agents.mkdir()
    for name in ("swinventory-agent.pyz", "install.sh"):
        (agents / name).write_bytes(b"x")
    repo = SqlInventoryRepository.from_url(f"sqlite:///{tmp_path / 'empty.db'}")
    settings = ApiSettings(ingest_tokens=(SETTINGS_TOKEN,), admin_tokens=(ADM,), public_url="https://inventory.example.test")
    with serving(create_app(repo, settings, env={}, agent_dir=agents)) as base:
        page = make_page()
        page.clock.install()
        page.goto(fresh_url(base, "#/enroll"))
        expect(page.locator(".enroll-grid pre.cmd")).to_have_count(1)
        page.clock.pause_at((page.evaluate("() => Date.now()") + 500) / 1000)
        page.get_by_label("등록 토큰 조회(관리자)").check()
        expect(page.get_by_role("button", name="등록 토큰 복사")).to_be_visible()
        assert SETTINGS_TOKEN not in page.content() and SETTINGS_TOKEN not in page.evaluate("() => JSON.stringify(sessionStorage)")
        call(base, "/v1/ingest", SETTINGS_TOKEN, "POST", host_snapshot("first", "first01", datetime.now(timezone.utc)).to_dict())
        poll(page)
        expect(page.get_by_role("link", name="first01")).to_be_visible()
        assert page.problems == []
