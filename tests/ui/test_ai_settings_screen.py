"""AI 연결 설정: 저장된 값으로 갱신, 주소를 바꿀 때 다시 넣을 비밀값, 칸마다 보이는 오류, 연결 시험의 결과."""
import json
import queue
import re
from dataclasses import dataclass

import pytest
from cryptography.fernet import Fernet

from tests.ui.browser import open_route  # 먼저 가져와야 playwright 가 없는 환경에서 모듈이 건너뛰어진다
from playwright.sync_api import expect
from swinventory.server.ai.llm import LlmError, LlmResult
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.base import RepositoryBusyError
from swinventory.server.repo.sql import SqlInventoryRepository
from swinventory.server.secrets import SecretBox
from tests.ui.site import ADM, ING, RD, call, serving
from tests.ui.test_ui_ux import CONTRAST_JS, NAME_CHECK_JS

AI = "/v1/settings/ai"
BASE_URL, MODEL, KEY, LIMIT, TIMEOUT = "엔드포인트(base_url)", "모델", "API 키", "최대 출력 토큰", "타임아웃(초)"
CORP = {"base_url": "https://llm.corp.example/v1", "model": "gpt-oss", "trust_zone": "internal"}
OPENAI = {"base_url": "https://api.openai.com/v1", "model": "gpt-x", "trust_zone": "external"}


class ScriptedAi:
    """시험이 넣은 답을 차례로 주는 AI 서버. 넣기 전에는 답하지 않는다."""

    def __init__(self):
        self.answers = queue.Queue()

    def __call__(self, config):
        return self

    def complete(self, system, user):
        answer = self.answers.get(timeout=30)
        if isinstance(answer, LlmError):
            raise answer
        return answer


@dataclass
class Server:
    base: str
    repo: SqlInventoryRepository
    ai: ScriptedAi

    def save(self, config: dict, **changed) -> None:
        call(self.base, AI, method="PUT", body={**config, **changed})

    def saved(self) -> dict:
        return call(self.base, AI)


@pytest.fixture
def server(tmp_path):
    repo, ai = SqlInventoryRepository.from_url(f"sqlite:///{tmp_path / 'ai.db'}"), ScriptedAi()
    settings = ApiSettings(ingest_tokens=(ING,), read_tokens=(RD,), admin_tokens=(ADM,), ai_endpoint_allowlist=("llm.corp.example", "next.corp.example"))
    env = {"SWINV_JWT_SECRET": "a" * 48, "OPENAI_API_KEY": "sk-from-the-environment"}
    with serving(create_app(repo, settings, secret_box=SecretBox(Fernet.generate_key()), llm_factory=ai, env=env)) as base:
        yield Server(base, repo, ai)


@pytest.fixture
def open_settings(server, make_page):
    def open_page(**options):
        page = make_page(token=ADM, **options)
        open_route(page, server.base, "#/settings")
        return page
    return open_page


def field(page, label: str):
    return page.get_by_label(label, exact=True)


def form(page):
    return page.locator("form", has=field(page, BASE_URL))


def save(page):
    form(page).get_by_role("button", name="저장", exact=True).click()


def told(page, text: str):
    """양식 아래의 알림. 칸에 붙은 오류와 구별한다."""
    return form(page).locator(".toolbar").get_by_role("alert").filter(has_text=text)


def succeeded(page):
    return form(page).get_by_role("status").filter(has_text="저장했습니다")


def add_header(page, name: str, value: str):
    form(page).get_by_role("button", name="+ 헤더 추가").click()
    row = form(page).locator(".ai-header-row").last
    row.get_by_label("헤더 이름").fill(name)
    row.get_by_label("헤더 값").fill(value)
    return row


# --------------------------------------------------------------------------- 저장된 값

def test_the_form_shows_what_the_server_saved(server, open_settings):
    page = open_settings()
    field(page, BASE_URL).fill(" HTTPS://LLM.corp.example:443/v1/ ")
    field(page, MODEL).fill("  gpt-oss ")
    field(page, "사설 CA 파일").fill(" /etc/pki/corp.pem ")
    field(page, KEY).fill("sk-corp")
    save(page)
    expect(succeeded(page)).to_be_visible()
    expect(field(page, BASE_URL)).to_have_value("https://llm.corp.example/v1")
    expect(field(page, MODEL)).to_have_value("gpt-oss")
    expect(field(page, "사설 CA 파일")).to_have_value("/etc/pki/corp.pem")
    expect(field(page, KEY)).to_have_value("")
    assert server.saved()["base_url"] == "https://llm.corp.example/v1"
    field(page, MODEL).press("End")
    page.keyboard.type("-2")
    expect(succeeded(page)).to_have_count(0)                                    # 고치기 시작하면 더는 저장된 상태가 아니다
    assert "sk-corp" not in page.evaluate("() => JSON.stringify({ ...sessionStorage, ...localStorage })") and page.problems == []


def test_the_key_in_use_follows_the_address(server, open_settings):
    """환경변수의 키는 api.openai.com 에만 보낸다. 다른 주소로 바꾼 뒤에도 그 키를 쓰는 것처럼 보이면 안 된다."""
    server.save(OPENAI)
    page = open_settings()
    key = field(page, KEY)
    expect(key).to_have_attribute("placeholder", "환경변수의 키 사용 중 — 다른 키를 쓰려면 입력")
    expect(key).to_have_accessible_description("비워 두면 api.openai.com 에서만 서버의 환경변수 OPENAI_API_KEY 를 씁니다.")
    expect(field(page, "저장된 키 삭제")).to_have_count(0)                       # 환경변수의 키는 화면에서 지울 수 없다
    field(page, BASE_URL).fill(CORP["base_url"])
    field(page, "신뢰 영역").select_option("internal")
    expect(page.locator(".ai-origin-notice")).to_have_count(0)                  # 저장된 비밀값이 없으면 다시 넣을 것도 없다
    save(page)
    expect(succeeded(page)).to_be_visible()
    expect(key).to_have_attribute("placeholder", "API 키 (사내 게이트웨이는 비워도 됨)")
    key.fill("sk-corp")
    save(page)
    expect(key).to_have_attribute("placeholder", "저장된 키 사용 중 — 바꿀 때만 입력")
    field(page, "저장된 키 삭제").check()
    save(page)
    expect(key).to_have_attribute("placeholder", "API 키 (사내 게이트웨이는 비워도 됨)")
    expect(field(page, "저장된 키 삭제")).to_have_count(0)
    assert server.saved()["has_api_key"] is False


# --------------------------------------------------------------------------- 주소를 바꿀 때

def test_moving_to_another_server_names_the_secrets_to_type_again_before_saving(server, open_settings):
    server.save(CORP, api_key="sk-corp", extra_headers=[{"name": "X-Org", "value": "org-secret"}, {"name": "X-Team", "value": "team-secret"}])
    page = open_settings()
    notice, address = page.locator(".ai-origin-notice"), field(page, BASE_URL)
    for same_server in ("https://llm.corp.example/v2", " HTTPS://LLM.corp.example:443/v1/", "https:/"):
        address.fill(same_server)
        expect(notice).to_have_count(0)
    address.fill("https://next.corp.example/v1")
    expect(notice).to_contain_text("저장하기 전에 새로 입력하거나 지우세요: API 키, X-Org, X-Team")
    field(page, KEY).fill("sk-next")
    expect(notice).to_contain_text("지우세요: X-Org, X-Team")
    form(page).locator(".ai-header-row").first.get_by_label("헤더 값").fill("next-org")
    expect(notice).to_contain_text("지우세요: X-Team")
    save(page)
    expect(told(page, "저장된 비밀값을 그대로 쓸 수 없습니다")).to_contain_text("X-Team")
    assert server.saved()["base_url"] == CORP["base_url"]
    expect(field(page, KEY)).to_have_value("sk-next")
    form(page).get_by_role("button", name="X-Team 삭제").click()
    expect(notice).to_have_count(0)
    expect(told(page, "저장된 비밀값을 그대로 쓸 수 없습니다")).to_be_visible()   # 까닭은 고치는 동안 읽을 수 있어야 한다
    save(page)
    expect(succeeded(page)).to_be_visible()
    assert server.saved()["base_url"] == "https://next.corp.example/v1" and [h["name"] for h in server.saved()["extra_headers"]] == ["X-Org"]


def test_a_saved_key_can_be_dropped_instead_of_typed_again(server, open_settings):
    server.save(CORP, api_key="sk-corp")
    page = open_settings()
    field(page, BASE_URL).fill("https://next.corp.example/v1")
    expect(page.locator(".ai-origin-notice")).to_contain_text("지우세요: API 키")
    field(page, "저장된 키 삭제").check()
    expect(page.locator(".ai-origin-notice")).to_have_count(0)
    save(page)
    expect(succeeded(page)).to_be_visible()
    assert server.saved()["has_api_key"] is False


# --------------------------------------------------------------------------- 오류

@pytest.mark.parametrize("typed, message", [
    ("https://llm.corp.example/v1/chat/completions", "엔드포인트는 /chat/completions 앞까지만 입력하세요. 예: https://llm.corp.example/v1"),
    ("https://llm.corp .example/v1", "엔드포인트 중간에 공백이나 보이지 않는 글자가 있습니다"),
    ("https://other.example/v1", "SWINV_AI_ENDPOINT_ALLOWLIST 에 추가하고 다시 시작하세요")])
def test_an_address_the_server_refuses_is_explained_and_kept(server, open_settings, typed, message):
    page = open_settings()
    expect(field(page, BASE_URL)).to_have_accessible_description("/chat/completions 앞까지만 입력하세요. 예: https://llm.corp.example/v1")
    field(page, BASE_URL).fill(typed)
    field(page, MODEL).fill("gpt-oss")
    field(page, KEY).fill("sk-corp")
    save(page)
    expect(told(page, message)).to_be_visible()
    expect(field(page, BASE_URL)).to_have_value(typed)
    expect(field(page, KEY)).to_have_value("sk-corp")
    assert server.saved()["configured"] is False
    field(page, BASE_URL).fill(CORP["base_url"])
    save(page)
    expect(succeeded(page)).to_be_visible()


@pytest.mark.parametrize("label, wrong, message, right", [
    (MODEL, "  ", "모델 이름을 입력하세요", "gpt-oss"),
    (TIMEOUT, "", "1에서 600 사이", "600"), (TIMEOUT, "0", "1에서 600 사이", "1"), (TIMEOUT, "601", "1에서 600 사이", "300"),
    (LIMIT, "", "256에서 128,000 사이", "256"), (LIMIT, "128001", "256에서 128,000 사이", "128000"), (LIMIT, "4000.5", "256에서 128,000 사이", "16001"),
    (KEY, "k" * 501, "API 키는 500자까지", "k" * 500),
])
def test_a_wrong_value_is_pointed_out_at_its_field_without_asking_the_server(server, open_settings, label, wrong, message, right):
    server.save(CORP)
    before = server.saved()
    page = open_settings()
    sent = []
    page.on("request", lambda request: sent.append(request) if request.method == "PUT" else None)
    field(page, label).fill(wrong)
    save(page)
    expect(field(page, label)).to_have_accessible_description(re.compile(message))
    expect(field(page, label)).to_have_attribute("aria-invalid", "true")
    expect(field(page, label)).to_be_focused()
    expect(told(page, "저장하지 않았습니다. 표시한 칸을 고치세요.")).to_be_visible()
    assert server.saved() == before and sent == []
    field(page, label).fill(right)
    expect(form(page).locator("[aria-invalid=true]")).to_have_count(0)
    expect(form(page).get_by_role("alert").filter(has_text="저장하지 않았습니다")).to_have_count(0)
    save(page)
    expect(succeeded(page)).to_be_visible()
    assert page.problems == []


@pytest.mark.parametrize("value, message", [("한글 값", "한글처럼 보낼 수 없는 글자"), ("v" * 4097, "4,096자까지")])
def test_a_header_value_that_cannot_be_sent_is_pointed_out_in_its_row(server, open_settings, value, message):
    server.save(CORP)
    page = open_settings()
    row = add_header(page, "X-Org", value)
    save(page)
    expect(row.locator(".field-error").filter(has_text=message)).to_be_visible()
    expect(row.get_by_label("헤더 값")).to_be_focused()
    row.get_by_label("헤더 값").fill("Zürich\torg")
    save(page)
    expect(succeeded(page)).to_be_visible()
    assert [header["name"] for header in server.saved()["extra_headers"]] == ["X-Org"]


@pytest.mark.parametrize("failure, message", [
    (RepositoryBusyError("DB 가 잠겨 있다"), "잠시 뒤 다시 시도하세요"),
    (RuntimeError("드러나면 안 되는 내부 문구"), "관리자에게 오류 번호"),
    (None, "서버에 연결할 수 없습니다")])
def test_a_failed_save_keeps_everything_that_was_typed(server, open_settings, monkeypatch, failure, message):
    page = open_settings()
    field(page, BASE_URL).fill(CORP["base_url"])
    field(page, MODEL).fill("gpt-oss")
    field(page, KEY).fill("sk-corp")
    field(page, LIMIT).fill("16000")
    add_header(page, "X-Org", "org-secret")

    def refuse(*_):
        raise failure
    with monkeypatch.context() as broken:
        if failure:
            broken.setattr(server.repo, "replace_setting", refuse)
        else:
            page.route(f"**{AI}", lambda route: route.abort())
        save(page)
        expect(told(page, message)).to_be_visible()
        expect(form(page)).not_to_contain_text("내부 문구")
    page.unroute(f"**{AI}")
    for label, value in ((BASE_URL, CORP["base_url"]), (MODEL, "gpt-oss"), (KEY, "sk-corp"), (LIMIT, "16000"), ("헤더 이름", "X-Org"), ("헤더 값", "org-secret")):
        expect(field(page, label)).to_have_value(value)
    save(page)
    expect(succeeded(page)).to_be_visible()
    assert server.saved()["max_tokens"] == 16000 and server.saved()["has_api_key"]


def test_a_connection_that_another_admin_changed_is_read_again_before_it_is_changed(server, open_settings):
    """주소와 비밀값이 섞이면 엉뚱한 곳으로 키가 나간다. 그래서 합치지 않고 저장된 것에서 다시 고치게 한다."""
    server.save(CORP, api_key="sk-first-key-value")
    page = open_settings()
    field(page, MODEL).fill("mine")
    server.save(CORP, model="theirs", max_tokens=9000)
    save(page)
    expect(told(page, "다른 관리자가")).to_be_visible()
    assert server.saved()["model"] == "theirs"
    expect(field(page, MODEL)).to_have_value("mine")
    reload = page.get_by_role("button", name="저장된 설정 불러오기", exact=True)
    reload.click()
    expect(field(page, MODEL)).to_have_value("theirs")
    expect(field(page, LIMIT)).to_have_value("9000")
    expect(reload).to_have_count(0)
    expect(field(page, BASE_URL)).to_be_focused()
    field(page, MODEL).fill("mine")
    save(page)
    expect(succeeded(page)).to_be_visible()
    assert (server.saved()["model"], server.saved()["max_tokens"], server.saved()["has_api_key"]) == ("mine", 9000, True)


# --------------------------------------------------------------------------- 연결 시험

def test_a_connection_test_says_what_it_does_and_what_to_check(server, open_settings):
    server.save(CORP)
    page = open_settings()
    status, start = form(page).get_by_role("status"), form(page).get_by_role("button", name="연결 테스트")
    start.click()
    expect(status.filter(has_text="예시 리포트를 만들어 보는 중입니다. 수십 초 걸릴 수 있습니다.")).to_be_visible()
    expect(start).to_be_disabled()
    field(page, MODEL).fill("다음에 쓸 모델")                                    # 기다리는 동안 고쳐도 무엇을 기다리는지 남아 있다
    expect(status.filter(has_text="수십 초 걸릴 수 있습니다")).to_be_visible()
    server.ai.answers.put(LlmResult("# 리포트", "gpt-oss", finish_known=False))
    expect(status.filter(has_text="연결 성공")).to_contain_text("모델 gpt-oss")
    expect(status.filter(has_text="연결 성공")).to_contain_text("답이 끝까지 왔는지(finish_reason) 알려 주지 않습니다")
    server.ai.answers.put(LlmResult("# 리포트", "gpt-oss"))
    start.click()
    expect(status.filter(has_text="연결 성공")).to_be_visible()
    expect(form(page)).not_to_contain_text("finish_reason")
    server.ai.answers.put(LlmError("AI 의 답이 최대 출력 토큰(4000)에 걸려 중간에 잘렸습니다. 설정에서 최대 출력 토큰을 늘리세요."))
    start.click()
    expect(told(page, "연결 실패")).to_contain_text("최대 출력 토큰을 늘리세요")
    field(page, LIMIT).fill("16000")
    expect(told(page, "최대 출력 토큰을 늘리세요")).to_be_visible()
    assert page.problems == []


def test_the_screen_explains_the_time_limit(open_settings):
    expect(field(open_settings(), TIMEOUT)).to_have_accessible_description(
        "답을 다 받을 때까지 기다리는 시간입니다. 앞에 프록시가 있으면 프록시의 대기 시간도 이보다 길어야 합니다.")


# --------------------------------------------------------------------------- 읽기

@pytest.mark.parametrize("scheme", ["light", "dark"])
@pytest.mark.parametrize("width", [390, 1360])
def test_notices_and_errors_are_readable_named_and_fit(server, open_settings, width, scheme):
    evil = "<img src=x onerror=alert(1)>" + "m" * 100
    server.save(CORP, model=evil, api_key="sk-corp", extra_headers=[{"name": "X-" + "O" * 126, "value": "org-secret"}])
    page = open_settings(width=width, height=900, scheme=scheme)
    server.ai.answers.put(LlmResult("# 리포트", evil, finish_known=False))
    form(page).get_by_role("button", name="연결 테스트").click()
    expect(form(page).get_by_role("status").filter(has_text="연결 성공")).to_contain_text(evil)

    def check():
        assert page.evaluate("() => document.documentElement.scrollWidth") <= width
        assert page.evaluate(CONTRAST_JS)["bad"] == []
        assert page.evaluate(NAME_CHECK_JS)["bad"] == []
    check()
    field(page, BASE_URL).fill("https://next.corp.example/v1")
    field(page, LIMIT).fill("1")
    save(page)
    expect(page.locator(".ai-origin-notice")).to_be_visible()
    expect(told(page, "표시한 칸을 고치세요")).to_be_visible()
    check()
    assert json.dumps(page.problems) == "[]"
