"""화면(UX) 개선 검증 — 실제 서버(uvicorn 스레드)를 띄우고 Chrome(Playwright)으로 **브라우저에서 측정**한다.

소스 문자열을 훑는 테스트는 구현을 베껴도 통과하므로, 여기서는 렌더된 결과(레이아웃·색·포커스·요청 URL)만 단언한다.
CSP(`script-src 'self'`, 인라인 스타일 금지)를 끄지 않는다 — 위반은 콘솔 오류로 드러나 '콘솔 오류 없음' 단언이 잡는다.
문자열 `wait_for_function` 은 CSP 가 막으므로 선언적 대기(`expect`)만 쓴다.

`all(...)` 은 빈 목록에 항상 참이다 — 측정 대상이 실제로 있었는지(검사한 요소 수)를 먼저 단언한다.
playwright 나 Chrome 이 없으면 모듈 전체를 건너뛴다.
"""
from __future__ import annotations

import importlib.util
import itertools
import json
import os
import re
import socket
import threading
import time
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from cryptography.fernet import Fernet
from tests.ui.browser import choose_grid_option, grid_trigger, launch_chromium

pytest.importorskip("playwright.sync_api", reason="playwright 가 설치되어 있지 않다")
pytest.importorskip("uvicorn", reason="uvicorn 이 설치되어 있지 않다")
from playwright.sync_api import expect, sync_playwright  # noqa: E402

import uvicorn  # noqa: E402

from swinventory.common.models import KernelInfo, OsInfo, PackageRecord, Snapshot  # noqa: E402
from swinventory.server import app as server_app  # noqa: E402
from swinventory.server.app import ApiSettings, create_app  # noqa: E402
from swinventory.server.ai.llm import LlmResult  # noqa: E402
from swinventory.server.repo.sql import SqlInventoryRepository  # noqa: E402
from swinventory.server.secrets import SecretBox  # noqa: E402
from swinventory.server.services.ingest import IngestService  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
WEB = Path(server_app.WEB_DIR)   # 서버가 서빙하는 정적 파일 디렉터리 — 소스 단언도 같은 곳을 읽는다
ADMIN_ONLY = "관리자 권한으로 로그인해야 합니다"
CLUSTER_A = "a1" * 32
BIG_HOST = "b" * 32
RD, ADM, ING = "rd", "adm", "ing"

# 한 화면씩(해시 라우트) — 상세 화면은 site 에서 만든 id 로 채운다
STATIC_ROUTES = [
    "#/overview", "#/kernels", "#/software", "#/software/openssl", "#/hosts", "#/assets", "#/assets/new", "#/containers",
    "#/containers/images", "#/containers/list", "#/events", "#/network", "#/network/ports", "#/network/ports/tcp/22",
    "#/reports", "#/reports/facts", "#/enroll", "#/settings", "#/accounts", "#/users", "#/tokens",
]


# --------------------------------------------------------------------------- 서버·브라우저 준비

def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_demo_for_ui", REPO_ROOT / "scripts" / "seed_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _serve(app) -> tuple[uvicorn.Server, threading.Thread, str]:
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 20
    while not server.started:
        assert time.time() < deadline, "서버가 시작되지 않았다"
        time.sleep(0.05)
    return server, thread, f"http://127.0.0.1:{port}"


def call(base: str, path: str, token: str = ADM, method: str = "GET", body=None):
    req = urllib.request.Request(base + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as res:
        raw = res.read()
    return json.loads(raw) if raw else None


@contextmanager
def host_tags(base: str, host_id: str, tags: dict[str, str] | None):
    """호스트 태그를 잠시 바꾸고(관리자 API) 끝나면 원래대로 돌린다 — 모듈 단위로 공유하는 시드를 뒤의 테스트도 본다. tags 가 None 이면 아무것도 하지 않는다."""
    if tags is None:
        yield
        return
    before = call(base, f"/v1/hosts/{host_id}")["tags"]
    call(base, f"/v1/hosts/{host_id}/tags", method="PUT", body=tags)
    try:
        yield
    finally:
        call(base, f"/v1/hosts/{host_id}/tags", method="PUT", body=before)


@dataclass
class Site:
    base: str
    base_with_agents: str
    unknown_kind_host: str      # 자산 미등록 + 장비 정보 없음(구분을 알 수 없음)
    unregistered_vm_host: str   # 자산 미등록 + VM 으로 감지
    mismatch_asset: int         # 대장과 수집값이 어긋난 자산(P-1099)
    linked_asset: int
    report_id: int

    def route(self, name: str) -> str:
        return {"host_detail": f"#/hosts/{self.unknown_kind_host}", "cluster": f"#/containers/clusters/{CLUSTER_A}",
                "asset_edit": f"#/assets/{self.mismatch_asset}/edit", "report": f"#/reports/{self.report_id}",
                "big_host": f"#/hosts/{BIG_HOST}"}[name]


@dataclass
class AiHeaderSite:
    base: str
    repo: SqlInventoryRepository
    box: SecretBox
    llm: object


def _add_big_host(repo, now: datetime) -> None:
    """패키지 450개 호스트 — 200행 상한·'더 보기'·버전 정렬(2.2.x < 2.10.x)을 시험하려면 행이 많아야 한다."""
    pkgs = [PackageRecord("dpkg", f"pkg-{i:03d}", f"2.{i % 12}.{i % 5}", "amd64") for i in range(450)]
    snap = Snapshot(host_id=BIG_HOST, hostname="big01.corp.example", collected_at=now.isoformat(), agent_version="0.1.0",
                    os=OsInfo("debian", "Ubuntu 22.04.4 LTS", "22.04"), kernel=KernelInfo("5.15.0-100-generic", ("5.15.0-100-generic",), False),
                    packages=pkgs, interfaces=[], ports=[], hardware=None, containers=[], k8s=None,
                    collected=["os", "kernel", "software.dpkg"], errors={})
    IngestService(repo, clock=lambda: now).ingest(snap)


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    root = tmp_path_factory.mktemp("ui")
    url = f"sqlite:///{root / 'ui.db'}"
    now = datetime.now(timezone.utc)
    _load_seed().seed(url, now)
    repo = SqlInventoryRepository.from_url(url)
    _add_big_host(repo, now)
    repo.add_report(now.isoformat(), "test-model", "# 제목\n\n| 열 | 값 |\n|---|---|\n| a | 1 |\n\n- 항목", {"hosts": 1}, 10, 20)
    settings = ApiSettings(ingest_tokens=(ING,), read_tokens=(RD,), admin_tokens=(ADM,),
                           public_url="https://inventory.example.test")
    empty_agents = root / "agents-empty"
    empty_agents.mkdir()
    full_agents = root / "agents-full"
    full_agents.mkdir()
    for name in ("swinventory-agent.pyz", "install.sh", "swinventory-agent-win-x64.exe", "install.ps1"):
        (full_agents / name).write_bytes(b"x" * 64)
    s1, t1, base = _serve(create_app(repo, settings, env={"SWINV_JWT_SECRET": "ui-test-secret-" + "x" * 48}, agent_dir=empty_agents))
    s2, t2, base2 = _serve(create_app(repo, settings, env={"SWINV_JWT_SECRET": "ui-test-secret-" + "x" * 48}, agent_dir=full_agents))

    unreg = call(base, "/v1/assets?status=unregistered")
    unknown = next(r for r in unreg if r["kind"] == "unknown" and r["host_id"] != BIG_HOST)
    vm = next(r for r in unreg if r["kind"] == "virtual")
    assets = call(base, "/v1/assets")
    mismatch = next(r for r in assets if r["asset"] and r["flags"])["asset"]["id"]
    linked = next(r for r in assets if r["asset"] and r["status"] == "linked" and not r["flags"])["asset"]["id"]
    reports = call(base, "/v1/reports")
    yield Site(base, base2, unknown["host_id"], vm["host_id"], mismatch, linked, reports[0]["id"])
    for s in (s1, s2):
        s.should_exit = True
    for t in (t1, t2):
        t.join(10)


EVENT_HOST = "ee" * 16
EARLY_AT, LATE_AT = "2026-11-05T14:00:00+00:00", "2026-11-05T16:00:00+00:00"    # 서울 11-05 23:00 · 11-06 01:00 — 로컬 자정(11-05T15:00Z)이 둘 사이에 있다


@pytest.fixture(scope="module")
def events_base(tmp_path_factory):
    """변경 이력이 정해진 순간(UTC)에 찍힌 별도 서버. '이후' 날짜가 로컬 자정으로 해석되는지를 시각이 정해진 데이터로 본다(공용 시드의 이벤트는 '지금' 기준이라 못 쓴다)."""
    root = tmp_path_factory.mktemp("events")
    repo = SqlInventoryRepository.from_url(f"sqlite:///{root / 'ev.db'}")
    ingest = IngestService(repo, clock=lambda: datetime(2026, 11, 6, tzinfo=timezone.utc))

    def snap(at: str, names: list[str]) -> Snapshot:
        return Snapshot(host_id=EVENT_HOST, hostname="tz01.corp.example", collected_at=at, agent_version="0.1.0",
                        os=OsInfo("debian", "Ubuntu 22.04.4 LTS", "22.04"), kernel=KernelInfo("5.15.0-100-generic", ("5.15.0-100-generic",), False),
                        packages=[PackageRecord("dpkg", n, "1.0", "amd64") for n in names], interfaces=[], ports=[], hardware=None, containers=[], k8s=None,
                        collected=["os", "kernel", "software.dpkg"], errors={})

    ingest.ingest(snap("2026-11-05T10:00:00+00:00", []))                    # 첫 스냅샷은 기준선 — 이벤트 없음
    ingest.ingest(snap(EARLY_AT, ["early-pkg"]))                            # 이벤트: early-pkg 설치
    ingest.ingest(snap(LATE_AT, ["early-pkg", "late-pkg"]))                 # 이벤트: late-pkg 설치
    agents = root / "agents"
    agents.mkdir()
    server, thread, base = _serve(create_app(repo, ApiSettings(ingest_tokens=(ING,), read_tokens=(RD,), admin_tokens=(ADM,)), env={}, agent_dir=agents))
    yield base
    server.should_exit = True
    thread.join(10)


@pytest.fixture
def ai_header_site(tmp_path):
    """AI 헤더 브라우저 시험은 테스트 DB와 임시 Fernet 키만 사용한다 — 사용자 홈 비밀 키에 접근하지 않는다."""
    repo = SqlInventoryRepository.from_url(f"sqlite:///{tmp_path / 'ai-headers.db'}")
    agents = tmp_path / "agents"
    agents.mkdir()
    box = SecretBox(Fernet.generate_key())
    class RecordingLlm:
        def __init__(self):
            self.configs = []

        def __call__(self, config):
            self.configs.append(config)
            return self

        def complete(self, system, user):
            return LlmResult("OK", self.configs[-1].model, 1, 1)

    llm = RecordingLlm()
    env = {"SWINV_JWT_SECRET": "ui-ai-test-secret-" + "x" * 48}
    settings = ApiSettings(ingest_tokens=(ING,), read_tokens=(RD,), admin_tokens=(ADM,),
                           ai_endpoint_allowlist=("llm.corp.example", "next.corp.example"))
    server, thread, base = _serve(create_app(repo, settings,
                                       secret_box=box, llm_factory=llm, env=env, agent_dir=agents))
    yield AiHeaderSite(base, repo, box, llm)
    server.should_exit = True
    thread.join(10)


@pytest.fixture(scope="module")
def chrome():
    with sync_playwright() as pw:
        browser = launch_chromium(pw)
        yield browser
        browser.close()


@pytest.fixture
def make_page(chrome):
    contexts = []

    def make(token: str | None = ADM, width: int = 1360, height: int = 900, scheme: str = "light", timezone_id: str | None = None):
        # timezone_id: 시각 표시·날짜 입력이 브라우저 시간대에 기대는 시험은 기계의 시간대에 맡기지 않고 고정한다(None 이면 기본값)
        ctx = chrome.new_context(viewport={"width": width, "height": height}, color_scheme=scheme, accept_downloads=True, timezone_id=timezone_id)
        if token:
            ctx.add_init_script(f"try {{ sessionStorage.setItem('swinv.token', {json.dumps(token)}); }} catch (e) {{}}")
        page = ctx.new_page()
        page.problems = []   # 콘솔 오류·미처리 예외(CSP 위반 포함)
        page.on("console", lambda m: page.problems.append(f"console.{m.type}: {m.text}") if m.type == "error" else None)
        page.on("pageerror", lambda e: page.problems.append(f"pageerror: {e}"))
        contexts.append(ctx)
        return page

    yield make
    for ctx in contexts:
        ctx.close()


_seq = itertools.count(1)
READY = "#app table, #app .server-groups, #app .empty, #app .error, #app form, #app .panel, #app .cards, #app pre"


def settle(page) -> None:
    """화면이 그려졌다는 신호(제목 + 표/빈 상태/오류/폼/패널) — 고정 대기 없이 선언적으로 기다린다."""
    expect(page.locator("#app h1").first).to_be_visible()
    expect(page.locator(READY).first).to_be_visible()


def open_route(page, base: str, route: str, *, expand_inventory: bool = True) -> None:
    """매번 새 문서로 연다(?v=N) — 해시만 바꾸면 이전 화면이 남아 '그려졌다' 신호가 거짓이 된다."""
    page.goto(f"{base}/?v={next(_seq)}{route}")
    settle(page)
    if expand_inventory:
        expand_groups(page)


def expand_groups(page):
    """기존 표 동작 검사는 사용자가 요약을 펼친 후 진행한다."""
    for details in page.locator("details.server-group, details.inventory-section").all():
        if details.get_attribute("open") is None:
            details.locator(":scope > summary").click()
    for body in page.locator(".server-group-body").all():
        expect(body.locator("table, .empty, .error").first).to_be_visible()


def all_routes(site: Site) -> list[str]:
    host_tabs = [site.route("host_detail") + "?section=" + tab
                 for tab in ("kernel", "network", "containers", "events", "cves", "software")]
    return STATIC_ROUTES + host_tabs + ["#/settings/feeds", "#/settings/ai", site.route("host_detail"), site.route("big_host"), site.route("asset_edit"), site.route("cluster"), site.route("report"),
                            "#/containers/images/nginx"]


def csv_query(page, button: str = "CSV 내보내기") -> dict[str, list[str]]:
    """CSV 버튼을 눌러 실제로 나가는 요청의 쿼리를 읽는다."""
    with page.expect_request(lambda r: "format=csv" in r.url) as info:
        page.get_by_role("button", name=button).click()
    return parse_qs(urlparse(info.value.url).query)


def hash_query(page) -> dict[str, list[str]]:
    frag = page.evaluate("() => location.hash")
    return parse_qs(frag.split("?", 1)[1]) if "?" in frag else {}


# --------------------------------------------------------------------------- A. 역할·로그인

def test_login_distinguishes_invalid_ingest_only_and_unreachable(site, make_page):
    page = make_page(token=None)
    page.goto(site.base + "/")
    page.locator("details.token-login > summary").click()
    box = page.get_by_label("토큰")
    expect(box).to_be_visible()
    expect(box).to_have_attribute("placeholder", "조회 토큰 또는 관리자 토큰")

    def attempt(token: str) -> None:
        if not page.get_by_label("토큰").is_visible():
            page.locator("details.token-login > summary").click()
        page.get_by_label("토큰").fill(token)
        page.get_by_role("button", name="토큰으로 접속").click()

    attempt("wrong-token")
    expect(page.locator(".login > .error")).to_have_text("토큰이 올바르지 않습니다.")
    attempt("틀린-토큰")      # 한글은 헤더에 못 실린다 — fetch 예외를 '서버 연결 실패'로 오해하면 안 된다
    expect(page.locator(".login > .error")).to_have_text("토큰이 올바르지 않습니다.")
    attempt(ING)
    expect(page.locator(".login > .error")).to_have_text("이 토큰으로는 조회할 수 없습니다(수집 전용).")
    page.route("**/v1/whoami", lambda route: route.abort())           # 네트워크 단절
    attempt(RD)
    expect(page.locator(".login > .error")).to_have_text("서버에 연결할 수 없습니다(잠시 후 다시 시도).")
    page.unroute("**/v1/whoami")
    page.route("**/v1/whoami", lambda route: route.fulfill(status=503, body="down"))     # 5xx
    attempt(RD)
    expect(page.locator(".login > .error")).to_have_text("서버에 연결할 수 없습니다(잠시 후 다시 시도).")


@pytest.mark.parametrize("token, label", [(ADM, "관리자"), (RD, "조회 전용")])
def test_role_badge_shows_after_login_and_after_reload(site, make_page, token, label):
    page = make_page(token=None)
    page.goto(site.base + "/")
    page.locator("details.token-login > summary").click()
    page.get_by_label("토큰").fill(token)
    page.get_by_role("button", name="토큰으로 접속").click()
    expect(page.locator("#role")).to_have_text(label)
    expect(page.locator("#app h1").first).to_be_visible()
    page.reload()                                                         # 저장된 토큰으로 다시 열어도 whoami 로 역할을 안다
    expect(page.locator("#role")).to_have_text(label)
    assert page.problems == []


# 조회 전용 토큰이면 비활성 + 이유(툴팁), 관리자면 활성인 컨트롤 전부 — (화면, 컨트롤을 찾는 방법)
def _controls(site: Site):
    btn = lambda name: (lambda p: p.get_by_role("button", name=name, exact=True))  # noqa: E731
    return [
        (site.route("host_detail"), "호스트 삭제", btn("호스트 삭제")),
        (site.route("host_detail"), "태그 저장", lambda p: p.locator(".panel", has=p.get_by_label("태그 (key=value, 한 줄에 하나)")).get_by_role("button", name="저장")),
        (site.route("host_detail"), "자산으로 등록", btn("자산으로 등록")),
        ("#/assets", "자산 추가", btn("자산 추가")),
        ("#/assets/new", "신규 저장", btn("저장")),
        (site.route("asset_edit"), "자산 저장", btn("저장")),
        (site.route("asset_edit"), "자산 삭제", btn("삭제")),
        (site.route("asset_edit"), "수집값 적용", lambda p: p.get_by_role("button", name=re.compile("수집값 적용")).first),
        (site.route("cluster"), "클러스터 이름 저장", btn("저장")),
        ("#/reports", "리포트 생성", btn("AI 리포트 생성")),
        (site.route("report"), "리포트 삭제", btn("삭제")),
        ("#/settings", "하한선 저장", lambda p: p.get_by_role("button", name="저장", exact=True).first),
        ("#/settings", "규칙 추가", btn("+ 규칙 추가")),
        ("#/enroll", "토큰 포함", lambda p: p.get_by_label("공용 수집 토큰 조회(관리자)")),
    ]


def test_read_token_sees_admin_controls_disabled_with_reason_and_admin_sees_them_enabled(site, make_page):
    checked = 0
    for token, enabled in ((RD, False), (ADM, True)):
        page = make_page(token=token)
        for route, name, find in _controls(site):
            if name == "수집값 적용" and enabled:
                continue    # 이미 같은 값이면 관리자에게도 꺼져 있을 수 있다(아래에서 따로 본다)
            open_route(page, site.base, route)
            control = find(page)
            expect(control, f"{token}:{route}:{name}").to_be_visible()
            if enabled:
                expect(control, f"{token}:{route}:{name}").to_be_enabled()
            else:
                expect(control, f"{token}:{route}:{name}").to_be_disabled()
                expect(control, f"{token}:{route}:{name}").to_have_attribute("title", ADMIN_ONLY)
            checked += 1
        assert page.problems == [], (token, page.problems)      # 조회 전용 토큰으로도 403 콘솔 오류가 나지 않는다(AI 설정은 요청하지 않는다)
    assert checked >= 2 * len(_controls(site)) - 1


def test_read_token_inputs_are_blocked_so_nobody_fills_a_form_for_a_403(site, make_page):
    page = make_page(token=RD)
    open_route(page, site.base, "#/assets/new")
    for label in ("자산번호 *", "구분 *", "시리얼", "호스트명", "관리 IP", "비고"):
        expect(page.get_by_label(label)).to_be_disabled()
    expect(page.get_by_text(ADMIN_ONLY).first).to_be_visible()                           # 이유가 눈에 보이는 문장으로도 있다
    open_route(page, site.base, "#/assets?status=unregistered")
    expect(page.get_by_role("link", name="등록", exact=True)).to_have_count(0)           # 만들 수 없는 사람에게 '등록' 링크를 주지 않는다
    expect(page.locator("td span[aria-disabled='true']", has_text="등록").first).to_have_attribute("title", ADMIN_ONLY)
    open_route(page, site.base, "#/assets?status=linked")
    expect(page.get_by_role("link", name="편집", exact=True)).to_have_count(0)           # 읽기 전용이니 '편집' 대신 '보기'
    expect(page.get_by_role("link", name="보기", exact=True).first).to_be_visible()
    open_route(page, site.base, site.route("host_detail"))
    expect(page.get_by_label("태그 (key=value, 한 줄에 하나)")).to_have_js_property("readOnly", True)
    open_route(page, site.base, "#/settings")
    expect(page.get_by_role("link", name="AI 연결", exact=True)).to_have_count(0)
    for sel in page.locator(".rule select, .rule input").all():
        expect(sel).to_be_disabled()


def test_every_403_is_the_same_single_message(site, make_page):
    """서버가 403 을 주는 모든 쓰기 경로가 같은 한 문장(상수)으로 안내한다."""
    page = make_page(token=ADM)
    page.route("**/v1/hosts/*/tags", lambda r: r.fulfill(status=403, json={"detail": "insufficient role"}))
    open_route(page, site.base, site.route("host_detail"))
    page.locator(".panel", has=page.get_by_label("태그 (key=value, 한 줄에 하나)")).get_by_role("button", name="저장").click()
    expect(page.get_by_role("alert").filter(has_text=ADMIN_ONLY)).to_be_visible()

    page.route("**/v1/k8s/clusters/*/name", lambda r: r.fulfill(status=403, json={"detail": "insufficient role"}))
    open_route(page, site.base, site.route("cluster"))
    page.get_by_role("button", name="저장", exact=True).click()
    expect(page.get_by_role("alert").filter(has_text=ADMIN_ONLY)).to_be_visible()

    page.route("**/v1/settings/kernel-policy", lambda r: r.fulfill(status=403, json={"detail": "x"}) if r.request.method == "PUT" else r.continue_())
    open_route(page, site.base, "#/settings")
    page.get_by_role("button", name="저장", exact=True).first.click()
    expect(page.get_by_role("alert").filter(has_text=ADMIN_ONLY)).to_be_visible()

    page.route("**/v1/assets/*", lambda r: r.fulfill(status=403, json={"detail": "x"}) if r.request.method == "PUT" else r.continue_())
    open_route(page, site.base, site.route("asset_edit"))
    page.get_by_role("button", name="저장", exact=True).click()
    expect(page.get_by_role("alert").filter(has_text=ADMIN_ONLY)).to_be_visible()


def test_source_has_the_admin_message_exactly_once_and_no_old_variants():
    js = (REPO_ROOT / "frontend" / "src" / "app.jsx").read_text(encoding="utf-8")
    assert js.count(f'"{ADMIN_ONLY}"') == 1, "관리자 안내 문구는 상수 하나로만 정의한다"
    for old in ("관리자(admin) 토큰", "토큰이 필요합니다"):
        assert old not in js, old


# --------------------------------------------------------------------------- B. 모바일(390px)

def test_no_horizontal_overflow_at_390_on_every_route(site, make_page):
    page = make_page(width=390, height=844)
    offenders, checked, table_count = [], 0, 0
    for route in all_routes(site):
        open_route(page, site.base, route)
        width = page.evaluate("() => [document.documentElement.scrollWidth, document.documentElement.clientWidth, document.body.scrollWidth]")
        checked += 1
        if max(width) > 390:
            offenders.append((route, width))
        tables = page.locator("#app table")
        table_count += tables.count()
        assert tables.evaluate_all("""tables => tables.every(table =>
          table.matches('.data-grid') && table.parentElement.matches('.table-wrap > .scroll[data-react-table]') &&
          table.closest('.list-dataset') && table.caption && table.tHead &&
          [...table.querySelectorAll('th, td')].every(cell => cell.matches('.grid-cell'))
        )"""), route
    assert checked == len(all_routes(site)) and checked > 20
    assert table_count > 20
    assert offenders == [], offenders
    assert page.problems == []


def test_mobile_navigation_menu_and_logout_stay_reachable(site, make_page):
    page = make_page(width=390, height=844)
    open_route(page, site.base, "#/overview")
    nav = page.locator("#nav")
    expect(nav).to_be_hidden()
    page.get_by_role("button", name="메뉴", exact=True).click()
    expect(nav).to_be_visible()
    assert nav.evaluate("el => el.scrollWidth <= el.clientWidth")
    page.keyboard.press("Escape")
    logout = page.get_by_role("button", name="로그아웃").bounding_box()
    assert logout and 0 <= logout["x"] and logout["x"] + logout["width"] <= 390, logout
    page.get_by_role("button", name="로그아웃").click()
    expect(page.get_by_label("ID", exact=True)).to_be_visible()


def test_mobile_layouts_collapse_and_tables_scroll_inside_their_container(site, make_page):
    page = make_page(width=390, height=844, token=ADM)
    # 폼·규칙·kv·등록 격자는 한 열
    open_route(page, site.base, "#/assets/new")
    cols = page.locator("form.form").evaluate("el => getComputedStyle(el).gridTemplateColumns.split(' ').length")
    assert cols == 1, cols
    open_route(page, site.base, "#/settings")
    page.get_by_role("button", name="+ 규칙 추가").click()
    assert page.locator(".rule").first.evaluate("el => getComputedStyle(el).gridTemplateColumns.split(' ').length") == 1
    open_route(page, site.base, site.route("host_detail"))
    assert page.locator("dl.kv").first.evaluate("el => getComputedStyle(el).gridTemplateColumns.split(' ').length") == 1
    assert page.locator(".grid2").first.evaluate("el => getComputedStyle(el).gridTemplateColumns.split(' ').length") == 1
    page.goto(f"{site.base_with_agents}/?v={next(_seq)}#/enroll")
    expect(page.locator(".enroll-grid")).to_be_visible()
    assert page.locator(".enroll-grid").evaluate("el => getComputedStyle(el).gridTemplateColumns.split(' ').length") == 1
    # 표는 칸이 찌그러지지 않고 .scroll 안에서 가로로 스크롤된다
    open_route(page, site.base, "#/hosts")
    scroll = page.locator(".scroll").first
    metrics = scroll.evaluate("el => ({sw: el.scrollWidth, cw: el.clientWidth, tw: el.querySelector('table').offsetWidth, ox: getComputedStyle(el).overflowX})")
    assert metrics["tw"] >= 560 and metrics["sw"] > metrics["cw"] and metrics["ox"] in ("auto", "scroll"), metrics
    narrow = scroll.evaluate("el => Math.min(...[...el.querySelectorAll('thead th')].map((t) => t.getBoundingClientRect().width))")
    assert narrow >= 40, narrow
    cols = scroll.locator("thead th").count()
    assert page.locator(".scroll table").first.evaluate("el => getComputedStyle(el).minWidth") == f"{cols * 104}px"   # 열 수에 비례한 바닥
    open_route(page, site.base, "#/software?q=open")                 # 서버의 패키지 표는 열 수에 맞는 최소 폭을 유지한다
    expect(page.locator(".scroll table").first).to_be_visible()
    assert page.locator(".software-inventory-grid").first.evaluate("el => parseFloat(getComputedStyle(el).minWidth)") >= 312


# --------------------------------------------------------------------------- C. 표

def test_mono_cells_never_break_inside_a_token(site, make_page):
    for width in (1360, 390):
        page = make_page(width=width, height=900)
        open_route(page, site.base, "#/hosts")
        cells = page.locator("td.mono")
        assert cells.count() > 20
        style = cells.first.evaluate("el => ({wb: getComputedStyle(el).wordBreak, ow: getComputedStyle(el).overflowWrap})")
        assert style["wb"] != "break-all" and style["ow"] == "break-word", (width, style)
        # IP 칸(두 번째 mono 열): 토큰 하나가 한 줄에 그려져야 한다
        lines = page.locator("td.mono").evaluate_all("""(tds) => tds.map((td) => {
            const ip = (td.textContent.match(/\\d+\\.\\d+\\.\\d+\\.\\d+/) || [])[0]; if (!ip) return null;
            const walker = document.createTreeWalker(td, NodeFilter.SHOW_TEXT); let node, hit = null;
            while ((node = walker.nextNode())) { const i = node.textContent.indexOf(ip); if (i >= 0) { hit = [node, i]; break; } }
            if (!hit) return null;
            const range = document.createRange(); range.setStart(hit[0], hit[1]); range.setEnd(hit[0], hit[1] + ip.length);
            return new Set([...range.getClientRects()].map((r) => Math.round(r.top))).size; }).filter((n) => n !== null)""")
        assert len(lines) >= 20 and set(lines) == {1}, (width, lines)


def test_h1_mono_keeps_the_heading_size(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/software/openssl?below=9.0")
    size = page.locator("h1.mono").evaluate("el => parseFloat(getComputedStyle(el).fontSize)")
    assert size >= 18, size
    assert page.locator("td.mono").first.evaluate("el => parseFloat(getComputedStyle(el).fontSize)") <= 14   # 표 안 mono 는 작게 유지


def test_asset_filter_bar_keeps_selector_and_header_sort_in_sync(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/assets")
    choose_grid_option(page, "표 정렬 기준", "자산번호 ↓")
    column = page.get_by_role("columnheader", name=re.compile("자산번호"))
    expect(column).to_have_attribute("aria-sort", "descending")
    column.get_by_role("button").click()
    expect(grid_trigger(page, "표 정렬 기준", "기본 순서")).to_be_visible()
    choose_grid_option(page, "상태 필터", "불일치")
    expect(grid_trigger(page, "상태 필터", "불일치")).to_be_visible()
    column.get_by_role("button").click()
    expect(grid_trigger(page, "표 정렬 기준", "자산번호 ↑")).to_be_visible()


@pytest.mark.parametrize(("route", "column"), [
    ("#/kernels", "실행 중 커널"), ("#/containers/images", "이미지"), ("#/events", "시각"),
    ("#/business-apps", "제품"), ("#/business-apps/allowlist", "패키지명"), ("#/cves", "CVE"),
])
def test_filtered_grids_share_controls_with_their_headers(site, make_page, route, column):
    page = make_page()
    open_route(page, site.base, route)
    grid = page.locator(".list-dataset").filter(has=page.locator(".grid-filters"))
    choose_grid_option(grid, "표 정렬 기준", f"{column} ↓")
    expect(grid.locator(".data-grid th[aria-sort=descending]")).to_contain_text(column)
    expect(grid.locator(".grid-filters")).to_have_count(1)
    assert page.locator("table:not(.data-grid)").count() == 0


@pytest.mark.parametrize(("route", "heading", "grouped"), [
    ("#/software", "소프트웨어", False),
    ("#/kernels", "호스트별 커널", False),
    ("#/containers", "클러스터", False),
    ("#/containers/images", "이미지", False),
    ("#/containers/list", "호스트별 컨테이너", True),
    ("#/network", "호스트별 IP·MAC", True),
    ("#/network/ports", "호스트별 열린 포트", True),
    ("#/business-apps", "업무용 앱", False),
    ("#/business-apps/allowlist", "중앙 허용 목록", False),
])
def test_inventory_lists_keep_heading_toolbar_and_rows_in_one_grid(site, make_page, route, heading, grouped):
    page = make_page()
    open_route(page, site.base, route, expand_inventory=False)
    grid = page.get_by_role("region", name=heading, exact=True)
    expect(grid.get_by_role("heading", name=heading)).to_be_visible()
    label = "소프트웨어 정렬 기준" if route == "#/software" else "표 정렬 기준"
    expect(grid_trigger(grid.locator(":scope > .grid-filters"), label)).to_be_visible()
    if grouped:
        row = grid.locator(".server-group").first
        row.locator("summary").click()
        expect(row.locator(".data-grid")).to_be_visible()
    else:
        expect(grid.locator(".data-grid")).to_be_visible()
    assert page.problems == []


def test_group_sort_keeps_expanded_host_and_its_loaded_table(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/network", expand_inventory=False)
    groups = page.locator("details.server-group")
    first_id = groups.first.get_attribute("data-host-id")
    first = page.locator(f'details.server-group[data-host-id="{first_id}"]')
    first.locator("summary").click()
    expect(first.locator("table")).to_be_visible()
    choose_grid_option(page.locator(".list-dataset > .grid-filters").first, "표 정렬 기준", "항목 수 ↓")
    counts = [int(value.replace("개", "")) for value in groups.locator(".server-count").evaluate_all(
        "nodes => nodes.map(node => node.lastChild.textContent)"
    )]
    assert len(counts) > 1 and counts == sorted(counts, reverse=True)
    expect(first.locator("table")).to_be_visible()


def test_sortable_headers_sort_stably_and_expose_aria_sort(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/hosts")
    names = lambda: page.locator("tbody tr td:nth-child(2)").all_inner_texts()   # noqa: E731 — 호스트 열
    original = names()
    assert len(original) == 29                                                   # 시드 28 + 큰 호스트
    header = page.locator("thead th", has_text="호스트").first
    header.get_by_role("button").click()
    expect(header).to_have_attribute("aria-sort", "ascending")
    asc = names()
    assert asc == sorted(original, key=lambda s: s.casefold()), asc[:4]             # 이름순(대소문자 무시)
    assert asc != original
    header.get_by_role("button").click()
    expect(header).to_have_attribute("aria-sort", "descending")
    assert names() == list(reversed(asc))
    header.get_by_role("button").click()
    expect(header).not_to_have_attribute("aria-sort", re.compile("."))
    assert names() == original                                                   # 세 번째 클릭은 원래 순서로

    # 안정 정렬: 같은 값(상태)끼리는 오름·내림 어느 쪽에서도 원래 순서를 지킨다(내림차순을 '오름차순 뒤집기'로 만들면 동률이 뒤집힌다)
    status = page.locator("thead th", has_text="상태").first
    for direction in ("ascending", "descending"):
        status.get_by_role("button").click()
        expect(status).to_have_attribute("aria-sort", direction)
        rows = page.locator("tbody tr").evaluate_all("trs => trs.map((tr) => [tr.children[0].textContent.trim(), tr.children[1].textContent.trim()])")
        same = [h for s, h in rows if s == "정상"]
        assert len(same) >= 20 and same == [h for h in original if h in set(same)], (direction, "같은 키의 원래 순서가 바뀌었다")


def test_blank_values_sort_last_in_both_directions_and_count_columns_start_descending(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/hosts")
    domain_col = page.locator("thead th", has_text="도메인").first
    cells = lambda: page.locator("tbody tr td:nth-child(5)").all_inner_texts()   # noqa: E731 — 도메인(상태·호스트·자산번호·구분 다음)
    assert "-" in cells() and "corp.example" in cells()                          # 비어 있는 칸(장비 정보가 없는 호스트)이 실제로 있다
    for direction in ("ascending", "descending"):
        domain_col.get_by_role("button").click()
        expect(domain_col).to_have_attribute("aria-sort", direction)
        values = cells()
        assert values[-1] == "-" and values.count("-") >= 1, (direction, values[-3:])     # 빈 값은 방향과 상관없이 맨 뒤
        first_blank = values.index("-")
        assert set(values[first_blank:]) == {"-"}, (direction, values)
    # 개수 열의 첫 클릭은 내림차순이다.
    open_route(page, site.base, "#/containers/images")
    count_col = page.locator("thead th").filter(has_text=re.compile("^호스트")).first
    count_col.get_by_role("button").click()
    expect(count_col).to_have_attribute("aria-sort", "descending")
    counts = [int(c) for c in page.locator("tbody tr td:nth-child(2)").all_inner_texts()]
    assert counts == sorted(counts, reverse=True) and len(set(counts)) > 1, counts


def test_version_columns_sort_by_number_tokens(site, make_page):
    page = make_page()
    open_route(page, site.base, site.route("big_host") + "?section=software")
    section = page.locator("details#host-software")
    table = section.locator("table.software-table")
    header = table.locator("thead th").filter(has_text="설치 버전")
    key = lambda v: tuple(int(x) for x in v.split("."))   # noqa: E731
    everything = [f"2.{i % 12}.{i % 5}" for i in range(450)]
    # 오름차순: 앞 200행은 2.0.x … 2.5.x 라 사전순과 같아 보이므로, 구분은 내림차순에서 한다
    header.get_by_role("button").click()
    expect(header).to_have_attribute("aria-sort", "ascending")
    asc = table.locator("tbody tr td.software-version").all_inner_texts()
    assert [key(v) for v in asc] == [key(v) for v in sorted(everything, key=key)[:200]]
    header.get_by_role("button").click()
    expect(header).to_have_attribute("aria-sort", "descending")
    desc = table.locator("tbody tr td.software-version").all_inner_texts()
    assert [key(v) for v in desc] == [key(v) for v in sorted(everything, key=key, reverse=True)[:200]]
    assert desc[0].startswith("2.11."), desc[:3]                    # 사전순 내림차순이면 2.9.x 로 시작한다
    # 안정 정렬: 같은 버전은 원래(패키지명) 순서
    names = table.locator("tbody tr td.software-name").all_inner_texts()
    same = [n for n, v in zip(names, desc) if v == desc[0]]
    assert same == sorted(same), same


def test_tables_render_200_rows_then_show_more(site, make_page):
    page = make_page()
    open_route(page, site.base, site.route("big_host") + "?section=software")
    section = page.locator("details#host-software")
    table = section.locator("table.software-table")
    rows = table.locator("tbody tr")
    expect(rows).to_have_count(200)
    more = section.get_by_role("button", name=re.compile("개 더 보기"))
    visible_count = section.get_by_role("status").filter(has_text=re.compile(r"^전체 \d+개 중"))
    expect(more).to_have_text("200개 더 보기")
    expect(visible_count).to_have_text("전체 450개 중 200개 표시")
    more.click()
    expect(rows).to_have_count(400)
    expect(visible_count).to_have_text("전체 450개 중 400개 표시")
    expect(more).to_have_text("50개 더 보기")
    more.click()
    expect(rows).to_have_count(450)
    expect(more).to_be_hidden()
    # 28행 표에는 '더 보기'도 '전체 N개 중' 안내도 없다(hidden 속성이 display:flex 에 눌리지 않아야 한다)
    open_route(page, site.base, "#/hosts")
    expect(page.get_by_role("button", name=re.compile("개 더 보기"))).to_have_count(0)
    expect(page.locator(".table-wrap .more")).to_be_hidden()


def test_long_table_header_really_sticks_while_the_container_scrolls(site, make_page):
    for route in ("#/hosts", site.route("big_host") + "?section=software"):
        page = make_page(height=900)
        open_route(page, site.base, route)
        box = page.locator(".scroll.tall").last
        expect(box, f"{route}: 긴 표(.tall)가 없다").to_be_visible()
        assert box.evaluate("el => el.scrollHeight > el.clientHeight"), f"{route}: 컨테이너 안에서 세로로 스크롤되지 않는다"
        before = box.evaluate("el => el.querySelector('thead th').getBoundingClientRect().top - el.getBoundingClientRect().top")
        scrolled = box.evaluate("el => { el.scrollTop = 400; return el.scrollTop; }")
        assert scrolled > 100, scrolled
        after = box.evaluate("el => el.querySelector('thead th').getBoundingClientRect().top - el.getBoundingClientRect().top")
        assert abs(after - before) <= 2 and 0 <= after <= 3, (route, before, after)         # 스크롤해도 머리글이 컨테이너 위쪽에 붙어 있다
        first_row = box.evaluate("el => el.querySelector('tbody tr').getBoundingClientRect().top - el.getBoundingClientRect().top")
        assert first_row < 0, "본문은 실제로 스크롤됐어야 한다"


@pytest.mark.parametrize("width, inner_scroll", [(390, False), (640, False), (641, True), (1360, True)])
def test_long_table_scrolls_with_the_page_on_phones_and_inside_its_box_on_desktop(site, make_page, width, inner_scroll):
    """휴대폰(≤640px)에서는 표 안쪽 세로 스크롤이 페이지 스크롤과 겹쳐 손가락이 표 안에 갇힌다 — 높이 제한을 풀고 페이지와 함께 스크롤한다
    (대신 이 폭에서는 머리글 고정이 없다). 데스크톱은 머리글 고정을 위해 75vh 로 제한한 채 그대로다(위 시험이 고정을 확인한다). 경계(640/641)도 본다."""
    page = make_page(width=width, height=900)
    open_route(page, site.base, "#/hosts")
    box = page.locator(".scroll.tall")
    expect(box).to_have_count(1)                                          # 28행 > 10행이라 긴 표다
    m = box.evaluate("""el => ({ maxHeight: getComputedStyle(el).maxHeight, inner: el.scrollHeight > el.clientHeight + 1,
                                 vh: window.innerHeight, pageH: document.documentElement.scrollHeight })""")
    if inner_scroll:
        assert m["maxHeight"] == f"{m['vh'] * 0.75:g}px" and m["inner"], m     # 75vh 로 제한 → 표 안에서 세로 스크롤
    else:
        assert m["maxHeight"] == "none" and not m["inner"], m                  # 제한 없음 → 표 안쪽 세로 스크롤 없음
        assert m["pageH"] > m["vh"], m                                         # 대신 페이지가 길어져 페이지 스크롤로 본다


# 칸 하나가 글자 단위로 찌그러져 행이 4~5줄이 되던 결함(호스트 표 — 390px 에서 79~122px, 1360px 에서 65~80px)의 회귀 가드.
# 원인: 자산번호 칸을 통째로 nowrap 으로 둬 '구분 불일치 IP 불일치' 배지까지 한 줄로 묶여 열이 200px 가 되고, auto 레이아웃이 OS 칸을 66px(min-content)로 줄여
# 'Rocky Linux 9.4 (Blue Onyx)' 가 3~5줄로 쌓였다. 태그 칩도 좁은 칸에서 한 줄에 하나씩 쌓였다.
ROW_METRICS_JS = """() => {
  const td = document.querySelector('#app tbody td');
  const cs = getComputedStyle(td);
  const box = document.querySelector('#app .scroll');
  const flagged = [...document.querySelectorAll('#app td.asset')].find((c) => c.querySelectorAll('.badge').length >= 2);
  return {
    lineHeight: parseFloat(cs.lineHeight),
    gutter: parseFloat(cs.paddingTop) + parseFloat(cs.paddingBottom) + parseFloat(cs.borderBottomWidth),     // 행의 세로 여백: 칸 위아래 패딩 + 아래 선
    fits: box.scrollWidth <= box.clientWidth,
    flagged: flagged ? { cell: getComputedStyle(flagged).whiteSpace, link: getComputedStyle(flagged.querySelector('a')).whiteSpace } : null,
    rows: [...document.querySelectorAll('#app tbody tr')].map((tr) => ({ host: tr.children[1].textContent.trim(), height: tr.getBoundingClientRect().height })),
  };
}"""


@pytest.mark.parametrize("width", [390, 1360])
@pytest.mark.parametrize("tags", [None, {"env": "pre-prod", "team": "web-platform"}], ids=["seed", "hyphenated-tags"])
def test_hosts_table_rows_never_need_more_than_two_text_lines(site, make_page, width, tags):
    """모든 행의 높이가 '두 줄'을 넘지 않는다 — 한도는 렌더된 줄 높이·칸 여백에서 계산한다(고정 픽셀 없음).
    시드에는 대장과 수집값이 어긋나 배지가 둘 붙는 자산(P-1099)이 있고, 'hyphenated-tags' 는 그 호스트에 하이픈이 있는 긴 태그 값을 얹은 최악 조합이다."""
    mismatched_host = call(site.base, f"/v1/assets/{site.mismatch_asset}")["host_id"]
    with host_tags(site.base, mismatched_host, tags):
        page = make_page(width=width, height=900)
        open_route(page, site.base, "#/hosts")
        m = page.evaluate(ROW_METRICS_JS)
    rows = m["rows"]
    assert len(rows) >= 28, len(rows)
    # 측정 대상에 원인 조건이 실제로 있었다: 배지가 둘 이상 붙은 자산번호 칸. 칸은 줄바꿈이 되고(normal) 링크만 끊기지 않는다(nowrap)
    assert m["flagged"] == {"cell": "normal", "link": "nowrap"}, m["flagged"]
    assert isinstance(m["lineHeight"], (int, float)) and m["lineHeight"] > 0, m["lineHeight"]    # 'normal' 이면 NaN 이라 아래 비교가 모두 거짓이 되어 빈 단언이 된다
    two_lines = m["gutter"] + 2 * m["lineHeight"]
    limit = two_lines + m["lineHeight"] / 2          # 인라인 배지·칩 상자가 줄을 조금 키우므로 반 줄의 여유. 세 줄(+1줄)은 넘는다
    tall = sorted(((r["host"], r["height"]) for r in rows if r["height"] > limit), key=lambda t: -t[1])
    assert tall == [], f"{width}px: 두 줄({two_lines}px) 한도 {limit}px 를 넘는 행 {len(tall)}개 — 가장 큰 것 {tall[:3]}"
    if width >= 1360:
        # 좌측 탐색으로 줄어든 콘텐츠 폭에서는 상세 열을 표 안에서 스크롤한다.
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert m["fits"] or page.locator(".scroll").first.evaluate("el => getComputedStyle(el).overflowX === 'auto'")


# --------------------------------------------------------------------------- D. 필터 ↔ CSV ↔ URL

def test_csv_buttons_export_exactly_what_the_screen_filters(site, make_page):
    page = make_page(timezone_id="Asia/Seoul")      # '이후' 날짜는 브라우저 로컬 자정 → UTC 시각으로 나간다(아래 변경 이력 단언)

    # 호스트: 상태 + 검색 + 태그(team=infra 도 받는다)
    open_route(page, site.base, "#/hosts")
    choose_grid_option(page, "상태 필터", "수집 오류")
    expect(page.locator("#app h1")).to_have_text("호스트 (2)")                       # 시드의 수집 오류 호스트 2대
    page.get_by_label("호스트 검색").fill("db")
    expect(page.locator("#app h1")).not_to_have_text("호스트 (2)")
    q = csv_query(page)
    assert q == {"status": ["error"], "q": ["db"], "format": ["csv"]}, q
    assert hash_query(page) == {"status": ["error"], "q": ["db"]}                      # 주소에도 같은 조건
    page.get_by_label("태그 필터").fill("team=infra")
    page.get_by_label("태그 필터").press("Tab")
    expect(page.locator("#app h1")).to_be_visible()
    assert hash_query(page)["tag"] == ["team:infra"]
    q = csv_query(page)
    assert q["tag"] == ["team:infra"] and q["status"] == ["error"] and q["q"] == ["db"], q

    # 커널: 실행 중 커널 + 재부팅 + 검색
    open_route(page, site.base, "#/kernels?reboot=1&q=web")
    expect(page.get_by_label("호스트 검색")).to_have_value("web")
    expect(page.get_by_label("재부팅 필요만")).to_be_checked()
    q = csv_query(page)
    assert q == {"reboot_required": ["true"], "q": ["web"], "format": ["csv"]}, q

    # 자산: 상태(불일치) + 구분 + 검색
    open_route(page, site.base, "#/assets?status=mismatch&kind=physical")
    page.get_by_label("자산 검색").fill("P-1")
    q = csv_query(page)
    assert q == {"status": ["mismatch"], "kind": ["physical"], "q": ["P-1"], "format": ["csv"]}, q

    # 컨테이너: 이미지 + 클러스터 + 상태 선택 + 검색
    open_route(page, site.base, f"#/containers/list?image=nginx:1.25&cluster={CLUSTER_A}&active=1")
    page.get_by_label("컨테이너 검색").fill("web")
    q = csv_query(page)
    assert q == {"image": ["nginx:1.25"], "cluster": [CLUSTER_A], "active": ["1"], "q": ["web"], "format": ["csv"]}, q

    # IP: 충돌만 + 검색 — 주소(URL)에 남고 새로 고쳐도 유지된다
    open_route(page, site.base, "#/network")
    page.get_by_label("IP·MAC 검색").fill("10.20")
    page.get_by_label("충돌만").check()
    expect(page.get_by_text("IP 충돌", exact=False).first).to_be_visible()
    q = csv_query(page)
    assert q == {"q": ["10.20"], "conflicts": ["true"], "format": ["csv"]}, q
    assert hash_query(page) == {"q": ["10.20"], "conflicts": ["1"]}
    page.reload()
    settle(page)
    expect(page.get_by_label("충돌만")).to_be_checked()
    expect(page.get_by_label("IP·MAC 검색")).to_have_value("10.20")
    expand_groups(page)
    rows = page.locator("tbody tr")
    assert rows.count() >= 2
    assert all("충돌" in t for t in rows.locator("td:last-child").all_inner_texts())    # 충돌 행만 남았다

    # 포트: 프로토콜 + 주의 포트만 + 검색
    open_route(page, site.base, "#/network/ports?proto=tcp&notable=1")
    page.get_by_label("포트·서비스 검색").fill("22")
    q = csv_query(page)
    assert q["proto"] == ["tcp"] and q["notable"] == ["true"] and q["q"] == ["22"] and q["format"] == ["csv"], q

    # 변경 이력: 전체 내보내기는 화면 페이지 크기를 보내지 않고 필터만 보낸다. 서울 자정은 UTC 로 정규화한다.
    open_route(page, site.base, "#/events?type=kernel_changed&since=2020-01-01&limit=500")
    q = csv_query(page)
    assert q == {"type": ["kernel_changed"], "since": ["2019-12-31T15:00:00Z"], "format": ["csv"]}, q
    assert page.problems == []


def test_hosts_has_a_csv_button_and_it_downloads_the_filtered_rows(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/hosts?status=error")
    expect(page.locator("tbody tr")).to_have_count(2)                                  # 화면: 수집 오류 호스트 2대
    with page.expect_download() as dl:
        page.get_by_role("button", name="CSV 내보내기").click()
    text = Path(dl.value.path()).read_text(encoding="utf-8-sig")
    lines = text.strip().splitlines()
    assert lines[0] == "hostname,host_id,asset_no,kind,domain,ips,os_name,running,kernel_compliant,reboot_required,status,last_seen,tags"
    assert len(lines) == 3 and all(line.split(",")[10] == "error" for line in lines[1:]), lines     # 화면과 같은 2대
    assert dl.value.suggested_filename == "hosts.csv"


# --------------------------------------------------------------------------- E. 드릴다운

@pytest.mark.parametrize("width", [1440, 390, 320])
def test_software_host_summary_keeps_both_owners_inside_each_row(site, make_page, width):
    page = make_page(width=width, scheme="dark")
    open_route(page, site.base, "#/software/openssl?version=3.0.2", expand_inventory=False)
    summaries = page.locator(".server-group > summary.with-owners")
    assert summaries.count() >= 2
    for summary in summaries.all():
        expect(summary.locator(".asset-owner-line")).to_have_count(2)
        assert summary.evaluate("""row => {
            const rect = row.getBoundingClientRect();
            return [...row.querySelectorAll('.asset-owner-line, .row-preview, .server-name')].every(cell => {
                const box = cell.getBoundingClientRect();
                return box.height > 0 && box.top >= rect.top && box.bottom <= rect.bottom;
            });
        }""")
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    summaries.first.click()
    expect(page.locator(".server-group[open] table")).to_be_visible()
    assert page.problems == []


def test_software_version_detail_keeps_exact_and_below_filters_in_csv(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/software/openssl")
    version_row = page.get_by_role("row").filter(has=page.get_by_role("link", name="3.0.2", exact=True))
    exact_count = int(version_row.get_by_role("cell").last.inner_text())
    assert exact_count > 0
    version_row.get_by_role("link", name="3.0.2", exact=True).click()
    expect(page.get_by_role("heading", name=re.compile(r"^버전 3\.0\.2 설치 호스트"))).to_be_visible()
    expand_groups(page)
    assert hash_query(page)["version"] == ["3.0.2"]
    expect(page.locator(".server-group-body tbody tr")).to_have_count(exact_count)
    assert set(page.locator(".server-group-body tbody td:nth-child(4)").all_inner_texts()) == {"3.0.2"}
    query = csv_query(page)
    assert query["version"] == ["3.0.2"] and query["format"] == ["csv"]

    page.get_by_role("link", name="← 이전 화면", exact=True).click()
    below = page.get_by_role("textbox", name="이 버전 미만 호스트 보기")
    below.fill("3.0.11")
    below.press("Enter")
    expect(page.get_by_role("heading", name=re.compile(r"^3\.0\.11 미만 설치 호스트"))).to_be_visible()
    expand_groups(page)
    assert set(page.locator(".server-group-body tbody td:nth-child(4)").all_inner_texts()) == {"3.0.2"}
    assert csv_query(page)["below"] == ["3.0.11"]

    page.get_by_role("link", name="← 이전 화면", exact=True).click()
    below.fill("0.1")
    below.press("Enter")
    expect(page.get_by_text("조건에 맞는 서버 데이터가 없습니다.")).to_be_visible()
    assert hash_query(page)["below"] == ["0.1"]
    assert page.problems == []


def test_image_tag_links_and_cluster_scope_carry_through(site, make_page):
    page = make_page()
    # 이미지 목록의 태그 배지 → 그 이미지:태그의 컨테이너 목록
    open_route(page, site.base, "#/containers/images")
    tag = page.get_by_role("link", name=re.compile("^1\\.25 ×")).first
    expect(tag).to_have_attribute("href", re.compile(r"#/containers/list\?image=nginx%3A1\.25&active=1"))
    tag.click()
    settle(page)
    expand_groups(page)
    expect(page.locator(".chip", has_text="이미지: nginx:1.25")).to_be_visible()
    images = page.locator(".server-group-body table").evaluate_all("tables => tables.flatMap(table => { const i = [...table.querySelectorAll('thead th')].findIndex(th => th.textContent.includes('이미지')); return [...table.querySelectorAll('tbody tr')].map(row => i < 0 ? '' : row.children[i]?.textContent.trim() || ''); })")
    assert images and all("nginx:1.25" in i for i in images), {"images": images,
        "headers": page.locator("thead th").all_inner_texts(), "first_row": page.locator("tbody tr").first.locator("td").all_inner_texts()}
    page.locator(".chip", has_text="이미지:").get_by_role("button").click()
    assert hash_query(page) == {"active": ["1"]}

    # 클러스터 상세 → 이미지 링크가 클러스터를 싣고, 이미지 상세는 범위를 보여 주고 해제할 수 있다
    open_route(page, site.base, site.route("cluster"))
    repo_link = page.get_by_role("link", name="nginx", exact=True).first
    expect(repo_link).to_have_attribute("href", re.compile(f"#/containers/images/nginx\\?cluster={CLUSTER_A}"))
    tag_in_cluster = page.get_by_role("link", name=re.compile("^1\\.2[56] ×")).first
    expect(tag_in_cluster).to_have_attribute("href", re.compile(f"cluster={CLUSTER_A}"))
    repo_link.click()
    settle(page)
    expand_groups(page)
    chip = page.locator(".chip", has_text="클러스터: a1a1a1a1")
    expect(chip).to_be_visible()
    scoped = page.locator("tbody tr").count()
    scoped_hosts = set(page.locator("tbody tr td:nth-child(1)").all_inner_texts())
    # 태그 막대(진짜 버튼) → 컨테이너 목록(이미지:태그 + 클러스터)
    page.locator(".bars button.bar").first.click()
    expect(page.locator(".chip", has_text="클러스터: a1a1a1a1")).to_be_visible()
    assert hash_query(page)["cluster"] == [CLUSTER_A] and hash_query(page)["image"][0].startswith("nginx:")
    page.go_back()
    expect(chip).to_be_visible()
    chip.get_by_role("button", name=re.compile("필터 해제")).click()
    expect(chip).to_have_count(0)
    expand_groups(page)
    expect(page.locator(".chip")).to_have_count(0)
    assert hash_query(page) == {}
    assert page.locator("tbody tr").count() > scoped and len(scoped_hosts) >= 1          # 범위를 해제하면 다른 클러스터·도커 서버도 보인다
    assert page.problems == []


def test_cluster_scope_without_a_match_shows_a_clear_way_out(site, make_page):
    page = make_page()
    open_route(page, site.base, f"#/containers/images/redis?cluster={'b2' * 32}")
    expect(page.get_by_text("이 클러스터에는 이 이미지를 쓰는 컨테이너가 없습니다")).to_be_visible()
    page.locator(".chip").get_by_role("button").click()
    expect(page.locator(".chip")).to_have_count(0)


# --------------------------------------------------------------------------- F. 접근성

NAME_CHECK_JS = """() => {
  const bad = [];
  const nameOf = (el) => {
    const aria = (el.getAttribute('aria-label') || '').trim(); if (aria) return aria;
    const by = el.getAttribute('aria-labelledby');
    if (by) { const t = by.split(/\\s+/).map((id) => (document.getElementById(id) || {}).textContent || '').join(' ').trim(); if (t) return t; }
    if (el.labels && el.labels.length) { const t = [...el.labels].map((l) => l.textContent).join(' ').trim(); if (t) return t; }
    return '';
  };
  let inputs = 0;
  for (const el of document.querySelectorAll('input, select, textarea')) {
    if (el.type === 'hidden') continue;
    inputs += 1;
    if (!nameOf(el)) bad.push(el.outerHTML.slice(0, 140));
  }
  let buttons = 0;
  for (const el of document.querySelectorAll('button, a[href]')) {
    buttons += 1;
    if (!((el.getAttribute('aria-label') || el.textContent || '').trim())) bad.push(el.outerHTML.slice(0, 140));
  }
  const levels = [...document.querySelectorAll('#app h1, #app h2, #app h3, #app h4')].map((h) => Number(h.tagName[1]));
  const skips = levels.filter((l, i) => i > 0 && l > levels[i - 1] + 1);
  return { bad, inputs, buttons, skips };
}"""


def test_every_input_select_textarea_and_button_has_an_accessible_name(site, make_page):
    page = make_page()
    total_inputs = 0
    for route in all_routes(site):
        open_route(page, site.base, route)
        res = page.evaluate(NAME_CHECK_JS)
        total_inputs += res["inputs"]
        assert res["bad"] == [], (route, res["bad"])
        assert res["skips"] == [], (route, "제목 단계를 건너뛴다", res["skips"])
    assert total_inputs > 25
    # 나중에 생기는 컨트롤도 이름이 있어야 한다: 설정의 규칙 행, 자산 폼의 비교표
    open_route(page, site.base, "#/settings")
    before = page.evaluate(NAME_CHECK_JS)["inputs"]
    page.get_by_role("button", name="+ 규칙 추가").click()
    expect(page.locator(".rule")).to_have_count(1)
    res = page.evaluate(NAME_CHECK_JS)
    assert res["bad"] == [] and res["inputs"] == before + 2, (before, res)       # 새 규칙 행의 select·input 두 개도 이름이 있다
    open_route(page, site.base, site.route("host_detail"))
    page.get_by_role("button", name="자산으로 등록").click()
    expect(page.get_by_label("자산번호 *")).to_be_visible()
    assert page.evaluate(NAME_CHECK_JS)["bad"] == []
    # 서버 등록(에이전트 파일 있음)·이벤트 호스트 선택도
    page.goto(f"{site.base_with_agents}/?v={next(_seq)}#/enroll")
    expect(page.locator(".enroll-grid")).to_be_visible()
    res = page.evaluate(NAME_CHECK_JS)
    assert res["bad"] == [] and res["skips"] == [], res
    assert page.problems == []


def test_bars_are_real_buttons_operable_by_keyboard(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/kernels")
    bars = page.locator(".bars .bar")
    count = bars.count()
    assert count >= 2
    kinds = bars.evaluate_all("els => els.map((e) => [e.tagName, e.type, e.tabIndex])")
    assert all(k == ["BUTTON", "button", 0] for k in kinds), kinds
    bars.nth(1).focus()
    expect(bars.nth(1)).to_be_focused()
    page.keyboard.press("Tab")
    expect(bars.nth(2) if count > 2 else page.locator(":focus")).to_be_focused()        # Tab 으로 다음 막대로 이동
    bars.nth(1).focus()
    version = bars.nth(1).locator(".name").inner_text()
    page.keyboard.press("Enter")
    assert hash_query(page) == {"running": [version]}
    expect(grid_trigger(page, "실행 중 커널")).to_contain_text(version)
    expect(page.locator(".bars .bar.active")).to_have_count(1)
    # 덜 중요한 곳: 개요의 커널 분포·이미지 태그 분포도 버튼
    open_route(page, site.base, "#/overview")
    assert page.locator(".bars .bar").evaluate_all("els => els.every((e) => e.tagName === 'BUTTON')")
    assert page.locator("div.bar.clickable, .bar[onclick]").count() == 0


def test_nav_marks_the_current_page_and_each_route_sets_title_and_moves_focus(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/settings")                  # 첫 링크(개요)가 '다른 화면으로의 이동'이 되도록
    expect(page.get_by_role("navigation", name="주 메뉴")).to_be_visible()
    screens = [("개요", "overview", "overview"), ("변경 이력", "events", "overview"), ("AI 리포트", "reports", "overview"),
               ("호스트", "hosts", "hosts"), ("자산", "assets", "hosts"), ("커널", "kernels", "hosts"),
               ("소프트웨어", "software", "software"), ("업무용 앱", "business-apps", "software"),
               ("컨테이너", "containers", "containers"), ("네트워크", "network", "network"),
               ("호스트", "hosts", "hosts"), ("서버 등록", "enroll", "hosts"), ("설정", "settings", "settings")]
    for label, route, parent in screens:
        container = "#nav" if route == parent else "#app" if route == "enroll" else ".section-links"
        page.locator(f'{container} a[href="#/{route}"]').first.click()
        expect(page).to_have_title(f"{label} · swinventory")
        current = page.locator("#nav a[aria-current]")
        expect(current).to_have_count(1)
        expect(current).to_have_attribute("href", f"#/{parent}")
        if route != parent and route != "enroll":
            expect(page.locator(".section-links a[aria-current]")).to_have_attribute("href", f"#/{route}")
        expect(current).to_have_attribute("aria-current", "page")
        expect(page.locator("#app h1").first).to_be_focused()                       # 화면을 옮기면 초점이 제목으로
        assert page.evaluate("() => document.activeElement.getAttribute('tabindex')") == "-1"
    # 상세 화면은 대상 이름을 제목에 싣는다
    open_route(page, site.base, "#/software/openssl")
    expect(page).to_have_title("openssl · 소프트웨어 · swinventory")
    open_route(page, site.base, site.route("host_detail"))
    assert re.fullmatch(r".+ · 호스트 · swinventory", page.title()), page.title()
    assert page.problems == []


def test_changing_a_filter_keeps_focus_on_its_trigger(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/hosts")
    total = len(call(site.base, "/v1/hosts"))
    for label, count in (("수집 오류", 2), ("모든 상태", total), ("수집 오류", 2)):
        choose_grid_option(page, "상태 필터", label)
        expect(page.locator("#app h1")).to_have_text(f"호스트 ({count})")
        expect(grid_trigger(page, "상태 필터", label)).to_be_focused()
        expect(page.locator("#app h1")).not_to_be_focused()
    assert page.problems == []


def test_rapid_successive_filter_changes_still_end_with_focus_on_the_select(site, make_page):
    """키를 누르고 있으면 change 가 연달아 나서 앞의 그리기가 끝나기 전에 다음 그리기가 시작된다(그 사이에 select 는 이미 DOM 에서 빠져 초점이 body 에 있다).
    그래도 마지막에 새 select 에 초점이 있어야 한다."""
    page = make_page()
    open_route(page, site.base, "#/hosts")
    ok_count = len(call(site.base, "/v1/hosts?status=ok"))
    grid_trigger(page, "상태 필터").focus()
    page.evaluate("() => { location.hash = '#/hosts?status=error'; location.hash = '#/hosts?status=ok'; }")     # hashchange 두 번이 이어서 도착한다
    expect(page.locator("#app h1")).to_have_text(f"호스트 ({ok_count})")
    expect(grid_trigger(page, "상태 필터", "정상")).to_be_visible()
    expect(grid_trigger(page, "상태 필터")).to_be_focused()


def press_and_wait_for_rerender(page, control, key: str) -> None:
    """키를 누르고, 그 컨트롤이 다시 그려질 때까지(옛 요소가 DOM 에서 빠질 때까지) 기다린다. 눌린 직후의 옛 요소는 '체크됨·초점 있음'이라
    기다리지 않으면 다시 그리기 전에 단언이 먼저 통과하고, 다음 키가 사라지는 중인 화면(초점이 body)에 들어가 간헐적으로 실패한다."""
    control.evaluate("el => { el.dataset.beforeRender = '1'; }")
    page.keyboard.press(key)
    expect(page.locator("[data-before-render]")).to_have_count(0)


def test_keyboard_only_filters_keep_focus_on_the_text_input_and_the_checkbox(site, make_page):
    """키보드만으로 하는 필터(텍스트 + Enter, 체크박스 + Space)도 다시 그린 뒤 같은 컨트롤에서 계속 조작할 수 있다."""
    page = make_page()
    open_route(page, site.base, "#/hosts")
    tag = page.get_by_label("태그 필터")
    tag.focus()
    page.keyboard.type("team=infra")
    page.keyboard.press("Enter")                                                   # change → 주소(query) 갱신 → 다시 그리기
    expect(page).to_have_url(re.compile(r"tag=team%3Ainfra"))
    expect(page.get_by_label("태그 필터")).to_have_value("team:infra")
    expect(page.get_by_label("태그 필터")).to_be_focused()

    open_route(page, site.base, "#/kernels")
    page.get_by_label("재부팅 필요만").focus()
    press_and_wait_for_rerender(page, page.get_by_label("재부팅 필요만"), "Space")
    expect(page).to_have_url(re.compile(r"reboot=1"))
    expect(page.get_by_label("재부팅 필요만")).to_be_checked()
    expect(page.get_by_label("재부팅 필요만")).to_be_focused()                       # 새로 그려진 체크박스에 초점이 있다
    press_and_wait_for_rerender(page, page.get_by_label("재부팅 필요만"), "Space")      # 그 체크박스를 이어서 조작한다
    expect(page.get_by_label("재부팅 필요만")).not_to_be_checked()
    expect(page.get_by_label("재부팅 필요만")).to_be_focused()
    assert hash_query(page) == {}
    assert page.problems == []


def test_removing_a_filter_chip_sends_focus_to_the_heading_instead_of_losing_it(site, make_page):
    """눌렀던 컨트롤이 다시 그린 화면에 없으면(칩이 사라짐) 초점은 문서 처음(body)으로 떨어지지 않고 제목으로 간다."""
    page = make_page()
    open_route(page, site.base, "#/containers/list?image=nginx:1.25&active=1")
    expect(page.locator(".chip", has_text="이미지:")).to_be_visible()
    page.locator(".chip", has_text="이미지:").get_by_role("button").focus()
    page.keyboard.press("Enter")
    expect(page.locator(".chip")).to_have_count(0)
    expect(page.locator("#app h1").first).to_be_focused()


def test_only_a_screen_change_moves_focus_to_the_heading(site, make_page):
    """h1 로 초점을 보내는 것은 화면(경로)이 바뀔 때만이다. 같은 화면의 주소 query 만 바뀌면(메뉴의 '호스트'를 다시 누름) 누른 메뉴 링크에 초점이 남는다."""
    page = make_page()
    open_route(page, site.base, "#/hosts")
    choose_grid_option(page, "상태 필터", "수집 오류")
    expect(page.locator("#app h1")).to_have_text("호스트 (2)")
    expect(grid_trigger(page, "상태 필터")).to_be_focused()
    nav = page.get_by_role("navigation", name="주 메뉴")
    hosts_link = nav.get_by_role("link", name="호스트·자산", exact=True)
    hosts_link.focus()
    page.keyboard.press("Enter")
    expect(page).to_have_url(re.compile(r"#/hosts$"))
    expect(page.locator("#app h1")).to_have_text(re.compile(r"호스트 \(\d{2,}\)"))      # 필터가 풀려 다시 그려졌다
    expect(hosts_link).to_be_focused()                                             # 같은 화면 — 제목으로도, 방금 만지던 select 로도 가져가지 않는다
    page.get_by_role("navigation", name="호스트·자산 하위 메뉴").get_by_role("link", name="커널", exact=True).focus()
    page.keyboard.press("Enter")                                                   # 다른 화면 — 제목으로
    expect(page.locator("#app h1").first).to_have_text("커널 버전")
    expect(page.locator("#app h1").first).to_be_focused()
    # 같은 경로 모양이라도 대상이 다른 상세 화면(호스트 A → 호스트 B)은 다른 화면이다
    open_route(page, site.base, site.route("host_detail"))
    page.evaluate("(id) => { location.hash = `#/hosts/${id}`; }", site.route("big_host").rsplit("/", 1)[1])
    expect(page.locator("#app h1").first).to_contain_text("big01.corp.example")
    expect(page.locator("#app h1").first).to_be_focused()
    assert page.problems == []


def test_returning_from_an_error_screen_to_the_previous_screen_still_counts_as_a_new_screen(site, make_page):
    """오류 화면은 어느 화면도 아니다. 호스트 → (변경 이력 불러오기 실패) → 호스트로 돌아오면 같은 경로라고 건너뛰지 않고 제목으로 초점이 가야 한다."""
    page = make_page()
    open_route(page, site.base, "#/hosts")
    page.route("**/v1/events*", lambda r: r.abort())
    nav = page.get_by_role("navigation", name="주 메뉴")
    page.keyboard.press("Control+k")
    page.locator("#picker-query").fill("변경 이력")
    page.keyboard.press("Enter")
    expect(page.get_by_role("alert")).to_contain_text("불러오지 못했습니다")
    page.unroute("**/v1/events*")
    nav.get_by_role("link", name="호스트·자산", exact=True).click()
    expect(page.locator("#app h1").first).to_have_text(re.compile(r"호스트 \("))
    expect(page.locator("#app h1").first).to_be_focused()


def test_after_logging_in_again_the_heading_gets_focus_even_for_the_screen_left_before_logout(site, make_page):
    """로그아웃 전에 보던 화면과 같은 화면으로 다시 로그인해도 '새 화면'이다 — 제목으로 초점이 가야 하고 로그인 단추 자리에서 사라지면 안 된다."""
    page = make_page()
    open_route(page, site.base, "#/hosts")
    page.get_by_role("button", name="로그아웃").click()
    page.locator("details.token-login > summary").click()
    page.get_by_label("토큰").fill(ADM)
    page.get_by_role("button", name="토큰으로 접속").click()
    expect(page.locator("#app h1").first).to_have_text(re.compile(r"호스트 \("))
    expect(page.locator("#app h1").first).to_be_focused()


def test_result_messages_are_live_regions(site, make_page):
    page = make_page()
    open_route(page, site.base, site.route("host_detail"))
    tags = page.get_by_label("태그 (key=value, 한 줄에 하나)")
    original = tags.input_value()
    save = page.locator(".panel", has=tags).get_by_role("button", name="저장")
    tags.fill("형식이틀림")
    save.click()
    expect(page.get_by_role("alert").filter(has_text="형식 오류")).to_be_visible()      # 오류는 role=alert
    tags.fill(original)
    save.click()
    expect(page.get_by_role("status").filter(has_text="저장했습니다.")).to_be_visible()  # 성공은 role=status
    open_route(page, site.base, "#/settings")
    page.get_by_role("button", name="저장", exact=True).first.click()
    expect(page.get_by_role("status").filter(has_text="저장했습니다")).to_be_visible()
    assert page.problems == []


def test_enroll_copy_feedback_is_announced_and_polling_errors_surface_after_three_failures(site, make_page):
    page = make_page()
    page.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=site.base_with_agents)
    state = {"hosts_calls": 0}

    def hosts(route):                       # 처음 두 번(화면을 연 시점의 목록·첫 폴링)은 통과시키고 이후 폴링은 실패시킨다
        state["hosts_calls"] += 1
        if state["hosts_calls"] <= 2:
            route.continue_()
        else:
            route.fulfill(status=500, json={"detail": "boom"})

    def tick(calls: int) -> None:
        """폴링 주기(5초) 하나를 흘리고 그 요청이 처리될 때까지 기다린다."""
        page.clock.run_for(5_000)
        deadline = time.time() + 5
        while state["hosts_calls"] < calls:
            assert time.time() < deadline, state
            page.wait_for_timeout(20)
        page.wait_for_timeout(100)          # 응답을 받아 화면에 반영할 시간

    page.route("**/v1/hosts", hosts)
    page.clock.install()
    page.goto(f"{site.base_with_agents}/?v={next(_seq)}#/enroll")
    expect(page.locator(".enroll-grid")).to_be_visible()
    expect(page.get_by_role("textbox", name="서버 주소")).to_have_value("https://inventory.example.test")
    expect(page.get_by_text("등록 대기 중")).to_be_visible()
    assert state["hosts_calls"] == 2        # 화면을 열 때 + 첫 폴링
    page.clock.pause_at((page.evaluate("() => Date.now()") + 500) / 1000)     # 이후엔 run_for 로만 시간이 흐른다(파이썬 API 의 숫자 시각은 초 단위)
    # 복사 결과는 role=status 영역에 적힌다
    page.get_by_role("button", name="복사").first.click()
    expect(page.get_by_role("status").filter(has_text=re.compile("복사"))).to_be_visible()
    # 폴링 실패: 2회까지는 조용하고 3회 연속이면 알린다. 대기 중 제목은 오류 중에도 남는다
    tick(3)
    tick(4)
    expect(page.get_by_role("alert").filter(has_text="연속 실패")).to_have_count(0)
    expect(page.get_by_text("등록 대기 중")).to_be_visible()
    tick(5)
    expect(page.get_by_role("alert").filter(has_text="3회 연속 실패")).to_be_visible()
    expect(page.get_by_text("등록 대기 중")).to_be_visible()


def test_enroll_without_agent_files_hides_the_waiting_panel_and_says_why(site, make_page):
    page = make_page()
    polls = []
    page.on("request", lambda r: polls.append(r.url) if r.url.endswith("/v1/hosts") else None)
    page.clock.install()
    open_route(page, site.base, "#/enroll")
    expect(page.get_by_role("alert").filter(has_text="배포용 에이전트 파일이 하나도 없어")).to_be_visible()
    expect(page.get_by_text("등록 대기 중")).to_have_count(0)
    expect(page.locator(".enroll-grid")).to_have_count(0)
    page.clock.run_for(16_000)                          # 폴링 주기(5초) 세 번을 흘려도
    page.wait_for_timeout(100)
    assert len(polls) == 1, polls                       # 화면을 열 때 한 번뿐 — 폴링이 시작되지 않았다
    levels = page.evaluate("() => [...document.querySelectorAll('#app h1, #app h2, #app h3')].map((h) => h.tagName)")
    assert "H3" not in levels


def test_enroll_card_headings_are_h2_not_h3(site, make_page):
    page = make_page()
    page.goto(f"{site.base_with_agents}/?v={next(_seq)}#/enroll")
    expect(page.locator(".enroll-grid")).to_be_visible()
    assert page.locator(".enroll-grid h3").count() == 0
    assert page.locator(".enroll-grid h2").count() == 2


# --------------------------------------------------------------------------- G. 대비(WCAG AA)

CONTRAST_JS = """() => {
  const parse = (c) => { const m = c.match(/rgba?\\(([^)]+)\\)/); if (!m) return null; const p = m[1].split(/[ ,\\/]+/).filter(Boolean).map(Number);
    return { r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1 }; };
  const lin = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
  const lum = (c) => 0.2126 * lin(c.r) + 0.7152 * lin(c.g) + 0.0722 * lin(c.b);
  const over = (f, b) => ({ r: f.r * f.a + b.r * (1 - f.a), g: f.g * f.a + b.g * (1 - f.a), b: f.b * f.a + b.b * (1 - f.a), a: 1 });
  const bgOf = (el) => { const stack = [];
    for (let n = el; n; n = n.parentElement) { const c = parse(getComputedStyle(n).backgroundColor); if (c && c.a > 0) { stack.push(c); if (c.a === 1) break; } }
    let base = { r: 255, g: 255, b: 255, a: 1 }; for (const c of stack.reverse()) base = over(c, base); return base; };
  const ratio = (f, b) => { const x = lum(over(f, b)), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
  const seen = { 'badge.ok': 0, 'badge.warn': 0, 'badge.err': 0, badge: 0, notice: 0, th: 0, primary: 0, link: 0, muted: 0, placeholder: 0, error: 0 };
  const bad = [];
  const kindOf = (el) => el.matches('.badge.ok') ? 'badge.ok' : el.matches('.badge.warn') ? 'badge.warn' : el.matches('.badge.err') ? 'badge.err'
    : el.matches('.badge') ? 'badge' : el.closest('.notice') ? 'notice' : el.closest('th') ? 'th' : el.matches('button.primary') ? 'primary'
    : el.closest('.error') ? 'error' : el.matches('a') ? 'link' : el.matches('.muted, .hint') ? 'muted' : null;
  for (const el of document.querySelectorAll('body *')) {
    if (['SCRIPT', 'STYLE', 'OPTION', 'OPTGROUP'].includes(el.tagName)) continue;
    if (el.closest(':disabled') || el.closest('[hidden]')) continue;       // 비활성 컨트롤은 대비 요구에서 제외(WCAG 1.4.3)
    const cs = getComputedStyle(el);
    if (cs.visibility === 'hidden' || cs.display === 'none') continue;
    const direct = [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
    if (!direct) continue;
    const fg = parse(cs.color); if (!fg) continue;
    const bg = bgOf(el); const r = ratio(fg, bg);
    const kind = kindOf(el); if (kind) seen[kind] += 1;
    if (r < 4.5) bad.push({ text: el.textContent.trim().slice(0, 30), cls: el.className, ratio: Math.round(r * 100) / 100, fg: cs.color, bg: `rgb(${bg.r|0},${bg.g|0},${bg.b|0})` });
  }
  for (const el of document.querySelectorAll('input[placeholder], textarea[placeholder]')) {
    if (el.disabled) continue;
    const fg = parse(getComputedStyle(el, '::placeholder').color); if (!fg) continue;
    const r = ratio(fg, bgOf(el)); seen.placeholder += 1;
    if (r < 4.5) bad.push({ text: 'placeholder:' + el.placeholder, ratio: Math.round(r * 100) / 100 });
  }
  return { bad, seen };
}"""


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_wcag_aa_contrast_on_every_text_in_both_color_schemes(site, make_page, scheme):
    page = make_page(scheme=scheme, token=ADM)
    totals: dict[str, int] = {}
    for route in all_routes(site) + ["#/assets?status=mismatch", "#/kernels?compliant=false"]:
        open_route(page, site.base, route)
        res = page.evaluate(CONTRAST_JS)
        assert res["bad"] == [], (scheme, route, res["bad"])
        for k, v in res["seen"].items():
            totals[k] = totals.get(k, 0) + v
    # 로그인 화면(주 버튼)도
    page2 = make_page(scheme=scheme, token=None)
    page2.goto(site.base + "/")
    expect(page2.get_by_role("button", name="로그인")).to_be_visible()
    res = page2.evaluate(CONTRAST_JS)
    assert res["bad"] == [], (scheme, "login", res["bad"])
    totals["primary"] = totals.get("primary", 0) + res["seen"]["primary"]
    # 측정 대상이 실제로 있었어야 한다(빈 목록에 대한 all() 은 항상 참)
    for kind in ("badge.ok", "badge.warn", "badge.err", "badge", "notice", "th", "primary", "link", "muted", "placeholder"):
        assert totals.get(kind, 0) > 0, (scheme, kind, totals)
    assert page.problems == []


def test_dark_primary_button_uses_a_dark_foreground_on_the_light_accent(site, make_page):
    page = make_page(scheme="dark")
    open_route(page, site.base, "#/assets")
    btn = page.get_by_role("button", name="자산 추가")
    fg = btn.evaluate("el => getComputedStyle(el).color")
    bg = btn.evaluate("el => getComputedStyle(el).backgroundColor")
    assert fg != "rgb(255, 255, 255)", (fg, bg)                    # 흰 글자(2.47:1)로 돌아가면 실패


# --------------------------------------------------------------------------- H. 자산 불일치 해소

def test_mismatch_filter_and_banner_link(site, make_page):
    total = len(call(site.base, "/v1/assets"))
    mismatched = len(call(site.base, "/v1/assets?status=mismatch"))
    assert 0 < mismatched < total
    page = make_page()
    open_route(page, site.base, "#/assets")
    expect(page.locator("tbody tr")).to_have_count(total)
    page.get_by_role("link", name="현재 조건의 불일치 보기").click()
    expect(grid_trigger(page, "상태 필터", "불일치")).to_be_visible()
    rows = page.locator("tbody tr")
    expect(rows).to_have_count(mismatched)
    assert all("불일치" in t for t in rows.locator("td:nth-child(9)").all_inner_texts()), "불일치 필터인데 일치하는 행이 섞였다"
    choose_grid_option(page, "상태 필터", "전체")
    expect(page.locator("tbody tr")).to_have_count(total)
    choose_grid_option(page, "상태 필터", "불일치")
    expect(page.locator("tbody tr")).to_have_count(mismatched)


def test_asset_form_compares_ledger_and_collected_values_and_applies_without_saving(site, make_page):
    page = make_page()
    open_route(page, site.base, site.route("asset_edit"))               # P-1099: 대장=물리·IP 10.99.99.99, 수집=VM
    table = page.locator(".cmp-table")
    expect(table).to_be_visible()
    assert table.locator("thead th").all_inner_texts() == ["항목", "대장 값", "수집 값", "판정", "작업"]
    assert table.locator("tbody tr th").all_inner_texts() == ["구분", "시리얼", "호스트명", "도메인", "IP"]
    kind_row = table.locator("tbody tr", has=page.locator("th", has_text="구분"))
    expect(kind_row.locator("td").nth(0)).to_contain_text("물리")
    expect(kind_row.locator("td").nth(1)).to_contain_text("VM")
    expect(kind_row.locator("td").nth(2)).to_contain_text("다름")
    kind_row.get_by_role("button", name=re.compile("수집값 적용")).click()
    expect(page.get_by_role("combobox", name="구분 *", exact=True)).to_contain_text("VM")
    expect(kind_row.locator("td").nth(2)).to_contain_text("일치")
    expect(kind_row.locator("td").nth(0)).to_contain_text("(저장 전)")                  # 저장 전이라는 표시
    ip_row = table.locator("tbody tr", has=page.locator("th", has_text="IP"))
    ip_row.get_by_role("button", name=re.compile("수집값 적용")).first.click()
    expect(page.get_by_label("관리 IP")).not_to_have_value("10.99.99.99")
    expect(ip_row.locator("td").nth(2)).to_contain_text("일치")
    # 저장하지 않았으므로 서버 값은 그대로다
    saved = call(site.base, f"/v1/assets/{site.mismatch_asset}")
    assert saved["asset"]["kind"] == "physical" and saved["asset"]["ip"] == "10.99.99.99"
    assert page.problems == []


@pytest.mark.parametrize("width", [1440, 390])
def test_asset_form_uses_shared_selects_with_keyboard_and_search(site, make_page, width):
    page = make_page(width=width, scheme="dark")
    open_route(page, site.base, "#/assets/new")
    kind = page.get_by_role("combobox", name="구분 *", exact=True)
    parent = page.get_by_role("combobox", name="상위 호스트", exact=True)
    host = page.get_by_role("combobox", name="수집 호스트 지정", exact=True)
    expect(parent).to_be_disabled()
    kind.press("Enter")
    expect(page.get_by_role("option", name="선택하세요")).to_be_disabled()
    kind.press("ArrowDown")
    kind.press("Enter")
    expect(kind).to_contain_text("VM")
    expect(parent).to_be_enabled()
    parent.click()
    search = page.get_by_role("combobox", name="상위 호스트 검색")
    search.fill("P-1000")
    search.press("Enter")
    expect(parent).to_contain_text("P-1000")
    kind.click()
    page.get_by_role("option", name="물리", exact=True).click()
    expect(parent).to_be_disabled()
    expect(parent).to_contain_text("없음")
    host.click()
    search = page.get_by_role("combobox", name="수집 호스트 지정 검색")
    search.fill("no-matching-inventory-host")
    search.press("Enter")
    expect(page.get_by_text("검색 결과가 없습니다.", exact=True)).to_be_visible()
    expect(page.get_by_text("자산번호를 입력하세요.")).to_have_count(0)
    search.press("Escape")
    expect(host).to_be_focused()
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    assert page.problems == []


def test_register_from_host_requires_an_explicit_kind_validates_inline_and_returns_to_the_host(site, make_page):
    page = make_page()
    host = site.unknown_kind_host
    created = []
    page.on("request", lambda r: created.append(r.url) if r.method == "POST" and r.url.endswith("/v1/assets") else None)
    open_route(page, site.base, f"#/hosts/{host}")
    page.get_by_role("button", name="자산으로 등록").click()
    expect(page.get_by_label("자산번호 *")).to_be_visible()
    expect(page.get_by_label("자산번호 *")).to_have_attribute("required", "")          # 필수 입력(보조기기에도 알린다)
    expect(page.get_by_label("자산번호 *")).to_have_attribute("aria-required", "true")
    assert hash_query(page)["return"] == [f"#/hosts/{host}"]                          # 돌아갈 곳이 주소에 실린다
    kind = page.get_by_role("combobox", name="구분 *", exact=True)
    expect(kind).to_contain_text("선택하세요")
    expect(kind).to_have_attribute("aria-required", "true")
    expect(page.get_by_text("수집된 구분을 알 수 없어")).to_be_visible()
    expect(page.get_by_label("호스트명")).not_to_have_value("")                       # 나머지는 수집값으로 채운다
    # 비어 있는 채로 저장 → 요청 없이 그 자리에서 오류
    page.get_by_role("button", name="저장", exact=True).click()
    expect(page.get_by_text("자산번호를 입력하세요.")).to_be_visible()
    expect(page.get_by_text("구분(물리/VM)을 선택하세요.")).to_be_visible()
    expect(page.get_by_label("자산번호 *")).to_be_focused()
    expect(page.get_by_label("자산번호 *")).to_have_attribute("aria-invalid", "true")
    assert created == []
    # 채우면 오류가 사라지고, 더블 클릭해도 한 번만 만든다
    page.get_by_label("자산번호 *").fill("UX-TEST-0001")
    expect(page.get_by_text("자산번호를 입력하세요.")).to_be_hidden()
    page.get_by_role("button", name="저장", exact=True).click()
    expect(kind).to_be_focused()
    expect(kind).to_have_attribute("aria-invalid", "true")
    kind.click()
    page.get_by_role("option", name="물리", exact=True).click()
    try:
        page.get_by_role("button", name="저장", exact=True).dblclick()
        expect(page).to_have_url(re.compile(re.escape(f"#/hosts/{host}") + "$"))       # 저장 뒤 온 곳(호스트 상세)으로
        expect(page.locator("#app h1").first).to_be_visible()
        expect(page.get_by_role("status").filter(has_text="자산 정보를 저장했습니다.")).to_be_visible()
        assert len(created) == 1, created
        expect(page.locator(".panel", has_text="자산번호")).to_contain_text("UX-TEST-0001")
    finally:
        for row in call(site.base, "/v1/assets"):
            if row["asset"] and row["asset"]["asset_no"] == "UX-TEST-0001":
                call(site.base, f"/v1/assets/{row['asset']['id']}", method="DELETE")
    assert page.problems == []


def test_asset_owner_fields_flow_through_host_list_detail_search_and_delete(site, make_page, tmp_path):
    page = make_page(width=1440, height=1000)
    host = site.unknown_kind_host
    asset_no = "UX-OWNERS-0001"
    primary = "Owner-" + "A" * 122  # 128자 경계값: 목록 열이 이 값 때문에 커지지 않아야 한다
    secondary = "부 담당자 / 식별정보 02"
    asset_id = None
    open_route(page, site.base, f"#/hosts/{host}")
    page.get_by_role("button", name="자산으로 등록").click()
    expect(page.get_by_label("담당자(정)")).to_be_visible()
    expect(page.get_by_label("담당자(정)")).to_have_attribute("maxlength", "128")
    expect(page.get_by_label("담당자(부)")).to_have_attribute("maxlength", "128")
    page.get_by_label("자산번호 *").fill(asset_no)
    page.get_by_role("combobox", name="구분 *", exact=True).click()
    page.get_by_role("option", name="물리", exact=True).click()
    page.get_by_label("담당자(정)").fill(primary)
    page.get_by_label("담당자(부)").fill(secondary)
    try:
        page.get_by_role("button", name="저장", exact=True).click()
        expect(page).to_have_url(re.compile(re.escape(f"#/hosts/{host}") + "$"))
        host_panel = page.locator(".panel").filter(has=page.get_by_text("자산번호", exact=True)).first
        expect(host_panel).to_contain_text(primary)
        expect(host_panel).to_contain_text(secondary)
        host_asset = call(site.base, f"/v1/hosts/{host}")["asset"]
        assert host_asset["primary_owner"] == primary and host_asset["secondary_owner"] == secondary
        asset_id = host_asset["asset_id"]

        open_route(page, site.base, "#/assets")
        search = page.get_by_label("자산 검색")
        expect(search).to_have_attribute("placeholder", re.compile("담당자"))
        search.fill(primary)
        rows = page.locator("tbody tr")
        expect(rows).to_have_count(1)
        owner_cell = rows.locator("td.asset-owners")
        expect(owner_cell.locator(".asset-owner-line")).to_have_count(2)
        assert owner_cell.locator(".asset-owner-label").all_inner_texts() == ["정", "부"]
        expect(owner_cell).to_contain_text(primary)
        expect(owner_cell).to_contain_text(secondary)
        width = owner_cell.evaluate("el => el.getBoundingClientRect().width")
        assert width <= 220, f"128자 담당자 때문에 열이 넓어졌다: {width}px"

        screenshot_dir = Path(os.environ.get("SWINV_UI_SCREENSHOT_DIR", str(tmp_path)))
        screenshot_dir.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(screenshot_dir / "asset-owners-desktop.png"), full_page=True)

        mobile = make_page(width=390, height=844)
        open_route(mobile, site.base, f"#/assets?q={primary}")
        metrics = mobile.evaluate("() => ({ viewport: innerWidth, document: document.documentElement.scrollWidth, cell: document.querySelector('td.asset-owners')?.getBoundingClientRect().width })")
        assert metrics["document"] <= metrics["viewport"], metrics
        assert metrics["cell"] <= 220, metrics
        assert mobile.problems == []

        rows.get_by_role("link", name="보기").click()
        expect(page.get_by_role("heading", name=f"자산 {asset_no}")).to_be_visible()
        overview = page.locator("#app dl.kv").first
        values = overview.locator("dd").all_inner_texts()
        labels = overview.locator("dt").all_inner_texts()
        assert values[labels.index("담당자(정)")] == primary
        assert values[labels.index("담당자(부)")] == secondary
        open_route(page, site.base, f"#/hosts/{host}")
        host_asset_panel = page.locator(".panel").filter(has=page.get_by_text("자산번호", exact=True)).first
        expect(host_asset_panel).to_contain_text(primary)
        expect(host_asset_panel).to_contain_text(secondary)

        open_route(page, site.base, f"#/assets/{asset_id}/edit")
        page.get_by_label("담당자(정)").fill("가상 인물 · 김하늘")
        page.get_by_label("담당자(부)").fill("가상 식별정보 · 운영팀-부-02")
        page.get_by_role("button", name="저장", exact=True).click()
        expect(page.get_by_role("status").filter(has_text="자산 정보를 저장했습니다.")).to_be_visible()
        saved = call(site.base, f"/v1/assets/{asset_id}")["asset"]
        assert saved["primary_owner"] == "가상 인물 · 김하늘"
        assert saved["secondary_owner"] == "가상 식별정보 · 운영팀-부-02"
        open_route(page, site.base, f"#/assets/{asset_id}")
        page.screenshot(path=str(screenshot_dir / "asset-owners-detail-desktop.png"), full_page=True)

        open_route(page, site.base, f"#/assets/{asset_id}/edit")
        page.get_by_label("담당자(정)").fill("")
        page.get_by_label("담당자(부)").fill("")
        page.get_by_role("button", name="저장", exact=True).click()
        expect(page.get_by_role("status").filter(has_text="자산 정보를 저장했습니다.")).to_be_visible()
        blank = call(site.base, f"/v1/assets/{asset_id}")["asset"]
        assert blank["primary_owner"] == blank["secondary_owner"] == ""
        open_route(page, site.base, f"#/assets/{asset_id}")
        overview = page.locator("#app dl.kv").first
        values = overview.locator("dd").all_inner_texts()
        labels = overview.locator("dt").all_inner_texts()
        assert values[labels.index("담당자(정)")] == "미지정"
        assert values[labels.index("담당자(부)")] == "미지정"

        open_route(page, site.base, f"#/assets/{asset_id}/edit")
        dialogs = []
        page.once("dialog", lambda dialog: (dialogs.append(dialog.message), dialog.accept()))
        page.get_by_role("button", name="삭제").click()
        expect(page).to_have_url(re.compile(r"#/assets$"))
        assert dialogs and "삭제" in dialogs[0]
        assert all(row["asset"]["id"] != asset_id for row in call(site.base, "/v1/assets") if row["asset"])
        asset_id = None
        assert page.problems == []
    finally:
        if asset_id is None:
            asset_id = next((row["asset"]["id"] for row in call(site.base, "/v1/assets")
                             if row["asset"] and row["asset"]["asset_no"] == asset_no), None)
        if asset_id is not None:
            call(site.base, f"/v1/assets/{asset_id}", method="DELETE")


def test_asset_owner_draft_and_revision_conflicts_keep_or_restore_the_selected_values(site, make_page):
    page = make_page()
    created = call(site.base, "/v1/assets", method="POST", body={
        "asset_no": "UX-OWNER-CONFLICT-0001", "kind": "physical", "primary_owner": "기준 정 담당자", "secondary_owner": "기준 부 담당자",
    })
    asset_id = created["id"]

    def put_latest(primary: str, secondary: str) -> None:
        current = call(site.base, f"/v1/assets/{asset_id}")["asset"]
        payload = {key: current.get(key) for key in (
            "asset_no", "kind", "serial", "hostname", "domain", "ip", "parent_asset_id", "host_id", "note",
            "primary_owner", "secondary_owner",
        )}
        payload.update(primary_owner=primary, secondary_owner=secondary, expected_revision=current["revision"])
        call(site.base, f"/v1/assets/{asset_id}", method="PUT", body=payload)

    try:
        open_route(page, site.base, f"#/assets/{asset_id}/edit")
        expect(page.get_by_label("담당자(정)")).to_have_value("기준 정 담당자")
        page.get_by_label("담당자(정)").fill("저장 전 초안")
        dialogs = []
        def dismiss_dialog(dialog):
            dialogs.append(dialog.message)
            dialog.dismiss()
        page.on("dialog", dismiss_dialog)
        with page.expect_event("dialog") as prompt:
            page.get_by_role("link", name="← 자산 목록").click()
        assert prompt.value.message == "저장하지 않은 자산 변경 내용이 있습니다. 이 화면을 떠날까요?"
        assert dialogs == [prompt.value.message]
        expect(page).to_have_url(re.compile(rf"#/assets/{asset_id}/edit$"))
        expect(page.get_by_label("담당자(정)")).to_have_value("저장 전 초안")
        page.remove_listener("dialog", dismiss_dialog)

        page.get_by_label("담당자(정)").fill("내 정 담당자")
        page.get_by_label("담당자(부)").fill("내 부 담당자")
        put_latest("최신 정 담당자", "최신 부 담당자")
        page.get_by_role("button", name="저장", exact=True).click()
        dialog = page.locator("dialog.editor-dialog")
        expect(dialog).to_be_visible()
        expect(dialog.get_by_label("담당자(정) 충돌 해결").locator("xpath=ancestor::tr")).to_contain_text("최신 정 담당자")
        expect(dialog.get_by_label("담당자(부) 충돌 해결").locator("xpath=ancestor::tr")).to_contain_text("내 부 담당자")
        dialog.get_by_label("담당자(정) 충돌 해결").select_option("mine")
        dialog.get_by_label("담당자(부) 충돌 해결").select_option("latest")
        dialog.get_by_role("button", name="선택한 값으로 저장").click()
        expect(page.get_by_role("status").filter(has_text="자산 정보를 저장했습니다.")).to_be_visible()
        merged = call(site.base, f"/v1/assets/{asset_id}")["asset"]
        assert merged["primary_owner"] == "내 정 담당자"
        assert merged["secondary_owner"] == "최신 부 담당자"

        open_route(page, site.base, f"#/assets/{asset_id}/edit")
        page.get_by_label("담당자(정)").fill("버릴 정 담당자")
        put_latest("불러올 최신 정 담당자", "불러올 최신 부 담당자")
        page.get_by_role("button", name="저장", exact=True).click()
        dialog = page.locator("dialog.editor-dialog")
        expect(dialog).to_be_visible()
        dialog.get_by_role("button", name="최신값 불러오기").click()
        expect(dialog).to_have_count(0)
        expect(page.get_by_label("담당자(정)")).to_have_value("불러올 최신 정 담당자")
        expect(page.get_by_label("담당자(부)")).to_have_value("불러올 최신 부 담당자")
        final = call(site.base, f"/v1/assets/{asset_id}")["asset"]
        assert final["primary_owner"] == "불러올 최신 정 담당자"
        assert final["secondary_owner"] == "불러올 최신 부 담당자"
        expected_conflicts = [problem for problem in page.problems if "409 (Conflict)" in problem]
        assert len(expected_conflicts) == 2 and [problem for problem in page.problems if "409 (Conflict)" not in problem] == [], page.problems
    finally:
        call(site.base, f"/v1/assets/{asset_id}", method="DELETE")


def test_asset_edit_returns_to_the_list_it_came_from(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/assets?status=mismatch")
    page.get_by_role("link", name="편집").first.click()
    expect(page.get_by_role("button", name="저장", exact=True)).to_be_visible()
    expect(page.get_by_role("link", name="← 돌아가기")).to_be_visible()
    page.get_by_role("link", name="← 돌아가기").click()
    expect(grid_trigger(page, "상태 필터", "불일치")).to_be_visible()
    # 검색어를 입력하면 주소는 곧바로 바뀌지만 표는 응답이 와야 다시 그려진다 — 그 사이에 눌러도 return 은 '누른 순간'의 화면이어야 한다
    open_route(page, site.base, "#/assets")
    held = []
    page.route("**/v1/assets?q=*", lambda r: held.append(r))              # 검색 응답을 붙들어 둔다(옛 표가 그대로 보이는 구간)
    page.get_by_label("자산 검색").fill("P-1099")
    expect(page).to_have_url(re.compile("q=P-1099"))
    deadline = time.time() + 5
    while not held:
        assert time.time() < deadline, "검색 요청이 나가지 않았다"
        page.wait_for_timeout(20)
    page.get_by_role("link", name="편집").first.click()                    # 아직 옛 표의 링크다
    assert hash_query(page)["return"] == ["#/assets?q=P-1099"], hash_query(page)
    for r in held:
        r.abort()
    page.unroute("**/v1/assets?q=*")
    expect(page.get_by_role("link", name="← 돌아가기")).to_be_visible()
    page.get_by_role("link", name="← 돌아가기").click()
    expect(page.get_by_label("자산 검색")).to_have_value("P-1099")
    expect(page.locator("tbody tr")).to_have_count(1)
    # 같은 자산 링크가 호스트 목록에서는 호스트 목록으로 돌려보낸다
    open_route(page, site.base, "#/hosts?status=error")
    page.locator("tbody tr").first.get_by_role("link", name=re.compile(r"^[VP]-\d+")).click()
    page.get_by_role("link", name="자산 정보 편집").click()
    expect(page.get_by_role("button", name="저장", exact=True)).to_be_visible()
    expect(page.get_by_role("link", name="← 돌아가기")).to_be_visible()
    page.get_by_role("link", name="← 돌아가기").click()
    expect(grid_trigger(page, "상태 필터", "수집 오류")).to_be_visible()


# --------------------------------------------------------------------------- I. 그 밖의 것

def test_kernels_policy_filters_are_disabled_with_a_link_when_no_policy_exists(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/kernels")
    grid_trigger(page, "하한선 준수 여부").click()
    expect(page.get_by_role("option", name="하한선 미달만", exact=True)).to_be_disabled()
    expect(page.get_by_role("option", name="하한선 준수만", exact=True)).to_be_disabled()
    link = page.get_by_role("link", name="설정에서 지정")
    expect(link).to_have_attribute("href", "#/settings")
    call(site.base, "/v1/settings/kernel-policy", method="PUT", body={"rules": [{"os_family": "debian", "min_kernel": "5.15.0-100"}]})
    try:
        open_route(page, site.base, "#/kernels")
        grid_trigger(page, "하한선 준수 여부").click()
        expect(page.get_by_role("option", name="하한선 미달만", exact=True)).to_be_enabled()
        expect(page.get_by_role("link", name="설정에서 지정")).to_have_count(0)
    finally:
        call(site.base, "/v1/settings/kernel-policy", method="PUT", body={"rules": []})


def test_tag_filter_accepts_colon_and_equals_and_rejects_a_bare_word(site, make_page):
    page = make_page()
    for typed in ("team:infra", "team=infra"):
        open_route(page, site.base, "#/hosts")
        box = page.get_by_label("태그 필터")
        with page.expect_request(lambda r: "/v1/hosts" in r.url and "tag=" in r.url) as info:
            box.fill(typed)
            box.press("Tab")
        assert parse_qs(urlparse(info.value.url).query)["tag"] == ["team:infra"], typed
        expect(page.get_by_label("태그 필터")).to_have_value("team:infra")
        tags = page.locator("tbody tr td:last-child").all_inner_texts()
        assert tags and all("team=infra" in t for t in tags), tags
    open_route(page, site.base, "#/hosts")
    box = page.get_by_label("태그 필터")
    box.fill("infra")
    box.press("Tab")
    expect(page.get_by_role("alert").filter(has_text="key:value 형식")).to_be_visible()
    expect(box).to_have_attribute("aria-invalid", "true")
    assert hash_query(page) == {}                                                       # 잘못된 값으로는 이동하지 않는다


def test_events_filter_by_hostname_not_by_raw_host_id(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/events")
    expect(page.get_by_placeholder("host_id")).to_have_count(0)
    picker = page.get_by_label("호스트 (이름으로 선택)")
    options = page.locator("datalist option").evaluate_all("els => els.map((e) => e.value)")
    assert "db10.corp.example" in options and len(options) == 29, options
    picker.fill("db10.corp.example")
    picker.press("Tab")
    host_id = call(site.base, "/v1/hosts")
    host_id = next(h["host_id"] for h in host_id if h["hostname"] == "db10.corp.example")
    expect(page).to_have_url(re.compile(f"host={host_id}"))
    expect(page.get_by_label("호스트 (이름으로 선택)")).to_have_value("db10.corp.example")      # 주소엔 id, 화면엔 이름
    expected_events = call(site.base, f"/v1/events?host={host_id}&page=1&page_size=200")
    expected_hosts = [event["hostname"] for event in expected_events["items"]]
    assert expected_hosts and set(expected_hosts) == {"db10.corp.example"}, expected_hosts
    host_cells = page.locator("tbody tr td:nth-child(2)")
    expect(host_cells).to_have_text(expected_hosts)
    picker = page.get_by_label("호스트 (이름으로 선택)")
    picker.fill("없는-호스트")
    picker.press("Tab")
    expect(page.get_by_role("alert").filter(has_text="목록에 없는 호스트")).to_be_visible()
    # 호스트 상세 → 전체 이력
    open_route(page, site.base, f"#/hosts/{host_id}")
    page.get_by_role("navigation", name="서버 상세").get_by_role("link", name="변경 이력").click()
    page.get_by_role("link", name="이 호스트의 전체 이력 →").click()
    expect(page).to_have_url(re.compile(f"#/events\\?host={host_id}"))
    expect(page.get_by_label("호스트 (이름으로 선택)")).to_have_value("db10.corp.example")


@pytest.mark.parametrize("tz, day, utc", [
    ("Asia/Seoul", "2026-11-06", "2026-11-05T15:00:00Z"),                # UTC+9 — 시간대 없이 보내면 서버가 UTC 로 읽어 9시간 어긋난다
    ("Asia/Kolkata", "2026-11-06", "2026-11-05T18:30:00Z"),              # UTC+5:30 — 정시 단위 오프셋만 다루는 구현을 잡는다
    ("America/Los_Angeles", "2026-11-06", "2026-11-06T08:00:00Z"),       # UTC-8(표준시) — 부호가 반대여도 로컬 자정이어야 한다
    ("America/Los_Angeles", "2026-03-09", "2026-03-09T07:00:00Z"),       # 서머타임(UTC-7)이 시작된 다음 날 — 오프셋은 '그 날짜'의 값이다
    ("UTC", "2026-11-06", "2026-11-06T00:00:00Z"),
])
def test_events_since_date_is_sent_as_the_utc_instant_of_local_midnight(site, make_page, tz, day, utc):
    """'이후' 날짜(YYYY-MM-DD)는 브라우저 로컬 자정이다. 요청의 since 는 그 순간을 가리키는 시간대 있는 값이어야 한다(서버는 시간대 없는 값을 UTC 로 읽는다).
    기대값(utc)은 시간대 규칙을 손으로 계산해 적었다 — 구현과 같은 계산을 다시 하지 않는다."""
    page = make_page(timezone_id=tz)
    with page.expect_request(lambda r: urlparse(r.url).path == "/v1/events") as info:
        page.goto(f"{site.base}/?v={next(_seq)}#/events?since={day}")
    since = parse_qs(urlparse(info.value.url).query)["since"][0]
    got = datetime.fromisoformat(since.replace("Z", "+00:00"))
    assert got.tzinfo is not None, f"since={since!r} 에 시간대가 없다"
    assert got == datetime.fromisoformat(utc.replace("Z", "+00:00")), (tz, day, since, utc)
    expect(page.locator("#app h1").first).to_be_visible()                              # 서버가 그 값을 받아들였다(422 오류 화면이 아니다)
    assert page.locator("#app .error").count() == 0
    assert page.problems == []


def test_events_since_keeps_events_between_local_and_utc_midnight(events_base, make_page):
    """서울에서 '이후 11-06' 이면 11-06 01:00(KST) 이벤트가 보여야 한다. 그 순간은 UTC 로 아직 11-05 16:00 이라, 날짜를 UTC 자정으로 읽으면 빠졌다."""
    page = make_page(timezone_id="Asia/Seoul")
    rows = page.locator("#app tbody tr")
    open_route(page, events_base, "#/events?since=2026-11-06")
    expect(rows).to_have_count(1)
    expect(rows.first).to_contain_text("late-pkg")
    expect(rows.first.locator("time")).to_have_text("2026-11-06 01:00")                # 화면 시각은 로컬(서울) — 걸러진 기준과 같다
    open_route(page, events_base, "#/events?since=2026-11-05")                         # 하루 앞: 서울 11-05 23:00 의 early-pkg 도 포함
    expect(rows).to_have_count(2)
    assert {t.strip() for t in rows.locator("time").all_inner_texts()} == {"2026-11-05 23:00", "2026-11-06 01:00"}
    open_route(page, events_base, "#/events?since=2026-11-07")                         # 이후 이벤트가 없으면 빈 상태
    expect(page.get_by_text("변경 이력이 없습니다.")).to_be_visible()
    expect(rows).to_have_count(0)
    # 같은 주소라도 브라우저 시간대가 다르면 자정이 다르다(로스앤젤레스 11-05 00:00 PST = 11-05T08:00Z → 두 이벤트 모두 그 뒤)
    la = make_page(timezone_id="America/Los_Angeles")
    open_route(la, events_base, "#/events?since=2026-11-05")
    expect(la.locator("#app tbody tr")).to_have_count(2)
    open_route(la, events_base, "#/events?since=2026-11-06")                           # 로스앤젤레스 11-06 00:00 PST = 11-06T08:00Z → 둘 다 그 앞
    expect(la.get_by_text("변경 이력이 없습니다.")).to_be_visible()


def test_events_with_an_unparsable_since_report_the_server_error_instead_of_crashing(site, make_page):
    """주소를 손으로 고친 잘못된 날짜는 브라우저 예외(Invalid time value)가 아니라 서버의 422 안내가 화면에 나온다."""
    page = make_page(timezone_id="Asia/Seoul")
    page.goto(f"{site.base}/?v={next(_seq)}#/events?since=내일")
    expect(page.get_by_role("alert")).to_contain_text("since")
    expect(page.get_by_role("alert")).not_to_contain_text("Invalid time value")


def test_dates_are_compact_with_the_full_timestamp_in_the_tooltip(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/events")
    times = page.locator("tbody time")
    assert times.count() > 5
    texts = times.all_inner_texts()
    assert all(re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}", t) for t in texts), texts[:3]
    titles = times.evaluate_all("els => els.map((e) => e.title)")
    assert all(len(t) > 16 and t != texts[i] for i, t in enumerate(titles)), titles[:3]      # 초까지 있는 전체 시각


def test_malicious_agent_strings_stay_text_on_every_screen_that_shows_them(site, make_page):
    """시드에는 호스트명·파드명·인터페이스 이름·자산 비고에 `<img src=x onerror=alert(1)>` 가 들어 있다. 어느 화면에서도 요소가 되거나 실행되면 안 된다."""
    xss_host = f"{6:032x}"
    page = make_page()
    dialogs = []
    page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
    payload = "<img src=x onerror=alert(1)>"
    routes = ["#/hosts", f"#/hosts/{xss_host}", "#/kernels", "#/events", "#/assets", "#/containers/list", "#/network", "#/network/ports/tcp/22",
              "#/software/openssl", "#/containers/clusters/" + "b2" * 32, f"#/events?host={xss_host}", f"#/containers/list?host={xss_host}"]
    shown = 0
    for route in routes:
        open_route(page, site.base, route)
        assert page.locator("#app img, #top img").count() == 0, route                    # 데이터가 <img> 요소로 파싱되지 않았다
        if payload in page.locator("#app").inner_text():
            shown += 1                                                                     # 글자로는 그대로 보인다
    assert shown >= 6, shown                                                               # 악성 문자열이 실제로 화면에 나온 경로가 충분히 있었다
    # 자산 비고(입력란 값)·이벤트 호스트 선택(datalist)·칩에도 글자로만 들어간다
    note_asset = next(r for r in call(site.base, "/v1/assets") if r["asset"] and payload in r["asset"]["note"])["asset"]["id"]
    open_route(page, site.base, f"#/assets/{note_asset}/edit")
    expect(page.get_by_label("비고")).to_have_value(payload)
    open_route(page, site.base, f"#/events?host={xss_host}")
    expect(page.get_by_label("호스트 (이름으로 선택)")).to_have_value(payload)
    assert page.locator("#app img").count() == 0
    assert dialogs == [] and page.problems == [], (dialogs, page.problems)


# --------------------------------------------------------------------------- 오류 경로

def test_ai_actions_report_failures_in_an_alert_and_do_not_stay_disabled(site, make_page):
    """AI 가 설정되지 않은 서버(테스트 서버)에서 관리자가 누르면: 이유를 알리고 버튼은 다시 눌릴 수 있어야 한다."""
    page = make_page(token=ADM)
    open_route(page, site.base, "#/settings/ai")
    page.get_by_role("button", name="연결 테스트").click()
    expect(page.get_by_role("alert").filter(has_text="연결 실패")).to_be_visible()
    expect(page.get_by_role("button", name="연결 테스트")).to_be_enabled()
    open_route(page, site.base, "#/reports")
    generate = page.get_by_role("button", name="AI 리포트 생성")
    generate.click()
    expect(page.get_by_role("alert").filter(has_text="설정 화면에서 AI 연결을 입력하세요")).to_be_visible()
    expect(generate).to_be_enabled()                                               # 실패했다고 영구히 꺼지지 않는다
    assert [p for p in page.problems if "409" not in p] == [], page.problems          # 409(AI 미설정)로 인한 리소스 로드 오류만 허용한다


def test_ai_custom_headers_add_preserve_rename_delete_and_test_saved_config(ai_header_site, make_page):
    page = make_page(token=ADM, width=1440, height=1100)
    open_route(page, ai_header_site.base, "#/settings/ai")
    ai_panel = page.locator("#app .panel").filter(has=page.locator(".ai-extra-headers"))
    section = ai_panel.locator(".ai-extra-headers")
    expect(ai_panel).to_have_count(1)
    expect(section).to_contain_text("값은 암호화 저장되며 다시 표시되지 않습니다")
    expect(page.get_by_text("연결 테스트는 현재 저장된 설정만 사용합니다.")).to_be_visible()
    def save_successfully():
        with page.expect_response(lambda response: urlparse(response.url).path == "/v1/settings/ai" and response.request.method == "PUT") as response:
            ai_panel.get_by_role("button", name="저장", exact=True).click()
        assert response.value.status == 200, response.value.text()
        expect(ai_panel.locator(".msg [role=status]")).to_contain_text("저장했습니다")

    page.get_by_label("엔드포인트(base_url)").fill("https://llm.corp.example/v1")
    page.get_by_label("모델").fill("ui-test-model")

    section.get_by_role("button", name="+ 헤더 추가").click()
    row = section.locator(".ai-header-row").nth(0)
    row.get_by_label("헤더 이름").fill("X-Org-Token")
    row.get_by_label("헤더 값").fill("saved-header-secret")
    section.get_by_label("사용자 인증 헤더").select_option(label="X-Org-Token")
    save_successfully()
    expect(row.get_by_label("헤더 값")).to_have_value("")
    expect(row.get_by_text("저장됨 · 값은 다시 표시되지 않습니다")).to_be_visible()
    saved = call(ai_header_site.base, "/v1/settings/ai")
    assert saved["extra_headers"] == [{"name": "X-Org-Token", "has_value": True}]
    assert saved["auth_header"] == "X-Org-Token"
    raw = ai_header_site.repo.get_setting("ai_config")
    assert "saved-header-secret" not in raw
    stored = json.loads(raw)
    assert ai_header_site.box.decrypt(stored["extra_headers"][0]["value_enc"]) == "saved-header-secret"
    browser_storage = page.evaluate("() => JSON.stringify({local: localStorage, session: sessionStorage})")
    assert "saved-header-secret" not in browser_storage

    open_route(page, ai_header_site.base, "#/settings/ai")
    ai_panel = page.locator("#app .panel").filter(has=page.locator(".ai-extra-headers"))
    section = ai_panel.locator(".ai-extra-headers")
    row = section.locator(".ai-header-row").nth(0)
    expect(row.get_by_label("헤더 값")).to_have_value("")
    expect(row.get_by_text("저장됨 · 값은 다시 표시되지 않습니다")).to_be_visible()

    # 빈 이름과 대소문자만 다른 중복 이름은 저장 전에 해당 입력에 알린다.
    section.get_by_role("button", name="+ 헤더 추가").click()
    duplicate = section.locator(".ai-header-row").nth(1)
    ai_panel.get_by_role("button", name="저장", exact=True).click()
    expect(duplicate.get_by_label("헤더 이름")).to_have_attribute("aria-invalid", "true")
    expect(duplicate.locator(".ai-header-field:first-child .field-error")).to_contain_text("헤더 이름을 입력하세요")
    duplicate.get_by_label("헤더 이름").fill("x-org-token")
    ai_panel.get_by_role("button", name="저장", exact=True).click()
    expect(duplicate.locator(".ai-header-field:first-child .field-error")).to_contain_text("중복할 수 없습니다")
    duplicate.get_by_role("button", name="x-org-token 삭제").click()

    # 이름의 대소문자만 바꾸면 빈 비밀번호로도 원래 비밀값을 유지하고 선택도 새 이름으로 맞춘다.
    row.get_by_label("헤더 이름").fill("x-org-token")
    expect(section.get_by_label("사용자 인증 헤더")).to_have_value("x-org-token")
    save_successfully()
    saved = call(ai_header_site.base, "/v1/settings/ai")
    assert saved["extra_headers"] == [{"name": "x-org-token", "has_value": True}]
    assert saved["auth_header"] == "x-org-token"
    assert ai_header_site.box.decrypt(json.loads(ai_header_site.repo.get_setting("ai_config"))["extra_headers"][0]["value_enc"]) == "saved-header-secret"

    # 실제 이름 변경은 이전 값을 몰래 다른 이름으로 복사하지 않고 새 값 입력을 요구한다.
    row.get_by_label("헤더 이름").fill("X-Renamed-Token")
    ai_panel.get_by_role("button", name="저장", exact=True).click()
    expect(row.get_by_label("헤더 값")).to_have_attribute("aria-invalid", "true")
    expect(row.locator(".ai-header-field").nth(1).locator(".field-error")).to_contain_text("다른 헤더 이름으로 이동할 수 없습니다")
    assert call(ai_header_site.base, "/v1/settings/ai")["extra_headers"] == [{"name": "x-org-token", "has_value": True}]
    row.get_by_label("헤더 값").fill("replacement-header-secret")
    section.get_by_label("사용자 인증 헤더").select_option(label="X-Renamed-Token")
    save_successfully()
    expect(row.get_by_label("헤더 값")).to_have_value("")
    saved = call(ai_header_site.base, "/v1/settings/ai")
    assert saved["extra_headers"] == [{"name": "X-Renamed-Token", "has_value": True}]
    assert saved["auth_header"] == "X-Renamed-Token"

    # 같은 origin 의 경로 변경은 보존되고, 연결 테스트는 아직 입력한 값이 아닌 저장된 비밀값으로 호출된다.
    page.get_by_label("엔드포인트(base_url)").fill("https://llm.corp.example/v2")
    expect(section.locator(".ai-origin-notice")).to_be_hidden()
    save_successfully()
    expect(row.get_by_label("헤더 값")).to_have_value("")
    row.get_by_label("헤더 값").fill("unsaved-only-secret")
    ai_panel.get_by_role("button", name="연결 테스트").click()
    expect(ai_panel.get_by_role("status").filter(has_text="연결 성공")).to_be_visible()
    assert ai_header_site.llm.configs[-1].extra_headers == (("X-Renamed-Token", "replacement-header-secret"),)
    assert "unsaved-only-secret" not in ai_header_site.repo.get_setting("ai_config")
    assert "unsaved-only-secret" not in page.evaluate("() => JSON.stringify({local: localStorage, session: sessionStorage})")

    # 새 origin 에 저장값을 그대로 보내려 하면 서버 정책과 안내를 확인하고, 새 비밀값을 넣으면 저장된다.
    row.get_by_label("헤더 값").fill("")
    page.get_by_label("엔드포인트(base_url)").fill("https://next.corp.example/v1")
    expect(section.locator(".ai-origin-notice")).to_be_visible()
    expect(section.locator(".ai-origin-notice")).to_contain_text("새 값을 입력하거나 해당 행을 삭제")
    with page.expect_response(lambda response: urlparse(response.url).path == "/v1/settings/ai" and response.request.method == "PUT") as rejected:
        ai_panel.get_by_role("button", name="저장", exact=True).click()
    assert rejected.value.status == 422
    expect(ai_panel.get_by_role("alert").filter(has_text="새 엔드포인트")).to_be_visible()
    expected_errors = [problem for problem in page.problems if "422" in problem]
    assert expected_errors == page.problems, page.problems
    page.problems.clear()
    row.get_by_label("헤더 값").fill("next-origin-secret")
    save_successfully()
    expect(section.locator(".ai-origin-notice")).to_be_hidden()
    saved = call(ai_header_site.base, "/v1/settings/ai")
    assert saved["base_url"] == "https://next.corp.example/v1"
    assert ai_header_site.box.decrypt(json.loads(ai_header_site.repo.get_setting("ai_config"))["extra_headers"][0]["value_enc"]) == "next-origin-secret"

    # 저장된 빈 문자열도 실제 헤더값으로 저장되며 행을 지우면 인증 헤더 선택도 함께 해제된다.
    section.get_by_role("button", name="+ 헤더 추가").click()
    empty_row = section.locator(".ai-header-row").nth(1)
    empty_row.get_by_label("헤더 이름").fill("X-Empty-Value")
    section.get_by_label("사용자 인증 헤더").select_option(label="X-Empty-Value")
    save_successfully()
    saved = call(ai_header_site.base, "/v1/settings/ai")
    assert saved["extra_headers"][1] == {"name": "X-Empty-Value", "has_value": True}
    assert ai_header_site.box.decrypt(json.loads(ai_header_site.repo.get_setting("ai_config"))["extra_headers"][1]["value_enc"]) == ""
    empty_row.get_by_role("button", name="X-Empty-Value 삭제").click()
    expect(section.get_by_label("사용자 인증 헤더")).to_have_value("")
    save_successfully()
    saved = call(ai_header_site.base, "/v1/settings/ai")
    assert saved["extra_headers"] == [{"name": "X-Renamed-Token", "has_value": True}]
    assert saved["auth_header"] is None

    # 비밀 초안은 폼 재렌더 사이에 저장되지 않는다.
    section.get_by_role("button", name="+ 헤더 추가").click()
    unsaved = section.locator(".ai-header-row").nth(1)
    unsaved.get_by_label("헤더 이름").fill("X-Temporary")
    unsaved.get_by_label("헤더 값").fill("navigation-only-secret")
    storage = page.evaluate("() => JSON.stringify({local: localStorage, session: sessionStorage})")
    assert "navigation-only-secret" not in storage
    open_route(page, ai_header_site.base, "#/overview")
    open_route(page, ai_header_site.base, "#/settings/ai")
    new_section = page.locator(".ai-extra-headers")
    expect(new_section.locator(".ai-header-row")).to_have_count(1)
    assert page.problems == [], page.problems


def test_ai_custom_headers_read_role_and_mobile_layout(ai_header_site, make_page):
    read_page = make_page(token=RD, width=390, height=844)
    requested = []
    read_page.on("request", lambda request: requested.append(urlparse(request.url).path) if "/v1/settings/ai" in request.url else None)
    open_route(read_page, ai_header_site.base, "#/settings/ai")
    expect(read_page.get_by_role("link", name="AI 연결", exact=True)).to_have_count(0)
    assert "/v1/settings/ai" not in requested
    assert read_page.locator(".ai-extra-headers, .ai-header-row").count() == 0
    assert read_page.problems == [], read_page.problems

    admin_page = make_page(token=ADM, width=390, height=844)
    open_route(admin_page, ai_header_site.base, "#/settings/ai")
    section = admin_page.locator(".ai-extra-headers")
    section.get_by_role("button", name="+ 헤더 추가").click()
    row = section.locator(".ai-header-row").first
    row.get_by_label("헤더 이름").fill("X-Mobile-Key")
    row.get_by_label("헤더 값").fill("mobile-only-secret")
    assert admin_page.evaluate("() => document.documentElement.scrollWidth") <= 390
    assert section.evaluate("(el) => el.scrollWidth <= el.clientWidth")
    assert admin_page.problems == [], admin_page.problems


def test_ai_custom_headers_desktop_screenshot(ai_header_site, make_page, tmp_path):
    call(ai_header_site.base, "/v1/settings/ai", method="PUT", body={
        "base_url": "https://llm.corp.example/v1", "model": "gpt-oss", "trust_zone": "internal",
        "api_key": None, "clear_api_key": False, "verify_ssl": None, "ca_file": None, "timeout": 120,
        "max_tokens": 4000, "auth_header": "X-Company-Key",
        "extra_headers": [{"name": "X-Company-Key", "value": "screenshot-secret-value"},
                          {"name": "X-Request-Source", "value": "inventory-console"}],
    })
    page = make_page(token=ADM, width=1500, height=1200)
    open_route(page, ai_header_site.base, "#/settings/ai")
    expect(page.locator(".ai-header-row")).to_have_count(2)
    expect(page.get_by_label("헤더 값").first).to_have_value("")
    screenshot_dir = Path(os.environ.get("SWINV_UI_SCREENSHOT_DIR", tmp_path))
    screenshot = screenshot_dir / "ai-extra-headers-desktop.png"
    screenshot.parent.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(screenshot), full_page=True)
    assert screenshot.is_file() and screenshot.stat().st_size > 10_000
    assert page.problems == [], page.problems



def test_a_network_failure_on_a_screen_offers_retry_and_a_401_returns_to_login(site, make_page):
    page = make_page(token=ADM)
    page.route("**/v1/overview", lambda r: r.abort())
    page.goto(f"{site.base}/?v={next(_seq)}#/overview")
    expect(page.get_by_role("alert")).to_contain_text("서버에 연결할 수 없습니다(잠시 후 다시 시도).")
    page.unroute("**/v1/overview")
    expect(page.get_by_role("button", name="다시 시도")).to_be_visible()
    page.get_by_role("button", name="다시 시도").click()
    expect(page.get_by_role("heading", name="개요", level=1)).to_be_visible()
    # 세션 중 토큰이 거부되면(회수·만료) 로그인 화면으로 돌아가 이유를 알린다
    page.route("**/v1/hosts*", lambda r: r.fulfill(status=401, json={"detail": "invalid token"}))
    page.get_by_role("navigation", name="주 메뉴").get_by_role("link", name="호스트·자산", exact=True).click()
    expect(page.get_by_label("ID", exact=True)).to_be_visible()
    expect(page.locator(".login > .error")).to_contain_text("토큰이 올바르지 않거나 만료되었습니다")
    assert page.evaluate("() => sessionStorage.getItem('swinv.token')") is None         # 거부된 토큰은 지운다
    expect(page.locator("#top")).to_be_hidden()


# --------------------------------------------------------------------------- 전체 순회

def test_traversing_every_screen_with_both_tokens_raises_no_console_errors_or_literal_null(site, make_page):
    for token in (ADM, RD):
        page = make_page(token=token)
        for route in all_routes(site):
            open_route(page, site.base, route)
            text = page.locator("#app").inner_text()
            assert not re.search(r"(^|\s)null(\s|$)", text), (token, route)     # append(null) → 'null' 글자 함정(CLAUDE.md)
            assert "undefined" not in text, (token, route)
        assert page.problems == [], (token, page.problems)
    # 서버 등록(에이전트 파일 있음)도
    page.goto(f"{site.base_with_agents}/?v={next(_seq)}#/enroll")
    expect(page.locator(".enroll-grid")).to_be_visible()
    assert not re.search(r"(^|\s)null(\s|$)", page.locator("#app").inner_text())
    assert page.problems == []


@pytest.mark.parametrize('width', [390, 1360])
@pytest.mark.parametrize('route', ['#/containers/list', '#/network', '#/network/ports'])
def test_inventory_groups_belong_to_servers_start_closed_and_filter_by_id(site, make_page, route, width):
    page = make_page(token=RD, width=width)
    open_route(page, site.base, route, expand_inventory=False)
    groups = page.locator('details.server-group')
    expect(groups.first).to_be_visible()
    total = groups.count()
    assert total > 1
    assert page.locator('details.server-group[open]').count() == 0
    first = groups.first
    owner = first.get_attribute('data-host-id')
    assert owner
    assert '서버' in first.locator('summary').inner_text()
    first.locator('summary').click()
    expect(first.locator('table')).to_be_visible()
    assert page.locator('details.server-group[open]').count() == 1
    choose_grid_option(page, "서버 필터", search=owner)
    expect(page.locator('details.server-group')).to_have_count(1)
    assert page.locator('details.server-group').get_attribute('data-host-id') == owner
    assert hash_query(page)['host'] == [owner]
    page.reload()
    hostname = call(site.base, f"/v1/hosts/{owner}")["host"]["hostname"]
    expect(grid_trigger(page, "서버 필터")).to_contain_text(hostname)
    assert page.locator('details.server-group[open]').count() == 0
    assert csv_query(page)['host'] == [owner]
    choose_grid_option(page, "서버 필터", "모든 서버")
    expect(page.locator('details.server-group')).to_have_count(total)
    assert 'host' not in hash_query(page)
    assert page.problems == []


def test_host_inventory_tabs_keep_their_server_context(site, make_page):
    page = make_page()
    host = next(row for row in call(site.base, '/v1/containers') if row['cluster_id'] is not None)
    open_route(page, site.base, f"#/hosts/{host['host_id']}", expand_inventory=False)
    sections = page.get_by_role("navigation", name="서버 상세")
    expect(sections.get_by_role("link")).to_have_count(7)
    expect(sections.locator("[aria-current]")).to_have_text("기본 정보")
    expect(page.locator("#host-software")).to_have_count(0)
    for label, title in [("컨테이너", "수집된 컨테이너"), ("네트워크", "인터페이스"), ("커널", "커널 상태"),
                         ("변경 이력", "변경 이력"), ("취약점", "영향 확인·확인 필요"), ("소프트웨어", "설치된 소프트웨어")]:
        sections.get_by_role("link", name=label, exact=True).click()
        expect(page.locator("#app h2").filter(has_text=title).first).to_be_visible()
        expect(sections.locator("[aria-current]")).to_have_text(label)
        assert host["host_id"] in page.url
    links = page.locator('details.inventory-section[data-kind="software"] a')
    assert links.count() > 0
    assert all(f"host={host['host_id']}" in href for href in links.evaluate_all('(els) => els.map(e => e.getAttribute("href"))'))


@pytest.mark.parametrize("width", [390, 1360])
def test_software_drilldown_queries_versions_then_exact_hosts(site, make_page, width):
    page = make_page(token=RD, width=width)
    requests = []
    page.on("request", lambda request: requests.append(urlparse(request.url).path))
    open_route(page, site.base, "#/software?q=open", expand_inventory=False)
    catalog = page.get_by_role("region", name="소프트웨어", exact=True)
    product = catalog.get_by_role("button", name="openssl", exact=True)
    expect(product).to_have_attribute("aria-expanded", "false")
    assert "/v1/software-versions" not in requests and "/v1/software-installations" not in requests

    with page.expect_response(lambda response: "/v1/software-versions?" in response.url) as response:
        product.focus()
        page.keyboard.press("Enter")
    versions = response.value.json()
    assert len(versions) >= 2 and "/v1/software-installations" not in requests
    table = page.get_by_role("region", name="설치 버전", exact=True)
    version = next(row["version"] for row in versions if row["version"])
    search = table.get_by_role("searchbox", name="openssl 설치 버전 검색", exact=True)
    search.fill(version)
    expect(table.get_by_role("button", name=version, exact=True)).to_be_visible()
    search.fill("없는 버전")
    expect(table.get_by_text("검색한 설치 버전이 없습니다.")).to_be_visible()
    search.fill(version)

    with page.expect_response(lambda response: "/v1/software-installations?" in response.url) as installations:
        table.get_by_role("button", name=version, exact=True).click()
    query = parse_qs(urlparse(installations.value.url).query)
    assert query["name"] == ["openssl"] and query["version"] == [version]
    listed = installations.value.json()
    assert listed["items"] and all(row["version"] == version for row in listed["items"])
    hosts = page.get_by_role("region", name=f"openssl {version} 설치 호스트", exact=True)
    expect(hosts.get_by_role("columnheader", name=re.compile("담당자"))).to_be_visible()
    first = listed["items"][0]
    host_link = hosts.get_by_role("link", name=first["hostname"], exact=True)
    expect(host_link).to_be_visible()
    assert "section=software" in host_link.get_attribute("href")
    impact = hosts.get_by_role("link", name=re.compile("취약점 조회")).first
    expect(impact).to_be_visible()
    query = parse_qs(impact.get_attribute("href").split("?", 1)[1], keep_blank_values=True)
    assert query == {"host": [first["host_id"]], "product_name": ["openssl"], "product_arch": [first["arch"]],
                     "product_source": [first["source"]], "product_version": [version]}
    with page.expect_response(lambda response: "/v1/software-installations?" in response.url
                              and "q=no-matching-host" in response.url):
        hosts.get_by_role("searchbox", name=re.compile("설치 호스트 검색")).fill("no-matching-host")
    expect(hosts.get_by_text("조건에 맞는 설치 호스트가 없습니다.")).to_be_visible()
    expect(product).to_have_attribute("aria-expanded", "true")
    assert "/v1/software/openssl" not in requests
    assert urlparse(page.url).fragment == "/software?q=open"
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    assert page.problems == []


def test_software_catalog_search_and_paging_keep_the_host_scope(site, make_page):
    page = make_page(token=RD)
    open_route(page, site.base, f"#/software?host={BIG_HOST}", expand_inventory=False)
    table = page.get_by_role("table", name="소프트웨어 집계", exact=True)
    expect(table.locator("tbody > tr")).to_have_count(50)
    expect(table.get_by_role("button", name="pkg-000", exact=True)).to_be_visible()
    with page.expect_response(lambda response: "/v1/software-catalog?" in response.url
                              and parse_qs(urlparse(response.url).query).get("page") == ["2"]) as next_page:
        page.get_by_role("button", name="다음", exact=True).click()
    assert parse_qs(urlparse(next_page.value.url).query)["host"] == [BIG_HOST]
    expect(table.get_by_role("button", name="pkg-050", exact=True)).to_be_visible()
    page.get_by_role("searchbox", name="소프트웨어 검색", exact=True).fill("pkg-301")
    expect(table.get_by_role("button", name="pkg-301", exact=True)).to_be_visible()
    expect(table.locator("tbody > tr")).to_have_count(1)
    assert hash_query(page) == {"host": [BIG_HOST], "q": ["pkg-301"]}
    open_route(page, site.base, "#/software?host=missing", expand_inventory=False)
    expect(page.get_by_text("조건에 맞는 소프트웨어가 없습니다.")).to_be_visible()
    assert page.problems == []


def test_ip_range_conflict_preserves_the_saved_rules_in_two_admin_tabs(site, make_page):
    path = "/v1/network/ip-ranges"
    original = call(site.base, path)["rules"]
    first, second = make_page(), make_page()
    for page in (first, second):
        open_route(page, site.base, "#/network", expand_inventory=False)
        page.get_by_role("button", name="IP 대역 설정", exact=True).click()
    try:
        first.get_by_label("IPv4 CIDR", exact=True).fill("10.20.0.0/16")
        expect(first.get_by_text("10.20.0.0 – 10.20.255.255", exact=True)).to_be_visible()
        first.get_by_label("지역명", exact=True).fill("연구망")
        second.get_by_label("IPv4 CIDR", exact=True).fill("172.18.0.0/16")
        second.get_by_label("지역명", exact=True).fill("다른 지점")
        with first.expect_response(lambda response: response.url.endswith(path) and response.request.method == "PUT") as saved:
            first.get_by_role("button", name="대역 등록", exact=True).click()
        assert saved.value.status == 200
        with second.expect_response(lambda response: response.url.endswith(path) and response.request.method == "PUT") as conflict:
            second.get_by_role("button", name="대역 등록", exact=True).click()
        assert conflict.value.status == 409
        expect(second.get_by_role("alert").filter(has_text="최신 목록")).to_be_visible()
        expect(second.get_by_label("지역명", exact=True)).to_have_value("다른 지점")
        second.get_by_role("button", name="최신 목록 불러오기", exact=True).click()
        expect(second.get_by_text("연구망", exact=True)).to_be_visible()
        assert call(site.base, path)["rules"] == [*original, {"cidr": "10.20.0.0/16", "label": "연구망"}]
    finally:
        saved = call(site.base, path)
        call(site.base, path, method="PUT", body={"rules": original, "expected_revision": saved["revision"]})


def test_id_password_login_change_password_and_server_logout(site, make_page):
    username, password = 'ui-personal', 'ui-password-1234'
    call(site.base, '/v1/users', method='POST', body={'username':username,'password':password,'role':'read'})
    page = make_page(token=None, width=390)
    page.goto(site.base + '/#/accounts')
    expect(page.get_by_label('ID',exact=True)).to_be_visible()
    expect(page.get_by_label('비밀번호',exact=True)).to_have_attribute('autocomplete','current-password')
    page.get_by_label('ID',exact=True).fill(username)
    page.get_by_label('비밀번호',exact=True).fill(password)
    page.get_by_role('button',name='로그인',exact=True).click()
    expect(page.locator('#role')).to_be_visible()
    expect(page.locator('#role')).to_have_text('조회 전용')
    expect(page.get_by_role('heading',name='내 비밀번호 변경')).to_be_visible()
    assert page.get_by_role('heading',name='사용자 관리',exact=True).count() == 0
    old=page.evaluate("sessionStorage.getItem('swinv.token')")
    assert old.count('.')==2
    page.get_by_label('현재 비밀번호',exact=True).fill(password)
    page.get_by_label('새 비밀번호',exact=True).fill('ui-changed-password-123')
    page.get_by_role('button',name='비밀번호 변경',exact=True).click()
    expect(page.get_by_label('ID',exact=True)).to_be_visible()
    assert page.request.get(site.base+'/v1/hosts',headers={'Authorization':'Bearer '+old}).status==401
    page.get_by_label('ID',exact=True).fill(username)
    page.get_by_label('비밀번호',exact=True).fill('ui-changed-password-123')
    page.get_by_role('button',name='로그인',exact=True).click()
    expect(page.locator('#role')).to_be_visible()
    expect(page.locator('#role')).to_have_text('조회 전용')
    current=page.evaluate("sessionStorage.getItem('swinv.token')")
    page.get_by_role('button',name='로그아웃',exact=True).click()
    expect(page.get_by_label('ID',exact=True)).to_be_visible()
    assert page.request.get(site.base+'/v1/hosts',headers={'Authorization':'Bearer '+current}).status==401
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')


def test_admin_issues_host_scoped_ingest_token(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/tokens")
    page.get_by_role("button", name="API 토큰 발급", exact=True).click()
    page.get_by_label("토큰 이름").fill("에이전트 검증")
    page.get_by_label("발급 권한").select_option("ingest")
    page.get_by_label("호스트 ID").fill("ui-scoped-agent")
    page.get_by_role("button", name="JWT 발급", exact=True).click()
    expect(page.get_by_label("발급된 JWT")).to_be_visible()
    page.get_by_role("button", name="닫기", exact=True).click()
    row = page.get_by_role("row").filter(has_text="에이전트 검증")
    expect(row.get_by_role("cell", name="ui-scoped-agent", exact=True)).to_be_visible()


@pytest.mark.parametrize('width',[390,1360])
def test_admin_assigns_permissions_and_issues_and_revokes_jwt(site,make_page,width):
    username=f'ui-managed-{width}'
    password='ui-password-1234'
    page=make_page(width=width)
    open_route(page,site.base,'#/users')
    page.get_by_role('button',name='사용자 추가',exact=True).click()
    page.get_by_label('새 사용자 ID',exact=True).fill(username)
    page.get_by_label('초기 비밀번호',exact=True).fill(password)
    page.get_by_role('button',name='사용자 생성',exact=True).click()
    row=page.locator('tr').filter(has=page.get_by_role('cell',name=username,exact=True)).first
    expect(row).to_be_visible()
    row.get_by_role('button',name='권한·계정 변경').click()
    page.get_by_label('사용자 권한',exact=True).select_option('admin')
    page.get_by_role('button',name='변경 적용',exact=True).click()
    expect(row.get_by_role('cell',name='관리자',exact=True)).to_be_visible()
    user=next(u for u in call(site.base,'/v1/users') if u['username']==username)
    open_route(page,site.base,'#/tokens')
    page.get_by_role('button',name='API 토큰 발급',exact=True).click()
    name='<img src=x onerror=alert(1)> '+str(width)
    page.get_by_label('토큰 이름',exact=True).fill(name)
    page.get_by_label('토큰 사용자',exact=True).select_option(user['id'])
    page.get_by_label('만료 기간',exact=True).select_option('custom')
    page.get_by_label('유효 시간(시간)',exact=True).fill('1')
    page.get_by_role('button',name='JWT 발급',exact=True).click()
    jwt_box=page.get_by_label('발급된 JWT',exact=True)
    expect(jwt_box).to_be_visible()
    token=jwt_box.input_value()
    assert token.count('.')==2
    assert page.request.get(site.base+'/v1/hosts',headers={'Authorization':'Bearer '+token}).status==200
    page.get_by_role('button',name='닫기',exact=True).click()
    token_row=page.locator('tr').filter(has=page.get_by_role('cell',name=name,exact=True)).first
    expect(token_row).to_be_visible()
    token_row.get_by_role('button',name='회수',exact=True).click()
    page.get_by_role('dialog').get_by_role('button',name='토큰 회수',exact=True).click()
    expect(token_row.get_by_role('cell',name='회수됨',exact=True)).to_be_visible()
    assert page.request.get(site.base+'/v1/hosts',headers={'Authorization':'Bearer '+token}).status==401
    assert page.locator('#app img').count()==0
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    page.reload()
    expect(page.get_by_role('heading',name='API 토큰',exact=True)).to_be_visible()
    expect(page.get_by_label('발급된 JWT',exact=True)).to_have_count(0)
    assert token not in page.locator('#app').inner_text()
    assert page.problems==[]


def test_jwt_revocation_failure_can_be_retried(site,make_page):
    created=call(site.base,'/v1/tokens',method='POST',body={'name':'ui-retry','role':'ingest','expires_hours':1})
    page=make_page()
    open_route(page,site.base,'#/tokens')
    row=page.locator('tr').filter(has=page.get_by_role('cell',name='ui-retry',exact=True)).first
    button=row.get_by_role('button',name='회수',exact=True)
    pattern='**/v1/tokens/'+created['id']
    page.route(pattern,lambda route:route.fulfill(status=503,json={'detail':'일시적 실패'}))
    button.click()
    retry=page.get_by_role('dialog').get_by_role('button',name='토큰 회수',exact=True)
    retry.click()
    expect(page.get_by_role('alert').filter(has_text='일시적 실패')).to_be_visible()
    expect(retry).to_be_enabled()
    page.unroute(pattern)
    retry.click()
    expect(row.get_by_role('cell',name='회수됨',exact=True)).to_be_visible()
    assert not any(p.startswith('pageerror:') for p in page.problems)


def test_console_navigation_groups_and_mobile_menu(site,make_page):
    desktop=make_page(width=1024)
    open_route(desktop,site.base,'#/overview',expand_inventory=False)
    nav=desktop.locator('#nav')
    assert nav.evaluate('el => el.scrollWidth <= el.clientWidth')
    expect(nav.get_by_role('link')).to_have_text(['개요', '호스트·자산', '소프트웨어', '컨테이너', '네트워크', '취약점', 'SW 사용 승인', '설정'])
    assert nav.evaluate('el => el.scrollHeight <= el.clientHeight')
    nav.get_by_role('link', name='설정').click()
    tabs = desktop.get_by_role('navigation', name='설정 하위 메뉴')
    expect(tabs.get_by_role('link')).to_have_text(['일반', '취약점 동기화', 'AI 연결', '사용자 관리', 'API 토큰'])
    phone=make_page(width=390)
    open_route(phone,site.base,'#/overview',expand_inventory=False)
    menu=phone.get_by_role('button',name='메뉴',exact=True)
    expect(menu).to_have_attribute('aria-expanded','false')
    expect(phone.locator('#nav')).to_be_hidden()
    menu.click()
    expect(menu).to_have_attribute('aria-expanded','true')
    phone.locator('#nav').get_by_role('link',name='설정',exact=True).click()
    phone.get_by_role('navigation', name='설정 하위 메뉴').get_by_role('link',name='API 토큰',exact=True).click()
    expect(phone.get_by_role('heading',name='API 토큰',exact=True)).to_be_visible()
    expect(phone.locator('#nav')).to_be_hidden()
    menu.click();phone.keyboard.press('Escape')
    expect(menu).to_have_attribute('aria-expanded','false')
    expect(menu).to_be_focused()


def test_console_server_rows_compact_and_search_keeps_expansion(site,make_page):
    page=make_page(width=390)
    open_route(page,site.base,'#/network',expand_inventory=False)
    group=page.locator('details.server-group').first
    expect(group).to_be_visible()
    assert group.bounding_box()['height']<=56
    owner=group.get_attribute('data-host-id')
    assert owner not in group.locator('summary').inner_text()
    group.locator('summary').click();expect(group.locator('table')).to_be_visible()
    hostname = call(site.base, f"/v1/hosts/{owner}")["host"]["hostname"]
    with page.expect_response(lambda r: "/v1/network/ips?" in r.url):
        page.get_by_role("searchbox", name="IP·MAC 검색", exact=True).fill(hostname)
    expect(page.locator(f'details.server-group[data-host-id="{owner}"]')).to_have_attribute('open','')
    expect(page.locator(f'details.server-group[data-host-id="{owner}"] table')).to_be_visible()
    page.reload()
    expect(page.locator('details.server-group').first).to_be_visible()
    assert page.locator('details.server-group[open]').count()==0


def test_console_overview_prioritizes_actions_over_distribution(site,make_page):
    page=make_page()
    open_route(page,site.base,'#/overview',expand_inventory=False)
    expect(page.locator('.stat-strip .card')).to_have_count(4)
    attention=page.get_by_role('heading',name='우선 확인',exact=True)
    changes=page.get_by_role('heading',name='최근 변경',exact=True)
    kernels=page.get_by_role('heading',name='실행 중 커널 분포',exact=True)
    assert attention.bounding_box()['y']<changes.bounding_box()['y']<kernels.bounding_box()['y']
    expect(page.get_by_role("heading", name="자산 연결 현황")).to_be_visible()
    expect(page.get_by_role("link", name=re.compile(r"^미수집 \d+대$"))).to_have_attribute("href", "#/assets?status=uncollected")
    series = page.locator(".kernel-chart-series")
    expect(series.get_by_role("button")).to_have_count(len(call(site.base, "/v1/kernels")))
    bar = series.get_by_role("button").first
    version = bar.locator(".name").inner_text()
    bar.click()
    expect(grid_trigger(page, "실행 중 커널")).to_contain_text(version)


def test_console_user_edit_cancel_dirty_save_and_preserved_search(site,make_page):
    created=call(site.base,'/v1/users',method='POST',body={'username':'ux-editor','password':'ux-password-1234','role':'read'})
    page=make_page()
    open_route(page,site.base,'#/users')
    expect(page.get_by_label('현재 비밀번호',exact=True)).to_have_count(0)
    page.get_by_label('사용자 검색',exact=True).fill('ux-editor')
    row=page.locator('tr').filter(has=page.get_by_role('cell',name='ux-editor',exact=True))
    row.get_by_role('button',name='권한·계정 변경').click()
    dialog=page.get_by_role('dialog')
    save=dialog.get_by_role('button',name='변경 적용',exact=True)
    expect(save).to_be_disabled()
    dialog.get_by_label('계정 활성',exact=True).uncheck()
    expect(save).to_be_enabled()
    dialog.get_by_role('button',name='취소',exact=True).click()
    expect(dialog).to_have_count(0)
    assert next(u for u in call(site.base,'/v1/users') if u['id']==created['id'])['active']
    row.get_by_role('button',name='권한·계정 변경').click()
    dialog.get_by_label('계정 활성',exact=True).uncheck();save.click()
    expect(dialog).to_have_count(0)
    expect(page.get_by_label('사용자 검색',exact=True)).to_have_value('ux-editor')
    expect(row.get_by_role('cell',name='비활성',exact=True)).to_be_visible()
    expect(page.get_by_role('status').filter(has_text='변경했습니다')).to_be_visible()


def test_console_token_confirmation_and_nonsecret_draft_survives_navigation(site,make_page):
    created=call(site.base,'/v1/tokens',method='POST',body={'name':'ux-protected','role':'ingest','expires_hours':1})
    page=make_page();open_route(page,site.base,'#/tokens')
    requests=[];page.on('request',lambda r:requests.append(r.method+' '+urlparse(r.url).path))
    row=page.locator('tr').filter(has=page.get_by_role('cell',name='ux-protected',exact=True))
    row.get_by_role('button',name='회수',exact=True).click()
    dialog=page.get_by_role('dialog')
    expect(dialog).to_contain_text('ux-protected')
    expect(dialog).to_contain_text('수집')
    assert not any(r.startswith('DELETE ') for r in requests)
    dialog.get_by_role('button',name='취소',exact=True).click()
    assert not any(r.startswith('DELETE ') for r in requests)
    row.get_by_role('button',name='회수',exact=True).click()
    dialog.get_by_role('button',name='토큰 회수',exact=True).click()
    expect(dialog).to_have_count(0)
    expect(row.get_by_role('cell',name='회수됨',exact=True)).to_be_visible()
    page.get_by_role('button',name='API 토큰 발급',exact=True).click()
    dialog=page.get_by_role('dialog');dialog.get_by_label('토큰 이름',exact=True).fill('unfinished-token')
    page.goto(page.url.split('#')[0]+'#/users')
    expect(page.get_by_role('heading',name='사용자 관리',exact=True)).to_be_visible()
    page.goto(page.url.split('#')[0]+'#/tokens')
    page.get_by_role('button',name='API 토큰 발급',exact=True).click()
    expect(page.get_by_role('dialog').get_by_label('토큰 이름',exact=True)).to_have_value('unfinished-token')


def test_console_user_draft_never_retains_password_and_escape_cancels(site,make_page):
    page=make_page();open_route(page,site.base,'#/users')
    create=page.get_by_role('button',name='사용자 추가',exact=True)
    create.click();dialog=page.get_by_role('dialog')
    dialog.get_by_label('새 사용자 ID',exact=True).fill('draft-user')
    dialog.get_by_label('초기 권한',exact=True).select_option('admin')
    dialog.get_by_label('초기 비밀번호',exact=True).fill('private-password-1234')
    page.goto(page.url.split('#')[0]+'#/tokens')
    expect(page.get_by_role('heading',name='API 토큰',exact=True)).to_be_visible()
    page.goto(page.url.split('#')[0]+'#/users')
    create.click()
    expect(dialog.get_by_label('새 사용자 ID',exact=True)).to_have_value('draft-user')
    expect(dialog.get_by_label('초기 권한',exact=True)).to_have_value('admin')
    expect(dialog.get_by_label('초기 비밀번호',exact=True)).to_have_value('')
    page.keyboard.press('Escape')
    expect(dialog).to_have_count(0);expect(create).to_be_focused()
    create.click()
    expect(dialog.get_by_label('새 사용자 ID',exact=True)).to_have_value('')
    expect(dialog.get_by_label('초기 권한',exact=True)).to_have_value('read')
    assert 'private-password-1234' not in str(page.evaluate('({...sessionStorage})'))


def test_console_token_filter_stays_after_revoke_and_reload(site,make_page):
    call(site.base,'/v1/tokens',method='POST',body={'name':'filter-preserved','role':'ingest','expires_hours':1})
    page=make_page();open_route(page,site.base,'#/tokens')
    page.get_by_label('토큰 검색',exact=True).fill('filter-preserved')
    choose_grid_option(page, "토큰 상태", "유효")
    row=page.locator('tr').filter(has=page.get_by_role('cell',name='filter-preserved',exact=True))
    row.get_by_role('button',name='회수',exact=True).click()
    page.get_by_role('dialog').get_by_role('button',name='토큰 회수',exact=True).click()
    expect(page.get_by_role('dialog')).to_have_count(0)
    expect(row).to_have_count(0)
    expect(page.get_by_label('토큰 검색',exact=True)).to_have_value('filter-preserved')
    expect(grid_trigger(page, "토큰 상태", "유효")).to_be_visible()
    assert hash_query(page)=={'q':['filter-preserved'],'status':['유효']}
    page.reload();expect(grid_trigger(page, "토큰 상태", "유효")).to_be_visible()
    choose_grid_option(page, "토큰 상태", "전체")
    expect(row.get_by_role('cell',name='회수됨',exact=True)).to_be_visible()


def test_kernel_host_link_opens_matching_tab_and_returns_to_filter(site, make_page):
    page = make_page()
    open_route(page, site.base, "#/kernels?reboot=1")
    original = page.url
    page.locator('a[href^="#/hosts/"][href*="section=kernel"]').first.click()
    tabs = page.get_by_role("navigation", name="서버 상세")
    expect(tabs.locator("[aria-current]")).to_have_text("커널")
    expect(page.get_by_role("heading", name="커널 상태")).to_be_visible()
    page.get_by_role("link", name="← 이전 화면").click()
    expect(page).to_have_url(original)
    assert not page.problems
