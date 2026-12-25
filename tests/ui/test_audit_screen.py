"""감사 기록: 누가 언제 어디서 무엇을 어떻게 바꿨는지 읽고, 기간·사용자·동작·대상으로 거르고, 같은 조건의 CSV 를 받는다."""
from __future__ import annotations

import re
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

import pytest

from swinventory.common.models import PackageRecord
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.audit import SYSTEM, Actor, AuditedChange, AuditTrail
from swinventory.server.repo.sql import SqlInventoryRepository
from tests.server.access import TEMPORARY
from tests.ui.account_site import assert_usable, now
from tests.ui.browser import choose_grid_option, csv_query, cut_lines, expect, grid_trigger, hash_query, open_route, settle, spilled_cells
from tests.ui.site import ADM, ING, RD, call, host_snapshot, serving, sign_in
from tests.ui.test_ui_ux import ROW_METRICS_JS, rows_over_two_lines

NET_DOWN = "서버에 연결할 수 없습니다(잠시 후 다시 시도)."
AT = datetime(2026, 12, 11, 3, 30, tzinfo=timezone.utc)
KIM = Actor("session", "u1", "kim.minsu", "10.20.0.7")


@dataclass
class AuditSite:
    base: str
    repo: SqlInventoryRepository

    def write(self, *changes: AuditedChange, actor: Actor = KIM, at: datetime = AT) -> None:
        """서버가 변경을 저장할 때 쓰는 기록기로 바로 남긴다. 지난 시각이나 만들기 어려운 값에 쓴다."""
        AuditTrail(self.repo, lambda: at).write(actor, *changes)

    def person(self, username: str, role: str) -> str:
        return call(self.base, "/v1/auth/me", sign_in(self.base, username, role))["user_id"]


@contextmanager
def running_audit(root: Path) -> Iterator[AuditSite]:
    (root / "agents").mkdir()
    repo = SqlInventoryRepository.from_url(f"sqlite:///{root / 'audit.db'}")
    app = create_app(repo, ApiSettings(ingest_tokens=(ING,), read_tokens=(RD,), admin_tokens=(ADM,), require_scoped_ingest=False), env={}, agent_dir=root / "agents")
    with serving(app) as base:
        for number in (1, 2):
            call(base, "/v1/ingest", ING, "POST", host_snapshot(f"web-0{number}", f"web-0{number}.example.com", now(), [PackageRecord("dpkg", "corp-app", "1.0", "amd64")]).to_dict())
        yield AuditSite(base, repo)


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    with running_audit(tmp_path_factory.mktemp("audit")) as running:
        yield running


def rows(page):
    return page.locator("tbody tr")


def shown(page, base: str, target_type: str, target_id: str):
    """이 대상의 기록 하나."""
    open_route(page, base, f"#/audit?target_type={target_type}&target_id={target_id}")
    expect(rows(page)).to_have_count(1)
    return rows(page).first


# --- 한 줄에 담기는 것 ---

def test_each_row_says_who_did_what_where_and_when(server, make_page):
    admin = sign_in(server.base, "park.audit", "admin")
    member = server.person("lee.audit", "read")
    call(server.base, f"/v1/users/{member}", admin, "PATCH", {"role": "request", "password": TEMPORARY})
    page = make_page()
    open_route(page, server.base, f"#/audit?target_type=user&target_id={member}")
    row = rows(page).first
    for words in ("park.audit", "로그인", "127.0.0.1", "사용자 변경", "lee.audit", "조회 → 요청자", "초기화"):
        expect(row).to_contain_text(words)
    assert abs(datetime.fromisoformat(row.locator("time").get_attribute("datetime")) - now()).total_seconds() < 120
    expect(rows(page).last).to_contain_text("사용자 추가")
    assert TEMPORARY not in page.content() and member not in row.inner_text(), "알아볼 수 없는 번호 대신 이름을 보여 준다"
    row.get_by_role("link", name="lee.audit").click()
    expect(page.get_by_role("heading", name="사용자 관리", exact=True)).to_be_visible()
    expect(page.locator("tbody tr")).to_have_count(1)
    assert page.problems == []


def test_tokens_and_commands_are_told_apart_from_people(server, make_page):
    owner = server.person("choi.audit", "admin")
    api_token = call(server.base, "/v1/tokens", method="POST", body={"name": "배포 자동화", "role": "admin", "user_id": owner, "expires_hours": 1})["access_token"]
    call(server.base, "/v1/hosts/web-01/tags", api_token, "PUT", {"team": "infra"})
    call(server.base, "/v1/hosts/web-01/tags", ADM, "PUT", {"team": "db", "role": "admin"})
    server.write(AuditedChange("secrets.rotate", "setting", "encryption_key", after={"reencrypted": 2, "unreadable": 0}), actor=SYSTEM)
    page = make_page()
    open_route(page, server.base, "#/audit?target_type=host&target_id=web-01")
    shared, issued = rows(page).nth(0), rows(page).nth(1)
    expect(issued).to_contain_text("team없음 → infra")
    expect(issued.locator(".audit-actor")).to_have_text("choi.audit (배포 자동화)API 토큰 · 127.0.0.1")
    expect(shared.locator(".audit-actor")).to_have_text("환경변수 토큰127.0.0.1")
    expect(shared).to_contain_text("teaminfra → db")
    expect(shared).to_contain_text("role없음 → admin")           # 태그의 이름과 값은 관리자가 지은 그대로 보여 준다
    expect(shared.get_by_role("link", name="web-01.example.com")).to_have_attribute("href", "#/hosts/web-01")
    system = shown(page, server.base, "setting", "encryption_key")
    expect(system.locator(".audit-actor")).to_have_text("서버 명령서버 안에서 실행")
    expect(system.locator(".audit-target")).to_contain_text("암호화 키설정")
    for words in ("암호화 키 교체", "다시 암호화한 값2"):
        expect(system).to_contain_text(words)


@pytest.mark.parametrize("change, words", [
    (AuditedChange("token.create", "token", "t1", after={"name": "새 서버", "role": "ingest", "username": None, "host_id": None, "expires_at": None}),
     ["이름새 서버", "권한수집 전용"]),
    (AuditedChange("token.create", "token", "t2", after={"name": "연동", "role": "read", "username": "kim.minsu", "host_id": None, "expires_at": 1797000000}),
     ["이름연동", "사용자 IDkim.minsu"]),
    (AuditedChange("request_scope.update", "user", "u9", {"host_ids": ["web-01", "web-02"]}, {"host_ids": ["web-02", "web-03", "web-04"]}),
     ["호스트 ID추가 web-03, web-04 · 제외 web-01"]),
    (AuditedChange("settings.kernel_policy", "setting", "p1", {"rules": [{"os": "rhel:8", "min_kernel": "4.18.0-500"}]}, {"rules": [{"os": "rhel:8", "min_kernel": "4.18.0-553"}]}),
     ["규칙추가 rhel:8 4.18.0-553 · 제외 rhel:8 4.18.0-500"]),
    (AuditedChange("settings.kernel_policy", "setting", "p3", {"rules": [{"os": "rhel:8", "min_kernel": "4.18.0"}, {"os": "ubuntu", "min_kernel": "5.15.0"}]},
                   {"rules": [{"os": "ubuntu", "min_kernel": "5.15.0"}, {"os": "rhel:8", "min_kernel": "4.18.0"}]}), ["규칙순서만 바뀜"]),
    (AuditedChange("settings.ip_ranges", "setting", "p2", {"rules": [], "revision": 3}, {"rules": [{"cidr": "10.20.0.0/16", "label": "연구망"}], "revision": 4}),
     ["규칙추가 10.20.0.0/16 연구망"]),
    (AuditedChange("host.delete", "host", "gone-01", {"hostname": "old.example.com", "os_name": "Rocky Linux 8", "first_seen": "2026-01-02T03:04:05.000000Z", "last_seen": None}),
     ["gone-01", "호스트명old.example.com", "OSRocky Linux 8"]),
    (AuditedChange("vulnerability.match", "vulnerability", "CVE-2026-0001 dpkg/bash/amd64", {"status": None, "match_source": "osv"}, {"status": "not_affected", "match_source": "manual"}),
     ["CVE-2026-0001 dpkg/bash/amd64", "상태판정 정보 없음 → 영향 없음 판정", "판정한 쪽자동 판정 · OSV → 관리자 판정"]),
    (AuditedChange("request.approve", "software_request", "9001", {"status": "reviewing"}, {"status": "approved", "approval_until": "2027-01-01T00:00:00.000000Z", "self_approved": True}),
     ["상태검토 중 → 승인", "승인 끝2027-01-01 09:00"]),
    (AuditedChange("asset.update", "asset", "9001", {"primary_owner": "김민수", "serial": "S-1"}, {"primary_owner": "", "serial": "S-2"}),
     ["시리얼S-1 → S-2", "담당자(정)김민수 → 없음"]),
    (AuditedChange("vulnerability.match", "vulnerability", "CVE-2026-0004 dpkg/bash/amd64", {"status": "needs_review", "match_source": "osv", "evidence": ""},
                   {"status": "not_affected", "match_source": "manual", "evidence": "쓰지 않는 기능입니다."}), ["상태확인 필요 → 영향 없음 판정근거없음 → 쓰지 않는 기능입니다."]),
    (AuditedChange("vulnerability.match", "vulnerability", "CVE-2026-0002 dpkg/bash/amd64", {"affected_versions": ["5.2", "5.1"]}, {"affected_versions": None}),
     ["영향받는 버전제외 5.2, 5.1"]),
    (AuditedChange("preapproval.create", "preapproval", "9002", after={"source": "windows", "name": "LibreOffice", "arch": "x86_64", "version": "24.8.1"}),
     ["이름LibreOffice", "버전24.8.1"]),
    (AuditedChange("settings.ai", "setting", "ai", {"trust_zone": "internal", "api_key_source": None}, {"trust_zone": "external", "api_key_source": "settings"}),
     ["AI 연결", "신뢰 영역사내 → 외부", "API 키를 읽는 곳없음 → 이 설정"]),
], ids=["no-owner", "owner", "scope", "kernel-policy", "order-only", "ip-ranges", "deleted-host", "judgement", "approval", "asset", "judgement-evidence", "emptied-list", "preapproval", "ai-settings"])
def test_changed_values_read_like_the_screens_they_came_from(server, make_page, change, words):
    server.write(change)
    page = make_page(timezone_id="Asia/Seoul")
    row = shown(page, server.base, change.target_type, change.target_id)
    for part in words:
        expect(row).to_contain_text(part)
    assert not re.search("revision|undefined|null|알 수 없음", row.inner_text())
    assert rows_over_two_lines(page.evaluate(ROW_METRICS_JS)) == [], "흔한 변경은 두 줄에 담긴다"


def test_a_long_change_folds_until_asked(server, make_page):
    evidence, nodes = "공지를 확인했습니다. " * 12, [f"node-{number:03d}" for number in range(1_000)]
    server.write(AuditedChange("software.classify", "software", "dpkg/long/amd64", {}, {"category": "business_app", "product_name": "Long", "publisher": "ACME", "evidence": evidence}),
                 AuditedChange("report.create", "report", "9003", after={"model": "m" * 61}),
                 AuditedChange("token.create", "token", "t3", after={"name": "연동", "role": "read", "username": "kim", "host_id": None, "expires_at": 1797000000}),
                 *(AuditedChange("token.create", "token", number, after={"name": "agent", "role": "ingest", "host_id": "web-01", "expires_at": None, "enrolled_with": enrolled_with})
                   for number, enrolled_with in (("t4", "env"), ("t5", "c0de" * 8))),
                 AuditedChange("request_scope.update", "user", "u-many", {"host_ids": ["web-01"]}, {"host_ids": nodes}),
                 AuditedChange("request_scope.update", "user", "u-swap", {"host_ids": nodes[:300]}, {"host_ids": nodes[300:600]}),
                 AuditedChange("request_scope.update", "user", "u-one", {"host_ids": nodes}, {"host_ids": [node for node in nodes if node != "node-500"]}),
                 AuditedChange("request_scope.update", "user", "u-three", {"host_ids": []}, {"host_ids": nodes[:3]}),
                 AuditedChange("request_scope.update", "user", "u-four", {"host_ids": []}, {"host_ids": nodes[:4]}),
                 AuditedChange("cluster.rename", "cluster", "c-short", {"name": ""}, {"name": "운영"}))
    page = make_page(width=390, timezone_id="Asia/Seoul")
    detail = page.locator(".expanded-detail-row")

    def unfold(row):
        button = row.get_by_role("button", name="모두 보기")
        expect(button).to_have_attribute("aria-expanded", "false")
        button.click()
        return button

    row = shown(page, server.base, "software", "dpkg/long/amd64")
    expect(row).to_contain_text("분류업무용 앱제품명Long")
    expect(row).not_to_contain_text("근거")
    button = unfold(row)
    expect(detail).to_contain_text("게시자ACME근거" + evidence.strip())
    left, right = detail.locator("dl").evaluate("(el) => { const { left, right } = el.getBoundingClientRect(); return [left, right]; }")
    assert 0 <= left < right <= 390, "단추를 누르려고 표를 옆으로 민 자리에서도 펼친 내용이 보인다"
    assert_usable(page)
    button.press("Enter")
    expect(detail).to_have_count(0)
    unfold(shown(page, server.base, "token", "t3"))
    expect(detail).to_contain_text("만료2026-12-11 23:40")
    unfold(shown(page, server.base, "token", "t4"))
    expect(detail).to_contain_text("호스트 IDweb-01만료만료 없음등록에 쓴 토큰설정에 적은 등록 토큰")
    unfold(shown(page, server.base, "token", "t5"))
    expect(detail).to_contain_text("등록에 쓴 토큰" + "c0de" * 8)
    unfold(shown(page, server.base, "report", "9003"))
    expect(detail).to_contain_text("m" * 61)

    many = shown(page, server.base, "user", "u-many")
    expect(many).to_contain_text("호스트 ID추가 1,000개 · 제외 web-01")
    unfold(many)
    expect(detail).to_contain_text("추가 node-199\n추가 외 800개\n제외 web-01", use_inner_text=True)
    expect(shown(page, server.base, "user", "u-swap")).to_contain_text("호스트 ID추가 300개 · 제외 300개")
    one = shown(page, server.base, "user", "u-one")
    expect(one.locator(".audit-change")).to_have_text("호스트 ID제외 node-500")
    expect(shown(page, server.base, "user", "u-three")).to_contain_text("호스트 ID추가 node-000, node-001, node-002")
    unfold(shown(page, server.base, "user", "u-four"))
    expect(rows(page).first).to_contain_text("호스트 ID추가 4개")
    expect(shown(page, server.base, "cluster", "c-short").get_by_role("button", name="모두 보기")).to_have_count(0)


@pytest.mark.parametrize("width", [1360, 1280 - 17])       # 17px 은 Windows 의 스크롤 막대다
def test_common_records_fit_the_screen_in_two_lines(server, make_page, width):
    """흔한 사설 주소, 토큰이 한 일, 제품까지 적힌 대상. 표가 옆으로 넘치면 오른쪽의 '모두 보기'가 화면 밖에 있다."""
    judged = AuditedChange("vulnerability.match", "vulnerability", "CVE-2026-31337 dpkg/openssl/amd64", {"status": "needs_review"}, {"status": "not_affected"})
    for actor in (Actor("session", "u8", "kim.fits", "192.168.100.200"), Actor("api", "u8", "kim.fits (배포 자동화)", "192.168.100.200")):
        server.write(judged, actor=actor)
    page = make_page(width=width)
    open_route(page, server.base, "#/audit?actor=kim.fits&target_type=vulnerability")
    assert rows(page).count() >= 2
    metrics = page.evaluate(ROW_METRICS_JS)
    assert metrics["fits"] and rows_over_two_lines(metrics) == []
    assert not any(cut_lines(rows(page)))


@pytest.mark.parametrize("width", [1360, 960, 390])        # 960px 에서 열이 가장 좁다(휴대전화에서는 칸의 여백이 줄어 글자의 자리가 넓다)
def test_a_row_takes_two_lines_and_never_cuts_without_a_way_to_unfold(server, make_page, width):
    """어디서 잘리는지는 글자의 폭과 열의 너비가 정한다. 잘린 칸이 있는 행에는 반드시 펼치는 단추가 있어야 한다."""
    letters = [letter * count for letter in "W가r" for count in (4, 10, 14, 18, 26, 34)]
    words = letters + ["w" + "8" * count + "-" * rest for count in range(10, 37) for rest in range(4)]       # 폭이 2px 쯤씩 다르다. 숫자만 길면 ID 로 보고 앞만 적는다
    who, tag = f"rows-{width}", {"team": "a"}
    server.write(*(AuditedChange("host.tags", "host", "h", {}, {"team": word}) for word in words), *(AuditedChange("host.tags", "host", "h", {}, {"TEAM" * 6: word}) for word in letters),
                 AuditedChange("host.tags", "host", "both", {}, {"note": "설명 " * 60, "n" * 64: "v" * 256}), actor=Actor("session", "u7", who))
    server.write(*(AuditedChange("host.tags", "host", word, {}, tag) for word in words), actor=Actor("session", "u7", who))
    for word in words:
        server.write(AuditedChange("host.tags", "host", "h", {}, tag), actor=Actor("api", "u7", f"{who} {word}"))
    for address in ("10.0.0.1", "192.168.100.200", "2001:db8::1:200", "2001:db8:1234:5678::200", "2001:db8:1234:5678:abcd:ef01:2345:6789"):
        server.write(AuditedChange("host.tags", "host", "h", {}, tag), actor=Actor("session", "u7", who, address))
    page = make_page(width=width)
    seen = []
    for number in range(1, 10):
        open_route(page, server.base, f"#/audit?actor={who}&page={number}")
        seen += zip(cut_lines(rows(page)), rows(page).evaluate_all("(rows) => rows.map((row) => !!row.querySelector('button'))"))
        metrics = page.evaluate(ROW_METRICS_JS)
        assert rows_over_two_lines(metrics) == []
        assert metrics["fits"] or width < 1360, "긴 이름이 열을 넓히지 않는다"
    assert len(seen) == 3 * len(words) + len(letters) + 6
    assert [cut for cut, unfolds in seen if cut and not unfolds] == []
    assert {(bool(cut), unfolds) for cut, unfolds in seen} >= {(True, True), (False, False)}, "두 경우가 모두 있어야 견줄 것이 있다"


def test_a_cut_name_is_whole_in_the_unfolded_row(server, make_page):
    actor = Actor("api", "u8", "unfold.tester (" + "야간 배포 " * 8 + ")", "2001:db8:1234:5678:abcd:ef01:2345:6789")
    target = "CVE-2026-31337 dpkg/linux-image-6.8.0-45-generic/amd64"
    server.write(AuditedChange("vulnerability.match", "vulnerability", target, {"status": "needs_review"}, {"status": "not_affected"}), actor=actor)
    windows = "DD311CA8-7190-2316-D984-1AAB4CCEC38D"
    server.write(AuditedChange("token.revoke", "token", "beef" * 8, {"name": "옛 서버", "role": "ingest"}), AuditedChange("host.delete", "host", windows, {"hostname": "WIN-OLD"}),
                 actor=Actor("session", "u8", "kim.minsu", "10.0.0.1"))
    page = make_page()
    detail = page.locator(".expanded-detail-row")
    shown(page, server.base, "vulnerability", target).get_by_role("button", name="모두 보기").click()
    expect(detail).to_have_text(f"사용자{actor.name}접속 주소{actor.address}대상{target}상태확인 필요 → 영향 없음 판정")
    for kind, number, brief, rest in (("token", "beef" * 8, "beefbeefAPI 토큰", "이름옛 서버권한수집 전용"), ("host", windows, "DD311CA8호스트", "호스트명WIN-OLD")):
        row = shown(page, server.base, kind, number)
        expect(row.locator(".audit-target")).to_have_text(f"{brief} · 이 대상의 기록")      # 알아볼 수 없는 번호는 앞만 적고, 펼치면 다 보인다
        expect(row.get_by_role("link")).to_have_text(["이 대상의 기록"])                    # 지운 것은 열어 볼 화면이 없다
        row.get_by_role("button", name="모두 보기").click()
        expect(detail).to_have_text(f"대상{number}{rest}")


def test_names_the_screen_does_not_know_are_shown_as_they_are(server, make_page):
    """새 서버가 더한 동작·대상·항목·값과, 객체의 기본 속성과 이름이 같은 태그."""
    server.write(AuditedChange("backup.restore", "backup", "b-1", None, {"snapshot": "2026-12", "constructor": {"nested": True}}), actor=Actor("robot", None, "미래"))
    server.write(AuditedChange("host.tags", "host", "proto-01", {"constructor": "a"}, {"toString": "b"}),
                 AuditedChange("vulnerability.match", "vulnerability", "CVE-2026-0003 dpkg/bash/amd64", {"match_source": "osv"}, {"match_source": "ghsa"}))
    page = make_page()
    row = shown(page, server.base, "backup", "b-1")
    for words in ("알 수 없음(backup.restore)", "알 수 없음(backup)", "알 수 없음(robot)", "알 수 없음(snapshot)2026-12", '{"nested":true}'):
        expect(row).to_contain_text(words)
    expect(shown(page, server.base, "vulnerability", "CVE-2026-0003 dpkg/bash/amd64")).to_contain_text("판정한 쪽자동 판정 · OSV → 알 수 없음(ghsa)")
    tags = shown(page, server.base, "host", "proto-01")
    expect(tags).to_contain_text("constructora → 없음")
    expect(tags).to_contain_text("toString없음 → b")
    assert page.problems == []


# --- 거르기 ---

def test_a_period_is_counted_in_the_days_of_the_browser(server, make_page):
    """12월 11일(서울)은 UTC 로 10일 15시부터 11일 15시 전까지다. 끝나는 날도 다 들어간다."""
    for tag, at in (("전날", "2026-12-10T14:59:59+00:00"), ("시작", "2026-12-10T15:00:00+00:00"), ("끝", "2026-12-11T14:59:59+00:00"), ("다음날", "2026-12-11T15:00:00+00:00")):
        server.write(AuditedChange("host.tags", "host", "period-01", {}, {"when": tag}), actor=Actor("session", "u2", "period.tester", "10.0.0.9"), at=datetime.fromisoformat(at))
    page = make_page(timezone_id="Asia/Seoul")
    open_route(page, server.base, "#/audit?actor=period.tester")
    expect(rows(page)).to_have_count(4)
    page.get_by_label("시작일").fill("2026-12-11")
    page.get_by_label("시작일").press("Enter")
    expect(rows(page)).to_have_count(3)
    page.get_by_label("종료일").fill("2026-12-11")
    page.get_by_label("종료일").press("Enter")
    expect(rows(page)).to_have_count(2)
    expect(rows(page).first).to_contain_text("2026-12-11 23:59")
    expect(rows(page).last).to_contain_text("2026-12-11 00:00")
    assert hash_query(page) == {"actor": ["period.tester"], "since": ["2026-12-11"], "until": ["2026-12-11"]}
    assert csv_query(page) == {"actor": ["period.tester"], "since": ["2026-12-10T15:00:00Z"], "until": ["2026-12-11T15:00:00Z"], "format": ["csv"]}
    page.get_by_label("종료일").fill("2026-12-01")
    page.get_by_label("종료일").press("Enter")
    expect(page.locator("#app .empty")).to_have_text("종료일이 시작일보다 빠릅니다. 날짜를 확인하세요.")


def test_person_action_and_target_narrow_the_list_and_the_csv(server, make_page):
    who = Actor("session", "u3", "Filter.Tester", "10.0.0.9")
    server.write(AuditedChange("vulnerability.match", "vulnerability", "CVE-1", {"status": None}, {"status": "confirmed"}),
                 AuditedChange("vulnerability.match.revert", "vulnerability", "CVE-1", {"status": "confirmed"}, {"status": None}),
                 AuditedChange("report.delete", "report", "3", {"model": "gpt"}), actor=who)
    server.write(AuditedChange("report.delete", "report", "4", {"model": "gpt"}))
    page = make_page()
    open_route(page, server.base, "#/audit")
    person = page.get_by_label("사용자", exact=True)
    person.fill("filter.tester")
    person.press("Enter")
    expect(rows(page)).to_have_count(3)
    expect(person).to_be_focused()
    choose_grid_option(page, "대상 종류", "취약점 판정")
    expect(rows(page)).to_have_count(2)
    choose_grid_option(page, "동작", "취약점 판정 변경")
    expect(rows(page)).to_have_count(1)                              # 이름이 이 동작으로 시작하는 '되돌리기'는 다른 동작이다
    expect(rows(page).first).to_contain_text("영향 확인")
    chosen = {"actor": ["filter.tester"], "action": ["vulnerability.match"], "target_type": ["vulnerability"]}
    assert hash_query(page) == chosen
    assert csv_query(page) == {**chosen, "format": ["csv"]}
    page.reload()
    settle(page)
    expect(grid_trigger(page, "동작", "취약점 판정 변경")).to_be_visible()
    expect(person).to_have_value("filter.tester")
    expect(rows(page)).to_have_count(1)
    person.fill("없는 사람")
    page.get_by_role("heading", name="감사 기록").click()               # 칸을 벗어나도 적용한다
    expect(page.locator("#app .empty")).to_have_text("조건에 맞는 감사 기록이 없습니다.")
    assert page.problems == []


def test_a_target_is_found_by_the_name_people_know(server, make_page):
    server.write(AuditedChange("host.delete", "host", "f00d" * 8, {"hostname": "retired.example.com"}),
                 AuditedChange("host.tags", "host", "f00d" * 8, {}, {"team": "ops"}))
    page = make_page()
    open_route(page, server.base, "#/audit")
    page.get_by_label("대상·내용 검색", exact=True).fill("RETIRED.example")
    expect(rows(page)).to_have_count(1)
    assert hash_query(page) == {"q": ["RETIRED.example"]}
    assert csv_query(page) == {"q": ["RETIRED.example"], "format": ["csv"]}
    rows(page).get_by_role("link", name="이 대상의 기록").click()
    expect(rows(page)).to_have_count(2)                              # 지운 서버의 지난 기록도 이어서 본다
    expect(page.locator(".chip")).to_contain_text("대상 f00df00d")


def test_a_search_for_a_word_only_the_table_uses_says_how_to_find_it(server, make_page):
    """기록에는 password, admin 으로 남고 표에는 비밀번호, 관리자로 보인다. 없다고만 하면 그런 변경이 없었던 줄 안다."""
    server.write(AuditedChange("user.update", "user", "u-reset", {}, {"password": "초기화"}))
    page = make_page()
    open_route(page, server.base, "#/audit?target_id=u-reset")
    expect(rows(page).first).to_contain_text("비밀번호")
    search = page.get_by_label("대상·내용 검색", exact=True)
    search.fill("비밀번호")
    expect(page.locator("#app .empty")).to_have_text(
        "조건에 맞는 감사 기록이 없습니다. '비밀번호', '관리자'처럼 표에서 바꿔 보여 주는 말로는 찾지 못합니다. 동작이나 대상을 골라 찾으세요.")
    search.fill("초기화")
    expect(rows(page)).to_have_count(1)


def test_a_target_leads_to_everything_that_happened_to_it(server, make_page):
    call(server.base, "/v1/hosts/web-02/tags", method="PUT", body={"step": "1"})
    call(server.base, "/v1/hosts/web-02/tags", method="PUT", body={"step": "2"})
    page = make_page()
    open_route(page, server.base, "#/audit")
    rows(page).filter(has=page.get_by_text("web-02.example.com")).first.get_by_role("link", name="이 대상의 기록").click()
    expect(page.locator(".chip")).to_contain_text("대상 web-02.example.com")
    expect(rows(page)).to_have_count(2)
    assert hash_query(page) == {"target_type": ["host"], "target_id": ["web-02"]}
    page.get_by_role("button", name="대상 필터 해제").click()
    expect(page.locator(".chip")).to_have_count(0)
    assert hash_query(page) == {"target_type": ["host"]}
    page.go_back()
    expect(page.locator(".chip")).to_contain_text("web-02")


def test_another_kind_of_target_drops_the_chosen_target(server, make_page):
    server.write(AuditedChange("host.tags", "host", "drop-01", {}, {"n": "1"}), AuditedChange("cluster.rename", "cluster", "drop-02", {"name": ""}, {"name": "운영"}),
                 actor=Actor("session", "u6", "drop.tester", ""))
    page = make_page()
    open_route(page, server.base, "#/audit?actor=drop.tester&target_type=host&target_id=drop-01")
    expect(rows(page)).to_have_count(1)
    choose_grid_option(page, "대상 종류", "클러스터")
    expect(rows(page)).to_contain_text(["drop-02"])
    assert hash_query(page) == {"actor": ["drop.tester"], "target_type": ["cluster"]}


def test_the_name_of_a_target_opens_its_screen(server, make_page):
    """이름을 받은 대상은 지금도 있다. 그 화면이 열려야 한다."""
    asset = call(server.base, "/v1/assets", method="POST", body={"asset_no": "A-100", "kind": "physical"})["id"]
    token = call(server.base, "/v1/tokens", method="POST", body={"name": "나스 백업", "role": "ingest", "host_id": "web-02"})["id"]
    admin, app = sign_in(server.base, "links.audit", "admin"), {"source": "dpkg", "name": "corp-app", "arch": "amd64"}
    call(server.base, "/v1/software-products/classification", admin, "PUT", {
        **app, "category": "business_app", "product_name": "corp-app", "publisher": "Example", "evidence": "업무에 쓰는 앱입니다"})
    batch = call(server.base, "/v1/software-request-batches", admin, "POST", {
        "host_id": "web-02", "purpose": "업무에 필요합니다", "items": [{**app, "version": "1.0"}]})
    request = batch["items"][0]
    call(server.base, f"/v1/software-requests/{request['id']}/actions", sign_in(server.base, "links.owner", "admin"), "POST",
         {"action": "request_changes", "reason": "용도를 자세히 적어 주세요", "expected_revision": request["revision"]})
    page = make_page()
    for kind, number, name, words in (("asset", asset, "A-100", "A-100"), ("token", token, "나스 백업", "나스 백업"),
                                      ("software_request", request["id"], "corp-app 1.0", request["request_no"]), ("software_request_batch", batch["id"], "web-02.example.com", batch["batch_no"])):
        shown(page, server.base, kind, number).get_by_role("link", name=name, exact=True).click()
        expect(page.get_by_role("heading", name="감사 기록", exact=True)).to_have_count(0)
        settle(page)
        expect(page.locator("#app")).to_contain_text(words)
        expect(page.locator("#app .error")).to_have_count(0)
    assert page.problems == []


def test_the_history_is_read_page_by_page(server, make_page):
    for number in range(60):
        server.write(AuditedChange("host.tags", "host", f"page-{number}", {}, {"n": str(number)}), actor=Actor("session", "u4", "page.tester", ""))
    page = make_page()
    open_route(page, server.base, "#/audit?actor=page.tester")
    expect(rows(page)).to_have_count(50)
    expect(page.locator(".grid-toolbar-count")).to_have_text("60건")
    expect(rows(page).first).to_contain_text("page-59")
    page.get_by_role("button", name="다음").click()
    expect(rows(page)).to_have_count(10)
    expect(rows(page).last).to_contain_text("page-0")
    person = page.get_by_label("사용자", exact=True)
    person.focus()
    person.press("Tab")                                              # 바꾸지 않고 지나친 칸은 보던 쪽을 바꾸지 않는다
    page.wait_for_timeout(200)
    assert hash_query(page) == {"actor": ["page.tester"], "page": ["2"]}
    choose_grid_option(page, "동작", "호스트 태그 변경")
    expect(rows(page)).to_have_count(50)                             # 조건을 바꾸면 첫 쪽부터 본다
    assert "page" not in hash_query(page)
    page.get_by_role("button", name="다음").click()
    expect(rows(page)).to_have_count(10)
    person.fill("PAGE.tester")
    person.press("Enter")
    expect(rows(page)).to_have_count(50)
    assert "page" not in hash_query(page)


def test_an_unreachable_server_can_be_asked_again(server, make_page):
    page = make_page()
    open_route(page, server.base, "#/audit")
    page.route("**/v1/audit?*", lambda route: route.abort())
    choose_grid_option(page, "대상 종류", "호스트")
    alert = page.locator("#app .error")
    expect(alert).to_contain_text(NET_DOWN)
    page.unroute("**/v1/audit?*")
    page.get_by_role("button", name="다시 시도").click()
    expect(alert).to_have_count(0)
    expect(grid_trigger(page, "대상 종류", "호스트")).to_be_visible()


# --- 권한과 뜻밖의 값 ---

@pytest.mark.parametrize("role, words", [("read", "관리자 권한으로 로그인해야 합니다"), ("request", "요청자 계정으로 볼 수 없는 화면입니다")])
def test_only_admins_see_the_history(server, make_page, role, words):
    page = make_page(token=sign_in(server.base, f"curious-{role}", role))
    asked = []
    page.on("request", lambda request: asked.append(request.url) if "/v1/audit" in request.url else None)
    page.goto(f"{server.base}/#/audit")
    expect(page.locator("#app")).to_contain_text(words)
    expect(page.locator("#nav").get_by_role("link", name="감사 기록")).to_have_count(0)
    assert asked == [] and page.problems == []


@pytest.mark.parametrize("width, scheme", [(1360, "light"), (1360, "dark"), (390, "light"), (390, "dark")])
def test_hostile_and_long_values_stay_text_inside_the_table(server, make_page, width, scheme):
    who = f"odd-{width}-{scheme}"
    server.write(AuditedChange("host.tags", "host", "h" * 128, {"<b>k</b>": '"\'><img src=x onerror=alert(1)>'}, {"<b>k</b>": "긴" * 250 + "\n둘째 줄", "k" * 64: "v"}),
                 AuditedChange("user.sessions_end", "user", "u5", after={"username": "<i>x</i>", "ended": [f"<script>{n}</script>, 10.0.0.{n}" for n in range(8)]}),
                 actor=Actor("session", "u5", f"{who} <img src=x onerror=alert(1)> " + "이름" * 60, "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"))
    page = make_page(width=width, scheme=scheme)
    open_route(page, server.base, f"#/audit?actor={who}")
    expect(rows(page)).to_have_count(2)
    for unfold in page.get_by_role("button", name="모두 보기").all():
        unfold.click()
    expect(page.locator(".expanded-detail-row")).to_have_count(2)
    expect(page.locator(".expanded-detail-row").last).to_contain_text("둘째 줄")
    assert page.locator(".expanded-detail-row dl").evaluate_all("(lists) => lists.filter((list) => list.scrollWidth > list.clientWidth).length") == 0
    assert page.locator("#app tbody :is(img, b, i, script)").count() == 0
    assert spilled_cells(page) == []
    assert_usable(page)
    assert page.problems == []


def test_the_menu_opens_the_history(server, make_page):
    page = make_page()
    open_route(page, server.base, "#/overview", expand_inventory=False)
    page.locator("#nav").get_by_role("link", name="감사 기록", exact=True).click()
    expect(page.get_by_role("heading", name="감사 기록", exact=True)).to_be_visible()
    assert page.title().startswith("감사 기록")
    assert page.request.get(f"{server.base}/icons.svg").text().count('id="audit"') == 1
