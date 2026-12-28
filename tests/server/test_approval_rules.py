"""신청할 수 있는 조건과 신청 뒤의 처리 규칙."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import delete, insert, text

from swinventory.common.models import PackageRecord
from swinventory.server.repo import schema as S
from tests.server.access import create_user
from tests.server.approvals import office, product
from tests.server.conftest import TEST_DB_URL, dpkg

DESK = product("CorpDesk")
PURPOSE = "고객 문서를 작성합니다."


@pytest.fixture
def site(repo, clock):
    return office(repo, clock)


# --- 신청 조건은 대상 서버에서 본다 ---

@pytest.mark.parametrize("elsewhere, here, status", [("library", "application", 201), ("application", "library", 422)])
def test_the_requested_server_decides_whether_software_can_be_requested(site, elsewhere, here, status):
    for host_id, package_type in (("a-first", elsewhere), ("z-target", here)):
        site.install(host_id, PackageRecord("dpkg", "report-tool", "3.1", "amd64", package_type=package_type))
    tool = product("report-tool", "3.1")
    assert site.submit("alice", "z-target", tool).status_code == status
    request = {**tool, "host_ids": ["z-target"], "purpose": PURPOSE}
    assert site.post("bob", "/v1/software-requests", request).status_code == status


def test_an_administrator_classification_overrides_the_reported_type(site):
    site.install("lib1", PackageRecord("dpkg", "report-tool", "3.1", "amd64", package_type="library"))
    site.classify("report-tool")
    assert site.submit("alice", "lib1", product("report-tool", "3.1")).status_code == 201


def test_the_saved_classification_can_be_read_back_and_edited(site):
    """제품 목록을 거치지 않은 화면도 지금 저장된 값에서 이어서 고친다."""
    site.install("lib1", PackageRecord("dpkg", "report-tool", "3.1", "amd64", package_type="application"))
    path, tool = "/v1/software-products/classification", {"source": "dpkg", "name": "report-tool", "arch": "amd64"}
    assert site.get("read", path, **tool) is None
    for category in ("needs_review", "business_app"):
        site.classify("report-tool", category)
    saved = site.get("read", path, **tool)
    assert {key: saved[key] for key in ("category", "product_name", "publisher", "evidence")} == {
        "category": "business_app", "product_name": "report-tool", "publisher": "Example", "evidence": "제품과 사용 범위를 확인했습니다."}
    edited = {**tool, "category": "needs_review", "evidence": "다시 확인합니다."}
    responses = [site.client.put(path, headers=site.headers("alice"), json={**edited, "expected_revision": revision}).status_code
                 for revision in (None, saved["revision"])]
    assert responses == [409, 200]
    assert site.get("read", path, **{**tool, "arch": ""}) is None, "아키텍처가 다르면 다른 제품이다"


def test_a_classification_sent_again_after_its_answer_was_lost_is_not_someone_elses_change(site):
    site.install("lib1", PackageRecord("dpkg", "report-tool", "3.1", "amd64", package_type="application"))
    path, tool = "/v1/software-products/classification", {"source": "dpkg", "name": "report-tool", "arch": "amd64"}
    history = lambda: len(site.get("read", "/v1/software-classification-history", **tool))  # noqa: E731

    def save(category, **seen):
        return site.client.put(path, headers=site.headers("alice"), json={**tool, "category": category, "evidence": "구매팀이 씁니다.", **seen})

    saved, again, other = (save(category) for category in ("business_app", "business_app", "needs_review"))
    assert (saved.status_code, again.status_code, other.status_code) == (200, 200, 409), again.text
    assert again.json() == saved.json() == site.get("read", path, **tool) and history() == 1
    assert save("business_app", expected_revision=again.json()["revision"]).status_code == 200 and history() == 2    # 지금 분류를 보고 다시 확인한 것이다


# --- 보완 요청과 재제출 ---

@pytest.fixture
def waiting(site):
    """보완을 요청한 신청. 담당은 alice, 처리 기한은 하루 뒤다."""
    request = site.requested("kim", "app1", DESK)
    site.assign(request["id"], days=1)
    assert site.act("alice", request["id"], "request_changes", reason="사용 목적을 더 적어 주세요.").status_code == 200
    return request["id"]


@pytest.mark.parametrize("who", ["lee", "bob"])
def test_only_the_requester_can_withdraw_or_resubmit(site, waiting, who):
    """lee 는 같은 서버를 맡은 다른 요청자이고 bob 은 관리자다. 신청 하나로도, 묶음으로도 남의 신청은 건드리지 못한다."""
    before = site.request(waiting)
    for action, fields in (("withdraw", {}), ("resubmit", {"purpose": PURPOSE})):
        assert site.act(who, waiting, action, **fields).status_code == 404
        as_batch = {"action": action, "items": [{"request_id": waiting, "expected_revision": before["revision"]}], **fields}
        assert site.post(who, f"/v1/software-request-batches/{before['batch_id']}/actions", as_batch).status_code == 404
    assert site.request(waiting) == before
    assert site.act("kim", waiting, "withdraw").status_code == 200


def test_reassigning_keeps_waiting_for_the_requester(site, waiting):
    site.assign(waiting, to="bob")
    request = site.request(waiting)
    assert (request["status"], request["assignee_name"]) == ("needs_changes", "bob")
    assert "approve" not in request["allowed_actions"] and site.approve("alice", waiting, 30).status_code == 409, "보완을 받기 전에는 승인할 수 없다"
    resubmitted = site.act("kim", waiting, "resubmit", purpose=PURPOSE)
    assert resubmitted.status_code == 200 and resubmitted.json()["status"] == "submitted"


@pytest.mark.parametrize("who", ["요청자", "비활성 관리자", "없는 계정"])
def test_only_an_active_administrator_can_be_assigned(site, who):
    """처리할 수 없는 사람에게 맡기면 신청이 거기서 멈춘다."""
    left = create_user(site.client, "left", "admin")["id"]
    assert site.client.patch(f"/v1/users/{left}", headers=site.headers("alice"), json={"active": False}).status_code == 200
    before = site.request(site.requested("kim", "app1", DESK)["id"])
    assignee = {"요청자": site.ids["kim"], "비활성 관리자": left, "없는 계정": "0" * 32}[who]
    refused = site.act("alice", before["id"], "assign", assignee_id=assignee, due_at=site.after(days=3))
    assert refused.status_code == 422 and "활성 관리자" in refused.json()["detail"]
    assert site.request(before["id"]) == before


def test_assigning_a_whole_batch_starts_the_review_only_for_items_that_do_not_wait(site):
    batch = site.submit("kim", "app1", DESK, product("CorpNotes", "2.0")).json()
    first, second = (item["id"] for item in batch["items"])
    assert site.act("alice", first, "request_changes", reason="사용 목적을 더 적어 주세요.").status_code == 200
    assigned = site.post("alice", f"/v1/software-request-batches/{batch['id']}/actions", {
        "action": "assign", "assignee_id": site.ids["bob"], "due_at": site.after(days=3),
        "items": [{"request_id": first, "expected_revision": 2}, {"request_id": second, "expected_revision": 1}]})
    assert [(item["status"], item["assignee_name"]) for item in assigned.json()["items"]] == [("needs_changes", "bob"), ("reviewing", "bob")]


def _uninstall(site):
    site.install("app1", dpkg("CorpNotes", "2.0"))


def _reclassify(site):
    site.classify("CorpDesk", "development_dependency")


def _allow_centrally(site):
    site.preapprove(DESK)


@pytest.mark.parametrize("change, reason", [(_uninstall, "설치되어"), (_reclassify, "개발 라이브러리"), (_allow_centrally, "사전 허용")])
def test_a_resubmission_meets_the_conditions_of_a_new_request(site, waiting, change, reason):
    change(site)
    assert site.submit("kim", "app1", DESK).status_code in (403, 409, 422), "새로 신청해도 거절된다"
    request = site.request(waiting, who="kim")
    assert reason in request["blocked_actions"]["resubmit"] and "resubmit" not in request["allowed_actions"]
    refused = site.act("kim", waiting, "resubmit", purpose=PURPOSE)
    assert refused.status_code == 409 and reason in refused.json()["detail"]
    assert site.request(waiting)["status"] == "needs_changes"
    assert site.act("kim", waiting, "withdraw").status_code == 200


def test_a_request_for_a_server_taken_away_cannot_be_resubmitted(site, waiting, monkeypatch):
    """할당을 풀면 그 서버의 신청은 보이지 않는다. 신청을 찾은 바로 뒤에 풀렸어도 잠금 안에서 할당을 다시 본다."""
    site.allow_hosts("kim", "app2")
    assert site.act("kim", waiting, "resubmit", purpose=PURPOSE).status_code == 404
    monkeypatch.setattr(site.repo, "visible_to", lambda host_ids: site.repo)        # 찾을 때는 아직 할당돼 있었다
    refused = site.act("kim", waiting, "resubmit", purpose=PURPOSE)
    assert refused.status_code == 409 and "범위" in refused.json()["detail"]
    assert site.request(waiting)["status"] == "needs_changes"


def test_an_administrator_resubmits_without_a_host_scope(site):
    request = site.requested("bob", "app1", DESK)
    assert site.act("alice", request["id"], "request_changes", reason="사용 목적을 더 적어 주세요.").status_code == 200
    assert site.act("bob", request["id"], "resubmit", purpose=PURPOSE).status_code == 200


@pytest.mark.parametrize("days", [1, 2])
def test_a_resubmission_is_not_overdue_on_arrival(site, waiting, days):
    site.clock.advance(days=days)
    request = site.act("kim", waiting, "resubmit", purpose=PURPOSE).json()
    assert request["due_at"] is None and request["history"][-1]["detail"]["due_at"] is None
    assert site.get("alice", "/v1/software-request-batches", scope="overdue")["total"] == 0


def test_a_resubmission_keeps_a_due_date_that_has_not_passed(site, waiting):
    due_at = site.request(waiting)["due_at"]
    request = site.act("kim", waiting, "resubmit", purpose=PURPOSE).json()
    assert request["due_at"] == due_at and "due_at" not in request["history"][-1]["detail"]


@pytest.mark.parametrize("due_at, reason", [(None, "입력하세요"), ("", "입력하세요"), ("2026-12-01T09:00:00", "시간대"), ("2026-12-01", "시간대"),
                                            ("2026-13-01T09:00:00Z", "날짜와 시간"), ("2026-11-05T00:00:00Z", "현재 이후")])
def test_a_deadline_must_be_a_real_time_in_the_future(site, due_at, reason):
    request = site.requested("kim", "app1", DESK)
    refused = site.act("alice", request["id"], "assign", assignee_id=site.ids["alice"], due_at=due_at)
    assert refused.status_code == 422 and reason in refused.json()["detail"], refused.text
    assert site.request(request["id"])["status"] == "submitted"


# --- 승인을 저장하기 직전의 확인 ---

def _uninstalled(site, connection, request):
    connection.execute(delete(S.installed_packages).where(S.installed_packages.c.name == "CorpDesk"))


def _reclassified(site, connection, request):
    connection.execute(S.software_classifications.update().values(category="os_package"))


def _approved_elsewhere(site, connection, request):
    connection.execute(insert(S.software_approvals).values(**DESK, request_id=request["id"], host_id="app1", state="active",
        valid_from=request["created_at"], valid_until=site.after(days=5), decided_by=site.ids["bob"], reason="", end_reason=""))


@pytest.mark.parametrize("change", [_uninstalled, _reclassified, _approved_elsewhere])
def test_an_approval_is_not_saved_when_the_server_changes_after_the_decision(site, monkeypatch, change):
    request = site.requested("kim", "app1", DESK)
    site.assign(request["id"])
    save = site.repo.update_software_request_batch

    def interrupted(*args):  # 수집은 승인과 다른 잠금을 쓰므로 결정을 계산한 뒤에도 설치가 바뀔 수 있다
        with site.repo._conn(write=True) as connection:
            change(site, connection, request)
        return save(*args)

    monkeypatch.setattr(site.repo, "update_software_request_batch", interrupted)
    assert site.approve("alice", request["id"], days=30).status_code == 409
    assert (site.request(request["id"])["status"], site.request(request["id"])["approvals"]) == ("reviewing", [])


# --- 서버를 지우는 요청과 겹칠 때 ---

postgres_only = pytest.mark.skipif(not (TEST_DB_URL or "").startswith("postgresql"), reason="행 잠금은 PostgreSQL 에만 있다")


def _wait_until_someone_waits_for_me(repo) -> None:
    waiting = text("SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))")
    deadline = time.monotonic() + 20
    with repo._conn() as connection:
        while not connection.scalar(waiting):
            assert time.monotonic() < deadline, "나중에 온 요청이 먼저 온 요청을 기다리지 않는다"
            time.sleep(0.02)


def _overlap(site, monkeypatch, step, first, second):
    """first 를 저장소의 step 이 끝난 자리에 세워 두고 second 를 부른다. second 는 first 가 끝나기를 기다려야 한다."""
    original, reached = getattr(site.repo, step), threading.Event()

    def paused(*args):
        result = original(*args)
        reached.set()
        _wait_until_someone_waits_for_me(site.repo)
        return result

    monkeypatch.setattr(site.repo, step, paused)
    with ThreadPoolExecutor() as pool:
        running = pool.submit(first)
        assert reached.wait(30), running.result(1)
        waiting = pool.submit(second)
        return running.result(60), waiting.result(60)


def _deletion(site):
    headers = site.headers("alice")
    return lambda: site.client.delete("/v1/hosts/app1", headers=headers, params={"close_requests": True}).status_code


@postgres_only
@pytest.mark.parametrize("step", ["_check_approvals", "update_software_request_batch"])
def test_a_server_deleted_while_an_approval_is_being_saved_keeps_no_approval(site, monkeypatch, step):
    request = site.requested("kim", "app1", DESK)
    site.assign(request["id"])
    assert _overlap(site, monkeypatch, step, lambda: site.approve("alice", request["id"], 30).status_code, _deletion(site)) == (200, 200)
    assert [row["effective_state"] for row in site.request(request["id"])["approvals"]] == ["revoked"]


@postgres_only
def test_a_server_deleted_while_a_request_is_being_saved_closes_that_request(site, monkeypatch):
    request = {**DESK, "host_ids": ["app1", "app2"], "purpose": PURPOSE}
    created, deleted = _overlap(site, monkeypatch, "create_software_request_batches", lambda: site.post("bob", "/v1/software-requests", request), _deletion(site))
    assert (created.status_code, deleted) == (201, 200)
    closed, kept = (site.request(item["id"]) for item in created.json()["requests"])
    assert (closed["status"], closed["history"][-1]["action"], kept["status"]) == ("withdrawn", "host_deleted", "submitted")


@postgres_only
def test_a_request_for_a_server_that_is_being_deleted_is_refused(site, monkeypatch):
    site.headers("kim")
    deleted, refused = _overlap(site, monkeypatch, "close_host_requests", _deletion(site), lambda: site.submit("kim", "app1", DESK))
    assert (deleted, refused.status_code) == (200, 422) and "설치되어" in refused.json()["detail"]
    assert site.get("alice", "/v1/software-requests")["total"] == 0


# --- 본인 승인 ---

def test_requesters_can_not_approve_their_own_request_when_duties_are_separated(repo, clock):
    site = office(repo, clock, allow_self_approval=False)
    request = site.requested("alice", "app1", DESK)
    site.assign(request["id"])
    refused = site.approve("alice", request["id"], days=30)
    assert refused.status_code == 409 and "본인" in refused.json()["detail"]
    assert "본인" in site.request(request["id"])["blocked_actions"]["approve"]
    batch = f"/v1/software-request-batches/{request['batch_id']}"
    revision = site.request(request["id"])["revision"]
    assert site.post("alice", f"{batch}/actions", {"action": "approve", "reason": "확인했습니다.", "approval_until": site.after(days=30),
                                                   "items": [{"request_id": request["id"], "expected_revision": revision}]}).status_code == 409
    assert "approve" in site.request(request["id"], who="bob")["allowed_actions"]
    approved = site.approve("bob", request["id"], days=30)
    assert approved.status_code == 200 and "self_approved" not in approved.json()["history"][-1]["detail"]


def test_the_shared_token_does_not_hide_who_requested_when_duties_are_separated(site):
    """공용 관리자 토큰으로 신청하고 자기 계정으로 승인하는 길. 막기 전에 낸 신청도 승인할 수 없다."""
    waiting, reviewing = site.requested("admin", "app1", DESK), site.requested("admin", "app2", DESK)
    assert site.act("alice", waiting["id"], "request_changes", reason="사용 목적을 더 적어 주세요.").status_code == 200
    site.assign(reviewing["id"])
    site.restart(allow_self_approval=False)
    for refused in (site.submit("admin", "app1", product("CorpNotes", "2.0")), site.act("admin", waiting["id"], "resubmit", purpose=PURPOSE)):
        assert refused.status_code == 409 and "개인 계정으로 로그인해" in refused.json()["detail"]
    for admin in ("alice", "bob"):
        refused = site.approve(admin, reviewing["id"], days=30)
        assert refused.status_code == 409 and refused.json()["detail"] == site.request(reviewing["id"])["blocked_actions"]["approve"]
        assert "공용 관리자 토큰" in refused.json()["detail"]
    assert site.act("admin", waiting["id"], "withdraw").status_code == site.act("alice", reviewing["id"], "reject", reason="다시 신청하세요.").status_code == 200


def test_self_approval_is_marked_in_the_history_and_the_audit_log(site):
    mine = site.approved("alice", "app1", DESK, days=30)
    assert mine["history"][-1]["detail"]["self_approved"] is True
    entry = site.get("alice", "/v1/audit", action="request.approve")["items"][0]
    assert entry["detail"]["after"]["self_approved"] is True
    other = site.approved("kim", "app2", DESK, days=30)
    assert "self_approved" not in other["history"][-1]["detail"]
