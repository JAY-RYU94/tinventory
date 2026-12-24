"""만료 전 갱신: 새 승인은 지금 승인이 끝나는 시각에 이어서 시작한다."""
from __future__ import annotations

from datetime import datetime

import pytest

from swinventory.server.repo import schema as S
from tests.server.approvals import office, product

DESK = product("CorpDesk")


@pytest.fixture
def site(repo, clock):
    return office(repo, clock)


def installed(site, host_id, name):
    """서버 화면의 설치 항목 하나."""
    return next(row for row in site.get("alice", f"/v1/hosts/{host_id}/software-summary")["items"] if row["name"] == name)


def move_to(site, timestamp):
    site.clock.now = datetime.fromisoformat(timestamp)


def test_a_renewal_continues_from_the_current_expiry_without_a_gap_or_an_overlap(site):
    first = site.approved("kim", "app1", DESK, days=40)["approvals"][0]
    assert site.submit("kim", "app1", DESK).status_code == 409, "아직 갱신할 때가 아니다"
    site.clock.advance(days=20)
    renewal = site.requested("kim", "app1", DESK)
    assert renewal["current_approval_until"] == first["valid_until"]
    assert site.submit("kim", "app1", DESK).status_code == 409, "갱신 신청이 이미 진행 중이다"
    site.assign(renewal["id"])
    response = site.approve("alice", renewal["id"], days=385)
    assert response.status_code == 200, response.text
    second = response.json()["approvals"][0]
    assert second["valid_from"] == first["valid_until"] and second["effective_state"] == "scheduled"
    row = installed(site, "app1", "CorpDesk")
    assert (row["approval_status"], row["approval_until"], row["renewable"]) == ("active", second["valid_until"], False)

    move_to(site, first["valid_until"])
    states = [site.request(request_id)["approvals"][0]["effective_state"] for request_id in (first["request_id"], renewal["id"])]
    assert states == ["expired", "active"], "만료 시각에 정확히 넘어간다"
    assert installed(site, "app1", "CorpDesk")["approval_status"] == "active"
    move_to(site, second["valid_until"])
    assert installed(site, "app1", "CorpDesk")["approval_status"] == "not_active"


@pytest.mark.parametrize("seconds_before_window, status", [(1, 409), (0, 201)])
def test_renewal_opens_thirty_days_before_the_expiry(site, seconds_before_window, status):
    approval = site.approved("kim", "app1", DESK, days=100)["approvals"][0]
    move_to(site, approval["valid_until"])
    site.clock.advance(days=-30, seconds=-seconds_before_window)
    assert installed(site, "app1", "CorpDesk")["renewable"] is (status == 201)
    response = site.submit("kim", "app1", DESK)
    assert response.status_code == status
    if status == 409:
        assert "30일 전부터" in response.json()["detail"]


@pytest.mark.parametrize("change", [lambda site: site.classify("CorpDesk", "os_package"), lambda site: site.post("alice", "/v1/software-preapprovals", DESK)],
                         ids=["reclassified", "centrally-allowed"])
def test_an_approval_that_is_no_longer_needed_can_not_be_renewed(site, change):
    site.approved("kim", "app1", DESK, days=10)
    assert installed(site, "app1", "CorpDesk")["renewable"] is True
    change(site)
    assert installed(site, "app1", "CorpDesk")["renewable"] is False and site.submit("kim", "app1", DESK).status_code in (409, 422)


def test_a_renewal_approved_after_the_expiry_starts_immediately(site):
    site.approved("kim", "app1", DESK, days=10)
    renewal = site.requested("kim", "app1", DESK)
    site.clock.advance(days=11)
    site.assign(renewal["id"])
    approval = site.approve("alice", renewal["id"], days=30).json()["approvals"][0]
    assert approval["effective_state"] == "active" and datetime.fromisoformat(approval["valid_from"]) == site.clock.now


def test_a_renewal_must_end_after_the_current_approval(site):
    current = site.approved("kim", "app1", DESK, days=10)["approvals"][0]
    renewal = site.requested("kim", "app1", DESK)
    site.assign(renewal["id"])
    refused = site.act("alice", renewal["id"], "approve", reason="확인했습니다.", approval_until=current["valid_until"])
    assert refused.status_code == 422 and "지금 승인이 끝나는 시각" in refused.json()["detail"]
    assert site.request(renewal["id"])["approvals"] == []


def test_only_one_of_two_renewals_is_approved(site):
    site.approved("kim", "app1", DESK, days=10)
    mine, other = site.requested("kim", "app1", DESK), site.requested("lee", "app1", DESK)
    for request in (mine, other):
        site.assign(request["id"])
    assert site.approve("alice", mine["id"], days=300).status_code == 200
    refused = site.approve("alice", other["id"], days=300)
    assert refused.status_code == 409 and "유효한 승인" in refused.json()["detail"]
    assert "approve" in site.request(other["id"])["blocked_actions"]


def renewed(site):
    current = site.approved("kim", "app1", DESK, days=10)
    renewal = site.requested("lee", "app1", DESK)
    site.assign(renewal["id"])
    assert site.approve("alice", renewal["id"], days=300).status_code == 200
    return current["id"], renewal["id"]


def test_cancelling_the_current_approval_also_cancels_the_scheduled_renewal(site):
    current, renewal = renewed(site)
    assert site.act("alice", current, "revoke_approval", reason="사용을 중지합니다.").status_code == 200
    for request_id in (current, renewal):
        request = site.request(request_id)
        assert request["approvals"][0]["effective_state"] == "revoked"
        assert (request["history"][-1]["action"], request["history"][-1]["reason"]) == ("revoke_approval", "사용을 중지합니다.")
    site.clock.advance(days=11)
    assert installed(site, "app1", "CorpDesk")["approval_status"] == "not_active", "취소한 승인이 갱신 시작 시각에 되살아나지 않는다"


def test_cancelling_a_scheduled_renewal_keeps_the_current_approval(site):
    current, renewal = renewed(site)
    assert "revoke_approval" in site.request(renewal)["allowed_actions"]
    assert site.act("alice", renewal, "revoke_approval", reason="갱신하지 않습니다.").status_code == 200
    row = installed(site, "app1", "CorpDesk")
    assert (row["approval_status"], row["approval_until"]) == ("active", site.request(current)["approvals"][0]["valid_until"])
    assert site.request(current)["approvals"][0]["effective_state"] == "active"


def test_an_approval_that_has_not_started_does_not_allow_the_software_yet(site):
    approval = site.approved("kim", "app1", DESK, days=20)["approvals"][0]
    with site.repo._engine.begin() as connection:
        connection.execute(S.software_approvals.update().values(valid_from=site.after(days=5)))
    assert installed(site, "app1", "CorpDesk")["approval_status"] == "not_active"
    assert site.request(approval["request_id"])["approvals"][0]["effective_state"] == "scheduled"
    site.clock.advance(days=5)
    assert installed(site, "app1", "CorpDesk")["approval_status"] == "active"
