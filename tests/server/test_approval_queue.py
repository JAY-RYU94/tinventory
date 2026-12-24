"""승인 큐: 어떤 방법으로 낸 신청이든 관리자의 큐·검색·기한 초과 목록에 나타난다."""
from __future__ import annotations

import json

import pytest
from sqlalchemy import insert, text

from swinventory.server.repo import schema as S
from swinventory.server.repo.sql import SqlInventoryRepository
from tests.server.approvals import office, product
from tests.server.conftest import dpkg

QUEUE = "/v1/software-request-batches"
DESK = product("CorpDesk")


@pytest.fixture
def site(repo, clock):
    return office(repo, clock)


def single(site, who, *host_ids, item=DESK):
    return site.post(who, "/v1/software-requests", {**item, "host_ids": list(host_ids), "purpose": "업무에 필요한 앱입니다."})


def queued(site, **params):
    return [(row["host_id"], row["item_count"], row["status"]) for row in site.get("alice", QUEUE, **params)["items"]]


def test_single_requests_are_in_the_queue_the_search_and_the_overdue_list(site):
    assert single(site, "kim", "app1").status_code == 201
    assert queued(site, scope="all") == queued(site, scope="pending") == [("app1", 1, "submitted")]
    for term in ("corpdesk", "app1.example", "kim"):
        assert queued(site, q=term) == [("app1", 1, "submitted")], term
    (request,) = site.get("alice", "/v1/software-requests")["items"]
    site.assign(request["id"], days=1)
    assert queued(site, scope="overdue") == []
    site.clock.advance(days=2)
    assert queued(site, scope="overdue") == [("app1", 1, "reviewing")]


def test_a_request_for_several_servers_is_handled_per_server(site):
    created = single(site, "kim", "app2", "app1")
    assert created.status_code == 201
    assert sorted(queued(site)) == [("app1", 1, "submitted"), ("app2", 1, "submitted")]
    requests = {request["hosts"][0]["host_id"]: request for request in created.json()["requests"]}
    assert requests.keys() == {"app1", "app2"} and all(len(request["hosts"]) == 1 for request in requests.values())
    assert {request["status"] for request in requests.values()} == {"submitted"} and requests["app1"]["history"][0]["action"] == "submit"

    assert site.act("alice", requests["app1"]["id"], "reject", reason="이 서버에는 필요하지 않습니다.").status_code == 200
    assert site.request(requests["app2"]["id"])["status"] == "submitted", "서버마다 따로 결정한다"
    batch = site.get("kim", f"{QUEUE}/{requests['app2']['batch_id']}")
    assert [item["id"] for item in batch["items"]] == [requests["app2"]["id"]]


@pytest.mark.parametrize("hosts, status", [(("app1", "bare"), 422), (("app1", "unknown"), 422)], ids=["not-installed", "unregistered"])
def test_nothing_is_accepted_when_one_of_the_servers_is_not_eligible(site, hosts, status):
    site.install("bare", dpkg("bash", "5.2"))
    refused = single(site, "alice", *hosts)
    assert refused.status_code == status and hosts[1] in refused.json()["detail"], "어느 서버가 문제인지 알려 준다"
    assert queued(site) == [] and site.get("alice", "/v1/software-requests")["total"] == 0


# --- 묶음이 없던 때에 저장한 신청 ---

STORED_AT, STORED_UNTIL = "2026-10-01T00:00:00.000000Z", "2027-06-01T00:00:00.000000Z"


def store_without_batch(site, host_ids, status) -> int:
    """신청 하나가 서버 여러 대를 가리키고 묶음에는 들어 있지 않은 옛 행."""
    with site.repo._engine.begin() as c:
        request_id = c.execute(insert(S.software_requests).values(**DESK, product_name="CorpDesk", purpose="예전에 낸 신청입니다.",
            requester_id=site.ids["kim"], status=status, revision=2, created_at=STORED_AT, updated_at=STORED_AT)).inserted_primary_key[0]
        c.execute(insert(S.software_request_hosts), [{"request_id": request_id, "host_id": host_id} for host_id in host_ids])
        c.execute(insert(S.software_request_events).values(request_id=request_id, actor_id=site.ids["kim"], action="submit", from_status=None,
            to_status="submitted", detail=json.dumps({"host_ids": host_ids}), revision=1, occurred_at=STORED_AT))
        if status == "approved":
            c.execute(insert(S.software_approvals), [dict(DESK, request_id=request_id, host_id=host_id, state="active", valid_from=STORED_AT,
                valid_until=STORED_UNTIL, decided_by=site.ids["alice"], reason="확인했습니다.", ended_at=None, end_reason="") for host_id in host_ids])
    return request_id


def upgrade(site):
    with site.repo._engine.begin() as c:
        c.execute(text("DELETE FROM schema_migrations"))
    SqlInventoryRepository(site.repo._engine)


def test_requests_stored_before_batches_appear_in_the_queue(site):
    waiting = store_without_batch(site, ["app1"], "submitted")
    assert queued(site) == []
    for _ in range(2):  # 다시 기동해도 늘어나지 않는다
        upgrade(site)
        assert queued(site) == queued(site, scope="pending", q="kim") == [("app1", 1, "submitted")]
    request = site.request(waiting)
    assert request["request_no"] == f"SW-{waiting:06d}" and [event["action"] for event in request["history"]] == ["submit"]
    site.assign(waiting)
    assert site.approve("alice", waiting, days=30).status_code == 200


def test_a_stored_request_for_several_servers_is_split_with_its_history_and_approvals(site):
    original = store_without_batch(site, ["app2", "app1"], "approved")
    upgrade(site)
    assert sorted(queued(site)) == [("app1", 1, "approved"), ("app2", 1, "approved")]
    split = {row["host_id"]: site.get("alice", f"{QUEUE}/{row['id']}")["items"][0] for row in site.get("alice", QUEUE)["items"]}
    assert split["app1"]["id"] == original != split["app2"]["id"]
    for host_id, request in split.items():
        assert [host["host_id"] for host in request["hosts"]] == [host_id] == [approval["host_id"] for approval in request["approvals"]]
        assert (request["purpose"], request["created_at"], request["requester_name"]) == ("예전에 낸 신청입니다.", STORED_AT, "kim")
        first, last = request["history"]
        assert first["action"] == "submit" and (last["action"], last["actor_name"]) == ("split", "서버") and f"SW-{original:06d}" in last["reason"]

    assert site.act("alice", split["app2"]["id"], "revoke_approval", reason="사용을 중지합니다.").status_code == 200
    state = {host_id: {row["name"]: row["approval_status"] for row in site.get("alice", f"/v1/hosts/{host_id}/software-summary")["items"]}
             for host_id in split}
    assert (state["app1"]["CorpDesk"], state["app2"]["CorpDesk"]) == ("active", "not_active")
