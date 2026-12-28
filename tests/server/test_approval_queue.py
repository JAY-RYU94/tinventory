"""승인 큐: 어떤 방법으로 낸 신청이든 관리자의 큐·검색·기한 초과 목록에 나타난다."""
from __future__ import annotations

import json

import pytest
from sqlalchemy import insert, text

from swinventory.server.repo import schema as S
from swinventory.server.repo.sql import SqlInventoryRepository
from swinventory.server.repo.sql_approval_status import shown_requests
from tests.server.approvals import office, product
from tests.server.conftest import dpkg

QUEUE = "/v1/software-request-batches"
DESK, NOTES = product("CorpDesk"), product("CorpNotes", "2.0")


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
    assert queued(site, scope="assigned") == []
    for term in ("corpdesk", "app1.example", "kim"):
        assert queued(site, q=term) == [("app1", 1, "submitted")], term
    (request,) = site.get("alice", "/v1/software-requests")["items"]
    site.assign(request["id"], days=1)
    assert queued(site, scope="overdue") == []
    site.clock.advance(days=2)
    assert queued(site, scope="overdue") == [("app1", 1, "reviewing")]
    assert site.act("alice", request["id"], "reject", reason="필요하지 않습니다.").status_code == 200
    [batch] = site.get("alice", QUEUE)["items"]
    assert (batch["status"], batch["due_at"]) == ("rejected", None) and queued(site, scope="overdue") == []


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


# --- 찾기와 거르기 ---

@pytest.mark.parametrize("scope", ["all", "pending", "assigned", "overdue"])
def test_my_assignments_are_filtered_in_every_scope(site, scope):
    for host_id, assignee in (("app1", "alice"), ("app2", "bob")):
        site.assign(site.requested("kim", host_id, DESK)["id"], to=assignee, days=1)
    site.clock.advance(days=2)
    assert len(queued(site, scope=scope)) == 2
    assert queued(site, scope=scope, assigned_to_me=True) == [("app1", 1, "reviewing")]


def test_the_number_given_to_the_requester_finds_the_request(site):
    site.requested("lee", "app1", NOTES)
    batch = site.submit("kim", "app1", DESK, NOTES).json()
    desk, notes = batch["items"]
    for term in (notes["request_no"], notes["request_no"].lower(), f" {batch['batch_no']} "):
        assert [row["id"] for row in site.get("alice", QUEUE, q=term)["items"]] == [batch["id"]], term
    for term in ("SW-99999999999999999999", "SWB-99999999999999999999", f"x{notes['request_no']}"):
        assert site.get("alice", QUEUE, q=term)["total"] == 0, term

    assert site.act("kim", desk["id"], "withdraw").status_code == 200
    assert site.get("alice", QUEUE, q=desk["request_no"], status="submitted")["total"] == 0, "번호와 상태는 같은 신청에서 본다"
    assert site.get("alice", QUEUE, q=notes["request_no"], status="submitted")["total"] == 1


def test_the_name_and_the_impact_are_looked_for_in_the_same_request(site):
    """한 묶음에 든 신청의 보안 영향은 서로 다르다. 이름이 맞는 신청과 영향이 맞는 신청이 따로 있으면 찾는 묶음이 아니다."""
    site.submit("kim", "app1", DESK, NOTES)
    site.repo.fill_vulnerabilities([{"cve_id": "CVE-2026-1000", "description": "", "references": []}])
    judged = site.client.put("/v1/vulnerabilities/matches", headers=site.headers("alice"), json={
        "cve_id": "CVE-2026-1000", "source": "dpkg", "name": "CorpDesk", "arch": "amd64", "status": "not_affected", "evidence": "쓰지 않는 기능입니다."})
    assert judged.status_code == 200, judged.text
    for q, impact, total in (("corpdesk", "not_affected", 1), ("corpnotes", "not_affected", 0), ("corpnotes", "not_assessed", 1), ("corpdesk", "not_assessed", 0)):
        assert site.get("alice", QUEUE, q=q, security_impact=impact)["total"] == total, (q, impact)


def test_a_request_is_found_by_the_package_and_by_the_product_shown(site):
    """화면에 보이는 제품 이름은 패키지 이름과 다를 수 있다. 어느 쪽으로 찾아도 그 묶음만 나온다."""
    site.classify("CorpDesk", shown="업무 편집기 Pro")
    site.requested("lee", "app1", NOTES)
    batch = site.submit("kim", "app2", DESK).json()
    for term in ("corpdesk", "편집기 PRO"):
        assert [row["id"] for row in site.get("alice", QUEUE, q=term)["items"]] == [batch["id"]], term


def test_a_server_whose_name_looks_like_a_request_number_is_found_too(site):
    site.install("sw-000099", dpkg("CorpDesk", "1.0"))
    site.requested("alice", "sw-000099", DESK)
    assert queued(site, q="sw-000099") == [("sw-000099", 1, "submitted")]


def test_a_batch_found_by_its_server_still_has_to_match_the_other_filters(site):
    site.requested("kim", "app1", DESK)
    assert queued(site, q="app1.example", status="submitted") == [("app1", 1, "submitted")]
    assert queued(site, q="app1.example", status="approved") == []


def test_a_request_in_progress_is_shown_before_a_newer_finished_one(site):
    def shown(who):
        [row] = [row for row in site.get(who, "/v1/hosts/app1/software-summary")["items"] if row["name"] == "CorpDesk"]
        return row["request_id"], row["request_no"], row["request_status"], row["batch_id"]

    def expected(request, status):
        return request["id"], request["request_no"], status, request["batch_id"]

    first = site.requested("kim", "app1", DESK)
    site.clock.advance(minutes=1)
    second = site.requested("lee", "app1", DESK)
    assert site.act("lee", second["id"], "withdraw").status_code == 200
    assert shown("alice") == shown("kim") == expected(first, "submitted")
    assert shown("lee") == expected(second, "withdrawn"), "요청자에게는 본인 신청만 보인다"
    assert site.act("kim", first["id"], "withdraw").status_code == 200
    assert shown("alice") == expected(second, "withdrawn"), "모두 끝났으면 가장 최근 신청이다"


@pytest.mark.parametrize("path", ("/v1/software-requests", QUEUE))
def test_a_request_approved_while_the_list_is_read_does_not_mix_two_moments(file_repo, clock, path):
    """보안 영향을 판정한 신청은 다른 조건을 다시 걸지 않고 읽는다. 그 사이에 승인하면, 검토 중인 것만 고른 목록에 승인한 신청이 나온다."""
    site = office(file_repo, clock)
    waiting = site.requested("kim", "app1", DESK)
    site.assign(waiting["id"])
    approving = site.approve_after("vulnerability_feed_status", waiting["id"], days=30)  # 판정하며 마지막에 읽는 표다

    def reviewing():
        page = site.get("alice", path, status="reviewing", security_impact="not_assessed")
        return page["total"], [row["status"] for row in page["items"]]

    assert reviewing() == (1, ["reviewing"])
    approving.join(30)
    assert reviewing() == (0, []) and site.request(waiting["id"])["status"] == "approved"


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
    [batch] = site.get("alice", QUEUE)["items"]
    assert (batch["purpose"], batch["created_at"], batch["requester_name"]) == ("예전에 낸 신청입니다.", STORED_AT, "kim")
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


def test_twice_the_requests_take_twice_the_work(site, steps_taken):
    """신청이 두 배일 때 묶음마다 모든 신청을 다시 훑으면 네 배가 된다."""
    def work_with_more_requests():
        for _ in range(100):
            store_without_batch(site, ["app1"], "withdrawn")
        upgrade(site)
        return steps_taken(lambda: site.get("alice", QUEUE))

    before, after = work_with_more_requests(), work_with_more_requests()
    assert after < before * 2.5, (before, after)


@pytest.mark.parametrize("requester", [None, "kim"])
def test_only_the_requests_of_the_given_servers_are_read(site, requester):
    """서버 하나를 여는 데 모든 서버의 신청을 읽으면, 답은 같아도 신청이 쌓일수록 모든 서버의 화면이 늦어진다."""
    for host_id in ("app1", "app2"):
        site.requested("kim", host_id, DESK)
    with site.repo._engine.connect() as c:
        shown = shown_requests(c, ["app1"], requester and site.ids[requester])
    assert [host_id for host_id, *_ in shown] == ["app1"]
