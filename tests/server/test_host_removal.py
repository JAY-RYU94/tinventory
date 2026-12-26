"""호스트 삭제와 보존 기간 정리: 딸린 행은 모두 지우고, 신청·승인 이력은 남긴다. 신청이나 승인이 걸린 호스트는 묻지 않고 지우지 않는다."""
from __future__ import annotations

import json

import pytest
from sqlalchemy import Boolean, Integer, func, insert, select

from swinventory.server.cli import main
from swinventory.server.repo import schema as S
from tests.server.conftest import make_snapshot
from tests.server.test_api import AD, ING
from tests.server.test_software_request_batches import _batch_body, _setup, _user, client  # noqa: F401 - client 는 fixture 다

DELETED = "대상 서버가 삭제되었습니다."
LINKED = {"detail": "SW 신청 범위 또는 신청·승인 이력이 연결된 호스트는 삭제할 수 없습니다.", "code": "host_has_requests"}


def _references(table, target) -> list:
    return [column for column in table.columns if any(key.column.table is target for key in column.foreign_keys)]


HOST_TABLES = [table for table in S.metadata.sorted_tables if _references(table, S.hosts)]


def _row(table, known: dict) -> dict:
    """필수 열만 채운 행. 새 표가 생겨도 시험을 고치지 않게 형식에서 값을 만든다."""
    row = {}
    for column in table.columns:
        target = next(iter(column.foreign_keys), None)
        if target is not None:
            row[column.name] = known[target.column.table.name]
        elif not column.nullable and column.default is None and column is not table.autoincrement_column:
            row[column.name] = False if isinstance(column.type, Boolean) else 1 if isinstance(column.type, Integer) else "x"
    return row


@pytest.mark.parametrize("table", HOST_TABLES, ids=lambda table: table.name)
def test_deletion_covers_every_table_that_references_hosts(client, repo, table):  # noqa: F811
    for host_id in ("h1", "h2"):
        assert client.post("/v1/ingest", headers=ING, json=make_snapshot(host_id=host_id).to_dict()).status_code == 200
    user = _user(client, "scoped", "request")
    with repo._engine.begin() as c:
        for host_id in ("h1", "h2"):
            c.execute(table.delete().where(_references(table, S.hosts)[0] == host_id, *([] if table is not S.snapshots else [table.c.id < 0])))
            known = {"hosts": host_id, "users": user["id"], "snapshots": c.execute(select(func.min(S.snapshots.c.id)).where(S.snapshots.c.host_id == host_id)).scalar()}
            if table is not S.snapshots:
                c.execute(insert(table).values(**_row(table, known)))
    if table in (S.software_request_host_scopes, S.software_request_hosts, S.software_approvals):
        refused = client.delete("/v1/hosts/h1", headers=AD)
        assert (refused.status_code, refused.json()) == (409, LINKED)
    assert client.delete("/v1/hosts/h1?close_requests=true", headers=AD).status_code == 200
    with repo._engine.connect() as c:
        column = _references(table, S.hosts)[0]
        assert c.execute(select(column).distinct()).scalars().all() == ["h2"], "지운 호스트의 행만 사라진다"


def test_tables_below_a_host_table_also_name_the_host():
    """호스트에 딸린 표를 참조하는 표가 host_id 를 갖지 않으면 삭제 순서에서 빠진다."""
    for table in S.metadata.sorted_tables:
        for owner in HOST_TABLES:
            if _references(table, owner):
                assert table in HOST_TABLES, f"{table.name} 은 {owner.name} 을 참조하지만 hosts 를 직접 참조하지 않는다"


def _approve(client, admin, admin_user, batch, name):  # noqa: F811
    item = next(i for i in batch["items"] if i["name"] == name)
    path = f"/v1/software-requests/{item['id']}/actions"
    assert client.post(path, headers=admin, json={"action": "assign", "expected_revision": 1, "assignee_id": admin_user["id"],
                                                  "due_at": "2026-12-01T00:00:00Z", "reason": ""}).status_code == 200
    done = client.post(path, headers=admin, json={"action": "approve", "expected_revision": 2, "reason": "업무에 필요합니다.",
                                                  "approval_until": "2027-11-01T00:00:00Z"})
    assert done.status_code == 200, done.text


@pytest.fixture
def requested(client):  # noqa: F811
    """host-a: 승인된 신청 하나와 접수된 신청 둘. host-b: host-a 와 함께 낸 신청 하나."""
    admin_user, requester, admin, headers = _setup(client)
    batch = client.post("/v1/software-request-batches", headers=headers, json=_batch_body()).json()
    _approve(client, admin, admin_user, batch, "CorpDesk")
    assert client.put(f"/v1/software-request-scopes/{requester['id']}", headers=admin, json={"host_ids": ["host-a", "host-b"]}).status_code == 200
    shared = client.post("/v1/software-requests", headers=headers, json={"source": "dpkg", "name": "CorpWrite", "arch": "amd64", "version": "9.0",
                                                                       "purpose": "두 서버에서 함께 씁니다.", "host_ids": ["host-a", "host-b"]})
    assert shared.status_code == 201, shared.text
    return {"admin": admin, "admin_user": admin_user, "requester": requester, "headers": headers, "batch": batch["id"],
            "together": {request["hosts"][0]["host_id"]: request["id"] for request in shared.json()["requests"]}}


def _close_and_delete(client, headers, host_id="host-a"):  # noqa: F811
    done = client.delete(f"/v1/hosts/{host_id}", headers=headers, params={"close_requests": True})
    assert done.status_code == 200, done.text


@pytest.mark.parametrize("asked", ["", "?close_requests=false"])
def test_a_host_with_requests_is_not_deleted_by_mistake(client, requested, repo, asked):  # noqa: F811
    """승인된 소프트웨어가 있는 서버를 잘못 고르면, 다시 수집돼도 승인은 돌아오지 않는다."""
    admin = requested["admin"]
    before = client.get(f"/v1/software-request-batches/{requested['batch']}", headers=admin).json()
    refused = client.delete(f"/v1/hosts/host-a{asked}", headers=admin)
    assert (refused.status_code, refused.json()) == (409, LINKED)
    assert client.get("/v1/hosts/host-a", headers=admin).status_code == 200
    assert client.get(f"/v1/software-request-batches/{requested['batch']}", headers=admin).json() == before
    assert not [row for row in client.get("/v1/audit", headers=admin).json()["items"] if row["action"] == "host.delete"], "하지 않은 일을 남기지 않는다"
    assert client.get(f"/v1/software-request-scopes/{requested['requester']['id']}", headers=admin).json()["host_ids"] == ["host-a", "host-b"]


def test_a_host_only_given_to_a_requester_is_also_asked_about(client):  # noqa: F811
    _, requester, admin, _ = _setup(client)
    assert client.get(f"/v1/software-request-scopes/{requester['id']}", headers=admin).json()["host_ids"] == ["host-a"]
    assert client.delete("/v1/hosts/host-a", headers=admin).json() == LINKED
    assert client.delete("/v1/hosts/host-b", headers=admin).status_code == 200, "신청도 할당도 없는 서버는 바로 지운다"


def test_deleting_a_host_closes_its_requests_and_keeps_the_history(client, requested):  # noqa: F811
    admin = requested["admin"]
    _close_and_delete(client, admin)

    batch = client.get(f"/v1/software-request-batches/{requested['batch']}", headers=admin).json()
    assert batch["host"].items() >= {"host_id": "host-a", "hostname": "host-a.example", "last_seen": None, "deleted": True}.items()
    items = {item["name"]: item for item in batch["items"]}
    approved, closed = items["CorpDesk"], items["CorpNotes"]
    assert approved["status"] == "approved" and approved["approval_status"] == "not_active"
    assert [(a["effective_state"], a["end_reason"]) for a in approved["approvals"]] == [("revoked", DELETED)]
    assert (closed["status"], closed["decision_reason"], closed["revision"]) == ("withdrawn", DELETED, 2)
    assert [(h["host_id"], h["hostname"], h["deleted"]) for h in closed["hosts"]] == [("host-a", "host-a.example", True)]
    last = closed["history"][-1]
    assert (last["action"], last["actor_name"], last["from_status"], last["to_status"]) == ("host_deleted", "서버", "submitted", "withdrawn")
    waiting = client.get("/v1/software-request-batches", headers=admin, params={"scope": "pending"}).json()["items"]
    assert [row["host_id"] for row in waiting] == ["host-b"]
    listed = client.get("/v1/software-request-batches", headers=admin, params={"q": "host-a"}).json()["items"]
    assert [row["host"]["deleted"] for row in listed] == [True, True], "지운 서버의 이름으로도 이력을 찾는다"
    assert client.get(f"/v1/software-request-scopes/{requested['requester']['id']}", headers=admin).json()["host_ids"] == ["host-b"]


def test_deleting_a_host_records_whose_assignment_ended(client, requested):  # noqa: F811
    """남기지 않으면 할당 이력의 마지막 줄이 지금 맡은 서버와 다르고, 누가 맡던 서버인지 알 수 없다."""
    admin, path = requested["admin"], f"/v1/software-request-scopes/{requested['requester']['id']}"
    _close_and_delete(client, admin)
    ended, assigned, *_ = client.get(f"{path}/history", headers=admin).json()
    assert (ended["actor_name"], ended["old_host_ids"], ended["new_host_ids"]) == ("서버", ["host-a", "host-b"], ["host-b"])
    assert assigned["new_host_ids"] == ["host-a", "host-b"] and assigned["actor_name"] != "서버"
    _close_and_delete(client, admin, "host-b")
    [last, *_] = client.get(f"{path}/history", headers=admin).json()
    assert (last["old_host_ids"], last["new_host_ids"]) == (["host-b"], [])


def test_request_made_together_continues_for_the_remaining_hosts(client, requested):  # noqa: F811
    admin = requested["admin"]
    _close_and_delete(client, admin)
    closed, item = (client.get(f"/v1/software-requests/{requested['together'][host_id]}", headers=admin).json() for host_id in ("host-a", "host-b"))
    assert closed["status"] == "withdrawn" and closed["history"][-1]["detail"] == {"host_ids": ["host-a"]}
    assert item["status"] == "submitted" and [h["host_id"] for h in item["hosts"]] == ["host-b"]
    path = f"/v1/software-requests/{item['id']}/actions"
    assert client.post(path, headers=admin, json={"action": "assign", "expected_revision": item["revision"], "assignee_id": requested["admin_user"]["id"],
                                                  "due_at": "2026-12-01T00:00:00Z", "reason": ""}).status_code == 200
    done = client.post(path, headers=admin, json={"action": "approve", "expected_revision": item["revision"] + 1, "reason": "업무에 필요합니다.",
                                                  "approval_until": "2027-11-01T00:00:00Z"})
    assert done.status_code == 200, done.text


def test_a_host_registered_again_does_not_get_its_old_approval_back(client, requested):  # noqa: F811
    from tests.server.test_software_request_batches import _seed

    _close_and_delete(client, requested["admin"])
    _seed(client)
    summary = client.get("/v1/hosts/host-a/software-summary", headers=requested["admin"]).json()["items"]
    assert {row["name"]: row["approval_status"] for row in summary}["CorpDesk"] == "not_active"
    batch = client.get(f"/v1/software-request-batches/{requested['batch']}", headers=requested["admin"]).json()
    assert batch["host"]["deleted"] is False


def test_prune_leaves_the_silent_hosts_that_have_requests_and_says_so(client, requested, repo, clock, capsys):  # noqa: F811
    """사람이 확인하지 않은 채 승인을 끝내지 않는다. 남긴 것이 있어도 나머지는 끝까지 정리한다."""
    for host_id in ("host-0", "host-aa", "host-z"):   # 남기는 호스트의 앞과 사이와 뒤
        client.post("/v1/ingest", headers=ING, json=make_snapshot(host_id=host_id, hostname=host_id).to_dict())
    clock.advance(days=200)
    assert main(["prune", "--host-days", "100"], repo=repo, now=clock) == 0
    assert json.loads(capsys.readouterr().out).items() >= {"hosts": 3, "hosts_skipped": 2}.items()
    assert [host["host_id"] for host in repo.list_hosts()] == ["host-a", "host-b"]
    with repo._engine.connect() as c:
        assert c.execute(select(S.software_requests.c.status).order_by(S.software_requests.c.id)).scalars().all() == ["approved", "submitted", "submitted", "submitted"]


def test_expired_approvals_stay_expired(client, requested, repo, clock):  # noqa: F811
    clock.advance(days=400)
    with repo.transaction():
        repo.delete_host("host-a", "2027-12-10T00:00:00.000000Z", close_requests=True)
    with repo._engine.connect() as c:
        assert c.execute(select(S.software_approvals.c.state, S.software_approvals.c.ended_at)).all() == [("active", None)]
