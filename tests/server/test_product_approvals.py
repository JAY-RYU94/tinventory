"""사용 승인은 서버의 제품 하나에 붙는다. 버전을 올려도 이어지고, 무기한일 수 있고, 여러 서버를 한 번에 신청할 수 있다."""
from __future__ import annotations

from itertools import combinations
from typing import get_args

import pytest
from sqlalchemy import insert, select, text, update

from swinventory.common.models import PackageRecord
from swinventory.server.impact import NOT_ASSESSED, Unassessed
from swinventory.server.repo import schema as S
from swinventory.server.repo.crypto import DATA_PREFIX
from swinventory.server.repo.sql_impact import ProductImpact, _together
from tests.server.approvals import office, product
from tests.server.conftest import dpkg

DESK, NOTES = product("CorpDesk"), product("CorpNotes", "2.0")
KEY = ("source", "name", "arch")


@pytest.fixture
def site(repo, clock):
    return office(repo, clock)


def row(site, host_id="app1", name="CorpDesk", who="alice"):
    return [r for r in site.get(who, f"/v1/hosts/{host_id}/software-summary")["items"] if r["name"] == name]


def rows(site, statement):
    with site.repo._engine.connect() as c:
        return [dict(r) for r in c.execute(statement).mappings()]


def legacy(site, host_id, *versions, status="reviewing"):
    """버전마다 신청하던 때의 묶음."""
    at, who = "2026-01-01T00:00:00.000000Z", site.ids["kim"]
    with site.repo._engine.begin() as c:
        batch = c.execute(insert(S.software_request_batches).values(requester_id=who, host_id=host_id, purpose="옛 신청입니다.", created_at=at)).inserted_primary_key[0]
        ids = []
        for order, version in enumerate(versions):
            rid = c.execute(insert(S.software_requests).values(**{k: DESK[k] for k in KEY}, version=version, product_name="CorpDesk", requester_id=who,
                            purpose="옛 신청입니다.", status=status, revision=1, created_at=at, updated_at=at)).inserted_primary_key[0]
            c.execute(insert(S.software_request_hosts).values(request_id=rid, host_id=host_id))
            c.execute(insert(S.software_request_batch_items).values(batch_id=batch, request_id=rid, item_order=order))
            ids.append(rid)
    return batch, ids


def grant(site, rid, host_id, version, until, start="2026-01-01T00:00:00.000000Z"):
    with site.repo._engine.begin() as c:
        c.execute(insert(S.software_approvals).values(request_id=rid, **{k: DESK[k] for k in KEY}, version=version, host_id=host_id, state="active",
                  valid_from=start, valid_until=until, decided_by=site.ids["alice"], reason="옛 승인", ended_at=None, end_reason=""))
        c.execute(update(S.software_requests).where(S.software_requests.c.id == rid).values(status="approved", approval_until=until))


def test_upgrade_keeps_the_approval(site):
    done = site.approved("kim", "app1", DESK, days=90)
    until = done["approvals"][0]["valid_until"]
    site.install("app1", dpkg("CorpDesk", "3.0"), dpkg("CorpNotes", "2.0"))
    [found] = row(site)
    assert (found["version"], found["approval_status"], found["approval_until"]) == ("3.0", "active", until)
    now = site.request(done["id"])
    assert now["current_installed"] and now["approval_status"] == "active" and now["version"] == "1.0"


def test_indefinite(site):
    created = site.requested("kim", "app1", DESK)
    site.assign(created["id"])
    both = site.act("alice", created["id"], "approve", reason="확인했습니다.", approval_until=site.after(days=3), indefinite=True)
    neither = site.act("alice", created["id"], "approve", reason="확인했습니다.")
    wrong = site.act("alice", created["id"], "reject", reason="확인했습니다.", indefinite=True)
    text = site.act("alice", created["id"], "approve", reason="확인했습니다.", indefinite="true")
    assert [both.status_code, neither.status_code, wrong.status_code, text.status_code] == [422, 422, 422, 422], (neither.text, wrong.text)
    done = site.act("alice", created["id"], "approve", reason="확인했습니다.", indefinite=True)
    assert done.status_code == 200, done.text
    body = done.json()
    assert body["approval_until"] is None and body["approvals"][0]["valid_until"] is None and body["approvals"][0]["effective_state"] == "active"
    assert body["approval_status"] == "active" and body["current_approval_until"] is None
    [found] = row(site)
    assert (found["approval_status"], found["approval_until"], found["renewable"]) == ("active", None, False)
    refused = site.submit("kim", "app1", DESK)
    assert refused.status_code == 409 and "30일" not in refused.json()["detail"]
    site.clock.advance(days=4000)
    assert row(site)[0]["approval_status"] == "active"
    assert site.get("read", "/v1/software-approvals/expiring", days=365)["items"] == []
    revoked = site.act("alice", created["id"], "revoke_approval", reason="더 쓰지 않습니다.")
    assert revoked.status_code == 200 and row(site)[0]["approval_status"] == "not_active"


def test_renewal_without_an_end(site):
    first = site.approved("kim", "app1", DESK, days=10)["approvals"][0]
    assert len(site.get("read", "/v1/software-approvals/expiring")["items"]) == 1
    renewal = site.requested("kim", "app1", DESK)
    site.assign(renewal["id"])
    done = site.act("alice", renewal["id"], "approve", reason="계속 씁니다.", indefinite=True).json()
    assert (done["approvals"][0]["valid_from"], done["approvals"][0]["valid_until"]) == (first["valid_until"], None)
    assert done["approvals"][0]["effective_state"] == "scheduled"
    assert row(site)[0]["approval_until"] is None and site.get("read", "/v1/software-approvals/expiring")["items"] == []
    assert site.get("read", "/v1/overview")["software_approvals"]["expiring"]["approvals"] == 0
    # 갱신만 취소하면 지금 승인은 남는다
    assert site.act("alice", renewal["id"], "revoke_approval", reason="갱신만 취소합니다.").status_code == 200
    assert row(site)[0]["approval_until"] == first["valid_until"]
    again = site.requested("kim", "app1", DESK)
    site.assign(again["id"])
    assert site.act("alice", again["id"], "approve", reason="계속 씁니다.", indefinite=True).status_code == 200
    # 지금 승인을 취소하면 갱신도 끝난다
    assert site.act("alice", first["request_id"], "revoke_approval", reason="모두 취소합니다.").status_code == 200
    assert row(site)[0]["approval_status"] == "not_active"
    site.clock.advance(days=20)
    assert row(site)[0]["approval_status"] == "not_active"


def test_host_removal_ends_an_indefinite_approval(site):
    created = site.requested("kim", "app1", DESK)
    site.assign(created["id"])
    assert site.act("alice", created["id"], "approve", reason="확인했습니다.", indefinite=True).status_code == 200
    assert site.client.delete("/v1/hosts/app1", headers=site.headers("alice")).json()["code"] == "host_has_requests"
    assert rows(site, select(S.software_approvals.c.state)) == [{"state": "active"}]
    assert site.client.delete("/v1/hosts/app1", headers=site.headers("alice"), params={"close_requests": True}).status_code == 200
    [approval] = rows(site, select(S.software_approvals))
    assert approval["state"] == "revoked"
    site.install("app1", dpkg("CorpDesk", "1.0"))
    assert row(site)[0]["approval_status"] == "not_active"


def test_two_requests_of_one_product_cannot_be_approved_together(site):
    site.install("app1", dpkg("CorpDesk", "1.0"), dpkg("CorpDesk", "2.0"))
    batch, ids = legacy(site, "app1", "1.0", "2.0")
    items = [{"request_id": i, "expected_revision": 1} for i in ids]
    both = site.post("alice", f"/v1/software-request-batches/{batch}/actions", {
        "action": "approve", "reason": "확인했습니다.", "approval_until": site.after(days=9), "items": items})
    assert both.status_code == 409 and "하나만" in both.json()["detail"], both.text
    one = site.post("alice", f"/v1/software-request-batches/{batch}/actions", {
        "action": "approve", "reason": "확인했습니다.", "approval_until": site.after(days=90), "items": items[:1]})
    assert one.status_code == 200, one.text
    second = site.request(ids[1])
    assert "approve" not in second["allowed_actions"] and "유효한 승인이 이미" not in second["blocked_actions"].get("reject", "")


def test_revoking_one_of_two_old_approvals_ends_both(site):
    batch, ids = legacy(site, "app1", "1.0", "2.0", status="approved")
    grant(site, ids[0], "app1", "1.0", site.after(days=50))
    grant(site, ids[1], "app1", "2.0", site.after(days=70))
    assert row(site)[0]["approval_status"] == "active"
    assert len(site.get("read", "/v1/software-approvals/expiring", days=60)["items"]) == 0, "70일까지 이어진다"
    assert len(site.get("read", "/v1/software-approvals/expiring", days=80)["items"]) == 1
    done = site.act("alice", ids[0], "revoke_approval", reason="더 쓰지 않습니다.")
    assert done.status_code == 200 and done.json()["approval_status"] == "not_active", done.text
    assert row(site)[0]["approval_status"] == "not_active"
    assert {a["state"] for a in rows(site, select(S.software_approvals))} == {"revoked"}
    log = [e for e in site.get("alice", "/v1/audit", action="request.revoke_approval")["items"]]
    assert sorted(e["target_id"] for e in log) == sorted(map(str, ids))
    # 한 번에 둘 다 골라도 된다
    batch, ids = legacy(site, "app2", "1.0", "2.0", status="approved")
    grant(site, ids[0], "app2", "1.0", site.after(days=50))
    grant(site, ids[1], "app2", "2.0", site.after(days=70))
    both = site.post("alice", f"/v1/software-request-batches/{batch}/actions", {
        "action": "revoke_approval", "reason": "모두 취소합니다.", "items": [{"request_id": i, "expected_revision": 1} for i in ids]})
    assert both.status_code == 200 and row(site, "app2")[0]["approval_status"] == "not_active", both.text


def test_central_rules_cover_the_product(site):
    with site.repo._engine.begin() as c:
        for version in ("0.8", "0.9"):
            c.execute(insert(S.software_preapprovals).values(**{k: DESK[k] for k in KEY}, version=version, registered_by=site.ids["bob"],
                                                              registered_at="2026-01-01T00:00:00.000000Z"))
    listed = site.get("read", "/v1/software-preapprovals")
    assert listed["total"] == 1 and "version" not in listed["items"][0]
    assert row(site)[0]["centrally_allowed"] and row(site, "app2")[0]["approval_status"] == "active"
    rule = {key: DESK[key] for key in KEY}
    assert site.post("alice", "/v1/software-preapprovals", rule).status_code == 409
    assert site.client.delete(f"/v1/software-preapprovals/{listed['items'][0]['id']}", headers=site.headers("alice")).status_code == 200
    assert not row(site)[0]["centrally_allowed"] and site.get("read", "/v1/software-preapprovals")["total"] == 0
    # 신청이 기다리는 동안 중앙에서 허용하면 승인할 것이 없다
    created = site.requested("kim", "app1", DESK)
    site.assign(created["id"])
    assert site.post("alice", "/v1/software-preapprovals", rule).status_code == 201
    refused = site.approve("alice", created["id"], 30)
    assert refused.status_code == 409 and refused.json()["detail"] == "유효한 승인이 이미 있습니다."
    assert site.request(created["id"])["allowed_actions"] == ["assign", "request_changes", "reject"]


def test_bulk(site):
    many = [dpkg(f"app-{i:03d}", "1.0") for i in range(150)]
    site.install("app1", dpkg("CorpDesk", "1.0"), dpkg("CorpNotes", "2.0"), *[type(m)("registry", m.name, m.version, "x64", package_type="application") for m in many],
                 sources=("dpkg", "registry"))
    items = [{"host_id": "app1", "source": "registry", "name": f"app-{i:03d}", "arch": "x64"} for i in range(150)]
    items += [{"host_id": "app2", **DESK}, {"host_id": "app1", **{k: DESK[k] for k in KEY}}]
    assert site.post("read", "/v1/software-request-batches/bulk", {"items": items, "purpose": "업무에 필요합니다."}).status_code == 403
    assert site.post("lee", "/v1/software-request-batches/bulk", {"items": items, "purpose": "업무에 필요합니다."}).status_code == 403
    wrong = [*items[:-1], {"host_id": "app1", **DESK, "version": "7"}]
    refused = site.post("kim", "/v1/software-request-batches/bulk", {"items": wrong, "purpose": "업무에 필요합니다."})
    assert refused.status_code == 422, refused.text
    assert rows(site, select(S.software_requests)) == []
    done = site.post("kim", "/v1/software-request-batches/bulk", {"items": items, "purpose": "업무에 필요합니다."})
    assert done.status_code == 201, done.text
    assert [(b["host_id"], b["item_count"]) for b in done.json()["batches"]] == [("app1", 100), ("app1", 51), ("app2", 1)]
    stored = rows(site, select(S.software_request_batch_items.c.batch_id, S.software_requests.c.name, S.software_requests.c.version)
                  .join_from(S.software_request_batch_items, S.software_requests, S.software_requests.c.id == S.software_request_batch_items.c.request_id)
                  .order_by(S.software_request_batch_items.c.batch_id, S.software_request_batch_items.c.item_order))
    assert [r["name"] for r in stored] == [f"app-{i:03d}" for i in range(150)] + ["CorpDesk", "CorpDesk"] and {r["version"] for r in stored} == {"1.0"}
    assert len(site.get("alice", "/v1/audit", action="request.create")["items"]) == 3
    again = site.post("kim", "/v1/software-request-batches/bulk", {"items": items[-1:], "purpose": "업무에 필요합니다."})
    assert again.status_code == 409
    listed = site.get("kim", "/v1/software-request-batches/installations")["items"]
    pending = {(r["host_id"], r["name"]): r["has_pending"] for r in listed}
    assert pending["app1", "CorpDesk"] and pending["app2", "CorpDesk"] and not pending["app2", "CorpNotes"]
    others = {(r["host_id"], r["name"]): r["has_pending"] for r in site.get("alice", "/v1/software-request-batches/installations")["items"]}
    assert not any(others.values())
    assert {r["host_id"] for r in site.get("lee", "/v1/software-request-batches/installations")["items"]} == {"app1"}


def test_the_list_to_request_from_grows_with_the_requests(site):
    """SQLite 가 실행한 연산 수로 잰다. 설치 한 줄마다 그 사람의 신청을 모두 훑으면, 신청이 두 배일 때 네 배가 된다."""
    if site.repo._engine.dialect.name != "sqlite":
        pytest.skip("SQLite 의 연산 수로 잰다.")
    with site.repo._engine.connect() as c:
        database = c.connection.driver_connection  # 인메모리 DB 는 모든 요청이 이 연결 하나를 쓴다

    def work_with_requests(count):
        """app1 에 앱이 count 개 있고 kim 이 모두 신청해 두었다."""
        apps = [PackageRecord("registry", f"app-{number:03d}", "1.0", "x64", package_type="application") for number in range(count)]
        site.install("app1", *apps, sources=("registry",))
        items = [{"host_id": "app1", "source": app.source, "name": app.name, "arch": app.arch} for app in apps[-200:]]
        assert site.post("kim", "/v1/software-request-batches/bulk", {"items": items, "purpose": "업무에 필요합니다."}).status_code == 201
        headers, steps = site.headers("kim"), []
        database.set_progress_handler(lambda: steps.append(1), 100)
        listed = site.client.get("/v1/software-request-batches/installations", headers=headers).json()["items"]
        database.set_progress_handler(None, 0)
        assert sum(item["has_pending"] for item in listed) == count
        return len(steps)

    before, after = work_with_requests(200), work_with_requests(400)
    assert after < before * 2.5, (before, after)


def test_a_refusal_names_the_software_and_the_server(site):
    """화면에는 서버의 이름만 나온다. 기계 ID 로 적으면 여러 서버에 함께 신청한 사람은 어느 서버 때문인지 알 수 없다."""
    site.requested("kim", "app2", DESK)
    ask = lambda who, *host_ids: site.post(who, "/v1/software-request-batches/bulk", {
        "items": [{"host_id": host_id, **DESK} for host_id in host_ids], "purpose": "업무에 필요합니다."}).json()["detail"]
    assert ask("kim", "app1", "app2").startswith("CorpDesk (app2.example): 이미 진행 중인 신청이 있습니다.")
    assert ask("alice", "app1", "gone").startswith("CorpDesk (gone): 등록된 서버에")
    assert "app2.example" not in ask("lee", "app1", "app2"), "맡지 않은 서버의 이름은 알려 주지 않는다"


def test_requests_tell_how_fresh_the_vulnerability_data_is(site):
    """취약점 자료가 멈췄으면 신청에 붙은 '걸린 것 없음'을 그대로 믿으면 안 된다. 처리한 뒤의 답으로 화면을 통째로 바꾸므로 거기에도 있어야 한다."""
    site.repo.record_vulnerability_feed("osv", "failed", "2026-01-01T00:00:00.000000Z", "2026-01-01T00:00:00.000000Z", error="Debian:12 자료를 받지 못했습니다.")
    batch = site.submit("kim", "app1", DESK).json()
    path = f"/v1/software-request-batches/{batch['id']}"
    answers = {who: [site.get(who, "/v1/software-request-batches"), site.get(who, path)] for who in ("alice", "kim")}
    answers["kim"].append(batch)
    withdrawn = site.post("kim", f"{path}/actions", {"action": "withdraw", "items": [{"request_id": batch["items"][0]["id"], "expected_revision": 1}]})
    answers["kim"].append(withdrawn.json())
    shown = site.get("read", "/v1/overview")["feeds"]
    assert [(feed["source"], feed["problem"], bool(feed["last_error"])) for feed in shown] == [("osv", "failed", True)]
    assert all(answer["vulnerability_feeds"] == shown for answer in answers["alice"])
    assert all(answer["vulnerability_feeds"] == [{**feed, "last_error": ""} for feed in shown] for answer in answers["kim"]), "오류에는 다른 서버의 배포판이 적히기도 한다"


def test_the_audit_log_names_a_request_without_a_version(site):
    """한 서버에 여러 버전이 있으면 신청에 버전을 적지 않는다."""
    site.install("app1", dpkg("CorpDesk", "1.0"), dpkg("CorpDesk", "2.0"), dpkg("CorpNotes", "2.0"))
    ids = [site.requested("kim", "app1", {key: item[key] for key in KEY})["id"] for item in (DESK, NOTES)]
    for request_id in ids:
        assert site.act("kim", request_id, "withdraw").status_code == 200
    named = {entry["target_id"]: entry["target_name"] for entry in site.get("alice", "/v1/audit", action="request.withdraw")["items"]}
    assert named == {str(ids[0]): "CorpDesk", str(ids[1]): "CorpNotes 2.0"}


def test_the_reasons_are_stored_encrypted(site):
    """여러 행을 한 문장으로 저장해도 신청과 승인의 사유는 암호문이다."""
    items = [{"host_id": host, **DESK} for host in ("app1", "app2")]
    done = site.post("kim", "/v1/software-request-batches/bulk", {"items": items, "purpose": "업무에 필요합니다."})
    assert done.status_code == 201, done.text
    for batch in done.json()["batches"]:
        [request] = site.get("alice", f"/v1/software-request-batches/{batch['id']}")["items"]
        site.assign(request["id"])
        assert site.act("alice", request["id"], "approve", reason="확인했습니다.", indefinite=True).status_code == 200
    with site.repo._conn() as c:
        for column in ("software_requests.purpose", "software_request_batches.purpose", "software_requests.decision_reason",
                       "software_request_events.detail", "software_approvals.reason"):
            table, name = column.split(".")
            stored = list(c.execute(text(f"SELECT {name} FROM {table}")).scalars())
            assert len(stored) >= 2 and all(value.startswith(DATA_PREFIX) for value in stored), (column, stored[:2])


def test_policy(site):
    body = {**{k: DESK[k] for k in KEY}, "minimum_versions": ["1.2"], "blocked_versions": [], "expected_revision": None}
    put = lambda who, **more: site.client.put("/v1/software-products/version-policy", headers=site.headers(who), json={**body, **more})
    assert put("kim").status_code == 403 and put("admin").status_code == 403
    first = put("alice")
    assert first.status_code == 200 and first.json()["revision"] == 1
    assert put("alice").json()["revision"] == 1, "답만 잃고 다시 보낸 것이다"
    assert put("alice", blocked_versions=["1.0"]).status_code == 409
    assert put("alice", blocked_versions=["1.0"], expected_revision=1).json()["revision"] == 2
    [found] = row(site)
    assert (found["version_status"], found["version_policy"]["revision"]) == ("blocked", 2)
    assert put("alice", name="nothing").status_code == 404
    assert put("alice", minimum_versions=["1.2.1", "1.2.3"], expected_revision=2).status_code == 422
    assert "version_policy" not in row(site, name="CorpNotes")[0]
    [listed] = [p for p in site.get("read", "/v1/software-products")["items"] if p["name"] == "CorpDesk"]
    assert listed["version_policy"]["minimum_versions"] == ["1.2"] and "version_status" not in listed
    assert len(site.get("alice", "/v1/audit", action="software.version_policy")["items"]) == 2


def test_several_versions_are_one_product(site):
    site.install("app1", dpkg("CorpDesk", "1.0"), dpkg("CorpDesk", "2.0"), dpkg("CorpNotes", "2.0"))
    created = site.requested("kim", "app1", {k: DESK[k] for k in KEY})
    assert created["version"] == ""
    assert site.submit("kim", "app1", product("CorpDesk", "2.0")).status_code == 409
    [listed] = [r for r in site.get("read", "/v1/software-approvals/unapproved")["items"] if r["name"] == "CorpDesk"]
    assert (listed["host_count"], listed["version_count"], listed["version"]) == (2, 2, None)
    hosts = site.get("read", "/v1/software-approvals/unapproved/hosts", source="dpkg", name="CorpDesk", arch="amd64")
    assert hosts["total"] == 2 and [h["versions"] for h in hosts["items"]] == [["1.0", "2.0"], ["1.0"]]


@pytest.mark.parametrize("reasons", list(combinations(get_args(Unassessed), 2)), ids="-".join)
def test_the_reason_for_several_versions_does_not_depend_on_their_order(reasons):
    """설치된 버전마다 평가하지 못한 까닭이 다를 수 있다. PostgreSQL 은 행의 순서를 정해 주지 않는다."""
    one, other = (ProductImpact(NOT_ASSESSED, {}, reason) for reason in reasons)
    assert _together(one, other) == _together(other, one) == one
