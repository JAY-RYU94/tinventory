"""감사 기록: 관리자가 무엇을 바꿨는지 변경과 같은 트랜잭션에 남긴다. 고치거나 지우는 길은 두지 않는다."""
from __future__ import annotations

import ast
import csv
import inspect
import io
import json
import re
from dataclasses import replace
from pathlib import Path
from typing import get_args

import pytest
from fastapi.testclient import TestClient

from swinventory.server.ai.llm import LlmClient, LlmResult
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.audit import Actor, AuditedChange, AuditTrail
from swinventory.server.repo.audit import AuditRepository
from swinventory.server.services.approval import ActionName
from tests.server.access import PASSWORD, STATIC, Call, Phone, api_routes, bearer, create_user, listed_tokens, session
from tests.server.conftest import ctr, dpkg, k8s, make_snapshot

ROOT = Path(__file__).resolve().parents[2]
AT = "2026-11-05T00:00:00.000000Z"
AI_KEY = "sk-audit-must-not-store-this"
AI_SETTINGS = {"base_url": "https://api.openai.com/v1", "model": "gpt", "trust_zone": "external", "api_key": AI_KEY,
               "extra_headers": [{"name": "X-Team", "value": "header-secret-value"}]}
# 사용자가 바꾸는 것이 없는 변경 메서드. 이유를 함께 적는다.
EXEMPT = {
    ("POST", "/v1/ingest"): "에이전트 수집. 보낸 토큰과 주소는 스냅샷에 남는다",
    ("POST", "/v1/enroll"): "수집 토큰으로만 부른다. 기록은 test_host_tokens.py 가 확인한다",
    ("POST", "/v1/auth/login"): "로그인 자체는 관리 변경이 아니다",
    ("POST", "/v1/auth/logout"): "본인의 로그인을 끝내는 것은 관리 변경이 아니다. 발급한 토큰이 회수되는 경우는 아래에서 확인한다",
    ("POST", "/v1/auth/mfa/setup"): "켜기 전에는 로그인에 영향이 없다. 켠 사실은 user.mfa_enable 로 남는다",
    ("POST", "/v1/settings/ai/test"): "연결만 시험하고 저장하지 않는다",
    ("POST", "/v1/reports"): "LLM 호출이 필요해 아래에서 따로 확인한다",
    ("POST", "/v1/vulnerabilities/sync"): "백그라운드 작업을 시작한다. test_feed_sync.py 에서 확인한다",
}


class FakeLlm(LlmClient):
    def complete(self, system: str, user: str) -> LlmResult:
        return LlmResult(text="## 요약", model="gpt")


@pytest.fixture
def app(repo, clock):
    settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), read_tokens=(STATIC["read"],), admin_tokens=(STATIC["admin"],))
    return create_app(repo, settings, clock=clock, llm_factory=lambda config: FakeLlm(), env={"SWINV_JWT_SECRET": "k" * 40, "SWINV_SECRET_KEY": "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="})


@pytest.fixture
def client(app):
    return TestClient(app, client=("192.0.2.10", 50000))


@pytest.fixture
def world(client, repo, service):
    """변경 라우트마다 성공하는 요청 하나를 만들 수 있는 상태."""
    from tests.server.test_v4_read_projections import _nvd

    service.ingest(make_snapshot(packages=[dpkg("corp-app", "1.0"), dpkg("bash", "5.2")], containers=[ctr()], k8s=k8s()))
    service.ingest(make_snapshot(host_id="h2", hostname="store01"))
    repo.upsert_nvd_vulnerabilities([_nvd("CVE-2026-0001")], AT)
    people = {name: create_user(client, name, role) for name, role in (("admin-a", "admin"), ("admin-b", "admin"), ("asker", "request"), ("viewer", "read"))}
    admin = session(client, "admin-a")
    token = client.post("/v1/tokens", headers=admin, json={"name": "old", "role": "read", "user_id": people["viewer"]["id"]}).json()
    asset = client.post("/v1/assets", headers=admin, json={"asset_no": "P-1", "kind": "physical"}).json()
    spare = client.post("/v1/assets", headers=admin, json={"asset_no": "P-2", "kind": "physical"}).json()
    rule = client.post("/v1/software-preapprovals", headers=admin, json={"source": "dpkg", "name": "old-app", "arch": "amd64"}).json()
    single = client.post("/v1/software-requests", headers=admin, json={"source": "dpkg", "name": "corp-app", "arch": "amd64", "version": "1.0",
        "purpose": "업무에 필요합니다", "host_ids": ["h1"]})
    assert single.status_code == 201, single.text
    report = repo.add_report(AT, "m", "본문", {}, None, None)
    match = client.put("/v1/vulnerabilities/matches", headers=admin, json={"cve_id": "CVE-2026-0001", "source": "dpkg", "name": "corp-app", "arch": "amd64",
        "status": "needs_review", "evidence": "공지를 확인하는 중"}).json()
    return {"admin": admin, "people": people, "token": token, "asset": asset, "spare": spare, "rule": rule, "single": single.json()["requests"][0], "report": report, "match": match}


def _scenarios(w) -> dict[tuple[str, str], Call]:
    ids = {name: user["id"] for name, user in w["people"].items()}
    app_item = {"source": "dpkg", "name": "bash", "arch": "amd64", "version": "5.2"}
    bash = {key: app_item[key] for key in ("source", "name", "arch")}
    return {
        ("POST", "/v1/auth/password"): Call("/v1/auth/password", {"current_password": PASSWORD, "new_password": "another-long-password"}, "user.password_change", ids["admin-a"]),
        ("DELETE", "/v1/auth/sessions"): Call("/v1/auth/sessions", None, "user.sessions_end", ids["admin-a"]),
        ("DELETE", "/v1/auth/sessions/{session_id}"): Call("", None, "user.sessions_end", ids["admin-a"]),
        ("POST", "/v1/auth/mfa/enable"): Call("/v1/auth/mfa/enable", None, "user.mfa_enable", ids["admin-a"]),
        ("POST", "/v1/auth/mfa/disable"): Call("/v1/auth/mfa/disable", None, "user.mfa_disable", ids["admin-a"]),
        ("DELETE", "/v1/users/{user_id}/mfa"): Call(f"/v1/users/{ids['viewer']}/mfa", None, "user.mfa_reset", ids["viewer"]),
        ("DELETE", "/v1/users/{user_id}/sessions"): Call(f"/v1/users/{ids['viewer']}/sessions", None, "user.sessions_end", ids["viewer"]),
        ("POST", "/v1/users"): Call("/v1/users", {"username": "new-user", "password": PASSWORD, "role": "read"}, "user.create"),
        ("PATCH", "/v1/users/{user_id}"): Call(f"/v1/users/{ids['viewer']}", {"role": "admin", "password": "replaced-long-password"}, "user.update", ids["viewer"]),
        ("POST", "/v1/tokens"): Call("/v1/tokens", {"name": "agent", "role": "ingest", "host_id": "h1"}, "token.create"),
        ("DELETE", "/v1/tokens/{token_id}"): Call(f"/v1/tokens/{w['token']['id']}", None, "token.revoke", w["token"]["id"]),
        ("POST", "/v1/tokens/revoke"): Call("/v1/tokens/revoke", {"ids": [w["token"]["id"]]}, "token.revoke", w["token"]["id"]),
        ("PUT", "/v1/hosts/{host_id}/tags"): Call("/v1/hosts/h1/tags", {"team": "ops"}, "host.tags", "h1"),
        ("DELETE", "/v1/hosts/{host_id}"): Call("/v1/hosts/h2", None, "host.delete", "h2"),
        ("PUT", "/v1/settings/kernel-policy"): Call("/v1/settings/kernel-policy", {"rules": [{"os": "debian", "min_kernel": "5.15"}]}, "settings.kernel_policy", "kernel_policy"),
        ("PUT", "/v1/settings/ai"): Call("/v1/settings/ai", AI_SETTINGS, "settings.ai", "ai"),
        ("PUT", "/v1/settings/vulnerability-sync"): Call("/v1/settings/vulnerability-sync", {"enabled": True, "time": "04:30", "timezone": "UTC", "retries": 1},
            "settings.vulnerability_sync", "vulnerability_sync"),
        ("PUT", "/v1/network/ip-ranges"): Call("/v1/network/ip-ranges", {"rules": [{"cidr": "10.0.0.0/8", "label": "본사"}]}, "settings.ip_ranges", "ip_ranges"),
        ("PUT", "/v1/k8s/clusters/{cluster_id}/name"): Call(f"/v1/k8s/clusters/{'a' * 64}/name", {"name": "운영"}, "cluster.rename", "a" * 64),
        ("POST", "/v1/assets"): Call("/v1/assets", {"asset_no": "P-9", "kind": "physical"}, "asset.create"),
        ("PUT", "/v1/assets/{asset_id}"): Call(f"/v1/assets/{w['asset']['id']}", {"asset_no": "P-1", "kind": "physical", "note": "이전 설치", "expected_revision": w["asset"]["revision"]}, "asset.update", str(w["asset"]["id"])),
        ("DELETE", "/v1/assets/{asset_id}"): Call(f"/v1/assets/{w['spare']['id']}", None, "asset.delete", str(w["spare"]["id"])),
        ("POST", "/v1/assets/import"): Call("/v1/assets/import", {"mode": "upsert", "rows": [{"asset_no": "P-10", "kind": "physical"}]}, "asset.create"),
        ("DELETE", "/v1/reports/{report_id}"): Call(f"/v1/reports/{w['report']}", None, "report.delete", str(w["report"])),
        ("POST", "/v1/software-preapprovals"): Call("/v1/software-preapprovals", {**bash, "name": "new-app"}, "preapproval.create"),
        ("DELETE", "/v1/software-preapprovals/{rule_id}"): Call(f"/v1/software-preapprovals/{w['rule']['id']}", None, "preapproval.revoke", str(w["rule"]["id"])),
        ("PUT", "/v1/software-products/classification"): Call("/v1/software-products/classification", {**bash, "category": "business_app",
            "product_name": "Bash", "publisher": "GNU", "evidence": "업무용으로 확인", "expected_revision": None}, "software.classify", "dpkg/bash/amd64"),
        ("PUT", "/v1/software-products/version-policy"): Call("/v1/software-products/version-policy", {**bash, "minimum_versions": ["5.2"], "blocked_versions": []},
            "software.version_policy", "dpkg/bash/amd64"),
        ("PUT", "/v1/software-request-scopes/{user_id}"): Call(f"/v1/software-request-scopes/{ids['asker']}", {"host_ids": ["h1"]}, "request_scope.update", ids["asker"]),
        ("POST", "/v1/software-requests"): Call("/v1/software-requests", {**app_item, "purpose": "업무에 필요합니다", "host_ids": ["h1"]}, "request.create"),
        ("POST", "/v1/software-requests/{request_id}/actions"): Call(f"/v1/software-requests/{w['single']['id']}/actions",
            {"action": "withdraw", "expected_revision": w["single"]["revision"]}, "request.withdraw", str(w["single"]["id"])),
        ("POST", "/v1/software-request-batches"): Call("/v1/software-request-batches", {"host_id": "h1", "purpose": "업무에 필요합니다", "items": [app_item]}, "request.create"),
        ("POST", "/v1/software-request-batches/bulk"): Call("/v1/software-request-batches/bulk", {"purpose": "업무에 필요합니다", "items": [{**app_item, "host_id": "h1"}]}, "request.create"),
        ("POST", "/v1/software-request-batches/{batch_id}/actions"): Call("", None, "request.withdraw"),
        ("PUT", "/v1/vulnerabilities/matches"): Call("/v1/vulnerabilities/matches", {"cve_id": "CVE-2026-0001", "source": "dpkg", "name": "bash", "arch": "amd64", "status": "needs_review",
            "evidence": "공지를 확인하는 중", "conditions": "", "affected_versions": [], "expected_revision": None}, "vulnerability.match", "CVE-2026-0001 dpkg/bash/amd64"),
        ("POST", "/v1/vulnerabilities/matches/revert"): Call("/v1/vulnerabilities/matches/revert", {"cve_id": "CVE-2026-0001", "source": "dpkg", "name": "corp-app", "arch": "amd64",
            "expected_revision": w["match"]["revision"]}, "vulnerability.match.revert", "CVE-2026-0001 dpkg/corp-app/amd64"),
    }


def named_on_screen(table: str) -> set[str]:
    """화면의 이름표(frontend/src/labels.jsx)에 한국어 이름이 있는 값."""
    body = re.search(rf"const {table} = \{{\n(.*?)\n\}};", (ROOT / "frontend/src/labels.jsx").read_text(encoding="utf-8"), re.S)[1]
    return set(re.findall(r'"?([\w.]+)"?: \[', body))


def recorded_names() -> set[tuple[str, str]]:
    """서버 코드가 감사 기록에 남기는 (동작, 대상 종류) 전부."""
    computed = {"action": [], "f\"request.{plan['action']}\"": [f"request.{name}" for name in get_args(ActionName)]}   # action 은 부르는 쪽이 글자로 넘긴다
    found = set()
    for path in (ROOT / "src/swinventory/server").rglob("*.py"):
        for call in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            name = getattr(getattr(call, "func", None), "id", getattr(getattr(call, "func", None), "attr", ""))
            if name in ("record", "AuditedChange") and len(call.args) >= 3:
                action, target = call.args[:2]
                actions = [action.value] if isinstance(action, ast.Constant) else computed[ast.unparse(action)]
                found |= {(value, ast.literal_eval(target)) for value in actions}
            elif name in ("judged", "_saved"):
                target = "vulnerability" if name == "judged" else "asset"
                found |= {(arg.value, target) for arg in call.args if isinstance(arg, ast.Constant) and str(arg.value).startswith(target)}
    return found


def _entries(client, **params):
    response = client.get("/v1/audit", headers=bearer(STATIC["admin"]), params=params)
    assert response.status_code == 200, response.text
    return response.json()


def _prepared(client, repo, clock, world, route, call: Call) -> Call:
    """먼저 보내야 하는 요청이 있는 변경은 그 요청을 보내고, 받은 값으로 채운다."""
    admin, viewer = world["admin"], world["people"]["viewer"]["id"]
    if route == ("POST", "/v1/software-request-batches/{batch_id}/actions"):
        batch = client.post("/v1/software-request-batches", headers=admin, json={"host_id": "h1", "purpose": "업무에 필요합니다",
            "items": [{"source": "dpkg", "name": "bash", "arch": "amd64", "version": "5.2"}]}).json()
        item = batch["items"][0]
        return replace(call, path=f"/v1/software-request-batches/{batch['id']}/actions", target=str(item["id"]),
                       body={"action": "withdraw", "items": [{"request_id": item["id"], "expected_revision": item["revision"]}]})
    if route == ("DELETE", "/v1/auth/sessions/{session_id}"):
        other = next(s for s in client.get("/v1/auth/sessions", headers=admin).json() if not s["current"])
        return replace(call, path=f"/v1/auth/sessions/{other['id']}")
    if route == ("DELETE", "/v1/users/{user_id}/mfa"):
        repo.update_user(viewer, {"mfa_enabled_at": AT})
        client.delete(f"/v1/users/{viewer}/sessions", headers=admin)
    if route in {("POST", "/v1/auth/mfa/enable"), ("POST", "/v1/auth/mfa/disable")}:
        client.delete("/v1/auth/sessions", headers=admin)
        phone = Phone(client.post("/v1/auth/mfa/setup", headers=admin, json={"password": PASSWORD}).json()["secret"], clock)
        if route[1].endswith("enable"):
            return replace(call, body={"code": phone.code()})
        client.post("/v1/auth/mfa/enable", headers=admin, json={"code": phone.code()})
        return replace(call, body={"password": PASSWORD, "code": phone.code(1)})
    return call


def test_every_changing_route_is_covered_by_a_scenario_or_an_exemption(app, world):
    changing = {(m, p) for m, p in api_routes(app) if m in ("POST", "PUT", "PATCH", "DELETE")}
    assert changing == set(_scenarios(world)) | set(EXEMPT)


@pytest.mark.parametrize("route", sorted(set(_scenarios({"people": {n: {"id": n} for n in ("admin-a", "admin-b", "asker", "viewer")}, "token": {"id": "t"},
    "asset": {"id": 1, "revision": 1}, "spare": {"id": 2}, "rule": {"id": 1}, "single": {"id": 1, "revision": 1}, "report": 1, "match": {"revision": "r"}}))), ids=lambda r: f"{r[0]} {r[1]}")
def test_change_records_who_what_and_where(client, repo, clock, world, route):
    call = _prepared(client, repo, clock, world, route, _scenarios(world)[route])
    before = _entries(client)["total"]
    response = client.request(route[0], call.path, headers=world["admin"], json=call.body)
    assert response.status_code in (200, 201), response.text
    page = _entries(client)
    assert page["total"] == before + 1
    entry = page["items"][0]
    assert (entry["actor_name"], entry["actor_kind"], entry["actor_id"]) == ("admin-a", "session", world["people"]["admin-a"]["id"])
    assert entry["address"] == "192.0.2.10" and entry["occurred_at"] == AT and entry["action"] == call.action
    if call.target:
        assert entry["target_id"] == call.target
    assert entry["detail"], "무엇이 바뀌었는지 남아야 한다"
    if entry["action"] != "host.tags":      # 태그의 이름은 관리자가 지은 그대로 보여 준다
        assert {field for side in entry["detail"].values() for field in side} - {"revision"} <= named_on_screen("AUDIT_FIELD")
    raw = json.dumps(entry, ensure_ascii=False)
    assert not [s for s in (PASSWORD, "another-long-password", "replaced-long-password", AI_KEY, "header-secret-value") if s in raw]


def test_every_recorded_action_and_target_is_named_on_the_screen():
    recorded = recorded_names()
    assert {("user.update", "user"), ("request.approve", "software_request"), ("vulnerability.match.revert", "vulnerability"), ("asset.create", "asset")} <= recorded
    assert {action for action, _ in recorded} == named_on_screen("AUDIT_ACTION")
    assert {target for _, target in recorded} == named_on_screen("AUDIT_TARGET")


def test_entries_carry_the_name_their_target_has_now(client, world):
    admin, ids = world["admin"], {name: user["id"] for name, user in world["people"].items()}
    client.patch(f"/v1/users/{ids['viewer']}", headers=admin, json={"active": False})
    client.put("/v1/hosts/h1/tags", headers=admin, json={"team": "ops"})
    client.put(f"/v1/assets/{world['asset']['id']}", headers=admin, json={"asset_no": "P-1-새번호", "kind": "physical", "expected_revision": world["asset"]["revision"]})
    client.post(f"/v1/software-requests/{world['single']['id']}/actions", headers=admin,
                json={"action": "withdraw", "expected_revision": world["single"]["revision"]})
    client.put("/v1/settings/kernel-policy", headers=admin, json={"rules": [{"os": "debian", "min_kernel": "5.15"}]})
    client.put("/v1/hosts/h2/tags", headers=admin, json={"team": "db"})
    client.delete("/v1/hosts/h2", headers=admin)
    batch = next(e["target_id"] for e in _entries(client, action="request.create")["items"])
    named = {(e["action"], e["target_id"]): e["target_name"] for e in _entries(client, page_size=200)["items"]}
    assert named["user.update", ids["viewer"]] == "viewer"
    assert named["token.create", world["token"]["id"]] == "old"
    assert named["host.tags", "h1"] == "web01"
    assert named["asset.create", str(world["asset"]["id"])] == "P-1-새번호", "지금 찾을 수 있는 이름이어야 한다"
    assert named["request.withdraw", str(world["single"]["id"])] == "corp-app 1.0"
    assert named["request.create", batch] == "web01", "신청은 서버 한 대에 대한 것이다"
    assert named["settings.kernel_policy", "kernel_policy"] is None
    assert named["host.tags", "h2"] is None, "지운 서버에는 지금의 이름이 없다"
    rows = list(csv.DictReader(io.StringIO(client.get("/v1/audit?format=csv&action=user.update", headers=admin).text.lstrip("\ufeff"))))
    assert [row["target_name"] for row in rows] == ["viewer"]


def test_people_in_the_details_are_named(client, world):
    """기록만 보고 누구에 관한 일인지 알 수 있어야 한다."""
    client.delete(f"/v1/tokens/{world['token']['id']}", headers=world["admin"])
    assert _entries(client, action="token.revoke")["items"][0]["detail"]["before"]["username"] == "viewer"
    assert _entries(client, action="token.create")["items"][0]["detail"]["after"]["username"] == "viewer"
    assigned = client.post(f"/v1/software-requests/{world['single']['id']}/actions", headers=world["admin"], json={
        "action": "assign", "assignee_id": world["people"]["admin-b"]["id"], "due_at": "2026-12-01T00:00:00Z", "expected_revision": world["single"]["revision"]})
    assert assigned.status_code == 200, assigned.text
    after = _entries(client, action="request.assign")["items"][0]["detail"]["after"]
    assert after["assignee"] == "admin-b" and world["people"]["admin-b"]["id"] not in json.dumps(after)


def test_update_keeps_only_the_values_that_changed(client, world):
    client.put("/v1/hosts/h1/tags", headers=world["admin"], json={"team": "ops", "env": "prod"})
    client.put("/v1/hosts/h1/tags", headers=world["admin"], json={"team": "db", "env": "prod"})
    assert _entries(client)["items"][0]["detail"] == {"before": {"team": "ops"}, "after": {"team": "db"}}


def test_password_reset_and_new_secrets_are_recorded_as_facts_only(client, world):
    client.patch(f"/v1/users/{world['people']['viewer']['id']}", headers=world["admin"], json={"password": "replaced-long-password"})
    assert _entries(client)["items"][0]["detail"]["after"] == {"password": "초기화"}
    client.put("/v1/settings/ai", headers=world["admin"], json=AI_SETTINGS)
    after = _entries(client)["items"][0]["detail"]["after"]
    assert (after["api_key"], after["header_values"], after["has_api_key"]) == ("새 값 입력", ["X-Team"], True)
    client.put("/v1/settings/ai", headers=world["admin"], json=AI_SETTINGS)
    again = _entries(client)["items"][0]["detail"]
    assert again == {"before": {}, "after": {"api_key": "새 값 입력", "header_values": ["X-Team"]}}, "같은 설정이라도 키를 바꾼 사실은 남는다"


def test_saving_without_a_change_is_not_a_change(client, world):
    client.put("/v1/hosts/h1/tags", headers=world["admin"], json={"team": "ops"})
    before = _entries(client)["total"]
    assert client.put("/v1/hosts/h1/tags", headers=world["admin"], json={"team": "ops"}).status_code == 200
    assert _entries(client)["total"] == before


def test_import_records_every_changed_asset(client, world):
    before = _entries(client)["total"]
    rows = [{"asset_no": "P-1", "note": "옮김"}, {"asset_no": "P-2"}, {"asset_no": "P-20", "kind": "physical"}]
    assert client.post("/v1/assets/import", headers=world["admin"], json={"mode": "upsert", "rows": rows}).status_code == 200
    page = _entries(client)
    assert page["total"] == before + 2, "값이 그대로인 P-2 는 남기지 않는다"
    assert {(e["action"], e["target_id"]) for e in page["items"][:2]} >= {("asset.update", str(world["asset"]["id"]))}
    updated = next(e for e in page["items"][:2] if e["action"] == "asset.update")
    assert updated["detail"] == {"before": {"note": ""}, "after": {"note": "옮김"}}


def test_generated_report_names_the_person(client, world):
    client.put("/v1/settings/ai", headers=world["admin"], json=AI_SETTINGS)
    created = client.post("/v1/reports", headers=world["admin"])
    assert created.status_code == 200, created.text
    entry = _entries(client)["items"][0]
    assert (entry["action"], entry["target_id"], entry["actor_name"]) == ("report.create", str(created.json()["id"]), "admin-a")


def test_viewing_the_shared_collection_token_is_recorded(client, world):
    client.get("/v1/enrollment?base_url=https://inv.example.com&include_token=true", headers=world["admin"])
    entry = _entries(client)["items"][0]
    assert entry["action"] == "enrollment.token_view" and STATIC["ingest"] not in json.dumps(entry["detail"])


def test_refused_change_leaves_no_record(client, world):
    before = _entries(client)["total"]
    assert client.post("/v1/users", headers=world["admin"], json={"username": "admin-b", "password": PASSWORD, "role": "read"}).status_code == 409
    assert client.delete("/v1/hosts/none", headers=world["admin"]).status_code == 404
    assert client.put("/v1/hosts/h1/tags", headers=bearer(STATIC["read"]), json={"a": "b"}).status_code == 403
    assert _entries(client)["total"] == before


def test_change_is_rolled_back_when_the_record_cannot_be_written(app, client, repo, world, monkeypatch):
    def broken(values):
        raise RuntimeError("감사 기록 실패")

    monkeypatch.setattr(repo, "add_audit", broken)
    quiet = TestClient(app, raise_server_exceptions=False)
    for route in (("PUT", "/v1/hosts/{host_id}/tags"), ("DELETE", "/v1/hosts/{host_id}"), ("POST", "/v1/users"), ("PUT", "/v1/settings/kernel-policy"),
                  ("DELETE", "/v1/assets/{asset_id}"), ("POST", "/v1/tokens")):
        call = _scenarios(world)[route]
        assert quiet.request(route[0], call.path, headers=world["admin"], json=call.body).status_code == 500
    monkeypatch.undo()
    assert client.get("/v1/hosts/h1", headers=world["admin"]).json()["tags"] == {}
    assert client.get("/v1/hosts/h2", headers=world["admin"]).status_code == 200
    assert "new-user" not in client.get("/v1/users", headers=world["admin"]).text
    assert client.get("/v1/settings/kernel-policy", headers=world["admin"]).json()["rules"] == []
    assert client.get(f"/v1/assets/{world['spare']['id']}", headers=world["admin"]).status_code == 200
    assert "agent" not in [t["name"] for t in listed_tokens(client)]


def test_logging_out_with_an_issued_token_is_recorded_as_its_revocation(client, world):
    issued = client.post("/v1/tokens", headers=world["admin"], json={"name": "backup", "role": "admin", "user_id": world["people"]["admin-b"]["id"]}).json()
    before = _entries(client)["total"]
    leave = lambda query="": client.post(f"/v1/auth/logout{query}", headers=bearer(issued["access_token"])).json()
    assert leave() == {"kept": True} and _entries(client)["total"] == before, "다른 프로그램도 쓰는 토큰이라, 회수하라고 할 때만 회수한다"
    assert leave("?revoke=true") == {"kept": False}
    page = _entries(client)
    entry = page["items"][0]
    assert page["total"] == before + 1
    assert (entry["action"], entry["target_id"], entry["actor_name"], entry["actor_kind"]) == ("token.revoke", issued["id"], "admin-b (backup)", "api")
    assert entry["detail"]["before"]["name"] == "backup"
    assert client.post("/v1/auth/logout", headers=world["admin"]).json() == {"kept": False}
    assert client.post("/v1/auth/logout?revoke=true", headers=bearer(STATIC["admin"])).json() == {"kept": True}
    assert _entries(client)["total"] == before + 1


def test_static_and_api_tokens_are_named(client, world):
    client.put("/v1/hosts/h1/tags", headers=bearer(STATIC["admin"]), json={"a": "1"})
    assert (_entries(client)["items"][0]["actor_kind"], _entries(client)["items"][0]["actor_name"]) == ("static", "환경변수 토큰")
    issued = client.post("/v1/tokens", headers=world["admin"], json={"name": "deploy", "role": "admin", "user_id": world["people"]["admin-b"]["id"]}).json()
    client.put("/v1/hosts/h1/tags", headers=bearer(issued["access_token"]), json={"a": "2"})
    entry = _entries(client)["items"][0]
    assert (entry["actor_kind"], entry["actor_name"]) == ("api", "admin-b (deploy)")


def test_history_can_be_filtered_paged_and_exported(client, world):
    for value in "123":
        client.put("/v1/hosts/h1/tags", headers=world["admin"], json={"a": value})
    client.put("/v1/hosts/h2/tags", headers=bearer(STATIC["admin"]), json={"a": "9"})
    assert _entries(client, action="host.", target_type="host", target_id="h1")["total"] == 3
    assert _entries(client, action="host")["total"] == _entries(client, action="host.tag")["total"] == 0, "점으로 끝나지 않으면 그 동작만 찾는다"
    assert _entries(client, actor="ADMIN-A", action="host.tags")["total"] == 3
    assert _entries(client, since="2026-11-05T00:00:01Z")["total"] == 0 and _entries(client, until="2026-11-05T00:00:00Z")["total"] == 0
    page = _entries(client, action="host.tags", page=2, page_size=3)
    assert (page["total"], page["page"], len(page["items"])) == (4, 2, 1)
    assert client.get("/v1/audit?since=yesterday", headers=world["admin"]).status_code == 422
    assert _entries(client, actor="%")["total"] == 0, "LIKE 기호를 글자 그대로 찾는다"
    exported = client.get("/v1/audit?format=csv&action=host.tags", headers=world["admin"])
    rows = list(csv.DictReader(io.StringIO(exported.text.lstrip("\ufeff"))))
    assert len(rows) == 4 and rows[0]["target_id"] == "h2" and rows[1]["actor_name"] == "admin-a"


def test_history_is_found_by_the_names_people_know(client, world):
    """대상의 번호나 지금 이름, 기록에 남은 값으로 찾는다."""
    admin, token = world["admin"], world["token"]["id"]
    client.put("/v1/hosts/h1/tags", headers=admin, json={"path": "C:\\Program Files\\100%", "team": "인프라운영"})
    client.put(f"/v1/assets/{world['asset']['id']}", headers=admin, json={"asset_no": "Q-7", "kind": "physical", "expected_revision": world["asset"]["revision"]})
    client.delete("/v1/hosts/h2", headers=admin)
    request = str(world["single"]["id"])
    client.post(f"/v1/software-requests/{request}/actions", headers=admin, json={"action": "withdraw", "expected_revision": world["single"]["revision"]})
    found = lambda q: {(e["action"], e["target_id"]) for e in _entries(client, q=q, page_size=200)["items"]}  # noqa: E731
    asset = str(world["asset"]["id"])
    batch = next(e["target_id"] for e in _entries(client, action="request.create")["items"])
    assert found("WEB01") == {("host.tags", "h1"), ("request.create", batch)}
    assert found("store01") == {("host.delete", "h2")}, "지운 서버는 기록에 남은 이름으로 찾는다"
    assert found("q-7") == found("P-1") == {("asset.create", asset), ("asset.update", asset)}
    about = lambda name: {("user.create", world["people"][name]["id"]), ("user.password_change", world["people"][name]["id"])}  # noqa: E731
    assert found("viewer") == {*about("viewer"), ("token.create", token)}
    assert found(token[:12]) == {("token.create", token)}
    assert found("admin-a") == about("admin-a"), "그 사람이 바꾼 것은 actor 로 찾는다"
    assert found("corp-app 1.0") == {("request.withdraw", request)}
    assert found("old-app") == {("preapproval.create", str(world["rule"]["id"]))}
    assert found("C:\\Program") == found("100%") == found("인프라") == {("host.tags", "h1")}, "역슬래시와 LIKE 기호를 글자 그대로 찾는다"
    rows = csv.DictReader(io.StringIO(client.get("/v1/audit?format=csv&q=store01", headers=admin).text.lstrip("\ufeff")))
    assert [row["target_id"] for row in rows] == ["h2"]


@pytest.mark.parametrize("q, value, found", [
    ("db1", "250244e3bfcf2786db1e5e69340a1e85", False), ("db1", "8adb1bf0-e29b-41d4-a716-446655440000", False), ("DB1", "8a7b0cf0-e29b-41d4-a716-4466db144000", False),
    ("db1", "db144e3bfcf2786e5e69340a1e8250e5", True), ("8ADB1BF0-e29b", "8adb1bf0-e29b-41d4-a716-446655440000", True),
    ("db1", "db1.example.com", True), ("db1", "mydb1", True), ("db1", "backup-20261225-DB1", True), ("db1", "dpkg/libdb1/amd64", True),
    ("1234", "210235978112345678", True),
])
def test_a_name_is_not_found_in_the_middle_of_a_random_number(repo, clock, q, value, found):
    """db1·dc01 처럼 16진수로만 된 이름은 서버·사용자·토큰의 번호 한가운데에도 우연히 나온다. 3,000대를 등록한 서버에서는 db1 에 상관없는 기록이 44건 섞였다."""
    trail, person = AuditTrail(repo, clock), Actor("session", "u1", "kim")
    trail.write(person, AuditedChange("host.tags", "host", value, None, {"team": "x"}))
    trail.write(person, AuditedChange("request_scope.update", "user", "u2", {"host_ids": []}, {"host_ids": ["h1", value]}))
    assert repo.list_audit(q=q)[0] == (2 if found else 0)
    assert repo.list_audit(q=value)[0] == 2


def test_records_survive_the_deletion_of_their_target(client, world):
    client.put("/v1/hosts/h2/tags", headers=world["admin"], json={"a": "1"})
    client.delete("/v1/hosts/h2", headers=world["admin"])
    assert [e["action"] for e in _entries(client, target_id="h2")["items"]] == ["host.delete", "host.tags"]


def test_the_next_one_does_not_take_over_the_history_of_a_deleted_one(client, repo, world):
    """SQLite 가 지운 번호를 다시 쓰면 지운 자산의 등록과 삭제가 나중에 만든 자산의 일로 보인다."""
    admin, old = world["admin"], world["spare"]["id"]
    assert client.delete(f"/v1/assets/{old}", headers=admin).is_success and client.delete(f"/v1/reports/{world['report']}", headers=admin).is_success
    new = client.post("/v1/assets", headers=admin, json={"asset_no": "P-3", "kind": "physical"}).json()["id"]

    def history(asset_id):
        return [(e["action"], e["target_name"]) for e in _entries(client, target_type="asset", target_id=asset_id)["items"]]

    assert history(old) == [("asset.delete", None), ("asset.create", None)]
    assert history(new) == [("asset.create", "P-3")]
    assert repo.add_report(AT, "m", "본문", {}, None, None) != world["report"]


def test_long_values_are_cut_and_control_characters_removed(repo, clock):
    trail = AuditTrail(repo, clock)
    trail.write(Actor("session", "u", "a" * 300, "b" * 90), AuditedChange("x.y", "host", "h" * 900, None, {"note": "가" * 5000 + "\x00", "ids": [str(i) for i in range(5000)], "line": "a\x1b\nb"}))
    total, (entry,) = repo.list_audit()
    assert total == 1 and len(entry["target_id"]) == 512 and len(entry["address"]) == 64
    assert len(json.dumps(entry["detail"])) < 20_000 and entry["detail"]["after"]["line"] == "a\nb"


def test_a_change_in_a_long_list_keeps_what_changed(repo, clock):
    """요청 범위는 1,000대까지다. 전후 목록을 앞에서부터 자르면 어느 서버를 넣고 뺐는지 남지 않는다."""
    trail, person = AuditTrail(repo, clock), Actor("session", "u1", "kim")
    hosts = [f"node-{number:04d}" for number in range(1_000)]

    def recorded(old, new):
        trail.write(person, AuditedChange("request_scope.update", "user", "u2", {"host_ids": old}, {"host_ids": new}))
        [entry] = repo.list_audit(limit=1)[1]
        return entry["detail"]["before"]["host_ids"], entry["detail"]["after"]["host_ids"]

    assert recorded(hosts, [*hosts[1:], "node-new"]) == (["그대로 999개", "node-0000"], ["그대로 999개", "node-new"])
    assert repo.list_audit(q="node-0000")[0] == 1, "뺀 서버의 ID 로 찾을 수 있다"
    removed, added = recorded(hosts[:600], hosts[300:])
    assert removed == ["그대로 300개", *hosts[:199], "외 101개"] and added == ["그대로 300개", *hosts[600:799], "외 201개"]
    assert recorded(hosts[:300], hosts[300:]) == ([*hosts[:200], "외 100개"], [*hosts[300:500], "외 500개"])
    assert recorded(hosts[:3], hosts[1:4]) == (hosts[:3], hosts[1:4]), "짧은 목록은 그대로 남긴다"


def test_repository_offers_no_way_to_change_or_delete_records():
    assert {n for n, _ in inspect.getmembers(AuditRepository, inspect.isfunction)} == {"add_audit", "list_audit", "every_audit"}


def test_pruning_and_deleting_everything_keeps_the_history(client, repo, world):
    before = _entries(client)["total"]
    late = "2099-01-01T00:00:00.000000Z"
    repo.prune(late, snapshots_before=late, events_before=late, hosts_before=late)
    for host in repo.list_hosts():          # 신청 이력이 있는 서버는 정리가 남긴다
        repo.delete_host(host["host_id"], late, close_requests=True)
    assert repo.list_hosts() == [] and _entries(client)["total"] == before
