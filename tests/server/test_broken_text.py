"""저장할 수 없는 글자(짝 없는 대체 문자)가 어느 쓰기 요청의 어느 자리에 와도 서버 오류가 되지 않는다.

경로와 본문을 OpenAPI 에서 읽으므로 새 API 도 저절로 검사한다.
"""
from __future__ import annotations

import json
from typing import Any, Iterator

import pytest
from fastapi.testclient import TestClient

from swinventory.server.app import ApiSettings, create_app
from tests.server.access import STATIC, bearer, create_user, session
from tests.server.conftest import dpkg, make_snapshot
from tests.server.test_permissions import _SAMPLE

LONE_SURROGATE = "\ud800"
FREE_FORM = {"/v1/hosts/{host_id}/tags": {"team": "a"}, "/v1/software-request-scopes/{user_id}": {"host_ids": ["h1"]}}  # 스키마에 필드가 없는 본문


def _example(schema: dict[str, Any], defs: dict[str, Any]) -> Any:
    """스키마에 맞는 값 하나."""
    if "$ref" in schema:
        return _example(defs[schema["$ref"].rsplit("/", 1)[1]], defs)
    if choices := schema.get("anyOf") or schema.get("oneOf"):
        return _example(next(choice for choice in choices if choice.get("type") != "null"), defs)
    if "enum" in schema or "const" in schema:
        return schema.get("const") or schema["enum"][0]
    if schema.get("type") == "object":
        return {name: _example(field, defs) for name, field in schema.get("properties", {}).items()} or {"key": "x"}
    if schema.get("type") == "array":
        return [_example(schema["items"], defs)]
    return {"integer": 1, "number": 1, "boolean": True}.get(schema.get("type"), "x")


def _broken(value: Any) -> Iterator[Any]:
    """값이나 키 하나만 깨진 본문들."""
    yield LONE_SURROGATE
    if isinstance(value, dict):
        yield from ({**value, name: worse} for name, inner in value.items() for worse in _broken(inner))
        yield from ({**value, LONE_SURROGATE: wrong} for wrong in ("x", 5))
    elif isinstance(value, list):
        yield from ([*value[:at], worse, *value[at + 1:]] for at, inner in enumerate(value) for worse in _broken(inner))


@pytest.fixture
def client(repo, clock):
    settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), read_tokens=(STATIC["read"],), admin_tokens=(STATIC["admin"],))
    return TestClient(create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": "k" * 40}), raise_server_exceptions=False)


def test_broken_text_is_never_a_server_error(client, service):
    """받은 글자를 오류 문구에 넣는 곳까지 가도록 실제로 있는 서버·사용자·자산에 보낸다."""
    service.ingest(make_snapshot(host_id="h1", packages=[dpkg("bash", "5.2")]))
    create_user(client, "root", "admin")
    person = session(client, "root")
    client.post("/v1/assets", headers=person, json={"asset_no": "A-1", "kind": "physical"})
    targets = {**_SAMPLE, "user_id": create_user(client, "requester", "request")["id"]}
    spec = client.app.openapi()
    failed, sent = [], 0
    for template, methods in spec["paths"].items():
        path = template
        for name, value in targets.items():
            path = path.replace("{" + name + "}", value)
        for method in methods.keys() & {"post", "put", "patch", "delete"}:
            content = methods[method].get("requestBody", {}).get("content", {}).get("application/json")
            if not content:
                continue
            for body in _broken(FREE_FORM.get(template) or _example(content["schema"], spec["components"]["schemas"])):
                headers = bearer(STATIC["ingest"]) if template.startswith("/v1/ingest") else person
                response = client.request(method, path, content=json.dumps(body), headers={**headers, "Content-Type": "application/json"})
                sent += 1
                if response.status_code >= 500:
                    failed.append((method, path, json.dumps(body)[:200], response.status_code))
    assert sent > 200 and not failed, f"{len(failed)}/{sent}: {failed[:5]}"
