"""범위를 벗어난 번호·쪽·날짜에는 서버 오류가 아니라 어디가 틀렸는지 알리는 422 로 답한다. 입력은 OpenAPI 에서 읽으므로 새 API 도 저절로 검사한다."""
from __future__ import annotations

from typing import Any, Iterator

import pytest
from fastapi.testclient import TestClient

from swinventory.server.app import ApiSettings, create_app
from tests.server.access import STATIC, bearer, create_user, session
from tests.server.conftest import T0, Clock, dpkg, make_snapshot
from tests.server.test_permissions import _SAMPLE

MAX = 2**31 - 1  # PostgreSQL 의 INTEGER
MOMENTS = ("0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-12:00", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z")  # 앞의 둘은 UTC 로 옮길 수 없다


class Input:
    """요청의 정수나 글자 하나. where 는 오류가 가리키는 자리와 같은 모양이다."""

    def __init__(self, method: str, path: str, where: tuple[str, ...], schema: dict[str, Any]):
        self.method, self.path, self.where, self.schema = method, path, where, schema

    def __str__(self) -> str:
        return f"{self.method} {self.path} {'.'.join(self.where)}"


def _shapes(schema: dict[str, Any], defs: dict[str, Any], where: tuple[str, ...]) -> Iterator[tuple[tuple[str, ...], dict[str, Any]]]:
    """스키마와 그 안쪽의 값 하나하나(정수, 글자)."""
    if "$ref" in schema:
        schema = defs[schema["$ref"].rsplit("/", 1)[1]]
    for choice in schema.get("anyOf", ()):
        yield from _shapes(choice, defs, where)
    if schema.get("type") in ("integer", "string"):
        yield where, schema
    if schema.get("type") == "array":
        yield from _shapes(schema["items"], defs, (*where, "0"))
    for name, field in schema.get("properties", {}).items():
        yield from _shapes(field, defs, (*where, name))


def inputs(spec: dict[str, Any], kind: str) -> list[Input]:
    defs, found = spec["components"]["schemas"], []
    for path, methods in spec["paths"].items():
        for method, operation in methods.items():
            shapes = [((parameter["in"], parameter["name"]), parameter["schema"]) for parameter in operation.get("parameters", ()) if parameter["in"] != "header"]
            body = operation.get("requestBody", {}).get("content", {}).get("application/json")
            shapes += [(("body",), body["schema"])] if body else []
            found += [Input(method, path, place, value) for where, schema in shapes for place, value in _shapes(schema, defs, where) if value["type"] == kind]
    return found


def _example(schema: dict[str, Any], defs: dict[str, Any]) -> Any:
    """스키마에 맞는 값 하나."""
    if "$ref" in schema:
        return _example(defs[schema["$ref"].rsplit("/", 1)[1]], defs)
    if choices := schema.get("anyOf"):
        return _example(next(choice for choice in choices if choice.get("type") != "null"), defs)
    if "enum" in schema or "const" in schema:
        return schema.get("const") or schema["enum"][0]
    if schema.get("type") == "object":
        return {name: _example(field, defs) for name, field in schema.get("properties", {}).items()}
    if schema.get("type") == "array":
        return [_example(schema["items"], defs)]
    return {"integer": schema.get("minimum", 1), "number": 1, "boolean": True}.get(schema.get("type"), "x" * schema.get("minLength", 5))


@pytest.fixture(scope="module")
def site(shared_repo):
    """번호 1 인 신청·자산과 사용자가 하나씩 있는 서버. 안쪽 코드까지 가려면 실제로 있는 것에 보내야 한다."""
    settings = ApiSettings(ingest_tokens=(STATIC["ingest"],), read_tokens=(STATIC["read"],), admin_tokens=(STATIC["admin"],))
    app = create_app(shared_repo, settings, clock=Clock(), env={"SWINV_JWT_SECRET": "k" * 40}, llm_factory=lambda config: pytest.fail("LLM 을 불렀다"))
    client = TestClient(app, raise_server_exceptions=False)
    assert client.post("/v1/ingest", headers=bearer(STATIC["ingest"]), json=make_snapshot(at=T0, packages=[dpkg("corp-app", "1.0")]).to_dict()).status_code == 200
    create_user(client, "root", "admin")
    person, product = session(client, "root"), {"source": "dpkg", "name": "corp-app", "arch": "amd64"}
    assert client.put("/v1/software-products/classification", headers=person, json={**product, "category": "business_app", "evidence": "사내 앱"}).status_code == 200
    assert client.post("/v1/assets", headers=person, json={"asset_no": "A-1", "kind": "physical"}).status_code == 201
    assert client.post("/v1/software-request-batches", headers=person, json={"host_id": "h1", "purpose": "업무에 씁니다", "items": [{**product, "version": "1.0"}]}).status_code == 201
    targets = {**_SAMPLE, "user_id": create_user(client, "requester", "request")["id"]}

    def send(item: Input, value: Any):
        """이 입력에만 value 를 넣고 나머지는 스키마에 맞게 채워 보낸다."""
        spec = client.app.openapi()
        operation, path, query = spec["paths"][item.path][item.method], item.path, {}
        if item.where[0] == "path":
            path = path.replace("{" + item.where[1] + "}", str(value))
        elif item.where[0] == "query":
            query[item.where[1]] = value
        for name, sample in targets.items():
            path = path.replace("{" + name + "}", sample)
        body = operation.get("requestBody", {}).get("content", {}).get("application/json")
        content = _example(body["schema"], spec["components"]["schemas"]) if body else None
        if item.where[0] == "body" and len(item.where) > 1:
            inside = content
            for key in item.where[1:-1]:
                inside = inside[int(key) if isinstance(inside, list) else key]
            last = item.where[-1]
            inside[int(last) if isinstance(inside, list) else last] = value
        headers = bearer(STATIC["ingest"]) if item.path.startswith("/v1/ingest") else person
        return client.request(item.method, path, params=query, json=content, headers=headers)

    return client.app.openapi(), send


def test_every_integer_input_states_a_range_the_database_can_store(site):
    spec, _ = site
    found = inputs(spec, "integer")
    assert len(found) > 40
    assert [str(item) for item in found if "minimum" not in item.schema or not item.schema.get("maximum", MAX + 1) <= MAX] == []


def _named(response, item: Input) -> bool:
    """422 이고 어디가 틀렸는지 알리는가. 계정·토큰·AI 설정의 오류에는 비밀값이 섞일 수 있어 자리를 적지 않는다."""
    detail = response.json()["detail"]
    return response.status_code == 422 and (detail == "입력값의 형식과 길이를 확인하세요." or [*item.where] in [[str(part) for part in error["loc"]] for error in detail])


def test_a_number_out_of_range_is_refused_and_the_place_is_named(site):
    """수집 본문은 뺀다. 틀린 항목만 버리고 나머지를 받는다(test_ingest_tolerance)."""
    spec, send = site
    tries = [(item, int(value)) for item in inputs(spec, "integer") if item.path != "/v1/ingest"
             for value in (item.schema["minimum"] - 1, item.schema["maximum"] + 1, MAX + 1)]
    assert len(tries) > 100
    assert [(str(item), value) for item, value in tries if not _named(send(item, value), item)] == []


def test_the_largest_number_and_impossible_moments_are_never_a_server_error(site):
    """글자를 받는 자리는 날짜일 수도 있다. 나타낼 수 없는 시각과 옛 시각을 모두 넣어 본다."""
    spec, send = site
    tries = [(item, MAX) for item in inputs(spec, "integer") if item.schema.get("maximum", MAX) == MAX]
    tries += [(item, moment) for item in inputs(spec, "string") if not item.schema.keys() & {"enum", "const", "pattern"} for moment in MOMENTS]
    assert len(tries) > 300
    assert [(str(item), value) for item, value in tries if send(item, value).status_code >= 500] == []


def test_a_missing_number_is_404(site):
    spec, send = site
    ids = [item for item in inputs(spec, "integer") if item.where[0] == "path" and item.method == "get"]
    assert {item.where[1] for item in ids} >= {"asset_id", "report_id", "batch_id", "request_id"}
    assert {(str(item), send(item, MAX).status_code) for item in ids} == {(str(item), 404) for item in ids}


@pytest.mark.parametrize("path", ["/v1/events", "/v1/audit"])
@pytest.mark.parametrize("name", ["since", "until"])
def test_an_impossible_moment_is_refused_with_the_name_of_the_condition(site, path, name):
    spec, send = site
    item = next(item for item in inputs(spec, "string") if (item.path, item.where) == (path, ("query", name)))
    for moment in ("0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-12:00", "2026-02-30", "어제"):
        response = send(item, moment)
        assert response.status_code == 422 and name in response.text and "ISO-8601" in response.text, moment
    assert send(item, "2026-11-05T09:00:00+09:00").status_code == send(item, "2026-11-05").status_code == send(item, "").status_code == 200
