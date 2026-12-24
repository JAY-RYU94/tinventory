"""권한·감사 시험이 함께 쓰는 도구: 역할별 자격증명과, 등록된 모든 API 를 순회하는 목록."""
from __future__ import annotations

from dataclasses import dataclass, field

from fastapi.routing import APIRoute

PASSWORD = "correct horse battery staple"
STATIC = {"ingest": "ing", "read": "rd", "admin": "ad"}


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def create_user(client, username: str, role: str) -> dict:
    response = client.post("/v1/users", headers=bearer(STATIC["admin"]), json={"username": username, "password": PASSWORD, "role": role})
    assert response.status_code == 201, response.text
    return response.json()


def session(client, username: str) -> dict[str, str]:
    response = client.post("/v1/auth/login", json={"username": username, "password": PASSWORD})
    assert response.status_code == 200, response.text
    return bearer(response.json()["access_token"])


def api_routes(app) -> list[tuple[str, str]]:
    """(메서드, 경로 틀) 목록. 정적 파일과 MCP 는 빠진다."""
    found = set()

    def walk(routes):
        for route in routes:
            if isinstance(route, APIRoute):
                found.update((method, route.path) for method in route.methods - {"HEAD", "OPTIONS"})
            elif getattr(route, "original_router", None) is not None:  # FastAPI 의 지연 라우터
                walk(route.original_router.routes)
            elif getattr(route, "routes", None):
                walk(route.routes)

    walk(app.routes)
    return sorted(found, key=lambda item: (item[1], item[0]))


@dataclass
class Call:
    """성공하는 변경 요청 하나와, 감사 기록에 남아야 할 내용."""

    path: str
    body: object = None
    action: str = ""
    target: str = ""
    headers: dict[str, str] | None = None
    params: dict[str, str] = field(default_factory=dict)
