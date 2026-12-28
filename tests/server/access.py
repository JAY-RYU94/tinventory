"""권한·감사 시험이 함께 쓰는 도구: 역할별 자격증명과, 등록된 모든 API 를 순회하는 목록."""
from __future__ import annotations

import base64
import hashlib
import hmac
from dataclasses import dataclass, field

from fastapi.routing import APIRoute

PASSWORD = "correct horse battery staple"
TEMPORARY = "temporary horse battery staple"  # 관리자가 정해 주는 첫 비밀번호
STATIC = {"ingest": "ing", "read": "rd", "admin": "ad"}


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def create_user(client, username: str, role: str, *, password: str = PASSWORD, admin: str = STATIC["admin"]) -> dict:
    """첫 로그인 때 비밀번호를 password 로 바꾼, 바로 쓸 수 있는 계정."""
    created = client.post("/v1/users", headers=bearer(admin), json={"username": username, "password": TEMPORARY, "role": role})
    assert created.status_code == 201, created.text
    first_login(client, username, password)
    return created.json()


def first_login(client, username: str, password: str = PASSWORD) -> dict[str, str]:
    """TEMPORARY 로 만든 계정의 첫 로그인. 비밀번호를 password 로 바꾸고 이어서 쓰는 로그인을 준다."""
    return change_password(client, session(client, username, TEMPORARY), TEMPORARY, password)


def session(client, username: str, password: str = PASSWORD) -> dict[str, str]:
    response = client.post("/v1/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return bearer(response.json()["access_token"])


def change_password(client, headers: dict[str, str], current: str, new: str) -> dict[str, str]:
    """본인이 비밀번호를 바꾸고 이어서 쓰는 새 세션."""
    response = client.post("/v1/auth/password", headers=headers, json={"current_password": current, "new_password": new})
    assert response.status_code == 200, response.text
    return bearer(response.json()["access_token"])


def listed_tokens(client, *, admin: str = STATIC["admin"], **where) -> list[dict]:
    """토큰 목록 가운데 where 에 맞는 것(목록 API 의 조건이거나 열의 값)."""
    response = client.get("/v1/tokens", headers=bearer(admin), params={"page_size": 200})
    assert response.status_code == 200, response.text
    page = response.json()
    assert page["total"] == len(page["items"]), "한 쪽에 다 들어오지 않았다"
    return [row for row in page["items"] if all(row[column] == value for column, value in where.items())]


class Phone:
    """인증 앱. 서버 구현을 빌리지 않고 따로 계산해, 다른 앱과도 같은 코드가 나오는지 함께 확인한다."""

    def __init__(self, secret: str, clock):
        self._secret, self._clock = base64.b32decode(secret), clock

    def code(self, steps: int = 0) -> str:
        """지금 보이는 코드. steps 는 시계가 어긋난 단계(30초)의 수."""
        counter = int(self._clock().timestamp()) // 30 + steps
        digest = hmac.new(self._secret, counter.to_bytes(8, "big"), hashlib.sha1).digest()
        start = digest[19] % 16
        return str((int.from_bytes(digest[start:start + 4], "big") % 2 ** 31) % 1_000_000).zfill(6)

    def wrong(self) -> str:
        return next(code for code in ("000000", "111111", "222222", "333333") if code not in {self.code(s) for s in (-1, 0, 1)})


def api_routes(app) -> list[tuple[str, str]]:
    """(메서드, 경로 틀) 목록. 정적 파일과 MCP 는 빠진다."""
    found = set()

    def walk(routes):
        for route in routes:
            if isinstance(route, APIRoute):
                found.update((method, route.path_format) for method in route.methods - {"HEAD", "OPTIONS"})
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
