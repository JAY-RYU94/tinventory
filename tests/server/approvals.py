"""승인 시험이 함께 쓰는 서버: 관리자와 요청자의 세션, 업무용 앱이 설치된 호스트."""
from __future__ import annotations

import threading
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import event

from swinventory.server.app import ApiSettings, create_app
from tests.server.access import STATIC, bearer, create_user, session
from tests.server.conftest import dpkg, make_snapshot

PEOPLE = {"alice": "admin", "bob": "admin", "kim": "request", "lee": "request"}


def product(name: str, version: str = "1.0", source: str = "dpkg", arch: str = "amd64") -> dict[str, str]:
    return {"source": source, "name": name, "arch": arch, "version": version}


class ApprovalSite:
    def __init__(self, repo, clock, **settings):
        self.repo, self.clock = repo, clock
        self.restart(**settings)
        self.ids = {name: create_user(self.client, name, role)["id"] for name, role in PEOPLE.items()}
        self._sessions: dict[tuple, dict[str, str]] = {}

    def restart(self, **settings) -> None:
        """설정을 바꿔 서버를 다시 띄운다. 저장된 것과 로그인한 세션은 그대로다."""
        tokens = {f"{role}_tokens": (token,) for role, token in STATIC.items()}
        self.client = TestClient(create_app(self.repo, ApiSettings(**tokens, **settings), clock=self.clock, env={"SWINV_JWT_SECRET": "k" * 40}))

    def headers(self, who: str) -> dict[str, str]:
        """시계를 옮기면 세션이 끝나므로 시각마다 다시 로그인한다. PEOPLE 에 없는 이름은 환경변수 토큰의 역할이다."""
        if who not in PEOPLE:
            return bearer(STATIC[who])
        key = (who, self.clock.now)
        if key not in self._sessions:
            self._sessions[key] = session(self.client, who)
        return self._sessions[key]

    def get(self, who: str, path: str, **params):
        response = self.client.get(path, headers=self.headers(who), params=params)
        assert response.status_code == 200, response.text
        return response.json()

    def post(self, who: str, path: str, body: dict):
        return self.client.post(path, headers=self.headers(who), json=body)

    def install(self, host_id: str, *packages, sources=("dpkg",)) -> None:
        self.clock.advance(seconds=1)  # 같은 시각의 스냅샷은 중복으로 버려진다
        snapshot = make_snapshot(host_id=host_id, hostname=f"{host_id}.example", at=self.clock.now, packages=packages, sources=sources)
        response = self.client.post("/v1/ingest", headers=self.headers("ingest"), json=snapshot.to_dict())
        assert response.status_code == 200, response.text

    def classify(self, name: str, category: str = "business_app", source: str = "dpkg", arch: str = "amd64", shown: str = "") -> None:
        found = self.get("alice", "/v1/software-products", q=name)["items"]
        revision = next((row["revision"] for row in found if (row["source"], row["name"], row["arch"]) == (source, name, arch)), None)
        response = self.client.put("/v1/software-products/classification", headers=self.headers("alice"), json={
            "source": source, "name": name, "arch": arch, "category": category, "product_name": shown or name, "publisher": "Example",
            "evidence": "제품과 사용 범위를 확인했습니다.", "expected_revision": revision})
        assert response.status_code == 200, response.text

    def preapprove(self, item: dict[str, str], who: str = "alice") -> int:
        """제품을 모든 서버에 허용하고 규칙의 번호를 돌려준다. 버전은 보내지 않는다(모든 버전에 걸린다)."""
        response = self.post(who, "/v1/software-preapprovals", {key: item[key] for key in ("source", "name", "arch")})
        assert response.status_code == 201, response.text
        return response.json()["id"]

    def allow_hosts(self, who: str, *host_ids: str) -> None:
        response = self.client.put(f"/v1/software-request-scopes/{self.ids[who]}", headers=self.headers("alice"), json={"host_ids": list(host_ids)})
        assert response.status_code == 200, response.text

    def submit(self, who: str, host_id: str, *products: dict[str, str]):
        return self.post(who, "/v1/software-request-batches", {"host_id": host_id, "items": list(products), "purpose": "업무에 필요한 앱입니다."})

    def requested(self, who: str, host_id: str, item: dict[str, str]) -> dict:
        response = self.submit(who, host_id, item)
        assert response.status_code == 201, response.text
        return response.json()["items"][0]

    def request(self, request_id: int, who: str = "alice") -> dict:
        return self.get(who, f"/v1/software-requests/{request_id}")

    def act(self, who: str, request_id: int, action: str, **fields):
        """지금 개정 번호로 처리한다."""
        return self.post(who, f"/v1/software-requests/{request_id}/actions",
                         {"action": action, "expected_revision": self.request(request_id)["revision"], **fields})

    def assign(self, request_id: int, to: str = "alice", days: float = 7) -> None:
        response = self.act("alice", request_id, "assign", assignee_id=self.ids[to], due_at=self.after(days=days))
        assert response.status_code == 200, response.text

    def approve(self, who: str, request_id: int, days: float):
        return self.act(who, request_id, "approve", reason="업무상 필요를 확인했습니다.", approval_until=self.after(days=days))

    def approved(self, who: str, host_id: str, item: dict[str, str], days: float) -> dict:
        """신청부터 승인까지 마친 요청. 승인은 지금부터 days 일 뒤에 끝난다."""
        created = self.requested(who, host_id, item)
        self.assign(created["id"])
        response = self.approve("alice", created["id"], days)
        assert response.status_code == 200, response.text
        return response.json()

    def approve_after(self, read: str, request_id: int, days: float) -> threading.Thread:
        """read 가 든 문장을 처음 읽은 바로 뒤에 다른 연결에서 승인한다. 여러 문장으로 읽는 화면이 두 시점을 섞지 않는지 볼 때 쓴다."""
        approving = threading.Thread(target=self.approve, args=("alice", request_id, days))

        @event.listens_for(self.repo._engine, "after_cursor_execute")
        def approve(_conn, _cursor, statement, *_):
            if read in statement and approving.ident is None:
                approving.start()
                approving.join(1)  # SQLite 에서는 읽기가 끝나야 저장된다

        return approving

    def after(self, **delta) -> str:
        return (self.clock.now + timedelta(**delta)).isoformat()


def office(repo, clock, **settings) -> ApprovalSite:
    """업무용 앱 CorpDesk 1.0 이 app1·app2 에 설치돼 있고, kim 은 두 서버를, lee 는 app1 만 신청할 수 있다."""
    site = ApprovalSite(repo, clock, **settings)
    for host_id in ("app1", "app2"):
        site.install(host_id, dpkg("CorpDesk", "1.0"), dpkg("CorpNotes", "2.0"))
    for name in ("CorpDesk", "CorpNotes"):
        site.classify(name)
    site.allow_hosts("kim", "app1", "app2")
    site.allow_hosts("lee", "app1")
    return site
