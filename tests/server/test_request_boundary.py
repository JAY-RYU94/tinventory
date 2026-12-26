"""요청 경계: 본문을 받기 전에 하는 검사(길이 선언·토큰·크기), 프록시 뒤의 접속 주소, 모든 응답에 붙는 머리글."""
from __future__ import annotations

import asyncio
import http.client
import json
import socket
import time
from dataclasses import dataclass, field, replace

import httpx
import pytest
from fastapi.testclient import TestClient
from starlette.datastructures import Headers
from starlette.responses import Response

from swinventory.agent.transport.http import UrllibClient
from swinventory.server import app as server_app
from swinventory.server import middleware
from swinventory.server.accounts.limits import MAX_PER_ADDRESS
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.cli import main
from swinventory.server.repo.errors import RepositoryBusyError
from swinventory.server.secrets import SecretError
from tests.server.access import PASSWORD, STATIC, api_routes, bearer, create_user, session
from tests.server.conftest import make_snapshot
from tests.server.live import live_server

KIB, MIB = 1024, 1024 * 1024
INGEST_LIMIT = 2 * MIB
ING, RD, AD = (bearer(STATIC[role]) for role in ("ingest", "read", "admin"))
SECURITY_HEADERS = {"x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "x-frame-options": "DENY"}


@pytest.fixture
def make_app(repo, clock):
    def make(*, api_docs_enabled: bool = True, **settings):
        values = {"ingest_tokens": (STATIC["ingest"],), "read_tokens": (STATIC["read"],), "admin_tokens": (STATIC["admin"],),
                  "max_body_bytes": INGEST_LIMIT, **settings}
        return create_app(repo, ApiSettings(**values), clock=clock, env={"SWINV_JWT_SECRET": "k" * 40}, api_docs_enabled=api_docs_enabled)

    return make


@pytest.fixture
def app(make_app):
    return make_app()


@dataclass
class Reply:
    status: int = 0
    headers: Headers = field(default_factory=Headers)
    body: bytes = b""
    read: int = 0  # 응답을 시작할 때까지 서버가 받은 본문 바이트

    @property
    def detail(self) -> str:
        return json.loads(self.body)["detail"]


def send(app, path: str, headers: dict[str, str], chunks, method: str = "POST", disconnect: bool = False) -> Reply:
    """본문을 조각으로 건네는 ASGI 서버를 흉내 낸다. TestClient 는 서버가 본문을 어디까지 받았는지 알려 주지 않는다.
    disconnect 면 조각을 다 보낸 뒤 본문을 끝맺지 않고 연결을 끊는다."""
    pending, reply, received, finished = iter(chunks), Reply(), 0, False

    async def receive():
        nonlocal received, finished
        if finished:
            await asyncio.Event().wait()  # 본문 뒤에는 연결이 끊길 때까지 기다린다
        chunk = next(pending, None)
        received, finished = received + len(chunk or b""), chunk is None
        if finished and disconnect:
            return {"type": "http.disconnect"}
        return {"type": "http.request", "body": chunk or b"", "more_body": chunk is not None}

    async def respond(message):
        if message["type"] == "http.response.start":
            reply.status, reply.headers, reply.read = message["status"], Headers(raw=message["headers"]), received
        else:
            reply.body += message.get("body", b"")

    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http", "path": path,
             "raw_path": path.encode(), "query_string": b"", "root_path": "", "headers": Headers(headers).raw,
             "client": ("192.0.2.7", 40000), "server": ("testserver", 80)}
    asyncio.run(app(scope, receive, respond))
    return reply


def chunks_of(total: int, size: int = 1000):
    return (b"x" * size for _ in range(total // size))


# --- 본문 길이 ------------------------------------------------------------

@pytest.mark.parametrize("method, path, token", [("POST", "/v1/ingest", {}), ("POST", "/v1/ingest", ING), ("GET", "/v1/hosts", RD), ("GET", "/", {})])
def test_body_with_two_length_declarations_is_refused_unread(app, method, path, token):
    reply = send(app, path, {**token, "content-length": "2", "transfer-encoding": "chunked"}, chunks_of(64_000), method)
    assert (reply.status, reply.read) == (400, 0)
    assert "Content-Length" in reply.detail and "하나만" in reply.detail


@pytest.mark.parametrize("declared", [{"content-length": "2"}, {"transfer-encoding": "chunked"}, {}], ids=["short length", "chunked", "HTTP/2"])
def test_reading_stops_at_the_limit_whatever_length_was_declared(app, declared):
    reply = send(app, "/v1/ingest", {**ING, **declared}, chunks_of(2 * INGEST_LIMIT, 64 * KIB))
    assert reply.status == 413 and INGEST_LIMIT < reply.read <= INGEST_LIMIT + 64 * KIB
    assert f"{INGEST_LIMIT:,}" in reply.detail


def test_unreadable_length_is_a_client_error(app):
    assert send(app, "/v1/ingest", {**ING, "content-length": "many"}, [b"{}"]).status == 400


def test_body_cut_off_by_the_client_is_not_processed(app, repo):
    """받은 데까지를 전체로 보면 끊긴 자산 CSV 가 앞부분만 저장된다."""
    reply = send(app, "/v1/ingest", {**ING, "content-type": "application/json", "transfer-encoding": "chunked"},
                 [json.dumps(make_snapshot().to_dict()).encode()], disconnect=True)
    assert reply.status == 0 and repo.host_detail("h1") is None


def test_real_server_refuses_a_chunked_body_behind_a_small_content_length(app):
    with live_server(app) as port:
        for token in ("", f"Authorization: Bearer {STATIC['ingest']}\r\n"):
            with Raw(port) as raw:
                raw.request("/v1/ingest", f"{token}Content-Length: 2\r\nTransfer-Encoding: chunked\r\n", b"2\r\n{}\r\n0\r\n\r\n")
                assert raw.status() == 400


# --- 토큰 확인이 먼저 -----------------------------------------------------

@pytest.mark.parametrize("method, path", [
    ("POST", "/v1/ingest"), ("POST", "/v1/enroll"), ("POST", "/v1/assets/import"), ("PUT", "/v1/settings/ai"), ("PATCH", "/v1/users/u"),
    ("DELETE", "/v1/hosts/h1"), ("GET", "/v1/hosts"), ("POST", "/mcp"), ("POST", "/mcp/"), ("POST", "/v1/no-such-route"),
])
def test_body_is_not_read_without_a_valid_token(app, method, path):
    for headers, detail in (({}, "missing bearer token"), ({"authorization": "Bearer nope"}, "invalid token")):
        reply = send(app, path, {**headers, "content-length": "64000"}, chunks_of(64_000), method)
        assert (reply.status, reply.read, reply.detail) == (401, 0, detail)
        assert reply.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("path, other_roles", [("/v1/ingest", (RD, AD)), ("/v1/assets/import", (RD, ING)), ("/v1/software-request-batches/bulk", (RD, ING))])
def test_large_limits_are_only_for_the_role_that_needs_them(app, path, other_roles):
    """413 이면 에이전트가 스냅샷을 영구 거절로 버린다. 토큰을 잘못 넣은 것이므로 403 이어야 한다."""
    for headers in other_roles:
        reply = send(app, path, {**headers, "content-length": str(64 * MIB)}, chunks_of(64_000))
        assert (reply.status, reply.read, reply.detail) == (403, 0, "insufficient role")


def test_line_break_in_the_path_is_refused(app):
    """지원하는 Starlette 가운데에는 끝의 줄바꿈을 빼고 경로를 견주는 것이 있다. 관문은 글자 그대로 견주므로 수집을 다른 규칙으로 받게 된다."""
    reply = send(app, "/v1/ingest\n", {**ING, "content-length": "64000"}, chunks_of(64_000))
    assert (reply.status, reply.read) == (400, 0) and "%0A" in reply.detail
    assert TestClient(app).get("/v1/software?q=bash%0A", headers=RD).status_code == 200


def test_token_that_only_enrolls_is_refused_before_a_snapshot_is_read(make_app):
    """등록 토큰은 새 서버마다 나눠 준다. 저장하지도 않을 본문을 이 토큰으로 상한까지 읽게 할 수 있으면 안 된다."""
    app = make_app(require_scoped_ingest=True)
    refused = send(app, "/v1/ingest", {**ING, "content-length": str(64 * MIB)}, chunks_of(64_000))
    assert (refused.status, refused.read) == (403, 0) and "enroll" in refused.detail
    enrolled = json.loads(send(app, "/v1/enroll", {**ING, "content-type": "application/json"}, [b'{"host_id": "h1", "hostname": "web01"}']).body)
    snapshot = json.dumps(make_snapshot(host_id="h1").to_dict()).encode()
    assert send(app, "/v1/ingest", {**bearer(enrolled["token"]), "content-type": "application/json"}, [snapshot]).status == 200


def test_the_route_refuses_an_enrollment_token_by_itself(make_app, monkeypatch):
    """관문은 경로로 규칙을 찾는다. 규칙이 빠져도 등록 토큰으로 수집이 저장되면 안 된다."""
    monkeypatch.setattr("swinventory.server.app.body_rules", lambda limit: {})
    refused = TestClient(make_app(require_scoped_ingest=True)).post("/v1/ingest", json=make_snapshot(host_id="h1").to_dict(), headers=ING)
    assert refused.status_code == 403 and "enroll" in refused.json()["detail"]


@pytest.mark.parametrize("path, headers, limit", [
    ("/v1/ingest", ING, INGEST_LIMIT), ("/v1/assets/import", AD, 8 * MIB), ("/v1/software-request-batches/bulk", AD, 4 * MIB), ("/v1/enroll", ING, MIB), ("/v1/settings/ai", AD, MIB),
    ("/mcp", RD, 256 * KIB), ("/mcp/", RD, 256 * KIB), ("/v1/auth/login", {}, 64 * KIB), ("/", {}, 64 * KIB),
])
def test_every_path_has_a_body_limit(app, path, headers, limit):
    over = send(app, path, {**headers, "content-length": str(limit + 1)}, chunks_of(64_000))
    assert (over.status, over.read) == (413, 0)
    with TestClient(app) as client:
        assert client.post(path, content=b" " * limit, headers={**headers, "Content-Type": "application/json"}).status_code != 413


def test_token_is_looked_up_once_and_not_on_the_event_loop(app, repo, monkeypatch):
    with TestClient(app) as client:
        client.post("/v1/ingest", headers=ING, json=make_snapshot().to_dict())
        create_user(client, "boss", "admin")
        admin, find_token, loops = session(client, "boss"), repo.find_token, []
        monkeypatch.setattr(repo, "find_token", lambda digest: loops.append(asyncio._get_running_loop()) or find_token(digest))
        assert client.put("/v1/hosts/h1/tags", json={"team": "infra"}, headers=admin).status_code == 200
        assert loops == [None]
        listed = client.post("/mcp", headers={**admin, "Accept": "application/json, text/event-stream"}, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert listed.status_code == 200 and loops == [None, None]


@pytest.mark.parametrize("trouble, retry_after", [(RepositoryBusyError("연결 실패"), "30"), (SecretError("키 없음"), None)])
def test_trouble_while_checking_the_token_is_answered_the_same_with_a_body(app, repo, monkeypatch, trouble, retry_after):
    """본문이 있는 요청의 토큰은 라우트 밖에서 확인한다. 거기서 난 예외도 이유 없는 500 이 되면 안 된다."""
    client = TestClient(app, raise_server_exceptions=False)
    create_user(client, "boss", "admin")
    admin = session(client, "boss")

    def broken(digest):
        raise trouble

    monkeypatch.setattr(repo, "find_token", broken)
    for reply in (client.get("/v1/hosts", headers=admin), client.put("/v1/hosts/h1/tags", json={"team": "infra"}, headers=admin)):
        assert (reply.status_code, reply.headers.get("retry-after")) == (503, retry_after), reply.request.method
        assert reply.json()["detail"].endswith(("다시 시도하세요.", "요청하세요."))


def test_token_revoked_during_a_long_upload_is_refused(app, repo, monkeypatch):
    client = TestClient(app)
    client.post("/v1/ingest", headers=ING, json=make_snapshot().to_dict())
    create_user(client, "boss", "admin")
    admin = session(client, "boss")
    monkeypatch.setattr(middleware, "CALLER_MAX_AGE", 0.0)

    def upload():
        yield b'{"team": '
        client.post("/v1/auth/logout", headers=admin)
        yield b'"infra"}'

    reply = send(app, "/v1/hosts/h1/tags", {**admin, "content-type": "application/json", "transfer-encoding": "chunked"}, upload(), "PUT")
    assert reply.status == 401
    assert repo.host_detail("h1")["tags"] == {}


# --- 연결 -----------------------------------------------------------------

class Raw:
    """HTTP 를 직접 쓰는 연결. 본문을 끝까지 보내지 않는 클라이언트를 흉내 낸다."""

    def __init__(self, port: int):
        self._socket = socket.create_connection(("127.0.0.1", port), timeout=5)

    def __enter__(self) -> Raw:
        return self

    def __exit__(self, *exc) -> None:
        self._socket.close()

    def send(self, data: bytes) -> None:
        self._socket.sendall(data)

    def request(self, path: str, headers: str, body: bytes = b"", method: str = "POST") -> None:
        self.send(f"{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n{headers}\r\n".encode() + body)

    def status(self) -> int:
        return int(self._socket.recv(65536).split()[1])

    def read_until_closed(self) -> None:
        """서버가 연결을 닫을 때까지 읽는다. 끊어 버렸으면(RST) ConnectionResetError, 열어 두면 TimeoutError 가 난다."""
        while self._socket.recv(65536):
            pass

    def seconds_until_closed(self, limit: float) -> float:
        """0.05초마다 한 바이트를 보내며 서버가 연결을 끊을 때까지 걸린 시간."""
        started = time.monotonic()
        self._socket.settimeout(0.05)
        while (elapsed := time.monotonic() - started) < limit:
            try:
                self._socket.sendall(b" ")
                if not self._socket.recv(65536):
                    return elapsed
            except TimeoutError:
                continue
            except OSError:
                return elapsed
        return limit


def test_drip_without_a_token_is_answered_and_cut_off(app, monkeypatch):
    monkeypatch.setattr(middleware, "LINGER_SECONDS", 0.3)
    with live_server(app) as port, Raw(port) as raw:
        raw.request("/v1/ingest", "Content-Length: 60000\r\n", b"{")
        assert raw.status() == 401
        assert raw.seconds_until_closed(5) < 3


@pytest.mark.parametrize("method, path", [("POST", "/v1/auth/login"), ("GET", "/")])
def test_slow_body_times_out_where_no_token_is_needed(make_app, monkeypatch, method, path):
    monkeypatch.setattr(middleware, "LINGER_SECONDS", 0.3)
    monkeypatch.setattr(middleware, "PUBLIC_BODY", replace(middleware.PUBLIC_BODY, seconds=0.3))
    with live_server(make_app()) as port, Raw(port) as raw:
        raw.request(path, "Content-Length: 60000\r\n", b"{", method)
        assert raw.status() == 408
        assert raw.seconds_until_closed(5) < 3


def test_chunk_that_does_not_end_where_it_says_is_refused(app):
    """받으면 앞단 프록시와 본문의 끝을 다르게 볼 수 있어, 본문에 숨긴 요청이 따로 실행된다. h11 은 0.16 부터 확인한다."""
    with live_server(app) as port, Raw(port) as raw:
        raw.request("/v1/auth/login", "Transfer-Encoding: chunked\r\n", b"2\r\n{}XX0\r\n\r\n")
        assert raw.status() == 400


def test_refused_sender_can_finish_before_the_connection_closes(app):
    """받다 말고 닫으면 보내던 쪽의 연결이 끊긴다. nginx 는 그것을 502 로 바꾸고, 에이전트는 거절을 서버 장애로 안다."""
    with live_server(app) as port, Raw(port) as raw:
        raw.request("/v1/ingest", "Content-Length: 60000\r\n", b"{")
        assert raw.status() == 401
        for size in (30_000, 29_999):
            raw.send(b" " * size)
            time.sleep(0.1)
        raw.read_until_closed()


@pytest.mark.parametrize("token, status", [("nope", 401), (STATIC["ingest"], 413)])
def test_agent_reads_the_refusal_even_if_it_was_still_sending(app, token, status):
    """바로 끊으면 에이전트는 응답 대신 연결 오류를 보고, 거절된 스냅샷을 네트워크 장애로 알아 계속 다시 보낸다."""
    with live_server(app) as port:
        reply = UrllibClient().request("POST", f"http://127.0.0.1:{port}/v1/ingest", bearer(token), b"x" * 16 * MIB, 20)
        assert reply.status == status


def test_connection_is_reused_when_the_body_was_read(app):
    with live_server(app) as port:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        for method, path, body in (("POST", "/v1/ingest", json.dumps(make_snapshot().to_dict())), ("GET", "/v1/hosts", None), ("GET", "/", None)):
            connection.request(method, path, body, headers=ING)
            response = connection.getresponse()
            response.read()
            assert not response.will_close, path
        connection.close()


def test_request_head_is_limited_even_if_httptools_is_installed(tmp_path):
    """uvicorn 은 httptools 가 있으면 그것을 고르는데, 머리글을 끝없이 모은다. 토큰 없는 요청 하나로 서버의 메모리를 다 쓸 수 있다."""
    app, options = served(tmp_path)
    assert options["http"] == "h11"
    with live_server(app, **options) as port, Raw(port) as raw:
        raw.send(b"GET / HTTP/1.1\r\nHost: x\r\n" + b"X: y\r\n" * 8000)
        assert raw.status() == 400


# --- 깨진 문자 ------------------------------------------------------------

BROKEN = "\\ud800"  # 짝이 없는 대체 문자. UTF-8 로 쓸 수 없어 DB·비밀번호 계산·응답 어디서든 예외가 된다


def test_broken_characters_are_refused_by_every_route_that_takes_a_body(app):
    client = TestClient(app, raise_server_exceptions=False)
    routes = [(m, p) for m, p in api_routes(app) if m in ("POST", "PUT", "PATCH", "DELETE") and p != "/v1/ingest"]
    assert len(routes) > 25
    for method, template in routes:
        headers = ING if template == "/v1/enroll" else AD
        reply = client.request(method, template.replace("{", "").replace("}", ""), headers={**headers, "Content-Type": "application/json"}, content=f'{{"x": "{BROKEN}"}}')
        assert (reply.status_code, reply.json()["detail"]) == (422, middleware.BROKEN_TEXT), (method, template)


@pytest.mark.parametrize("path, body", [
    ("/v1/auth/login", f'{{"username": "alice", "password": "{BROKEN}{"x" * 12}"}}'),
    ("/v1/auth/login", f'{{"username": "{BROKEN}", "password": "{PASSWORD}"}}'),
    ("/v1/users", f'{{"username": "alice", "password": "{BROKEN}{"x" * 12}", "role": "read"}}'),
    ("/v1/auth/password", f'{{"current_password": "{PASSWORD}", "new_password": "{BROKEN}{"x" * 12}"}}'),
    ("/v1/tokens", f'{{"name": "{BROKEN}", "role": "ingest"}}'),
])
def test_broken_characters_in_account_fields(app, path, body):
    client = TestClient(app, raise_server_exceptions=False)
    create_user(client, "alice", "admin")
    reply = client.post(path, headers={**session(client, "alice"), "Content-Type": "application/json"}, content=body)
    assert reply.status_code == 422 and reply.json()["detail"] == middleware.BROKEN_TEXT


@pytest.mark.parametrize("tags", [
    b'{"team": "\\uD800"}', b'{"team": "\\udc00\\ud800"}', b'{"\\ud800": "x"}', b'{"a": "x", "b": "\\ud83d \\ude00"}',
    b'{"team": "\xed\xa0\x80"}', b'{"team": "\xff"}', '{"team": "운영"}'.encode("cp949"), '{"team": "운영"}'.encode("utf-16"), '{"team": "\\ud800"}'.encode("utf-16-le"),
])
def test_every_way_to_write_a_broken_character_is_refused(app, service, tags):
    service.ingest(make_snapshot())
    client = TestClient(app, raise_server_exceptions=False)
    reply = client.put("/v1/hosts/h1/tags", headers={**AD, "Content-Type": "application/json"}, content=tags)
    assert (reply.status_code, reply.json()["detail"]) == (422, middleware.BROKEN_TEXT)
    assert client.get("/v1/hosts/h1", headers=AD).json()["tags"] == {}


def test_collected_data_is_not_refused_for_one_broken_character(app):
    """수집은 그 항목만 고쳐서 받는다. 패키지 이름 하나 때문에 서버 전체의 수집을 거절하지 않는다."""
    client = TestClient(app, raise_server_exceptions=False)
    snapshot = json.dumps(make_snapshot(hostname="web01").to_dict()).replace("web01", BROKEN)
    assert middleware.BROKEN_TEXT not in client.post("/v1/ingest", headers={**ING, "Content-Type": "application/json"}, content=snapshot).text


@pytest.mark.parametrize("tags, stored", [
    (b'{"team": "\\ud83d\\ude00"}', "\U0001f600"), ('{"team": "\U0001f600"}'.encode(), "\U0001f600"),
    (b'{"team": "\\\\ud800"}', "\\ud800"), ('{"team": "운영"}'.encode(), "운영"),
])
def test_ordinary_text_passes(app, service, tags, stored):
    """이모지는 대체 문자 두 개로 적기도 하고, 역슬래시 뒤의 ud800 은 그냥 글자다."""
    service.ingest(make_snapshot())
    client = TestClient(app)
    assert client.put("/v1/hosts/h1/tags", headers={**AD, "Content-Type": "application/json"}, content=tags).status_code == 200
    assert client.get("/v1/hosts/h1", headers=AD).json()["tags"] == {"team": stored}


@pytest.mark.parametrize("body", [b"{", b'{"username": "\\ud800"', b"[" * 60_000, b'["\\ud800",' + b"[" * 60_000])
def test_unreadable_login_is_a_client_error(app, body):
    client = TestClient(app, raise_server_exceptions=False)
    assert client.post("/v1/auth/login", headers={"Content-Type": "application/json"}, content=body).status_code == 422


# --- 프록시 뒤의 접속 주소 ------------------------------------------------

def recorded_address(client, headers: list[tuple[str, str]]) -> str:
    """서버가 감사 기록에 남긴 접속 주소."""
    assert client.post("/v1/tokens", headers=[*AD.items(), *headers], json={"name": "probe", "role": "ingest"}).status_code == 201
    return client.get("/v1/audit", headers=AD).json()["items"][0]["address"]


@pytest.mark.parametrize("peer, forwarded, address", [
    ("10.0.0.2", "203.0.113.9", "203.0.113.9"),
    ("10.0.0.2", "198.51.100.1, 203.0.113.9", "203.0.113.9"),                # 맨 왼쪽은 접속자가 지어낸 값일 수 있다
    ("10.0.0.2", "198.51.100.1, 203.0.113.9, 10.0.0.3", "203.0.113.9"),      # 프록시 두 단계
    ("10.0.0.2", "203.0.113.9, ::ffff:10.0.0.3", "203.0.113.9"),             # IPv4 와 IPv6 를 한 소켓으로 받는 프록시가 앞단의 주소를 적는 모양
    ("10.0.0.2", "203.0.113.9, ::ffff:192.0.2.3", "203.0.113.9"),
    ("10.0.0.2", "198.51.100.1, ::ffff:203.0.113.9", "203.0.113.9"),         # 같은 접속자가 적는 모양에 따라 두 곳이 되면 횟수 제한도 두 배가 된다
    ("::ffff:10.0.0.2", "203.0.113.9", "203.0.113.9"),                       # 서버가 IPv6 소켓으로 받으면 프록시의 주소가 이 모양이다
    ("::ffff:203.0.113.66", "10.0.0.9", "203.0.113.66"),
    ("10.0.0.2", "198.51.100.1, unknown", "10.0.0.2"),                       # 읽을 수 없는 값의 왼쪽은 믿을 수 없다
    ("10.0.0.2", "10.0.0.4, 10.0.0.3", "10.0.0.4"),                          # 프록시 자신이 보낸 요청
    ("10.0.0.2", "203.0.113.9:51234", "203.0.113.9"),                        # 포트까지 주소로 보면 접속마다 다른 곳이 되어 횟수 제한이 풀린다
    ("10.0.0.2", "[2001:db8::9]:51234", "2001:db8::9"),
    ("fd00::2", "2001:db8::9", "2001:db8::9"),
    ("10.0.0.2", "", "10.0.0.2"),
    ("203.0.113.66", "10.0.0.9", "203.0.113.66"),                            # 프록시를 거치지 않고 머리글만 붙였다
    ("127.0.0.1", "10.0.0.9", "127.0.0.1"),
])
def test_forwarded_address_is_believed_only_from_trusted_proxies(make_app, peer, forwarded, address):
    client = TestClient(make_app(trusted_proxies=("10.0.0.0/8", "192.0.2.3", "fd00::/8")), client=(peer, 50000))
    assert recorded_address(client, [("X-Forwarded-For", forwarded)] if forwarded else []) == address


def test_the_proxy_wins_over_the_same_header_sent_by_the_visitor(make_app):
    """머리글을 덮어쓰지 않고 하나 더 붙이는 프록시가 있다. 접속자가 보낸 것이 앞에 온다."""
    client = TestClient(make_app(trusted_proxies=("10.0.0.2",)), client=("10.0.0.2", 50000))
    assert recorded_address(client, [("X-Forwarded-For", "198.51.100.1"), ("X-Forwarded-For", "203.0.113.9")]) == "203.0.113.9"
    scheme = client.get("/v1/enrollment", headers=[*RD.items(), ("X-Forwarded-Proto", "http"), ("X-Forwarded-Proto", "https")]).json()
    assert scheme.get("base_url") == "https://testserver"


@pytest.mark.parametrize("peer, sent, scheme", [("10.0.0.2", "https", "https"), ("203.0.113.66", "https", "http"), ("10.0.0.2", "ftp", "http")])
def test_forwarded_scheme_is_believed_only_from_trusted_proxies(make_app, peer, sent, scheme):
    """설치 명령의 서버 주소와 MCP 의 Origin 검사가 이 값을 쓴다."""
    with TestClient(make_app(trusted_proxies=("10.0.0.2",)), client=(peer, 50000)) as client:
        headers = {**RD, "X-Forwarded-Proto": sent, "Accept": "application/json, text/event-stream"}
        assert client.get("/v1/enrollment", headers=headers).json().get("base_url") == ("https://testserver" if scheme == "https" else None)
        for origin in ("http", "https"):
            reply = client.post("/mcp", headers={**headers, "Origin": f"{origin}://testserver"}, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            assert reply.status_code == (200 if origin == scheme else 403)


def served(tmp_path, **env):
    """serve 명령이 uvicorn 에 넘기는 앱과 설정."""
    started = []
    env = {"SWINV_DB_URL": f"sqlite:///{tmp_path}/serve.db", "SWINV_ADMIN_TOKENS": "a" * 32, "SWINV_JWT_SECRET": "k" * 40, **env}
    assert main(["serve"], env=env, run=lambda app, **options: started.append((app, options))) == 0
    return started[0]


@pytest.mark.parametrize("trusted, address", [("127.0.0.1", "203.0.113.9"), ("", "127.0.0.1")])
def test_serve_command_resolves_addresses_by_the_setting_only(tmp_path, trusted, address):
    """uvicorn 도 기본값으로 127.0.0.1 의 X-Forwarded-For 를 믿는다. 해석하는 곳이 둘이면 설정하지 않은 주소를 믿게 된다."""
    app, options = served(tmp_path, SWINV_TRUSTED_PROXIES=trusted)
    with live_server(app, **options) as port, httpx.Client(base_url=f"http://127.0.0.1:{port}", headers=bearer("a" * 32), trust_env=False) as client:
        assert client.post("/v1/tokens", headers={"X-Forwarded-For": "203.0.113.9"}, json={"name": "probe", "role": "ingest"}).status_code == 201
        assert client.get("/v1/audit").json()["items"][0]["address"] == address


# --- 로그인 횟수 ----------------------------------------------------------

def login(client, username: str = "alice", password: str = PASSWORD, address: str | None = None) -> int:
    headers = {"X-Forwarded-For": address} if address else {}
    return client.post("/v1/auth/login", json={"username": username, "password": password}, headers=headers).status_code


def test_login_limit_is_per_client_behind_a_proxy(make_app):
    app = make_app(trusted_proxies=("10.0.0.2",))
    proxy = TestClient(app, client=("10.0.0.2", 50000))
    create_user(proxy, "alice", "read")
    assert {login(proxy, f"nobody{i}", address="203.0.113.66") for i in range(MAX_PER_ADDRESS)} == {401}
    assert login(proxy, address="203.0.113.9") == 200
    assert login(proxy, "nobody", address="203.0.113.66") == 429, "다른 주소의 성공이 이 주소의 횟수를 줄인다"
    assert login(proxy, address="203.0.113.9") == 200, "한 사람의 실패가 같은 프록시를 쓰는 다른 사람을 막는다"
    direct = TestClient(app, client=("203.0.113.70", 50000))
    forged = [login(direct, f"nobody{i}", address=f"198.51.100.{i}") for i in range(MAX_PER_ADDRESS + 1)]
    assert forged[-1] == 429, "주소를 지어내 횟수 제한을 피했다"


# --- 응답 머리글 ----------------------------------------------------------

def test_every_refusal_carries_the_security_headers(app, repo, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("bug")

    monkeypatch.setattr(repo, "list_users", broken)
    client = TestClient(app, raise_server_exceptions=False)
    replies = {
        400: client.get("/%00"), 401: client.post("/v1/ingest", content=b"{}"), 403: client.post("/v1/ingest", content=b"{}", headers=RD),
        404: client.get("/nothing-here"), 413: client.post("/v1/auth/login", content=b" " * 65 * KIB), 422: client.post("/v1/ingest", content=b"{", headers=ING),
        500: client.get("/v1/users", headers=AD),
    }
    for status, reply in replies.items():
        assert reply.status_code == status
        assert "frame-ancestors 'none'" in reply.headers["content-security-policy"] and "default-src 'self'" in reply.headers["content-security-policy"], status
        assert SECURITY_HEADERS.items() <= dict(reply.headers).items(), status


@pytest.mark.parametrize("api_docs_enabled", [True, False])
def test_docs_exemption_is_the_exact_path_and_only_while_docs_are_on(make_app, api_docs_enabled):
    client = TestClient(make_app(api_docs_enabled=api_docs_enabled))
    for path in ("/docs%2f..%2findex.html", "/redoc%2f..%2findex.html"):
        page = client.get(path)
        assert page.status_code == 200 and "<title>swinventory" in page.text
        assert "default-src 'self'" in page.headers["content-security-policy"], path
    for path in ("/docs", "/redoc"):
        reply = client.get(path)
        assert reply.status_code == (200 if api_docs_enabled else 404)
        # Swagger UI 는 CDN 의 스크립트를 쓰므로 출처는 막지 않지만, 다른 사이트에 끼워 넣을 수는 없어야 한다
        assert (reply.headers["content-security-policy"] == "frame-ancestors 'none'") is api_docs_enabled
        assert reply.headers["x-frame-options"] == "DENY"


def test_api_responses_say_no_store_once(app):
    client = TestClient(app)
    create_user(client, "alice", "read")
    replies = [client.post("/v1/auth/login", json={"username": "alice", "password": PASSWORD}), client.get("/v1/hosts", headers=RD),
               client.post("/v1/tokens", headers=AD, json={"name": "t", "role": "ingest", "host_id": "h1"}), client.post("/v1/ingest", content=b"{}"),
               client.post("/mcp", content=b"{}")]
    for reply in replies:
        assert reply.headers.get_list("cache-control") == ["no-store"], reply.request.url


@pytest.mark.parametrize("path, policy", [("/v1/hosts", "no-store"), ("/download/swinventory-agent.pyz", "max-age=60")])
def test_only_the_api_overrides_the_cache_policy_of_a_route(path, policy):
    route = Response(headers={"Cache-Control": "max-age=60"})
    reply = TestClient(middleware.SecurityHeadersMiddleware(route, docs_paths=())).get(path)
    assert reply.headers.get_list("cache-control") == [policy]


def test_new_screen_files_are_used_without_a_hard_refresh(make_app, tmp_path, monkeypatch):
    page = tmp_path / "index.html"
    page.write_text("old", encoding="utf-8")
    monkeypatch.setattr(server_app, "WEB_DIR", tmp_path)
    client = TestClient(make_app())
    first = client.get("/")
    assert first.text == "old" and first.headers.get_list("cache-control") == ["no-cache"]
    again = client.get("/", headers={"If-None-Match": first.headers["etag"]})
    assert again.status_code == 304 and again.headers["cache-control"] == "no-cache"
    page.write_text("new screen", encoding="utf-8")
    fresh = client.get("/", headers={"If-None-Match": first.headers["etag"]})
    assert (fresh.status_code, fresh.text) == (200, "new screen")
