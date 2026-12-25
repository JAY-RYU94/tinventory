import http.client
import json
import socket
import threading
import time
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from swinventory.agent.transport.base import (
    PermanentTransportError, SendOutcome, ServerFaultError, TokenRejectedError, TransportError,
)
from swinventory.agent.transport.http import MAX_RESPONSE_BYTES, HttpResponse, UrllibClient
from swinventory.agent.transport.jsonfile import JsonFileTransport
from swinventory.agent.transport.server import HttpsTransport, ServerApi
from swinventory.common.models import Snapshot
from tests.fakes import FakeHttpClient


def snap(n: int) -> Snapshot:
    return Snapshot(host_id="h", hostname="web01", collected_at=f"2026-11-05T00:00:{n:02d}+00:00",
                    agent_version="0.1.0", collected=["os"])


# --- 서버 호출 --------------------------------------------------------------

NOW = datetime(2026, 12, 24, 9, 0, 0, 123456, tzinfo=timezone.utc)
RECEIVED = b'{"status": "applied"}'


def server(*answers, token="secret-token", clock=lambda: NOW):
    client = FakeHttpClient(*answers)
    return ServerApi("https://inv.example.com:8443/", token, client, timeout=7, clock=clock), client


def failure(answer, **kw) -> TransportError:
    with pytest.raises(TransportError) as error:
        HttpsTransport(server(answer, **kw)[0]).send(snap(1))
    return error.value


def test_snapshot_is_posted_as_json_with_the_bearer_token():
    api, client = server(200)
    assert HttpsTransport(api).send(snap(1)) is SendOutcome.SENT
    (sent,) = client.requests
    assert (sent.method, sent.url, sent.timeout) == ("POST", "https://inv.example.com:8443/v1/ingest", 7)
    assert sent.headers["Authorization"] == "Bearer secret-token"
    assert sent.headers["Content-Type"] == "application/json"
    assert sent.json() == snap(1).to_dict()


def test_every_request_says_when_it_was_sent():
    """서버는 이 시각으로 시계 오차를 안다. 보관했다가 다시 보낼 때도 수집한 시각이 아니라 보내는 순간이다."""
    times = iter([NOW, NOW.astimezone(timezone(timedelta(hours=9))) + timedelta(hours=1)])
    api, client = server(200, clock=lambda: next(times))
    HttpsTransport(api).send(snap(1))
    api.call("GET", "/v1/ingest/identity")
    assert [r.headers["X-Swinventory-Sent-At"] for r in client.requests] == ["2026-12-24T09:00:00.123456+00:00", "2026-12-24T10:00:00.123456+00:00"]
    assert client.requests[1].body is None and "Content-Type" not in client.requests[1].headers


@pytest.mark.parametrize(("statuses", "kind"), [
    ((400, 413, 422), PermanentTransportError), ((401, 403), TokenRejectedError), ((500, 502, 503, 504, 599), ServerFaultError),
    ((301, 308, 404, 405, 408, 409, 429), TransportError),
])
def test_failures_are_told_apart(statuses, kind):
    for status in statuses:
        error = failure(status)
        assert type(error) is kind and error.status == status, status


def test_a_400_from_something_in_front_of_the_server_does_not_throw_the_snapshot_away():
    """클라이언트 인증서가 만료되면 nginx 가 400 을 준다. 인증서를 바꾸면 풀리므로 밀린 것까지 버리면 안 된다."""
    for page in (b"<html><title>400 The SSL certificate error</title></html>", b'{"message": "Bad Request"}', b'{"detail": ["blocked"]}', b""):
        error = failure(HttpResponse(400, page))
        assert type(error) is TransportError and "인증서" in str(error), page
    assert type(failure(HttpResponse(400, '{"detail": "본문을 읽을 수 없습니다."}'.encode()))) is PermanentTransportError


@pytest.mark.parametrize("page", [b"<html>login</html>", b"", b"{}", b"[]", b'{"status": null}', b'{"status": 1}'])
def test_a_200_from_something_else_is_not_a_delivery(page):
    """로그인이나 차단 안내를 200 으로 주는 장비가 있다. 받은 것으로 보면 보관해 둔 것까지 지운다."""
    error = failure(HttpResponse(200, page))
    assert type(error) is TransportError and "server_url" in str(error)


@pytest.mark.parametrize("cause", [
    ConnectionRefusedError("refused"), TimeoutError("timed out"), http.client.IncompleteRead(b"{", 20), http.client.BadStatusLine("SSH-2.0-OpenSSH"),
    http.client.RemoteDisconnected("closed"), http.client.LineTooLong("header line"),
], ids=lambda cause: type(cause).__name__)
def test_no_usable_answer_is_a_network_failure(cause):
    error = failure(cause)
    assert type(error) is TransportError and error.status is None and type(cause).__name__ in str(error)


def test_error_message_is_one_short_line():
    page = b"<html>\r\n<h1>\x1b[31mBad   Gateway</h1>\n" + b"x" * 5000
    message = str(failure(HttpResponse(502, page)))
    assert "<html> <h1> [31mBad Gateway</h1> xxx" in message and message.isprintable() and len(message) < 400
    assert str(failure(HttpResponse(502))).endswith("(HTTP 502)")


@pytest.mark.parametrize("cause", [
    http.client.BadStatusLine("\x1b]0;title\x07\x9b31m\u202e\r\n2026-12-24 09:00:00 INFO 가짜 기록 " + "x" * 60_000),
    OSError("Tunnel connection failed: 403 \x1b[31mForbidden\r\n" + "x" * 3000),
], ids=["상태 줄", "프록시의 거절"])
def test_words_of_the_other_side_in_an_exception_are_one_short_line_too(cause):
    message = str(failure(cause))
    assert message.isprintable() and len(message) < 400 and "xxx" in message


def test_the_servers_own_explanation_is_shown_as_text():
    assert "호스트별 수집 토큰이 필요합니다." in str(failure(HttpResponse(403, json.dumps({"detail": "호스트별 수집 토큰이 필요합니다."}).encode())))
    assert '"loc"' in str(failure(HttpResponse(422, b'{"detail": [{"loc": ["body", "hostname"]}]}')))
    for odd in (b"[" * 60_000, b'"text"', b'{"detail": null}', b"\xff\xfe", b""):  # 형식이 이상해도 분류는 된다
        assert type(failure(HttpResponse(500, odd))) is ServerFaultError


def test_a_refused_size_names_the_size_and_where_to_look():
    """413 은 다시 보내도 소용없지만 대개 프록시의 기본 본문 상한(nginx 1MB)이 원인이라 고칠 곳을 알려야 한다."""
    message = str(failure(HttpResponse(413, b"<html>nginx</html>")))
    size = len(json.dumps(snap(1).to_dict(), ensure_ascii=False).encode())
    assert f"{size:,}바이트" in message and "client_max_body_size" in message and "SWINV_MAX_BODY_BYTES" in message and "nginx</html>" in message


@pytest.mark.parametrize("echo", [
    "Authorization: Bearer secret-token\r\nHost: inv", "token=secret-token", "x" * 190 + "secret-token", "x" * 180 + "Bearer secret-token",
    "authorization: bearer  someone-elses", '{"detail": "Bearer secret-token"}', "secret-token" * 50,
])
def test_a_token_sent_back_by_a_proxy_is_not_repeated(echo):
    """자르기 전에 가린다. 먼저 자르면 토큰의 앞부분이 남는다."""
    message = str(failure(HttpResponse(502, echo.encode())))
    assert "secret" not in message and "someone" not in message and "***" in message


@pytest.mark.parametrize("cause", [http.client.BadStatusLine("X-Echo: secret-token"), OSError("proxy said Bearer secret-token"), OSError("x" * 190 + "secret-token")])
def test_a_token_in_an_exception_is_not_repeated(cause):
    assert "secret" not in str(failure(cause))


def test_a_text_that_cannot_be_encoded_does_not_stop_delivery():
    api, client = server(200)
    odd = replace(snap(1), hostname="web\ud800")
    assert HttpsTransport(api).send(odd) is SendOutcome.SENT
    assert client.requests[0].json()["hostname"] == "web?"


# --- UrllibClient(실제 로컬 HTTP 서버) -------------------------------------

class _Handler(BaseHTTPRequestHandler):
    seen = []

    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        _Handler.seen.append((self.path, self.headers.get("Authorization"), body))
        if self.path.startswith("/redirect/"):
            self.send_response(int(self.path.rsplit("/", 1)[1]))
            self.send_header("Location", "/elsewhere")
            self.end_headers()
        elif self.path == "/bad":
            self.send_response(422)
            self.end_headers()
            self.wfile.write(b"invalid")
        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(RECEIVED)

    do_GET = do_POST  # noqa: N815

    def log_message(self, *a):
        pass


@contextmanager
def raw_server(answer, *, read_body=True, seen=None):
    """요청을 받은 뒤 answer(연결)를 부르는 서버. HTTP 규칙을 어기는 응답을 흉내 낸다. 받은 머리글은 seen 에 남긴다."""
    def handle(conn):
        head = b""
        while b"\r\n\r\n" not in head:
            head += conn.recv(65536)
        head, _, body = head.partition(b"\r\n\r\n")
        if seen is not None:
            seen.append(head.decode())
        length = next((int(line.split(b":")[1]) for line in head.splitlines() if line.lower().startswith(b"content-length")), 0)
        while read_body and len(body) < length:
            body += conn.recv(65536)
        answer(conn)

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                try:
                    handle(conn)
                except OSError:
                    pass  # 클라이언트가 먼저 끊었다

    with socket.create_server(("127.0.0.1", 0)) as listener:
        threading.Thread(target=serve, daemon=True).start()
        yield f"http://127.0.0.1:{listener.getsockname()[1]}"


def says(data: bytes):
    return lambda conn: conn.sendall(data)


@pytest.fixture
def local_server():
    _Handler.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, args=(0.01,), daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()
    srv.server_close()


def test_urllib_client_roundtrip_and_status_passthrough(local_server):
    http = UrllibClient()
    r = http.request("POST", local_server + "/v1/ingest", {"Authorization": "Bearer t"}, b'{"a":1}', 5)
    assert (r.status, r.body) == (200, RECEIVED)
    assert _Handler.seen[0] == ("/v1/ingest", "Bearer t", b'{"a":1}')
    assert http.request("POST", local_server + "/bad", {}, b"{}", 5).status == 422  # 4xx 도 예외가 아니라 응답


def test_urllib_client_sends_get_without_a_body(local_server):
    assert UrllibClient().request("GET", local_server + "/v1/x", {"Authorization": "Bearer t"}).body == RECEIVED
    assert _Handler.seen == [("/v1/x", "Bearer t", b"")]


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize(("method", "body"), [("GET", None), ("POST", b"{}")])
def test_urllib_client_does_not_follow_redirects(local_server, method, body, status):
    r = UrllibClient().request(method, f"{local_server}/redirect/{status}", {"Authorization": "Bearer t"}, body, 5)
    assert r.status == status
    assert len(_Handler.seen) == 1  # Location 으로 토큰을 들고 따라가지 않았다


@pytest.mark.parametrize("head", [b"HTTP/1.1 200 OK\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 900000000\r\n\r\n",
                                  b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nfffffff\r\n",
                                  b"HTTP/1.1 500 X\r\nContent-Length: 900000000\r\n\r\n"], ids=["until-close", "length", "chunked", "error"])
def test_a_server_that_never_stops_sending_cannot_fill_memory(head):
    def flood(conn):
        conn.sendall(head)
        for _ in range(64):
            conn.sendall(b"x" * 1024 * 1024)

    with raw_server(flood) as url:
        assert len(UrllibClient().request("GET", url, {}, timeout=5).body) == MAX_RESPONSE_BYTES


def test_a_response_that_trickles_in_does_not_hold_the_agent():
    def trickle(conn):
        conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        for _ in range(40):
            conn.sendall(b"x")
            time.sleep(0.05)

    started = time.monotonic()
    with raw_server(trickle) as url, pytest.raises(TimeoutError):
        UrllibClient().request("GET", url, {}, timeout=0.3)
    assert time.monotonic() - started < 1.5


@pytest.mark.parametrize("status", [401, 413])
def test_status_is_seen_when_the_server_refuses_before_reading_the_body(status):
    """본문을 다 받지 않고 거절하면 보내던 쪽은 연결 오류를 본다. 그래도 먼저 도착한 응답은 남아 있다."""
    refusal = b"HTTP/1.1 %d X\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}" % status
    with raw_server(says(refusal), read_body=False) as url:
        assert UrllibClient().request("POST", url, {}, b"x" * 8 * 1024 * 1024, 5) == HttpResponse(status, b"{}")


def test_a_connection_dropped_while_sending_is_still_a_network_error():
    with raw_server(lambda conn: None, read_body=False) as url, pytest.raises(OSError):
        UrllibClient().request("POST", url, {}, b"x" * 8 * 1024 * 1024, 5)


def test_a_cut_off_success_is_not_trusted_but_a_cut_off_refusal_keeps_its_status():
    with raw_server(says(b'HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{"status":"app')) as url:
        with pytest.raises(http.client.IncompleteRead):
            UrllibClient().request("POST", url, {}, b"{}", 5)
    with raw_server(says(b"HTTP/1.1 422 X\r\nContent-Length: 500\r\n\r\nbad")) as url:
        assert UrllibClient().request("POST", url, {}, b"{}", 5) == HttpResponse(422, b"bad")
    with raw_server(says(b"HTTP/1.1 502 X\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nbad\r\nzz")) as url:
        assert UrllibClient().request("POST", url, {}, b"{}", 5) == HttpResponse(502, b"bad")


def test_urllib_client_uses_the_proxy_from_the_environment(monkeypatch):
    seen = []
    with raw_server(says(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"), seen=seen) as proxy:
        for name, value in (("http_proxy", proxy), ("https_proxy", proxy), ("no_proxy", "")):
            monkeypatch.setenv(name, value)
        client = UrllibClient()
        assert client.request("GET", "http://127.0.0.1:1/v1/x", {}, timeout=5).status == 403
        with pytest.raises(OSError, match="403"):  # https 는 프록시에 터널을 요청한다
            client.request("GET", "https://127.0.0.1:1/v1/x", {"Authorization": "Bearer t"}, timeout=5)
    assert seen[0].startswith("GET http://127.0.0.1:1/v1/x HTTP/1.1")
    assert seen[1].startswith("CONNECT 127.0.0.1:1 HTTP/1.") and "Bearer" not in seen[1]


def test_a_failed_connection_raises_the_cause_itself():
    """장애 때 매시간 로그에 남는 줄이다. urllib 이 덧씌운 <urlopen error …> 는 원인을 찾는 데 도움이 되지 않는다."""
    with socket.create_server(("127.0.0.1", 0)) as taken:
        port = taken.getsockname()[1]
    with pytest.raises(ConnectionRefusedError):
        UrllibClient().request("GET", f"http://127.0.0.1:{port}/", {}, timeout=2)


# --- JsonFileTransport ----------------------------------------------------

def test_json_file_transport_writes_atomically(tmp_path):
    t = JsonFileTransport(tmp_path / "out")
    assert t.send(snap(1)) is SendOutcome.SENT
    t.send(snap(2))
    files = sorted(p.name for p in (tmp_path / "out").iterdir())
    assert len(files) == 2 and all(f.endswith(".json") for f in files)  # .tmp 잔여물 없음
    first = json.loads((tmp_path / "out" / files[0]).read_text())
    assert Snapshot.from_dict(first) == snap(1)


def test_json_file_transport_leaves_no_partial_file(tmp_path, monkeypatch):
    def full(*_):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr("swinventory.agent.transport.jsonfile.os.replace", full)
    with pytest.raises(TransportError, match="No space left"):
        JsonFileTransport(tmp_path / "out").send(snap(1))
    assert list((tmp_path / "out").iterdir()) == []
