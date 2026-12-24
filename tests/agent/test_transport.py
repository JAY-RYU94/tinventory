import http.client
import json
import socket
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from swinventory.agent.transport.base import PermanentTransportError, SendOutcome, TransportError
from swinventory.agent.transport.http import MAX_RESPONSE_BYTES, HttpResponse, UrllibClient
from swinventory.agent.transport.jsonfile import JsonFileTransport
from swinventory.agent.transport.server import HttpsTransport
from swinventory.agent.transport.spool import SqliteSpool
from swinventory.agent.transport.spooling import SpoolingTransport
from swinventory.agent.transport.base import BaseTransport
from swinventory.common.models import Snapshot
from tests.fakes import FakeHttpClient


def snap(n: int) -> Snapshot:
    return Snapshot(host_id="h", hostname="web01", collected_at=f"2026-11-05T00:00:{n:02d}+00:00",
                    agent_version="0.1.0", collected=["os"])


# --- HttpsTransport -------------------------------------------------------

def test_https_posts_json_with_bearer_token():
    http = FakeHttpClient(200)
    t = HttpsTransport("https://inv.example.com:8443/", "secret-token", http, timeout=7)
    assert t.send(snap(1)) is SendOutcome.SENT
    (sent,) = http.requests
    assert (sent.method, sent.url) == ("POST", "https://inv.example.com:8443/v1/ingest")
    assert sent.headers["Authorization"] == "Bearer secret-token"
    assert sent.headers["Content-Type"] == "application/json"
    assert sent.json() == snap(1).to_dict() and sent.timeout == 7


@pytest.mark.parametrize("status", [401, 403, 404, 408, 429, 500, 502, 503])
def test_retryable_statuses(status):
    t = HttpsTransport("https://x", "tok", FakeHttpClient(HttpResponse(status, b"nope")))
    with pytest.raises(TransportError) as ei:
        t.send(snap(1))
    assert not isinstance(ei.value, PermanentTransportError)


@pytest.mark.parametrize("status", [400, 413, 422])
def test_permanent_statuses(status):
    t = HttpsTransport("https://x", "tok", FakeHttpClient(HttpResponse(status, b"bad")))
    with pytest.raises(PermanentTransportError):
        t.send(snap(1))


def test_network_error_is_retryable_and_never_leaks_token():
    t = HttpsTransport("https://x", "super-secret", FakeHttpClient(ConnectionRefusedError("refused")))
    with pytest.raises(TransportError) as ei:
        t.send(snap(1))
    assert "super-secret" not in str(ei.value) and not isinstance(ei.value, PermanentTransportError)


def test_error_message_truncates_body():
    t = HttpsTransport("https://x", "tok", FakeHttpClient(HttpResponse(500, b"x" * 5000)))
    with pytest.raises(TransportError) as ei:
        t.send(snap(1))
    assert len(str(ei.value)) < 400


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
            self.wfile.write(b"ok")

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
    assert (r.status, r.body) == (200, b"ok")
    assert _Handler.seen[0] == ("/v1/ingest", "Bearer t", b'{"a":1}')
    assert http.request("POST", local_server + "/bad", {}, b"{}", 5).status == 422  # 4xx 도 예외가 아니라 응답


def test_urllib_client_sends_get_without_a_body(local_server):
    assert UrllibClient().request("GET", local_server + "/v1/x", {"Authorization": "Bearer t"}).body == b"ok"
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


def test_urllib_client_unreachable_raises_oserror():
    with pytest.raises(OSError):
        UrllibClient().request("POST", "http://127.0.0.1:1/x", {}, b"{}", 2)


# --- JsonFileTransport ----------------------------------------------------

def test_json_file_transport_writes_atomically(tmp_path):
    t = JsonFileTransport(tmp_path / "out")
    assert t.send(snap(1)) is SendOutcome.SENT
    t.send(snap(2))
    files = sorted(p.name for p in (tmp_path / "out").iterdir())
    assert len(files) == 2 and all(f.endswith(".json") for f in files)  # .tmp 잔여물 없음
    first = json.loads((tmp_path / "out" / files[0]).read_text())
    assert Snapshot.from_dict(first) == snap(1)


# --- SqliteSpool ----------------------------------------------------------

def test_spool_oldest_first_and_delete(tmp_path):
    sp = SqliteSpool(tmp_path / "s.db", max_items=10)
    for n in (3, 1, 2):
        sp.put(snap(n))
    assert [i.snapshot.collected_at[-8:-6] for i in sp.oldest(10)] == ["01", "02", "03"]
    first = sp.oldest(1)[0]
    sp.delete(first.id)
    assert sp.count() == 2


def test_spool_cap_drops_oldest(tmp_path):
    sp = SqliteSpool(tmp_path / "s.db", max_items=3)
    for n in range(1, 6):
        sp.put(snap(n))
    assert sp.count() == 3
    assert [i.snapshot.collected_at for i in sp.oldest(10)][0].endswith("03+00:00")


def test_spool_enforces_both_storage_budgets(tmp_path):
    size = len(json.dumps(snap(1).to_dict(), ensure_ascii=False).encode())
    sp = SqliteSpool(tmp_path / "s.db", max_items=10, max_bytes=size * 2 + 10)
    for index in range(1, 5):
        sp.put(snap(index))
    assert [item.snapshot for item in sp.oldest()] == [snap(3), snap(4)]
    for index in range(5, 10):
        sp.put(snap(index))
        sp.reject(sp.oldest()[0].id, "422")
    assert sp.rejected_count() == 2


def test_spool_reject_moves_to_dead_letter_and_corrupt_is_skipped(tmp_path):
    sp = SqliteSpool(tmp_path / "s.db", max_items=10)
    sp.put(snap(1))
    sp.put(snap(2))
    sp.reject(sp.oldest(1)[0].id, "422")
    assert sp.count() == 1 and sp.rejected_count() == 1
    import sqlite3
    with sqlite3.connect(tmp_path / "s.db") as c:
        c.execute("INSERT INTO spool(collected_at, payload, created_at) VALUES('0','{broken','0')")
    assert [i.snapshot.collected_at[-8:-6] for i in sp.oldest(10)] == ["02"]  # 깨진 항목은 격리
    assert sp.rejected_count() == 2


def test_spool_file_is_private(tmp_path):
    SqliteSpool(tmp_path / "d" / "s.db", max_items=3).put(snap(1))
    assert (tmp_path / "d" / "s.db").stat().st_mode & 0o077 == 0


# --- SpoolingTransport ----------------------------------------------------

class ScriptedTransport(BaseTransport):
    """호출마다 steps 의 다음 결과(None=성공, 예외 인스턴스=실패)를 적용하고 성공한 것만 sent 에 기록."""

    def __init__(self, *steps):
        self.steps, self.sent, self.calls = list(steps), [], 0

    def send(self, snapshot):
        self.calls += 1
        step = self.steps.pop(0) if self.steps else None
        if step is not None:
            raise step
        self.sent.append(snapshot.collected_at[-8:-6])
        return SendOutcome.SENT


def make(tmp_path, *steps, max_items=10):
    inner = ScriptedTransport(*steps)
    sp = SqliteSpool(tmp_path / "s.db", max_items=max_items)
    return SpoolingTransport(inner, sp), inner, sp


def test_failure_spools_and_next_send_flushes_oldest_first(tmp_path):
    t, inner, sp = make(tmp_path, TransportError("down"), TransportError("down"))
    assert t.send(snap(1)) is SendOutcome.SPOOLED
    assert t.send(snap(2)) is SendOutcome.SPOOLED
    assert sp.count() == 2
    assert t.send(snap(3)) is SendOutcome.SENT
    assert inner.sent == ["01", "02", "03"] and sp.count() == 0


def test_flush_stops_at_first_retryable_failure_and_keeps_order(tmp_path):
    t, inner, sp = make(tmp_path, TransportError("d"), TransportError("d"), None, TransportError("d"))
    t.send(snap(1))
    t.send(snap(2))  # 둘 다 스풀됨
    # 다음 회차: 01 은 성공, 02 에서 실패 → 03 은 02 뒤에 스풀
    assert t.send(snap(3)) is SendOutcome.SPOOLED
    assert inner.sent == ["01"]
    assert [i.snapshot.collected_at[-8:-6] for i in sp.oldest(10)] == ["02", "03"]


def test_permanent_error_during_flush_is_dead_lettered_and_flush_continues(tmp_path):
    t, inner, sp = make(tmp_path, TransportError("d"), TransportError("d"),
                        PermanentTransportError("422"))
    t.send(snap(1))
    t.send(snap(2))
    assert t.send(snap(3)) is SendOutcome.SENT
    assert inner.sent == ["02", "03"] and sp.rejected_count() == 1 and sp.count() == 0


def test_permanent_error_on_current_snapshot_is_raised_not_spooled(tmp_path):
    t, inner, sp = make(tmp_path, PermanentTransportError("422"))
    with pytest.raises(PermanentTransportError):
        t.send(snap(1))
    assert sp.count() == 0


def test_explicit_flush_reports_drained(tmp_path):
    t, inner, sp = make(tmp_path, TransportError("d"), TransportError("still down"))
    t.send(snap(1))
    assert t.flush() is False and sp.count() == 1
    assert t.flush() is True and sp.count() == 0
