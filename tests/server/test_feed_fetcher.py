"""외부 통신. 실제 HTTP 클라이언트를 이 컴퓨터 안의 서버에 붙여 확인한다."""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from swinventory.server.feeds.fetcher import FeedError, HttpxJsonFetcher, JsonFetcher, PatientFetcher
from tests.server.feed_fakes import FakeTimer

KEY = "nvd-secret-key"


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # 연결을 유지한다

    def _answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.seen.append((self.client_address[1], self.command, self.path, dict(self.headers), body))
        self.server.reply(self)

    do_GET = do_POST = _answer

    def log_message(self, *args):
        pass


def send(handler, status=200, body=b'{"ok": true}', **headers):
    handler.send_response(status)
    for name, value in {"Content-Length": str(len(body)), **headers}.items():
        handler.send_header(name.replace("_", "-"), value)
    handler.end_headers()
    handler.wfile.write(body)


@pytest.fixture
def server(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.seen, httpd.reply, httpd.url = [], send, f"http://127.0.0.1:{httpd.server_port}/feed"
    httpd.daemon_threads = True
    httpd.handle_error = lambda *args: None  # 클라이언트가 연결을 끊는 시험이 있다
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture
def web():
    with HttpxJsonFetcher() as fetcher:
        yield fetcher


def test_one_connection_serves_every_request(server, web):
    for _ in range(3):
        assert web.get_json(server.url) == {"ok": True}
    web.post_json(server.url, {"queries": ["가"]})
    assert len({port for port, *_ in server.seen}) == 1
    assert json.loads(server.seen[-1][4]) == {"queries": ["가"]}


def test_parameters_and_headers_are_sent(server, web):
    web.get_json(server.url, params={"at": "2026-11-05T00:00:00.000+00:00"}, headers={"apiKey": KEY})
    _, method, path, headers, _ = server.seen[0]
    assert method == "GET" and "%2B00" in path, "+ 를 그대로 보내면 서버가 공백으로 읽는다"
    assert headers["apiKey"] == KEY


@pytest.mark.parametrize("status, retryable", [(301, False), (302, False), (400, False), (403, False), (404, False),
                                               (408, True), (429, True), (500, True), (503, True)])
def test_error_statuses_become_feed_errors(server, web, status, retryable):
    server.reply = lambda handler: send(handler, status, Location="http://127.0.0.1:9/elsewhere")
    with pytest.raises(FeedError) as caught:
        web.get_json(server.url, headers={"apiKey": KEY})
    assert (caught.value.status, caught.value.retryable) == (status, retryable)
    assert str(status) in str(caught.value) and KEY not in str(caught.value) + caught.value.detail
    assert len(server.seen) == 1, "리다이렉트를 따라가면 API 키가 다른 곳으로 나간다"


@pytest.mark.parametrize("header, seconds", [("7", 7), ("99999", 120), ("Wed, 21 Oct 2026 07:28:00 GMT", 0), ("", 0)])
def test_retry_after_is_read_with_a_limit(server, web, header, seconds):
    server.reply = lambda handler: send(handler, 503, Retry_After=header)
    with pytest.raises(FeedError) as caught:
        web.get_json(server.url)
    assert caught.value.retry_after == seconds


@pytest.mark.parametrize("body", [b"<html>login</html>", b"[]", b"", b"\xff\xfe\x00"])
def test_a_page_that_is_not_the_promised_json_is_refused(server, web, body):
    server.reply = lambda handler: send(handler, body=body)
    with pytest.raises(FeedError, match="JSON"):
        web.get_json(server.url)


def test_an_oversized_response_is_cut_off(server):
    server.reply = lambda handler: send(handler, body=b'"' + b"a" * 200_000 + b'"')
    with HttpxJsonFetcher(max_bytes=100_000) as web, pytest.raises(FeedError, match="너무 큽니다"):
        web.get_json(server.url)


def test_a_response_that_trickles_forever_is_cut_off(server):
    def trickle(handler):
        handler.send_response(200)
        handler.send_header("Content-Length", "1000000")
        handler.end_headers()
        try:
            for _ in range(100):
                handler.wfile.write(b" ")
                time.sleep(0.05)
        except OSError:
            pass

    server.reply = trickle
    started = time.monotonic()
    with HttpxJsonFetcher(max_seconds=0.3) as web, pytest.raises(FeedError) as caught:
        web.get_json(server.url)
    assert caught.value.retryable and time.monotonic() - started < 3


def test_a_dead_server_is_reported_with_the_cause_in_the_log_detail(server, web):
    server.shutdown()
    server.server_close()
    with pytest.raises(FeedError, match="통신하지 못했습니다") as caught:
        web.get_json(server.url)
    assert caught.value.retryable and "ConnectError" in caught.value.detail


@pytest.mark.parametrize("key", ["줄\n바꿈", "한글키", "tab\tkey\r"])
def test_a_key_that_cannot_be_a_header_is_never_repeated(server, web, key):
    with pytest.raises(FeedError, match="API 키") as caught:
        web.get_json(server.url, headers={"apiKey": key})
    error = caught.value
    assert key not in f"{error} {error.detail} {error.__cause__}" and error.__suppress_context__
    assert not error.retryable and server.seen == []


class _Scripted(JsonFetcher):
    """정해 둔 차례대로 답하고 요청 시각을 적는다."""

    def __init__(self, timer, *answers):
        self.timer, self.answers, self.at, self.closed = timer, list(answers), [], False

    def get_json(self, url, *, params=None, headers=None):
        self.at.append(self.timer.now())
        answer = self.answers.pop(0) if self.answers else {}
        if isinstance(answer, Exception):
            raise answer
        return answer

    def post_json(self, url, payload):
        return self.get_json(url)

    def close(self):
        self.closed = True


def test_a_passing_failure_is_retried_after_growing_waits():
    timer = FakeTimer()
    inner = _Scripted(timer, FeedError("a", retryable=True), FeedError("b", retryable=True, retry_after=20), {"done": 1})
    assert PatientFetcher(inner, timer, waits=(2, 8, 30)).post_json("u", {}) == {"done": 1}
    assert timer.waits == [2, 20]


def test_a_lasting_failure_is_raised_and_a_final_one_is_not_retried():
    timer = FakeTimer()
    lasting = [FeedError(str(n), retryable=True) for n in range(5)]
    with pytest.raises(FeedError, match="2"):
        PatientFetcher(_Scripted(timer, *lasting), timer, waits=(1, 4)).get_json("u")
    final = _Scripted(timer, FeedError("없음", status=404), {})
    with pytest.raises(FeedError, match="없음"):
        PatientFetcher(final, timer).get_json("u")
    assert len(final.at) == 1


def test_requests_and_retries_keep_the_interval():
    timer = FakeTimer()
    inner = _Scripted(timer, {}, FeedError("바쁨", status=403), {}, {})
    web = PatientFetcher(inner, timer, waits=(2,), interval=6, also_retry={403})
    for _ in range(3):
        web.get_json("u")
    assert [at - inner.at[0] for at in inner.at] == [0, 6, 12, 18]
    web.close()
    assert inner.closed
