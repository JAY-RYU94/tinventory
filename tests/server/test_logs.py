"""서버 로그: 요청마다 한 줄, 처리하지 못한 오류의 원인. 비밀은 남기지 않고, 바깥에서 온 글자로 기록을 지어낼 수 없다."""
from __future__ import annotations

import logging
import re
import socket
import threading
import time
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timezone
from http.client import IncompleteRead
from pathlib import Path

import pytest
from fastapi.responses import StreamingResponse
from fastapi.testclient import TestClient

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.cli import main
from swinventory.server.logs import LineFormatter, configure
from tests.server.access import bearer, create_user, session
from tests.server.live import call, free_ports, is_up, live_server, start, wait_until

LINE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z (DEBUG|INFO|WARNING|ERROR|CRITICAL) (\S+) (.*)")
READ = {"Authorization": "Bearer rd"}


def lines_of(caplog, logger: str = "swinventory.access") -> list[str]:
    """그 이름으로 남긴 기록이 실제로 적히는 모양에서 시각·수준·이름을 뺀 것."""
    return [LINE.fullmatch(LineFormatter().format(r)).group(3) for r in caplog.records if r.name == logger]


@pytest.fixture
def client(repo, clock, caplog):
    caplog.set_level(logging.INFO)
    settings = ApiSettings(ingest_tokens=("ing",), read_tokens=("rd",), admin_tokens=("ad",))
    return TestClient(create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": "k" * 40}), raise_server_exceptions=False)


# --- 형식 ---------------------------------------------------------------------

def record(message: str, *args, error: BaseException | None = None) -> logging.LogRecord:
    made = logging.LogRecord("swinventory.x", logging.WARNING, "f.py", 1, message, args, (type(error), error, error.__traceback__) if error else None)
    made.created = datetime(2026, 11, 5, 1, 2, 3, 456789, timezone.utc).timestamp()
    return made


def test_line_starts_with_the_utc_time_level_and_source():
    assert LineFormatter().format(record("%s 준비", "DB")) == "2026-11-05T01:02:03.456789Z WARNING swinventory.x DB 준비"


@pytest.mark.parametrize("newline", ["\n", "\r", "\r\n", "\x0b", "\x0c", "\x1c", "\x85", "\u2028", "\u2029"])
def test_text_from_outside_cannot_fake_another_record(newline):
    forged = "2026-11-05T01:02:03.456789Z INFO swinventory.access GET /v1/users 200"
    lines = re.split("[\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]", LineFormatter().format(record("호스트 %s", f"web{newline}{forged}")))
    assert len(lines) == 2 and lines[1] == f"  | {forged}"


@pytest.mark.parametrize("sign, shown", [("\x1b[2K", "\\x1b[2K"), ("\u202e", "\\u202e"), ("\u2066", "\\u2066"), ("\x00", "\\x00"), ("\x9b31m", "\\x9b31m"), ("\ud800", "\\ud800")])
def test_signs_that_change_what_a_terminal_shows_are_written_out(sign, shown):
    assert LineFormatter().format(record("web%s01 한글 é", sign)).endswith(f"web{shown}01 한글 é")


def test_cause_of_an_error_is_indented_below_its_record():
    try:
        raise RuntimeError("첫 줄\n2026-11-05T01:02:03.456789Z INFO x 지어낸 줄")
    except RuntimeError as exc:
        head, *cause = LineFormatter().format(record("실패", error=exc)).split("\n")
    assert head.endswith("swinventory.x 실패") and cause[0] == "  | Traceback (most recent call last):"
    assert cause[-2:] == ["  | RuntimeError: 첫 줄", "  | 2026-11-05T01:02:03.456789Z INFO x 지어낸 줄"]


@pytest.mark.parametrize("text, shown", [
    ("Illegal header value b'Bearer sk-live-0123456789\\n'", "Illegal header value b'Bearer ***\\n'"),
    ('{"authorization": "bearer 0123456789abcdef"}', '{"authorization": "bearer ***"}'),
    ("authorization: Basic c3dpbnY6cGFzc3dvcmQ=", "authorization: Basic ***"),
    ("token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln-_bmF0dXJl 거절", "token *** 거절"),
    ("postgresql+psycopg://swinv:p%40ss/word@db:5432/swinv", "postgresql+psycopg://swinv:***@db:5432/swinv"),
    ("connect failed: host=db user=swinv password=hunter2 sslmode=prefer", "connect failed: host=db user=swinv password=*** sslmode=prefer"),
    ("{'Password': 'hunter2', 'apiKey': 'k-1'}", "{'Password': '***', 'apiKey': '***'}"),
    ("input_value={'new_password': 'correct horse, battery', 'code': '1'}", "input_value={'new_password': '***', 'code': '1'}"),
    ('{"current_password": "say \\"it\\" aloud", "code": 1}', '{"current_password": "***", "code": 1}'),
    ("SWINV_ADMIN_PASSWORD=hunter2 SWINV_SECRET_KEY: 'abc", "SWINV_ADMIN_PASSWORD=*** SWINV_SECRET_KEY: '***'"),
    ("bearer 토큰이 없습니다. basic auth 는 받지 않습니다. password 를 확인하세요", "bearer 토큰이 없습니다. basic auth 는 받지 않습니다. password 를 확인하세요"),
])
def test_secrets_inside_error_text_are_masked(text, shown):
    assert LineFormatter().format(record("%s", text)).endswith(f"swinventory.x {shown}")


@pytest.mark.parametrize("part", ["://a:", "eyJ-", "eyJa.", "a.b.", "bearer ", "basic", "password= ", "secret'", "secret='", "password=\"\\", "api_key", "secret_"])
def test_long_address_does_not_hold_up_the_server(part):
    """접근 로그는 이벤트 루프에서 쓴다. 토큰 없이 보낸 주소 하나가 오래 걸리면 그동안 모든 요청이 멈춘다."""
    longest = record("GET /%s 404", part * (64_000 // len(part)))
    started = time.process_time()
    LineFormatter().format(longest)
    assert time.process_time() - started < 0.5


# --- 접근 로그 ------------------------------------------------------------------

def without_time(line: str) -> str:
    return re.sub(r" \d+ms ", " ", line)


@pytest.mark.usefixtures("quick_passwords")
def test_each_request_is_one_line_with_who_asked_for_what(client, caplog):
    kim = create_user(client, "kim", "admin", admin="ad")
    headers = session(client, "kim")
    issued = client.post("/v1/tokens", headers=headers, json={"name": '배포 "봇"', "role": "read", "user_id": kim["id"]}).json()
    caplog.clear()
    client.get("/v1/hosts?q=payroll", headers=headers)
    client.get("/v1/hosts/no-such", headers=bearer(issued["access_token"]))
    client.get("/v1/hosts", headers=READ)
    client.get("/v1/hosts")
    client.post("/v1/ingest", headers=bearer("unknown"), json={})
    client.delete(f"/v1/tokens/{issued['id']}", headers=headers)
    client.get("/v1/hosts", headers=bearer(issued["access_token"]))
    assert all(re.search(r" \d+ms ", line) for line in lines_of(caplog))
    assert [without_time(line) for line in lines_of(caplog)] == [
        'GET /v1/hosts 200 testclient "kim"',
        'GET /v1/hosts/no-such 404 testclient "kim (배포 \\"봇\\")"',
        'GET /v1/hosts 200 testclient "환경변수 토큰"',
        "GET /v1/hosts 401 testclient -",
        "POST /v1/ingest 401 testclient -",
        f'DELETE /v1/tokens/{issued["id"]} 200 testclient "kim"',
        'GET /v1/hosts 401 testclient "kim (배포 \\"봇\\")"',
    ]


@pytest.mark.parametrize("sent, shown", [
    ("/v1/x%0A2026-11-05T00:00:00.000000Z%20INFO%20swinventory.access%20GET%20/%20200", "/v1/x%0A2026-11-05T00:00:00.000000Z%20INFO%20swinventory.access%20GET%20/%20200"),
    ("/v1/x%20200%205ms%2010.0.0.1%20%22root%22", "/v1/x%20200%205ms%2010.0.0.1%20%22root%22"),
    ("/v1/%ED%95%9C%EA%B8%80%E2%80%AE", "/v1/%ED%95%9C%EA%B8%80%E2%80%AE"),
])
def test_path_cannot_pretend_to_be_other_fields(client, caplog, sent, shown):
    status = client.get(sent).status_code
    assert [without_time(line) for line in lines_of(caplog)] == [f"GET {shown} {status} testclient -"]


def test_health_checks_are_shown_only_when_they_fail(client, caplog, repo, monkeypatch):
    client.get("/healthz")
    assert lines_of(caplog) == []
    monkeypatch.setattr(repo, "ping", lambda: 1 / 0)
    client.get("/healthz")
    assert [without_time(line) for line in lines_of(caplog)] == ["GET /healthz 503 testclient -"]


def test_slow_answer_shows_how_long_it_took(client, caplog):
    @client.app.get("/v1/slow", include_in_schema=False)
    def slow():
        time.sleep(0.12)

    client.app.router.routes.insert(0, client.app.router.routes.pop())
    client.get("/v1/slow")
    (line,) = lines_of(caplog)
    assert int(re.search(r" (\d+)ms ", line).group(1)) >= 120


# --- 처리하지 못한 오류 ------------------------------------------------------------

def failing(app, path: str, error: Exception, *, after: bytes = b"") -> None:
    """path 를 부르면 error 가 난다. after 가 있으면 그만큼 답한 뒤에 난다."""
    def body():
        yield after
        raise error

    @app.get(path, include_in_schema=False)
    def fail():
        if after:
            return StreamingResponse(body())
        raise error

    app.router.routes.insert(0, app.router.routes.pop())  # 정적 파일이 모든 경로를 받으므로 그 앞에 둔다


def test_unexpected_error_is_answered_with_a_number_that_finds_its_cause(client, caplog):
    failing(client.app, "/v1/boom", RuntimeError("column secret_column: Bearer 0123456789abcdef"))
    answer = client.get("/v1/boom?q=hidden", headers=READ)
    body = answer.json()
    assert answer.status_code == 500 and answer.headers["cache-control"] == "no-store" and answer.headers["x-frame-options"] == "DENY"
    assert set(body) == {"detail", "code", "error_id"} and body["code"] == "unexpected" and body["error_id"] in body["detail"]
    assert "secret_column" not in answer.text and "RuntimeError" not in answer.text
    causes = [LineFormatter().format(r) for r in caplog.records if r.levelno >= logging.ERROR]
    assert len(causes) == 1 and body["error_id"] in causes[0].split("\n")[0] and "GET /v1/boom" in causes[0]
    assert "RuntimeError: column secret_column: Bearer ***" in causes[0] and "test_logs.py" in causes[0]
    assert "hidden" not in "".join(r.getMessage() for r in caplog.records if r.name.startswith("swinventory"))
    assert client.get("/v1/boom", headers=READ).json()["error_id"] != body["error_id"]
    assert [without_time(line) for line in lines_of(caplog)] == ["GET /v1/boom 500 testclient -"] * 2


def test_the_command_in_the_readme_reaches_the_cause_of_a_numbered_error(client, caplog):
    """원인은 기록의 마지막 줄에 있다. README 의 grep 이 그 앞에서 멈추면 요청이 지나온 층만 보인다."""
    failing(client.app, "/v1/boom", RuntimeError("원인"))
    client.get("/v1/boom", headers=READ)
    record = next(LineFormatter().format(r) for r in caplog.records if r.levelno >= logging.ERROR)
    readme = (Path(__file__).resolve().parents[2] / "README.md").read_text(encoding="utf-8")
    assert record.count("\n") <= int(re.search(r"docker compose logs server \| grep -A(\d+) ", readme)[1])


def test_failure_inside_the_request_layers_is_also_numbered(client, repo, monkeypatch, caplog):
    """본문 관문처럼 라우트 바깥에서 난 오류도 같다."""
    issued = client.post("/v1/tokens", headers=bearer("ad"), json={"name": "web01", "role": "ingest", "host_id": "h1"}).json()
    monkeypatch.setattr(repo, "find_token", lambda digest: 1 / 0)
    answer = client.post("/v1/ingest", headers=bearer(issued["access_token"]), json={})
    assert answer.status_code == 500 and answer.json()["error_id"] in caplog.text and "ZeroDivisionError" in caplog.text


def test_answer_that_breaks_off_is_cut_and_its_cause_is_logged_once(client, caplog):
    """이미 200 을 보낸 뒤에는 고쳐 말할 수 없다. 정상으로 끝난 것처럼 보이지 않게 연결을 끊는다."""
    failing(client.app, "/v1/half", RuntimeError("도중에 실패"), after=b"host_id\r\nh1\r\n")
    with live_server(client.app, access_log=False) as port:
        with pytest.raises(IncompleteRead):
            urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/half", timeout=10).read()
    assert sum("RuntimeError: 도중에 실패" in LineFormatter().format(r) for r in caplog.records) == 1
    assert [without_time(line) for line in lines_of(caplog)] == ["GET /v1/half 200 127.0.0.1 -"]


def test_request_the_client_gave_up_is_not_shown_as_answered(client, caplog):
    with live_server(client.app, access_log=False) as port, socket.create_connection(("127.0.0.1", port), timeout=10) as sender:
        sender.sendall(b"POST /v1/ingest HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ing\r\nContent-Length: 1000\r\n\r\n{")
        sender.close()
        wait_until(lambda: lines_of(caplog), {})
    assert [without_time(line) for line in lines_of(caplog)] == ['POST /v1/ingest 499 127.0.0.1 "환경변수 수집 토큰"']


# --- 프록시 설정을 빠뜨린 배포 ------------------------------------------------------

def test_forwarded_address_from_an_unknown_proxy_is_pointed_out_once(client, caplog):
    for _ in range(3):
        client.get("/healthz", headers={"X-Forwarded-For": "203.0.113.9"})
    warned = [r.getMessage() for r in caplog.records if "SWINV_TRUSTED_PROXIES" in r.getMessage()]
    assert len(warned) == 1 and "testclient" in warned[0] and "203.0.113.9" not in warned[0]


def test_unknown_proxy_is_pointed_out_by_the_address_to_write_in_the_setting(client, caplog):
    """IPv6 소켓으로 받으면 IPv4 주소가 이 모양으로 온다. 그대로 적으면 설정이 받지 않는다."""
    TestClient(client.app, client=("::ffff:10.0.0.2", 1)).get("/healthz", headers={"X-Forwarded-For": "203.0.113.9"})
    warned = [r.getMessage() for r in caplog.records if "SWINV_TRUSTED_PROXIES" in r.getMessage()]
    assert len(warned) == 1 and warned[0].startswith("10.0.0.2 에서")


def test_trusted_proxy_is_not_pointed_out(repo, clock, caplog):
    app = create_app(repo, ApiSettings(read_tokens=("rd",), trusted_proxies=("10.0.0.1",)), clock=clock, env={"SWINV_JWT_SECRET": "k" * 40})
    TestClient(app, client=("10.0.0.1", 1)).get("/healthz", headers={"X-Forwarded-For": "203.0.113.9"})
    TestClient(app, client=("192.0.2.1", 1)).get("/healthz")
    assert "SWINV_TRUSTED_PROXIES" not in caplog.text


# --- 로그를 정하는 곳 --------------------------------------------------------------

@contextmanager
def newly_started_process():
    """처리기가 없는 로그 설정. pytest 가 시험 본문 앞에서 자기 처리기를 붙이므로 본문 안에서 비운다."""
    root, http = logging.getLogger(), logging.getLogger("httpx")
    handlers, levels, hook = root.handlers[:], (root.level, http.level), threading.excepthook
    root.handlers.clear()
    try:
        yield root, http
    finally:
        threading.excepthook = hook
        root.handlers[:] = handlers
        root.setLevel(levels[0])
        http.setLevel(levels[1])


def test_every_logger_writes_one_format_at_the_chosen_level():
    with newly_started_process() as (root, http):
        configure("debug")
        handler, = root.handlers
        assert isinstance(handler.formatter, LineFormatter) and root.level == logging.DEBUG
        assert not http.isEnabledFor(logging.INFO), "보내는 요청의 주소는 쿼리까지 적혀 비밀이 섞일 수 있다"


def test_failure_of_a_background_thread_is_written_in_the_same_format(capsys):
    """배경 작업이 끝나는 순간 DB 가 끊기면 그 예외를 받을 곳이 없다. 파이썬이 그대로 찍으면 형식도 가림도 거치지 않는다."""
    def work():
        raise RuntimeError("postgresql://swinv:hunter2@db/swinv 에 닿지 않는다\n지어낸 줄")

    with newly_started_process():
        configure()
        thread = threading.Thread(target=work, name="swinventory-job")
        thread.start()
        thread.join()
    first, *cause = capsys.readouterr().err.splitlines()
    assert "ERROR" in first and "swinventory-job" in first and all(line.startswith("  | ") for line in cause)
    assert cause[-1] == "  | 지어낸 줄" and "hunter2" not in "".join(cause)


def test_logging_already_set_up_by_the_caller_is_left_alone():
    with newly_started_process() as (root, _):
        root.addHandler(own := logging.NullHandler())
        root.setLevel(logging.ERROR)
        configure("debug")
        assert root.handlers == [own] and root.level == logging.ERROR


# --- 실제 서버 ------------------------------------------------------------------

@pytest.mark.parametrize("level", ["info", "warning"])
def test_log_of_a_real_server_holds_every_request_once_and_no_secret(tmp_path, level):
    read, password, (port,), log = "read-token-0123456789", "correct horse battery staple", free_ports(1), tmp_path / "log"
    server = start(log, "-m", "swinventory.server", "serve", "--port", str(port), "--log-level", level,
                   SWINV_DB_URL=f"sqlite:///{tmp_path / 's.db'}", SWINV_SECRET_FILE=str(tmp_path / "key"),
                   SWINV_READ_TOKENS=read, SWINV_ADMIN_USERNAME="root", SWINV_ADMIN_PASSWORD=password)
    try:
        wait_until(lambda: is_up(port), {log: server})
        status, login = call(port, "/v1/auth/login", body={"username": "root", "password": password})
        assert status == 200
        answers = [call(port, "/v1/auth/login", body={"username": "root", "password": "wrong-password-value"})[0],
                   call(port, "/v1/auth/login", body={"username": "root", "password": ["malformed-password-value"]})[0],
                   call(port, f"/v1/hosts?access_token={read}", token=read)[0], call(port, "/v1/auth/me", token=login["access_token"])[0],
                   call(port, "/v1/hosts", token="guessed-token-value")[0]]
        assert answers == [401, 422, 200, 200, 401]
    finally:
        server.terminate()
        server.wait(30)
    text = log.read_text()
    assert [line for line in text.splitlines() if not LINE.fullmatch(line)] == [], "시각과 수준이 없는 줄"
    for secret in (read, password, "wrong-password-value", "malformed-password-value", "guessed-token-value", login["access_token"], "Bearer", "uthorization"):
        assert secret not in text
    requests = [without_time(LINE.fullmatch(line).group(3)) for line in text.splitlines() if " /v1/" in line]
    assert requests == ([] if level == "warning" else [
        "POST /v1/auth/login 200 127.0.0.1 -", "POST /v1/auth/login 401 127.0.0.1 -", "POST /v1/auth/login 422 127.0.0.1 -",
        'GET /v1/hosts 200 127.0.0.1 "환경변수 토큰"', 'GET /v1/auth/me 200 127.0.0.1 "root"', "GET /v1/hosts 401 127.0.0.1 -"])


def test_unknown_log_level_is_refused_before_starting(capsys):
    with pytest.raises(SystemExit) as stopped:
        main(["serve", "--log-level", "loud"], env={}, run=lambda *a, **k: None)
    assert stopped.value.code == 2 and "--log-level" in capsys.readouterr().err
