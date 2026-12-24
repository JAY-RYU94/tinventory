"""enroll: 등록 토큰을 이 서버에만 쓸 수 있는 수집 토큰으로 바꾼다. 표준 출력에는 쓸 토큰만 나온다."""
import io
import json
import logging
import socket
import ssl

import pytest

from swinventory.agent.cli import main
from swinventory.agent.transport.http import HttpResponse
from tests.agent.test_cli import debian_env, write_config
from tests.fakes import FakeFileReader, FakeHttpClient

HOST = "mid-1"  # debian_env 의 machine-id


def answer(status=200, **body):
    return HttpResponse(status, json.dumps(body, ensure_ascii=False).encode())


ISSUED = answer(201, token="issued-token", host_id=HOST, created=True)


@pytest.fixture
def enroll(tmp_path, monkeypatch, capsys, caplog):
    """(종료 코드, 표준 출력, 보낸 요청). 어떤 결과에도 토큰이 로그에 남지 않는지 함께 본다."""
    caplog.set_level(logging.DEBUG)

    def run(*answers, received="received-token\n", stored=None, env=None, **settings):
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(received if isinstance(received, bytes) else received.encode()), encoding="utf-8"))
        if stored is not None:
            (tmp_path / "token").write_text(stored)
        config = write_config(tmp_path, **{"server_url": "https://inv.example.com", "token_file": str(tmp_path / "token"),
                                           "spool_path": str(tmp_path / "spool.db"), **settings})
        http = FakeHttpClient(*answers)
        code = main(["enroll", "--config", config, "--token-stdin"], http=http, **(env or debian_env()))
        output = capsys.readouterr()
        assert "-token" not in caplog.text + output.err and not (tmp_path / "spool.db").exists()
        return code, output.out, [(r.method, r.url.removeprefix("https://inv.example.com"), r.headers["Authorization"], r.body and r.json()) for r in http.requests]
    return run


ASK = ("POST", "/v1/enroll", "Bearer received-token", {"host_id": HOST, "hostname": socket.gethostname()})
CHECK = ("GET", "/v1/ingest/identity", "Bearer stored-token", None)


def test_enrollment_token_is_exchanged_for_one_bound_to_this_host(enroll, caplog):
    assert enroll(ISSUED) == (0, "issued-token\n", [ASK])
    assert caplog.text == ""  # 처음 설치하는 서버에 저장된 토큰이 없는 것은 문제가 아니다


def test_a_token_already_bound_to_this_host_is_kept(enroll):
    assert enroll(answer(host_id=HOST, created=False)) == (0, "received-token\n", [ASK])


def test_a_stored_token_that_still_works_is_reused(enroll):
    """다시 설치할 때마다 새로 발급받으면 관리자가 매번 옛 토큰을 회수해야 한다."""
    assert enroll(answer(host_id=HOST, enrollment=False), stored="stored-token\n") == (0, "stored-token\n", [CHECK])


@pytest.mark.parametrize("identity", [
    HttpResponse(401), HttpResponse(403), answer(host_id="other", enrollment=False), answer(host_id=None, enrollment=True), HttpResponse(200, b"<html>"),
], ids=["회수됨", "수집 권한 없음", "다른 서버의 토큰", "공용 토큰", "이상한 응답"])
def test_a_stored_token_that_cannot_be_used_is_replaced(enroll, identity):
    assert enroll(identity, ISSUED, stored="stored-token\n") == (0, "issued-token\n", [CHECK, ASK])


def test_a_broken_token_file_is_replaced(enroll, caplog):
    assert enroll(ISSUED, stored="stored-token\nolder-token\n") == (0, "issued-token\n", [ASK])
    assert "여러 줄이 있습니다" in caplog.text


@pytest.mark.parametrize(("reply", "code", "message"), [
    (answer(409, detail="이미 등록된 서버입니다. 관리자가 API 토큰 화면에서 이 서버의 수집 토큰을 회수한 뒤 다시 실행하세요."), 4, "수집 토큰을 회수한 뒤 다시 실행하세요"),
    (answer(422, detail="형식이 올바르지 않습니다."), 4, "형식이 올바르지 않습니다"),
    (answer(401, detail="유효하지 않은 토큰"), 6, "새 등록 토큰"), (answer(403, detail="다른 서버의 토큰입니다."), 6, "다른 서버의 토큰입니다"),
    (ConnectionRefusedError("refused"), 3, "refused"), (ssl.SSLCertVerificationError("unable to get local issuer certificate"), 3, "ca_file"), (HttpResponse(502, b"<html>bad gateway"), 3, "HTTP 502"),
    (HttpResponse(503), 3, "HTTP 503"), (HttpResponse(429), 3, "HTTP 429"), (HttpResponse(404), 3, "server_url"), (HttpResponse(302), 3, "server_url"),
], ids=lambda value: str(getattr(value, "status", None) or type(value).__name__) if not isinstance(value, (int, str)) else None)
def test_each_failure_has_its_own_code_and_prints_no_token(enroll, caplog, reply, code, message):
    assert enroll(reply) == (code, "", [ASK]) and message in caplog.text


@pytest.mark.parametrize("body", [
    b"<html>login</html>", b"{}", b"[]", b'{"host_id": "mid-1"}', b'{"host_id": "mid-1", "created": true}', b'{"host_id": "mid-1", "created": true, "token": null}',
    b'{"host_id": "mid-1", "created": true, "token": "a\\nb"}', b'{"host_id": "mid-1", "created": true, "token": ""}',
    b'{"host_id": "other", "created": true, "token": "x-token"}', b'{"host_id": "other", "created": false}',
])
def test_an_answer_that_is_not_from_swinventory_is_not_trusted(enroll, caplog, body):
    assert enroll(HttpResponse(200, body)) == (3, "", [ASK]) and "server_url" in caplog.text


def test_the_server_must_be_reachable_even_with_a_stored_token(enroll):
    assert enroll(ConnectionRefusedError("refused"), stored="stored-token") == (3, "", [CHECK])


@pytest.mark.parametrize("received", ["", "one-token\ntwo-token\n", "받은-token", "received-token\n".encode("utf-16")])
def test_a_bad_token_on_stdin_is_reported_before_asking_the_server(enroll, caplog, received):
    assert enroll(ISSUED, received=received) == (2, "", []) and "표준 입력" in caplog.text


def test_settings_are_checked_first(enroll):
    assert enroll(ISSUED, server_url="", json_dir="/tmp/x")[0] == 2
    assert enroll(ISSUED, server_url="http://inv.example.com")[0] == 2


def test_a_host_without_an_identity_cannot_enroll(enroll, caplog):
    env = debian_env()
    env["fs"].files.pop("/etc/machine-id")
    assert enroll(ISSUED, env=env) == (1, "", []) and "machine-id" in caplog.text
    env["fs"] = FakeFileReader({"/etc/os-release": "ID=arch\n"})
    assert enroll(ISSUED, env=env) == (3, "", [])


def test_the_token_is_only_taken_from_stdin(tmp_path, capsys):
    """명령줄에 적은 토큰은 다른 사용자의 ps 에 보인다."""
    config = write_config(tmp_path, server_url="https://inv.example.com")
    with pytest.raises(SystemExit) as error:
        main(["enroll", "--config", config], **debian_env())
    assert error.value.code == 2 and "--token-stdin" in capsys.readouterr().err
