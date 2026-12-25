"""AI 서버와의 통신: 완성되지 않은 답, 끊기거나 느린 응답, 되돌아온 비밀값. 로컬 소켓 서버와 실제로 주고받는다."""
import datetime
import ipaddress
import json
import logging
import os
import socket
import ssl
import struct
import threading
import time

import pytest
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from swinventory.server.ai.llm import AiConfig, LlmError, default_llm_factory
from swinventory.server.secrets import SecretBox
from tests.server.ai import AD, KEY, RD, AiServer, answer_of, completion, configure, http, make_client, push

REPORT = "## 1. 핵심 요약\n\n- `web01` 의 수집 오류를 확인하세요."

# 서로 네 글자도 겹치지 않아야 한다. 겹치면 한 값을 가리지 못한 결함이 다른 값을 가리는 규칙 뒤에 숨는다.
BEARER = {"name": "Authorization", "value": "Bearer 4fK9-mT2x-Qw81"}
SHORT = {"name": "X-Short", "value": "Token s3cr3t!"}
PADDED = {"name": "X-Padded", "value": "  pad8.Lr5v.Zc03\t"}
SPACED = {"name": "X-Spaced", "value": "two  odd  words"}
PROXY_PASSWORD = "hunter2-pw"


def leaked(text: str) -> list[str]:
    """비밀값에서 네 글자 넘게 이어진 조각."""
    secrets = (KEY, "4fK9-mT2x-Qw81", "s3cr3t!", "pad8.Lr5v.Zc03", "two  odd  words", "two odd words", PROXY_PASSWORD)
    return [piece for secret in secrets for i in range(len(secret) - 3) if (piece := secret[i:i + 4]) in text]


@pytest.fixture(autouse=True)
def without_proxy(monkeypatch):
    """개발 환경의 프록시 설정이 로컬 서버로 가는 요청에 끼어들지 않게 한다."""
    for name in [name for name in os.environ if name.lower().endswith("_proxy")]:
        monkeypatch.delenv(name)


@pytest.fixture
def connect(repo, clock):
    """조치할 항목이 하나 있고 AI 연결이 설정된 앱. 리포트를 만들면 실제로 url 을 호출한다."""
    def build(url, **settings):
        client = make_client(repo, clock, default_llm_factory, SecretBox(Fernet.generate_key()), allowlist=("127.0.0.1", "ai.corp.example"))
        push(client, hostname="inventory-host-1", collected=["os", "kernel"], errors={"software.dpkg": "database locked"})
        configure(client, base_url=url, **settings)
        return client
    return build


def failures(client) -> list[str]:
    """리포트 생성과 연결 시험이 알린 오류. 한쪽만 실패하는 설정은 없어야 한다."""
    report = client.post("/v1/reports", headers=AD)
    assert report.status_code == 502, report.text
    assert client.get("/v1/reports", headers=RD).json() == [], "실패한 리포트는 저장하지 않는다"
    test = client.post("/v1/settings/ai/test", headers=AD)
    assert test.status_code == 200 and test.json()["ok"] is False, test.text
    return [report.json()["detail"], test.json()["error"]]


def ask(server, **config):
    """클라이언트만 따로 부른다."""
    return default_llm_factory(AiConfig(**{"base_url": server.url, "model": "gpt-oss", "trust_zone": "internal", "api_key": KEY, **config})).complete("지시", "자료")


# --- 완성되지 않은 답 -------------------------------------------------------

@pytest.mark.parametrize("choice,said", [
    ({"finish_reason": "length"}, "최대 출력 토큰(4000)"),
    ({"finish_reason": "content_filter"}, "필터"),
    ({"finish_reason": "tool_calls"}, "tool_calls"),
    ({"finish_reason": "stop", "message": {"content": None, "refusal": "도와드릴 수 없습니다"}}, "거절했습니다: 도와드릴 수 없습니다"),
    ({"message": {"content": "일부만", "refusal": "도와드릴 수 없습니다"}}, "거절했습니다"),
    ({"message": {"content": ""}}, "빈 답"),
    ({"message": {"content": " \n\t"}}, "빈 답"),
    ({"message": {"content": None}}, "빈 답"),
    ({"message": {"content": "\x00"}}, "빈 답"),
])
def test_an_unfinished_answer_is_an_error_that_says_what_to_do(connect, choice, said):
    with AiServer(http(completion(REPORT, **choice))) as server:
        for message in failures(connect(server.url)):
            assert said in message


@pytest.mark.parametrize("payload", [
    b"not json", b"\xff\xfe", [1], {"choices": []}, {"choices": None}, {"choices": [{"message": None}]}, {"choices": ["x"]}, {"error": "x"},
    completion([{"type": "text", "text": REPORT}]), completion(REPORT, finish_reason=["stop"]), completion(message={"content": REPORT, "refusal": {"a": 1}}),
    b"[" * 200_000,
], ids=lambda payload: ascii(payload)[:30])
def test_an_answer_in_another_format_is_an_error(connect, payload):
    with AiServer(http(payload)) as server:
        for message in failures(connect(server.url)):
            assert "OpenAI 호환 형식" in message


@pytest.mark.parametrize("payload", [{"error": {"message": "insufficient quota"}}, {"code": "E429", "message": "insufficient quota"}], ids=["error", "message"])
def test_an_error_sent_as_a_success_is_explained(connect, payload):
    """사내 게이트웨이는 오류를 200 으로 보내기도 한다. 이유를 빼고 형식만 탓하면 주소가 틀린 줄 안다."""
    with AiServer(http(payload)) as server:
        for message in failures(connect(server.url)):
            assert "insufficient quota" in message


@pytest.mark.parametrize("omit", [True, False], ids=["없음", "null"])
def test_a_server_that_does_not_tell_whether_it_finished_is_usable_but_says_so(connect, omit):
    """일부 사내 서버는 finish_reason 을 주지 않는다. 완성을 확인하지 못한 리포트가 완성된 것처럼 보이면 안 된다."""
    body = completion(REPORT, finish_reason=None)
    if omit:
        del body["choices"][0]["finish_reason"]
    with AiServer(http(body)) as server:
        client = connect(server.url)
        report = client.post("/v1/reports", headers=AD).json()
        test = client.post("/v1/settings/ai/test", headers=AD).json()
    notice, _, rest = answer_of(report).partition("\n\n")
    assert notice.startswith("**") and "finish_reason" in notice and "확인하세요" in notice
    assert rest == REPORT
    assert test["ok"] is True and "finish_reason" in test["warning"]


def test_a_finished_answer_is_stored_as_is(connect):
    with AiServer(http(completion(REPORT))) as server:
        client = connect(server.url)
        report = client.post("/v1/reports", headers=AD).json()
        test = client.post("/v1/settings/ai/test", headers=AD).json()
    assert (answer_of(report), report["prompt_tokens"], report["completion_tokens"]) == (REPORT, 5, 7)
    assert test["ok"] is True and test["warning"] is None and test["model"] == "gpt-oss"


def test_reaching_the_token_limit_without_a_finish_reason_counts_as_cut(connect):
    body = completion(REPORT, finish_reason=None)
    body["usage"]["completion_tokens"] = 4000
    with AiServer(http(body)) as server:
        for message in failures(connect(server.url)):
            assert "최대 출력 토큰(4000)" in message


@pytest.mark.parametrize("usage", [None, [1], "x", {"prompt_tokens": "5", "completion_tokens": -1}, {"prompt_tokens": True, "completion_tokens": 2**31},
                                   {"prompt_tokens": 1.5, "completion_tokens": {}}], ids=repr)
def test_unusable_token_counts_do_not_lose_the_report(connect, usage):
    with AiServer(http({**completion(REPORT), "usage": usage})) as server:
        report = connect(server.url).post("/v1/reports", headers=AD)
    assert report.status_code == 200, report.text
    assert (report.json()["prompt_tokens"], report.json()["completion_tokens"]) == (None, None)


def test_characters_that_cannot_be_stored_are_removed_from_the_answer(connect):
    with AiServer(http(completion("## 요약\x00\r\n\t- 끝\x1b[31m\ud800 \U0001f600"))) as server:
        report = connect(server.url).post("/v1/reports", headers=AD)
    assert report.status_code == 200, report.text
    assert answer_of(report.json()) == "## 요약\r\n\t- 끝[31m \U0001f600"


# --- 끊기거나 느린 응답 -----------------------------------------------------

def test_the_fake_server_does_not_wait_for_a_client_that_left():
    """대역의 스레드가 끝나지 않으면 남은 시험이 도는 내내 CPU 하나와 수 GB 의 메모리를 쓴다."""
    with AiServer(WHOLE) as server:
        before = set(threading.enumerate())
        with socket.create_connection(server.server_address) as client:
            client.sendall(b"POST /v1/chat/completions HTTP/1.1\r\n")
            deadline = time.monotonic() + 10
            while not (handlers := {each for each in threading.enumerate() if each.is_alive()} - before) and time.monotonic() < deadline:
                time.sleep(0.01)
        (handler,) = handlers
        handler.join(5)
        assert not handler.is_alive()


def chunked(*parts: bytes) -> bytes:
    return b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + b"".join(b"%x\r\n%s\r\n" % (len(part), part) for part in parts)


WHOLE = http(completion(REPORT))


@pytest.mark.parametrize("reply", [
    WHOLE[:-20], WHOLE[:40], chunked(json.dumps(completion(REPORT)).encode()), b"", b"SSH-2.0-OpenSSH_9.6\r\n",
], ids=["본문 중간", "머리글 중간", "마지막 조각 없음", "답 없이", "HTTP 아님"])
def test_a_connection_cut_before_the_answer_ends_is_reported(connect, reply):
    with AiServer(reply) as server:
        for message in failures(connect(server.url)):
            assert "연결을 끊었습니다" in message


@pytest.mark.parametrize("reply,pause", [(None, 0), (WHOLE, 0.05), (chunked(*[b" "] * 400), 0.05)], ids=["답하지 않음", "한 바이트씩", "조각을 끝없이"])
def test_a_slow_answer_ends_at_the_time_limit(connect, reply, pause):
    """다음 바이트가 제한 시간 안에 오더라도, 답 전체가 제한 시간을 넘기면 끝낸다."""
    with AiServer(reply, pause=pause) as server:
        client = connect(server.url, timeout=0.5)
        started = time.monotonic()
        for message in failures(client):
            assert "0.5초 안에" in message and "타임아웃" in message
        assert time.monotonic() - started < 8


def test_a_server_that_never_finishes_the_tls_handshake_ends_at_the_time_limit(connect):
    with AiServer(None) as server:
        client = connect(server.url.replace("http:", "https:"), timeout=0.5)
        started = time.monotonic()
        for message in failures(client):
            assert "0.5초 안에" in message
        assert time.monotonic() - started < 8


def test_a_name_lookup_that_hangs_ends_at_the_time_limit(connect, monkeypatch):
    answered = threading.Event()

    def hang(*args, **kwargs):
        answered.wait(20)
        raise socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")

    client = connect("https://ai.corp.example/v1", timeout=0.5)
    monkeypatch.setattr(socket, "getaddrinfo", hang)
    try:
        started = time.monotonic()
        for message in failures(client):
            assert "0.5초 안에" in message
        assert time.monotonic() - started < 8
    finally:
        answered.set()


def test_the_second_attempt_shares_the_time_limit(connect):
    """max_tokens 를 거부하는 모델에는 이름을 바꿔 다시 묻는다. 두 번을 합쳐 제한 시간 안에 끝나야 한다."""
    refused = http({"error": {"message": "Unsupported parameter: use 'max_completion_tokens' instead."}}, "400 Bad Request")
    with AiServer(refused, WHOLE, delay=3) as server:  # 한 번은 제한 시간 안에, 두 번은 밖에 있다. 바쁜 컴퓨터에서도 그렇게 넉넉히 둔다
        with pytest.raises(LlmError, match="5초 안에"):
            ask(server, timeout=5)
        assert len(server.requests) == 2


def test_an_answer_that_takes_a_while_to_start_is_received(monkeypatch):
    """LLM 은 답을 다 만든 뒤에 보내기 시작한다. 연결을 기다리는 시간이나 HTTP 라이브러리의 기본 대기 시간(5초)에 끊으면 안 된다."""
    monkeypatch.setattr("swinventory.server.ai.http._CONNECT_SECONDS", 3)
    with AiServer(WHOLE, delay=5.5) as server:
        assert ask(server, timeout=60).text == REPORT


def test_a_connection_reset_while_waiting_is_reported(connect):
    with socket.create_server(("127.0.0.1", 0)) as listener:
        def reset():
            for _ in range(2):
                connection, _ = listener.accept()
                connection.recv(1)
                connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                connection.close()

        threading.Thread(target=reset, daemon=True).start()
        for message in failures(connect(f"http://127.0.0.1:{listener.getsockname()[1]}/v1")):
            assert "연결을 끊었습니다" in message


def test_an_endless_answer_stops_at_the_size_limit(connect):
    with AiServer(b"HTTP/1.1 200 OK\r\n\r\n" + b" " * 64 * 1024 * 1024) as server:
        started = time.monotonic()
        with pytest.raises(LlmError, match="8MB"):
            ask(server)
        assert server.sent < 32 * 1024 * 1024, "상한을 넘긴 뒤에는 더 받지 않는다"
        assert time.monotonic() - started < 20


# --- 연결하지 못할 때 -------------------------------------------------------

@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    """127.0.0.1 의 자가 서명 인증서와 키가 함께 든 PEM 파일."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "gateway")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .sign(key, hashes.SHA256()))
    path = tmp_path_factory.mktemp("tls") / "gateway.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(path)


def server_tls(certificate, **options) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate)
    for name, value in options.items():
        setattr(context, name, value)
    return context


def test_an_untrusted_certificate_points_to_the_ca_file(connect, certificate):
    with AiServer(WHOLE, tls=server_tls(certificate)) as server:
        for message in failures(connect(server.url)):
            assert "인증서" in message and "CA 파일" in message


@pytest.mark.parametrize("trust", ["ca_file", "verify_ssl"])
def test_a_private_certificate_works_with_its_ca_or_without_verification(connect, certificate, trust):
    with AiServer(WHOLE, tls=server_tls(certificate)) as server:
        client = connect(server.url, **{"ca_file": {"ca_file": certificate}, "verify_ssl": {"verify_ssl": False}}[trust])
        assert answer_of(client.post("/v1/reports", headers=AD).json()) == REPORT


@pytest.mark.parametrize("content", [None, "인증서가 아닌 파일"], ids=["없는 파일", "PEM 아님"])
def test_an_unusable_ca_file_is_explained(connect, tmp_path, content):
    path = tmp_path / "ca.pem"
    if content:
        path.write_text(content, encoding="utf-8")
    for message in failures(connect("https://ai.corp.example/v1", ca_file=str(path))):
        assert "사설 CA 파일" in message and "경로" in message


def test_an_answer_cut_inside_tls_is_not_mistaken_for_a_certificate_problem(connect, certificate):
    with AiServer(WHOLE[:-20], tls=server_tls(certificate)) as server:
        for message in failures(connect(server.url, ca_file=certificate)):
            assert "연결을 끊었습니다" in message


def test_a_gateway_that_wants_a_client_certificate_is_an_error_not_a_crash(connect, certificate):
    """TLS 1.3 은 클라이언트 인증서를 악수가 끝난 뒤에 거절한다. 그 오류는 연결이 아니라 읽는 중에 난다."""
    with AiServer(WHOLE, tls=server_tls(certificate, verify_mode=ssl.CERT_REQUIRED)) as server:
        for message in failures(connect(server.url, ca_file=certificate)):
            assert "TLS" in message


def test_https_to_a_plain_http_port_is_explained(connect):
    with AiServer(http({}, "400 Bad Request"), parse=False) as server:
        for message in failures(connect(server.url.replace("http:", "https:"))):
            assert "TLS" in message and "https" in message


def test_a_refused_connection_and_an_unknown_name_are_explained(connect, monkeypatch):
    with socket.create_server(("127.0.0.1", 0)) as unused:
        port = unused.getsockname()[1]
    client = connect(f"http://127.0.0.1:{port}/v1")
    for message in failures(client):
        assert "연결하지 못했습니다" in message and "포트" in message

    def unknown(*args, **kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", unknown)
    configure(client, base_url="http://ai.corp.example/v1")
    for message in failures(client):
        assert "호스트 이름" in message and "DNS" in message and "프록시" in message


def test_a_server_that_cannot_be_reached_is_not_waited_for_until_the_time_limit(connect, monkeypatch, caplog):
    """방화벽이 패킷을 버리면 거절도 오지 않는다. 제한 시간까지 기다린 뒤 타임아웃을 늘리라고 하면 고칠 곳을 알 수 없다."""
    monkeypatch.setattr("swinventory.server.ai.http._CONNECT_SECONDS", 0.5)
    with AiServer(None) as server:
        client = connect(server.url.replace("http:", "https:"), timeout=60)
        started = time.monotonic()
        for message in failures(client):
            assert "연결하지 못했습니다" in message and "방화벽" in message
        assert time.monotonic() - started < 20
    assert "TimeoutError" in caplog.text and "Cancelled" not in caplog.text


def test_every_address_that_failed_is_logged(connect, monkeypatch, caplog):
    """이름 하나에 주소가 여럿이면(IPv6 와 IPv4) 라이브러리가 원인을 묶어서 준다. 묶음의 이름만 남기면 이유를 알 수 없다."""
    with socket.create_server(("127.0.0.1", 0)) as unused:
        port = unused.getsockname()[1]
    client, lookup = connect(f"http://ai.corp.example:{port}/v1"), socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *args, **kwargs: [
        found for address in ("127.0.0.1", "127.0.0.2") for found in lookup(address, *args, **kwargs)])
    with caplog.at_level(logging.WARNING):
        failures(client)
    assert "127.0.0.1" in caplog.text and "127.0.0.2" in caplog.text


def test_a_proxy_that_refuses_the_connection_is_explained(connect, monkeypatch):
    with AiServer(http({}, "403 Forbidden"), parse=False) as proxy:
        monkeypatch.setenv("HTTPS_PROXY", proxy.url.removesuffix("/v1"))
        for message in failures(connect("https://ai.corp.example/v1")):
            assert "프록시" in message and "HTTPS_PROXY" in message


@pytest.mark.parametrize("variable,value", [("HTTPS_PROXY", "socks5://proxy.corp.example:1080"), ("HTTPS_PROXY", "ftp://proxy.corp.example"),
                                            ("HTTPS_PROXY", f"http://user:{PROXY_PASSWORD}/1@proxy.corp.example:3128"), ("NO_PROXY", "localhost,[::1]")])
def test_an_unusable_proxy_setting_is_an_error_not_a_crash(connect, monkeypatch, caplog, variable, value):
    """비밀번호의 / 를 %2F 로 적지 않은 주소에서는 비밀번호 일부가 포트로 읽혀 라이브러리의 오류 문구에 나온다."""
    client = connect("https://ai.corp.example/v1")
    monkeypatch.setenv(variable, value)
    for message in failures(client):
        assert "프록시 환경변수" in message and leaked(message + caplog.text) == []


@pytest.mark.parametrize("status", ["302 Found", "308 Permanent Redirect"])
def test_a_redirect_is_not_followed_and_says_so(connect, status):
    """따라가면 인증 헤더가 다른 서버로 간다."""
    with AiServer(WHOLE) as elsewhere:
        moved = f"HTTP/1.1 {status}\r\nLocation: {elsewhere.url}/chat/completions\r\nContent-Length: 0\r\n\r\n".encode()
        with AiServer(moved) as server:
            for message in failures(connect(server.url)):
                assert "다른 주소" in message and status[:3] in message
        assert elsewhere.requests == []


# --- 되돌아온 비밀값 --------------------------------------------------------

ANSWERS_WITH_PROVIDER_TEXT = {
    "error.message": lambda text: http({"error": {"message": text}}, "400 Bad Request"),
    "error": lambda text: http({"error": text}, "422 Unprocessable Entity"),
    "message": lambda text: http({"object": "error", "message": text}, "400 Bad Request"),
    "200 으로 온 오류": lambda text: http({"error": {"message": text}}),
    "refusal": lambda text: http(completion(message={"content": None, "refusal": text})),
    "finish_reason": lambda text: http(completion(finish_reason=text)),
}


@pytest.mark.parametrize("field,echoed", [(field, "header was 'Bearer 4fK9-mT2x-Qw81'") for field in ANSWERS_WITH_PROVIDER_TEXT] + [("error.message", echoed) for echoed in (
    "invalid token 4fK9-mT2x-Qw81", "starts with 4fK9-mT2", "ends with T2x-Qw81", "4fK9-mT\x002x-Qw81", "got 's3cr3t!'", "got pad8.Lr5v.Zc03",
    "4fK9-mT2x-Qw81pad8.Lr5v.Zc03", "got 'two  odd  words'",
)])
def test_secrets_echoed_by_the_provider_are_masked(connect, field, echoed):
    """제공자는 값을 통째로, 인증 방식을 빼고, 앞뒤 일부만, 또는 제어문자를 끼워 되돌려 주기도 한다."""
    with AiServer(ANSWERS_WITH_PROVIDER_TEXT[field](f"model gpt-oss: {echoed}")) as server:
        client = connect(server.url, api_key=None, extra_headers=[BEARER, SHORT, PADDED, SPACED])
        for message in failures(client):
            assert "model gpt-oss" in message and "***" in message and leaked(message) == []


def test_the_cause_of_a_failed_request_is_logged_without_secrets(connect, monkeypatch, caplog):
    client = connect("http://ai.corp.example/v1", extra_headers=[PADDED])

    def leak(*args, **kwargs):
        raise socket.gaierror(socket.EAI_FAIL, f"lookup failed for {KEY} and pad8.Lr5v.Zc03\nnext line")

    monkeypatch.setattr(socket, "getaddrinfo", leak)
    with caplog.at_level(logging.WARNING):
        for message in failures(client):
            assert "lookup failed" not in message
    logged = [record.getMessage() for record in caplog.records if "lookup failed" in record.getMessage()]
    assert len(logged) == 2 and all("gaierror" in line and "***" in line and "\n" not in line for line in logged)
    assert leaked(caplog.text) == []


LEAK = {"error": {"message": f"Incorrect API key provided: {KEY[:5]}***, was {KEY}"}}


@pytest.mark.parametrize("status,body,said", [
    ("400 Bad Request", {"error": {"message": "model 'x'\nnot found"}}, "거부했습니다(400): model 'x' not found"),
    ("422 Unprocessable Entity", {"error": "context too long"}, "context too long"),
    ("400 Bad Request", {"object": "error", "message": "max_tokens is too large", "code": 400}, "max_tokens is too large"),
    ("400 Bad Request", {"error": {"message": {"nested": "x"}}}, "거부했습니다(400)"), ("400 Bad Request", {"error": None}, "거부했습니다(400)"),
    ("400 Bad Request", [1], "거부했습니다(400)"), ("400 Bad Request", b"<html>no</html>", "엔드포인트"), ("400 Bad Request", b"[" * 200_000, "거부했습니다(400)"),
    ("401 Unauthorized", LEAK, "인증을 거부했습니다(401)"), ("403 Forbidden", LEAK, "인증을 거부했습니다(403)"),
    ("404 Not Found", LEAK, "/v1/chat/completions"), ("429 Too Many Requests", LEAK, "한도"),
    ("500 Internal Server Error", LEAK, "오류가 났습니다(500)"), ("503 Service Unavailable", b"", "오류가 났습니다(503)"),
], ids=lambda value: ascii(value)[:24])
def test_refusals_explain_what_to_check(connect, status, body, said):
    with AiServer(http(body, status)) as server:
        for message in failures(connect(server.url)):
            assert said in message
            assert KEY[:5] not in message and "nested" not in message and "None" not in message and "html" not in message


def test_a_provider_message_can_always_be_shown():
    """짝 없는 대체 문자가 남아 있으면 오류를 알리는 응답을 만들다가 500 이 된다."""
    with AiServer(http({"error": {"message": "\ud800model\x00 \x1b[31m'x'\r\n not found"}}, "400 Bad Request")) as server:
        with pytest.raises(LlmError) as caught:
            ask(server)
    assert str(caught.value).endswith(": model [31m'x' not found")


@pytest.mark.parametrize("text,shown", [("긴 설명 " * 1000, "긴 설명"), (" " * 5000 + "뒤쪽 설명", "모델 이름")], ids=["긴 문장", "공백 뒤"])
def test_only_the_beginning_of_a_provider_message_is_used(text, shown):
    """비밀값을 가리는 시간은 글자 수에 비례한다. 받을 수 있는 만큼(8MB) 긴 설명을 다 훑으면 제한 시간을 훨씬 넘긴다."""
    with AiServer(http({"error": {"message": text}}, "400 Bad Request")) as server:
        with pytest.raises(LlmError, match=shown) as caught:
            ask(server)
    assert len(str(caught.value)) < 300 and "뒤쪽" not in str(caught.value)


# --- 보내는 요청 ------------------------------------------------------------

def test_the_request_follows_the_chat_completions_contract():
    with AiServer(http({**completion("분석 결과"), "model": "gpt-oss-2026"})) as server:
        result = ask(server)
        [(head, body)] = server.requests
    assert head.startswith("POST /v1/chat/completions HTTP/1.1\r\n") and f"\r\nAuthorization: Bearer {KEY}\r\n" in head
    assert "\r\naccept-encoding: identity\r\n" in head.lower()
    assert body == {"model": "gpt-oss", "max_tokens": 4000,          # temperature 같은 샘플링 값은 신형 모델이 거부한다
                    "messages": [{"role": "system", "content": "지시"}, {"role": "user", "content": "자료"}]}
    assert (result.text, result.model, result.prompt_tokens, result.completion_tokens) == ("분석 결과", "gpt-oss-2026", 5, 7)


def test_a_model_that_wants_max_completion_tokens_is_asked_again_with_the_same_headers():
    refused = http({"error": {"message": "Unsupported parameter: 'max_tokens'. Use 'max_completion_tokens' instead."}}, "400 Bad Request")
    with AiServer(refused, WHOLE) as server:
        assert ask(server, api_key="", extra_headers=(("X-Gateway-Key", "header-secret"), ("api-key", "second-secret"))).text == REPORT
        [(first_head, first), (second_head, second)] = server.requests
    assert first["max_tokens"] == second["max_completion_tokens"] == 4000 and "max_tokens" not in second
    for head in (first_head, second_head):
        assert "\r\nX-Gateway-Key: header-secret\r\n" in head and "\r\napi-key: second-secret\r\n" in head


def test_authorization_comes_only_from_what_was_configured():
    with AiServer(WHOLE) as server:
        ask(server, api_key="")
        ask(server, api_key="", extra_headers=(("aUtHoRiZaTiOn", "Basic custom"),))
        without, custom = (head for head, _ in server.requests)
    assert "authorization" not in without.lower() and "\r\naUtHoRiZaTiOn: Basic custom\r\n" in custom


def test_the_connection_test_asks_like_a_report_without_sending_inventory(connect):
    """리포트보다 짧은 답을 시키면 출력 한도나 제한 시간이 모자라 리포트만 실패하는 설정을 놓친다."""
    with AiServer(WHOLE) as server:
        client = connect(server.url, max_tokens=700)
        assert client.post("/v1/settings/ai/test", headers=AD).json()["ok"] is True
        assert client.post("/v1/reports", headers=AD).status_code == 200
        (test_head, test), (report_head, report) = server.requests
    without_length = [[line for line in head.split("\r\n") if not line.lower().startswith("content-length:")] for head in (test_head, report_head)]
    assert without_length[0] == without_length[1]
    assert {key: value for key, value in test.items() if key != "messages"} == {key: value for key, value in report.items() if key != "messages"}
    assert test["messages"][0] == report["messages"][0]
    sample, inventory = test["messages"][1]["content"], report["messages"][1]["content"]
    assert sample.count('"hostname"') >= 100 and "action_items" in sample and "inventory-host-1" in inventory
    assert "inventory-host-1" not in json.dumps(test, ensure_ascii=False)


def test_header_values_are_sent_as_http_expects(connect):
    """HTTP 는 값 앞뒤의 공백을 값으로 보지 않는다. 값에는 Latin-1 문자를 쓸 수 있다."""
    with AiServer(WHOLE) as server:
        client = connect(server.url, extra_headers=[PADDED, {"name": "X-Latin", "value": "caf\xe9 \t au lait"}, {"name": "X-Empty", "value": ""}])
        assert client.post("/v1/reports", headers=AD).status_code == 200
        lines = server.requests[0][0].split("\r\n")
    assert "X-Padded: pad8.Lr5v.Zc03" in lines and "X-Latin: caf\xe9 \t au lait" in lines and "X-Empty: " in lines
    assert f"Authorization: Bearer {KEY}" in lines


@pytest.mark.parametrize("headers", [(("X-Key", "a"), ("x-key", "b")), (("authorization", "Basic abc"),)], ids=["같은 이름", "API 키와 겹침"])
def test_a_header_that_would_be_sent_twice_stops_the_request(headers):
    with AiServer(WHOLE) as server:
        with pytest.raises(LlmError, match="두 번"):
            ask(server, extra_headers=headers)
        assert server.requests == []


@pytest.mark.parametrize("value", ["secret\r\nX-Injected: yes", "비밀"])
def test_a_header_that_cannot_be_sent_is_an_error_that_does_not_repeat_it(value, caplog):
    """HTTP 라이브러리의 오류 문구에는 보내려던 값이 그대로 들어 있다."""
    with AiServer(WHOLE) as server:
        with pytest.raises(LlmError, match="보낼 수 없는 글자") as caught:
            ask(server, extra_headers=(("X-Key", value),))
        assert server.requests == []
    assert not any(piece in str(caught.value) + caplog.text for piece in ("secret", "비밀"))
