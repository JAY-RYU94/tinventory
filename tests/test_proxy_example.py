"""deploy/nginx/swinventory.conf 예시를 실제 nginx 로 띄워, 문서대로 따라 하면 큰 스냅샷과 접속 주소가 제대로 전달되는지 본다."""
from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from swinventory.server.config import ServerConfig

CONFIG = Path(__file__).resolve().parents[1] / "deploy" / "nginx" / "swinventory.conf"
NGINX = shutil.which("nginx", path="/usr/sbin:/usr/local/sbin:/usr/bin:/usr/local/bin")
MiB = 1024 * 1024


def _directive(name: str) -> str:
    return re.search(rf"^\s*{name}\s+(\S+);", CONFIG.read_text(encoding="utf-8"), re.M)[1]


def test_proxy_accepts_what_the_server_accepts():
    assert _directive("client_max_body_size") == f"{ServerConfig.from_env({}).max_body_bytes // MiB}m"


class _Upstream(BaseHTTPRequestHandler):
    """받은 헤더와 본문 크기를 그대로 돌려준다."""
    protocol_version = "HTTP/1.1"

    def do_POST(self):  # noqa: N802
        size = len(self.rfile.read(int(self.headers["Content-Length"])))
        body = json.dumps({"size": size, "headers": self.headers.items()}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture(scope="module")
def proxy(tmp_path_factory):
    if NGINX is None or shutil.which("openssl") is None:
        pytest.skip("nginx 와 openssl 이 필요하다")
    work = tmp_path_factory.mktemp("nginx")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", work / "key.pem", "-out", work / "cert.pem"], check=True, capture_output=True)
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    http_port, https_port = _free_port(), _free_port()
    site = CONFIG.read_text(encoding="utf-8")
    for old, new in (("listen 80;", f"listen 127.0.0.1:{http_port};"), ("listen 443 ssl;", f"listen 127.0.0.1:{https_port} ssl;"),
                     ("/etc/nginx/tls/fullchain.pem", str(work / "cert.pem")), ("/etc/nginx/tls/privkey.pem", str(work / "key.pem")),
                     ("http://127.0.0.1:8000", f"http://127.0.0.1:{upstream.server_port}")):
        assert site.count(old) == 1, old
        site = site.replace(old, new)
    for name in ("body", "proxy", "fastcgi", "uwsgi", "scgi"):
        (work / name).mkdir()
    temp_paths = "".join(f"{'client_body' if name == 'body' else name}_temp_path {work / name};\n" for name in ("body", "proxy", "fastcgi", "uwsgi", "scgi"))
    (work / "nginx.conf").write_text(f"{'user root; ' if os.geteuid() == 0 else ''}daemon off; pid {work}/pid; error_log {work}/error.log;\nevents {{}}\nhttp {{ access_log off;\n{temp_paths}{site}}}\n")
    process = subprocess.Popen([NGINX, "-p", work, "-c", work / "nginx.conf"], stderr=subprocess.PIPE)
    for _ in range(100):
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", https_port)) == 0:
                break
        assert process.poll() is None, process.stderr.read().decode()
        time.sleep(0.05)
    yield http_port, https_port, ssl.create_default_context(cafile=work / "cert.pem")
    process.terminate()
    process.wait(10)
    upstream.shutdown()
    upstream.server_close()


def _post(proxy, size: int, **headers) -> tuple[int, dict]:
    connection = http.client.HTTPSConnection("localhost", proxy[1], context=proxy[2], timeout=30)
    try:
        connection.request("POST", "/v1/ingest", body=b"x" * size, headers=headers)
        response = connection.getresponse()
        return response.status, json.loads(response.read()) if response.status == 200 else {}
    finally:
        connection.close()


def test_snapshots_larger_than_the_nginx_default_get_through(proxy):
    status, seen = _post(proxy, 5 * MiB)
    assert status == 200 and seen["size"] == 5 * MiB


def test_client_address_cannot_be_forged(proxy):
    _, seen = _post(proxy, 1, **{"X-Forwarded-For": "203.0.113.7", "X-Forwarded-Proto": "http", "Host": "inventory.example.com"})
    headers = [(name.lower(), value) for name, value in seen["headers"]]
    assert [value for name, value in headers if name == "x-forwarded-for"] == ["127.0.0.1"]
    assert [value for name, value in headers if name == "x-forwarded-proto"] == ["https"]
    assert ("host", "inventory.example.com") in headers


def test_plain_http_is_sent_to_https(proxy):
    connection = http.client.HTTPConnection("127.0.0.1", proxy[0], timeout=10)
    connection.request("GET", "/v1/hosts?q=a", headers={"Host": "inventory.example.com"})
    response = connection.getresponse()
    assert (response.status, response.getheader("Location")) == (301, "https://inventory.example.com/v1/hosts?q=a")
    connection.close()
