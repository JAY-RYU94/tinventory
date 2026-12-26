"""서버 등록: 서버가 에이전트·설치 스크립트를 배포하고 sha256 이 고정된 설치 명령을 만들어 준다."""
import hashlib
import os
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from swinventory.server.app import ApiSettings, create_app
from tests.server.conftest import make_snapshot

ING, RD, AD = ({"Authorization": f"Bearer {t}"} for t in ("ing-secret", "rd", "adm"))
PYZ, EXE = b"PYZ-BYTES-\x00\x01", b"MZ-EXE-BYTES"


@pytest.fixture
def agents(tmp_path):
    d = tmp_path / "agents"
    d.mkdir()
    (d / "swinventory-agent.pyz").write_bytes(PYZ)
    (d / "swinventory-agent-win-x64.exe").write_bytes(EXE)
    (d / "install.sh").write_text("#!/bin/sh\necho linux installer\n")
    (d / "install.ps1").write_text("Write-Host 'windows installer'\n")
    return d


def make(repo, clock, agents_dir, *, ingest=("ing-secret",), public_url=None):
    s = ApiSettings(ingest_tokens=ingest, read_tokens=("rd",), admin_tokens=("adm",), public_url=public_url)
    return TestClient(create_app(repo, s, clock=clock, env={}, agent_dir=agents_dir))


@pytest.fixture
def client(repo, clock, agents):
    return make(repo, clock, agents, public_url="https://inv.example.com")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# --- 배포(무인증: 부트스트랩에 토큰이 필요하면 안 된다) ------------------------------

def test_agent_files_and_installers_are_downloadable_without_auth(client):
    assert client.get("/download/swinventory-agent.pyz").content == PYZ
    assert client.get("/download/swinventory-agent-win-x64.exe").content == EXE
    assert "linux installer" in client.get("/install/linux.sh").text
    assert "windows installer" in client.get("/install/windows.ps1").text
    sums = client.get("/download/SHA256SUMS").text.splitlines()
    assert f"{sha(PYZ)}  swinventory-agent.pyz" in sums and f"{sha(EXE)}  swinventory-agent-win-x64.exe" in sums
    assert f"{sha(client.get('/install/linux.sh').content)}  install.sh" in sums


def test_downloads_are_attachments_and_scripts_are_not_cached(client):
    r = client.get("/download/swinventory-agent.pyz")
    assert "attachment" in r.headers["content-disposition"] and r.headers["content-type"].startswith("application/octet-stream")
    s = client.get("/install/linux.sh")
    assert s.headers["content-type"].startswith("text/plain") and s.headers["cache-control"] == "no-store"
    assert s.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize("path", [
    "/download/../../etc/passwd", "/download/..%2f..%2fetc%2fpasswd", "/download/install.sh",          # 설치 스크립트는 /install 로만
    "/download/unknown.bin", "/install/linux.sh%2f..%2f..", "/install/install.sh", "/install/../x", "/download/", "/install/",
])
def test_only_allowlisted_names_are_served(client, path):
    r = client.get(path)
    # 정규화된 경로가 웹 루트로 접히면 정적 마운트의 UI 페이지가 나온다(안전: 설치 스크립트·외부 파일은 아니다)
    assert r.status_code in (404, 405) or ("<!doctype html>" in r.text.lower() and "installer" not in r.text)
    assert "linux installer" not in r.text and "windows installer" not in r.text and "root:" not in r.text


def test_missing_artifacts_are_404_and_not_listed_in_sums(repo, clock, tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    c = make(repo, clock, empty)
    assert c.get("/download/swinventory-agent.pyz").status_code == 404
    assert c.get("/install/linux.sh").status_code == 404
    assert c.get("/download/SHA256SUMS").text == ""
    c2 = make(repo, clock, None)                                   # 에이전트 디렉터리 미설정
    assert c2.get("/download/swinventory-agent.pyz").status_code == 404


# --- 설치 명령 ----------------------------------------------------------------

def enroll(client, headers=RD, **params):
    return client.get("/v1/enrollment", params=params, headers=headers)


def test_enrollment_requires_auth_and_describes_both_platforms(client):
    assert client.get("/v1/enrollment").status_code == 401
    assert client.get("/v1/enrollment", headers=ING).status_code == 403            # 수집 토큰으로는 못 본다
    r = enroll(client, base_url="https://inv.example.com")
    assert r.status_code == 200
    b = r.json()
    assert b["base_url"] == "https://inv.example.com" and b["token_included"] is False
    assert b["agents"]["linux"] == {"available": True, "file": "swinventory-agent.pyz", "size": len(PYZ), "sha256": sha(PYZ),
                                    "url": "https://inv.example.com/download/swinventory-agent.pyz",
                                    "installer_url": "https://inv.example.com/install/linux.sh",
                                    "installer_sha256": sha(client.get("/install/linux.sh").content)}
    assert b["agents"]["windows"]["sha256"] == sha(EXE) and b["agents"]["windows"]["installer_url"].endswith("/install/windows.ps1")


def test_linux_command_pins_the_hash_and_masks_the_token_by_default(client):
    cmd = enroll(client, base_url="https://inv.example.com").json()["commands"]["linux"]
    assert "ing-secret" not in cmd
    assert cmd.isascii() and "\n" not in cmd                                       # 어떤 터미널 인코딩에서 붙여 넣어도 같다
    parts = shlex.split(cmd)
    assert parts[:3] == ["python3", "-I", "-c"]
    assert parts[5:7] == ["https://inv.example.com/install/linux.sh", sha(client.get("/install/linux.sh").content)]
    assert parts[parts.index("--sha256") + 1] == sha(PYZ)
    assert "--token-file" in parts and "--token-stdin" not in parts
    assert parts[parts.index("--agent-url") + 1] == "https://inv.example.com/download/swinventory-agent.pyz"
    assert parts[parts.index("--server-url") + 1] == "https://inv.example.com"
    assert "--allow-insecure-http" not in parts


def test_windows_command_pins_the_hash_and_masks_the_token_by_default(client):
    cmd = enroll(client, base_url="https://inv.example.com").json()["commands"]["windows"]
    assert "ing-secret" not in cmd
    assert sha(EXE) in cmd and "-AgentUrl 'https://inv.example.com/download/swinventory-agent-win-x64.exe'" in cmd
    assert "-ServerUrl 'https://inv.example.com'" in cmd and "-AllowInsecureHttp" not in cmd
    assert "Get-FileHash" in cmd and sha(client.get("/install/windows.ps1").content) in cmd
    assert "env:TEMP" not in cmd, "관리자 권한이 없는 프로그램도 쓸 수 있는 폴더라, 확인한 뒤 실행하기 전에 바꿔치기할 수 있다"
    assert "-TokenFile" in cmd and "SWINV_TOKEN" not in cmd


def test_legacy_credential_is_admin_only_and_never_added_to_shell_commands(client):
    assert enroll(client, headers=RD, base_url="https://x.example.com", include_token="true").status_code == 403
    response = enroll(client, headers=AD, base_url="https://x.example.com", include_token="true")
    assert response.headers["cache-control"] == "no-store"
    data = response.json()
    assert data["token_included"] is False and data["ingest_token"] == "ing-secret"
    assert all("ing-secret" not in command for command in data["commands"].values())


def test_enrollment_without_legacy_credential_still_provides_token_file_commands(repo, clock, agents):
    client = make(repo, clock, agents, ingest=(), public_url="https://x.example.com")
    data = enroll(client, headers=AD, base_url="https://x.example.com", include_token="true").json()
    assert data["ingest_token"] is None and "--token-file" in data["commands"]["linux"]


def test_plain_http_enrollment_is_rejected(client):
    assert enroll(client, base_url="http://10.0.0.5:8000").status_code == 422


def test_private_ca_adds_ca_arguments(client):
    b = enroll(client, base_url="https://inv.example.com", ca="true").json()
    parts = shlex.split(b["commands"]["linux"])
    assert parts[-2:] == ["--ca-file", "/path/to/ca.pem"] and b["commands"]["linux"].count("/path/to/ca.pem") == 1      # 바꿀 곳은 하나다
    assert "-CaFile" in b["commands"]["windows"]
    plain = enroll(client, base_url="https://inv.example.com").json()
    assert "/path/to/ca.pem" not in plain["commands"]["linux"] and "-CaFile" not in plain["commands"]["windows"]


class Target:
    """설치할 서버. python3 와 sh, sudo 만 있다(curl·wget·sha256sum 이 없는 최소 설치)."""

    SUDO = "SUDO python3\n" * (os.getuid() != 0)  # root 가 아니면 먼저 권한을 얻는다

    def __init__(self, folder: Path, client: TestClient, url: str, cert: Path):
        self.client, self.url, self.cert = client, url, cert
        self.bin, self.tmp = folder / "bin", folder / "tmp"
        self.bin.mkdir()
        self.tmp.mkdir()
        (self.bin / "sh").symlink_to("/bin/sh")
        (self.bin / "python3").symlink_to(Path(sys.base_prefix) / "bin" / "python3")
        (self.bin / "sudo").write_text('#!/bin/sh\necho "SUDO ${1##*/}"\nexec "$@"\n')
        (self.bin / "sudo").chmod(0o755)

    def command(self, **params) -> str:
        return enroll(self.client, **params).json()["commands"]["linux"]

    def paste(self, command: str, **env) -> subprocess.CompletedProcess:
        return subprocess.run(["/bin/sh", "-c", command], capture_output=True, text=True, timeout=300,
                              env={"PATH": str(self.bin), "TMPDIR": str(self.tmp), **env})


@pytest.fixture
def target(repo, clock, agents, tmp_path):
    uvicorn = pytest.importorskip("uvicorn", reason="uvicorn 이 필요하다")
    if shutil.which("openssl") is None:
        pytest.skip("openssl 이 필요하다")
    (agents / "install.sh").write_text('#!/bin/sh\nprintf "%s\\n" INSTALLER "$@"\nexit 6\n')
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", tmp_path / "key.pem", "-out", tmp_path / "ca.pem"], check=True, capture_output=True)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        url = f"https://localhost:{sock.getsockname()[1]}"
    client = make(repo, clock, agents, public_url=url)
    server = uvicorn.Server(uvicorn.Config(client.app, host="127.0.0.1", port=int(url.rpartition(":")[2]), log_config=None, log_level="warning",
                                           ssl_certfile=tmp_path / "ca.pem", ssl_keyfile=tmp_path / "key.pem"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        assert thread.is_alive()
        time.sleep(0.02)
    yield Target(tmp_path, client, url, tmp_path / "ca.pem")
    server.should_exit = True
    thread.join(10)


@pytest.mark.parametrize("private_ca", [False, True])
def test_linux_command_runs_as_given_on_a_minimal_server(target, private_ca):
    if private_ca:
        r = target.paste(target.command(ca="true").replace("/path/to/ca.pem", str(target.cert)))
    else:
        r = target.paste(target.command(), SSL_CERT_FILE=str(target.cert))          # 이 CA 를 믿는 서버
    expected = ["--token-file", "/path/to/ingest-token", "--server-url", target.url,
                "--agent-url", f"{target.url}/download/swinventory-agent.pyz", "--sha256", sha(PYZ)] + ["--ca-file", str(target.cert)] * private_ca
    assert r.stdout == target.SUDO + "\n".join(["INSTALLER", *expected, ""]), r.stderr
    assert r.returncode == 6 and list(target.tmp.iterdir()) == []                   # 설치 스크립트의 종료 코드로 끝나고 사본을 남기지 않는다


def test_linux_command_does_not_run_a_changed_installer(target, agents):
    command = target.command()
    (agents / "install.sh").write_text("#!/bin/sh\necho INSTALLER\n")
    r = target.paste(command, SSL_CERT_FILE=str(target.cert))
    assert (r.returncode, r.stdout) == (1, target.SUDO) and "SHA-256" in r.stderr and list(target.tmp.iterdir()) == []


def test_linux_command_does_not_follow_a_redirect(target):
    """따라가면 HTTPS 로 연 주소가 다른 호스트나 HTTP 로 넘길 수 있다."""
    class Moved(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", target.url + self.path)      # 가면 해시까지 맞는 파일이 있다
            self.end_headers()

        def log_message(self, *args):
            pass

    server, tls = HTTPServer(("127.0.0.1", 0), Moved), ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(target.cert, target.cert.with_name("key.pem"))
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    command = target.command().replace(target.url, f"https://localhost:{server.server_port}")
    r = target.paste(command, SSL_CERT_FILE=str(target.cert))
    server.shutdown()
    server.server_close()
    assert (r.returncode, r.stdout) == (1, target.SUDO) and "302" in r.stderr and list(target.tmp.iterdir()) == []


def test_linux_command_downloads_nothing_until_it_is_root(target):
    """권한을 얻기 전에 받아 둔 파일은 같은 사용자의 다른 프로그램이 바꿀 수 있다. sudo 가 비밀번호를 묻는 동안이 그때다."""
    command = target.command()
    before, as_root = shlex.split(command)[3:5]
    assert "sudo" in before and "urllib" not in before and "sudo" not in as_root
    if os.getuid() != 0:
        (target.bin / "sudo").write_text('#!/bin/sh\necho REFUSED; exit 1\n')
        r = target.paste(command)                                               # 이 CA 를 믿지 않으므로 내려받으려 했다면 그 오류가 보인다
        assert (r.returncode, r.stdout, r.stderr) == (1, "REFUSED\n", "") and list(target.tmp.iterdir()) == []


def test_linux_command_tells_an_ordinary_user_that_there_is_no_sudo(client):
    """sudo 를 넣지 않은 서버가 있다. Debian 은 설치할 때 root 의 비밀번호를 정하면 넣지 않는다."""
    before, as_root = shlex.split(enroll(client).json()["commands"]["linux"])[3:5]
    ordinary_user = "import os, sys; os.getuid = lambda: 1000; exec(sys.argv.pop(1))"      # 시험을 root 로 돌려도 일반 사용자처럼 실행한다
    r = subprocess.run([sys.executable, "-I", "-c", ordinary_user, before, as_root], capture_output=True, text=True, timeout=60, env={"PATH": "/nonexistent"})
    assert (r.returncode, r.stdout, r.stderr) == (1, "", "ERROR: sudo was not found. Log in as root and run this command again.\n")


@pytest.mark.parametrize("params,reason", [({}, "CERTIFICATE_VERIFY_FAILED"), ({"ca": "true"}, "'/path/to/ca.pem'")])
def test_linux_command_explains_why_it_could_not_download(target, params, reason):
    r = target.paste(target.command(**params))
    assert (r.returncode, r.stdout) == (1, target.SUDO) and reason in r.stderr and "Traceback" not in r.stderr


@pytest.mark.parametrize("bad", [
    "javascript:alert(1)", "ftp://x.example.com", "https://x.example.com; rm -rf /", "https://x.example.com/$(id)",
    "https://x.example.com/`id`", "https://user:pw@x.example.com", "https://x.example.com?a=b", "https://x.example.com/a b",
    "https://x.example.com/'x", "https://x.example.com\nrm", "   ", "https://", "https://x.example.com/#frag",
])
def test_base_url_is_validated_to_prevent_command_injection(client, bad):
    assert enroll(client, base_url=bad).status_code == 422


def test_base_url_defaults_to_the_request_origin_and_public_url_overrides_it(repo, clock, agents):
    c = make(repo, clock, agents)
    assert enroll(c).status_code == 422  # HTTP request origin is no longer safe for token-bearing agents.
    c2 = make(repo, clock, agents, public_url="https://inventory.corp.example")
    assert enroll(c2).json()["base_url"] == "https://inventory.corp.example"
    assert enroll(c2, base_url="https://other.example.com").json()["base_url"] == "https://other.example.com"   # 명시하면 그대로


def test_missing_artifact_gives_no_command_and_a_reason(repo, clock, tmp_path):
    d = tmp_path / "a"
    d.mkdir()
    (d / "swinventory-agent.pyz").write_bytes(PYZ)
    (d / "install.sh").write_text("#!/bin/sh\n")
    b = enroll(make(repo, clock, d), base_url="https://x.example.com").json()
    assert b["agents"]["linux"]["available"] is True and b["commands"]["linux"]
    assert b["agents"]["windows"]["available"] is False and b["commands"]["windows"] is None
    assert any("Windows" in n for n in b["notes"])


def test_hash_follows_the_file_when_it_is_replaced(client, agents):
    first = enroll(client, base_url="https://x.example.com").json()["agents"]["linux"]["sha256"]
    (agents / "swinventory-agent.pyz").write_bytes(PYZ + b"-new")
    second = enroll(client, base_url="https://x.example.com").json()["agents"]["linux"]["sha256"]
    assert first == sha(PYZ) and second == sha(PYZ + b"-new")


def test_registered_hosts_appear_after_running_the_command(client):
    """등록 확인: 명령을 실행하면 에이전트가 첫 스냅샷을 올리고 호스트 목록에 나타난다."""
    assert client.get("/v1/hosts", headers=RD).json() == []
    assert client.post("/v1/ingest", json=make_snapshot(host_id="new1", hostname="new-host").to_dict(), headers=ING).status_code == 200
    hosts = client.get("/v1/hosts", headers=RD).json()
    assert [h["hostname"] for h in hosts] == ["new-host"] and hosts[0]["first_seen"]
