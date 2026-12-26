"""화면이 보여 주는 Windows 설치 명령(GET /v1/enrollment)을 받은 그대로, HTTPS 서버를 상대로 PowerShell 컨테이너에서 실행한다."""
import json
import re
import shutil
import socket
import subprocess
import threading
import time

import pytest
from fastapi.testclient import TestClient

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.sql import SqlInventoryRepository
from tests.test_install_ps1 import IMAGE, SCRIPTS
from tests.test_install_ps1 import pytestmark as needs_pwsh_image

uvicorn = pytest.importorskip("uvicorn", reason="uvicorn 이 설치되어 있지 않다")
HOST = "host.docker.internal"
TOKEN = "read-token-000001"


@pytest.fixture
def agents(tmp_path):
    """받은 인자를 출력하고 6 으로 끝나는 설치 스크립트. 인자 선언은 진짜 스크립트의 것이라 명령의 인자 이름이 틀리면 실패한다."""
    folder = tmp_path / "agents"
    folder.mkdir()
    params = re.search(r"^\[CmdletBinding\(\)\]\nparam\(\n.*?^\)\n", (SCRIPTS / "install.ps1").read_text(encoding="utf-8-sig"), re.S | re.M)[0]
    (folder / "install.ps1").write_text(f"{params}'INSTALLER' + (ConvertTo-Json $PSBoundParameters -Compress)\nexit 6\n", encoding="utf-8-sig")
    (folder / "swinventory-agent-win-x64.exe").write_bytes(b"MZ")
    return folder


def make_app(agents, url):
    settings = ApiSettings(ingest_tokens=(), read_tokens=(TOKEN,), admin_tokens=(), public_url=url)
    return create_app(SqlInventoryRepository.from_url("sqlite://"), settings, env={}, agent_dir=agents)


def command(app, **params) -> str:
    return TestClient(app).get("/v1/enrollment", params=params, headers={"Authorization": f"Bearer {TOKEN}"}).json()["commands"]["windows"]


@pytest.fixture
def site(tmp_path, agents):
    """(주소, 앱). 인증서는 컨테이너가 SSL_CERT_FILE 로 믿는다."""
    if shutil.which("openssl") is None:
        pytest.skip("openssl 이 필요하다")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}",
                    "-keyout", tmp_path / "key.pem", "-out", tmp_path / "cert.pem"], check=True, capture_output=True)
    with socket.socket() as sock:
        sock.bind(("0.0.0.0", 0))
        port = sock.getsockname()[1]
    url = f"https://{HOST}:{port}"
    app = make_app(agents, url)
    server = uvicorn.Server(uvicorn.Config(app, host="0.0.0.0", port=port, log_config=None, log_level="warning", ssl_certfile=tmp_path / "cert.pem", ssl_keyfile=tmp_path / "key.pem"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        assert thread.is_alive()
        time.sleep(0.02)
    yield url, app
    server.should_exit = True
    thread.join(10)


def paste(text: str, tmp_path) -> str:
    """PowerShell 창에 붙여 넣은 것처럼 실행한 출력. System32 의 powershell.exe 자리에는 pwsh 를 부르는 스크립트를 둔다."""
    shell = tmp_path / "win" / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    shell.parent.mkdir(parents=True)
    shell.write_text('#!/bin/sh\nexec pwsh "$@"\n')
    shell.chmod(0o755)
    after = '; "EXIT=$LASTEXITCODE"; Get-ChildItem /tmp/swinv-* | ForEach-Object { "LEFT=$_" }'
    r = subprocess.run(["docker", "run", "--rm", "--add-host", f"{HOST}:host-gateway", "-v", f"{tmp_path}:/in:ro", "-e", "SSL_CERT_FILE=/in/cert.pem",
                        "-e", "SystemRoot=/in/win", "-e", "ProgramFiles=/tmp", IMAGE, "pwsh", "-NoProfile", "-Command", text + after],
                       capture_output=True, text=True, timeout=180)
    return r.stdout + r.stderr


@needs_pwsh_image
@pytest.mark.parametrize("ca", [False, True])
def test_the_command_runs_as_given(site, tmp_path, ca):
    url, app = site
    text = command(app, ca=ca)
    out = paste(text, tmp_path)
    assert "INSTALLER" in out, out
    given = json.loads(out.split("INSTALLER", 1)[1].splitlines()[0])
    assert given.pop("Sha256") in text
    assert given == {"ServerUrl": url, "AgentUrl": f"{url}/download/swinventory-agent-win-x64.exe", "TokenFile": r"C:\path\to\ingest-token",
                     **({"CaFile": r"C:\path\to\ca.pem"} if ca else {})}
    assert "EXIT=6" in out and "LEFT=" not in out          # 설치 스크립트의 종료 코드가 남고, 내려받은 파일은 지운다


@needs_pwsh_image
def test_a_changed_installer_is_not_run(site, agents, tmp_path):
    text = command(site[1])
    (agents / "install.ps1").write_text("'INSTALLER'\n")
    out = paste(text, tmp_path)
    assert "SHA-256 불일치" in out and "INSTALLER" not in out and "LEFT=" not in out


def test_the_command_does_not_rely_on_the_path_or_old_tls_defaults(agents):
    text = command(make_app(agents, "https://inv.example.com"))
    assert r'; & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile ' in text and text.count("powershell") == 1
    assert text.index("Tls12") < text.index("Invoke-WebRequest")
