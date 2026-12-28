"""서버 등록: 에이전트·설치 스크립트 배포(무인증)와 sha256 이 고정된 설치 명령 생성(인증).

명령은 서버가 만든다 — 화면과 테스트가 같은 문자열을 쓰고, base_url 을 엄격히 검증하며 인용 규칙을 한 곳에서 지킨다.
"""
from __future__ import annotations

import re
import shlex
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field, field_validator

from swinventory.server.agents import DOWNLOADS, INSTALLERS, AgentCatalog
from swinventory.server.api.models import HostId, strip_controls
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access, ApiSettings, Caller, Collector
from swinventory.server.enrollment import AlreadyEnrolled, HostEnrollment, InvalidEnrollmentToken, OtherHostToken
from swinventory.server.timeutil import normalize_ts

# 에이전트는 Bearer 토큰을 이 주소로 보내므로 등록·설치 경로는 HTTPS만 허용한다.
_BASE_URL = re.compile(r"^https://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:\d{1,5})?(/[A-Za-z0-9._~-]+)*$")


def validate_base_url(url: str) -> str:
    url = url.strip().rstrip("/")
    if not _BASE_URL.match(url):
        raise HTTPException(422, "base_url 은 https://호스트[:포트][/경로] 형식이어야 한다(공백·인증정보·쿼리·특수문자 불가). "
                                 "TLS 프록시 뒤라면 HTTPS 주소를 SWINV_PUBLIC_URL 로 설정한다")
    return url


def ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"   # PowerShell 작은따옴표 문자열: ' 는 '' 로


# 설치 스크립트를 내려받아 해시가 맞을 때만 root 로 실행하고 그 종료 코드로 끝난다. curl 이나 sha256sum 이 없는 서버도 있어 에이전트에 필요한 python3 만 쓴다.
# 한 줄이고 ASCII 뿐인 것은 터미널의 문자 인코딩이 달라도 붙여 넣은 그대로 실행되게 하려는 것이다.
# 받고 확인하는 일부터 root 로 한다. 사용자의 파일에 받아 확인한 뒤 sudo 로 실행하면, sudo 가 비밀번호를 묻는 동안 같은 사용자의 다른 프로그램이
# 그 파일을 바꿔 root 로 실행시킬 수 있다. 앞의 코드는 뒤의 코드를 root 로 실행하기만 한다.
# Redirect 를 따라가면 HTTPS 원본이 다른 호스트나 HTTP 로 넘길 수 있다. 고정 SHA-256 확인 전에 리다이렉트하지 않는다.
_AS_ROOT = "; ".join((
    "import os, shutil, sys",
    'sudo = ["sudo"] * (os.getuid() != 0)',
    'sudo and not shutil.which("sudo") and sys.exit("ERROR: sudo was not found. Log in as root and run this command again.")',
    'run = sudo + [sys.executable, "-I", "-c"] + sys.argv[1:]',
    "os.execvp(run[0], run)",
))
_LINUX_BOOTSTRAP = "; ".join((
    "import hashlib, ssl, subprocess, sys, tempfile, urllib.request",
    "url, sha256, *args = sys.argv[1:]",
    'sys.excepthook = lambda kind, error, trace: print("ERROR:", url, error, file=sys.stderr)',
    'ca = args[args.index("--ca-file") + 1] if "--ca-file" in args else None',
    "ca and open(ca).close()",
    "urllib.request.HTTPRedirectHandler.redirect_request = lambda *_: None",
    "script = urllib.request.urlopen(url, context=ssl.create_default_context(cafile=ca), timeout=60).read()",
    'hashlib.sha256(script).hexdigest() == sha256 or sys.exit("ERROR: " + url + " does not match the SHA-256 in this command. Nothing was run. Generate a new command.")',
    "file = tempfile.NamedTemporaryFile()",
    "file.write(script)",
    "file.flush()",
    'sys.exit(subprocess.call(["sh", file.name] + args))',
))


def linux_command(info: dict, base_url: str, ca: bool) -> str:
    args = ["--token-file", "/path/to/ingest-token", "--server-url", base_url, "--agent-url", info["url"], "--sha256", info["sha256"]]
    args += ["--ca-file", "/path/to/ca.pem"] if ca else []
    return shlex.join(["python3", "-I", "-c", _AS_ROOT, _LINUX_BOOTSTRAP, info["installer_url"], info["installer_sha256"], *args])


def windows_command(info: dict, base_url: str, ca: bool) -> str:
    args = f"-ServerUrl {ps_quote(base_url)} -AgentUrl {ps_quote(info['url'])} -Sha256 {ps_quote(info['sha256'])}"
    args += " -TokenFile 'C:\\path\\to\\ingest-token'"
    args += f" -CaFile {ps_quote(r'C:\path\to\ca.pem')}" if ca else ""
    return ("& { $ErrorActionPreference = 'Stop'; "
            # Windows Server 2016 까지는 기본값에 TLS 1.2 가 없다. 0 은 운영체제 설정을 따른다는 뜻이라 그대로 둔다
            "$p = [Net.ServicePointManager]::SecurityProtocol; if ([int]$p) { [Net.ServicePointManager]::SecurityProtocol = $p -bor [Net.SecurityProtocolType]::Tls12 }; "
            # 관리자만 쓸 수 있는 폴더에 받는다. TEMP 는 같은 사용자의 권한 없는 프로그램도 쓸 수 있어, 확인한 뒤 실행하기 전에 바꿔치기할 수 있다
            "$f = Join-Path $env:ProgramFiles ('swinv-' + [Guid]::NewGuid().ToString('N') + '.ps1'); "
            "try { [IO.File]::Create($f).Close() } catch { throw '관리자 권한 PowerShell 에서 실행하세요. 설치에만 관리자 권한이 필요합니다.' }; try { "
            f"Invoke-WebRequest -UseBasicParsing -MaximumRedirection 0 {ps_quote(info['installer_url'])} -OutFile $f; "
            f"if ((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash -ne '{info['installer_sha256']}') "
            "{ throw '설치 스크립트 SHA-256 불일치' }; "
            fr'& "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $f {args}'
            " } finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue } }")


class EnrollRequest(BaseModel):
    host_id: HostId
    hostname: str = Field(min_length=1, max_length=255)

    _clean = field_validator("hostname", mode="before")(strip_controls)


def build_router(catalog: AgentCatalog, hosts: HostEnrollment, settings: ApiSettings, access: Access) -> APIRouter:
    router = APIRouter()

    @router.get("/install/{name}", include_in_schema=False)
    def installer(name: str) -> FileResponse:
        path = catalog.installer(name)
        if path is None:
            raise HTTPException(404, "not found")
        return FileResponse(path, media_type="text/plain; charset=utf-8", headers={"Cache-Control": "no-store"})

    @router.get("/download/{name}", include_in_schema=False)
    def download(name: str):  # noqa: ANN201
        if name == "SHA256SUMS":
            return PlainTextResponse(catalog.sums(), headers={"Cache-Control": "no-store"})
        path = catalog.download(name) if name in DOWNLOADS.values() else None
        if path is None:
            raise HTTPException(404, "not found")
        return FileResponse(path, media_type="application/octet-stream", filename=path.name, headers={"Cache-Control": "no-cache"})

    @router.get("/v1/enrollment")
    def enrollment(request: Request, base_url: str | None = Query(None, max_length=200), ca: bool = False,
                   include_token: bool = False, caller: Caller = Depends(access.read), record: Recorder = Depends(access.audited)) -> dict:
        """대상 서버에서 실행할 설치 명령. 관리자는 설치할 때 쓰는 등록 토큰을 별도 필드로 조회할 수 있다."""
        if include_token and "admin" not in caller.roles:
            raise HTTPException(403, "insufficient role")
        base = validate_base_url(base_url or settings.public_url or str(request.base_url))
        token = settings.ingest_tokens[0] if include_token and settings.ingest_tokens else None
        if token:  # 바꾸는 것은 없지만 비밀값이 나가므로 남긴다
            record("enrollment.token_view", "token", "SWINV_INGEST_TOKENS")
        agents = {p: catalog.info(p, base) for p in ("linux", "windows")}
        notes = []
        if re.match(r"^https?://(localhost|127\.|\[?::1)", base):
            notes.append("이 주소는 다른 서버에서 접근할 수 없습니다. 대상 서버가 접근할 수 있는 주소로 바꾸세요.")
        if ca:
            notes.append("사설 CA 를 쓰는 경우 대상 서버에 CA 파일을 먼저 배포하고 명령의 /path/to/ca.pem(Windows 는 C:\\path\\to\\ca.pem)을 실제 경로로 바꾸세요. "
                         "Windows 에서 설치 스크립트 다운로드 자체는 Windows 인증서 저장소를 쓰므로 CA 를 신뢰 저장소에 등록해야 합니다.")
        commands: dict[str, str | None] = {}
        for platform, build in (("linux", linux_command), ("windows", windows_command)):
            if agents[platform]["available"]:
                commands[platform] = build(agents[platform], base, ca)
            else:
                commands[platform] = None
                label = "Linux" if platform == "linux" else "Windows"
                notes.append(f"{label} 에이전트가 이 서버에 포함되어 있지 않습니다(SWINV_AGENT_DIR 의 {DOWNLOADS[platform]}·{INSTALLERS[INSTALLER_OF_NAME[platform]]} 확인).")
        return {"base_url": base, "token_included": False,
                "ingest_token": token, "agents": agents, "commands": commands, "notes": notes}

    @router.get("/v1/enrollment/hosts", dependencies=[Depends(access.read)])
    def newcomers(after: int | None = Query(None, ge=0, le=2**31 - 1)) -> dict:
        """등록 화면이 주기적으로 부른다. after 를 빼면 지금 커서를, 주면 그 뒤에 처음 수집된 서버를 최근 것부터 돌려준다."""
        return hosts.newcomers(after)

    @router.post("/v1/enroll", status_code=201, responses={200: {"description": "이미 이 호스트용 토큰이다"}, 409: {"description": "쓰고 있는 토큰이 있다"}})
    def enroll(body: EnrollRequest, response: Response, collector: Collector = Depends(access.enrollment),
               record: Recorder = Depends(access.audited)) -> dict:
        """등록 토큰을 이 호스트에만 쓸 수 있는 수집 토큰으로 바꾼다. 토큰 원문은 이 응답에만 있다."""
        try:
            token = hosts.exchange(collector, body.host_id, body.hostname, record)
        except InvalidEnrollmentToken:
            raise HTTPException(401, "invalid token", headers={"WWW-Authenticate": "Bearer"}) from None
        except OtherHostToken:
            raise HTTPException(403, "다른 서버에 발급한 수집 토큰입니다. 등록 토큰이나 이 서버의 토큰을 사용하세요.") from None
        except AlreadyEnrolled:
            raise HTTPException(409, "이미 등록된 서버입니다. 관리자가 API 토큰 화면에서 이 서버의 수집 토큰을 회수한 뒤 다시 실행하세요.") from None
        if token is None:
            response.status_code = 200
            return {"host_id": body.host_id, "created": False}
        return {"token": token, "host_id": body.host_id, "created": True}

    @router.get("/v1/ingest/identity")
    def identity(collector: Collector = Depends(access.enrollment)) -> dict:
        """이 토큰으로 무엇을 할 수 있는지. 에이전트의 doctor 와 설치 스크립트가 쓴다."""
        expires_at = collector.expires_at
        return {"host_id": collector.host_id, "enrollment": collector.host_id is None, "scoped_required": settings.require_scoped_ingest,
                "expires_at": None if expires_at is None else normalize_ts(datetime.fromtimestamp(expires_at, timezone.utc))}

    return router


INSTALLER_OF_NAME = {"linux": "linux.sh", "windows": "windows.ps1"}
