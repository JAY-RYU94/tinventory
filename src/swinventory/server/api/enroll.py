"""서버 등록: 에이전트·설치 스크립트 배포(무인증)와 sha256 이 고정된 설치 명령 생성(인증).

명령은 서버가 만든다 — 화면과 테스트가 같은 문자열을 쓰고, base_url 을 엄격히 검증하며 인용 규칙을 한 곳에서 지킨다.
"""
from __future__ import annotations

import re
import shlex
from typing import Callable

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, PlainTextResponse

from swinventory.server.agents import DOWNLOADS, INSTALLERS, AgentCatalog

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


def linux_command(info: dict, base_url: str, ca: bool, insecure: bool) -> str:
    q = shlex.quote
    curl_ca = f"--cacert {q('/path/to/ca.pem')} " if ca else ""
    flags = f"--token-file /path/to/ingest-token --server-url {q(base_url)} --agent-url {q(info['url'])} --sha256 {info['sha256']}"
    flags += f" --ca-file {q('/path/to/ca.pem')}" if ca else ""
    flags += " --allow-insecure-http" if insecure else ""
    protocols = "=http,https" if insecure else "=https"
    # SHA256 확인 뒤 sudo 로 파일을 다시 열면, 호출 사용자가 mktemp 파일을 바꿀 수 있다.
    # root 소유 임시 파일에 root 권한으로 내려받고 검증한 뒤 실행한다.
    return (f'''(f=$(sudo mktemp) && trap 'sudo rm -f "$f"' EXIT && '''
            f'sudo curl -fsS --proto {protocols} --proto-redir {protocols} {curl_ca}{q(info["installer_url"])} -o "$f" && '
            f'''printf '%s  %s\\n' {info['installer_sha256']} "$f" | sudo sha256sum -c - && sudo sh "$f" {flags} )''')


def windows_command(info: dict, base_url: str, ca: bool, insecure: bool) -> str:
    args = f"-ServerUrl {ps_quote(base_url)} -AgentUrl {ps_quote(info['url'])} -Sha256 {ps_quote(info['sha256'])}"
    args += " -TokenFile 'C:\\path\\to\\ingest-token'"
    args += f" -CaFile {ps_quote(r'C:\path\to\ca.pem')}" if ca else ""
    args += " -AllowInsecureHttp" if insecure else ""
    # 설치 스크립트를 사용자 쓰기 가능 TEMP 에 저장한 뒤 실행하면, 해시 확인과 실행 사이에
    # 같은 사용자의 비상승 프로세스가 파일을 바꾸는 경합이 생긴다. 제한된 메모리 스트림에서
    # 리다이렉트 없이 검증·실행해 파일 경로 경합과 ExecutionPolicy 우회를 없앤다.
    return ("& { $ErrorActionPreference = 'Stop'; "
            "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; "
            f"$w = [Net.HttpWebRequest]::Create({ps_quote(info['installer_url'])}); "
            "$w.AllowAutoRedirect = $false; $w.Timeout = 30000; $w.ReadWriteTimeout = 30000; "
            "$r = $w.GetResponse(); if ([int]$r.StatusCode -lt 200 -or [int]$r.StatusCode -ge 300) "
            "{ $r.Close(); throw '설치 스크립트 다운로드가 HTTP 오류를 반환했다' }; "
            "if ($r.ContentLength -gt 2097152) { $r.Close(); throw '설치 스크립트 크기 제한 초과' }; "
            "$m = New-Object IO.MemoryStream; $i = $r.GetResponseStream(); $c = New-Object byte[] 8192; "
            "while (($n = $i.Read($c, 0, $c.Length)) -gt 0) { "
            "if ($m.Length + $n -gt 2097152) { $r.Close(); throw '설치 스크립트 크기 제한 초과' }; "
            "$m.Write($c, 0, $n) }; $r.Close(); $b = $m.ToArray(); $s = [IO.MemoryStream]::new($b); "
            f"if ((Get-FileHash -InputStream $s -Algorithm SHA256).Hash -ne '{info['installer_sha256']}') "
            "{ throw '설치 스크립트 SHA-256 불일치' }; "
            "$s.Dispose(); $o = 0; "
            "if ($b.Length -ge 3 -and $b[0] -eq 239 -and $b[1] -eq 187 -and $b[2] -eq 191) { $o = 3 }; "
            "$source = [Text.Encoding]::UTF8.GetString($b, $o, $b.Length - $o); "
            f"& ([scriptblock]::Create($source)) {args}"
            " }")


def build_router(catalog: AgentCatalog, ingest_tokens: tuple[str, ...], public_url: str | None,
                 require_read: Callable[..., None], require_admin: Callable[..., None]) -> APIRouter:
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

    @router.get("/v1/enrollment", dependencies=[Depends(require_read)])
    def enrollment(request: Request, base_url: str | None = Query(None, max_length=200), ca: bool = False,
                   include_token: bool = False) -> dict:
        """대상 서버에서 실행할 설치 명령. 관리자는 이전 방식의 공용 토큰을 별도 필드로 조회할 수 있다."""
        if include_token:
            require_admin(request.headers.get("authorization"))
        base = validate_base_url(base_url or public_url or str(request.base_url))
        insecure = False
        token = ingest_tokens[0] if include_token and ingest_tokens else None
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
                commands[platform] = build(agents[platform], base, ca, insecure)
            else:
                commands[platform] = None
                label = "Linux" if platform == "linux" else "Windows"
                notes.append(f"{label} 에이전트가 이 서버에 포함되어 있지 않습니다(SWINV_AGENT_DIR 의 {DOWNLOADS[platform]}·{INSTALLERS[INSTALLER_OF_NAME[platform]]} 확인).")
        return {"base_url": base, "insecure": insecure, "token_included": False,
                "ingest_token": token, "agents": agents, "commands": commands, "notes": notes}

    return router


INSTALLER_OF_NAME = {"linux": "linux.sh", "windows": "windows.ps1"}
