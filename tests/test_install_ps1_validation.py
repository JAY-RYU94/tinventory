"""PowerShell 스크립트의 글자만 보고 알 수 있는 것: Windows PowerShell 5.1 이 읽을 수 있는지, 수집을 관리자 권한으로 시작하지 않는지.

동작은 tests/test_install_ps1.py 가 PowerShell 7 로 확인하는데, 7 에만 있는 문법과 API 는 거기서 걸리지 않는다.
"""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
INSTALLER, WINDOWS_E2E = ROOT / "deploy" / "windows" / "install.ps1", ROOT / "scripts" / "e2e_windows_install.ps1"
both_scripts = pytest.mark.parametrize("script", [INSTALLER, WINDOWS_E2E], ids=lambda path: path.name)


def source(script: Path) -> str:
    return script.read_text(encoding="utf-8-sig")


def code(script: Path) -> str:
    """주석과 문자열은 문법이 아니라서 뺀다."""
    return re.sub(r"<#.*?#>|'(?:[^']|'')*'|\"(?:[^\"`]|`.|\"\")*\"|#[^\n]*", lambda m: "#" if m[0][0] in "<#" else "''", source(script), flags=re.S)


@both_scripts
def test_the_byte_order_mark_is_kept(script):
    """BOM 이 없으면 5.1 은 한국어를 ANSI 로 읽어 문자열이 깨지고 구문 오류가 난다."""
    raw = script.read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf") and not raw.startswith(b"\xef\xbb\xbf" * 2)


@both_scripts
@pytest.mark.parametrize("newer", [
    r"\?\?|\?\.|\?\[|\s\?\s", r"&&|\|\|", r"\bclean\s*\{", r"\$(IsWindows|IsLinux|IsMacOS|PSStyle)\b",
    r"-(AsHashtable|AsByteStream|AsArray|Parallel|NoProxy|SkipCertificateCheck|SslProtocol|AdditionalChildPath|StatusCodeVariable)\b",
    r"\b(Test-Json|Get-Error|Join-String|Remove-Service)\b", r"\bJoin-Path([ \t]+[^\s();|{}]+){3}",
    r"::(HashData|ToHexString|ReadAllBytesAsync|ProcessPath)\b", r"\[IO\.File\]::Move\([^()]*,[^()]*,",
])
def test_nothing_newer_than_windows_powershell_5_1_is_used(script, newer):
    assert not re.search(newer, code(script), re.I)


def test_collection_is_never_started_with_administrator_rights():
    assert "-UserId 'LOCALSERVICE' -LogonType ServiceAccount -RunLevel Limited" in source(INSTALLER)
    assert not re.search(r"Start-Process|Invoke-Expression|&\s*\$", code(INSTALLER))
    assert re.findall(r"ProcessStartInfo .*?'(\w+)", source(INSTALLER)) == ["enroll"]     # 관리자가 실행하는 명령은 등록뿐이다
