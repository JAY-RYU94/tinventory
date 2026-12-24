"""install.ps1 의 글자만 보고 알 수 있는 것: Windows PowerShell 5.1 이 읽을 수 있는지, 수집을 관리자 권한으로 시작하지 않는지.

동작은 tests/test_install_ps1.py 가 PowerShell 7 로 확인하는데, 7 에만 있는 문법과 API 는 거기서 걸리지 않는다.
"""
import re
from pathlib import Path

import pytest

RAW = (Path(__file__).resolve().parents[1] / "deploy" / "windows" / "install.ps1").read_bytes()
SOURCE = RAW.decode("utf-8-sig")
# 주석과 문자열은 문법이 아니다
CODE = re.sub(r"<#.*?#>|'(?:[^']|'')*'|\"(?:[^\"`]|`.|\"\")*\"|#[^\n]*", lambda m: "#" if m[0][0] in "<#" else "''", SOURCE, flags=re.S)


def test_the_byte_order_mark_is_kept():
    """BOM 이 없으면 5.1 은 한국어를 ANSI 로 읽어 문자열이 깨지고 구문 오류가 난다."""
    assert RAW.startswith(b"\xef\xbb\xbf") and not RAW.startswith(b"\xef\xbb\xbf" * 2)


@pytest.mark.parametrize("newer", [
    r"\?\?|\?\.|\?\[|\s\?\s", r"&&|\|\|", r"\bclean\s*\{", r"\$(IsWindows|IsLinux|IsMacOS|PSStyle)\b",
    r"-(AsHashtable|AsByteStream|AsArray|Parallel|NoProxy|SkipCertificateCheck|SslProtocol|AdditionalChildPath|StatusCodeVariable)\b",
    r"\b(Test-Json|Get-Error|Join-String|Remove-Service)\b", r"\bJoin-Path([ \t]+[^\s();|{}]+){3}",
    r"::(HashData|ToHexString|ReadAllBytesAsync|ProcessPath)\b", r"\[IO\.File\]::Move\([^()]*,[^()]*,",
])
def test_nothing_newer_than_windows_powershell_5_1_is_used(newer):
    assert not re.search(newer, CODE, re.I)


def test_collection_is_never_started_with_administrator_rights():
    assert "-UserId 'LOCALSERVICE' -LogonType ServiceAccount -RunLevel Limited" in SOURCE
    assert not re.search(r"Start-Process|Invoke-Expression|&\s*\$", CODE)
    assert re.findall(r"ProcessStartInfo .*?'(\w+)", SOURCE) == ["enroll"]                # 관리자가 실행하는 명령은 등록뿐이다
