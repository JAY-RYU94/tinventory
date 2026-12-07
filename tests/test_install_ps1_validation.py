"""첫 수집도 정기 수집과 같은 Windows 저권한 계정에서 시작하는지 검사한다."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "deploy" / "windows" / "install.ps1"


def test_first_collection_only_runs_via_the_limited_local_service_task():
    raw = INSTALLER.read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf"), "Windows PowerShell 5.1 needs a UTF-8 BOM for this Korean script"

    source = raw.decode("utf-8-sig")
    staging, scheduler = source.split("# --- 예약 작업 등록과 첫 수집 검증", 1)
    assert "S-1-5-19" in staging
    assert "Set-PrivateAcl -Path $Exe -Read @($AgentSid)" in staging
    assert "Set-PrivateAcl -Path $TokenPath -Read @($AgentSid)" in staging
    assert "Set-PrivateAcl -Path $SpoolDir -Modify @($AgentSid)" in staging
    assert "if ($NoTask) {" in staging and staging.endswith("    exit 0\n}\n\n")
    assert "Start-Process" not in source and "& $Exe" not in source
    assert "-Argument ('collect --config \"{0}\"' -f $ConfigPath)" in scheduler
    assert "-UserId 'LOCALSERVICE' -LogonType ServiceAccount -RunLevel Limited" in scheduler
    assert "Register-ScheduledTask -TaskName $TaskName -Action $action" in scheduler
    assert "-Principal $taskPrincipal" in scheduler
    assert scheduler.index("Register-ScheduledTask") < scheduler.index("Start-ScheduledTask -TaskName $TaskName")
