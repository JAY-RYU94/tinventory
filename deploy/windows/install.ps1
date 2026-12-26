#Requires -Version 5.1
<#
.SYNOPSIS
  swinventory Windows 에이전트 설치(관리자 PowerShell). 에이전트 자체는 저권한 계정(LOCAL SERVICE)의 예약 작업으로 실행된다.

.EXAMPLE
  .\install.ps1 -ServerUrl https://inventory.example.com -TokenFile .\ingest-token -CaFile .\ca.pem -ExePath .\swinventory-agent.exe
  .\install.ps1 -Uninstall            # 제거(설정·스풀은 남김)   .\install.ps1 -Uninstall -Purge   # 설정·스풀까지 삭제
  # -NoTask 를 지정하면 실행 파일·설정·ACL만 준비한다.

.EXAMPLE
  # 서버에서 내려받아 설치(화면의 "서버 등록"이 이 명령을 만들어 준다). 토큰은 환경변수 SWINV_TOKEN 으로 전달한다.
  $env:SWINV_TOKEN='...'; .\install.ps1 -ServerUrl https://inventory.example.com -AgentUrl https://inventory.example.com/download/swinventory-agent-win-x64.exe -Sha256 <해시>
  .\install.ps1 -DownloadOnly -AgentUrl <URL> -Sha256 <해시> [-OutFile .\swinventory-agent.exe]   # 다운로드·해시 검증만(관리자 불필요)

.DESCRIPTION
  하는 일: 파일 배치(Program Files) → 데이터 폴더(ProgramData)와 ACL(토큰·설정은 SYSTEM/Administrators 쓰기, 에이전트 계정은 읽기만,
  스풀만 쓰기) → agent.json → 예약 작업(기본 60분마다, 무작위 지연) → 첫 수집 검증. 멱등: 다시 실행하면 갱신한다.
  종료 코드: 0 성공 · 1 설치/수집 실패 · 2 인자 오류 · 3 설치는 끝났지만 서버에 첫 전송을 확인하지 못함(스풀 보관)
#>
[CmdletBinding()]
param(
    [string]$ServerUrl, [string]$TokenFile, [string]$Token, [string]$CaFile, [string]$ClientCert, [string]$ClientKey,
    [string]$ExePath, [int]$IntervalMinutes = 60, [switch]$AllowInsecureHttp, [switch]$NoTask,
    [switch]$Uninstall, [switch]$Purge,
    [string]$AgentUrl, [string]$Sha256, [switch]$DownloadOnly, [string]$OutFile,
    [string]$SignerThumbprint, [switch]$CheckCertificateRevocation
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'


function Fail([string]$Message, [int]$Code = 1) { [Console]::Error.WriteLine("ERROR: $Message"); exit $Code }
function Info([string]$Message) { Write-Host "==> $Message" }

# 서버에서 에이전트를 내려받아 해시를 확인한다. 해시는 관리자 화면이 만든 명령에 박혀 있다 — 다르면 설치하지 않고 파일도 남기지 않는다.
function Get-VerifiedAgent([switch]$ProtectedStaging) {
    if (-not $Sha256) { Fail '-AgentUrl 에는 -Sha256 이 필요하다(다운로드 무결성을 고정한다)' 2 }
    if ($Sha256 -notmatch '^[0-9a-fA-F]{64}$') { Fail '-Sha256 은 16진수 64자여야 한다' 2 }
    if ($AgentUrl -notmatch '^https?://') { Fail '-AgentUrl 은 http(s):// 형식이어야 한다' 2 }
    if ($AgentUrl -match '^http://' -and -not $AllowInsecureHttp) { Fail '에이전트 URL 은 https 만 허용한다(실험실은 -AllowInsecureHttp)' 2 }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $tmpRoot = if ($ProtectedStaging) { $InstallDir } else { [IO.Path]::GetTempPath() }
    $tmp = Join-Path $tmpRoot ('swinv-agent-' + [Guid]::NewGuid().ToString('N') + '.exe')
    try { Invoke-WebRequest -UseBasicParsing -MaximumRedirection 0 -Uri $AgentUrl -OutFile $tmp }
    catch { Remove-Item $tmp -Force -ErrorAction SilentlyContinue; Fail ("에이전트를 내려받지 못했다: $AgentUrl (" + $_.Exception.GetType().Name + ')') 1 }
    $actual = (Get-FileHash -Path $tmp -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $Sha256.ToLowerInvariant()) {
        Remove-Item $tmp -Force
        Fail "에이전트 해시 불일치 — 설치하지 않는다 (기대 $($Sha256.ToLowerInvariant()), 실제 $actual). 서버의 파일이 바뀌었으면 화면에서 명령을 다시 만든다." 1
    }
    return $tmp
}

if ($DownloadOnly) {   # 관리자·Windows 가 아니어도 다운로드와 해시 검증만(사전 배치·진단용)
    if (-not $AgentUrl) { Fail '-DownloadOnly 에는 -AgentUrl 이 필요하다' 2 }
    $downloaded = Get-VerifiedAgent
    if ($OutFile) { Move-Item -Path $downloaded -Destination $OutFile -Force; $downloaded = $OutFile }
    Write-Output $downloaded
    exit 0
}

# Windows 전용 경로·계정(위의 -DownloadOnly 는 Windows 가 아니어도 동작해야 하므로 그 뒤에 둔다)
$InstallDir = Join-Path $env:ProgramFiles 'swinventory'
$DataDir = Join-Path $env:ProgramData 'swinventory'
$Exe = Join-Path $InstallDir 'swinventory-agent.exe'
$TaskName = 'swinventory-agent'
$AgentSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-19') # LOCAL SERVICE

# 소유자 권한까지 제한한다. Windows 는 파일 소유자에게 기본적으로 DACL 변경 권한을 주므로,
# Owner Rights ACE 가 없으면 설치를 수행한 사용자 프로세스가 다음 실행 전 ACL 을 바꿀 수 있다.
function Set-PrivateAcl([string]$Path, [Security.Principal.SecurityIdentifier[]]$Modify = @(),
    [Security.Principal.SecurityIdentifier[]]$Read = @()) {
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRuleProtection($true, $false)                       # 부모 ACL 상속을 끊는다
    foreach ($rule in @($acl.Access)) { [void]$acl.RemoveAccessRule($rule) }
    $isDir = (Get-Item -LiteralPath $Path).PSIsContainer
    $inherit = if ($isDir) { 'ContainerInherit,ObjectInherit' } else { 'None' }
    function Add-Rule([Security.Principal.SecurityIdentifier]$Identity, [string]$Rights) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($Identity, $Rights, $inherit, 'None', 'Allow')))
    }
    foreach ($id in 'S-1-5-18', 'S-1-5-32-544') { Add-Rule ([Security.Principal.SecurityIdentifier]::new($id)) 'FullControl' }
    foreach ($id in $Modify) { Add-Rule $id 'Modify' }
    foreach ($id in $Read) { Add-Rule $id 'ReadAndExecute' }
    # S-1-3-4 (OWNER RIGHTS): 소유자에게 DACL 변경 권한이 암묵적으로 생기지 않도록 제한한다.
    Add-Rule ([Security.Principal.SecurityIdentifier]::new('S-1-3-4')) 'ReadPermissions'
    Set-Acl -LiteralPath $Path -AclObject $acl
}

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail '관리자 권한 PowerShell 로 실행해야 한다(설치만 관리자, 에이전트는 LOCAL SERVICE 로 실행된다)' 2
}

if ($Uninstall) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false }
    if (Test-Path $InstallDir) { Remove-Item $InstallDir -Recurse -Force }
    if ($Purge -and (Test-Path $DataDir)) { Remove-Item $DataDir -Recurse -Force }
    Info ('제거 완료' + $(if ($Purge) { ' (설정·스풀 포함)' } else { ' (설정과 스풀은 남겼다: -Purge 로 삭제)' }))
    exit 0
}

# --- 인자 검증 --------------------------------------------------------------
if (-not $ServerUrl) { Fail '-ServerUrl 이 필요하다' 2 }
if ($ServerUrl -notmatch '^https://') {
    if ($ServerUrl -match '^http://' -and $AllowInsecureHttp) { Write-Warning '평문 http 는 실험실 전용이다' }
    else { Fail 'https 만 허용한다(실험실은 -AllowInsecureHttp)' 2 }
}
if (-not $Token -and -not $TokenFile -and $env:SWINV_TOKEN) { $Token = $env:SWINV_TOKEN }   # 환경변수는 다른 프로세스의 명령줄에 보이지 않는다
Remove-Item Env:SWINV_TOKEN -ErrorAction SilentlyContinue                                  # 하위 프로세스(첫 수집 검증)로 새지 않게
if (-not $Token -and -not $TokenFile) { Fail '토큰이 필요하다: 환경변수 SWINV_TOKEN(권장)·-TokenFile·-Token' 2 }
if ($TokenFile -and -not (Test-Path $TokenFile)) { Fail "-TokenFile 을 읽을 수 없다: $TokenFile" 2 }
if ($ClientCert -and -not $ClientKey) { Fail '-ClientCert 는 -ClientKey 와 함께 지정한다' 2 }
if ($IntervalMinutes -lt 5) { Fail '-IntervalMinutes 는 5 이상이어야 한다' 2 }
if ($Sha256 -and $Sha256 -notmatch '^[0-9a-fA-F]{64}$') { Fail '-Sha256 은 16진수 64자여야 한다' 2 }

# 다운로드와 로컬 입력 파일을 사용자 쓰기 가능 TEMP 가 아닌 보호된 설치 디렉터리에 고정한다.
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Set-PrivateAcl -Path $InstallDir -Read @($AgentSid)

$Downloaded = $null
if ($AgentUrl) {
    if ($ExePath) { Fail '-ExePath 와 -AgentUrl 은 함께 쓸 수 없다' 2 }
    Info "에이전트 다운로드: $AgentUrl"
    $Downloaded = Get-VerifiedAgent -ProtectedStaging
    $ExePath = $Downloaded
    Info 'sha256 일치 확인'
}
if (-not $ExePath) { $ExePath = Join-Path $PSScriptRoot 'swinventory-agent.exe' }
if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) { Fail "swinventory-agent.exe 를 찾지 못했다(-ExePath 로 지정, 빌드: windows-agent/build.sh publish): $ExePath" 2 }
if (-not $Downloaded) {
    $Downloaded = Join-Path $InstallDir ('swinv-agent-' + [Guid]::NewGuid().ToString('N') + '.exe')
    try { Copy-Item -LiteralPath $ExePath -Destination $Downloaded -Force }
    catch { Remove-Item -LiteralPath $Downloaded -Force -ErrorAction SilentlyContinue; Fail '에이전트를 보호된 설치 영역으로 복사하지 못했다.' 1 }
}
Set-PrivateAcl -Path $Downloaded
$ExePath = $Downloaded
if ($Sha256) {
    $actual = (Get-FileHash -LiteralPath $ExePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $Sha256.ToLowerInvariant()) {
        Remove-Item -LiteralPath $Downloaded -Force -ErrorAction SilentlyContinue
        Fail "에이전트 SHA-256 불일치 — 설치하지 않는다 (기대 $($Sha256.ToLowerInvariant()), 실제 $actual)." 1
    }
}
if ($SignerThumbprint) {
    $signature = Get-AuthenticodeSignature -LiteralPath $ExePath
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $SignerThumbprint) {
        if ($Downloaded) { Remove-Item -LiteralPath $Downloaded -Force -ErrorAction SilentlyContinue }
        Fail '에이전트의 Authenticode 서명 또는 지정한 서명자 지문을 확인하지 못했다.' 1
    }
}

# --- ACL: 토큰·설정은 관리자만 쓰고 에이전트 계정은 읽기만, 스풀만 쓰기 ---------------
Info "에이전트 설치: $Exe"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Set-PrivateAcl -Path $InstallDir -Read @($AgentSid)
Copy-Item -LiteralPath $ExePath -Destination $Exe -Force
Set-PrivateAcl -Path $Exe -Read @($AgentSid)
if ($Downloaded) { Remove-Item -Path $Downloaded -Force -ErrorAction SilentlyContinue }

New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
$SpoolDir = Join-Path $DataDir 'spool'
New-Item -ItemType Directory -Force -Path $SpoolDir | Out-Null
Set-PrivateAcl -Path $DataDir -Read @($AgentSid)
Set-PrivateAcl -Path $SpoolDir -Modify @($AgentSid)

$TokenPath = Join-Path $DataDir 'token'
if ($TokenFile) { Copy-Item -Path $TokenFile -Destination $TokenPath -Force }
else { [IO.File]::WriteAllText($TokenPath, $Token, (New-Object Text.UTF8Encoding $false)) }
Set-PrivateAcl -Path $TokenPath -Read @($AgentSid)

$config = [ordered]@{ server_url = $ServerUrl; token_file = $TokenPath; spool_path = $SpoolDir }
foreach ($pair in @(@('ca_file', $CaFile, 'ca.pem'), @('client_cert', $ClientCert, 'client.pem'), @('client_key', $ClientKey, 'client.key'))) {
    if ($pair[1]) {
        $target = Join-Path $DataDir $pair[2]
        Copy-Item -Path $pair[1] -Destination $target -Force
        Set-PrivateAcl -Path $target -Read @($AgentSid)
        $config[$pair[0]] = $target
    }
}
if ($AllowInsecureHttp) { $config['allow_insecure_http'] = $true }
if ($CheckCertificateRevocation) { $config['tls_check_revocation'] = $true }
$ConfigPath = Join-Path $DataDir 'agent.json'
[IO.File]::WriteAllText($ConfigPath, ($config | ConvertTo-Json), (New-Object Text.UTF8Encoding $false))
Set-PrivateAcl -Path $ConfigPath -Read @($AgentSid)

if ($NoTask) {
    Info '설치 파일·설정·ACL 준비 완료. 첫 수집은 LOCAL SERVICE 예약 작업을 등록한 뒤 확인합니다.'
    exit 0
}

# --- 예약 작업 등록과 첫 수집 검증 --------------------------------------------
Info "예약 작업 등록: $TaskName ($IntervalMinutes 분마다, 계정 LOCAL SERVICE)"
$delay = [Math]::Min(10, [Math]::Max(1, [int]($IntervalMinutes / 6)))
$action = New-ScheduledTaskAction -Execute $Exe -Argument ('collect --config "{0}"' -f $ConfigPath)
$trigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes) `
    -RepetitionDuration (New-TimeSpan -Days 3650) -RandomDelay (New-TimeSpan -Minutes $delay)
$taskPrincipal = New-ScheduledTaskPrincipal -UserId 'LOCALSERVICE' -LogonType ServiceAccount -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -StartWhenAvailable `
    -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $taskPrincipal -Settings $settings `
    -Description 'swinventory: 설치 소프트웨어·커널·IP·열린 포트 수집' -Force | Out-Null

Info 'LOCAL SERVICE 예약 작업을 지금 실행해 서버 전송 확인'
$previousRun = (Get-ScheduledTaskInfo -TaskName $TaskName).LastRunTime
Start-ScheduledTask -TaskName $TaskName
$deadline = (Get-Date).AddSeconds(180)
do {
    Start-Sleep -Seconds 2
    $taskInfo = Get-ScheduledTaskInfo -TaskName $TaskName
    $inProgress = $taskInfo.LastRunTime -le $previousRun -or (Get-ScheduledTask -TaskName $TaskName).State -in @('Running', 'Queued')
} while ($inProgress -and (Get-Date) -lt $deadline)
if ($inProgress) { Fail '이번 예약 작업의 첫 전송을 확인하지 못했다. 작업 상태를 확인하세요.' 3 }
$result = $taskInfo.LastTaskResult
if ($result -ne 0) { Fail "예약 작업이 실패했다(결과 코드 $result — 1=수집/전송 실패, 2=설정 오류, 4=서버 거절). 이벤트 뷰어/설정을 확인한다." 1 }
$pending = @(Get-ChildItem -Path $SpoolDir -Filter '*.json' -ErrorAction SilentlyContinue).Count
if ($pending -gt 0) {
    Fail '설치는 끝났지만 서버에 전송하지 못해 스풀에 보관됐다 — 서버 주소·토큰·방화벽·CA 를 확인한다(복구 후 자동 재전송됨).' 3
}
Info '설치 완료. 서버에 첫 스냅샷을 전달했다.'
