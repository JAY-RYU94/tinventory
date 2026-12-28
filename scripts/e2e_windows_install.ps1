#Requires -Version 5.1
<#
.SYNOPSIS
  실제 Windows 에서 install.ps1 과 에이전트를 설치부터 제거까지 실행해 확인합니다(CI 의 Windows 실행기용).

.DESCRIPTION
  로컬 사용자·예약 작업·신뢰하는 인증 기관·C:\src\swinv-e2e 폴더를 만들었다가 지우므로 일회용 컴퓨터에서만 실행하세요. swinventory 가 이미 있는 컴퓨터에서는 시작하지 않습니다.
  전제: 관리자 권한, 이 저장소의 서버가 설치된 Python, win-x64 로 게시한 에이전트.
  install.ps1 은 Windows PowerShell 5.1 로 실행하고, 업그레이드는 PowerShell 7 이 있으면 그것으로도 한 번 더 합니다.
  확인마다 PASS 나 FAIL 을 한 줄씩 냅니다. 종료 코드: 0 모두 통과 · 1 실패가 있음 · 2 전제가 맞지 않음

.EXAMPLE
  .\scripts\e2e_windows_install.ps1 -Python .venv\Scripts\python.exe -ExePath windows-agent\artifacts\win-x64\swinventory-agent.exe
#>
[CmdletBinding()]
param([string]$Python = 'python', [string]$ExePath)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$PSDefaultParameterValues = @{ '*-ScheduledTask*:TaskPath' = '\' }
try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { Write-Verbose "콘솔이 없습니다: $_" }

$Root = Split-Path $PSScriptRoot
$Installer = Join-Path $Root 'deploy\windows\install.ps1'
if (-not $ExePath) { $ExePath = Join-Path $Root 'windows-agent\artifacts\win-x64\swinventory-agent.exe' }
$WindowsPowerShell = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"

$InstallDir = Join-Path $env:ProgramFiles 'swinventory'
$DataDir = Join-Path $env:ProgramData 'swinventory'
$Exe = Join-Path $InstallDir 'swinventory-agent.exe'
$ConfigPath, $TokenPath, $SpoolDir, $LogDir = 'agent.json', 'token', 'spool', 'logs' | ForEach-Object { Join-Path $DataDir $_ }
$LogFile = Join-Path $LogDir 'agent.log'
$TaskName = 'swinventory-agent'
$ProjectDir = 'C:\src\swinv-e2e'   # 에이전트가 설정 없이도 훑는 경로의 안

$System, $LocalService, $Administrators = 'S-1-5-18', 'S-1-5-19', 'S-1-5-32-544'
$TestUser = 'swinv-e2e'
$KeyName = 'swinventory-agent-mtls'   # Tls.cs 의 ClientCertificate.KeyName

# --- 결과 -----------------------------------------------------------------------

$script:Failures = 0

function Check([string]$What, $Passed, [string]$Detail) {
    if ($Passed) { Write-Host "PASS $What"; return }
    $script:Failures++
    Write-Host "FAIL $What"
    if ($Detail) { Write-Host ($Detail.TrimEnd() -replace '(?m)^', '  | ') }
}

function Check-Exit([string]$What, $Result, [int]$Expected) {
    Check "$What(종료 코드 $Expected)" ($Result.Code -eq $Expected) "종료 코드 $($Result.Code)`n$($Result.Text)"
}

# 이 컴퓨터의 값이 서버에 모두 있는지 본다
function Check-Sent([string]$What, [string[]]$Here, [string[]]$Sent) {
    $missing = @($Here | Where-Object { $Sent -cnotcontains $_ })
    Check "$What($($Here.Count)개)" ($Here -and -not $missing) "서버에 없는 것: $($missing -join ', ')`n서버에 있는 것: $($Sent -join ', ')"
}

# 한 시나리오가 예외로 멈춰도 다음 것은 계속한다
function Scenario([string]$Name, [scriptblock]$Steps) {
    Write-Host "== $Name"
    try { & $Steps } catch { Check "$Name(끝까지 실행)" $false "$($_.Exception.Message)`n$($_.ScriptStackTrace)" }
}

# --- 실행 -----------------------------------------------------------------------

function Invoke-Native([string]$File, [string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'   # 5.1 은 합친 표준 오류를 예외로 바꾼다
    $text = & $File @Arguments 2>&1 | ForEach-Object { "$_" }
    [pscustomobject]@{ Code = $LASTEXITCODE; Text = $text -join "`n" }
}

function Invoke-Installer([string[]]$Arguments, [string]$Shell = $WindowsPowerShell) {
    Invoke-Native $Shell (@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $Installer) + $Arguments)
}

# Get-ScheduledTaskInfo 는 Windows Server 2022 까지 실행 시각의 초 자리에 분을 넣어 돌려줘서 쓰지 않는다
$Scheduler = New-Object -ComObject Schedule.Service
$Scheduler.Connect()
function Get-CollectionTask { $Scheduler.GetFolder('\').GetTask($TaskName) }

# 상태가 '준비'(3)여도 결과 자리에 아직 '실행 중'(267009)이 있으면 끝난 것이 아니다
function Wait-Ready { Wait-Until { $task = Get-CollectionTask; $task.State -eq 3 -and $task.LastTaskResult -ne 267009 } }

# 예약 작업을 한 번 돌리고 그 결과(에이전트의 종료 코드)를 돌려준다. 정기 실행과 겹치면 그 실행의 결과를 본다.
function Invoke-Collection {
    Wait-Ready
    $previous = (Get-CollectionTask).LastRunTime
    Start-Sleep -Seconds 1   # 실행 시각은 초 단위라, 같은 초에 다시 돌면 새 실행인지 알 수 없다
    Start-ScheduledTask -TaskName $TaskName
    Wait-Until { (Get-CollectionTask).LastRunTime -ne $previous }
    Wait-Ready
    (Get-CollectionTask).LastTaskResult
}

function Wait-Until([scriptblock]$Condition, [int]$Seconds = 120) {
    $limit = (Get-Date).AddSeconds($Seconds)
    while (-not (& $Condition)) {
        if ((Get-Date) -gt $limit) { throw "$Seconds 초를 기다렸지만 조건이 맞지 않았습니다: $Condition" }
        Start-Sleep -Milliseconds 500
    }
}

# 시험용 일반 사용자로 cmd 명령을 실행한 종료 코드. 실행하지 못했으면 -1 이다.
function Invoke-AsUser([string]$Command) {
    try {
        (Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList "/c $Command < NUL" -Credential $Credential `
            -WorkingDirectory $env:SystemRoot -WindowStyle Hidden -Wait -PassThru).ExitCode
    }
    catch { Write-Host "  | 일반 사용자로 실행하지 못했습니다: $_"; -1 }
}

# --- 서버 -----------------------------------------------------------------------

function Start-Server {
    $script:Server = Start-Process -FilePath $Python -ArgumentList "`"$(Join-Path $PSScriptRoot 'e2e_tls_server.py')`" `"$Work\server.json`"" -NoNewWindow -PassThru `
        -RedirectStandardOutput "$Work\server.out" -RedirectStandardError "$Work\server.log"
    Wait-Until -Seconds 60 {
        if ($Server.HasExited) { throw "서버가 멈췄습니다: $(Get-Content -LiteralPath "$Work\server.log" -Raw)" }
        try { (Invoke-RestMethod -UseBasicParsing "$HttpUrl/healthz" -TimeoutSec 5).status -eq 'ok' } catch { $false }
    }
}

function Stop-Server {
    if ($Server -and -not $Server.HasExited) { Stop-Process -Id $Server.Id -Force; $Server.WaitForExit() }
}

function Invoke-Api([string]$Path, [string]$Token = $Tokens.Read, [string]$Method = 'Get') {
    Invoke-RestMethod -UseBasicParsing "$HttpUrl$Path" -Method $Method -Headers @{ Authorization = "Bearer $Token" }
}

function Get-LastSnapshot { (Invoke-Api "/v1/hosts/$HostId").host.last_snapshot_at }

function Revoke-HostToken {
    $issued = Invoke-Api "/v1/tokens?host_id=$HostId" -Token $Tokens.Admin
    foreach ($token in $issued.items | Where-Object { -not $_.revoked_at }) {
        [void](Invoke-Api "/v1/tokens/$($token.id)" -Token $Tokens.Admin -Method Delete)
    }
}

# --- Windows 의 명령으로 본 이 컴퓨터 ---------------------------------------------

# 켜져 있고 IPv4 주소가 있는 어댑터의 MAC 과 주소. 주소가 없는 것은 다른 어댑터의 밑에서만 쓰인다(Azure 의 Mellanox 가상 어댑터 등).
# 이름은 견주지 않는다. Docker 가 만든 어댑터를 Get-NetAdapter 는 'Ethernet 4', .NET 은 'vEthernet (nat)' 라고 부른다.
function Get-Adapter {
    foreach ($adapter in Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }) {
        $addresses = @(Get-NetIPAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Where-Object { $_.IPAddress -notlike '169.254.*' } | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
        if ($addresses) { @("$($adapter.MacAddress)".Replace('-', ':').ToLowerInvariant()) + $addresses | Where-Object { $_ } }
    }
}

# 다른 컴퓨터가 닿을 수 있는 TCP 포트
function Get-OpenPort {
    foreach ($socket in Get-NetTCPConnection -State Listen) {
        $address = [Net.IPAddress]($socket.LocalAddress -replace '%.*')
        if (-not [Net.IPAddress]::IsLoopback($address)) { "$address $($socket.LocalPort)" }
    }
}

# '설치된 앱'에 보이는 프로그램의 이름과 버전. 32비트 프로그램은 따로 등록된다.
# Windows PowerShell 은 서버의 응답에서 영문이 아닌 글자를 잘못 읽어, 그런 이름은 견주지 않는다.
function Get-Program {
    foreach ($software in 'SOFTWARE', 'SOFTWARE\WOW6432Node') {
        foreach ($key in Get-ChildItem -LiteralPath "HKLM:\$software\Microsoft\Windows\CurrentVersion\Uninstall") {
            $name, $version, $hidden, $parent, $update = 'DisplayName', 'DisplayVersion', 'SystemComponent', 'ParentKeyName', 'ReleaseType' |
                ForEach-Object { ("$($key.GetValue($_))" -split "`0")[0].Trim() }
            if ($name -match '^[ -~]+$' -and $hidden -ne '1' -and -not $parent -and -not $update -and $key.PSChildName -notmatch '^KB\d+$') { "$name $version" }
        }
    }
}

function Test-RebootPending {
    $markers = 'Component Based Servicing\RebootPending', 'WindowsUpdate\Auto Update\RebootRequired'
    [bool]($markers | Where-Object { Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\$_" })
}

# --- 설치된 것 ------------------------------------------------------------------

function Get-Access([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path
    $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    [pscustomobject]@{
        Owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        Protected = $acl.AreAccessRulesProtected
        Rules = @($rules | ForEach-Object { "$($_.IdentityReference.Value) $($_.AccessControlType) $($_.FileSystemRights)" } | Sort-Object)
    }
}

function Test-Installed { (Test-Path -LiteralPath $Exe) -or [bool](Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) }

function Get-LogTail { (Get-Content -LiteralPath $LogFile -Tail 8 -Encoding UTF8 -ErrorAction SilentlyContinue) -join "`n" }

function Get-SpoolCount { @(Get-ChildItem -LiteralPath $SpoolDir -Filter *.json -File).Count }

function Get-Settings {
    $config = ConvertFrom-Json ([IO.File]::ReadAllText($ConfigPath))
    $interval = (Get-ScheduledTask -TaskName $TaskName).Triggers[0].Repetition.Interval
    (@($config.PSObject.Properties | Sort-Object Name | ForEach-Object { "$($_.Name)=$(ConvertTo-Json $_.Value -Compress)" }) + "수집 주기=$interval") -join "`n"
}

# 관리자가 편집기로 고친 것과 같다. 있던 파일에 쓰므로 소유자와 권한은 그대로다.
function Edit-Config([hashtable]$Changes) {
    $config = ConvertFrom-Json ([IO.File]::ReadAllText($ConfigPath))
    foreach ($key in $Changes.Keys) { $config | Add-Member -NotePropertyName $key -NotePropertyValue $Changes[$key] -Force }
    [IO.File]::WriteAllText($ConfigPath, (ConvertTo-Json $config))
}

function Test-Contains([string]$Path, [string]$Text) {
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    $content = $latin1.GetString([IO.File]::ReadAllBytes($Path))
    $content.Contains($Text) -or $content.Contains($latin1.GetString([Text.Encoding]::Unicode.GetBytes($Text)))
}

$KeyFolders = "$env:SystemRoot\ServiceProfiles\LocalService\AppData\Roaming\Microsoft\Crypto", "$env:APPDATA\Microsoft\Crypto"

function Get-KeyFile { @(Get-ChildItem -LiteralPath $KeyFolders -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) }

function Get-AgentKey { @(Get-KeyFile | Where-Object { try { Test-Contains $_ $KeyName } catch { $false } }) }

# 답하지 않는 서버에 붙잡힌 수집. 에이전트가 클라이언트 인증서의 키를 만든 뒤에 돌아온다.
function Start-StuckCollection {
    Edit-Config @{ server_url = $SilentUrl; timeout = 300 }
    Wait-Ready
    Start-ScheduledTask -TaskName $TaskName
    Wait-Until { Get-AgentKey }
}

# --- 준비 -----------------------------------------------------------------------

$problem = if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    '관리자 권한 PowerShell 에서 실행하세요.'
}
elseif ((Test-Installed) -or (Test-Path -LiteralPath $InstallDir) -or (Test-Path -LiteralPath $DataDir)) {
    '이 컴퓨터에 swinventory 가 이미 있습니다. 설치와 제거를 되풀이하는 시험이라 시작하지 않았습니다. 일회용 컴퓨터에서 실행하세요.'
}
elseif (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) { "에이전트 실행 파일이 없습니다: $ExePath. 먼저 win-x64 로 게시하고 -ExePath 로 지정하세요." }
if ($problem) { [Console]::Error.WriteLine("ERROR: $problem"); exit 2 }

$ExePath = (Resolve-Path -LiteralPath $ExePath).ProviderPath
$HostId = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography', 'MachineGuid', '')
$Work = Join-Path ([IO.Path]::GetTempPath()) ('swinv-e2e-' + [Guid]::NewGuid().ToString('N'))
$Certs, $Agents, $Elsewhere = 'certs', 'agents', 'elsewhere' | ForEach-Object { (New-Item -ItemType Directory -Path (Join-Path $Work $_)).FullName }
$Tokens = @{}
foreach ($role in 'Enroll', 'Read', 'Admin') { $Tokens[$role] = "e2e-$role-" + [Guid]::NewGuid().ToString('N') }
$EnrollFile = Join-Path $Work 'enroll-token'
Set-Content -LiteralPath $EnrollFile -Value $Tokens.Enroll -Encoding ASCII

# 넷째는 연결만 받고 답하지 않는 서버로 끝까지 열어 두고, 나머지는 번호만 얻는다. 다섯째 번호에는 아무도 없다.
$listeners = 1..5 | ForEach-Object { $listener = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback), 0; $listener.Start(); $listener }
$ports = $listeners | ForEach-Object { $_.LocalEndpoint.Port }
$Silent = $listeners[3]
foreach ($listener in $listeners) { if ($listener -ne $Silent) { $listener.Stop() } }
$HttpUrl, $TlsUrl, $MtlsUrl, $SilentUrl, $ClosedUrl = "http://127.0.0.1:$($ports[0])", "https://localhost:$($ports[1])", "https://localhost:$($ports[2])", "https://localhost:$($ports[3])", "http://127.0.0.1:$($ports[4])"

[IO.File]::WriteAllText("$Work\server.json", (ConvertTo-Json -Depth 3 @{
            folder = $Certs; ports = $ports[0..2]
            env = @{
                SWINV_DB_URL = 'sqlite:///' + $Work.Replace('\', '/') + '/inventory.db'; SWINV_SECRET_FILE = "$Work\secret.key"; SWINV_AGENT_DIR = $Agents
                SWINV_INGEST_TOKENS = $Tokens.Enroll; SWINV_READ_TOKENS = $Tokens.Read; SWINV_ADMIN_TOKENS = $Tokens.Admin
            }
        }))
Copy-Item -LiteralPath $ExePath -Destination (Join-Path $Agents 'swinventory-agent-win-x64.exe')
Copy-Item -LiteralPath $Installer -Destination (Join-Path $Agents 'install.ps1')

$Shells = @($WindowsPowerShell) + @(Get-Command pwsh.exe -ErrorAction SilentlyContinue | ForEach-Object { $_.Source })
$ToHttp = '-ServerUrl', $HttpUrl, '-AllowInsecureHttp'
$ToMtls = '-ServerUrl', $MtlsUrl, '-CaFile', "$Certs\ca.pem", '-ClientCert', "$Certs\client.pem", '-ClientKey', "$Certs\client.key"
$WithAgent = '-ExePath', $ExePath
$WithToken = '-TokenFile', $EnrollFile
$Server = $Credential = $null

try {
    Start-Server
    $password = 'Aa1!' + [Guid]::NewGuid().ToString('N').Substring(0, 10)   # 14자를 넘으면 net user 가 되묻는다
    $created = Invoke-Native 'net.exe' @('user', $TestUser, $password, '/add')
    if ($created.Code) { throw "시험용 사용자를 만들지 못했습니다: $($created.Text)" }
    $Credential = New-Object Management.Automation.PSCredential $TestUser, (ConvertTo-SecureString $password -AsPlainText -Force)
    $TestUserSid = (New-Object Security.Principal.NTAccount $TestUser).Translate([Security.Principal.SecurityIdentifier]).Value

    Scenario '다른 사용자가 먼저 만든 폴더' {
        $code = Invoke-AsUser "mkdir `"$DataDir`""
        Check '전제: 일반 사용자가 ProgramData 에 폴더를 만들 수 있고 그 소유자가 된다' ($code -eq 0 -and (Get-Access $DataDir).Owner -eq $TestUserSid) "mkdir 종료 코드 $code"
        if (-not (Test-Path -LiteralPath $DataDir)) {
            [void](New-Item -ItemType Directory -Path $DataDir)
            [void](Invoke-Native 'icacls.exe' @($DataDir, '/setowner', $TestUser))
        }
        Check-Exit '일반 사용자가 먼저 만든 폴더이면 설치를 거부한다' (Invoke-Installer ($ToHttp + $WithAgent + $WithToken)) 1
        Check '거부한 폴더를 그대로 둔다' ((Get-Access $DataDir).Owner -eq $TestUserSid -and -not (Get-ChildItem -LiteralPath $DataDir -Force)) "소유자 $((Get-Access $DataDir).Owner)"
        Remove-Item -LiteralPath $DataDir -Recurse -Force

        Set-Content -LiteralPath (Join-Path $Elsewhere 'new-token') -Value 'keep'
        [void](New-Item -ItemType Junction -Path $DataDir -Target $Elsewhere)
        Check-Exit '관리자가 만든 것이라도 다른 곳을 가리키는 정션이면 설치를 거부한다' (Invoke-Installer ($ToHttp + $WithAgent + $WithToken)) 1
        Check-Exit '정션이면 제거도 거부한다' (Invoke-Installer @('-Uninstall', '-Purge')) 1
        Check '정션이 가리키는 폴더에 쓰지도 지우지도 않는다' ((@(Get-ChildItem -LiteralPath $Elsewhere -Force | ForEach-Object { $_.Name }) -join ', ') -eq 'new-token')
        [IO.Directory]::Delete($DataDir)

        [void](New-Item -ItemType Directory -Path $DataDir)
        Set-Content -LiteralPath (Join-Path $DataDir 'other') -Value 'keep'
        [void](New-Item -ItemType HardLink -Path (Join-Path $DataDir 'new-token') -Value (Join-Path $DataDir 'other'))
        foreach ($shell in $Shells) { Check-Exit "다른 파일의 하드 링크가 들어 있으면 설치를 거부한다($(Split-Path -Leaf $shell))" (Invoke-Installer ($ToHttp + $WithAgent + $WithToken) $shell) 1 }
        Check '링크된 파일의 내용을 바꾸지 않는다' ([IO.File]::ReadAllText((Join-Path $DataDir 'other')).Trim() -eq 'keep')
        Remove-Item -LiteralPath $DataDir -Recurse -Force
        Check '거부한 설치는 실행 파일도 예약 작업도 남기지 않는다' (-not (Test-Installed) -and -not (Test-Path -LiteralPath $InstallDir))
    }

    Scenario '다른 사용자가 먼저 만든 예약 작업' {
        foreach ($name in $TaskName, "\$TestUser\$TaskName") {
            $code = Invoke-AsUser "schtasks.exe /Create /TN $name /TR cmd.exe /SC MINUTE /MO 600 /F"
            Write-Host $(if ($code) { "SKIP 일반 사용자가 작업을 만들 수 없는 컴퓨터라 볼 것이 없다($name, schtasks 종료 코드 $code)" } else { "PASS 전제: 일반 사용자가 같은 이름의 작업을 만들 수 있다($name)" })
        }
        [void](Invoke-AsUser "mkdir `"$DataDir`"")
        $refused = Invoke-Installer ($ToHttp + $WithAgent + $WithToken)
        $hint = [regex]::Match($refused.Text, 'icacls "[^"]+" /setowner \S+ /T /L').Value
        if ($hint) { Invoke-Expression "$hint | Out-Null" }
        Check-Exit '거부할 때 안내한 명령으로 폴더의 소유자를 바꾸면 설치한다' (Invoke-Installer ($ToHttp + $WithAgent + $WithToken)) 0
        $task = Get-ScheduledTask -TaskName $TaskName
        Check '다른 사용자가 만든 작업의 주기를 이어받지 않는다' ($task.Triggers[0].Repetition.Interval -eq 'PT1H') $task.Triggers[0].Repetition.Interval
        $disable, $delete = $(foreach ($change in "/Change /TN $TaskName /DISABLE", "/Delete /TN $TaskName /F") { Invoke-AsUser "schtasks.exe $change" })
        Check '작업을 먼저 만든 사용자도 수집을 끄거나 지우지 못한다' ($disable -ne 0 -and $delete -ne 0 -and "$((Get-ScheduledTask -TaskName $TaskName).State)" -ne 'Disabled') "끄기 $disable, 지우기 $delete"
        Check-Exit '모두 제거한다' (Invoke-Installer @('-Uninstall', '-Purge')) 0
        Revoke-HostToken
    }

    Scenario '끝내지 못한 첫 설치' {
        Check-Exit '로컬 파일도 함께 준 해시와 다르면 설치하지 않는다' (Invoke-Installer ($ToHttp + $WithAgent + $WithToken + @('-Sha256', ('0' * 64)))) 1
        $wrong = 'e2e-wrong-' + [Guid]::NewGuid().ToString('N')
        Check-Exit '서버가 거부하는 토큰이면 설치하지 않는다' (Invoke-Installer ($ToHttp + $WithAgent + @('-Token', $wrong))) 6
        $log = [IO.File]::ReadAllText($LogFile)
        Check '기록에 거부된 이유가 남고 토큰은 남지 않는다' ($log -match 'ERROR .*HTTP 401' -and -not $log.Contains($wrong)) $log
        Check-Exit '서버에 연결할 수 없으면 설치하지 않는다' (Invoke-Installer (@('-ServerUrl', $ClosedUrl, '-AllowInsecureHttp') + $WithAgent + $WithToken)) 3
        $log = [IO.File]::ReadAllText($LogFile)
        Check '기록에 연결하지 못했다고 남는다' ($log -match 'ERROR .*연결하지 못했') $log
        Check '실행 파일·설정·토큰·예약 작업을 남기지 않는다' (-not ((Test-Installed) -or (Test-Path -LiteralPath $ConfigPath) -or (Test-Path -LiteralPath $TokenPath)))
    }

    Scenario '설치' {
        $install = Invoke-Installer ($ToHttp + $WithAgent + $WithToken + @('-IntervalMinutes', '30'))
        Check-Exit '설치하고 첫 수집을 전달한다' $install 0
        Check '설치 스크립트의 출력에 토큰이 없다' (-not ($install.Text.Contains($Tokens.Enroll) -or $install.Text.Contains([IO.File]::ReadAllText($TokenPath))))

        $view = Invoke-Api "/v1/hosts/$HostId"
        $seen = "$($view.host.os_family) $($view.host.os_name), $($view.host.hostname), 커널 $($view.kernel.running), 프로그램 $(@($view.packages).Count)개"
        Check "예약 작업이 보낸 스냅샷이 서버에 보인다: $seen" ($view.host.os_family -eq 'windows' -and $view.host.hostname -eq [Net.Dns]::GetHostName() -and
            $view.kernel.running -like "10.0.$([Environment]::OSVersion.Version.Build).*" -and @($view.packages | Where-Object { $_.source -eq 'win_registry' }).Count)
        Check 'LOCAL SERVICE 에서 모든 수집기가 성공한다' (-not @($view.host.last_errors.PSObject.Properties)) (ConvertTo-Json $view.host.last_errors)
        $principal = (Get-ScheduledTask -TaskName $TaskName).Principal
        Check '예약 작업은 LOCAL SERVICE 의 제한된 권한으로 돈다' ($principal.UserId -match '(^|\\)LOCAL ?SERVICE$|^S-1-5-19$' -and "$($principal.RunLevel)" -eq 'Limited') "$($principal.UserId) $($principal.RunLevel)"

        foreach ($item in @($InstallDir, 'ReadAndExecute'), @($Exe, 'ReadAndExecute'), @($DataDir, 'ReadAndExecute'), @($ConfigPath, 'ReadAndExecute'),
            @($TokenPath, 'ReadAndExecute'), @($SpoolDir, 'Modify'), @($LogDir, 'Modify')) {
            $access = Get-Access $item[0]
            $expected = @("$System Allow FullControl", "$Administrators Allow FullControl", "$LocalService Allow $($item[1]), Synchronize" | Sort-Object)
            Check "소유자는 Administrators, 권한은 SYSTEM·Administrators·LOCAL SERVICE($($item[1])) 뿐이다: $($item[0])" `
                ($access.Owner -eq $Administrators -and $access.Protected -and ($access.Rules -join '; ') -eq ($expected -join '; ')) "소유자 $($access.Owner), 상속 끊음 $($access.Protected), $($access.Rules -join '; ')"
        }
        $open = @(Get-ChildItem -LiteralPath $SpoolDir, $LogDir -Recurse -File | Where-Object {
                $access = Get-Access $_.FullName
                @($Administrators, $LocalService) -notcontains $access.Owner -or ($access.Rules -notmatch "^($System|$Administrators|$LocalService) ")
            })
        Check '에이전트가 만든 파일도 다른 계정에 열려 있지 않다' (-not $open) ($open -join "`n")
        $readable, $token, $config = $(foreach ($path in "$env:SystemRoot\win.ini", $TokenPath, $ConfigPath) { Invoke-AsUser "type `"$path`"" })
        Check '일반 사용자는 토큰과 설정을 읽지 못한다(다른 파일은 읽는다)' ($readable -eq 0 -and $token -ne 0 -and $config -ne 0) "win.ini $readable, token $token, agent.json $config"

        $traces = @(Get-ChildItem -LiteralPath $InstallDir, $DataDir -Recurse -File -Force | Where-Object { Test-Contains $_.FullName $Tokens.Enroll })
        Check '등록 토큰이 파일과 예약 작업에 남지 않는다' (-not $traces -and -not (Export-ScheduledTask -TaskName $TaskName).Contains($Tokens.Enroll)) ($traces -join "`n")
        $identity = Invoke-Api '/v1/ingest/identity' -Token ([IO.File]::ReadAllText($TokenPath))
        Check '저장한 토큰은 이 컴퓨터에만 쓸 수 있고 만료가 없다' ($identity.host_id -eq $HostId -and -not $identity.expires_at) (ConvertTo-Json $identity)

        $doctor = Invoke-Native $Exe @('doctor', '--config', $ConfigPath)
        Check-Exit 'doctor 가 모두 통과한다' $doctor 0
        Check 'doctor 가 레지스트리·Get-HotFix·서버 연결까지 건너뛰지 않고 점검한다' ($doctor.Text -match '(?m)^PASS PowerShell Get-HotFix' -and $doctor.Text -notmatch '(?m)^(SKIP|FAIL) ') $doctor.Text
        $env:SWINV_TOKEN = $Tokens.Enroll
        try { $doctor = Invoke-Native $Exe @('doctor', '--config', $ConfigPath) } finally { Remove-Item Env:SWINV_TOKEN }
        Check 'doctor 가 여러 서버용 등록 토큰을 알아본다' ($doctor.Code -eq 1 -and $doctor.Text -match '(?m)^FAIL .*등록용 토큰') $doctor.Text

        # 이름만으로 실행하면 Windows 는 시스템 폴더보다 지금 폴더를 먼저 찾는다
        $planted = (New-Item -ItemType Directory -Path (Join-Path $Work 'planted')).FullName
        Copy-Item -LiteralPath "$env:SystemRoot\System32\hostname.exe" -Destination (Join-Path $planted 'powershell.exe')
        Push-Location -LiteralPath $planted
        try { $doctor = Invoke-Native $Exe @('doctor', '--config', $ConfigPath) } finally { Pop-Location }
        Check '지금 폴더에 놓인 powershell.exe 를 실행하지 않는다' ($doctor.Text -match '(?m)^PASS PowerShell Get-HotFix') $doctor.Text
    }

    # LOCAL SERVICE 가 보낸 값을 관리자가 본 값과 견준다. 권한이 모자라면 오류 없이 빠지는 값도 있다.
    Scenario '수집한 값' {
        [void](New-Item -ItemType Directory -Path $ProjectDir)
        "django==4.2.1`r`nflask==3.0.2 ; python_version >= '3.10'" > "$ProjectDir\requirements.txt"   # Windows PowerShell 의 > 는 UTF-16 으로 쓴다
        $open = @(Get-OpenPort)
        $result = Invoke-Collection
        $open = @(Get-OpenPort | Where-Object { $open -contains $_ })   # 수집하는 사이에 열리거나 닫힌 포트는 뺀다
        Check '예약 작업으로 다시 수집한다' ($result -eq 0) "결과 $result`n$(Get-LogTail)"
        $partial = @(Get-Content -LiteralPath $LogFile -Encoding UTF8) -match '일부만 수집함'
        Check '읽지 못해 건너뛴 것이 없다' (-not $partial) ($partial -join "`n")

        $view = Invoke-Api "/v1/hosts/$HostId"
        $system, $bios, $hardware = (Get-CimInstance Win32_ComputerSystem), (Get-CimInstance Win32_BIOS), $view.hardware
        # HypervisorPresent 는 Hyper-V 를 켠 물리 컴퓨터에서도 참이지만 이 시험은 일회용 가상 머신에서 돈다
        $kind = if ($system.HypervisorPresent) { 'virtual' } else { 'physical' }
        Check-Sent '장비 정보가 모두 서버에 있다' @("종류 $kind", "제조사 $($system.Manufacturer)", "모델 $($system.Model)", "시리얼 $($bios.SerialNumber)") `
            @("종류 $($hardware.kind)", "제조사 $($hardware.vendor)", "모델 $($hardware.model)", "시리얼 $($hardware.serial)")
        Check-Sent '설치된 프로그램이 모두 서버에 있다' @(Get-Program | Sort-Object -Unique) `
            @($view.packages | Where-Object { $_.source -eq 'win_registry' } | ForEach-Object { "$($_.name) $($_.version)" })
        Check-Sent '설치된 핫픽스가 모두 서버에 있다' @(Get-HotFix | ForEach-Object { $_.HotFixID } | Where-Object { $_ } | Sort-Object -Unique) `
            @($view.packages | Where-Object { $_.source -eq 'win_hotfix' } | ForEach-Object { $_.name })
        Check-Sent '프로젝트 폴더의 의존성이 모두 서버에 있다' @('django 4.2.1', 'flask 3.0.2') @($view.packages | Where-Object { $_.source -eq 'pypi' } | ForEach-Object { "$($_.name) $($_.version)" })
        Check-Sent '켜진 어댑터의 MAC 과 IPv4 가 모두 서버에 있다' @(Get-Adapter) @($view.interfaces | ForEach-Object { @($_.mac) + $_.addresses })
        $names = @($view.interfaces | ForEach-Object { $_.name })
        Check "어댑터에 붙은 필터 드라이버는 세지 않는다: $($names -join ', ')" ($names -and -not ($names -match '-\d{4}$'))
        Check-Sent '열린 TCP 포트가 모두 서버에 있다' $open @($view.ports | Where-Object { $_.proto -eq 'tcp' } | ForEach-Object { "$($_.bind) $($_.port)" })
        $pending = Test-RebootPending
        Check "재부팅이 필요한지가 같다($pending)" ($view.kernel.reboot_required -eq $pending) "서버의 값 '$($view.kernel.reboot_required)'"
    }

    Scenario '업그레이드' {
        Edit-Config @{ project_scan_roots = @("$env:SystemRoot\System32\drivers\etc"); timeout = 45; spool_max_items = 7 }
        Set-Content -LiteralPath (Join-Path $DataDir 'memo.txt') -Value '관리자가 만든 파일'
        $settings, $token = (Get-Settings), [IO.File]::ReadAllText($TokenPath)
        foreach ($shell in $Shells) {
            $name, $snapshot, $clock = (Split-Path -Leaf $shell), (Get-LastSnapshot), [Diagnostics.Stopwatch]::StartNew()
            Check-Exit "주소·토큰·주기를 다시 주지 않아도 업그레이드한다($name)" (Invoke-Installer $WithAgent $shell) 0
            Check "직접 시작한 수집의 결과를 본다. 등록 1분 뒤부터 도는 정기 실행을 기다리지 않는다($name)" ($clock.Elapsed.TotalSeconds -lt 60) "$([int]$clock.Elapsed.TotalSeconds)초"
            Check "설정·수집 주기·토큰이 그대로다($name)" ((Get-Settings) -eq $settings -and [IO.File]::ReadAllText($TokenPath) -ceq $token) "이전`n$settings`n이후`n$(Get-Settings)"
            Check "새 스냅샷이 전달된다($name)" ((Get-LastSnapshot) -ne $snapshot)
        }
        $hosts = Invoke-Api '/v1/hosts'
        Check '서버에 호스트가 늘지 않는다' (@($hosts).Count -eq 1)
    }

    Scenario '사설 CA 와 클라이언트 인증서(mTLS)' {
        $env:SWINV_CA_FILE = "$Certs\ca.pem"
        try { Check-Exit '전제: 이 서버는 클라이언트 인증서가 없으면 받지 않는다' (Invoke-Native $Exe @('doctor', '--config', $ConfigPath, '--server-url', $MtlsUrl)) 1 }
        finally { Remove-Item Env:SWINV_CA_FILE }
        $known = Get-KeyFile
        Check-Exit '사설 CA 와 클라이언트 인증서로 https 서버에 옮겨 간다' (Invoke-Installer ($WithAgent + $ToMtls)) 0
        $results = 1..3 | ForEach-Object { Invoke-Collection }
        Check 'mTLS 로 거듭 수집해도 전달한다' (-not ($results | Where-Object { $_ })) "결과 $($results -join ', ')`n$(Get-LogTail)"
        $added = @(Get-KeyFile | Where-Object { $known -notcontains $_ })
        Check '수집할 때마다 개인키 사본이 쌓이지 않는다' ($added.Count -lt 3) ($added -join "`n")
        Check '수집이 끝나면 에이전트의 키가 남지 않는다' (-not (Get-AgentKey)) ((Get-AgentKey) -join "`n")

        Start-StuckCollection
        Check-Exit '수집이 도는 중에도 멈추고 업그레이드한 뒤 다시 수집한다' (Invoke-Installer ($WithAgent + @('-ServerUrl', $MtlsUrl))) 0
        Check '강제로 끝난 수집이 남긴 키는 다음 수집이 지운다' (-not (Get-AgentKey)) ((Get-AgentKey) -join "`n")
    }

    Scenario '전송 실패와 복구' {
        Stop-Server
        $result = Invoke-Collection
        Check '서버가 없으면 예약 작업의 결과가 5 이고 스냅샷을 보관한다' ($result -eq 5 -and (Get-SpoolCount) -ge 1) "결과 $result, 보관 $(Get-SpoolCount)건`n$(Get-LogTail)"
        Check '기록에 연결하지 못했다고 남는다' ((Get-LogTail) -match 'WARNING .*연결하지 못했') (Get-LogTail)
        Start-Server
        $result = Invoke-Collection
        Check '서버가 돌아오면 보관한 것까지 전달한다' ($result -eq 0 -and (Get-SpoolCount) -eq 0) "결과 $result, 보관 $(Get-SpoolCount)건`n$(Get-LogTail)"

        Revoke-HostToken
        $result = Invoke-Collection
        Check '토큰이 회수되면 예약 작업의 결과가 6 이고 스냅샷을 보관한다' ($result -eq 6 -and (Get-SpoolCount) -ge 1) "결과 $result, 보관 $(Get-SpoolCount)건`n$(Get-LogTail)"
        Check '기록에 다시 등록하는 방법이 남는다' ((Get-LogTail) -match 'ERROR .*등록을 다시 하세요') (Get-LogTail)
        Check-Exit '새 등록 토큰으로 설치 명령을 다시 실행하면 이어진다' (Invoke-Installer ($WithAgent + $WithToken)) 0
        Check '밀린 스냅샷까지 전달한다' ((Get-SpoolCount) -eq 0) "보관 $(Get-SpoolCount)건"
    }

    Scenario '제거' {
        Check-Exit '제거한다' (Invoke-Installer @('-Uninstall')) 0
        Check '실행 파일과 예약 작업은 지우고 설정·토큰은 남긴다' (-not (Test-Installed) -and (Test-Path -LiteralPath $ConfigPath) -and (Test-Path -LiteralPath $TokenPath))
        Check-Exit '남은 설정과 토큰으로 다시 설치한다' (Invoke-Installer $WithAgent) 0
        Remove-Item -LiteralPath $ConfigPath
        Check-Exit '설정을 지우고 설치 명령을 다시 실행해도 저장된 토큰을 이어 쓴다' (Invoke-Installer ($WithAgent + $WithToken + $ToMtls)) 0
        Start-StuckCollection
        Check-Exit '수집이 도는 중에도 모두 제거한다' (Invoke-Installer @('-Uninstall', '-Purge')) 0
        Check '폴더·예약 작업·개인키 사본이 남지 않는다' (-not ((Test-Installed) -or (Test-Path -LiteralPath $InstallDir) -or (Test-Path -LiteralPath $DataDir) -or (Get-AgentKey))) ((Get-AgentKey) -join "`n")
        Check-Exit '이미 제거한 컴퓨터에서 다시 제거해도 성공한다' (Invoke-Installer @('-Uninstall', '-Purge')) 0
    }

    Scenario '화면이 만든 설치 명령' {
        # 설치 스크립트를 내려받는 첫 줄은 Windows 의 인증서 저장소만 본다
        $ca = New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$Certs\ca.pem"
        $store = New-Object Security.Cryptography.X509Certificates.X509Store 'Root', 'LocalMachine'
        $store.Open('ReadWrite')
        try {
            $store.Add($ca)
            $command = (Invoke-Api "/v1/enrollment?base_url=$TlsUrl").commands.windows.Replace('C:\path\to\ingest-token', $EnrollFile)
            [IO.File]::WriteAllText("$Work\command.ps1", "$command`r`nexit `$LASTEXITCODE", (New-Object Text.UTF8Encoding $true))
            $paste = '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$Work\command.ps1"
            Check-Exit '서버가 아직 등록된 것으로 아는 컴퓨터이면 회수가 먼저라고 거절한다' (Invoke-Native $WindowsPowerShell $paste) 4
            Revoke-HostToken
            $snapshot = Get-LastSnapshot
            Check-Exit '토큰을 회수한 뒤에는 명령 한 줄로 내려받아 설치한다' (Invoke-Native $WindowsPowerShell $paste) 0
            Check '시스템이 신뢰하는 인증서의 https 서버에 전달한다' ((Get-LastSnapshot) -ne $snapshot)
            Check '내려받은 설치 스크립트를 관리자 폴더에 남기지 않는다' (-not (Test-Path -Path "$env:ProgramFiles\swinv-*.ps1"))
            $env:SWINV_CA_FILE = "$Certs\other-ca.pem"
            try { $doctor = Invoke-Native $Exe @('doctor', '--config', $ConfigPath) } finally { Remove-Item Env:SWINV_CA_FILE }
            Check 'ca_file 을 주면 Windows 가 신뢰하는 CA 라도 그 파일에 없으면 거부한다' ($doctor.Code -eq 1 -and $doctor.Text -match '(?m)^FAIL 서버 연결.*ca_file') $doctor.Text
            Check-Exit '모두 제거한다' (Invoke-Installer @('-Uninstall', '-Purge')) 0
        }
        finally { $store.Remove($ca); $store.Close() }
        Check '폴더와 예약 작업이 남지 않는다' (-not ((Test-Installed) -or (Test-Path -LiteralPath $InstallDir) -or (Test-Path -LiteralPath $DataDir)))
    }
}
catch { Check '시험 준비' $false "$($_.Exception.Message)`n$($_.ScriptStackTrace)" }
finally {
    if ((Test-Installed) -or (Test-Path -LiteralPath $DataDir)) { [void](Invoke-Installer @('-Uninstall', '-Purge')) }
    Stop-Server
    $Silent.Stop()
    if ($Credential) {
        [void](Invoke-Native 'schtasks.exe' @('/Delete', '/TN', "\$TestUser\$TaskName", '/F'))
        [void](Invoke-Native 'net.exe' @('user', $TestUser, '/delete'))
    }
    if ($Failures -and (Test-Path -LiteralPath "$Work\server.log")) { Write-Host '== 서버 기록(마지막 20줄)'; Get-Content -LiteralPath "$Work\server.log" -Tail 20 | Write-Host }
    Remove-Item -LiteralPath $Work, $ProjectDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host
Write-Host $(if ($Failures) { "실패 $Failures 건" } else { '모두 통과' })
exit $(if ($Failures) { 1 } else { 0 })
