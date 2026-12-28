#Requires -Version 5.1
<#
.SYNOPSIS
  swinventory Windows 에이전트를 설치·갱신·제거합니다(관리자 PowerShell). 수집은 저권한 계정(LOCAL SERVICE)의 예약 작업이 합니다.

.EXAMPLE
  .\install.ps1 -ServerUrl https://inventory.example.com -TokenFile .\enroll-token -ExePath .\swinventory-agent.exe -CaFile .\ca.pem
  처음 설치합니다. 등록 토큰을 이 서버에만 쓸 수 있는 토큰으로 바꿔 저장합니다. 등록 토큰은 저장하지 않습니다.
.EXAMPLE
  .\install.ps1 -ExePath .\swinventory-agent.exe
  설치된 에이전트만 바꿉니다. 지정하지 않은 설정(서버 주소·토큰·인증서·수집 주기 등)은 그대로 둡니다.
.EXAMPLE
  .\install.ps1 -ServerUrl https://inventory.example.com -TokenFile .\enroll-token -AgentUrl https://inventory.example.com/download/swinventory-agent-win-x64.exe -Sha256 <해시>
  에이전트를 서버에서 내려받아 설치합니다(화면의 "서버 등록"이 이 명령을 만들어 줍니다).
.EXAMPLE
  .\install.ps1 -DownloadOnly -AgentUrl <URL> -Sha256 <해시> -OutFile .\swinventory-agent.exe
  내려받아 해시만 확인합니다. 관리자 권한이 필요 없습니다.
.EXAMPLE
  .\install.ps1 -Uninstall -Purge
  제거합니다. -Purge 를 빼면 설정·토큰·보관 중인 스냅샷·로그를 남깁니다.

.DESCRIPTION
  순서: 폴더 소유자 확인 → 에이전트 검증(해시·서명) → 토큰 교환 → 파일 교체 → 예약 작업 등록 → 첫 수집 확인.
  토큰 교환까지 실패하면 이미 설치된 에이전트와 설정은 바뀌지 않습니다.
  토큰은 -TokenFile, -Token, 환경변수 SWINV_TOKEN 가운데 하나로 줍니다. 이미 설치된 서버에서는 생략할 수 있습니다.
  -Token 의 값은 명령 기록과 프로세스 목록에 남으니 되도록 -TokenFile 을 쓰세요.
  -NoEnroll 은 받은 토큰을 바꾸지 않고 그대로 저장하고, -NoTask 는 예약 작업을 건드리지 않습니다.
  종료 코드: 0 성공 · 1 설치·수집 실패 · 2 인자·설정 오류 · 3 서버에 전달하지 못함 · 4 서버가 거절(이미 등록된 서버 등) · 6 서버가 토큰을 거부
  수집과 전송의 기록은 ProgramData\swinventory\logs\agent.log 에 남습니다.
#>
[CmdletBinding()]
param(
    [string]$ServerUrl, [string]$TokenFile, [string]$Token, [switch]$NoEnroll,
    [string]$CaFile, [string]$ClientCert, [string]$ClientKey, [switch]$CheckCertificateRevocation, [switch]$AllowInsecureHttp,
    [string]$ExePath, [string]$AgentUrl, [string]$Sha256, [string]$SignerThumbprint, [switch]$DownloadOnly, [string]$OutFile,
    [int]$IntervalMinutes = 60, [switch]$NoTask,
    [switch]$Uninstall, [switch]$Purge
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # Windows PowerShell 5.1 은 진행 표시 때문에 내려받기가 몇 배 느려진다
# 예약 작업 명령은 모듈의 함수라 위의 $ErrorActionPreference 를 보지 못하고, 실패해도 다음 줄로 넘어간다.
# 폴더를 정하지 않으면 다른 폴더에 있는 같은 이름의 작업까지 찾는다.
$PSDefaultParameterValues = $PSDefaultParameterValues + @{ '*-ScheduledTask*:ErrorAction' = 'Stop'; '*-ScheduledTask*:TaskPath' = '\' }
$Given = $PSBoundParameters

function Fail([string]$Message, [int]$Code = 1) { [Console]::Error.WriteLine("ERROR: $Message"); exit $Code }
function Info([string]$Message) { Write-Host "==> $Message" }

# 변수 이름을 잘못 적은 -Sha256 $hash 는 빈 값으로 온다. 주지 않은 것으로 보면 확인하지 않은 파일을 설치하게 된다.
foreach ($option in $Given.Keys) { if ($Given[$option] -is [string] -and -not $Given[$option].Trim()) { Fail "-$option 에 값이 필요합니다." 2 } }

# --- 에이전트 파일 --------------------------------------------------------------

function Assert-AgentSource {
    if ($Sha256 -and $Sha256 -notmatch '^[0-9a-fA-F]{64}$') { Fail '-Sha256 은 16진수 64자여야 합니다.' 2 }
    if (-not $AgentUrl) { return }
    if ($ExePath) { Fail '-ExePath 와 -AgentUrl 은 함께 쓸 수 없습니다.' 2 }
    if (-not $Sha256) { Fail '-AgentUrl 에는 -Sha256 이 필요합니다. 내려받은 파일을 이 해시로 확인합니다.' 2 }
    if ($AgentUrl -notmatch '^https://' -and -not ($AgentUrl -match '^http://' -and $AllowInsecureHttp)) {
        Fail '-AgentUrl 은 https:// 주소여야 합니다(실험실에서만 -AllowInsecureHttp 로 http:// 를 씁니다).' 2
    }
}

# 에이전트를 $Target 에 놓고 해시와 서명을 확인한다. 확인하지 못하면 파일을 남기지 않는다.
function Save-Agent([string]$Target) {
    $verified = $false
    try {
        if ($AgentUrl) {
            Info "에이전트를 내려받습니다: $AgentUrl"
            # Windows Server 2016 까지의 기본값에는 TLS 1.2 가 없다. 0 은 운영체제 설정을 따른다는 뜻이라 그대로 둔다.
            $protocols = [Net.ServicePointManager]::SecurityProtocol
            if ([int]$protocols) { [Net.ServicePointManager]::SecurityProtocol = $protocols -bor [Net.SecurityProtocolType]::Tls12 }
            try { Invoke-WebRequest -UseBasicParsing -MaximumRedirection 0 -Uri $AgentUrl -OutFile $Target }
            catch { Fail "에이전트를 내려받지 못했습니다: $AgentUrl ($($_.Exception.Message))" }
        }
        else { [IO.File]::WriteAllBytes($Target, (Read-Source '-ExePath' $ExePath)) }
        if ($Sha256) {
            $actual = (Get-FileHash -LiteralPath $Target -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actual -ne $Sha256) {
                Fail "에이전트의 SHA-256 이 다릅니다(지정한 값 $($Sha256.ToLowerInvariant()), 실제 값 $actual). 서버의 파일이 바뀌었으면 화면에서 명령을 다시 만드세요."
            }
        }
        if ($SignerThumbprint) {
            $signature = Get-AuthenticodeSignature -LiteralPath $Target
            if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $SignerThumbprint) {
                Fail '에이전트의 Authenticode 서명이 올바르지 않거나 서명자가 -SignerThumbprint 와 다릅니다.'
            }
        }
        $verified = $true
    }
    finally { if (-not $verified) { Remove-Item -LiteralPath $Target -Force -ErrorAction SilentlyContinue } }
}

function Read-Source([string]$Option, [string]$Path) {
    try { return , [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Path).ProviderPath) }
    catch { Fail "$Option 파일을 읽을 수 없습니다: $Path" 2 }
}

if ($DownloadOnly) {   # 아래의 경로와 계정은 Windows 에만 있다. 내려받기는 다른 운영체제에서도 된다.
    if (-not $AgentUrl) { Fail '-DownloadOnly 에는 -AgentUrl 이 필요합니다.' 2 }
    Assert-AgentSource
    $temporary = Join-Path ([IO.Path]::GetTempPath()) ('swinv-agent-' + [Guid]::NewGuid().ToString('N') + '.exe')
    Save-Agent $temporary
    if ($OutFile) { Move-Item -LiteralPath $temporary -Destination $OutFile -Force; $temporary = $OutFile }
    Write-Output $temporary
    exit 0
}

# --- 경로와 계정 ----------------------------------------------------------------

$InstallDir = Join-Path $(if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }) 'swinventory'   # 32비트 PowerShell 의 ProgramFiles 는 (x86) 이다
$DataDir = Join-Path $env:ProgramData 'swinventory'
$Exe = Join-Path $InstallDir 'swinventory-agent.exe'
$ConfigPath = Join-Path $DataDir 'agent.json'
$TokenPath = Join-Path $DataDir 'token'
$SpoolDir = Join-Path $DataDir 'spool'
$LogDir = Join-Path $DataDir 'logs'
$LogFile = Join-Path $LogDir 'agent.log'
$TaskName = 'swinventory-agent'

$System = 'S-1-5-18'
$Administrators = 'S-1-5-32-544'
$LocalService = 'S-1-5-19'
$TrustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'

# --- Windows 보안 API(tests/test_install_ps1.py 는 이 네 함수만 바꿔 나머지를 Linux 에서 실행한다) ---
# 같은 일을 .NET Framework(5.1)는 메서드로, PowerShell 7 의 .NET 은 확장 메서드로 한다.

function Test-Administrator {
    $identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-Owner([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path
    [pscustomobject]@{ Sid = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value; Name = $acl.Owner }
}

# 만든 뒤에 권한을 좁히면 그 사이에 다른 사용자가 폴더를 열 수 있다. 처음부터 좁은 권한으로 만든다.
function New-PrivateDirectory([string]$Path, [string]$AgentRights) {
    $security = New-Security (New-Object Security.AccessControl.DirectorySecurity) 'ContainerInherit,ObjectInherit' $AgentRights
    if ($PSVersionTable.PSVersion.Major -ge 6) { [void][IO.FileSystemAclExtensions]::CreateDirectory($security, $Path) }
    else { [void][IO.Directory]::CreateDirectory($Path, $security) }
}

function Set-PrivateAcl([string]$Path, [string]$AgentRights = 'ReadAndExecute') {
    $item = Get-Item -LiteralPath $Path -Force
    $security = if ($item.PSIsContainer) { New-Security (New-Object Security.AccessControl.DirectorySecurity) 'ContainerInherit,ObjectInherit' $AgentRights }
    else { New-Security (New-Object Security.AccessControl.FileSecurity) 'None' $AgentRights }
    if ($PSVersionTable.PSVersion.Major -ge 6) { [IO.FileSystemAclExtensions]::SetAccessControl($item, $security) }
    else { $item.SetAccessControl($security) }
}

# 소유자는 Administrators, 권한은 SYSTEM·Administrators(전체)와 에이전트 계정(정한 만큼)뿐이다. 상속은 끊는다.
function New-Security($Security, [string]$Inheritance, [string]$AgentRights) {
    $Security.SetOwner((New-Object Security.Principal.SecurityIdentifier $Administrators))
    $Security.SetAccessRuleProtection($true, $false)
    $rights = [ordered]@{ $System = 'FullControl'; $Administrators = 'FullControl'; $LocalService = $AgentRights }
    foreach ($sid in $rights.Keys) {
        $account = New-Object Security.Principal.SecurityIdentifier $sid
        $Security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule $account, $rights[$sid], $Inheritance, 'None', 'Allow'))
    }
    $Security
}

# --- 폴더와 파일 ----------------------------------------------------------------

# 다른 사용자가 먼저 만든 항목이면 멈춘다. 소유자는 우리가 정한 권한을 되돌려 토큰을 읽고 설정을 바꿀 수 있고,
# 링크는 관리자 권한으로 하는 쓰기와 삭제를 다른 곳으로 돌린다(하드 링크에 쓴 토큰은 다른 이름으로 읽힌다). 링크 안으로는 들어가지 않는다.
function Assert-Trusted([string]$Path, [switch]$Recurse, [string]$Folder = $Path, [string[]]$Owners = @($System, $Administrators, $TrustedInstaller)) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return }
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.LinkType -eq 'HardLink') {
        Fail "$Path 은(는) 다른 위치를 가리키는 링크입니다. 다른 사용자가 만들었을 수 있어 건드리지 않고 멈췄습니다. 확인해서 지운 뒤 다시 실행하세요."
    }
    try { $owner = Get-Owner $Path }
    catch { if (Test-Path -LiteralPath $Path) { throw }; return }   # 도는 수집이 보관 파일을 방금 보내고 지웠다
    if ($Owners -notcontains $owner.Sid) {
        # 안쪽 파일의 이름은 다른 사용자가 정한 것이라, 붙여 넣을 명령에는 폴더만 적는다
        Fail ("$Path 의 소유자가 관리자가 아닙니다($($owner.Name)). 다른 사용자가 먼저 만들었을 수 있어 건드리지 않고 멈췄습니다. " +
            "내용을 확인해서 지우거나, 관리자가 만든 것이 확실하면 소유자를 바꾼 뒤 다시 실행하세요: icacls `"$Folder`" /setowner *$Administrators /T /L")
    }
    if (-not ($Recurse -and $item.PSIsContainer)) { return }
    foreach ($child in [IO.Directory]::GetFileSystemEntries($Path)) {
        # 보관함과 로그의 파일은 수집 계정이 만든다
        Assert-Trusted $child -Recurse -Folder $Folder -Owners $(if (@($SpoolDir, $LogDir) -contains $child) { $Owners + $LocalService } else { $Owners })
    }
}

# 도는 수집이 없으면 멈추지 못했다는 오류가 날 수 있어 무시한다. 정말 멈추지 못했으면 뒤에서 파일을 바꾸거나 지울 때 드러난다.
function Stop-Collection { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue }

function Get-StagedPath([string]$Target) { Join-Path (Split-Path $Target) ('new-' + (Split-Path $Target -Leaf)) }

function Remove-Staged([string]$OnError) {
    foreach ($target in $Exe, $ConfigPath, $TokenPath, (Join-Path $DataDir 'ca.pem'), (Join-Path $DataDir 'client.pem'), (Join-Path $DataDir 'client.key')) {
        $staged = Get-StagedPath $target
        if (Test-Path -LiteralPath $staged) { Remove-Item -LiteralPath $staged -Force -ErrorAction $OnError }
    }
}

# 새 파일은 권한을 정해 옆에 두었다가 모든 확인이 끝난 뒤 바꾼다. 있던 파일에 덮어쓰면 그 파일의 소유자와 이미 열린 핸들이 남는다.
function Save-Staged([string]$Target, [byte[]]$Content) {
    [IO.File]::WriteAllBytes((Get-StagedPath $Target), $Content)
    Set-PrivateAcl (Get-StagedPath $Target)
}

function Publish-Staged([string]$Target) {
    $staged = Get-StagedPath $Target
    if (-not (Test-Path -LiteralPath $staged)) { return }
    for ($retries = 15; ; $retries--) {   # 방금 끝난 프로세스나 백신이 파일을 잠시 잡고 있을 수 있다
        try {
            if (Test-Path -LiteralPath $Target) {
                Set-PrivateAcl $Target   # Replace 는 바뀌는 파일의 권한을 새 파일에 물려준다
                [IO.File]::Replace($staged, $Target, [NullString]::Value)
            }
            else { [IO.File]::Move($staged, $Target) }
            return
        }
        catch {
            if ($retries -le 0) { Fail "$Target 을(를) 바꾸지 못했습니다($($_.Exception.Message)). swinventory-agent 프로세스가 실행 중이면 끝낸 뒤 다시 실행하세요." }
            Start-Sleep -Seconds 2
        }
    }
}

# --- 제거 ----------------------------------------------------------------------

# 수집이 도중에 강제로 끝나면 클라이언트 인증서의 개인키 사본이 하나 남을 수 있다. 키 이름은 파일 안에 UTF-16 으로 적혀 있다.
function Remove-KeyCopy {
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    $name = $latin1.GetString([Text.Encoding]::Unicode.GetBytes('swinventory-agent-mtls'))
    foreach ($roaming in "$env:SystemRoot\ServiceProfiles\LocalService\AppData\Roaming", $env:APPDATA) {
        Get-ChildItem -LiteralPath (Join-Path $roaming 'Microsoft\Crypto\Keys') -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $latin1.GetString([IO.File]::ReadAllBytes($_.FullName)).Contains($name) } | Remove-Item -Force
    }
}

function Uninstall-Agent {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-Collection
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
    foreach ($folder in @($InstallDir) + @(if ($Purge) { $DataDir })) {
        Assert-Trusted $folder -Recurse
        for ($retries = 15; Test-Path -LiteralPath $folder; $retries--) {
            try { Remove-Item -LiteralPath $folder -Recurse -Force }
            catch { if ($retries -le 0) { Fail "$folder 을(를) 지우지 못했습니다: $($_.Exception.Message)" }; Start-Sleep -Seconds 2 }
        }
    }
    if ($Purge) { Remove-KeyCopy }
    Info $(if ($Purge) { '제거했습니다. 설정·토큰·보관 중인 스냅샷·로그도 지웠습니다.' } else { "제거했습니다. 설정·토큰·보관 중인 스냅샷·로그는 $DataDir 에 남겼습니다(-Purge 로 지웁니다)." })
}

# --- 설정과 토큰 ----------------------------------------------------------------

# 있던 agent.json 의 키와 값. 읽을 수 없는 파일은 관리자가 고칠 수 있게 그대로 두고 멈춘다.
function Read-Config {
    $config = [ordered]@{}
    if (Test-Path -LiteralPath $ConfigPath) {
        $stored = try { ConvertFrom-Json ([IO.File]::ReadAllText($ConfigPath)) } catch { $null }   # 5.1 의 오류 문구에는 토큰이 든 원문이 들어간다
        if ($stored -isnot [Management.Automation.PSCustomObject]) {
            Fail "설정 파일을 JSON 으로 읽을 수 없습니다: $ConfigPath. 고치거나 지운 뒤 다시 실행하세요. 아무것도 바꾸지 않았습니다." 2
        }
        foreach ($setting in $stored.PSObject.Properties) { $config[$setting.Name] = $setting.Value }
    }
    $config
}

function Save-Config($Config) { Save-Staged $ConfigPath ((New-Object Text.UTF8Encoding $false).GetBytes((ConvertTo-Json $Config -Depth 5))) }

function Read-Token([string]$Path) { [IO.File]::ReadAllText((Resolve-Path -LiteralPath $Path).ProviderPath).Trim() }

# 등록 토큰을 이 서버 전용 토큰으로 바꾼다. 새 에이전트가 새 설정으로 서버에 연결해 보므로, 성공하면 바꿔도 된다는 뜻이다.
function Get-IssuedToken([string]$Received) {
    $start = New-Object Diagnostics.ProcessStartInfo (Get-StagedPath $Exe), ('enroll --token-stdin --config "{0}"' -f (Get-StagedPath $ConfigPath))
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $start.RedirectStandardOutput = $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = $start.StandardErrorEncoding = [Text.Encoding]::UTF8
    # 예약 작업에는 없는 이 창의 환경변수가 설정보다 앞서지 않게 한다
    foreach ($name in @($start.EnvironmentVariables.Keys) -like 'SWINV_*') { $start.EnvironmentVariables.Remove($name) }

    $process = [Diagnostics.Process]::Start($start)
    $errors = $process.StandardError.ReadToEndAsync()
    $process.StandardInput.WriteLine($Received)
    $process.StandardInput.Close()
    $issued = $process.StandardOutput.ReadToEnd().Trim()
    $process.WaitForExit()
    if (Test-Path -LiteralPath $LogFile) { Set-PrivateAcl $LogFile 'Modify' }   # 방금 관리자로 남긴 기록을 다음 설치가 다른 사용자의 파일로 보지 않게 한다
    if ($errors.Result) { [Console]::Error.Write($errors.Result) }
    if ($process.ExitCode) {
        Fail "이 서버를 등록하지 못해 설치된 에이전트와 설정은 바꾸지 않았습니다. 위의 이유를 해결한 뒤 다시 실행하세요. 기록: $LogFile" `
            $(if (@(2, 3, 4, 6) -contains $process.ExitCode) { $process.ExitCode } else { 1 })
    }
    $issued
}

# --- 설치·갱신 ------------------------------------------------------------------

function Install-Agent {
    Assert-AgentSource
    if (-not $AgentUrl) {
        if (-not $ExePath) { $script:ExePath = Join-Path $PSScriptRoot 'swinventory-agent.exe' }
        if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) { Fail "에이전트 실행 파일이 없습니다: $ExePath. -ExePath 나 -AgentUrl 로 지정하세요." 2 }
    }
    if ($IntervalMinutes -lt 5 -or $IntervalMinutes -gt 44640) { Fail '-IntervalMinutes 는 5 이상 44640(31일) 이하여야 합니다.' 2 }
    $certificates = @(foreach ($spec in @('CaFile', 'ca_file', 'ca.pem'), @('ClientCert', 'client_cert', 'client.pem'), @('ClientKey', 'client_key', 'client.key')) {
            if ($Given[$spec[0]]) { @{ Key = $spec[1]; Target = Join-Path $DataDir $spec[2]; Content = Read-Source "-$($spec[0])" $Given[$spec[0]] } }
        })
    $received = if ($TokenFile) { try { Read-Token $TokenFile } catch { Fail "-TokenFile 을 읽을 수 없습니다: $TokenFile" 2 } } elseif ($Token) { $Token.Trim() } elseif ($env:SWINV_TOKEN) { $env:SWINV_TOKEN.Trim() }
    Remove-Item Env:SWINV_TOKEN -ErrorAction SilentlyContinue

    foreach ($folder in $InstallDir, $DataDir) { Assert-Trusted $folder -Recurse }
    $config = Read-Config
    if ($ServerUrl) { $config['server_url'] = $ServerUrl; $config.Remove('json_dir') }
    if ($Given.ContainsKey('AllowInsecureHttp')) { $config['allow_insecure_http'] = [bool]$AllowInsecureHttp }
    if ($Given.ContainsKey('CheckCertificateRevocation')) { $config['tls_check_revocation'] = [bool]$CheckCertificateRevocation }
    if (-not $config['spool_path']) { $config['spool_path'] = $SpoolDir }
    foreach ($certificate in $certificates) { $config[$certificate.Key] = Get-StagedPath $certificate.Target }   # 등록은 아직 옮기지 않은 새 인증서로 한다

    if (-not $config['server_url']) { Fail '-ServerUrl 이 필요합니다.' 2 }
    if ($config['server_url'] -notmatch '^https://' -and -not ($config['server_url'] -match '^http://' -and $config['allow_insecure_http'])) {
        Fail '서버 주소는 https:// 로 시작해야 합니다(실험실에서만 -AllowInsecureHttp 로 http:// 를 씁니다).' 2
    }
    if ([bool]$config['client_cert'] -ne [bool]$config['client_key']) { Fail '-ClientCert 와 -ClientKey 는 함께 지정하세요.' 2 }

    if (-not $config['token'] -and -not $config['token_file']) { $config['token_file'] = $TokenPath }   # 설정만 지웠을 때 에이전트가 저장된 토큰을 찾는다
    $stored = if ($config['token']) { $config['token'] } elseif (Test-Path -LiteralPath $config['token_file']) { Read-Token $config['token_file'] }
    if (-not $received) { $received = $stored }
    if (-not $received) { Fail '토큰이 필요합니다. -TokenFile, -Token, 환경변수 SWINV_TOKEN 가운데 하나로 주세요.' 2 }
    if ($received -notmatch '^[\x21-\x7E]+\z') { Fail '토큰은 공백 없는 ASCII 한 줄이어야 합니다. 토큰 파일에 여러 줄이 있으면 새 토큰 한 줄만 남기세요.' 2 }

    # 여기서부터 디스크를 바꾼다. 위의 확인 뒤에 다른 사용자가 만든 것이면 그 권한을 바꾸거나 그 안에 쓰기 전에 멈춘다.
    foreach ($folder in @($InstallDir, 'ReadAndExecute'), @($DataDir, 'ReadAndExecute'), @($SpoolDir, 'Modify'), @($LogDir, 'Modify')) {
        New-PrivateDirectory @folder   # 있던 폴더는 그대로 둔다
        Assert-Trusted $folder[0]
        Set-PrivateAcl @folder
    }
    foreach ($folder in $InstallDir, $DataDir) { Assert-Trusted $folder -Recurse }   # 권한을 좁히기 전에 넣어 둔 것이 없는지 본다

    $resume = $false
    try {
        Remove-Staged Stop   # 도중에 강제로 끝난 설치가 남긴 것을 이번에 만든 것으로 쓰지 않는다
        Save-Agent (Get-StagedPath $Exe)
        Set-PrivateAcl (Get-StagedPath $Exe)
        foreach ($certificate in $certificates) { Save-Staged $certificate.Target $certificate.Content }
        Save-Config $config
        $issued = if ($NoEnroll) { $received } else { Get-IssuedToken $received }
        foreach ($certificate in $certificates) { $config[$certificate.Key] = $certificate.Target }
        if ($issued -cne $stored) {
            Save-Staged $TokenPath ([Text.Encoding]::ASCII.GetBytes($issued))
            $config['token_file'] = $TokenPath
            $config.Remove('token')
            if (-not $NoEnroll) { Info '이 서버에만 쓸 수 있는 토큰을 받아 저장합니다. 등록 토큰은 저장하지 않으니, 파일로 전달했다면 그 파일을 지우세요.' }
        }
        Save-Config $config

        $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        if ($task -and -not $NoTask -and $task.Principal.LogonType -ne 'ServiceAccount') {   # 다른 사용자가 먼저 만든 작업. 덮어 등록하면 그 주기와 권한이 남는다
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
            $task = $null
        }
        $resume = $task -and $task.State -ne 'Disabled'
        if ($task) {   # 실행 중인 파일은 바꿀 수 없다
            Disable-ScheduledTask -TaskName $TaskName | Out-Null
            Stop-Collection
        }
        foreach ($target in @($Exe) + @($certificates | ForEach-Object { $_.Target }) + $TokenPath + $ConfigPath) { Publish-Staged $target }
        Info "에이전트를 설치했습니다: $Exe"
        if ($NoTask) {
            if ($task -and -not $resume) { Info "예약 작업 $TaskName 이(가) 꺼져 있고, 그대로 두었습니다. 정기 수집을 하려면 -NoTask 없이 다시 실행하세요." }
            return
        }
        Register-Collection $task
        $resume = $false
    }
    finally {
        Remove-Staged SilentlyContinue
        if ($resume) { Enable-ScheduledTask -TaskName $TaskName | Out-Null }
    }
    Confirm-FirstCollection
}

function Register-Collection($Previous) {
    $interval = New-TimeSpan -Minutes $IntervalMinutes
    if ($Previous -and -not $Given.ContainsKey('IntervalMinutes')) {
        $current = @($Previous.Triggers | Where-Object { $_.Repetition } | ForEach-Object { $_.Repetition.Interval } | Where-Object { $_ })
        if ($current) { $interval = [Xml.XmlConvert]::ToTimeSpan($current[0]) }
    }
    Info "예약 작업을 등록합니다: $TaskName ($($interval.TotalMinutes)분마다, 계정 LOCAL SERVICE)"
    $delay = New-TimeSpan -Minutes ([Math]::Min(10, [Math]::Max(1, [int]($interval.TotalMinutes / 6))))
    $action = New-ScheduledTaskAction -Execute $Exe -Argument ('collect --require-delivery --config "{0}"' -f $ConfigPath)
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval $interval -RepetitionDuration (New-TimeSpan -Days 3650) -RandomDelay $delay
    $principal = New-ScheduledTaskPrincipal -UserId 'LOCALSERVICE' -LogonType ServiceAccount -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -StartWhenAvailable `
        -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
        -Description 'swinventory: 설치 소프트웨어·커널·IP·열린 포트 수집' -Force | Out-Null
}

# 작업 스케줄러가 마지막으로 실행한 것. Get-ScheduledTaskInfo 는 Windows Server 2022 까지 실행 시각의 초 자리에 분을 넣어 돌려줘서
# 같은 분에 다시 실행한 것을 알아볼 수 없다. COM 이 돌려주는 시각은 초까지 맞다.
# 값은 읽을 때마다 새로 묻는다. 시각, 상태, 결과 순으로 읽어야 앞선 실행의 결과나 도는 중에 보이는 값을 이번 결과로 읽지 않는다.
# 결과 자리의 267009(실행 중)와 267045(대기)는 결과가 아니므로 끝나지 않은 것으로 본다.
function Get-LastRun {
    $service = New-Object -ComObject Schedule.Service
    $service.Connect()
    $task = $service.GetFolder('\').GetTask($TaskName)
    $time, $state, $result = $task.LastRunTime, $task.State, $task.LastTaskResult
    [pscustomobject]@{ Time = $time; Result = $result; Active = (2, 4 -contains $state) -or (267045, 267009 -contains $result) }   # 2 대기, 4 실행 중
}

# 정기 수집과 같은 작업을 지금 한 번 실행해, 저권한 계정으로 서버까지 전달되는지 종료 코드로 확인한다.
function Confirm-FirstCollection {
    Info '첫 수집을 실행합니다. 끝날 때까지 기다립니다(최대 10분).'
    $previous = (Get-LastRun).Time
    Start-Sleep -Seconds 1   # 실행 시각은 초 단위라, 같은 초에 다시 돌면 새 실행인지 알 수 없다
    Start-ScheduledTask -TaskName $TaskName
    for ($checks = 300; $checks -gt 0; $checks--) {
        Start-Sleep -Seconds 2
        $run = Get-LastRun
        if ($run.Time -ne $previous -and -not $run.Active) { break }
    }
    if (-not $checks) { Fail "설치는 끝났지만 첫 수집이 10분 안에 끝나지 않았습니다. 기록을 확인하세요: $LogFile" }
    if ($run.Result -eq 0) { Info "첫 스냅샷을 서버에 전달했습니다. 수집 기록: $LogFile"; return }

    Get-Content -LiteralPath $LogFile -Tail 5 -Encoding UTF8 -ErrorAction SilentlyContinue | ForEach-Object { [Console]::Error.WriteLine($_) }
    $message, $code = switch ($run.Result) {
        2 { '수집 계정이 설정을 읽지 못했습니다.', 2 }
        4 { '서버가 스냅샷을 거절했습니다.', 4 }
        5 { '서버에 전달하지 못해 스냅샷을 보관했습니다. 연결되면 다음 수집 때 함께 보냅니다. 서버 주소·방화벽·인증서를 확인하세요.', 3 }
        6 { '서버가 이 서버의 토큰을 거부했습니다. 관리자가 토큰을 회수했으면 새 등록 토큰으로 다시 실행하세요.', 6 }
        default { "수집이 실패했습니다(예약 작업 결과 $($run.Result)).", 1 }
    }
    Fail "설치는 끝났지만 $message 기록: $LogFile" $code
}

if (-not (Test-Administrator)) { Fail '관리자 권한 PowerShell 에서 실행하세요. 설치에만 관리자 권한이 필요하고, 수집은 LOCAL SERVICE 계정이 합니다.' 2 }
try {
    if ($Uninstall) { Uninstall-Agent } else { Install-Agent }
}
catch { Fail "마치지 못했습니다: $($_.Exception.Message)" }
exit 0
