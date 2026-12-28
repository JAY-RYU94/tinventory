# install.ps1 을 Linux 의 pwsh 에서 여러 번 실행하고 결과를 JSON 으로 낸다(tests/test_install_ps1.py 가 컨테이너 안에서 부른다).
# 스크립트에서 바꾸는 것은 Windows 보안 API 를 쓰는 함수 네 개뿐이고, 예약 작업 cmdlet 과 작업 스케줄러의 COM 객체는 같은 이름으로 흉내 낸다.
param([string]$Script, [string]$Steps)
$ErrorActionPreference = 'Stop'

$stubs = @{
    'Test-Administrator'   = 'function Test-Administrator { -not (Test-Path /t/not-admin) }'
    # 0=Administrators, 1=LOCAL SERVICE, 그 밖의 uid=일반 사용자
    'Get-Owner'            = 'function Get-Owner([string]$Path) {
        if (Test-Path /t/before-owner) { /bin/sh /t/before-owner $Path }; if (-not (Test-Path -LiteralPath $Path)) { throw "경로를 찾을 수 없습니다: $Path" }
        $uid = [int](/usr/bin/stat -c %u $Path)
        [pscustomobject]@{ Sid = switch ($uid) { 0 { "S-1-5-32-544" } 1 { "S-1-5-19" } default { "S-1-5-21-1-2-3-$uid" } }; Name = "uid-$uid" }
    }'
    'New-PrivateDirectory' = 'function New-PrivateDirectory([string]$Path, [string]$AgentRights) {
        $global:Calls.Add("mkdir $Path $AgentRights"); if (Test-Path /t/race) { /bin/sh /t/race }; /bin/mkdir -p -m 700 $Path
    }'
    'Set-PrivateAcl'       = 'function Set-PrivateAcl([string]$Path, [string]$AgentRights = "ReadAndExecute") {
        $global:Calls.Add("acl $Path $AgentRights"); /bin/chmod 700 $Path; /bin/chown 0 $Path
    }'
}
$ast = [Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$null)
$source = [IO.File]::ReadAllText($Script)
$functions = $ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $stubs.ContainsKey($node.Name) }, $true)
if ($functions.Count -ne $stubs.Count) { throw "install.ps1 에서 바꿔 끼울 함수를 찾지 못했습니다: $($functions.Name -join ', ')" }
foreach ($function in $functions | Sort-Object { $_.Extent.StartOffset } -Descending) {
    $source = $source.Remove($function.Extent.StartOffset, $function.Extent.EndOffset - $function.Extent.StartOffset).Insert($function.Extent.StartOffset, $stubs[$function.Name])
}
[IO.File]::WriteAllText('/t/install.ps1', $source)

$global:Calls = [Collections.Generic.List[string]]::new()
$global:Task = $global:OtherTask = $null
$global:Now = [datetime]'2026-03-04T05:06:07'   # 작업 스케줄러가 보는 시각. 기다린 만큼만 흐른다
# 실행 한 번의 시간표(초). 시작하라고 하면 StartDelay 뒤에 시작해 RunTime 동안 돌고, 그동안 결과 자리에는 Meanwhile 이 보인다.
# 끝나면 상태가 먼저 바뀌고 결과는 Settle 뒤에 바뀐다. 값은 진짜처럼 읽을 때마다 새로 묻고, 하나를 읽는 데 ReadTime 이 걸린다
$global:Timing = @{ StartDelay = 0; RunTime = 0; Settle = 0; Meanwhile = 267009; ReadTime = 0 }
$global:LastRun = @{ From = [datetime]::MinValue; Until = [datetime]::MinValue; Settled = [datetime]::MinValue; LastRunTime = [datetime]'1999-11-30'; LastTaskResult = 267011 }
function global:Read-LastRun {
    $global:Now = $global:Now.AddSeconds($global:Timing.ReadTime)
    $run = $global:LastRun
    while ($global:Now -lt $run.From) { $run = $run.Before }
    $run
}
function global:Start-Sleep { param([double]$Seconds, [double]$Milliseconds) $global:Now = $global:Now.AddSeconds($Seconds).AddMilliseconds($Milliseconds) }
function global:New-Object { [CmdletBinding()] param([Parameter(Position = 0)][string]$TypeName, [Parameter(Position = 1)]$ArgumentList, [string]$ComObject)
    if (-not $ComObject) { return Microsoft.PowerShell.Utility\New-Object @PSBoundParameters }
    if ($ComObject -ne 'Schedule.Service') { throw "흉내 내지 않는 COM 객체입니다: $ComObject" }
    [pscustomobject]@{} | Add-Member -PassThru ScriptMethod Connect { } | Add-Member -PassThru ScriptMethod GetFolder { param($Path) $this } |
        Add-Member -PassThru ScriptMethod GetTask { param($Name)
            [pscustomobject]@{} | Add-Member -PassThru ScriptProperty LastRunTime { (Read-LastRun).LastRunTime } |
                Add-Member -PassThru ScriptProperty LastTaskResult { $run = Read-LastRun; if ($global:Now -lt $run.Settled) { $run.Meanwhile } else { $run.LastTaskResult } } |
                Add-Member -PassThru ScriptProperty State { $run = Read-LastRun; if ($global:Now -lt $run.Until) { 4 } else { @{ Disabled = 1; Ready = 3 }[$global:Task.State] } } }
}
# 진짜 ScheduledTasks 모듈처럼 호출한 스크립트의 $ErrorActionPreference 를 보지 못하고, 실패는 계속 진행하는 오류로 알린다.
# /t/deny-<이름> 이 있으면 그 명령이 실패한다.
New-Module -Name FakeScheduledTasks {
    function Denied([string]$Name) { if (Test-Path "/t/deny-$Name") { $true } }
    function New-ScheduledTaskAction { [CmdletBinding()] param($Execute, $Argument) @{ Execute = $Execute; Argument = $Argument } }
    function New-ScheduledTaskTrigger { [CmdletBinding()] param([switch]$Once, $At, $RepetitionInterval, $RepetitionDuration, $RandomDelay)
        [pscustomobject]@{ Repetition = [pscustomobject]@{ Interval = [Xml.XmlConvert]::ToString($RepetitionInterval) }; RandomDelay = "$RandomDelay" } }
    function New-ScheduledTaskPrincipal { [CmdletBinding()] param($UserId, $LogonType, $RunLevel) [pscustomobject]@{ UserId = $UserId; LogonType = $LogonType; RunLevel = $RunLevel } }
    function New-ScheduledTaskSettingsSet { [CmdletBinding()] param($ExecutionTimeLimit, [switch]$StartWhenAvailable, $MultipleInstances, [switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries) "$ExecutionTimeLimit" }
    function Register-ScheduledTask { [CmdletBinding()] param($TaskName, $Action, $Trigger, $Principal, $Settings, $Description, [switch]$Force)
        if (Denied Register) { Write-Error '액세스가 거부되었습니다'; return }
        $global:Calls.Add('register'); $global:Task = [pscustomobject]@{ State = 'Ready'; Execute = $Action.Execute; Argument = $Action.Argument; Triggers = @($Trigger); Principal = $Principal; Limit = $Settings } }
    # Windows Server 2022 까지의 진짜 명령처럼 실행 시각의 초 자리에 분을 넣는다. COM 이 돌려주는 시각은 초까지 맞다
    function Get-ScheduledTaskInfo { [CmdletBinding()] param($TaskName)
        $at = $global:LastRun.LastRunTime
        [pscustomobject]@{ LastRunTime = $at.Date.AddHours($at.Hour).AddMinutes($at.Minute).AddSeconds($at.Minute); LastTaskResult = $global:LastRun.LastTaskResult } }
    # 폴더를 정하지 않으면 다른 폴더에 있는 같은 이름의 작업($global:OtherTask)까지 돌려준다
    function Get-ScheduledTask { [CmdletBinding()] param($TaskName, $TaskPath)
        $found = @($global:Task) + @(if (-not $TaskPath) { $global:OtherTask }) | Where-Object { $_ }
        if ($found) { $found } else { Write-Error '작업이 없습니다' } }
    function Disable-ScheduledTask { [CmdletBinding()] param($TaskName) $global:Calls.Add('disable'); $global:Task.State = 'Disabled' }
    function Enable-ScheduledTask { [CmdletBinding()] param($TaskName) $global:Calls.Add('enable'); $global:Task.State = 'Ready' }
    function Stop-ScheduledTask { [CmdletBinding()] param($TaskName) if (Denied Stop) { Write-Error '실행 중이 아닙니다'; return }; $global:Calls.Add('stop') }
    function Unregister-ScheduledTask { [CmdletBinding(SupportsShouldProcess)] param($TaskName)
        if (Denied Unregister) { Write-Error '액세스가 거부되었습니다'; return }
        $global:Calls.Add('unregister'); $global:Task = $null }
    function Start-ScheduledTask { [CmdletBinding()] param($TaskName)
        $global:Calls.Add('start')
        if ($global:Task.State -ne 'Ready') { Write-Error '사용할 수 없는 작업입니다'; return }
        & /bin/sh -c ('"{0}" {1}' -f $global:Task.Execute, $global:Task.Argument) | Out-Null
        $from = $global:Now.AddSeconds($global:Timing.StartDelay)
        $until = $from.AddSeconds($global:Timing.RunTime)
        $global:LastRun = @{ From = $from; Until = $until; Settled = $until.AddSeconds($global:Timing.Settle); Meanwhile = $global:Timing.Meanwhile; Before = $global:LastRun
                             LastRunTime = $from.Date.AddSeconds([Math]::Floor($from.TimeOfDay.TotalSeconds)); LastTaskResult = $LASTEXITCODE }
    }
    Export-ModuleMember -Function *-ScheduledTask*
} | Import-Module -Global

# 경로마다 소유자, 종류, inode, 내용(런타임이 임시 폴더에 두는 소켓은 뺀다)
function Get-Tree {
    $tree = [ordered]@{}
    foreach ($line in (/usr/bin/find /t/pf /t/pd /t/tmp -mindepth 1 '(' -type f -o -type d -o -type l ')' -printf '%U %y %i %p\n' | Sort-Object { ($_ -split ' ', 4)[3] })) {
        $uid, $type, $inode, $path = $line -split ' ', 4
        $tree[$path] = @{ uid = [int]$uid; type = $type; inode = $inode; text = if ($type -eq 'f') { [IO.File]::ReadAllText($path) } else { $null } }
    }
    $tree
}

$results = foreach ($step in [IO.File]::ReadAllText($Steps) | ConvertFrom-Json -AsHashtable) {
    if ($step.sh) { /bin/sh -ec $step.sh; if ($LASTEXITCODE) { throw "준비 명령 실패: $($step.sh)" } }
    if ($step.ps) { & ([scriptblock]::Create($step.ps)) }
    if ($step.run) { Start-ScheduledTask swinventory-agent }
    if ($null -eq $step.args) { continue }
    $global:Calls.Clear()
    [IO.File]::WriteAllText('/t/agent.calls', '')
    foreach ($name in @(Get-ChildItem Env:SWINV_*)) { Remove-Item "Env:$($name.Name)" }
    foreach ($name in @($step.env.Keys)) { Set-Item "Env:$name" $step.env[$name] }
    $stderr = [IO.StringWriter]::new()
    $console = [Console]::Error
    [Console]::SetError($stderr)
    $arguments = $step.args
    $began = $global:Now
    $ErrorActionPreference = 'Continue'   # 새로 연 창의 기본값. 모듈의 함수는 이 값을 본다
    try { $output = & /t/install.ps1 @arguments *>&1 | Out-String } finally { [Console]::SetError($console); $ErrorActionPreference = 'Stop' }
    @{ code = $LASTEXITCODE; out = $output + $stderr; calls = @($global:Calls); task = $global:Task; agent = [IO.File]::ReadAllText('/t/agent.calls'); tree = Get-Tree
       token_env = $env:SWINV_TOKEN; waited = ($global:Now - $began).TotalSeconds }
}
'RESULTS' + (ConvertTo-Json -InputObject @($results) -Depth 8 -Compress)
