using System.Globalization;
using Swinventory.Agent.Collectors;
using Swinventory.Agent.Models;
using Swinventory.Agent.Runtime;
using Swinventory.Agent.Transport;

namespace Swinventory.Agent;

/// <summary>배포 문제 진단. 항목별로 PASS·FAIL·WARN·SKIP 을 출력하고 FAIL 이 하나라도 있으면 종료 코드 1.
/// 서버에는 토큰이 무엇에 쓰이는지만 물어보고 아무것도 저장하지 않는다.</summary>
internal sealed class Doctor(CliRuntime rt, AgentLog log)
{
    private const string TlsCheck = "TLS 파일(CA·클라이언트 인증서)", ServerCheck = "서버 연결·토큰";
    private static readonly TimeSpan ExpiresSoon = TimeSpan.FromDays(7);
    private readonly List<(string Status, string Name, string Detail)> _checks = new();
    private string? _hostId;

    private void Add(string status, string name, string detail) => _checks.Add((status, name, log.Redactor.Clean(detail)));

    public int Run(string? configPath, IReadOnlyDictionary<string, string?> overrides)
    {
        CheckHost();
        CheckNetwork();
        CheckJson();
        if (CheckConfig(configPath, overrides) is { } cfg) CheckServer(cfg);
        else
        {
            Add("SKIP", TlsCheck, "서버 설정 없음");
            Add("SKIP", ServerCheck, "서버 설정 없음");
        }
        return Report();
    }

    private int Report()
    {
        var width = _checks.Max(c => c.Name.Length);
        foreach (var (status, name, detail) in _checks)
        {
            rt.Out.WriteLine($"{status} {name.PadRight(width)}  {detail}");
            if (status == "FAIL") log.Error($"진단 실패: {name}: {detail}");
            if (status == "WARN") log.Warning($"진단 주의: {name}: {detail}");
        }
        var failed = _checks.Count(c => c.Status == "FAIL");
        rt.Out.WriteLine(failed == 0 ? "진단 통과" : $"진단 실패 {failed}건");
        return failed == 0 ? Cli.Ok : Cli.Failed;
    }

    private void Collect(string name, ICollector collector, SnapshotBuilder builder, Func<SnapshotBuilder, string> detail)
    {
        var result = collector.Collect(builder);
        if (!result.Ok) Add("FAIL", name, result.Error ?? "");
        else if (result.Warning is { } skipped) Add("WARN", name, $"{detail(builder)}, {skipped}");
        else Add("PASS", name, detail(builder));
    }

    private void CheckHost()
    {
        if (!rt.IsWindows)
        {
            Add("SKIP", "플랫폼", "Windows 가 아닙니다 — 레지스트리·PowerShell 점검은 건너뜁니다");
            Add("SKIP", "레지스트리 읽기", "Windows 가 아닙니다");
            Add("SKIP", "PowerShell Get-HotFix", "Windows 가 아닙니다");
            return;
        }
        Add("PASS", "플랫폼", "Windows");
        try
        {
            _hostId = rt.Profile().HostId();
            Add("PASS", "호스트 ID", _hostId);
        }
        catch (InvalidOperationException ex) { Add("FAIL", "호스트 ID", ex.Message); }
        var builder = new SnapshotBuilder();
        Collect("레지스트리 읽기(OS·커널, 비특권)", new WinKernel(rt.Registry), builder,
            b => $"커널 {b.Kernel!.Running}, {b.Kernel.RebootRequired switch { true => "재부팅 필요", false => "재부팅 필요 없음", null => "재부팅이 필요한지 알 수 없음" }}");
        Collect("레지스트리 읽기(설치 프로그램)", new WinRegistrySoftware(rt.Registry), builder, b => $"프로그램 {b.Packages.Count}개");
        Collect("PowerShell Get-HotFix", new WinHotfixSoftware(rt.Runner), builder, b => $"핫픽스 {b.Packages.Count(p => p.Source == "win_hotfix")}개");
    }

    private void CheckNetwork()
    {
        var builder = new SnapshotBuilder();
        var interfaces = new WinInterfaces(rt.Probe).Collect(builder);
        var ports = new WinPorts(rt.Probe).Collect(builder);
        var ok = interfaces.Ok && ports.Ok;
        Add(ok ? "PASS" : "FAIL", "네트워크 API(인터페이스·열린 포트)",
            ok ? $"인터페이스 {builder.Interfaces.Count}개, 리슨 포트 {builder.Ports.Count}개" : $"{interfaces.Error} {ports.Error}");
    }

    private void CheckJson()
    {
        const string name = "JSON 직렬화(트리밍 포함 빌드 점검)";
        try
        {
            var probe = new Snapshot { HostId = "doctor", Hostname = "doctor", CollectedAt = rt.Clock().ToString("o", CultureInfo.InvariantCulture), AgentVersion = "0" };
            probe.Packages.Add(new PackageRecord("win_registry", "한글", "1"));
            var same = SnapshotJson.Deserialize(SnapshotJson.Serialize(probe)).Packages[0].Name == "한글";
            Add(same ? "PASS" : "FAIL", name, same ? "왕복 일치" : "왕복 불일치");
        }
        catch (Exception ex) { Add("FAIL", name, $"{ex.GetType().Name}: {ex.Message}"); }
    }

    /// <summary>서버를 점검할 수 있는 설정이면 돌려준다.</summary>
    private AgentConfig? CheckConfig(string? path, IReadOnlyDictionary<string, string?> overrides)
    {
        try
        {
            var cfg = AgentConfig.Load(path, rt.Env, overrides);
            if (cfg.ServerUrl is null && (cfg.JsonDir is not null || path is null))
            {
                Add(cfg.JsonDir is null ? "SKIP" : "PASS", "설정", cfg.JsonDir is null ? "설정 없음 — 서버 점검은 건너뜁니다(--config 또는 SWINV_* 지정)" : $"json_dir={cfg.JsonDir}");
                return null;
            }
            cfg.RequireServer();
            cfg.RequireToken();
            Add("PASS", "설정", cfg.ServerUrl!);
            return cfg;
        }
        catch (ConfigException ex)
        {
            Add("FAIL", "설정", ex.Message);
            return null;
        }
    }

    private void CheckServer(AgentConfig cfg)
    {
        ServerApi api;
        try { api = rt.Connect(cfg, log); }
        catch (ConfigException ex)
        {
            Add("FAIL", TlsCheck, ex.Message);
            Add("SKIP", ServerCheck, "TLS 파일 오류");
            return;
        }
        using (api)
        {
            Add("PASS", TlsCheck, cfg.CaFile is null && cfg.ClientCert is null ? "사설 CA·mTLS 미사용(시스템 신뢰 저장소)" : "로드 성공");
            try
            {
                var (status, detail) = Judge(api.Identity(cfg.RequireToken()));
                Add(status, ServerCheck, detail);
            }
            catch (TokenRejectedException ex) { Add("FAIL", ServerCheck, $"{ex.Message}. 이 서버용 수집 토큰이 맞는지, 만료되거나 회수되지 않았는지 확인하고 등록을 다시 하세요"); }
            catch (TransportException ex) { Add("FAIL", ServerCheck, ex.Message); }
        }
    }

    private (string Status, string Detail) Judge(TokenIdentity token)
    {
        if (token.HostId is null)
            return token.ScopedRequired
                ? ("FAIL", "여러 서버가 함께 쓰는 등록용 토큰입니다. 이 토큰으로는 수집을 보낼 수 없으니 enroll 명령이나 설치 스크립트로 이 서버를 등록하세요")
                : ("WARN", "여러 서버가 함께 쓰는 공용 토큰입니다. 서버가 호스트별 토큰을 요구하면 수집이 거부되므로 이 서버를 등록하세요");
        if (_hostId is not null && token.HostId != _hostId)
            return ("FAIL", $"다른 서버({token.HostId})에 발급한 토큰입니다. 이 서버({_hostId})를 등록해 새 토큰을 받으세요");
        if (token.ExpiresAt is not { } expires) return ("PASS", "연결·토큰 정상(만료 없음)");
        var until = expires.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        return expires - rt.Clock() < ExpiresSoon
            ? ("WARN", $"토큰이 {until} 에 만료됩니다. 그 뒤로는 수집이 거부되므로 만료 없는 토큰으로 바꾸세요")
            : ("PASS", $"연결·토큰 정상({until} 까지 유효)");
    }
}
