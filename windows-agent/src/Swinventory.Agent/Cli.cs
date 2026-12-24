using System.Globalization;
using System.Net;
using System.Text;
using Swinventory.Agent.Collectors;
using Swinventory.Agent.Models;
using Swinventory.Agent.Runtime;
using Swinventory.Agent.Transport;

namespace Swinventory.Agent;

/// <summary>모든 외부 접근(레지스트리·명령·네트워크·HTTP·시계·입출력)을 주입할 수 있다(테스트용).</summary>
public sealed record CliRuntime(
    IRegistryReader Registry, ICommandRunner Runner, INetworkProbe Probe, Func<AgentConfig, IHttpClient> Http, bool IsWindows,
    Action<TimeSpan> Sleep, IReadOnlyDictionary<string, string> Env, TextReader In, TextWriter Out, TextWriter Err, string? LogFile,
    Func<DateTimeOffset> Clock, Func<string> Hostname, IReadOnlyList<string> DefaultScanRoots)
{
    public static CliRuntime Default() => new(
        new WindowsRegistryReader(), new ProcessCommandRunner(), new SystemNetworkProbe(),
        cfg => new SystemHttpClient(cfg.CaFile, cfg.ClientCert, cfg.ClientKey, cfg.TlsCheckRevocation), OperatingSystem.IsWindows(),
        Thread.Sleep, Environment.GetEnvironmentVariables().Cast<System.Collections.DictionaryEntry>()
            .Where(e => e.Key is string s && s.StartsWith("SWINV_", StringComparison.Ordinal))
            .ToDictionary(e => (string)e.Key, e => e.Value?.ToString() ?? ""),
        new StreamReader(Console.OpenStandardInput(), Encoding.UTF8),   // Console.In 은 콘솔 코드 페이지로 읽어 BOM 이 글자로 바뀐다
        Console.Out, Console.Error, OperatingSystem.IsWindows() ? AgentPaths.LogFile : null,
        () => DateTimeOffset.UtcNow, Dns.GetHostName,   // Environment.MachineName 은 15자에서 잘린 NetBIOS 이름이다
        ProjectDependencySoftware.DefaultRoots());

    public WindowsProfile Profile(IReadOnlyList<string>? scanRoots = null) => new(Registry, Runner, Probe, scanRoots, DefaultScanRoots);

    public ServerApi Connect(AgentConfig cfg, AgentLog log) => new(cfg.RequireServer(), Http(cfg), cfg.Timeout, Clock, log.Redactor);
}

/// <summary>종료 코드: 0 성공(스풀 보관 포함) · 1 수집·전송·보관 실패 · 2 설정·인자 오류 · 3 지원하지 않는 플랫폼(enroll 은 서버에 연결하지 못함도) ·
/// 4 서버가 내용을 거절(enroll 은 이미 등록된 서버도) · 5 보내지 못한 스냅샷이 남음(flush, collect --require-delivery) · 6 서버가 토큰을 거부</summary>
public static class Cli
{
    public const int Ok = 0, Failed = 1, ConfigError = 2, Unsupported = 3, Unreachable = 3, Rejected = 4, Undelivered = 5, TokenRejected = 6;

    private const string Usage = """
        swinventory-agent (Windows) — 설치 소프트웨어·커널·IP·열린 포트 수집 에이전트

        사용법: swinventory-agent [collect|print|flush|run|doctor|enroll] [옵션]
          collect   한 번 수집해 전송(기본)
          print     수집 결과를 stdout 에 JSON 으로 출력(전송 안 함)
          flush     스풀에 쌓인 항목만 재전송
          run       주기적으로 수집·전송(--interval 초, 기본 3600)  운영은 작업 스케줄러 권장
          doctor    진단: 레지스트리·PowerShell·네트워크 API·설정·TLS 파일·서버 연결/토큰을 항목별로 점검(서버에는 아무것도 저장하지 않음)
          enroll    --token-stdin 으로 받은 등록 토큰을 이 서버 전용 토큰으로 바꿔 stdout 에 출력(설치 스크립트가 쓴다)

        옵션: --config <파일>  --server-url <URL>  --json-dir <디렉터리>  --spool-path <디렉터리>
              --interval <초>  --max-runs <횟수>  --token-stdin  -v  --help
              --require-delivery   collect 에서 서버에 닿지 않아 스풀에만 보관했으면 5 로 끝낸다
        종료 코드: 0 성공(스풀 보관 포함) · 1 실패 · 2 설정 오류 · 3 미지원 플랫폼·등록 중 서버 연결 실패
                   4 서버 거절·이미 등록된 서버 · 5 보내지 못한 스냅샷이 남음 · 6 토큰 거부
        """;

    private sealed class Options
    {
        public string? Command;
        public string? Config;
        public readonly Dictionary<string, string?> Overrides = new();
        public double Interval = 3600;
        public int? MaxRuns;
        public bool TokenStdin;
        public bool RequireDelivery;
        public bool Help;
    }

    private static Options Parse(string[] args)
    {
        var options = new Options();
        for (var i = 0; i < args.Length; i++)
        {
            string Next() => i + 1 < args.Length ? args[++i] : throw new ArgumentException($"{args[i]} 에 값이 필요합니다");
            switch (args[i])
            {
                case "--config": options.Config = Next(); break;
                case "--server-url": options.Overrides["server_url"] = Next(); break;
                case "--json-dir": options.Overrides["json_dir"] = Next(); break;
                case "--spool-path": options.Overrides["spool_path"] = Next(); break;
                case "--interval": options.Interval = Number(args[i], Next(), 1, 604800); break;
                case "--max-runs": options.MaxRuns = (int)Number(args[i], Next(), 1, int.MaxValue); break;
                case "--token-stdin": options.TokenStdin = true; break;
                case "--require-delivery": options.RequireDelivery = true; break;
                case "-v": case "--verbose": break;
                case "-h": case "--help": options.Help = true; break;
                case "collect": case "print": case "flush": case "run": case "doctor": case "enroll":
                    if (options.Command is not null) throw new ArgumentException("명령은 하나만 지정합니다");
                    options.Command = args[i]; break;
                default: throw new ArgumentException($"알 수 없는 인자입니다: {args[i]}");
            }
        }
        if (options.TokenStdin != (options.Command == "enroll"))
            throw new ArgumentException("--token-stdin 은 enroll 명령과 함께 씁니다");
        if (options.RequireDelivery && options.Command is not (null or "collect"))
            throw new ArgumentException("--require-delivery 는 collect 명령과 함께 씁니다");
        return options;
    }

    private static double Number(string name, string text, double min, double max) =>
        double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var n) && n >= min && n <= max ? n
            : throw new ArgumentException($"{name} 는 {min:0} 이상 {max:0} 이하의 숫자여야 합니다");

    public static int Run(string[] args, CliRuntime rt)
    {
        Options options;
        try { options = Parse(args); }
        catch (ArgumentException ex)
        {
            rt.Err.WriteLine(ex.Message);
            rt.Err.WriteLine(Usage);
            return ConfigError;
        }
        if (options.Help) { rt.Out.WriteLine(Usage); return Ok; }

        var sinks = new List<ILogSink>();
        if (options.Command != "doctor") sinks.Add(new ConsoleSink(rt.Err));   // doctor 는 결과를 표로 보여 준다
        if (rt.LogFile is { } file) sinks.Add(new RotatingFileSink(file));
        var log = new AgentLog(rt.Clock, sinks.ToArray());
        try { return Execute(options, rt, log); }
        catch (ConfigException ex) { log.Error($"설정 오류: {ex.Message}"); return ConfigError; }
        catch (Exception ex) { log.Error($"예상하지 못한 오류로 멈췄습니다: {ex.GetType().Name}: {ex.Message}"); return Failed; }
    }

    private static int Execute(Options options, CliRuntime rt, AgentLog log)
    {
        if (options.Command == "doctor") return new Doctor(rt, log).Run(options.Config, options.Overrides);

        var cfg = AgentConfig.Load(options.Config, rt.Env, options.Overrides);
        if (options.Command == "print") return Collect(options, cfg, null, rt, log);
        if (options.Command == "enroll") return Enroll.Run(cfg, rt, log);
        if (cfg.ServerUrl is null && cfg.JsonDir is { } dir && options.Command != "flush") return Repeat(options, cfg, new JsonFileTransport(dir), rt, log);

        using var api = rt.Connect(cfg, log);
        var transport = new SpoolingTransport(new HttpsTransport(api, cfg.RequireToken()), new FileSpool(cfg.SpoolPath, cfg.SpoolMaxItems), log, rt.Clock);
        return options.Command == "flush" ? Flush(transport, log) : Repeat(options, cfg, transport, rt, log);
    }

    private static int Repeat(Options options, AgentConfig cfg, ITransport transport, CliRuntime rt, AgentLog log)
    {
        if (options.Command != "run") return Collect(options, cfg, transport, rt, log);
        var worst = Ok;
        for (var runs = 1; ; runs++)
        {
            worst = Math.Max(worst, Collect(options, cfg, transport, rt, log));
            if (runs >= options.MaxRuns) return worst;
            rt.Sleep(TimeSpan.FromSeconds(options.Interval));
        }
    }

    private static int Flush(SpoolingTransport transport, AgentLog log)
    {
        try
        {
            transport.Flush();
            return Ok;
        }
        catch (TokenRejectedException ex) { return Refused(ex, log); }
        catch (Exception ex) when (ex is TransportException or SpoolException) { log.Error($"스풀을 다 비우지 못했습니다: {ex.Message}"); return Undelivered; }
    }

    /// <summary>한 번 수집해 보낸다(transport 가 없으면 출력만). run 이 다음 회차를 계속하도록 어떤 예외도 새어 나가지 않는다.</summary>
    private static int Collect(Options options, AgentConfig cfg, ITransport? transport, CliRuntime rt, AgentLog log)
    {
        if (!rt.IsWindows)
        {
            log.Error("이 에이전트는 Windows 전용입니다(Linux 서버는 Python 에이전트를 사용합니다)");
            return Unsupported;
        }
        try
        {
            var version = typeof(Cli).Assembly.GetName().Version?.ToString(3) ?? "0";
            var snapshot = new SnapshotOrchestrator(rt.Profile(cfg.ProjectScanRoots), rt.Clock, rt.Hostname, version).Collect();
            foreach (var (name, error) in snapshot.Errors) log.Warning($"수집기 실패(계속 진행): {name}: {error}");
            if (transport is null)
            {
                rt.Out.WriteLine(SnapshotJson.Serialize(snapshot));
                return Ok;
            }
            var outcome = transport.Send(snapshot);
            log.Info($"스냅샷 {(outcome == SendOutcome.Sent ? "전송 완료" : "스풀에 보관")} (host={snapshot.HostId}, packages={snapshot.Packages.Count}, errors={snapshot.Errors.Count})");
            return outcome == SendOutcome.Spooled && options.RequireDelivery ? Undelivered : Ok;
        }
        catch (PermanentTransportException ex) { log.Error($"스냅샷을 보내지 못했습니다: {ex.Message}"); return Rejected; }
        catch (TokenRejectedException ex) { return Refused(ex, log); }
        catch (TransportException ex) { log.Error($"스냅샷을 보내지도 보관하지도 못했습니다: {ex.Message}"); return Failed; }
        catch (Exception ex) { log.Error($"수집하지 못했습니다: {ex.GetType().Name}: {ex.Message}"); return Failed; }
    }

    private static int Refused(TokenRejectedException ex, AgentLog log)
    {
        log.Error("서버가 수집 토큰을 거부했습니다. 등록을 다시 하세요: 관리자가 API 토큰 화면에서 이 서버의 수집 토큰을 회수한 뒤, " +
                  $"새 등록 토큰으로 설치 명령을 다시 실행합니다. {ex.Message}");
        return TokenRejected;
    }
}
