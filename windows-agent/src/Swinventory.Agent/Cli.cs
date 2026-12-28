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
    IRegistryReader Registry, ICommandRunner Runner, INetworkProbe Probe, IDirectoryScanner Directories, Func<AgentConfig, IHttpClient> Http, bool IsWindows,
    Action<TimeSpan> Sleep, IReadOnlyDictionary<string, string> Env, TextReader In, TextWriter Out, TextWriter Err, string? LogFile,
    Func<DateTimeOffset> Clock, Func<string> Hostname, IReadOnlyList<string> DefaultScanRoots)
{
    public static CliRuntime Default() => new(
        new WindowsRegistryReader(), new ProcessCommandRunner(), new SystemNetworkProbe(), new LocalDirectoryScanner(),
        cfg => new SystemHttpClient(cfg.CaFile, cfg.ClientCert, cfg.ClientKey, cfg.TlsCheckRevocation), OperatingSystem.IsWindows(),
        Thread.Sleep, Environment.GetEnvironmentVariables().Cast<System.Collections.DictionaryEntry>()
            .Where(e => e.Key is string s && s.StartsWith("SWINV_", StringComparison.Ordinal))
            .ToDictionary(e => (string)e.Key, e => e.Value?.ToString() ?? ""),
        new StreamReader(Console.OpenStandardInput(), Encoding.UTF8),   // Console.In 은 콘솔 코드 페이지로 읽어 BOM 이 글자로 바뀐다
        Console.Out, Console.Error, OperatingSystem.IsWindows() ? AgentPaths.LogFile : null,
        () => DateTimeOffset.UtcNow, Dns.GetHostName,   // Environment.MachineName 은 15자에서 잘린 NetBIOS 이름이다
        ProjectDependencySoftware.DefaultRoots());

    public WindowsProfile Profile(IReadOnlyList<string>? scanRoots = null, Action<string>? trace = null) =>
        new(Registry, Runner, Probe, Directories, scanRoots, DefaultScanRoots, trace);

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
              --interval <초>  --max-runs <횟수>  --token-stdin  --help
              --require-delivery   collect 에서 서버에 닿지 않아 스풀에만 보관했으면 5 로 끝낸다
              -v, --verbose        프로젝트 스캔이 건너뛴 경로도 로그에 남긴다(서버로 보내지는 않는다)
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
        public bool Verbose;
        public bool Help;
    }

    private static Options Parse(string[] args)
    {
        var options = new Options();
        for (var i = 0; i < args.Length; i++)
        {
            // 빈 값은 대개 비어 있는 변수다. 정하지 않은 것으로 읽으면 --json-dir 를 주고도 설정에 있는 서버로 보낸다.
            string Next() => i + 1 == args.Length ? throw new ArgumentException($"{args[i]} 에 값이 필요합니다")
                : string.IsNullOrWhiteSpace(args[i + 1]) ? throw new ArgumentException($"{args[i]} 의 값이 비어 있습니다") : args[++i];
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
                case "-v": case "--verbose": options.Verbose = true; break;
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
        var log = new AgentLog(rt.Clock, sinks.ToArray()) { Verbose = options.Verbose };
        return ExitCode(() => Execute(options, rt, log), log);
    }

    /// <summary>실패를 한 줄 기록과 종료 코드로 바꾼다. 어떤 예외도 호출 스택으로 끝나지 않는다.</summary>
    private static int ExitCode(Func<int> command, AgentLog log)
    {
        try { return command(); }
        catch (ConfigException ex) { log.Error($"설정 오류: {ex.Message}"); return ConfigError; }
        catch (PermanentTransportException ex) { log.Error($"스냅샷을 보내지 못했습니다: {ex.Message}"); return Rejected; }
        catch (TokenRejectedException ex)
        {
            log.Error("서버가 수집 토큰을 거부했습니다. 등록을 다시 하세요: 관리자가 API 토큰 화면에서 이 서버의 수집 토큰을 회수한 뒤, " +
                      $"새 등록 토큰으로 설치 명령을 다시 실행합니다. {ex.Message}");
            return TokenRejected;
        }
        catch (TransportException ex) { log.Error($"스냅샷을 보내지도 보관하지도 못했습니다: {ex.Message}"); return Failed; }
        catch (Exception ex) { log.Error($"실패했습니다: {ex.GetType().Name}: {ex.Message}"); return Failed; }
    }

    private static int Execute(Options options, CliRuntime rt, AgentLog log)
    {
        if (options.Command == "doctor") return new Doctor(rt, log).Run(options.Config, options.Overrides);
        if (options.Command == "flush") return Flush(Load(options, rt), rt, log);
        if (!rt.IsWindows)
        {
            log.Error("이 에이전트는 Windows 전용입니다(Linux 서버는 Python 에이전트를 사용합니다)");
            return Unsupported;
        }
        switch (options.Command)
        {
            case "print":
                rt.Out.WriteLine(SnapshotJson.Serialize(Take(Load(options, rt), rt, log)));
                return Ok;
            case "enroll": return Enroll.Run(Load(options, rt), rt, log);
            case "run": return Repeat(options, rt, log);
            default: return Collect(options, rt, log);
        }
    }

    private static AgentConfig Load(Options options, CliRuntime rt) => AgentConfig.Load(options.Config, rt.Env, options.Overrides);

    /// <summary>회차마다 설정·토큰·인증서를 다시 읽는다. 다시 등록하면 재시작하지 않아도 풀린다.</summary>
    private static int Repeat(Options options, CliRuntime rt, AgentLog log)
    {
        var worst = Ok;
        for (var runs = 1; ; runs++)
        {
            var code = ExitCode(() => Collect(options, rt, log), log);
            if (code == ConfigError && runs == 1) return code;   // 처음부터 틀린 설정은 바로 알린다
            worst = Math.Max(worst, code);
            if (runs >= options.MaxRuns) return worst;
            rt.Sleep(TimeSpan.FromSeconds(options.Interval));
        }
    }

    private static int Collect(Options options, CliRuntime rt, AgentLog log)
    {
        var cfg = Load(options, rt);
        using var api = cfg.ServerUrl is null && cfg.JsonDir is not null ? null : rt.Connect(cfg, log);
        ITransport transport = api is null ? new JsonFileTransport(cfg.JsonDir!) : Spooling(cfg, api, log);
        var snapshot = Take(cfg, rt, log);
        var outcome = transport.Send(snapshot);
        var result = outcome == SendOutcome.Spooled ? "스풀에 보관" : api is null ? "파일로 저장" : "전송 완료";
        log.Info($"스냅샷 {result} (host={snapshot.HostId}, packages={snapshot.Packages.Count}, errors={snapshot.Errors.Count})");
        return outcome == SendOutcome.Spooled && options.RequireDelivery ? Undelivered : Ok;
    }

    private static int Flush(AgentConfig cfg, CliRuntime rt, AgentLog log)
    {
        using var api = rt.Connect(cfg, log);
        try
        {
            Spooling(cfg, api, log).Flush();
            return Ok;
        }
        catch (Exception ex) when (ex is SpoolException or TransportException and not TokenRejectedException)
        {
            log.Error($"스풀을 다 비우지 못했습니다: {ex.Message}");
            return Undelivered;
        }
    }

    private static SpoolingTransport Spooling(AgentConfig cfg, ServerApi api, AgentLog log) =>
        new(new HttpsTransport(api, cfg.RequireToken()), new FileSpool(cfg.SpoolPath, cfg.SpoolMaxItems), log);

    private static Snapshot Take(AgentConfig cfg, CliRuntime rt, AgentLog log)
    {
        var version = typeof(Cli).Assembly.GetName().Version?.ToString(3) ?? "0";
        var snapshot = new SnapshotOrchestrator(rt.Profile(cfg.ProjectScanRoots, log.Debug), rt.Clock, rt.Hostname, version).Collect();
        foreach (var (name, error) in snapshot.Errors) log.Warning($"수집기 실패(계속 진행): {name}: {error}");
        foreach (var (name, reason) in snapshot.Warnings) log.Warning($"일부만 수집함(계속 진행): {name}: {reason}");
        return snapshot;
    }
}
