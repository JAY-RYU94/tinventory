using System.Security;
using System.Text;
using System.Text.Json;
using Swinventory.Agent;
using Swinventory.Agent.Collectors;
using Swinventory.Agent.Runtime;
using Swinventory.Agent.Transport;

namespace Swinventory.Agent.Tests;

/// <summary>Windows 에서만 뜻이 있는 시험.</summary>
internal sealed class WindowsFactAttribute : FactAttribute
{
    public WindowsFactAttribute() => Skip = OperatingSystem.IsWindows() ? null : "Windows 에서만 확인할 수 있다";
}

/// <summary>파일 권한에 막히는 것을 보는 시험. Linux 의 root 는 권한 검사를 받지 않는다.</summary>
internal sealed class PermissionFactAttribute : FactAttribute
{
    public PermissionFactAttribute() => Skip = OperatingSystem.IsWindows() || !Environment.IsPrivilegedProcess ? null : "root 가 아닌 사용자로 돌려야 한다";
}

/// <summary>등록되지 않은 명령은 실제 환경처럼 FileNotFoundException.</summary>
internal sealed class FakeCommandRunner : ICommandRunner
{
    private readonly Dictionary<string, Func<CommandResult>> _responses = new();
    public List<string> Calls { get; } = new();

    public static string Key(IEnumerable<string> args) => string.Join('\u001f', args);

    public FakeCommandRunner Add(IReadOnlyList<string> args, int exit, string stdout = "", string stderr = "")
    {
        _responses[Key(args)] = () => new CommandResult(exit, stdout, stderr);
        return this;
    }

    public FakeCommandRunner Fail(IReadOnlyList<string> args, Exception error)
    {
        _responses[Key(args)] = () => throw error;
        return this;
    }

    public CommandResult Run(IReadOnlyList<string> args, TimeSpan timeout)
    {
        Calls.Add(Key(args));
        return _responses.TryGetValue(Key(args), out var r) ? r() : throw new FileNotFoundException(args[0]);
    }
}

internal sealed class FakeRegistry : IRegistryReader
{
    private readonly Dictionary<(string, int), (string Path, Dictionary<string, object?> Values)> _keys = new();
    private readonly Dictionary<(string, int), Exception> _denied = new();
    private static (string, int) Norm(string path, int view) => (path.Trim('\\').ToLowerInvariant(), view);

    public FakeRegistry Add(string path, int view, Dictionary<string, object?>? values = null)
    {
        _keys[Norm(path, view)] = (path.Trim('\\'), values ?? new());
        return this;
    }

    /// <summary>부모의 목록에는 보이지만 열면 실패하는 키.</summary>
    public FakeRegistry Deny(string path, int view = 64, Exception? error = null)
    {
        _denied[Norm(path, view)] = error ?? new SecurityException("Requested registry access is not allowed.");
        return Add(path, view);
    }

    private void Check(string path, int view)
    {
        if (_denied.TryGetValue(Norm(path, view), out var error)) throw error;
    }

    public IReadOnlyDictionary<string, object?>? Values(string path, int view = 64)
    {
        Check(path, view);
        return _keys.TryGetValue(Norm(path, view), out var e) ? new Dictionary<string, object?>(e.Values, StringComparer.OrdinalIgnoreCase) : null;
    }

    public IReadOnlyList<string> SubKeys(string path, int view = 64)
    {
        Check(path, view);
        var parent = path.Trim('\\');
        var prefix = parent.ToLowerInvariant() + "\\";
        return _keys.Where(kv => kv.Key.Item2 == view && kv.Key.Item1.StartsWith(prefix, StringComparison.Ordinal)
                                 && !kv.Key.Item1[prefix.Length..].Contains('\\'))
            .Select(kv => kv.Value.Path[(parent.Length + 1)..]).ToList();
    }

    public bool KeyExists(string path, int view = 64)
    {
        Check(path, view);
        return _keys.ContainsKey(Norm(path, view));
    }
}

/// <summary>폴더는 파일의 경로로 추론하고 빈 폴더는 folders 로 더한다. 실제 구현처럼 이름순을 보장하지 않으려고 이름의 역순으로 낸다.</summary>
internal class FakeDirectoryScanner : IDirectoryScanner
{
    private readonly Dictionary<string, SortedSet<string>> _children = new();
    public Dictionary<string, byte[]> Files { get; }
    public HashSet<string> Unreadable { get; }
    public List<string> Listed { get; } = new();
    public List<string> Read { get; } = new();

    public FakeDirectoryScanner(Dictionary<string, string>? files = null, IEnumerable<string>? folders = null, IEnumerable<string>? unreadable = null)
    {
        Files = (files ?? new()).ToDictionary(file => file.Key, file => Encoding.UTF8.GetBytes(file.Value));
        Unreadable = (unreadable ?? []).ToHashSet();
        foreach (var folder in (folders ?? []).Concat(Unreadable).Where(path => !Files.ContainsKey(path))) _children.TryAdd(folder, new(StringComparer.Ordinal));
        foreach (var start in Files.Keys.Concat(_children.Keys).ToArray())
            for (var path = start; path.LastIndexOf('/') is >= 0 and var at && path != "/"; path = at == 0 ? "/" : path[..at])
            {
                var parent = at == 0 ? "/" : path[..at];
                if (!_children.TryGetValue(parent, out var children)) _children[parent] = children = new(StringComparer.Ordinal);
                children.Add(path);
            }
    }

    public string? Resolve(string root) => _children.ContainsKey(root) ? root : null;

    public virtual IEnumerable<DirectoryEntry> Entries(string directory)
    {
        Listed.Add(directory);
        Check(directory);
        return (_children.GetValueOrDefault(directory) ?? throw new DirectoryNotFoundException(directory)).Reverse()
            .Select(path => new DirectoryEntry(path[(path.LastIndexOf('/') + 1)..], path, _children.ContainsKey(path)));
    }

    public virtual byte[]? ReadBytes(string path, int limit)
    {
        Read.Add(path);
        Check(path);
        var body = Files.GetValueOrDefault(path) ?? throw new FileNotFoundException(path);
        return body.Length > limit ? throw new FileTooLargeException(path) : body;
    }

    private void Check(string path)
    {
        if (Unreadable.Contains(path)) throw new UnauthorizedAccessException(path);
    }
}

internal sealed class FakeProbe : INetworkProbe
{
    public List<ProbeInterface> InterfaceList { get; } = new();
    public List<ProbeEndpoint> Tcp { get; } = new();
    public List<ProbeEndpoint> Udp { get; } = new();
    public Exception? Fail { get; set; }

    public IReadOnlyList<ProbeInterface> Interfaces() => Fail is null ? InterfaceList : throw Fail;
    public IReadOnlyList<ProbeEndpoint> TcpListeners() => Fail is null ? Tcp : throw Fail;
    public IReadOnlyList<ProbeEndpoint> UdpListeners() => Fail is null ? Udp : throw Fail;
}

internal sealed record SentRequest(HttpMethod Method, Uri Url, IReadOnlyDictionary<string, string> Headers, byte[]? Body, TimeSpan Timeout)
{
    public string Token => Headers["Authorization"]["Bearer ".Length..];
    public string Text => Body is null ? "" : Encoding.UTF8.GetString(Body);
}

/// <summary>응답(HttpResult)·예외·요청을 보고 답하는 함수를 순서대로 쓴다. 마지막 항목은 반복된다.</summary>
internal sealed class FakeHttp : IHttpClient
{
    private readonly Queue<object> _script;
    private object _last;
    public List<SentRequest> Requests { get; } = new();
    public int Disposed { get; private set; }

    public FakeHttp(params object[] script)
    {
        _script = new Queue<object>(script);
        _last = script.Length > 0 ? script[^1] : Ok();
    }

    public static HttpResult Ok() => Status(200, "{\"status\":\"applied\",\"event_count\":0}");
    public static HttpResult Status(int code, string body = "") => new(code, Encoding.UTF8.GetBytes(body));

    public HttpResult Request(HttpMethod method, Uri url, IReadOnlyDictionary<string, string> headers, byte[]? body, TimeSpan timeout)
    {
        var request = new SentRequest(method, url, headers, body, timeout);
        Requests.Add(request);
        if (_script.Count > 0) _last = _script.Dequeue();
        return _last switch { Exception e => throw e, Func<SentRequest, HttpResult> answer => answer(request), var result => (HttpResult)result };
    }

    public void Dispose() => Disposed++;
}

/// <summary>대역을 빠뜨린 시험이나 결함을 넣은 코드가 이 컴퓨터와 SWINV_E2E_SERVER 말고 다른 서버에 접속하지 못하게 한다.
/// 에이전트는 접속 실패를 견디므로 예외만으로는 드러나지 않아 outside 로 알린다.</summary>
internal sealed class LocalHttp(IHttpClient http, Action<Uri> outside) : IHttpClient
{
    public HttpResult Request(HttpMethod method, Uri url, IReadOnlyDictionary<string, string> headers, byte[]? body, TimeSpan timeout)
    {
        var chosen = Environment.GetEnvironmentVariable("SWINV_E2E_SERVER");
        if (url.IsLoopback || (Uri.TryCreate(chosen, UriKind.Absolute, out var server) && server.Authority == url.Authority))
            return http.Request(method, url, headers, body, timeout);
        outside(url);
        throw new InvalidOperationException("바깥 서버에는 접속하지 않는다");
    }

    public void Dispose() => http.Dispose();
}

/// <summary>가짜 Windows 서버 한 대에서 에이전트를 실행한다. 프로젝트 스캔의 기본 경로도 가짜라 실행하는 사람의 홈 폴더를 훑지 않는다.</summary>
internal sealed class AgentHost : IDisposable
{
    public const string HostId = "GUID-1";
    public string Dir { get; } = Fx.TempDir();
    public FakeRegistry Registry { get; } = new();
    public ICommandRunner Runner { get; set; } = new FakeCommandRunner().Add(WindowsCommands.Hotfix, 0, "[{\"HotFixID\":\"KB1\"}]");
    public FakeProbe Probe { get; } = new();
    public IDirectoryScanner Directories { get; set; } = new LocalDirectoryScanner();
    public IHttpClient? Http { get; set; }
    public bool IsWindows { get; set; } = true;
    public Dictionary<string, string> Env { get; } = new();
    public string Stdin { get; set; } = "";
    public DateTimeOffset Now { get; set; } = Fx.Now;
    public Func<string> Hostname { get; set; } = () => "WIN-SRV01";
    public List<TimeSpan> Sleeps { get; } = new();
    public Action<TimeSpan> Sleep { get; set; } = _ => { };
    public string Out { get; private set; } = "";
    public string Err { get; private set; } = "";
    public string Spool => Path.Combine(Dir, "spool");
    public string LogFile => Path.Combine(Dir, "logs", "agent.log");
    public string Log => File.Exists(LogFile) ? File.ReadAllText(LogFile) : "";

    public AgentHost(bool registry = true)
    {
        if (registry)
            Registry.Add(WindowsKeys.CurrentVersion, 64, new() { ["CurrentMajorVersionNumber"] = 10, ["CurrentMinorVersionNumber"] = 0, ["CurrentBuildNumber"] = "22631", ["UBR"] = 3085, ["ProductName"] = "Windows 11 Pro", ["DisplayVersion"] = "23H2" })
                .Add(WindowsKeys.Uninstall, 64)
                .Add(WindowsKeys.Uninstall + @"\{A}", 64, new() { ["DisplayName"] = "Git", ["DisplayVersion"] = "2.45.0" })
                .Add(@"SOFTWARE\Microsoft\Cryptography", 64, new() { ["MachineGuid"] = HostId });
        Probe.Tcp.Add(new ProbeEndpoint("0.0.0.0", 135));
        Probe.InterfaceList.Add(new ProbeInterface("Ethernet", "Ethernet", "Up", Convert.FromHexString("00155D010203"), new[] { new ProbeAddress("10.1.2.3", 24) }));
        Directory.CreateDirectory(Path.Combine(Dir, "logs"));
        Directory.CreateDirectory(Path.Combine(Dir, "projects"));
    }

    public int Run(params string[] args)
    {
        var (o, e) = (new StringWriter(), new StringWriter());
        Uri? outside = null;
        var code = Cli.Run(args, new CliRuntime(Registry, Runner, Probe, Directories,
            cfg => Http ?? new LocalHttp(new SystemHttpClient(cfg.CaFile, cfg.ClientCert, cfg.ClientKey, cfg.TlsCheckRevocation), url => outside = url),
            IsWindows, duration => { Sleeps.Add(duration); Sleep(duration); }, Env, new StringReader(Stdin), o, e, LogFile, () => Now, Hostname, new[] { Path.Combine(Dir, "projects") }));
        (Out, Err) = (o.ToString(), e.ToString());
        Assert.True(outside is null, $"시험이 바깥 서버에 접속하려 했다: {outside}");
        return code;
    }

    public string Write(string name, string content)
    {
        var path = Path.Combine(Dir, name);
        File.WriteAllText(path, content);
        return path;
    }

    public string Config(object settings) => Write($"agent-{Guid.NewGuid():N}.json", JsonSerializer.Serialize(settings));

    /// <summary>서버로 보내는 평범한 설정.</summary>
    public string ServerConfig(string token = "tok-1234") => Config(new { server_url = "https://inv.example.com", token, spool_path = Spool });

    public string[] Spooled => Directory.Exists(Spool) ? Directory.GetFiles(Spool, "*.json").Order(StringComparer.Ordinal).ToArray() : Array.Empty<string>();

    public void Dispose() => Fx.Remove(Dir);
}

internal static class Fx
{
    public static readonly DateTimeOffset Now = new(2026, 11, 5, 1, 2, 3, TimeSpan.Zero);

    public static Models.Snapshot Snap(int second, string host = "h") => new()
    {
        HostId = host, Hostname = "web01", CollectedAt = $"2026-11-05T00:00:{second:00}+00:00",
        AgentVersion = "0.2.0", Collected = new List<string> { "os" },
    };

    public static string TempDir()
    {
        var d = Path.Combine(Path.GetTempPath(), "swinv-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(d);
        return d;
    }

    public static void Remove(string dir)
    {
        try { Directory.Delete(dir, true); }
        catch (IOException) { /* 다른 프로그램이 잡고 있으면 임시 폴더에 남긴다 */ }
    }
}
