using System.Net;
using System.Net.Sockets;
using Swinventory.Agent.Collectors;
using Swinventory.Agent.Models;
using Swinventory.Agent.Runtime;
using Swinventory.Agent.Transport;

namespace Swinventory.Agent.Tests;

/// <summary>Fake 가 아니라 실제 시스템 API 로 검증한다(Linux 컨테이너에서도 동작하는 관리형 API).</summary>
public class RealEnvironmentTests
{
    [Fact]
    public void System_probe_sees_real_tcp_listeners_with_their_bind_addresses()
    {
        using var any = new TcpListener(IPAddress.Any, 0);
        using var loop = new TcpListener(IPAddress.Loopback, 0);
        any.Start(); loop.Start();
        var anyPort = ((IPEndPoint)any.LocalEndpoint).Port;
        var loopPort = ((IPEndPoint)loop.LocalEndpoint).Port;

        var b = new SnapshotBuilder();
        var res = new WinPorts(new SystemNetworkProbe()).Collect(b);

        Assert.True(res.Ok, res.Error);
        Assert.Contains(b.Ports, p => p == new ListeningPort("tcp", anyPort, "0.0.0.0"));
        Assert.Contains(b.Ports, p => p == new ListeningPort("tcp", loopPort, "127.0.0.1"));
    }

    [Fact]
    public void System_probe_reports_real_interfaces_and_the_collector_excludes_loopback()
    {
        var probe = new SystemNetworkProbe();
        Assert.Contains(probe.Interfaces(), i => i.InterfaceType == "Loopback");
        var b = new SnapshotBuilder();
        var res = new WinInterfaces(probe).Collect(b);
        Assert.True(res.Ok, res.Error);
        Assert.DoesNotContain(b.Interfaces, i => i.Addresses.Any(a => a.StartsWith("127.", StringComparison.Ordinal)));
        Assert.All(b.Interfaces, i => Assert.True(i.Mac == "" || System.Text.RegularExpressions.Regex.IsMatch(i.Mac, "^([0-9a-f]{2}:){5}[0-9a-f]{2}$"), i.Mac));
        Assert.All(b.Interfaces.SelectMany(i => i.Addresses), a =>
        {
            var parts = a.Split('/');
            Assert.True(parts.Length == 2 && IPAddress.TryParse(parts[0], out _) && int.TryParse(parts[1], out var prefix) && prefix is >= 0 and <= 128, a);
        });
    }

    [Fact]
    public void Process_runner_passes_arguments_intact_and_reports_exit_codes()
    {
        if (OperatingSystem.IsWindows()) return;
        var r = new ProcessCommandRunner();
        var ok = r.Run(new[] { "/bin/echo", "a b", "c\"d" }, TimeSpan.FromSeconds(5));
        Assert.Equal((0, "a b c\"d"), (ok.ExitCode, ok.Stdout.Trim()));
        Assert.NotEqual(0, r.Run(new[] { "/bin/false" }, TimeSpan.FromSeconds(5)).ExitCode);
        Assert.Throws<FileNotFoundException>(() => r.Run(new[] { "/bin/definitely-not-a-command-xyz" }, TimeSpan.FromSeconds(5)));
        foreach (var name in new[] { "echo", "bin/echo", "./echo" })          // 현재 폴더나 PATH 에 놓인 다른 파일이 실행될 수 있다
            Assert.Throws<ArgumentException>(() => r.Run(new[] { name }, TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public void Process_runner_kills_a_command_that_exceeds_the_timeout()
    {
        if (OperatingSystem.IsWindows()) return;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        Assert.Throws<TimeoutException>(() => new ProcessCommandRunner().Run(new[] { "/bin/sleep", "30" }, TimeSpan.FromMilliseconds(500)));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10));
    }

    [Fact]
    public void Windows_registry_reader_is_only_usable_on_windows_and_says_so_elsewhere()
    {
        if (OperatingSystem.IsWindows()) return;
        Assert.Throws<PlatformNotSupportedException>(() => new WindowsRegistryReader().Values(WindowsKeys.CurrentVersion));
    }

    [WindowsFact]
    public void Registry_names_ignore_case_and_missing_keys_are_empty_not_errors()
    {
        var registry = new WindowsRegistryReader();
        Assert.Equal(Environment.OSVersion.Version.Build.ToString(), registry.Values(WindowsKeys.CurrentVersion)!["currentbuildNUMBER"]);
        const string missing = @"SOFTWARE\swinventory-no-such-key";
        Assert.Null(registry.Values(missing));
        Assert.Empty(registry.SubKeys(missing));
        Assert.False(registry.KeyExists(missing));
        Assert.Contains("CurrentVersion", registry.SubKeys(@"SOFTWARE\Microsoft\Windows NT"));
    }

    [WindowsFact]
    public void Kernel_version_is_the_one_windows_itself_reports()
    {
        var b = new SnapshotBuilder();
        var res = new WinKernel(new WindowsRegistryReader()).Collect(b);
        Assert.True(res.Ok, res.Error);
        var ver = new ProcessCommandRunner().Run([Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/c", "ver"], TimeSpan.FromSeconds(30));
        Assert.Contains($" {b.Kernel!.Running}]", ver.Stdout);
        Assert.NotNull(b.Kernel.RebootRequired);
    }
}

/// <summary>C# 에이전트가 만든 스냅샷을 Python 서버 계약 테스트가 읽도록 파일로 내보낸다(SWINV_CONTRACT_OUT 디렉터리가 있을 때만).</summary>
public class ContractEmitTests
{
    [Fact]
    public void Emit_windows_snapshots_for_the_python_server_contract_test()
    {
        var dir = Environment.GetEnvironmentVariable("SWINV_CONTRACT_OUT");
        if (string.IsNullOrEmpty(dir)) return;
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "snapshot.windows.json"), SnapshotJson.Serialize(WindowsFixture.Snapshot(Fx.Now)));
        File.WriteAllText(Path.Combine(dir, "snapshot.windows.v2.json"), SnapshotJson.Serialize(WindowsFixture.Snapshot(Fx.Now.AddHours(1), second: true)));
        File.WriteAllText(Path.Combine(dir, "snapshot.windows.restricted.json"), SnapshotJson.Serialize(WindowsFixture.Snapshot(Fx.Now.AddHours(1), restricted: true)));
    }
}

/// <summary>실제로 떠 있는 Python 서버에 등록하고 스냅샷을 올린다(SWINV_E2E_SERVER·SWINV_E2E_TOKEN 이 있을 때만).
/// 등록 토큰은 여러 서버가 함께 쓰는 것이라, 교환한 토큰이 아니면 서버가 수집을 거부한다. 저장된 내용은 호출한 스크립트가 서버 API 로 확인한다.</summary>
public class ServerInteropTests : IDisposable
{
    private readonly AgentHost _host = new(registry: false);
    public void Dispose() => _host.Dispose();

    [Fact]
    public void Enroll_with_a_real_server_then_deliver_snapshots_with_the_exchanged_token()
    {
        var url = Environment.GetEnvironmentVariable("SWINV_E2E_SERVER");
        var shared = Environment.GetEnvironmentVariable("SWINV_E2E_TOKEN");
        if (string.IsNullOrEmpty(url) || string.IsNullOrEmpty(shared)) return;
        _host.Registry.Add(@"SOFTWARE\Microsoft\Cryptography", 64, new() { ["MachineGuid"] = WindowsFixture.HostId });
        _host.Env["SWINV_ALLOW_INSECURE_HTTP"] = "true";
        var file = Path.Combine(_host.Dir, "token");
        var config = _host.Config(new { server_url = url, token_file = file });

        _host.Stdin = shared;
        Assert.True(_host.Run("enroll", "--token-stdin", "--config", config) == 0, _host.Err);
        File.WriteAllText(file, _host.Out);
        Assert.NotEqual(shared, AgentToken.ReadFile(file));
        using (var transport = new Delivery(url, AgentToken.ReadFile(file)))
        {
            Assert.Equal(SendOutcome.Sent, transport.Send(WindowsFixture.Snapshot(Fx.Now)));
            Assert.Equal(SendOutcome.Sent, transport.Send(WindowsFixture.Snapshot(Fx.Now.AddHours(1), second: true)));
        }
        Assert.True(_host.Run("enroll", "--token-stdin", "--config", config) == 0, _host.Err);      // 다시 설치해도 같은 토큰을 쓴다
        Assert.Equal(AgentToken.ReadFile(file), _host.Out.Trim());

        using var other = new Delivery(url, shared);
        Assert.Throws<TokenRejectedException>(() => other.Send(WindowsFixture.Snapshot(Fx.Now.AddHours(2))));
        File.Delete(file);
        Assert.Equal(4, _host.Run("enroll", "--token-stdin", "--config", config));                  // 쓰고 있는 토큰이 있으면 자리를 빼앗지 못한다
        Assert.Contains("이미 등록된 서버입니다", _host.Err);
    }

    private sealed class Delivery(string url, string token) : IDisposable
    {
        private readonly ServerApi _api = new(new Uri(url), new SystemHttpClient(), TimeSpan.FromSeconds(30), () => DateTimeOffset.UtcNow, new Redactor());
        public SendOutcome Send(Snapshot snapshot) => new HttpsTransport(_api, token).Send(snapshot);
        public void Dispose() => _api.Dispose();
    }
}
