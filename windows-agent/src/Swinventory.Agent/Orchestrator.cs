using System.Globalization;
using Swinventory.Agent.Collectors;
using Swinventory.Agent.Models;
using Swinventory.Agent.Runtime;

namespace Swinventory.Agent;

/// <summary>플랫폼별 수집기 조합과 host_id 제공자(추상 팩토리).</summary>
public interface IPlatformProfile
{
    string HostId();
    IReadOnlyList<ICollector> Collectors();

    /// <summary>설정으로 꺼서 Collectors 에 없는 수집기의 이름. 서버가 그 수집기의 옛 데이터를 비운다.</summary>
    IReadOnlyList<string> DisabledCollectors();
}

/// <param name="projectScanRoots">관리자가 정한 프로젝트 스캔 경로. null 이면 defaultScanRoots 를 훑고, 빈 목록이면 스캔을 끈다.</param>
/// <param name="trace">수집하며 건너뛴 경로를 남길 곳.</param>
public sealed class WindowsProfile(IRegistryReader registry, ICommandRunner runner, INetworkProbe probe, IDirectoryScanner directories,
    IReadOnlyList<string>? projectScanRoots, IReadOnlyList<string> defaultScanRoots, Action<string>? trace = null) : IPlatformProfile
{
    private readonly bool _scansProjects = projectScanRoots is not { Count: 0 };

    public string HostId()
    {
        var guid = registry.Values(WindowsKeys.Cryptography, 64) is { } v && v.TryGetValue("MachineGuid", out var o) ? Convert.ToString(o, CultureInfo.InvariantCulture)?.Trim() : null;
        return string.IsNullOrEmpty(guid) ? throw new InvalidOperationException($"MachineGuid 를 읽지 못했습니다. {WindowsKeys.Remedy(WindowsKeys.Cryptography)}") : guid;
    }

    public IReadOnlyList<ICollector> Collectors()
    {
        var collectors = new List<ICollector>
        {
            new WinOs(registry), new WinKernel(registry),
            new WinRegistrySoftware(registry), new WinHotfixSoftware(runner),
            new WinInterfaces(probe), new WinPorts(probe), new WinHardware(runner),
        };
        if (_scansProjects) collectors.Add(new ProjectDependencySoftware(directories, projectScanRoots, defaultScanRoots, trace));
        return collectors;
    }

    public IReadOnlyList<string> DisabledCollectors() => _scansProjects ? [] : [ProjectDependencySoftware.CollectorName];
}

/// <summary>프로필의 수집기를 모두 실행해 Snapshot 을 조립한다. 수집기 하나가 실패해도 나머지는 계속한다.</summary>
public sealed class SnapshotOrchestrator(IPlatformProfile profile, Func<DateTimeOffset> clock, Func<string> hostname, string agentVersion)
{
    public Snapshot Collect()
    {
        var snapshot = new Snapshot
        {
            HostId = profile.HostId(),
            Hostname = hostname(),
            // 서버는 (host_id, collected_at) 으로 중복을 판정한다. 소수 초는 0 이 아닐 때만 붙는다(.FFFFFFF)
            CollectedAt = clock().ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFFzzz", CultureInfo.InvariantCulture),
            AgentVersion = agentVersion,
            Disabled = [.. profile.DisabledCollectors()],
        };
        var builder = new SnapshotBuilder();
        foreach (var collector in profile.Collectors())
        {
            CollectorResult result;
            try { result = collector.Collect(builder); }
            catch (Exception ex) { result = new CollectorResult(collector.Name, false, $"{ex.GetType().Name}: {ex.Message}"); }   // 수집기 구현이 예외를 새어 보내도 격리한다
            if (!result.Ok)
            {
                snapshot.Errors[result.Name] = result.Error ?? "unknown error";
                continue;
            }
            snapshot.Collected.Add(result.Name);
            if (result.Warning is { } skipped) snapshot.Warnings[result.Name] = skipped;
            if (result.Truncated) snapshot.Truncated.Add(result.Name);
        }
        snapshot.Os = builder.Os;
        snapshot.Kernel = builder.Kernel;
        snapshot.Packages = builder.Packages;
        snapshot.Interfaces = builder.Interfaces;
        snapshot.Ports = builder.Ports;
        snapshot.Hardware = builder.Hardware;
        return snapshot;
    }
}
