using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Swinventory.Agent.Models;
using Swinventory.Agent.Runtime;

namespace Swinventory.Agent.Collectors;

public static class WindowsKeys
{
    public const string Uninstall = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    public const string CurrentVersion = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    public const string Cryptography = @"SOFTWARE\Microsoft\Cryptography";
    public const string RebootPending = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending";
    public const string RebootRequired = @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired";

    /// <summary>키를 읽지 못해 실패했을 때 관리자가 할 일.</summary>
    public static string Remedy(string key) => $@"에이전트 계정이 HKLM\{key} 키를 읽을 수 있는지 확인하세요.";
}

public static class WindowsCommands
{
    // 이름만으로 실행하면 현재 폴더에 놓인 powershell.exe 가 먼저 실행될 수 있다
    private static readonly string PowerShellPath = Environment.SystemDirectory + @"\WindowsPowerShell\v1.0\powershell.exe";

    // Win32_Product(WMI)는 느리고 MSI 복구를 유발하므로 쓰지 않는다.
    public static readonly IReadOnlyList<string> Hotfix =
        PowerShell("$ErrorActionPreference='Stop'; ConvertTo-Json -InputObject @(Get-HotFix | Select-Object HotFixID) -Compress");

    public static IReadOnlyList<string> PowerShell(string script) => new[]
    {
        PowerShellPath, "-NoProfile", "-NonInteractive", "-Command", $"[Console]::OutputEncoding=[Text.Encoding]::UTF8; {script}",
    };
}

/// <summary>수집기가 결과를 담는 곳. 성공한 수집기만 값을 채운다.</summary>
public sealed class SnapshotBuilder
{
    public OsInfo? Os { get; set; }
    public KernelInfo? Kernel { get; set; }
    public List<PackageRecord> Packages { get; } = new();
    public List<NetworkInterfaceInfo> Interfaces { get; } = new();
    public List<ListeningPort> Ports { get; } = new();
    public HardwareInfo? Hardware { get; set; }
}

/// <param name="Warning">성공했지만 일부를 건너뛴 이유(부분 수집).</param>
/// <param name="Truncated">무엇이 빠졌는지가 회차마다 달라 이전 회차와 비교할 수 없다.</param>
public sealed record CollectorResult(string Name, bool Ok, string? Error, string? Warning = null, bool Truncated = false);

public interface ICollector
{
    string Name { get; }
    CollectorResult Collect(SnapshotBuilder builder);
}

/// <summary>Parse 의 결과. 일부를 건너뛰었으면 Warning 에 이유를 적는다. Truncated 의 뜻은 CollectorResult 와 같다.</summary>
public readonly record struct Parsed<T>(T Value, string? Warning = null, bool Truncated = false)
{
    public static implicit operator Parsed<T>(T value) => new(value);
}

/// <summary>템플릿 메서드: Run(외부 접근) → Parse(순수 변환) → Contribute(결과 반영). 어떤 예외도 실패 결과로 바꿔 다른 수집기를 막지 않는다.</summary>
public abstract class CollectorBase<TRaw, TValue> : ICollector
{
    public abstract string Name { get; }
    protected abstract TRaw Run();
    protected abstract Parsed<TValue> Parse(TRaw raw);
    protected abstract void Contribute(SnapshotBuilder builder, TValue value);

    public CollectorResult Collect(SnapshotBuilder builder)
    {
        try
        {
            var (value, warning, truncated) = Parse(Run());   // 반영은 성공이 확정된 뒤에만(실패한 수집기의 값이 남지 않게)
            Contribute(builder, value);
            return new CollectorResult(Name, true, null, warning, truncated);
        }
        catch (Exception ex)
        {
            return new CollectorResult(Name, false, $"{ex.GetType().Name}: {ex.Message}");
        }
    }
}

/// <summary>건너뛴 것을 사유별로 센다. 사유는 늘 reasons 의 순서로 적는다.</summary>
internal sealed class Skipped(params string[] reasons)
{
    private readonly int[] _counts = new int[reasons.Length];
    private readonly List<string> _limits = new();   // 걸린 순서대로 한 번씩

    public void Add(string reason, int count = 1) => _counts[Array.IndexOf(reasons, reason)] += count;

    public void Stop(string limit)
    {
        if (!_limits.Contains(limit)) _limits.Add(limit);
    }

    /// <summary>부분 수집 사유. 건너뛴 것이 없으면 null.</summary>
    public string? Summary()
    {
        var parts = reasons.Zip(_counts).Where(pair => pair.Second > 0).Select(pair => $"{pair.First} {pair.Second}개").ToList();
        parts.AddRange(_limits.Select(limit => $"{limit}에서 멈춤"));
        return parts.Count > 0 ? string.Join(", ", parts) : null;
    }

    /// <summary>얻은 것과 부분 수집 사유. 하나도 얻지 못한 것을 성공으로 알리면 서버는 모두 제거된 것으로 보므로 실패로 바꾼다.</summary>
    /// <param name="remedy">실패했을 때 관리자가 할 일.</param>
    public Parsed<List<PackageRecord>> Rest(List<PackageRecord> packages, string remedy) =>
        packages.Count == 0 && Summary() is { } reason ? throw new InvalidOperationException($"하나도 읽지 못했습니다({reason}). {remedy}") : new(packages, Summary());
}

internal static class Values
{
    /// <summary>값이 없으면 빈 문자열, 글자나 정수가 아니면(REG_BINARY·REG_MULTI_SZ) null.
    /// 글자는 레지스트리 편집기처럼 첫 NUL 까지만 본다. .NET 은 설치 프로그램이 그 뒤에 남긴 쓰레기까지 돌려준다.</summary>
    public static string? Str(IReadOnlyDictionary<string, object?> v, string key) => v.GetValueOrDefault(key) switch
    {
        null => "",
        string text => text.Split('\0')[0].Trim(),
        int or long => Convert.ToString(v[key], CultureInfo.InvariantCulture),
        _ => null,
    };
}

public abstract class SoftwareCollector<TRaw> : CollectorBase<TRaw, List<PackageRecord>>
{
    protected abstract string Source { get; }
    public override string Name => $"software.{Source}";
    protected override void Contribute(SnapshotBuilder b, List<PackageRecord> value) => b.Packages.AddRange(value);
}

/// <param name="Entries">프로그램 목록의 항목. 그중 읽지 못한 것은 Unreadable 로 센다.</param>
public sealed record UninstallEntries(IReadOnlyList<(string Arch, string Key, IReadOnlyDictionary<string, object?> Values)> Entries, int Unreadable);

public sealed class WinRegistrySoftware(IRegistryReader registry) : SoftwareCollector<UninstallEntries>
{
    protected override string Source => "win_registry";
    private const string Unreadable = "읽지 못한 설치 항목", Unusable = "이름이나 버전이 올바르지 않은 설치 항목";
    private const int MaxName = 512, MaxVersion = 256;   // 서버가 받는 길이
    private static readonly (int View, string Arch)[] Views = { (64, "x64"), (32, "x86") };
    private static readonly HashSet<string> UpdateTypes = new(StringComparer.OrdinalIgnoreCase)
        { "update", "hotfix", "security update", "update rollup", "service pack", "critical update" };
    private static readonly Regex KbKey = new(@"^KB\d+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    protected override UninstallEntries Run()
    {
        var entries = new List<(string, string, IReadOnlyDictionary<string, object?>)>();
        var unreadable = 0;
        foreach (var (view, arch) in Views)
            foreach (var key in registry.SubKeys(WindowsKeys.Uninstall, view))
                try
                {
                    if (registry.Values($@"{WindowsKeys.Uninstall}\{key}", view) is { } values) entries.Add((arch, key, values));
                }
                catch (Exception ex) when (AccessFailure.Is(ex)) { unreadable++; }
        return new UninstallEntries(entries, unreadable);
    }

    protected override Parsed<List<PackageRecord>> Parse(UninstallEntries raw)
    {
        var skipped = new Skipped(Unreadable, Unusable);
        skipped.Add(Unreadable, raw.Unreadable);
        var seen = new Dictionary<(string, string, string), PackageRecord>();
        foreach (var (arch, key, values) in raw.Entries)
        {
            var (name, version) = (Values.Str(values, "DisplayName"), Values.Str(values, "DisplayVersion"));
            if (name is "") continue;
            if (Values.Str(values, "SystemComponent") is "1" || Values.Str(values, "ParentKeyName") is not "") continue;
            if (UpdateTypes.Contains(Values.Str(values, "ReleaseType") ?? "") || KbKey.IsMatch(key)) continue;   // 업데이트 항목은 핫픽스 수집기가 맡는다
            if (name is { Length: <= MaxName } && version is { Length: <= MaxVersion })
                seen.TryAdd((name, version, arch), new PackageRecord(Source, name, version, arch, "application", "unknown"));
            else skipped.Add(Unusable);
        }
        return skipped.Rest(seen.Values.ToList(), WindowsKeys.Remedy(WindowsKeys.Uninstall));
    }
}

public sealed class WinHotfixSoftware(ICommandRunner runner) : SoftwareCollector<string>
{
    protected override string Source => "win_hotfix";
    private const string Unrecognized = "형식이 다른 핫픽스 항목";

    protected override string Run()
    {
        var res = runner.Run(WindowsCommands.Hotfix, TimeSpan.FromSeconds(120));
        if (res.ExitCode != 0 || !string.IsNullOrWhiteSpace(res.Stderr))
            throw new InvalidOperationException($"핫픽스를 조회하지 못했습니다(종료 코드 {res.ExitCode}): {(res.Stderr.Length > 0 ? res.Stderr : res.Stdout).Trim()}");
        return res.Stdout;
    }

    protected override Parsed<List<PackageRecord>> Parse(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return new List<PackageRecord>();
        using var doc = JsonDocument.Parse(raw.Trim());
        // PowerShell 은 1건이면 객체, 여러 건이면 배열을 낸다
        var items = doc.RootElement.ValueKind == JsonValueKind.Array ? doc.RootElement.EnumerateArray().ToList() : new List<JsonElement> { doc.RootElement };
        var skipped = new Skipped(Unrecognized);
        var ids = new List<string>();
        foreach (var item in items)
            if (item.ValueKind == JsonValueKind.Object && item.TryGetProperty("HotFixID", out var id) && id.ValueKind is JsonValueKind.String or JsonValueKind.Null)
                ids.Add(id.GetString()?.Trim() ?? "");
            else skipped.Add(Unrecognized);
        return skipped.Rest(ids.Where(id => id.Length > 0).Distinct().Select(id => new PackageRecord(Source, id, "", "", "os", "unknown")).ToList(),
            "이 서버에서 Get-HotFix 의 출력을 확인하세요.");
    }
}

/// <param name="Version">CurrentVersion 키의 값. 키가 없으면 null.</param>
/// <param name="Reboot">판정할 수 없으면 null.</param>
public sealed record KernelValues(IReadOnlyDictionary<string, object?>? Version, bool? Reboot);

public sealed class WinKernel(IRegistryReader registry) : CollectorBase<KernelValues, KernelInfo>
{
    public override string Name => "kernel";

    protected override KernelValues Run() => new(registry.Values(WindowsKeys.CurrentVersion), RebootRequired());

    /// <summary>재부팅을 기다린다는 표시가 하나라도 있으면 참이다. 읽지 못한 표시가 있으면 없다고 할 수 없어 null 이다.</summary>
    private bool? RebootRequired()
    {
        bool? required = false;
        foreach (var marker in new[] { WindowsKeys.RebootPending, WindowsKeys.RebootRequired })
            try
            {
                if (registry.KeyExists(marker)) return true;
            }
            catch (Exception ex) when (AccessFailure.Is(ex)) { required = null; }
        return required;
    }

    protected override Parsed<KernelInfo> Parse(KernelValues raw)
    {
        string? Value(string name) => raw.Version is null ? null : Values.Str(raw.Version, name);
        // 2012 R2 까지는 CurrentVersion 만 있고, Windows 10 부터 CurrentVersion 은 6.3 에 멈춰 있다
        string?[] release = Value("CurrentMajorVersionNumber") is "" ? [Value("CurrentVersion")] : [Value("CurrentMajorVersionNumber"), Value("CurrentMinorVersionNumber")];
        string?[] build = [.. release, Value("CurrentBuildNumber")];
        if (build.Any(string.IsNullOrEmpty)) throw new InvalidOperationException($"Windows 버전을 읽지 못했습니다. {WindowsKeys.Remedy(WindowsKeys.CurrentVersion)}");
        // UBR 이 없을 때 0 으로 채우면 패치를 하나도 하지 않은 서버로 보인다
        var running = string.Join('.', build.Append(Value("UBR")).Where(part => !string.IsNullOrEmpty(part)));
        return new KernelInfo(running, new[] { running }, raw.Reboot);
    }

    protected override void Contribute(SnapshotBuilder b, KernelInfo value) => b.Kernel = value;
}

public sealed partial class WinOs(IRegistryReader registry) : CollectorBase<IReadOnlyDictionary<string, object?>?, OsInfo>
{
    private const int FirstWindows11Build = 22000;
    [GeneratedRegex(@"^Windows 10\b")] private static partial Regex Windows10();

    public override string Name => "os";
    protected override IReadOnlyDictionary<string, object?>? Run() => registry.Values(WindowsKeys.CurrentVersion);

    protected override Parsed<OsInfo> Parse(IReadOnlyDictionary<string, object?>? raw)
    {
        if (raw is not { Count: > 0 }) throw new InvalidOperationException($"Windows 의 이름을 읽지 못했습니다. {WindowsKeys.Remedy(WindowsKeys.CurrentVersion)}");
        string First(params string[] names) => names.Select(name => Values.Str(raw, name)).FirstOrDefault(text => !string.IsNullOrEmpty(text)) ?? "";
        var name = First("ProductName") is { Length: > 0 } product ? product : "Windows";
        // 레지스트리에는 Windows 11 도 Windows 10 으로 적혀 있다
        if (int.TryParse(First("CurrentBuildNumber"), NumberStyles.None, CultureInfo.InvariantCulture, out var build) && build >= FirstWindows11Build)
            name = Windows10().Replace(name, "Windows 11");
        return new OsInfo("windows", name, First("DisplayVersion", "ReleaseId", "CurrentBuildNumber"));
    }

    protected override void Contribute(SnapshotBuilder b, OsInfo value) => b.Os = value;
}

internal static class NetUtil
{
    /// <summary>스코프 ID 제거, IPv4 매핑 주소(::ffff:a.b.c.d)는 IPv4 로 정규화.</summary>
    public static IPAddress Parse(string ip)
    {
        var address = IPAddress.Parse(ip.Split('%')[0]);
        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    }

    public static bool IsLinkLocal(IPAddress ip) =>
        ip.AddressFamily == AddressFamily.InterNetworkV6 ? ip.IsIPv6LinkLocal : ip.GetAddressBytes() is [169, 254, ..];

    public static string Mac(byte[]? bytes) =>
        bytes is { Length: 6 } && bytes.Any(b => b != 0) ? string.Join(':', bytes.Select(b => b.ToString("x2", CultureInfo.InvariantCulture))) : "";
}

public sealed class WinInterfaces(INetworkProbe probe) : CollectorBase<IReadOnlyList<ProbeInterface>, List<NetworkInterfaceInfo>>
{
    private const int MaxName = 64;   // 서버가 받는 길이

    public override string Name => "network.interfaces";
    protected override IReadOnlyList<ProbeInterface> Run() => probe.Interfaces();

    /// <summary>Hyper-V 가 짓는 "vEthernet (어댑터 설명 - Virtual Switch)" 는 서버가 받는 길이를 넘기 쉽고, 넘으면 서버가 그 인터페이스를 주소째 버린다.
    /// 앞부분이 같은 이름끼리 하나로 합쳐지지 않게 줄인 이름 뒤에 해시를 붙인다.</summary>
    private static string Shorten(string name) =>
        name.Length <= MaxName ? name : $"{name[..(MaxName - 9)]}~{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(name)))[..8]}";

    /// <summary>Windows 는 어댑터에 붙은 필터 드라이버(WFP, QoS 등)도 "어댑터-필터 이름-0000" 이라는 장치로 함께 내준다. 어댑터 하나가 넷으로 보이고 MAC 이 바뀔 때 이벤트도 넷이 된다.</summary>
    private static bool IsFilterOn(ProbeInterface adapter, ProbeInterface pi) =>
        pi.Name.Length > adapter.Name.Length + "-".Length + "-0000".Length && pi.Name.StartsWith(adapter.Name + "-", StringComparison.Ordinal)
        && pi.Name[^5] == '-' && pi.Name[^4..].All(char.IsAsciiDigit) && NetUtil.Mac(pi.Mac) == NetUtil.Mac(adapter.Mac);

    protected override Parsed<List<NetworkInterfaceInfo>> Parse(IReadOnlyList<ProbeInterface> raw)
    {
        var result = new List<NetworkInterfaceInfo>();
        foreach (var pi in raw)
        {
            if (pi.InterfaceType == "Loopback") continue;
            // 바뀌지 않는 전역 주소만(루프백·링크 로컬은 식별 정보가 아니고, 임시 주소는 바뀔 때마다 변경 이력이 쌓인다). IPv4 먼저, 같은 체계 안에서는 숫자순
            var addresses = pi.Addresses.Where(a => !a.Temporary).Select(a => (Ip: NetUtil.Parse(a.Ip), a.PrefixLength))
                .Where(a => !IPAddress.IsLoopback(a.Ip) && !NetUtil.IsLinkLocal(a.Ip))
                .OrderBy(a => a.Ip.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).ThenBy(a => Convert.ToHexString(a.Ip.GetAddressBytes()))
                .Select(a => $"{a.Ip}/{a.PrefixLength}").ToList();
            var mac = NetUtil.Mac(pi.Mac);
            if (mac.Length == 0 && addresses.Count == 0) continue;     // MAC 도 주소도 없는 가상 장치(isatap 등)는 식별 정보가 없는 잡음
            if (addresses.Count == 0 && raw.Any(adapter => IsFilterOn(adapter, pi))) continue;
            var state = pi.Status switch { "Up" => "up", "Down" or "NotPresent" or "LowerLayerDown" => "down", _ => "unknown" };
            result.Add(new NetworkInterfaceInfo(Shorten(pi.Name), mac, state, addresses));
        }
        return result.OrderBy(i => i.Name, StringComparer.Ordinal).ToList();
    }

    protected override void Contribute(SnapshotBuilder b, List<NetworkInterfaceInfo> value) => b.Interfaces.AddRange(value);
}

public sealed class WinPorts(INetworkProbe probe, int ephemeralStart = 49152) : CollectorBase<(IReadOnlyList<ProbeEndpoint> Tcp, IReadOnlyList<ProbeEndpoint> Udp), List<ListeningPort>>
{
    // 서버가 한 번에 받는 수. 포트는 누구나 열 수 있어, 다 보내면 한 사용자가 본문의 한도를 넘겨 이 서버의 수집 전체를 막는다.
    private const int Most = 20_000;

    public override string Name => "network.ports";
    protected override (IReadOnlyList<ProbeEndpoint> Tcp, IReadOnlyList<ProbeEndpoint> Udp) Run() => (probe.TcpListeners(), probe.UdpListeners());

    protected override Parsed<List<ListeningPort>> Parse((IReadOnlyList<ProbeEndpoint> Tcp, IReadOnlyList<ProbeEndpoint> Udp) raw)
    {
        var found = new HashSet<ListeningPort>();
        foreach (var e in raw.Tcp) found.Add(new ListeningPort("tcp", e.Port, NetUtil.Parse(e.Address).ToString()));
        // UDP 는 '리슨' 개념이 없다: 시스템이 클라이언트 소켓에 임시로 나눠주는 동적 포트 범위는 서비스가 아니라 제외한다(TCP 리스너는 실제 서비스라 유지)
        foreach (var e in raw.Udp.Where(e => e.Port < ephemeralStart)) found.Add(new ListeningPort("udp", e.Port, NetUtil.Parse(e.Address).ToString()));
        var ports = found.OrderBy(p => p.Proto, StringComparer.Ordinal).ThenBy(p => p.Port).ThenBy(p => p.Bind, StringComparer.Ordinal).Take(Most).ToList();
        if (found.Count <= Most) return ports;
        return new(ports, $"열린 포트 {found.Count}개 가운데 {Most}개만 보냄", Truncated: true);   // 뒤로 밀려난 포트가 닫힌 것은 아니다
    }

    protected override void Contribute(SnapshotBuilder b, List<ListeningPort> value) => b.Ports.AddRange(value);
}
