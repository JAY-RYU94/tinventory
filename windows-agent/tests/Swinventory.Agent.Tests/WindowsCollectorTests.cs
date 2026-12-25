using System.Security;
using System.Text.Json;
using Swinventory.Agent.Collectors;
using Swinventory.Agent.Models;
using Swinventory.Agent.Runtime;

namespace Swinventory.Agent.Tests;

public class WindowsCollectorTests
{
    private static (CollectorResult Result, SnapshotBuilder Builder) Run(ICollector c)
    {
        var b = new SnapshotBuilder();
        return (c.Collect(b), b);
    }

    private static Dictionary<string, object?> V(params (string, object?)[] kv) => kv.ToDictionary(x => x.Item1, x => x.Item2);

    // --- 레지스트리 소프트웨어 --------------------------------------------------

    private static FakeRegistry UninstallRegistry()
    {
        var u = WindowsKeys.Uninstall;
        return new FakeRegistry()
            .Add(u, 64)
            .Add(u + @"\{A}", 64, V(("DisplayName", "Git"), ("DisplayVersion", "2.45.0")))
            .Add(u + @"\{B}", 64, V(("DisplayName", "Hidden Comp"), ("SystemComponent", 1)))
            .Add(u + @"\{C}", 64, V(("DisplayName", "OS Part"), ("ParentKeyName", "OperatingSystem")))
            .Add(u + @"\KB5034441", 64, V(("DisplayName", "Security Update for Windows (KB5034441)"), ("ReleaseType", "Security Update")))
            .Add(u + @"\{E}", 64, V(("DisplayVersion", "1.0")))                                   // DisplayName 없음
            .Add(u, 32)
            .Add(u + @"\{D}", 32, V(("DisplayName", "Legacy Tool"), ("DisplayVersion", "1.0")))
            .Add(u + @"\{A2}", 32, V(("DisplayName", "Git"), ("DisplayVersion", "2.45.0")));
    }

    [Fact]
    public void Registry_software_filters_system_components_updates_and_tags_architecture()
    {
        var c = new WinRegistrySoftware(UninstallRegistry());
        var (res, b) = Run(c);
        Assert.Equal("software.win_registry", c.Name);
        Assert.True(res.Ok);
        Assert.Equal(new[] { ("Git", "2.45.0", "x64"), ("Git", "2.45.0", "x86"), ("Legacy Tool", "1.0", "x86") },
            b.Packages.OrderBy(p => p.Name).ThenBy(p => p.Arch).Select(p => (p.Name, p.Version, p.Arch)));
        Assert.All(b.Packages, p => Assert.Equal(("win_registry", "application"), (p.Source, p.PackageType)));   // 서버는 이 종류로 승인 대상을 가린다
    }

    [Fact]
    public void Updates_are_recognized_by_either_their_type_or_their_key()
    {
        var u = WindowsKeys.Uninstall;
        var reg = new FakeRegistry().Add(u, 64)
            .Add(u + @"\{1}", 64, V(("DisplayName", "Update for Office"), ("ReleaseType", "UPDATE")))
            .Add(u + @"\kb2999226", 64, V(("DisplayName", "Universal C Runtime")))
            .Add(u + @"\KBTool", 64, V(("DisplayName", "KB Tool"), ("ReleaseType", "Release")));
        Assert.Equal(new[] { "KB Tool" }, Run(new WinRegistrySoftware(reg)).Builder.Packages.Select(p => p.Name));
    }

    [Fact]
    public void Registry_software_dedupes_identical_entries_but_keeps_every_version_and_handles_dword_flags_of_any_numeric_type()
    {
        var u = WindowsKeys.Uninstall;
        var reg = new FakeRegistry().Add(u, 64)
            .Add(u + @"\{1}", 64, V(("DisplayName", "Same"), ("DisplayVersion", "1")))
            .Add(u + @"\{2}", 64, V(("DisplayName", "Same"), ("DisplayVersion", "1")))
            .Add(u + @"\{3}", 64, V(("DisplayName", "Same"), ("DisplayVersion", "2")))        // 나란히 설치된 다른 버전
            .Add(u + @"\{4}", 64, V(("DisplayName", "Sys"), ("SystemComponent", 1L)));      // long/int 어느 쪽이든
        var (_, b) = Run(new WinRegistrySoftware(reg));
        Assert.Equal(new[] { ("Same", "1"), ("Same", "2") }, b.Packages.Select(p => (p.Name, p.Version)));
    }

    [Fact]
    public void One_unreadable_entry_does_not_hide_the_other_programs()
    {
        var u = WindowsKeys.Uninstall;
        foreach (var error in new Exception[] { new SecurityException("denied"), new UnauthorizedAccessException("denied"), new IOException("키가 삭제되었다") })
        {
            var (res, b) = Run(new WinRegistrySoftware(UninstallRegistry().Deny(u + @"\{X}", 64, error)));
            Assert.True(res.Ok, res.Error);
            Assert.Equal(3, b.Packages.Count);
            Assert.Equal("읽지 못한 설치 항목 1개", res.Warning);
        }
    }

    [Fact]
    public void Entries_with_unusable_names_or_versions_are_dropped_alone()
    {
        var u = WindowsKeys.Uninstall;
        var reg = new FakeRegistry().Add(u, 64)
            .Add(u + @"\{1}", 64, V(("DisplayName", new string('a', 512)), ("DisplayVersion", new string('1', 256))))
            .Add(u + @"\{2}", 64, V(("DisplayName", new string('b', 513))))
            .Add(u + @"\{3}", 64, V(("DisplayName", "LongVersion"), ("DisplayVersion", new string('1', 257))))
            .Add(u + @"\{4}", 64, V(("DisplayName", new byte[] { 1, 2 })))                      // REG_BINARY
            .Add(u + @"\{5}", 64, V(("DisplayName", "ListVersion"), ("DisplayVersion", new[] { "1", "2" })))   // REG_MULTI_SZ
            .Add(u + @"\{6}", 64, V(("DisplayName", "Numbered"), ("DisplayVersion", 7)));        // REG_DWORD
        var (res, b) = Run(new WinRegistrySoftware(reg));
        Assert.True(res.Ok, res.Error);
        Assert.Equal(new[] { (512, 256), ("Numbered".Length, 1) }, b.Packages.Select(p => (p.Name.Length, p.Version.Length)));
        Assert.Equal("이름이나 버전이 올바르지 않은 설치 항목 4개", res.Warning);
    }

    [Fact]
    public void Registry_text_ends_at_the_first_nul_like_regedit_shows_it()
    {
        // .NET 은 설치 프로그램이 NUL 뒤에 남긴 쓰레기까지 돌려준다. 서버는 NUL 만 지우므로 이름과 붙어 버린다
        var u = WindowsKeys.Uninstall;
        var reg = new FakeRegistry().Add(u, 64)
            .Add(u + @"\{1}", 64, V(("DisplayName", "Tool \0garbage"), ("DisplayVersion", "1.0\0" + new string('x', 256))))
            .Add(u + @"\{2}", 64, V(("DisplayName", "\0garbage")));                              // 이름이 없는 항목이다
        var (res, b) = Run(new WinRegistrySoftware(reg));
        Assert.Equal(new[] { ("Tool", "1.0") }, b.Packages.Select(p => (p.Name, p.Version)));
        Assert.Null(res.Warning);
    }

    [Fact]
    public void Programs_that_cannot_be_read_at_all_are_a_failure_not_an_empty_list()
    {
        // 0건을 성공으로 알리면 서버는 프로그램이 모두 제거된 것으로 본다
        var u = WindowsKeys.Uninstall;
        Assert.Contains($@"하나도 읽지 못했습니다(읽지 못한 설치 항목 2개). 에이전트 계정이 HKLM\{u}", Run(new WinRegistrySoftware(new FakeRegistry().Add(u, 64).Deny(u + @"\{A}").Deny(u + @"\{B}"))).Result.Error);
        Assert.False(Run(new WinRegistrySoftware(new FakeRegistry().Deny(u))).Result.Ok);
        var (res, _) = Run(new WinRegistrySoftware(new FakeRegistry()));
        Assert.True(res.Ok);
        Assert.Null(res.Warning);
    }

    // --- 핫픽스 -----------------------------------------------------------------

    private static WinHotfixSoftware Hotfix(int exit, string stdout, string stderr = "") =>
        new(new FakeCommandRunner().Add(WindowsCommands.Hotfix, exit, stdout, stderr));

    [Fact]
    public void Hotfix_handles_single_object_array_and_empty_output()
    {
        var (r1, b1) = Run(Hotfix(0, "{\"HotFixID\":\"KB5034441\",\"InstalledOn\":null}"));
        Assert.True(r1.Ok);
        Assert.Equal(new[] { ("win_hotfix", "KB5034441", "os") }, b1.Packages.Select(p => (p.Source, p.Name, p.PackageType)));
        var (_, b2) = Run(Hotfix(0, "[{\"HotFixID\":\"KB1\"},{\"HotFixID\":\"KB2\"},{\"HotFixID\":\" KB1 \"}]"));
        Assert.Equal(new[] { "KB1", "KB2" }, b2.Packages.Select(p => p.Name));
        var (r3, b3) = Run(Hotfix(0, "  \n"));
        Assert.True(r3.Ok);
        Assert.Empty(b3.Packages);
    }

    [Fact]
    public void Hotfix_failures_are_reported()
    {
        Assert.False(Run(Hotfix(1, "", "denied")).Result.Ok);
        Assert.False(Run(Hotfix(1, "")).Result.Ok);                                          // 말없이 끝난 것도 핫픽스 0건이 아니다
        Assert.False(Run(Hotfix(0, "", "denied")).Result.Ok);
        Assert.False(Run(Hotfix(0, "not json")).Result.Ok);
        Assert.False(Run(new WinHotfixSoftware(new FakeCommandRunner())).Result.Ok);        // powershell 없음
    }

    [Fact]
    public void Hotfix_items_of_an_unexpected_shape_are_dropped_alone()
    {
        var (res, b) = Run(Hotfix(0, "[{\"HotFixID\":\"KB1\"},null,\"KB2\",{\"HotFixID\":3},{},{\"HotFixID\":null},{\"HotFixID\":\"\"},{\"HotFixID\":\"KB4\"}]"));
        Assert.True(res.Ok, res.Error);
        Assert.Equal(new[] { "KB1", "KB4" }, b.Packages.Select(p => p.Name));
        Assert.Equal("형식이 다른 핫픽스 항목 4개", res.Warning);
        Assert.False(Run(Hotfix(0, "[{\"HotFixID\":{\"value\":\"KB1\"}}]")).Result.Ok);      // 전부 알아보지 못한 것은 핫픽스가 없는 것이 아니다
        var (none, _) = Run(Hotfix(0, "[{\"HotFixID\":null}]"));
        Assert.True(none.Ok);
        Assert.Null(none.Warning);
    }

    // --- 커널·OS ----------------------------------------------------------------

    public static TheoryData<string> VersionCases() => SharedVectors.Names("windows-version-vectors.json");

    [Theory, MemberData(nameof(VersionCases))]
    public void Shared_version_vectors(string name)
    {
        var expected = SharedVectors.Case("windows-version-vectors.json", name);
        var registry = new FakeRegistry();
        if (expected.GetProperty("registry") is { ValueKind: JsonValueKind.Object } values)
            registry.Add(WindowsKeys.CurrentVersion, 64, values.EnumerateObject()
                .ToDictionary(v => v.Name, v => v.Value.ValueKind == JsonValueKind.Number ? v.Value.GetInt32() : (object?)v.Value.GetString()));
        var (os, kernel) = (Run(new WinOs(registry)), Run(new WinKernel(registry)));

        var system = expected.GetProperty("os") is { ValueKind: JsonValueKind.Object } o
            ? new OsInfo("windows", o.GetProperty("name").GetString()!, o.GetProperty("version").GetString()!) : null;
        Assert.Equal(system, os.Builder.Os);
        Assert.Equal(system is not null, os.Result.Ok);
        var running = expected.GetProperty("kernel").GetString();
        Assert.Equal(running is null ? null : new KernelInfo(running, new[] { running }, false), kernel.Builder.Kernel, KernelComparer.Instance);
        Assert.Equal(running is not null, kernel.Result.Ok);
        if (running is null) Assert.Contains("버전을 읽지 못했습니다", kernel.Result.Error);
    }

    [Fact]
    public void A_reboot_marker_that_cannot_be_read_is_unknown_and_does_not_fail_the_collector()
    {
        FakeRegistry Version() => new FakeRegistry().Add(WindowsKeys.CurrentVersion, 64, Cv());
        bool? Reboot(FakeRegistry registry)
        {
            var (res, b) = Run(new WinKernel(registry));
            Assert.True(res.Ok, res.Error);
            return b.Kernel!.RebootRequired;
        }
        Assert.Null(Reboot(Version().Deny(WindowsKeys.RebootPending)));
        Assert.Null(Reboot(Version().Deny(WindowsKeys.RebootRequired)));
        Assert.True(Reboot(Version().Deny(WindowsKeys.RebootPending).Add(WindowsKeys.RebootRequired, 64)));   // 하나라도 있으면 필요하다
        Assert.False(Reboot(Version()));
    }

    private static Dictionary<string, object?> Cv(params (string, object?)[] extra) =>
        V(new (string, object?)[] { ("CurrentMajorVersionNumber", 10), ("CurrentMinorVersionNumber", 0), ("CurrentBuildNumber", "22631"), ("UBR", 3085) }.Concat(extra).ToArray());

    [Fact]
    public void Kernel_version_is_major_minor_build_ubr_and_reboot_keys_are_detected()
    {
        var plain = new FakeRegistry().Add(WindowsKeys.CurrentVersion, 64, Cv());
        var (res, b) = Run(new WinKernel(plain));
        Assert.True(res.Ok);
        Assert.Equal(new KernelInfo("10.0.22631.3085", new[] { "10.0.22631.3085" }, false), b.Kernel, KernelComparer.Instance);
        foreach (var key in new[] { WindowsKeys.RebootPending, WindowsKeys.RebootRequired })
        {
            var reg = new FakeRegistry().Add(WindowsKeys.CurrentVersion, 64, Cv()).Add(key, 64);
            Assert.True(Run(new WinKernel(reg)).Builder.Kernel!.RebootRequired, key);
        }
    }

    [Fact]
    public void Kernel_numbers_may_be_of_any_integer_type_but_a_half_known_version_is_a_failure()
    {
        CollectorResult Kernel(out string? running, params (string, object?)[] values)
        {
            var (res, b) = Run(new WinKernel(new FakeRegistry().Add(WindowsKeys.CurrentVersion, 64, V(values))));
            running = b.Kernel?.Running;
            return res;
        }
        Assert.True(Kernel(out var running, ("CurrentMajorVersionNumber", 10L), ("CurrentMinorVersionNumber", 0), ("CurrentBuildNumber", 19045), ("UBR", 4291L)).Ok);
        Assert.Equal("10.0.19045.4291", running);
        foreach (var broken in new (string, object?)[][]
                 {
                     [("CurrentMajorVersionNumber", 10), ("CurrentVersion", "6.3"), ("CurrentBuildNumber", "19045"), ("UBR", 1)],            // 부 번호만 없다
                     [("CurrentVersion", "6.3"), ("CurrentBuildNumber", new byte[] { 1 }), ("UBR", 1)],
                 })
            Assert.Contains("버전을 읽지 못했습니다", Kernel(out _, broken).Error);
    }

    [Fact]
    public void Kernel_and_os_fail_when_the_version_key_is_missing()
    {
        Assert.False(Run(new WinKernel(new FakeRegistry())).Result.Ok);
        Assert.False(Run(new WinOs(new FakeRegistry())).Result.Ok);
    }

    [Fact]
    public void Os_info_uses_product_name_and_display_version()
    {
        var reg = new FakeRegistry().Add(WindowsKeys.CurrentVersion, 64, Cv(("ProductName", "Windows Server 2022 Standard"), ("DisplayVersion", "21H2")));
        Assert.Equal(new OsInfo("windows", "Windows Server 2022 Standard", "21H2"), Run(new WinOs(reg)).Builder.Os);
        var reg2 = new FakeRegistry().Add(WindowsKeys.CurrentVersion, 64, Cv(("ProductName", "Windows Server 2016 Standard"), ("ReleaseId", "1607")));
        Assert.Equal("1607", Run(new WinOs(reg2)).Builder.Os!.Version);
    }

    [Fact]
    public void Os_values_that_are_not_text_are_treated_as_missing()
    {
        var reg = new FakeRegistry().Add(WindowsKeys.CurrentVersion, 64,
            V(("ProductName", new byte[] { 1, 2 }), ("DisplayVersion", new[] { "a", "b" }), ("ReleaseId", "2009"), ("CurrentBuildNumber", "19045")));
        Assert.Equal(new OsInfo("windows", "Windows", "2009"), Run(new WinOs(reg)).Builder.Os);
    }

    // --- 네트워크(관리형 API 의 Fake) ----------------------------------------------

    private static byte[] Mac(string s) => Convert.FromHexString(s.Replace(":", ""));
    private static ProbeAddress A(string ip, int prefix) => new(ip, prefix);

    private static FakeProbe NetProbe()
    {
        var p = new FakeProbe();
        p.InterfaceList.AddRange(new[]
        {
            new ProbeInterface("Loopback Pseudo-Interface 1", "Loopback", "Up", null, new[] { A("127.0.0.1", 8), A("::1", 128) }),
            new ProbeInterface("Ethernet", "Ethernet", "Up", Mac("00:15:5D:01:02:03"),
                new[] { A("10.1.2.3", 24), A("fe80::1", 64), A("2001:db8::9", 64) }),
            new ProbeInterface("Ethernet 2", "Ethernet", "Down", Mac("00:15:5D:0A:0B:0C"), new[] { A("169.254.1.1", 16) }),
            new ProbeInterface("isatap.{ABC}", "Tunnel", "Down", Array.Empty<byte>(), Array.Empty<ProbeAddress>()),     // 식별 정보 없음
            new ProbeInterface("Teredo Tunneling Pseudo-Interface", "Tunnel", "Up", Convert.FromHexString("00000000000000E0"), Array.Empty<ProbeAddress>()),
            new ProbeInterface("WAN Miniport (IP)", "Ppp", "Up", new byte[6], Array.Empty<ProbeAddress>()),
            new ProbeInterface("Wi-Fi", "Wireless80211", "NotPresent", Mac("AA-BB-CC-DD-EE-FF".Replace("-", ":")), Array.Empty<ProbeAddress>()),
            new ProbeInterface("OpenVPN", "Tunnel", "Unknown", Array.Empty<byte>(), new[] { A("10.8.0.2", 32) }),
        });
        return p;
    }

    [Fact]
    public void An_ipv6_address_that_changes_by_itself_is_not_reported()
    {
        // 주소를 숨기려고 하루쯤 쓰고 바꾸는 임시 주소다. 보내면 바뀔 때마다 IP 변경 이력이 쌓인다. 바뀌지 않는 주소는 따로 있다
        var p = new FakeProbe();
        p.InterfaceList.Add(new ProbeInterface("Ethernet", "Ethernet", "Up", Mac("00:15:5D:01:02:03"),
            new[] { A("2001:db8::a1b2:c3d4:e5f6:708", 64) with { Temporary = true }, A("2001:db8::215:5dff:fe01:203", 64) }));
        Assert.Equal(new[] { "2001:db8::215:5dff:fe01:203/64" }, Assert.Single(Run(new WinInterfaces(p)).Builder.Interfaces).Addresses);
    }

    [Fact]
    public void Virtual_adapters_that_hold_this_hosts_address_are_collected()
    {
        // vEthernet·VPN 은 이 호스트의 주소를 담는다. Linux 의 veth 처럼 컨테이너마다 생기는 장치는 Windows 호스트에 나타나지 않는다
        var names = SharedVectors.Load("interface-vectors.json").GetProperty("windows");
        var p = new FakeProbe();
        foreach (var name in SharedVectors.Strings(names.GetProperty("collected")).Concat(SharedVectors.Strings(names.GetProperty("skipped"))))
            p.InterfaceList.Add(new ProbeInterface(name, "Ethernet", "Up", Mac("00:15:5D:01:02:03"), new[] { A("172.20.0.1", 20) }));
        Assert.Equal(SharedVectors.Strings(names.GetProperty("collected")).Order(StringComparer.Ordinal), Run(new WinInterfaces(p)).Builder.Interfaces.Select(i => i.Name));
    }

    [Fact]
    public void Names_longer_than_the_server_accepts_are_shortened_but_stay_distinct()
    {
        string[] Names(params string[] aliases)
        {
            var p = new FakeProbe();
            foreach (var alias in aliases) p.InterfaceList.Add(new ProbeInterface(alias, "Ethernet", "Up", Mac("00:15:5D:01:02:03"), new[] { A("10.1.2.3", 24) }));
            return Run(new WinInterfaces(p)).Builder.Interfaces.Select(i => i.Name).ToArray();
        }
        // Hyper-V 역할 마법사가 짓는 이름이다. 호스트의 주소는 이 어댑터에 있다
        const string nic = "vEthernet (Broadcom NetXtreme E-Series Advanced Dual-port 10GBASE-T Ethernet Network Daughter Card";
        string[] ports = [nic + " - Virtual Switch)", nic + " #2 - Virtual Switch)"];
        var names = Names(ports);
        Assert.Equal(2, names.Distinct().Count());
        Assert.All(names, name => Assert.StartsWith("vEthernet (Broadcom NetXtreme E-Series Advanced", name));
        Assert.All(names, name => Assert.Equal(64, name.Length));
        // 회차마다, 또는 Python 에이전트와 이름이 다르면 인터페이스가 바뀐 것으로 보인다
        Assert.All(SharedVectors.Load("interface-vectors.json").GetProperty("windows").GetProperty("shortened").EnumerateObject(),
            vector => Assert.Equal([vector.Value.GetString()!], Names(vector.Name)));
        Assert.Equal([new string('a', 64)], Names(new string('a', 64)));
    }

    [Fact]
    public void Interfaces_exclude_loopback_link_local_and_identity_less_tunnels_and_normalize_mac_and_state()
    {
        var c = new WinInterfaces(NetProbe());
        var (res, b) = Run(c);
        Assert.Equal("network.interfaces", c.Name);
        Assert.True(res.Ok);
        Assert.Equal(new[]
        {
            ("Ethernet", "00:15:5d:01:02:03", "up", "10.1.2.3/24,2001:db8::9/64"),
            ("Ethernet 2", "00:15:5d:0a:0b:0c", "down", ""),
            ("OpenVPN", "", "unknown", "10.8.0.2/32"),
            ("Wi-Fi", "aa:bb:cc:dd:ee:ff", "down", ""),
        }, b.Interfaces.Select(i => (i.Name, i.Mac, i.State, string.Join(',', i.Addresses))));
    }

    [Fact]
    public void Loopback_typed_interface_is_excluded_even_if_it_has_a_mac_and_a_global_address()
    {
        // 주소·MAC 필터와 독립적으로 InterfaceType 검사가 동작해야 한다(루프백 유형은 어떤 경우에도 인벤토리 대상이 아니다)
        var p = new FakeProbe();
        p.InterfaceList.Add(new ProbeInterface("odd-loopback", "Loopback", "Up", Mac("AA:BB:CC:00:00:01"), new[] { A("10.9.9.9", 24) }));
        p.InterfaceList.Add(new ProbeInterface("Ethernet", "Ethernet", "Up", Mac("AA:BB:CC:00:00:02"), new[] { A("10.1.1.1", 24) }));
        Assert.Equal(new[] { "Ethernet" }, Run(new WinInterfaces(p)).Builder.Interfaces.Select(i => i.Name));
    }

    [Fact]
    public void Filter_drivers_listed_beside_their_adapter_are_excluded()
    {
        // Windows Server 2022 가 실제로 내준 이름이다. 필터 드라이버마다 어댑터와 MAC 이 같은 장치가 하나씩 더 있다
        const string nic = "7C:ED:8D:22:53:09", nat = "00:15:5D:A8:A8:6E";
        var p = new FakeProbe();
        void Add(string name, string mac, params ProbeAddress[] addresses) => p.InterfaceList.Add(new ProbeInterface(name, "Ethernet", "Up", Mac(mac), addresses));
        Add("Ethernet 3-WFP Native MAC Layer LightWeight Filter-0000", nic);
        Add("Ethernet 3", nic, A("10.1.0.112", 20));
        Add("Ethernet 3-QoS Packet Scheduler-0000", nic);
        Add("Ethernet 3-WFP 802.3 MAC Layer LightWeight Filter-0000", nic, A("fe80::1", 64));
        Add("vEthernet (nat)", nat, A("172.27.208.1", 20));
        Add("vEthernet (nat)-WFP Native MAC Layer LightWeight Filter-0000", nat);
        // 이름만 닮은 어댑터는 남긴다
        Add("Ethernet 3-lab-0001", "7C:ED:8D:22:53:0A");
        Add("Ethernet 3-lab-0002", nic, A("10.9.0.1", 24));
        Add("Ethernet 3-lab-main", nic);
        Add("Ethernet 3-0001", nic);
        Add("Ethernet 3 lab-0004", nic);
        Add("Ethernet 3-lab0005", nic);
        Add("Ethernet 4-lab-0003", nic);
        Add("L1", nat);
        Add("L1-2", nat);
        Assert.Equal(["Ethernet 3", "Ethernet 3 lab-0004", "Ethernet 3-0001", "Ethernet 3-lab-0001", "Ethernet 3-lab-0002", "Ethernet 3-lab-main", "Ethernet 3-lab0005",
                "Ethernet 4-lab-0003", "L1", "L1-2", "vEthernet (nat)"],
            Run(new WinInterfaces(p)).Builder.Interfaces.Select(i => i.Name));
    }

    [Fact]
    public void Ports_are_deduped_sorted_and_udp_ephemeral_ports_are_excluded_but_tcp_is_kept()
    {
        var p = new FakeProbe();
        p.Tcp.AddRange(new[] { new ProbeEndpoint("0.0.0.0", 135), new ProbeEndpoint("::", 135), new ProbeEndpoint("127.0.0.1", 5432),
            new ProbeEndpoint("0.0.0.0", 135), new ProbeEndpoint("0.0.0.0", 55000) });       // 중복·동적 범위 TCP 리스너
        p.Udp.AddRange(new[] { new ProbeEndpoint("0.0.0.0", 123), new ProbeEndpoint("0.0.0.0", 56000), new ProbeEndpoint("fe80::1%6", 5353) });
        var c = new WinPorts(p);
        var (res, b) = Run(c);
        Assert.Equal("network.ports", c.Name);
        Assert.True(res.Ok);
        Assert.Equal(new[] { ("tcp", 135, "0.0.0.0"), ("tcp", 135, "::"), ("tcp", 5432, "127.0.0.1"), ("tcp", 55000, "0.0.0.0"),
            ("udp", 123, "0.0.0.0"), ("udp", 5353, "fe80::1") }, b.Ports.Select(x => (x.Proto, x.Port, x.Bind)));
    }

    [Fact]
    public void Ports_are_cut_to_what_the_server_takes()
    {
        // 잘랐다고 알리지 않으면 서버는 뒤로 밀린 포트를 닫힌 것으로 적는다
        var addresses = Enumerable.Range(1024, 10_001).SelectMany(port => new[] { new ProbeEndpoint("127.0.0.1", port), new ProbeEndpoint("127.0.0.2", port) }).ToList();
        (CollectorResult Result, SnapshotBuilder Builder) Collect(int count)
        {
            var p = new FakeProbe();
            p.Tcp.AddRange(addresses.Take(count));
            return Run(new WinPorts(p));
        }
        var (full, all) = Collect(20_000);
        Assert.Equal((null, false, 20_000), (full.Warning, full.Truncated, all.Ports.Count));
        var (cut, sent) = Collect(20_001);
        Assert.Equal(("열린 포트 20001개 가운데 20000개만 보냄", true), (cut.Warning, cut.Truncated));
        Assert.Equal(all.Ports, sent.Ports);
    }

    [Fact]
    public void Ipv4_mapped_addresses_are_normalized_to_ipv4()
    {
        var p = new FakeProbe();
        p.Tcp.Add(new ProbeEndpoint("::ffff:10.0.0.15", 8080));
        p.Tcp.Add(new ProbeEndpoint("10.0.0.15", 8080));
        Assert.Equal(new[] { ("tcp", 8080, "10.0.0.15") }, Run(new WinPorts(p)).Builder.Ports.Select(x => (x.Proto, x.Port, x.Bind)));
    }

    [Fact]
    public void Probe_failures_become_collector_errors()
    {
        var p = new FakeProbe { Fail = new InvalidOperationException("boom") };
        Assert.False(Run(new WinInterfaces(p)).Result.Ok);
        Assert.False(Run(new WinPorts(p)).Result.Ok);
    }
}

internal sealed class KernelComparer : IEqualityComparer<KernelInfo?>
{
    public static readonly KernelComparer Instance = new();
    public bool Equals(KernelInfo? a, KernelInfo? b) =>
        a is null || b is null ? a is null && b is null
            : a.Running == b.Running && a.RebootRequired == b.RebootRequired && a.Installed.SequenceEqual(b.Installed);
    public int GetHashCode(KernelInfo? k) => k?.Running.GetHashCode() ?? 0;
}

public class PowerShellTests
{
    [Fact]
    public void PowerShell_always_runs_from_the_system_folder()
    {
        foreach (var command in new[] { WindowsCommands.Hotfix, HardwareCommands.System, HardwareCommands.Bios })
        {
            Assert.Equal(Environment.SystemDirectory + @"\WindowsPowerShell\v1.0\powershell.exe", command[0]);
            if (OperatingSystem.IsWindows()) Assert.True(File.Exists(command[0]));
        }
    }
}
