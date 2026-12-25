using System.Diagnostics;
using System.Text.Json;
using Swinventory.Agent.Collectors;
using Swinventory.Agent.Runtime;

namespace Swinventory.Agent.Tests;

/// <summary>프로젝트 폴더 훑기. 읽지 못한 곳이 있어도 나머지를 수집하고 건너뛴 수를 알린다. 보장하는 것은 Python 에이전트와 같다.</summary>
public class ProjectDependencyTests
{
    private static string Pin(string name) => $"{name}==1.0\n";

    private static (CollectorResult Result, string[] Names) Run(IDirectoryScanner scanner, string[] roots, ScanLimits? limits = null, Func<TimeSpan>? clock = null)
    {
        var builder = new SnapshotBuilder();
        var result = new ProjectDependencySoftware(scanner, roots, [], clock: clock ?? (() => TimeSpan.Zero), limits: limits).Collect(builder);
        return (result, builder.Packages.Select(p => p.Name).ToArray());
    }

    private static void Expect(string[] names, string? warning, IDirectoryScanner scanner, string[]? roots = null, ScanLimits? limits = null, Func<TimeSpan>? clock = null,
        bool truncated = false)
    {
        var (result, found) = Run(scanner, roots ?? ["/srv"], limits, clock);
        Assert.True(result.Ok, result.Error);
        Assert.Equal((string.Join(' ', names), warning, truncated), (string.Join(' ', found), result.Warning, result.Truncated));
    }

    [Fact]
    public void Projects_in_subfolders_are_collected() =>
        Expect(["django", "flask"], null, new FakeDirectoryScanner(new() { ["/srv/a/requirements.txt"] = Pin("django"), ["/srv/team/b/requirements.txt"] = Pin("flask") }));

    [Fact]
    public void Unreadable_folders_are_skipped_and_counted() =>
        Expect(["django"], "읽지 못한 폴더 2개", new FakeDirectoryScanner(new() { ["/srv/app/requirements.txt"] = Pin("django") }, unreadable: ["/srv/alice", "/srv/bob"]));

    [Fact]
    public void Deep_folders_are_skipped_and_counted() =>
        Expect(["one", "two"], "너무 깊은 폴더 2개", new FakeDirectoryScanner(new()
        {
            ["/srv/a/requirements.txt"] = Pin("one"), ["/srv/a/b/requirements.txt"] = Pin("two"), ["/srv/a/b/c/requirements.txt"] = Pin("three"),
        }, folders: ["/srv/a/b/d"]), limits: new() { Depth = 2 });

    [Fact]
    public void Ordinary_java_tree_is_not_too_deep() =>
        Expect(["org.slf4j:slf4j-api"], null, new FakeDirectoryScanner(new() { ["/home/dev/work/group/shop/gradle.lockfile"] = "org.slf4j:slf4j-api:2.0.13=runtimeClasspath\n" },
            folders: ["/home/dev/work/group/shop/order/src/main/java/com/example/shop/order/api/v1"]), ["/home"]);

    [Fact]
    public void Folder_limit_keeps_the_shallowest_projects() =>
        Expect(["a", "b"], "폴더 수 한도(3개)에서 멈춤", new FakeDirectoryScanner(new()
        {
            ["/srv/a/requirements.txt"] = Pin("a"), ["/srv/a/deep/requirements.txt"] = Pin("deep"), ["/srv/b/requirements.txt"] = Pin("b"),
        }), limits: new() { Directories = 3 });

    [Fact]
    public void Reaching_a_limit_exactly_is_complete() =>
        Expect(["a", "b"], null, new FakeDirectoryScanner(new() { ["/srv/a/requirements.txt"] = Pin("a"), ["/srv/b/requirements.txt"] = Pin("b") }),
            limits: new() { Directories = 3, Lockfiles = 2, Packages = 2 });

    [Theory]
    [InlineData(1, "a1")] [InlineData(3, "a1 b c")]
    public void Lockfile_limit_picks_the_same_files_every_time(int limit, string expected) =>
        // 폴더와 파일을 이름순으로 훑는다. 회차마다 다른 파일이 뽑히면 서버에 가짜 설치·제거 이벤트가 쌓인다
        Expect(expected.Split(' '), $"잠금 파일 수 한도({limit}개)에서 멈춤", new FakeDirectoryScanner(new()
        {
            ["/srv/c/requirements.txt"] = Pin("c"), ["/srv/b/requirements.txt"] = Pin("b"),
            ["/srv/a/requirements-2.txt"] = Pin("a2"), ["/srv/a/requirements-1.txt"] = Pin("a1"),
        }), limits: new() { Lockfiles = limit });

    [Fact]
    public void Folder_limit_does_not_drop_files_already_found() =>
        Expect(["one", "two"], "폴더 수 한도(4개)에서 멈춤", new FakeDirectoryScanner(new()
            { ["/srv/b/requirements-1.txt"] = Pin("one"), ["/srv/b/requirements-2.txt"] = Pin("two") }, folders: ["/srv/a/1", "/srv/a/2"]), limits: new() { Directories = 4 });

    [Fact]
    public void Package_limit_truncates_instead_of_failing()
    {
        var scanner = new FakeDirectoryScanner(new() { ["/srv/a/requirements.txt"] = string.Concat("edcba".Select(c => Pin(c.ToString()))), ["/srv/a/x/requirements.txt"] = Pin("x") });
        Expect(["a", "b", "c"], "의존성 수 한도(3개)에서 멈춤", scanner, limits: new() { Packages = 3 });
        Assert.DoesNotContain("/srv/a/x/requirements.txt", scanner.Read);
    }

    /// <summary>한 사용자가 자기 폴더에 둘 수 있는 것.</summary>
    private static Dictionary<string, string> Hoard(string kind) => kind switch
    {
        "폴더" => Enumerable.Range(0, 200).ToDictionary(n => $"/home/alice/{n:000}/x", _ => ""),
        "잠금 파일" => Enumerable.Range(0, 200).ToDictionary(n => $"/home/alice/requirements-{n:000}.txt", n => Pin($"a{n}")),
        _ => new() { ["/home/alice/requirements.txt"] = string.Concat(Enumerable.Range(0, 200).Select(n => Pin($"a{n:000}"))) + Pin("django") },   // 남이 쓰는 것도 적어 둔다
    };

    [Theory]
    [InlineData("폴더")] [InlineData("잠금 파일")] [InlineData("의존성")]
    public void One_users_folder_cannot_use_up_the_limits(string kind)
    {
        // 한도에 밀려 빠진 의존성은 서버에 제거된 것으로 남는다. 다른 사용자의 프로젝트를 그렇게 지울 수 있으면 안 된다
        var files = Hoard(kind);
        files["/home/bob/work/api/requirements.txt"] = Pin("django");
        files["/srv/team/shop/web/requirements.txt"] = Pin("flask");
        var (result, names) = Run(new FakeDirectoryScanner(files), ["/home", "/srv"], new() { Directories = 40, Lockfiles = 40, Packages = 40 });
        Assert.Superset(new HashSet<string> { "django", "flask" }, names.ToHashSet());
        Assert.StartsWith($"{kind} 수 한도(40개)", result.Warning);
    }

    public static TheoryData<string> CountLimits() => new("Directories", "Lockfiles", "Packages");

    [Theory, MemberData(nameof(CountLimits))]
    public void A_path_with_many_folders_leaves_room_for_the_other_paths(string limit)
    {
        // 사용자가 수백 명인 서버. 폴더마다 똑같이 나누면 /srv 의 서비스는 몇 걸음 나아가지 못한다
        var files = (from n in Enumerable.Range(0, 100) from i in Enumerable.Range(0, 3) select (n, i)).ToDictionary(x => $"/home/user{x.n:000}/requirements-{x.i}.txt", x => Pin($"u{x.n}-{x.i}"));
        for (var i = 0; i < 9; i++) files[$"/srv/shop/requirements-{i}.txt"] = Pin($"shop-{i}");
        files["/srv/shop/web/api/v1/requirements.txt"] = Pin("shop-9");
        var limits = limit switch { "Directories" => new ScanLimits { Directories = 60 }, "Lockfiles" => new ScanLimits { Lockfiles = 60 }, _ => new ScanLimits { Packages = 60 } };
        var (result, names) = Run(new FakeDirectoryScanner(files), ["/home", "/srv"], limits);
        Assert.Superset(Enumerable.Range(0, 10).Select(i => $"shop-{i}").ToHashSet(), names.ToHashSet());
        Assert.EndsWith("한도(60개)에서 멈춤", result.Warning);
    }

    private static FakeDirectoryScanner AliceAndBob(Func<string, byte[]?, byte[]?>? read = null)
    {
        var files = Hoard("잠금 파일");
        files["/home/bob/work/api/requirements.txt"] = Pin("django");
        return new HookedScanner(files, Enumerable.Range(0, 300).Select(n => $"/home/bob/{n:000}")) { AfterRead = read };
    }

    private sealed class HookedScanner(Dictionary<string, string> files, IEnumerable<string>? folders = null) : FakeDirectoryScanner(files, folders)
    {
        public Func<string, byte[]?, byte[]?>? AfterRead { get; init; }
        public Func<string, IEnumerable<DirectoryEntry>, IEnumerable<DirectoryEntry>>? AfterList { get; init; }
        public override byte[]? ReadBytes(string path, int limit) => AfterRead is null ? base.ReadBytes(path, limit) : AfterRead(path, base.ReadBytes(path, limit));
        public override IEnumerable<DirectoryEntry> Entries(string directory) => AfterList is null ? base.Entries(directory) : AfterList(directory, base.Entries(directory));
    }

    [Fact]
    public void One_users_lockfiles_do_not_end_the_scan_before_the_others()
    {
        // 폴더가 많은 사용자의 프로젝트는 한참 뒤에 나온다. 그 전에 남의 잠금 파일만으로 한도가 차면 안 된다
        var (result, names) = Run(AliceAndBob(), ["/home"], new() { Lockfiles = 40, AreaLockfiles = 10 });
        Assert.Contains("django", names);
        Assert.Equal((40, "잠금 파일 수 한도(40개)에서 멈춤"), (names.Length, result.Warning));
    }

    [Fact]
    public void One_users_slow_files_cannot_use_up_the_time()
    {
        // 큰 파일 하나를 하드 링크로 이름만 늘려도 읽는 시간은 그만큼 든다
        var now = TimeSpan.Zero;
        var scanner = AliceAndBob((path, body) =>
        {
            if (path.StartsWith("/home/alice/", StringComparison.Ordinal)) now += TimeSpan.FromSeconds(1);
            return body;
        });
        var (result, names) = Run(scanner, ["/home"], clock: () => now);
        Assert.Contains("django", names);
        Assert.Equal((1 + 60, "시간 한도(60초)에서 멈춤"), (names.Length, result.Warning));      // 남은 시간은 미뤄 둔 폴더에 쓴다
    }

    private static Dictionary<string, string> Projects(string folder, int count) =>
        Enumerable.Range(0, count).ToDictionary(n => $"{folder}/{n:00}/requirements.txt", n => Pin($"{folder[(folder.LastIndexOf('/') + 1)..]}-{n:00}"));

    private static Dictionary<string, string> Join(params Dictionary<string, string>[] parts) => parts.SelectMany(part => part).ToDictionary();

    /// <summary>폴더 하나를 열거나 파일 하나를 읽는 데 seconds 만큼 걸리는 저장 장치에서 훑는다. 적지 않은 곳은 시간이 들지 않는다.</summary>
    private static (string Names, string? Warning, bool Truncated) Scan(Dictionary<string, string> files, ScanLimits limits, params (string Folder, double Seconds)[] seconds)
    {
        var now = TimeSpan.Zero;
        void Wait(string path) => now += TimeSpan.FromSeconds(seconds.FirstOrDefault(each => path.StartsWith(each.Folder, StringComparison.Ordinal)).Seconds);
        var scanner = new HookedScanner(files)
        {
            AfterRead = (path, body) => { Wait(path); return body; },
            AfterList = (directory, entries) => { Wait(directory); return entries; },
        };
        var (result, names) = Run(scanner, files.Keys.Select(path => "/" + path.Split('/')[1]).Distinct().Order().ToArray(), limits, () => now);
        return (string.Join(' ', names), result.Warning, result.Truncated);
    }

    [Fact]
    public void The_speed_of_the_disk_does_not_change_what_a_count_limit_keeps()
    {
        // 폴더가 많은 사용자가 둘이면 폴더 수 한도에서 서로의 몫을 다툰다. 누가 먼저 시간을 많이 썼는지로 정해지면 회차마다 다른 프로젝트가 빠져,
        // 바뀐 것이 없는데 제거와 설치가 되풀이된다
        var files = Join(Projects("/home/alice", 40), Projects("/home/bob", 40));
        var limits = new ScanLimits { Directories = 60, AreaDirectories = 6 };
        var round = Scan(files, limits, ("/home/alice", 0.4), ("/home/bob", 0.6));
        Assert.Equal((57, "폴더 수 한도(60개)에서 멈춤", false), (round.Names.Split(' ').Length, round.Warning, round.Truncated));
        Assert.Equal(round, Scan(files, limits, ("/home/alice", 0.6), ("/home/bob", 0.4)));
    }

    [Theory]
    [InlineData("폴더", "/srv/bob", 200)]
    [InlineData("잠금 파일", "/srv/bob", 200)]      // 같은 경로의 폴더가 기다린다
    [InlineData("잠금 파일", "/home/bob", 200)]     // 다른 경로의 폴더가 기다린다
    [InlineData("잠금 파일", "/home/bob", 3)]       // 제 몫을 다 쓴 폴더가 기다린다
    public void Being_put_off_for_time_is_told_when_a_count_limit_cuts_the_rest(string kind, string bob, int share)
    {
        // 미룬 때가 회차마다 달라 한도에 밀려 빠지는 것도 다르다. 그 회차에는 변경 이력이 없으므로 까닭을 함께 알린다
        var shop = kind == "폴더" ? Projects("/srv/shop", 12) : Enumerable.Range(0, 20).ToDictionary(n => $"/srv/shop/requirements-{n:00}.txt", n => Pin($"shop-{n:00}"));
        var files = Join(shop, Projects(bob, 12));
        var limits = new ScanLimits { AreaDirectories = share };
        var whole = Scan(files, limits, ("/srv/shop", 2.1));
        Assert.Equal((null, false), (whole.Warning, whole.Truncated));      // 다 훑었으면 언제 미뤘는지는 상관없다
        limits = kind == "폴더" ? limits with { Directories = 16 } : limits with { Lockfiles = 16 };
        var (fast, slow) = (Scan(files, limits, ("/srv/shop", 0.1)), Scan(files, limits, ("/srv/shop", 2.1)));
        Assert.Equal(($"{kind} 수 한도(16개)에서 멈춤", false), (fast.Warning, fast.Truncated));
        Assert.Equal(($"폴더 하나의 시간 한도(10초)에서 멈춤, {kind} 수 한도(16개)에서 멈춤", true), (slow.Warning, slow.Truncated));
        Assert.NotEqual(fast.Names, slow.Names);
    }

    [Fact]
    public void Limits_hit_one_after_another_are_told_once_each()
    {
        var result = Scan(Join(Projects("/srv/bob", 12), Projects("/srv/shop", 12)), new() { Directories = 16, Lockfiles = 5 }, ("/srv/shop", 2.1));
        Assert.Equal(("폴더 하나의 시간 한도(10초)에서 멈춤, 폴더 수 한도(16개)에서 멈춤, 잠금 파일 수 한도(5개)에서 멈춤", true), (result.Warning, result.Truncated));
    }

    [Fact]
    public void A_slow_folder_that_was_read_to_the_end_does_not_change_the_result()
    {
        // 큰 파일 몇 개를 둔 사용자 때문에 폴더가 많은 서버의 변경 이력이 없어지면 안 된다. 미룬 때가 남은 폴더들의 차례를 바꾸지도 않는다
        var files = Join(Projects("/home/bob", 12), Projects("/srv/shop", 12), new()
        {
            ["/home/alice/requirements-1.txt"] = Pin("big-1"), ["/home/alice/requirements-2.txt"] = Pin("big-2"),
            ["/srv/shop/requirements-1.txt"] = Pin("web-1"), ["/srv/shop/requirements-2.txt"] = Pin("web-2"),
        });
        var limits = new ScanLimits { Directories = 14, AreaDirectories = 3 };
        var fast = Scan(files, limits, ("/home/alice", 0.1));
        Assert.Contains("big-1 big-2", fast.Names);
        Assert.Equal(("폴더 수 한도(14개)에서 멈춤", false), (fast.Warning, fast.Truncated));
        Assert.Equal(fast, Scan(files, limits, ("/home/alice/", 11)));
    }

    [Fact]
    public void A_folder_that_gets_slow_after_the_folder_limit_does_not_change_the_result()
    {
        // 폴더를 더 열지 않으면 남은 잠금 파일은 어떤 순서로 읽어도 모두 읽는다. 큰 잠금 파일이 많은 서버가 이력을 잃으면 안 된다
        var files = Join(new[] { "alice", "bob" }.SelectMany(user => Enumerable.Range(0, 10).Select(n => new Dictionary<string, string>
        {
            [$"/home/{user}/{n:00}/requirements.txt"] = Pin($"{user}-{n:00}"), [$"/home/{user}/{n:00}/src/app.py"] = "",
        })).ToArray());
        var limits = new ScanLimits { Directories = 24 };
        var fast = Scan(files, limits, ("/home/alice/", 0.1));
        Assert.Equal((20, "폴더 수 한도(24개)에서 멈춤", false), (fast.Names.Split(' ').Length, fast.Warning, fast.Truncated));
        Assert.Equal(fast, Scan(files, limits, ("/home/alice/", 0.7)));
    }

    [Fact]
    public void A_slow_folder_left_alone_does_not_change_the_result()
    {
        // 미룰 상대가 없으면 빠지는 것은 늘 그 폴더의 뒤쪽이다. 이것까지 알리면 한 사용자가 자기 폴더를 채워 모두의 변경 이력을 끈다
        var files = Join(Projects("/home/alice", 80), new() { ["/home/bob/requirements.txt"] = Pin("django") });
        var limits = new ScanLimits { Directories = 60 };
        var fast = Scan(files, limits, ("/home/alice", 0.1));
        Assert.Contains("django", fast.Names);
        Assert.Equal(("폴더 수 한도(60개)에서 멈춤", false), (fast.Warning, fast.Truncated));
        Assert.Equal(fast, Scan(files, limits, ("/home/alice", 0.4)));
    }

    [Fact]
    public void A_folder_with_countless_entries_does_not_fill_the_memory()
    {
        var alive = 0;
        IEnumerable<DirectoryEntry> Watched(IEnumerable<DirectoryEntry> entries)
        {
            var seen = new List<WeakReference>();
            foreach (var entry in entries)
            {
                seen.Add(new WeakReference(entry));
                yield return entry;
            }
            GC.Collect();
            alive = Math.Max(alive, seen.Count(entry => entry.IsAlive));
        }
        var scanner = new HookedScanner(new() { ["/srv/a/requirements.txt"] = Pin("django") }, Enumerable.Range(0, 60_000).Select(n => $"/srv/a/{n:00000}"))
            { AfterList = (directory, entries) => directory == "/srv/a" ? Watched(entries) : entries };
        Expect(["django"], "폴더 수 한도(100개)에서 멈춤", scanner, limits: new() { Directories = 100, Lockfiles = 100 });
        Assert.InRange(alive, 100, 300);
    }

    [Fact]
    public void Listing_one_folder_has_a_limit()
    {
        // 폴더 하나에 이름을 수천만 개 만들어 두면 그 폴더를 읽는 데만 시간 한도를 다 쓴다. 대역은 이름의 역순으로 낸다
        var files = Enumerable.Range(0, 3).ToDictionary(n => $"/srv/a/z{n}.log", _ => "");
        files["/srv/a/requirements.txt"] = Pin("hidden");
        files["/srv/b/requirements.txt"] = Pin("django");
        Expect(["django"], "항목이 너무 많은 폴더 1개", new FakeDirectoryScanner(files), limits: new() { Listing = 3 });
    }

    [Theory]
    [InlineData(2, "")] [InlineData(3, "a")] [InlineData(4, "a b")]
    public void Time_limit_returns_what_was_found_so_far(int expiresAfter, string expected)
    {
        // 시작할 때 한 번, 그 뒤로 /srv → /srv/a → /srv/b → a 의 파일 → b 의 파일을 볼 때마다 시계를 읽는다
        var ticks = 0;
        Expect(expected.Split(' ', StringSplitOptions.RemoveEmptyEntries), expected == "a b" ? null : "시간 한도(60초)에서 멈춤",
            new FakeDirectoryScanner(new() { ["/srv/a/requirements.txt"] = Pin("a"), ["/srv/b/requirements.txt"] = Pin("b") }),
            clock: () => TimeSpan.FromSeconds(ticks++ <= expiresAfter ? 1000 : 1060), truncated: expected != "a b");
    }

    [Fact]
    public void Running_out_of_time_is_told_even_if_another_limit_is_hit()
    {
        // 그 회차에는 변경 이력이 없다. 까닭을 알 수 있어야 한다
        var ticks = 0;
        Expect(["a1"], "시간 한도(60초)에서 멈춤, 의존성 수 한도(1개)에서 멈춤",
            new FakeDirectoryScanner(new() { ["/srv/a/requirements.txt"] = Pin("a1") + Pin("a2"), ["/srv/b/requirements.txt"] = Pin("b") }),
            limits: new() { Packages = 1 }, clock: () => TimeSpan.FromSeconds(ticks++ <= 3 ? 0 : 60), truncated: true);
    }

    [Theory]
    [InlineData("Depth")] [InlineData("Directories")] [InlineData("Listing")] [InlineData("Lockfiles")] [InlineData("Packages")] [InlineData("FileBytes")]
    public void The_other_limits_leave_the_result_comparable(string limit)
    {
        // 같은 곳에서 멈추므로 이전 회차와 비교할 수 있다. 비교할 수 없다고 알리면 한 사용자가 자기 폴더를 채워 모두의 변경 이력을 끈다
        var limits = limit switch
        {
            "Depth" => new ScanLimits { Depth = 1 }, "Directories" => new ScanLimits { Directories = 1 }, "Listing" => new ScanLimits { Listing = 1 },
            "Lockfiles" => new ScanLimits { Lockfiles = 1 }, "Packages" => new ScanLimits { Packages = 1 }, _ => new ScanLimits { FileBytes = 1 },
        };
        var (result, _) = Run(new FakeDirectoryScanner(new() { ["/srv/a/requirements.txt"] = Pin("a"), ["/srv/a/deep/requirements.txt"] = Pin("deep") }, unreadable: ["/srv/b"]), ["/srv"], limits);
        Assert.Equal((true, true, false), (result.Ok, result.Warning is not null, result.Truncated));
    }

    [Fact]
    public void Unreadable_and_oversized_files_are_skipped_alone() =>
        Expect(["django"], "읽지 못한 잠금 파일 1개, 너무 큰 잠금 파일 1개", new FakeDirectoryScanner(new()
        {
            ["/srv/a/requirements.txt"] = Pin("django"), ["/srv/b/requirements.txt"] = Pin("private"), ["/srv/c/requirements.txt"] = Pin(new string('x', 20)),
        }, unreadable: ["/srv/b/requirements.txt"]), limits: new() { FileBytes = 20 });

    [Fact]
    public void An_unexpected_error_skips_only_that_file() =>
        Expect(["django"], "해석하지 못한 잠금 파일 1개", new HookedScanner(new() { ["/srv/a/Cargo.lock"] = "", ["/srv/b/requirements.txt"] = Pin("django") })
            { AfterRead = (path, body) => path.EndsWith("Cargo.lock", StringComparison.Ordinal) ? throw new InvalidOperationException("결함") : body });

    [Fact]
    public void Running_out_of_memory_fails_the_collection()
    {
        // 파일 탓으로 넘기면 뒤의 프로젝트가 모두 제거된 것으로 남는다. 실패로 알리면 서버가 이전 값을 지킨다
        var (result, _) = Run(new HookedScanner(new() { ["/srv/a/requirements.txt"] = Pin("django") }) { AfterRead = (_, _) => throw new OutOfMemoryException() }, ["/srv"]);
        Assert.False(result.Ok);
        Assert.Contains("메모리", result.Error);
        Assert.Contains("SWINV_PROJECT_SCAN_ROOTS", result.Error);
    }

    [Fact]
    public void The_agent_never_uses_more_memory_than_its_own_limit()
    {
        using var config = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "swinventory-agent.runtimeconfig.json")));
        Assert.Equal(1L << 30, config.RootElement.GetProperty("runtimeOptions").GetProperty("configProperties").GetProperty("System.GC.HeapHardLimit").GetInt64());
    }

    [Fact]
    public void Reasons_are_joined_in_a_fixed_order() =>
        Expect(["django"], "찾지 못한 경로 1개, 읽지 못한 폴더 1개, 해석하지 못한 잠금 파일 1개, 이름이나 버전을 확인하지 못한 항목 2개", new FakeDirectoryScanner(new()
            { ["/srv/a/poetry.lock"] = "<html>", ["/srv/b/requirements.txt"] = "flask\nrequests>=2\n" + Pin("django") }, unreadable: ["/srv/z"]), ["/srv", "/data"]);

    [Fact]
    public void Usual_folders_that_do_not_exist_are_not_reported()
    {
        // 기본 경로는 없는 서버가 많다. 알리면 거의 모든 서버가 늘 부분 수집으로 보인다
        var builder = new SnapshotBuilder();
        Assert.Equal(new CollectorResult(ProjectDependencySoftware.CollectorName, true, null), new ProjectDependencySoftware(new FakeDirectoryScanner(), null, ["/src", "/workspace"]).Collect(builder));
        Assert.Empty(builder.Packages);
    }

    [Fact]
    public void Nothing_readable_is_a_failure_not_an_empty_result()
    {
        // 0건을 성공으로 알리면 서버는 의존성이 모두 제거된 것으로 본다
        foreach (var (scanner, reason) in new[] { (new FakeDirectoryScanner(unreadable: ["/srv"]), "읽지 못한 폴더 1개"), (new FakeDirectoryScanner(), "찾지 못한 경로 1개") })
        {
            var (result, _) = Run(scanner, ["/srv"]);
            Assert.False(result.Ok);
            Assert.Contains(reason, result.Error);
            Assert.Contains("SWINV_PROJECT_SCAN_ROOTS", result.Error);
        }
    }

    [Fact]
    public void A_root_inside_another_root_is_scanned_once()
    {
        var scanner = new FakeDirectoryScanner(new() { ["/srv/app/requirements.txt"] = Pin("django") });
        Expect(["django"], null, scanner, ["/srv", "/srv/app", "/srv"]);
        Assert.Equal(["/srv", "/srv/app"], scanner.Listed.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Windows_paths_that_differ_only_in_case_are_the_same_folder()
    {
        var scanner = new FakeDirectoryScanner(new() { ["/srv/app/requirements.txt"] = Pin("django"), ["/SRV/App/requirements.txt"] = Pin("django") });
        Expect(["django"], null, scanner, ["/srv", "/SRV/App"]);
        Assert.Equal(["/SRV/App", "/srv"], scanner.Listed.Order(StringComparer.Ordinal));
    }

    public static TheoryData<string> FolderNames(string kind) => new(SharedVectors.Strings(SharedVectors.Load("lockfile-vectors.json").GetProperty("folders").GetProperty(kind)));

    [Theory]
    [MemberData(nameof(FolderNames), "skipped")]
    public void Installed_packages_and_tool_folders_are_not_projects(string folder)
    {
        var scanner = new FakeDirectoryScanner(new() { [$"/srv/{folder}/requirements.txt"] = Pin("django") });
        Expect([], null, scanner);
        Assert.Equal(["/srv"], scanner.Listed);
        Expect(["django"], null, scanner, [$"/srv/{folder}"]);      // 직접 지정한 경로는 이름을 가리지 않는다
    }

    [Theory, MemberData(nameof(FolderNames), "scanned")]
    public void Ordinary_folder_names_are_scanned(string folder) =>
        Expect(["django"], null, new FakeDirectoryScanner(new() { [$"/srv/{folder}/requirements.txt"] = Pin("django") }));

    [Fact]
    public void Shared_limits()
    {
        var limits = SharedVectors.Load("lockfile-vectors.json").GetProperty("limits");
        int Of(string name) => limits.GetProperty(name).GetInt32();
        Assert.Equal(new ScanLimits
        {
            Depth = Of("depth"), Directories = Of("folders"), Listing = Of("folder_entries"), Lockfiles = Of("lockfiles"), FileBytes = Of("file_bytes"),
            Packages = Of("packages"), Time = TimeSpan.FromSeconds(Of("seconds")),
            AreaDirectories = Of("area_folders"), AreaLockfiles = Of("area_lockfiles"), AreaTime = TimeSpan.FromSeconds(Of("area_seconds")),
        }, new ScanLimits());

        Lockfile Lines(int count) => new("requirements.txt", string.Concat(Enumerable.Repeat("a==1\n", count)));
        Assert.Equal(Of("file_entries"), Lockfiles.Parse(Lines(Of("file_entries"))).Packages.Count);
        Assert.Throws<LockfileException>(() => Lockfiles.Parse(Lines(Of("file_entries") + 1)));
    }

    [Fact]
    public void Manifest_is_read_only_next_to_a_lockfile_and_never_required()
    {
        var scanner = new FakeDirectoryScanner(new()
        {
            ["/srv/a/package.json"] = "{}", ["/srv/b/package.json"] = "{}", ["/srv/b/Package-Lock.json"] = "{\"packages\":{\"node_modules/ms\":{\"version\":\"2.1.3\"}}}",
        }, unreadable: ["/srv/b/package.json"]);
        Expect(["ms"], null, scanner);
        Assert.Equal(["/srv/b/Package-Lock.json", "/srv/b/package.json"], scanner.Read);
    }
}

/// <summary>실제 파일 시스템에서 프로젝트를 훑는다.</summary>
public class LocalDirectoryScannerTests : IDisposable
{
    private readonly string _dir = Path.GetFullPath(Fx.TempDir());      // Windows 의 임시 폴더는 짧은 이름(RUNNER~1)으로 올 수 있다
    private readonly LocalDirectoryScanner _scanner = new();
    public void Dispose() => Fx.Remove(_dir);

    private string Full(string path) => Path.Combine(_dir, path.Replace('/', Path.DirectorySeparatorChar));      // mklink 와 icacls 는 / 를 옵션으로 읽는다

    private string Write(string path, string package = "django")
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Full(path))!);
        File.WriteAllText(Full(path), $"{package}==1.0\n");
        return Full(path);
    }

    private static (CollectorResult Result, string[] Names) Collect(IDirectoryScanner scanner, params string[] roots)
    {
        var builder = new SnapshotBuilder();
        var result = new ProjectDependencySoftware(scanner, roots, []).Collect(builder);
        return (result, builder.Packages.Select(p => p.Name).ToArray());
    }

    private void Expect(string[] names, string? warning, params string[] roots)
    {
        var (result, found) = Collect(_scanner, roots);
        Assert.True(result.Ok, result.Error);
        Assert.Equal((string.Join(' ', names), warning), (string.Join(' ', found), result.Warning));
    }

    [Fact]
    public void Hidden_folders_are_listed_like_any_other()
    {
        var hidden = OperatingSystem.IsWindows() ? "hidden" : ".hidden";      // Linux 에서는 점으로 시작하는 이름이 숨김이다
        var file = Write($"{hidden}/requirements.txt");
        if (OperatingSystem.IsWindows()) File.SetAttributes(Full(hidden), FileAttributes.Hidden | FileAttributes.Directory);
        Assert.Equal([new DirectoryEntry(hidden, Full(hidden), true)], _scanner.Entries(_dir));
        Assert.Equal([new DirectoryEntry("requirements.txt", file, false)], _scanner.Entries(Full(hidden)));
    }

    [Fact]
    public void Links_and_loops_are_not_followed()
    {
        var outside = Fx.TempDir();
        try
        {
            File.WriteAllText(Path.Combine(outside, "requirements.txt"), "outside==1.0\n");
            Write("app/requirements.txt");
            Link("app/loop", _dir);
            Link("linked", outside);
            File.CreateSymbolicLink(Full("app/requirements-link.txt"), Path.Combine(outside, "requirements.txt"));
            File.CreateSymbolicLink(Full("app/requirements-broken.txt"), Path.Combine(outside, "gone.txt"));
            Expect(["django"], null, _dir);
            Link("root-link", Full("app"));
            Expect(["django"], null, Full("root-link"));      // 관리자가 지정한 경로 자체는 링크여도 된다
        }
        finally { Fx.Remove(outside); }
    }

    /// <summary>Windows 에서는 권한 없이도 만들 수 있는 정션으로 확인한다.</summary>
    private void Link(string path, string target)
    {
        if (!OperatingSystem.IsWindows()) Directory.CreateSymbolicLink(Full(path), target);
        else Command("cmd", "/c", "mklink", "/J", Full(path), target);
    }

    private static void Command(string file, params string[] arguments)
    {
        using var process = Process.Start(new ProcessStartInfo(file, arguments) { RedirectStandardOutput = true, RedirectStandardError = true })!;
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEnd();
        process.WaitForExit();
        Assert.True(process.ExitCode == 0, output.Result + error);
    }

    [Fact]
    public void Roots_are_resolved_to_the_folder_they_point_to()
    {
        var file = Write("app/requirements.txt");
        Link("link", Full("app"));
        Link("chain", Full("link"));
        foreach (var root in new[] { Full("app"), Full("app") + Path.DirectorySeparatorChar, Full("app/../app"), Full("link"), Full("chain") })
            Assert.Equal(new DirectoryInfo(Full("app")).FullName, _scanner.Resolve(root));
        foreach (var root in new[] { file, Full("gone"), Full("gone/deeper"), "", "a\0b" }) Assert.Null(_scanner.Resolve(root));
        Assert.Equal(Path.GetPathRoot(_dir), _scanner.Resolve(Path.GetPathRoot(_dir)!));
    }

    [Fact]
    public void Only_the_content_of_ordinary_files_within_the_limit_is_read()
    {
        var file = Write("requirements.txt");
        File.CreateSymbolicLink(Full("link"), file);
        Assert.Equal("django==1.0\n"u8.ToArray(), _scanner.ReadBytes(file, 12));
        Assert.Throws<FileTooLargeException>(() => _scanner.ReadBytes(file, 11));
        Assert.Null(_scanner.ReadBytes(Full("link"), 12));
        foreach (var path in new[] { _dir, Full("gone"), Full("gone/deeper") }) Assert.True(AccessFailure.Is(Assert.ThrowsAny<Exception>(() => _scanner.ReadBytes(path, 12))), path);
        File.WriteAllText(file, "");
        Assert.Empty(_scanner.ReadBytes(file, 12)!);
    }

    [WindowsFact]
    public void A_file_that_another_program_is_writing_or_replacing_is_read()
    {
        var file = Write("requirements.txt");
        using (new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete, 1, FileOptions.DeleteOnClose))
            Assert.NotNull(_scanner.ReadBytes(file, 100));
    }

    [WindowsFact]
    public void Reading_does_not_download_files_that_are_only_in_the_cloud()
    {
        File.SetAttributes(Write("requirements.txt"), FileAttributes.Offline);
        Assert.Throws<IOException>(() => _scanner.ReadBytes(Full("requirements.txt"), 100));
    }

    [Fact]
    public void A_folder_removed_while_scanning_is_skipped()
    {
        Write("a/requirements.txt");
        Directory.CreateDirectory(Full("b"));
        var (result, names) = Collect(new Racing(_scanner, _dir, () => Directory.Delete(Full("b"))), _dir);
        Assert.Equal(("django", "읽지 못한 폴더 1개"), (Assert.Single(names), result.Warning));
    }

    private sealed class Racing(IDirectoryScanner inner, string directory, Action afterwards) : IDirectoryScanner
    {
        public string? Resolve(string root) => inner.Resolve(root);
        public byte[]? ReadBytes(string path, int limit) => inner.ReadBytes(path, limit);
        public IEnumerable<DirectoryEntry> Entries(string path)
        {
            var entries = inner.Entries(path).ToList();
            if (path == directory) afterwards();
            return entries;
        }
    }

    [PermissionFact]
    public void Folders_and_files_without_permission_are_skipped_and_counted()
    {
        Write("app/requirements.txt");
        Write("alice/app/requirements.txt", "hidden");
        Write("shared/requirements-dev.txt", "pytest");
        string[] denied = [Full("alice"), Write("shared/requirements.txt", "secret")];
        try
        {
            foreach (var path in denied) SetReadable(path, false);
            Expect(["django", "pytest"], "읽지 못한 폴더 1개, 읽지 못한 잠금 파일 1개", _dir);
            Assert.False(Collect(_scanner, Full("alice")).Result.Ok);
        }
        finally { foreach (var path in denied) SetReadable(path, true); }
    }

    private static void SetReadable(string path, bool readable)
    {
        if (OperatingSystem.IsWindows()) Command("icacls", readable ? [path, "/remove:d", "*S-1-1-0"] : [path, "/deny", "*S-1-1-0:(RD)"]);
        else File.SetUnixFileMode(path, readable ? UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute : UnixFileMode.None);
    }

    [Fact]
    public void A_configured_scan_reads_real_folders_end_to_end()
    {
        using var host = new AgentHost();
        File.WriteAllText(Path.Combine(host.Dir, "projects", "requirements.txt"), "usual==1.0\n");
        Write("requirements.txt", "chosen");
        Assert.Equal(0, host.Run("print"));
        Assert.Contains("\"usual\"", host.Out);
        host.Env["SWINV_PROJECT_SCAN_ROOTS"] = _dir;
        Assert.Equal(0, host.Run("print"));
        Assert.Contains("\"chosen\"", host.Out);
        Assert.DoesNotContain("\"usual\"", host.Out);
    }
}
