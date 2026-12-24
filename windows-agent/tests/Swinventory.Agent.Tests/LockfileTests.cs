using System.Text;
using System.Text.Json;
using Swinventory.Agent.Collectors;

namespace Swinventory.Agent.Tests;

/// <summary>잠금 파일 해석. 규칙은 Python 에이전트와 함께 쓰는 contracts/lockfile-vectors.json 이 정한다.</summary>
public class LockfileTests
{
    private const string VectorFile = "lockfile-vectors.json";
    public static TheoryData<string> Cases() => SharedVectors.Names(VectorFile);

    private static byte[] Content(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.String => Encoding.UTF8.GetBytes(value.GetString()!),
        JsonValueKind.Array => Encoding.UTF8.GetBytes(string.Concat(SharedVectors.Strings(value).Select(line => line + "\n"))),
        _ => value.TryGetProperty("base64", out var bytes) ? bytes.GetBytesFromBase64() : Encoding.UTF8.GetBytes(value.GetProperty("json").GetRawText()),
    };

    [Theory, MemberData(nameof(Cases))]
    public void Shared_vectors(string name)
    {
        var vector = SharedVectors.Case(VectorFile, name);
        var files = vector.GetProperty("files").EnumerateObject().ToDictionary(file => "/srv/app/" + file.Name, file => Content(file.Value));
        var scanner = new FakeDirectoryScanner(files.ToDictionary(file => file.Key, _ => ""));
        foreach (var (path, body) in files) scanner.Files[path] = body;
        var builder = new SnapshotBuilder();
        var result = new ProjectDependencySoftware(scanner, ["/srv/app"], []).Collect(builder);
        Assert.True(result.Ok, result.Error);
        Assert.Equal(vector.GetProperty("packages").EnumerateArray().Select(SharedVectors.Strings),
            builder.Packages.Select(p => new[] { p.Source, p.Name, p.Version, p.DependencyScope }));
        Assert.All(builder.Packages, p => Assert.Equal(("library", ""), (p.PackageType, p.Arch)));
        Assert.Equal(vector.GetProperty("warning").GetString(), result.Warning);
    }

    [Fact]
    public void Names_are_matched_without_case_and_unsupported_formats_are_ignored()
    {
        foreach (var name in new[] { "package-lock.json", "npm-shrinkwrap.json", "Pipfile.lock", "poetry.lock", "Cargo.lock", "composer.lock", "packages.lock.json",
                                     "Gemfile.lock", "gradle.lockfile", "requirements.txt", "requirements-dev.txt", "requirements_test.txt" })
            Assert.True(Lockfiles.IsLockfile(name) && Lockfiles.IsLockfile(name.ToUpperInvariant()), name);
        // 해석하지 않는 형식이다. 워크스페이스 패키지를 가려낼 수 없으므로 이름도 보내지 않는다
        foreach (var name in new[] { "yarn.lock", "pnpm-lock.yaml", "uv.lock", "package.json", "requirements.in" }) Assert.False(Lockfiles.IsLockfile(name), name);
    }

    internal static string Npm(params (string Name, string Version)[] packages) => JsonSerializer.Serialize(new
    {
        lockfileVersion = 3, packages = packages.ToDictionary(p => "node_modules/" + p.Name, p => new { version = p.Version }),
    });

    private static (int Accepted, int Rejected) Count(string name, string version)
    {
        var (packages, rejected) = Lockfiles.Parse(new Lockfile("package-lock.json", Npm((name, version))));
        return (packages.Count, rejected);
    }

    [Theory]
    [InlineData(256, 128, true)] [InlineData(257, 128, false)] [InlineData(256, 129, false)]
    public void Overlong_names_and_versions_are_dropped_alone(int name, int version, bool accepted)
    {
        var (packages, rejected) = Lockfiles.Parse(new Lockfile("package-lock.json", Npm((new string('a', name), "1." + new string('0', version - 2)), ("ms", "2.1.3"))));
        Assert.Contains(packages, p => p.Package == new Dependency("npm", "ms", "2.1.3"));
        Assert.Equal(accepted ? (2, 0) : (1, 1), (packages.Count, rejected));
    }

    [Theory]
    [InlineData("@scope/real.name~1!*'()", true)] [InlineData("quo\"te", false)] [InlineData("back\\slash", false)] [InlineData("\u007f", false)] [InlineData("line\n", false)]
    public void Names_use_only_characters_that_json_sends_as_they_are(string name, bool accepted) =>
        Assert.Equal(accepted ? (1, 0) : (0, 1), Count(name, "1.0.0"));

    [Theory]
    [InlineData("1", true)] [InlineData("v1.2.3", true)] [InlineData("1.2.3rc1", true)] [InlineData("1rc1", true)] [InlineData("2.0.0-beta.1+build.5", true)]
    [InlineData("1.0_1", true)] [InlineData("1.0.post2", true)] [InlineData("33.2.1-JRE", true)] [InlineData("1.16.7-x86_64-linux", true)]
    [InlineData("", false)] [InlineData("latest", false)] [InlineData("1.", false)] [InlineData(">=1.0", false)] [InlineData("1.0 ", false)] [InlineData("1.0\n", false)]
    [InlineData("1.x!", false)] [InlineData("１.0", false)] [InlineData("1.0-\u212a", false)] [InlineData("1.0-é", false)] [InlineData("dev-main", false)]
    public void Only_exact_versions_are_accepted(string version, bool accepted) =>
        Assert.Equal(accepted ? (1, 0) : (0, 1), Count("left-pad", version));

    [Fact]
    public void The_last_of_repeated_keys_is_the_one_npm_installs()
    {
        var text = """{"packages": {"node_modules/ms": {"version": "1.0.0"}, "node_modules/ms": {"version": "2.1.3"}}}""";
        Assert.Equal("2.1.3", Assert.Single(Lockfiles.Parse(new Lockfile("package-lock.json", text)).Packages).Package.Version);
    }

    [Fact]
    public void Broken_escapes_only_drop_the_items_that_use_them()
    {
        var text = """{"packages": {"node_modules/a": {"versio\ud800": "x", "version": "1.0.0"}, "node_modules/\udc00\ud800": {"version": "1.0.0"}, """ +
                   """ "n\ud83d\ude00": {}, "\\ud800": {}, "node_modules/\ud83d\ude00": {}, "node_modules/\ud83d\ude01": {}}}""";
        var (packages, rejected) = Lockfiles.Parse(new Lockfile("package-lock.json", text));
        Assert.Equal(("a", 3), (Assert.Single(packages).Package.Name, rejected));      // 짝이 맞는 글자는 바꾸지 않아 서로 다른 이름으로 남는다
    }

    [Theory]
    [InlineData("<<<<<<< HEAD")] [InlineData(">>>>>>> feature")]
    public void A_half_resolved_merge_conflict_is_refused(string marker) =>
        Assert.Throws<LockfileException>(() => Lockfiles.Parse(new Lockfile("requirements.txt", $"{marker}\nflask==3.0.0\n")));

    [Theory]
    [InlineData("a==1\n")] [InlineData("a\n")]
    public void A_file_with_too_many_entries_is_refused(string line)
    {
        var (packages, rejected) = Lockfiles.Parse(new Lockfile("requirements.txt", string.Concat(Enumerable.Repeat(line, 3))), maxEntries: 3);
        Assert.Equal(3, packages.Count + rejected);
        Assert.Throws<LockfileException>(() => Lockfiles.Parse(new Lockfile("requirements.txt", string.Concat(Enumerable.Repeat(line, 4))), maxEntries: 3));
    }

    [Fact]
    public void Random_structures_never_escape_as_unexpected_errors()
    {
        // 형식을 확인하지 않고 값을 쓰는 곳이 있으면 InvalidOperationException 으로 드러난다
        var random = new Random(20261224);
        string[] keys = ["packages", "packages-dev", "dependencies", "default", "develop", "name", "version", "resolved", "dev", "link", "dist", "type",
            "path", "file", "node_modules/a", "a", "devDependencies"];
        string[] leaves = ["null", "true", "1", "1.5", "\"1.0\"", "\"file:x\"", "\"a\"", "\"==1.0\"", "\"\"", "\"\\ud800\""];
        string Value(int depth)
        {
            var kind = random.Next(depth > 0 ? 3 : 1);
            if (kind == 0) return leaves[random.Next(leaves.Length)];
            var children = Enumerable.Range(0, random.Next(4)).Select(_ => kind == 1 ? Value(depth - 1) : $"\"{keys[random.Next(keys.Length)]}\": {Value(depth - 1)}");
            return kind == 1 ? $"[{string.Join(',', children)}]" : $"{{{string.Join(',', children)}}}";
        }
        var parsed = 0;
        for (var i = 0; i < 4000; i++)
        {
            var (text, manifest) = (Value(5), Value(3));
            foreach (var name in new[] { "package-lock.json", "Pipfile.lock", "composer.lock", "packages.lock.json" })
                try
                {
                    Lockfiles.Parse(new Lockfile(name, text, manifest));
                    parsed++;
                }
                catch (LockfileException) { }
        }
        Assert.True(parsed > 1000, parsed.ToString());
    }
}

[CollectionDefinition(nameof(Alone), DisableParallelization = true)]
public class Alone;

/// <summary>남이 스캔 경로에 둘 수 있는 파일. 이 프로세스가 쓴 CPU 시간으로 재므로 다른 시험과 함께 돌리지 않는다. 벽시계로 재면 컴퓨터가 바쁠 때 실패한다.</summary>
[Collection(nameof(Alone))]
public class HostileLockfileTests
{
    // 길이의 제곱으로 느려지면 몇 초가 넘고, 비례하면 수십 밀리초가 걸리는 크기다. 정규식은 같은 글자가 이어지면 한꺼번에 건너뛰어, 한 줄은 훨씬 길어야 드러난다
    private const int Long = 60_000, OneLine = 1_000_000;
    private static string Many(string unit, int count = Long) => new StringBuilder().Insert(0, unit, count).ToString();

    private static readonly Dictionary<string, (string Name, string Text)> Hostile = new()
    {
        ["npm version"] = ("package-lock.json", LockfileTests.Npm(("a", "1" + Many(".1", OneLine) + "!"))),
        ["npm name"] = ("package-lock.json", LockfileTests.Npm((Many("a/", OneLine), "1.0"))),
        ["npm number"] = ("package-lock.json", "{\"packages\": {}, \"n\": " + Many("1") + "}"),
        ["npm nesting"] = ("package-lock.json", Many("{\"a\":")),
        ["npm escapes"] = ("package-lock.json", "{\"" + Many("\\ud800") + Many("\\\\") + "\": 1}"),
        ["npm members"] = ("package-lock.json", "{\"packages\": {\"node_modules/a\": {" + Many("\"a\": 1, ") + "\"a\": 1}}}"),
        ["pin version"] = ("requirements.txt", "a==1" + Many(".1", OneLine) + "!"),
        ["pin spaces"] = ("requirements.txt", "a" + Many(" ", OneLine) + "!"),
        ["pin extras"] = ("requirements.txt", "a[" + Many("b", OneLine)),
        ["pin name"] = ("requirements.txt", Many("a", OneLine) + "!"),
        ["pin comment"] = ("requirements.txt", "a==1 " + Many("#", OneLine)),
        ["pin continuation"] = ("requirements.txt", Many("a==1 \\\n")),
        ["requirements name"] = ("requirements" + Many("-dev") + "x.txt", "a==1"),
        ["toml string"] = ("poetry.lock", "[[package]]\nname = \"" + Many("a", OneLine)),
        ["toml key"] = ("poetry.lock", "[[package]]\nname" + Many(" ", OneLine)),
        ["toml quotes"] = ("poetry.lock", "[[package]]\ngroups = [" + Many("\"")),
        ["toml tables"] = ("poetry.lock", Many("[[package]]\ngroups = [", Long / 10)),
        ["cargo tables"] = ("Cargo.lock", Many("[[package]]\n")),
        ["gem"] = ("Gemfile.lock", "GEM\n  specs:\n    " + Many("a") + Many(" (")),
        ["gradle"] = ("gradle.lockfile", Many("a:") + "=" + Many(",")),
        ["line breaks"] = ("Gemfile.lock", Many("\r\n\r")),
    };

    public static TheoryData<string> HostileNames() => new(Hostile.Keys);

    [Theory, MemberData(nameof(HostileNames))]
    public void Hostile_input_takes_time_proportional_to_its_length(string name)
    {
        var before = Environment.CpuUsage.TotalTime;
        try { Lockfiles.Parse(new Lockfile(Hostile[name].Name, Hostile[name].Text)); }
        catch (LockfileException) { }
        var used = Environment.CpuUsage.TotalTime - before;
        Assert.True(used < TimeSpan.FromSeconds(1.5), used.ToString());
    }
}
