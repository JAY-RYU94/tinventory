using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text;
using System.Text.RegularExpressions;
using System.IO;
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

public sealed record CollectorResult(string Name, bool Ok, string? Error);

public interface ICollector
{
    string Name { get; }
    CollectorResult Collect(SnapshotBuilder builder);
}

/// <summary>템플릿 메서드: Run(외부 접근) → Parse(순수 변환) → Contribute(결과 반영). 어떤 예외도 실패 결과로 바꿔 다른 수집기를 막지 않는다.</summary>
public abstract class CollectorBase<TRaw, TValue> : ICollector
{
    public abstract string Name { get; }
    protected abstract TRaw Run();
    protected abstract TValue Parse(TRaw raw);
    protected abstract void Contribute(SnapshotBuilder builder, TValue value);

    public CollectorResult Collect(SnapshotBuilder builder)
    {
        try
        {
            var value = Parse(Run());   // 반영은 성공이 확정된 뒤에만(부분 결과가 남지 않게)
            Contribute(builder, value);
            return new CollectorResult(Name, true, null);
        }
        catch (Exception ex)
        {
            return new CollectorResult(Name, false, $"{ex.GetType().Name}: {ex.Message}");
        }
    }
}

internal static class Values
{
    public static string Str(IReadOnlyDictionary<string, object?> v, string key) => v.TryGetValue(key, out var o) ? Convert.ToString(o, CultureInfo.InvariantCulture)?.Trim() ?? "" : "";

    /// <summary>DWORD 는 int, QWORD 는 long 으로 온다 — 어느 쪽이든 정수로 읽는다.</summary>
    public static long Num(IReadOnlyDictionary<string, object?> v, string key, long fallback = 0)
    {
        if (!v.TryGetValue(key, out var o) || o is null) return fallback;
        try { return Convert.ToInt64(o, CultureInfo.InvariantCulture); } catch (Exception ex) when (ex is FormatException or InvalidCastException or OverflowException) { return fallback; }
    }
}

public abstract class SoftwareCollector : CollectorBase<object, List<PackageRecord>>
{
    protected abstract string Source { get; }
    public override string Name => $"software.{Source}";
    protected override void Contribute(SnapshotBuilder b, List<PackageRecord> value) => b.Packages.AddRange(value);
}

public sealed class WinRegistrySoftware(IRegistryReader registry) : SoftwareCollector
{
    protected override string Source => "win_registry";
    private static readonly (int View, string Arch)[] Views = { (64, "x64"), (32, "x86") };
    private static readonly HashSet<string> UpdateTypes = new(StringComparer.OrdinalIgnoreCase)
        { "update", "hotfix", "security update", "update rollup", "service pack", "critical update" };
    private static readonly Regex KbKey = new(@"^KB\d+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    protected override object Run()
    {
        var entries = new List<(string Arch, string Sub, IReadOnlyDictionary<string, object?> Values)>();
        foreach (var (view, arch) in Views)
            foreach (var sub in registry.SubKeys(WindowsKeys.Uninstall, view))
                if (registry.Values($@"{WindowsKeys.Uninstall}\{sub}", view) is { } vals) entries.Add((arch, sub, vals));
        return entries;
    }

    protected override List<PackageRecord> Parse(object raw)
    {
        var seen = new Dictionary<(string, string, string), PackageRecord>();
        foreach (var (arch, sub, vals) in (List<(string Arch, string Sub, IReadOnlyDictionary<string, object?> Values)>)raw)
        {
            var name = Values.Str(vals, "DisplayName");
            if (name.Length == 0) continue;
            if (Values.Num(vals, "SystemComponent") == 1 || Values.Str(vals, "ParentKeyName").Length > 0) continue;
            if (UpdateTypes.Contains(Values.Str(vals, "ReleaseType")) || KbKey.IsMatch(sub)) continue;   // 업데이트 항목은 핫픽스 수집기가 맡는다
            var version = Values.Str(vals, "DisplayVersion");
            seen.TryAdd((name, version, arch), new PackageRecord(Source, name, version, arch, "application", "unknown"));
        }
        return seen.Values.ToList();
    }
}

public sealed class WinHotfixSoftware(ICommandRunner runner) : SoftwareCollector
{
    protected override string Source => "win_hotfix";

    protected override object Run()
    {
        var res = runner.Run(WindowsCommands.Hotfix, TimeSpan.FromSeconds(120));
        if (res.ExitCode != 0 || !string.IsNullOrWhiteSpace(res.Stderr))
            throw new InvalidOperationException($"핫픽스 조회 실패({res.ExitCode}): {(res.Stderr.Length > 0 ? res.Stderr : res.Stdout).Trim()}");
        return res.Stdout;
    }

    protected override List<PackageRecord> Parse(object raw)
    {
        var text = ((string)raw).Trim();
        if (text.Length == 0) return new();
        using var doc = JsonDocument.Parse(text);
        // PowerShell 은 1건이면 객체, 여러 건이면 배열을 낸다
        var items = doc.RootElement.ValueKind == JsonValueKind.Array ? doc.RootElement.EnumerateArray().ToList() : new List<JsonElement> { doc.RootElement };
        return items.Select(i => i.TryGetProperty("HotFixID", out var id) ? id.GetString()?.Trim() : null)
            .Where(id => !string.IsNullOrEmpty(id)).Distinct().Select(id => new PackageRecord(Source, id!, "", "", "os", "unknown")).ToList();
    }
}

/// <summary>Bounded lockfile scanner. It sends package names, exact versions and scope, never project paths or file contents.</summary>
public sealed class ProjectDependencySoftware(IReadOnlyList<string>? roots) : SoftwareCollector
{
    protected override string Source => "project_dependencies";
    private const int MaxDepth = 8, MaxDirectories = 6000, MaxLockFiles = 2000, MaxFileBytes = 8 * 1024 * 1024, MaxPackages = 50000;
    private static readonly HashSet<string> Skip = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", ".hg", ".svn", "node_modules", "vendor", ".venv", "venv", "env", ".tox", ".cache",
        "__pycache__", ".pytest_cache", ".mypy_cache", "dist", "build", "target", "bin", "obj", "AppData",
        "Windows", "Program Files", "Program Files (x86)",
    };
    private static readonly Regex Version = new(@"^v?\d+(?:\.\d+)*(?:(?:a|b|rc|alpha|beta|post|dev)\d*|[-+._][0-9A-Za-z][0-9A-Za-z.+_-]*)?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex Requirement = new(@"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^]]+\])?\s*==\s*([^\s;#]+)", RegexOptions.CultureInvariant);
    private static readonly Regex Pep503 = new(@"[-_.]+", RegexOptions.CultureInvariant);

    private static IEnumerable<string> DefaultRoots()
    {
        var user = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return new[] { user, @"C:\src", @"C:\workspace", @"C:\workspaces", @"C:\inetpub\wwwroot" }
            .Where(p => !string.IsNullOrWhiteSpace(p)).Distinct(StringComparer.OrdinalIgnoreCase);
    }

    protected override object Run()
    {
        var wanted = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "package-lock.json", "npm-shrinkwrap.json", "Pipfile.lock", "poetry.lock",
              "Cargo.lock", "composer.lock", "packages.lock.json", "Gemfile.lock", "gradle.lockfile" };
        var found = new List<string>();
        var visited = 0;
        IEnumerable<string> scanRoots = roots ?? DefaultRoots().ToArray();
        foreach (var rawRoot in scanRoots)
        {
            if (!Directory.Exists(rawRoot))
            {
                if (roots is not null) throw new InvalidOperationException("설정한 프로젝트 스캔 경로를 찾지 못했습니다.");
                continue;
            }
            if (visited >= MaxDirectories) throw new InvalidOperationException("프로젝트 스캔 디렉터리 한도에 도달했습니다.");
            var pending = new Stack<(string Path, int Depth)>();
            pending.Push((rawRoot, 0));
            while (pending.Count > 0 && visited < MaxDirectories)
            {
                var (directory, depth) = pending.Pop();
                visited++;
                try
                {
                    foreach (var file in Directory.EnumerateFiles(directory))
                    {
                        var name = Path.GetFileName(file);
                        if (wanted.Contains(name) || (name.StartsWith("requirements", StringComparison.OrdinalIgnoreCase)
                            && name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase)))
                            try
                            {
                                if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) == 0)
                                {
                                    if (found.Count >= MaxLockFiles)
                                        throw new InvalidOperationException("프로젝트 잠금 파일 수 한도에 도달했습니다.");
                                    found.Add(file);
                                }
                            }
                            catch (InvalidOperationException) { throw; }
                            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                            { throw new InvalidOperationException("프로젝트 스캔 경로를 완전히 읽지 못했습니다."); }
                    }
                    if (depth >= MaxDepth)
                    {
                        if (Directory.EnumerateDirectories(directory).Any(child => !Skip.Contains(Path.GetFileName(child))
                            && (File.GetAttributes(child) & FileAttributes.ReparsePoint) == 0))
                            throw new InvalidOperationException("프로젝트 스캔 깊이 한도에 도달했습니다.");
                        continue;
                    }
                    foreach (var child in Directory.EnumerateDirectories(directory))
                    {
                        var name = Path.GetFileName(child);
                        try
                        {
                            if (!Skip.Contains(name) && (File.GetAttributes(child) & FileAttributes.ReparsePoint) == 0)
                                pending.Push((child, depth + 1));
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                        { throw new InvalidOperationException("프로젝트 스캔 경로를 완전히 읽지 못했습니다."); }
                    }
                }
                catch (InvalidOperationException) { throw; }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                { throw new InvalidOperationException("프로젝트 스캔 경로를 완전히 읽지 못했습니다."); }
            }
            if (pending.Count > 0) throw new InvalidOperationException("프로젝트 스캔 디렉터리 한도에 도달했습니다.");
        }
        return found;
    }

    private static string? ReadSmall(string path)
    {
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return null;
            if (new FileInfo(path).Length > MaxFileBytes)
                throw new InvalidOperationException("프로젝트 잠금 파일이 크기 제한을 초과했습니다.");
            return File.ReadAllText(path);
        }
        catch (InvalidOperationException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DecoderFallbackException)
        { throw new InvalidOperationException("프로젝트 잠금 파일을 읽지 못했습니다."); }
    }

    private static string ExactVersion(string? value) =>
        value is not null && Version.IsMatch(value.Trim()) ? value.Trim() : "";

    private static void Add(Dictionary<(string Source, string Name, string Version), string> rows,
        string source, string name, string version, string scope)
    {
        if (name.Length == 0 || version.Length == 0) return;
        var key = (source, name, version);
        if (!rows.TryGetValue(key, out var old) || (old != "runtime" && scope == "runtime"))
            rows[key] = scope;
        else if (old != "runtime" && scope == "development")
            rows[key] = "development";
    }

    protected override List<PackageRecord> Parse(object raw)
    {
        var rows = new Dictionary<(string Source, string Name, string Version), string>();
        foreach (var path in (List<string>)raw)
        {
            var name = Path.GetFileName(path);
            if (name.Equals("package-lock.json", StringComparison.OrdinalIgnoreCase)
                || name.Equals("npm-shrinkwrap.json", StringComparison.OrdinalIgnoreCase))
                ParseNpm(path, rows);
            else if (name.Equals("Pipfile.lock", StringComparison.OrdinalIgnoreCase))
                ParsePipfile(path, rows);
            else if (name.Equals("poetry.lock", StringComparison.OrdinalIgnoreCase))
                ParsePoetry(path, rows);
            else if (name.Equals("Cargo.lock", StringComparison.OrdinalIgnoreCase))
                ParseCargo(path, rows);
            else if (name.Equals("composer.lock", StringComparison.OrdinalIgnoreCase))
                ParseComposer(path, rows);
            else if (name.Equals("packages.lock.json", StringComparison.OrdinalIgnoreCase))
                ParseNuget(path, rows);
            else if (name.Equals("Gemfile.lock", StringComparison.OrdinalIgnoreCase))
                ParseRuby(path, rows);
            else if (name.Equals("gradle.lockfile", StringComparison.OrdinalIgnoreCase))
                ParseGradle(path, rows);
            else
                ParseRequirements(path, rows);
            if (rows.Count > MaxPackages)
                throw new InvalidOperationException("프로젝트 의존성 수 한도에 도달했습니다.");
        }
        return rows.OrderBy(x => x.Key.Source).ThenBy(x => x.Key.Name).ThenBy(x => x.Key.Version)
            .Select(x => new PackageRecord(x.Key.Source, x.Key.Name, x.Key.Version, "", "library", x.Value)).ToList();
    }

    private static void ParseNpm(string path, Dictionary<(string Source, string Name, string Version), string> rows)
    {
        var raw = ReadSmall(path);
        if (raw is null) return;
        try
        {
            using var doc = JsonDocument.Parse(raw);
            var rootScopes = new Dictionary<string, string>(StringComparer.Ordinal);
            var manifestPath = Path.Combine(Path.GetDirectoryName(path)!, "package.json");
            var manifest = File.Exists(manifestPath) ? ReadSmall(manifestPath) : null;
            if (manifest is not null)
            {
                using var package = JsonDocument.Parse(manifest);
                foreach (var (field, scope) in new[] { ("dependencies", "runtime"), ("optionalDependencies", "runtime"), ("devDependencies", "development") })
                    if (package.RootElement.TryGetProperty(field, out var deps) && deps.ValueKind == JsonValueKind.Object)
                        foreach (var dep in deps.EnumerateObject())
                            if (scope == "runtime" || !rootScopes.ContainsKey(dep.Name)) rootScopes[dep.Name] = scope;
            }
            if (doc.RootElement.TryGetProperty("packages", out var packages) && packages.ValueKind == JsonValueKind.Object
                && packages.EnumerateObject().Any())
            {
                foreach (var entry in packages.EnumerateObject())
                {
                    if (entry.Name.Length == 0 || !entry.Value.TryGetProperty("version", out var versionNode)) continue;
                    var version = ExactVersion(versionNode.GetString());
                    if (version.Length == 0) continue;
                    string packageName = entry.Value.TryGetProperty("name", out var nameNode) ? nameNode.GetString() ?? "" : "";
                    if (packageName.Length == 0)
                    {
                        var marker = "/node_modules/";
                        var normalized = entry.Name.Replace('\\', '/');
                        packageName = normalized.StartsWith("node_modules/", StringComparison.Ordinal)
                            ? normalized["node_modules/".Length..]
                            : normalized.LastIndexOf(marker, StringComparison.Ordinal) >= 0
                                ? normalized[(normalized.LastIndexOf(marker, StringComparison.Ordinal) + marker.Length)..] : "";
                    }
                    var topLevel = entry.Name.StartsWith("node_modules/", StringComparison.Ordinal)
                        && !entry.Name.Contains("/node_modules/", StringComparison.Ordinal);
                    var scope = topLevel && rootScopes.TryGetValue(packageName, out var direct) ? direct
                        : entry.Value.TryGetProperty("dev", out var dev) && dev.ValueKind == JsonValueKind.True ? "development"
                        : entry.Value.TryGetProperty("dev", out dev) && dev.ValueKind == JsonValueKind.False ? "runtime" : "unknown";
                    Add(rows, "npm", packageName, version, scope);
                }
            }
            else if (doc.RootElement.TryGetProperty("dependencies", out var deps))
                VisitNpm(deps, false, rootScopes, rows, true);
        }
        catch (JsonException ex) { throw new InvalidOperationException("프로젝트 잠금 파일을 해석하지 못했습니다.", ex); }
    }

    private static void VisitNpm(JsonElement deps, bool inheritedDev, Dictionary<string, string> rootScopes,
        Dictionary<(string Source, string Name, string Version), string> rows, bool topLevel)
    {
        if (deps.ValueKind != JsonValueKind.Object) return;
        foreach (var entry in deps.EnumerateObject())
        {
            var item = entry.Value;
            if (item.ValueKind != JsonValueKind.Object) continue;
            var version = item.TryGetProperty("version", out var v) ? ExactVersion(v.GetString()) : "";
            var isDev = item.TryGetProperty("dev", out var dev) && dev.ValueKind == JsonValueKind.True;
            var scope = topLevel && rootScopes.TryGetValue(entry.Name, out var direct) ? direct
                : isDev || inheritedDev ? "development"
                : item.TryGetProperty("dev", out dev) && dev.ValueKind == JsonValueKind.False ? "runtime" : "unknown";
            Add(rows, "npm", entry.Name, version, scope);
            if (item.TryGetProperty("dependencies", out var nested))
                VisitNpm(nested, inheritedDev || isDev, rootScopes, rows, false);
        }
    }

    private static void ParsePipfile(string path, Dictionary<(string Source, string Name, string Version), string> rows)
    {
        var raw = ReadSmall(path);
        if (raw is null) return;
        try
        {
            using var doc = JsonDocument.Parse(raw);
            foreach (var (section, scope) in new[] { ("default", "runtime"), ("develop", "development") })
                if (doc.RootElement.TryGetProperty(section, out var packages) && packages.ValueKind == JsonValueKind.Object)
                    foreach (var package in packages.EnumerateObject())
                    {
                        var pinned = package.Value.ValueKind == JsonValueKind.Object
                            && package.Value.TryGetProperty("version", out var v) ? v.GetString() ?? "" : "";
                        var version = ExactVersion(pinned.StartsWith("==", StringComparison.Ordinal) ? pinned[2..] : "");
                        Add(rows, "pypi", Pep503.Replace(package.Name, "-").ToLowerInvariant(), version, scope);
                    }
        }
        catch (JsonException ex) { throw new InvalidOperationException("Python 잠금 파일을 해석하지 못했습니다.", ex); }
    }

    private static void ParsePoetry(string path, Dictionary<(string Source, string Name, string Version), string> rows)
    {
        var raw = ReadSmall(path);
        if (raw is null) return;
        var blocks = Regex.Split(raw, @"(?m)^\[\[package\]\]\s*$").Skip(1).ToList();
        if (blocks.Count == 0) throw new InvalidOperationException("Poetry 잠금 파일을 해석하지 못했습니다.");
        foreach (var block in blocks)
        {
            var name = Regex.Match(block, "(?m)^name\\s*=\\s*[\"']([^\"']+)[\"']\\s*$");
            var version = Regex.Match(block, "(?m)^version\\s*=\\s*[\"']([^\"']+)[\"']\\s*$");
            if (!name.Success || !version.Success)
                throw new InvalidOperationException("Poetry 잠금 파일에 패키지 이름 또는 버전이 없습니다.");
            var groups = Regex.Match(block, "(?m)^groups\\s*=\\s*\\[([^]]*)\\]");
            var oldCategory = Regex.Match(block, "(?m)^category\\s*=\\s*[\"']([^\"']+)[\"']");
            var groupNames = groups.Success ? Regex.Matches(groups.Groups[1].Value, "[\"']([^\"']+)[\"']")
                .Select(m => m.Groups[1].Value).ToHashSet(StringComparer.Ordinal) : new HashSet<string>();
            var scope = groupNames.Contains("main") || oldCategory.Success && oldCategory.Groups[1].Value == "main" ? "runtime"
                : groupNames.Count > 0 && groupNames.IsSubsetOf(new[] { "dev", "test", "docs", "lint" }.ToHashSet()) ? "development" : "unknown";
            Add(rows, "pypi", Pep503.Replace(name.Groups[1].Value, "-").ToLowerInvariant(),
                ExactVersion(version.Groups[1].Value), scope);
        }
    }

    private static void ParseRequirements(string path, Dictionary<(string Source, string Name, string Version), string> rows)
    {
        var raw = ReadSmall(path);
        if (raw is null) return;
        var stem = Path.GetFileNameWithoutExtension(path);
        var scope = Regex.IsMatch(stem, @"(?:^|[-_.])(dev|test|lint|docs|ci)(?:$|[-_.])", RegexOptions.IgnoreCase)
            ? "development" : "runtime";
        foreach (var line in raw.Split('\n'))
        {
            if (line.Contains(';')) continue;  // 환경 조건은 현재 호스트에서 평가할 수 없다.
            var match = Requirement.Match(line);
            if (match.Success)
                Add(rows, "pypi", Pep503.Replace(match.Groups[1].Value, "-").ToLowerInvariant(),
                    ExactVersion(match.Groups[2].Value), scope);
        }
    }

    private static void ParseCargo(string path, Dictionary<(string Source, string Name, string Version), string> rows)
    {
        var raw = ReadSmall(path);
        if (raw is null) return;
        var blocks = Regex.Split(raw, @"(?m)^\[\[package\]\]\s*$").Skip(1).ToList();
        if (blocks.Count == 0) throw new InvalidOperationException("Cargo 잠금 파일을 해석하지 못했습니다.");
        foreach (var block in blocks)
        {
            var name = Regex.Match(block, "(?m)^name\\s*=\\s*[\"']([^\"']+)[\"']\\s*$");
            var version = Regex.Match(block, "(?m)^version\\s*=\\s*[\"']([^\"']+)[\"']\\s*$");
            var source = Regex.Match(block, "(?m)^source\\s*=\\s*[\"']([^\"']+)[\"']\\s*$");
            if (source.Success && name.Success && version.Success)
                Add(rows, "cargo", name.Groups[1].Value, ExactVersion(version.Groups[1].Value), "unknown");
        }
    }

    private static void ParseComposer(string path, Dictionary<(string Source, string Name, string Version), string> rows)
    {
        var raw = ReadSmall(path);
        if (raw is null) return;
        try
        {
            using var doc = JsonDocument.Parse(raw);
            foreach (var (section, scope) in new[] { ("packages", "runtime"), ("packages-dev", "development") })
                if (doc.RootElement.TryGetProperty(section, out var packages) && packages.ValueKind == JsonValueKind.Array)
                    foreach (var package in packages.EnumerateArray())
                    {
                        var name = package.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "";
                        var version = package.TryGetProperty("version", out var v) ? v.GetString() : null;
                        Add(rows, "composer", name.ToLowerInvariant(), ExactVersion(version), scope);
                    }
        }
        catch (JsonException ex) { throw new InvalidOperationException("Composer 잠금 파일을 해석하지 못했습니다.", ex); }
    }

    private static void ParseNuget(string path, Dictionary<(string Source, string Name, string Version), string> rows)
    {
        var raw = ReadSmall(path);
        if (raw is null) return;
        try
        {
            using var doc = JsonDocument.Parse(raw);
            if (!doc.RootElement.TryGetProperty("dependencies", out var frameworks)
                || frameworks.ValueKind != JsonValueKind.Object) return;
            foreach (var framework in frameworks.EnumerateObject())
            {
                if (framework.Value.ValueKind != JsonValueKind.Object) continue;
                foreach (var package in framework.Value.EnumerateObject())
                {
                    var entry = package.Value;
                    if (entry.ValueKind != JsonValueKind.Object) continue;
                    var version = entry.TryGetProperty("resolved", out var resolved) ? resolved.GetString()
                        : entry.TryGetProperty("resolvedVersion", out resolved) ? resolved.GetString() : null;
                    Add(rows, "nuget", package.Name.ToLowerInvariant(), ExactVersion(version), "unknown");
                }
            }
        }
        catch (JsonException ex) { throw new InvalidOperationException("NuGet 잠금 파일을 해석하지 못했습니다.", ex); }
    }

    private static void ParseRuby(string path, Dictionary<(string Source, string Name, string Version), string> rows)
    {
        var raw = ReadSmall(path);
        if (raw is null) return;
        var inSpecs = false;
        var foundSpecs = false;
        foreach (var line in raw.Split('\n'))
        {
            if (line == "  specs:") { inSpecs = true; foundSpecs = true; continue; }
            if (inSpecs && line.Length > 0 && !line.StartsWith("    ", StringComparison.Ordinal)) inSpecs = false;
            if (!inSpecs) continue;
            var match = Regex.Match(line, @"^    ([A-Za-z0-9][A-Za-z0-9_.-]*) \(([^)]+)\)$");
            if (match.Success)
                Add(rows, "rubygems", match.Groups[1].Value.ToLowerInvariant(), ExactVersion(match.Groups[2].Value), "unknown");
        }
        if (!foundSpecs) throw new InvalidOperationException("Gem 잠금 파일을 해석하지 못했습니다.");
    }

    private static void ParseGradle(string path, Dictionary<(string Source, string Name, string Version), string> rows)
    {
        var raw = ReadSmall(path);
        if (raw is null) return;
        foreach (var original in raw.Split('\n'))
        {
            var line = original.Trim();
            if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal) || !line.Contains('=')) continue;
            var pair = line.Split('=', 2);
            var coordinate = pair[0].Split(':');
            if (coordinate.Length < 3) continue;
            var packageName = string.Join(":", coordinate[..^1]);
            var version = ExactVersion(coordinate[^1]);
            var scopes = pair[1].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(value => value.ToLowerInvariant()).ToArray();
            var devOnly = scopes.Length > 0 && scopes.All(value =>
                value.StartsWith("test", StringComparison.Ordinal) || value.StartsWith("dev", StringComparison.Ordinal)
                || value.StartsWith("development", StringComparison.Ordinal) || value.StartsWith("androidtest", StringComparison.Ordinal));
            var runtime = scopes.Any(value => value.Contains("runtimeclasspath", StringComparison.Ordinal)
                || value.Contains("compileclasspath", StringComparison.Ordinal) || value.Contains("runtimeonly", StringComparison.Ordinal)
                || value.Contains("implementation", StringComparison.Ordinal) || value.Contains("api", StringComparison.Ordinal));
            Add(rows, "maven", packageName, version, devOnly ? "development" : runtime ? "runtime" : "unknown");
        }
    }
}

public sealed class WinKernel(IRegistryReader registry) : CollectorBase<(IReadOnlyDictionary<string, object?>? Values, bool Reboot), KernelInfo>
{
    public override string Name => "kernel";

    protected override (IReadOnlyDictionary<string, object?>? Values, bool Reboot) Run() =>
        (registry.Values(WindowsKeys.CurrentVersion), registry.KeyExists(WindowsKeys.RebootPending) || registry.KeyExists(WindowsKeys.RebootRequired));

    protected override KernelInfo Parse((IReadOnlyDictionary<string, object?>? Values, bool Reboot) raw)
    {
        if (raw.Values is null || Values.Str(raw.Values, "CurrentBuildNumber").Length == 0)
            throw new InvalidOperationException($"{WindowsKeys.CurrentVersion} 에서 CurrentBuildNumber 를 읽지 못했다");
        var running = $"10.0.{Values.Str(raw.Values, "CurrentBuildNumber")}.{Values.Num(raw.Values, "UBR")}";
        return new KernelInfo(running, new[] { running }, raw.Reboot);
    }

    protected override void Contribute(SnapshotBuilder b, KernelInfo value) => b.Kernel = value;
}

public sealed class WinOs(IRegistryReader registry) : CollectorBase<IReadOnlyDictionary<string, object?>?, OsInfo>
{
    public override string Name => "os";
    protected override IReadOnlyDictionary<string, object?>? Run() => registry.Values(WindowsKeys.CurrentVersion);

    protected override OsInfo Parse(IReadOnlyDictionary<string, object?>? raw)
    {
        if (raw is null) throw new InvalidOperationException($"{WindowsKeys.CurrentVersion} 를 읽지 못했다");
        var version = new[] { "DisplayVersion", "ReleaseId", "CurrentBuildNumber" }.Select(k => Values.Str(raw, k)).FirstOrDefault(s => s.Length > 0) ?? "";
        var product = Values.Str(raw, "ProductName");
        return new OsInfo("windows", product.Length > 0 ? product : "Windows", version);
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
    public override string Name => "network.interfaces";
    protected override IReadOnlyList<ProbeInterface> Run() => probe.Interfaces();

    protected override List<NetworkInterfaceInfo> Parse(IReadOnlyList<ProbeInterface> raw)
    {
        var result = new List<NetworkInterfaceInfo>();
        foreach (var pi in raw)
        {
            if (pi.InterfaceType == "Loopback") continue;
            // 전역 주소만(루프백·링크 로컬은 식별 정보가 아니고 잡음이다). IPv4 먼저, 같은 체계 안에서는 숫자순
            var addresses = pi.Addresses.Select(a => (Ip: NetUtil.Parse(a.Ip), a.PrefixLength))
                .Where(a => !IPAddress.IsLoopback(a.Ip) && !NetUtil.IsLinkLocal(a.Ip))
                .OrderBy(a => a.Ip.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).ThenBy(a => Convert.ToHexString(a.Ip.GetAddressBytes()))
                .Select(a => $"{a.Ip}/{a.PrefixLength}").ToList();
            var mac = NetUtil.Mac(pi.Mac);
            if (mac.Length == 0 && addresses.Count == 0) continue;     // MAC 도 주소도 없는 가상 장치(isatap 등)는 식별 정보가 없는 잡음
            var state = pi.Status switch { "Up" => "up", "Down" or "NotPresent" or "LowerLayerDown" => "down", _ => "unknown" };
            result.Add(new NetworkInterfaceInfo(pi.Name, mac, state, addresses));
        }
        return result.OrderBy(i => i.Name, StringComparer.Ordinal).ToList();
    }

    protected override void Contribute(SnapshotBuilder b, List<NetworkInterfaceInfo> value) => b.Interfaces.AddRange(value);
}

public sealed class WinPorts(INetworkProbe probe, int ephemeralStart = 49152) : CollectorBase<(IReadOnlyList<ProbeEndpoint> Tcp, IReadOnlyList<ProbeEndpoint> Udp), List<ListeningPort>>
{
    public override string Name => "network.ports";
    protected override (IReadOnlyList<ProbeEndpoint> Tcp, IReadOnlyList<ProbeEndpoint> Udp) Run() => (probe.TcpListeners(), probe.UdpListeners());

    protected override List<ListeningPort> Parse((IReadOnlyList<ProbeEndpoint> Tcp, IReadOnlyList<ProbeEndpoint> Udp) raw)
    {
        var found = new HashSet<ListeningPort>();
        foreach (var e in raw.Tcp) found.Add(new ListeningPort("tcp", e.Port, NetUtil.Parse(e.Address).ToString()));
        // UDP 는 '리슨' 개념이 없다: 시스템이 클라이언트 소켓에 임시로 나눠주는 동적 포트 범위는 서비스가 아니라 제외한다(TCP 리스너는 실제 서비스라 유지)
        foreach (var e in raw.Udp.Where(e => e.Port < ephemeralStart)) found.Add(new ListeningPort("udp", e.Port, NetUtil.Parse(e.Address).ToString()));
        return found.OrderBy(p => p.Proto, StringComparer.Ordinal).ThenBy(p => p.Port).ThenBy(p => p.Bind, StringComparer.Ordinal).ToList();
    }

    protected override void Contribute(SnapshotBuilder b, List<ListeningPort> value) => b.Ports.AddRange(value);
}
