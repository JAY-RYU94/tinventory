using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Swinventory.Agent.Models;

namespace Swinventory.Agent.Collectors;

/// <summary>Bounded lockfile scanner. It sends package names, exact versions and scope, never project paths or file contents.</summary>
public sealed class ProjectDependencySoftware(IReadOnlyList<string>? roots, IReadOnlyList<string> defaultRoots) : SoftwareCollector<object>
{
    public const string CollectorName = "software.project_dependencies";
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

    public static IReadOnlyList<string> DefaultRoots()
    {
        var user = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return new[] { user, @"C:\src", @"C:\workspace", @"C:\workspaces", @"C:\inetpub\wwwroot" }
            .Where(p => !string.IsNullOrWhiteSpace(p)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    protected override object Run()
    {
        var wanted = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "package-lock.json", "npm-shrinkwrap.json", "Pipfile.lock", "poetry.lock",
              "Cargo.lock", "composer.lock", "packages.lock.json", "Gemfile.lock", "gradle.lockfile" };
        var found = new List<string>();
        var visited = 0;
        foreach (var rawRoot in roots ?? defaultRoots)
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

    protected override Parsed<List<PackageRecord>> Parse(object raw)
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
