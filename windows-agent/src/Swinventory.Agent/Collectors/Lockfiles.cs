using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Swinventory.Agent.Collectors;

/// <param name="Manifest">같은 폴더의 package.json.</param>
internal sealed record Lockfile(string Name, string Text, string Manifest = "");

internal readonly record struct Dependency(string Source, string Name, string Version) : IComparable<Dependency>
{
    public int CompareTo(Dependency other)
    {
        var order = string.CompareOrdinal(Source, other.Source);
        if (order == 0) order = string.CompareOrdinal(Name, other.Name);
        return order == 0 ? string.CompareOrdinal(Version, other.Version) : order;
    }
}

/// <summary>잠금 파일의 구조를 해석하지 못했다.</summary>
internal sealed class LockfileException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>잠금 파일 해석(순수 변환). 버전이 고정된 외부 라이브러리만 뽑는다.
/// 저장소 안의 패키지(워크스페이스·경로 의존성)는 외부 라이브러리가 아니므로 내지 않는다. 이름이 사내 정보이기도 하다.
/// Python 에이전트와 같은 결과를 내야 하며 contracts/lockfile-vectors.json 이 두 구현의 기준이다.</summary>
internal static partial class Lockfiles
{
    public const string Runtime = "runtime", Development = "development", Unknown = "unknown";

    /// <summary>파일에 적힌 그대로의 이름·버전과 범위. 글자가 아니면 null 이며 형식은 Parse 가 검사한다.</summary>
    private readonly record struct Entry(string? Name, string? Version, string Scope);

    private const string RequirementsKey = "requirements.txt";
    private const int MaxVersion = 128;

    private static readonly Dictionary<string, (string Source, Func<Lockfile, IEnumerable<Entry>> Parse)> Formats = new(StringComparer.OrdinalIgnoreCase)
    {
        ["package-lock.json"] = ("npm", Npm), ["npm-shrinkwrap.json"] = ("npm", Npm),
        ["Pipfile.lock"] = ("pypi", Pipfile), ["poetry.lock"] = ("pypi", Poetry), [RequirementsKey] = ("pypi", Requirements),
        ["Cargo.lock"] = ("cargo", Cargo), ["composer.lock"] = ("composer", Composer), ["packages.lock.json"] = ("nuget", Nuget),
        ["Gemfile.lock"] = ("rubygems", Gemfile), ["gradle.lockfile"] = ("maven", Gradle),
    };

    // 다른 사용자가 둔 파일이라 걸리는 시간이 길이에 비례하는 식만 쓴다. 그래도 이 시간(밀리초)을 넘기면 그 파일만 버린다.
    // 바쁜 서버가 정상인 파일을 버리지 않도록 넉넉히 둔다.
    private const int Timeout = 10_000;

    // 저장소들이 이름에 쓰는 글자만 받는다. 다른 글자로 채운 이름 수만 개는 스냅샷을 서버의 한도 밖으로 밀어내 그 서버의 수집 전체를 막는다.
    // 따옴표와 역슬래시는 JSON 에서 두 배로 늘어나고, 쉼표와 여는 괄호는 서버가 값의 수로 센다. 길이도 서버가 받는 범위 안으로 묶는다.
    [GeneratedRegex(@"\A[A-Za-z0-9@/:._~!*'()-]{1,256}\z", RegexOptions.None, Timeout)] private static partial Regex PackageName();
    [GeneratedRegex(@"\Av?[0-9]+(?:(?:a|b|rc|alpha|beta|post|dev)[0-9]*|[-+._][0-9a-z][0-9a-z.+_-]*)?\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, Timeout)]
    private static partial Regex ExactVersion();
    [GeneratedRegex("[-_.]+", RegexOptions.None, Timeout)] private static partial Regex Separators();

    public static bool IsLockfile(string name) => Formats.ContainsKey(FormatKey(name));

    /// <summary>같은 폴더의 package.json 으로 의존성의 범위를 더 정확히 알 수 있는 파일.</summary>
    public static bool HasManifest(string name) => Formats[FormatKey(name)].Source == "npm";

    private static string FormatKey(string name) =>
        name.StartsWith("requirements", StringComparison.OrdinalIgnoreCase) && name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase) ? RequirementsKey : name;

    /// <summary>버전이 고정된 의존성과, 이름이나 버전을 확인하지 못해 버린 항목 수. 구조가 깨졌으면 LockfileException.</summary>
    /// <param name="maxEntries">아주 큰 모노레포도 만 건 남짓이다.</param>
    public static (List<(Dependency Package, string Scope)> Packages, int Rejected) Parse(Lockfile file, int maxEntries = 50_000)
    {
        var (source, parse) = Formats[FormatKey(file.Name)];
        var packages = new List<(Dependency, string)>();
        var count = 0;
        foreach (var (name, version, scope) in parse(file))
        {
            if (count++ == maxEntries) throw new LockfileException("항목이 너무 많다");
            // 대소문자를 가리지 않는 식은 k 에 켈빈 기호(U+212A)도 맞춘다
            if (name is not null && version is { Length: <= MaxVersion } && PackageName().IsMatch(name) && Ascii.IsValid(version) && ExactVersion().IsMatch(version))
                packages.Add((new Dependency(source, Normalize(source, name), version), scope));
        }
        return (packages, count - packages.Count);
    }

    /// <summary>BOM 이 가리키는 인코딩으로 읽는다(Windows PowerShell 의 pip freeze &gt; 는 UTF-16 이다).
    /// UTF-8 이 아닌 주석 때문에 파일 전체를 버리지 않도록 깨진 바이트는 바꿔 읽는다. 그런 이름·버전은 형식 검사에서 걸린다.</summary>
    public static string Decode(ReadOnlySpan<byte> data) => data switch
    {
        [0xFF, 0xFE, .. var utf16] => Encoding.Unicode.GetString(utf16),
        [0xFE, 0xFF, .. var utf16] => Encoding.BigEndianUnicode.GetString(utf16),
        [0xEF, 0xBB, 0xBF, .. var utf8] => Encoding.UTF8.GetString(utf8),
        _ => Encoding.UTF8.GetString(data),
    };

    /// <summary>이름을 가리지 않고 쓰는 저장소의 이름만 한 가지로 맞춘다. 젬은 RedCloth 처럼 대소문자가 이름의 일부다.</summary>
    private static string Normalize(string source, string name) => source switch
    {
        "pypi" => Separators().Replace(name, "-").ToLowerInvariant(),   // PEP 503
        "composer" or "nuget" => name.ToLowerInvariant(),
        _ => name,
    };

    // --- JSON 잠금 파일 ---

    /// <summary>짝이 없는 서로게이트(\ud800)를 \ufffd 로 바꾼다. 그대로 두면 그 이름을 읽을 때마다 예외가 되어 파일 전체를 막는다.
    /// 바꿔 두면 그 항목만 형식 검사에 걸린다.</summary>
    private static ReadOnlyMemory<char> WithoutLoneSurrogates(string text)
    {
        char[]? replaced = null;
        for (var at = text.IndexOf('\\'); at >= 0 && at + 2 < text.Length; at = text.IndexOf('\\', at))
        {
            var unit = Escaped(text.AsSpan(at));
            if (char.IsHighSurrogate(unit) && char.IsLowSurrogate(Escaped(text.AsSpan(at + 6)))) at += 6;
            else if (char.IsSurrogate(unit)) @"\ufffd".CopyTo((replaced ??= text.ToCharArray()).AsSpan(at));
            at += 2;
        }
        return replaced is null ? text.AsMemory() : replaced;
    }

    private static char Escaped(ReadOnlySpan<char> text) =>
        text is ['\\', 'u', _, _, _, _, ..] && ushort.TryParse(text[2..6], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var unit) ? (char)unit : '\0';

    private static JsonDocument Json(string text)
    {
        try
        {
            var document = JsonDocument.Parse(WithoutLoneSurrogates(text), new JsonDocumentOptions { MaxDepth = 1000 });
            if (document.RootElement.ValueKind == JsonValueKind.Object) return document;
            document.Dispose();
        }
        catch (JsonException ex) { throw new LockfileException("JSON 이 아니다", ex); }
        throw new LockfileException("최상위가 객체가 아니다");
    }

    private static JsonElement Get(JsonElement value, string key) =>
        value.ValueKind == JsonValueKind.Object && value.TryGetProperty(key, out var member) ? member : default;

    private static bool IsMissing(JsonElement value) => value.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null;

    private static string? Text(JsonElement value) => value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static bool IsLocal(JsonElement location) => Text(location)?.StartsWith("file:", StringComparison.Ordinal) == true;

    private static JsonElement Section(JsonDocument lockfile, string key, JsonValueKind kind)
    {
        var value = Get(lockfile.RootElement, key);
        return value.ValueKind == kind || IsMissing(value) ? value : throw new LockfileException($"{key} 의 형식이 올바르지 않다");
    }

    /// <summary>객체의 항목. 같은 키가 또 나오면 npm 처럼 뒤의 것을 쓴다. 객체가 아니면 비어 있다.</summary>
    private static Dictionary<string, JsonElement> Members(JsonElement value)
    {
        var members = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        if (value.ValueKind == JsonValueKind.Object)
            foreach (var member in value.EnumerateObject()) members[member.Name] = member.Value;
        return members;
    }

    private static IEnumerable<Entry> Npm(Lockfile file)
    {
        const string marker = "/node_modules/";
        var direct = NpmDirectScopes(file.Manifest);   // 먼저 끝내 두 파일의 객체가 함께 메모리에 올라가지 않게 한다
        using var lockfile = Json(file.Text);

        string Scope(string folder, bool topLevel, bool? dev) =>
            topLevel && direct.TryGetValue(folder, out var scope) ? scope : dev switch { true => Development, false => Runtime, null => Unknown };
        static bool? Dev(JsonElement entry) => Get(entry, "dev").ValueKind switch { JsonValueKind.True => true, JsonValueKind.False => false, _ => null };

        var packages = Members(Section(lockfile, "packages", JsonValueKind.Object));   // v2·v3
        foreach (var (key, entry) in packages)
        {
            var path = "/" + key;
            var at = path.LastIndexOf(marker, StringComparison.Ordinal);
            if (at < 0 || Get(entry, "link").ValueKind == JsonValueKind.True || IsLocal(Get(entry, "resolved"))) continue;
            var (folder, name) = (path[(at + marker.Length)..], Get(entry, "name"));
            yield return new Entry(IsMissing(name) || Text(name) is "" ? folder : Text(name), Text(Get(entry, "version")), Scope(folder, at == 0, Dev(entry)));
        }
        if (packages.Count > 0) yield break;

        var pending = new Stack<(JsonElement Dependencies, bool TopLevel, bool Dev)>();   // v1
        pending.Push((Section(lockfile, "dependencies", JsonValueKind.Object), true, false));
        while (pending.TryPop(out var level))
            foreach (var (name, entry) in Members(level.Dependencies))
            {
                var dev = level.Dev ? true : Dev(entry);
                var version = Get(entry, "version");
                if (!IsLocal(version)) yield return new Entry(name, Text(version), Scope(name, level.TopLevel, dev));
                pending.Push((Get(entry, "dependencies"), false, dev == true));
            }
    }

    private static Dictionary<string, string> NpmDirectScopes(string manifest)
    {
        var scopes = new Dictionary<string, string>(StringComparer.Ordinal);
        try
        {
            using var package = Json(manifest);
            foreach (var (field, scope) in new[] { ("devDependencies", Development), ("dependencies", Runtime), ("optionalDependencies", Runtime) })
                foreach (var name in Members(Get(package.RootElement, field)).Keys) scopes[name] = scope;
        }
        catch (LockfileException) { /* package.json 은 범위를 더 정확히 하는 데만 쓴다 */ }
        return scopes;
    }

    private static IEnumerable<Entry> Pipfile(Lockfile file)
    {
        using var lockfile = Json(file.Text);
        foreach (var (section, scope) in new[] { ("default", Runtime), ("develop", Development) })
            foreach (var (name, entry) in Members(Section(lockfile, section, JsonValueKind.Object)))
            {
                var location = Text(Get(entry, "path")) is { Length: > 0 } path ? path : Text(Get(entry, "file")) ?? "";
                if (location.Length > 0 && (!location.Contains("://", StringComparison.Ordinal) || location.StartsWith("file:", StringComparison.Ordinal))) continue;
                var version = Text(Get(entry, "version")) ?? "";
                yield return new Entry(name, version.StartsWith("==", StringComparison.Ordinal) ? version[2..] : version, scope);
            }
    }

    private static IEnumerable<Entry> Composer(Lockfile file)
    {
        using var lockfile = Json(file.Text);
        foreach (var (section, scope) in new[] { ("packages", Runtime), ("packages-dev", Development) })
            if (Section(lockfile, section, JsonValueKind.Array) is { ValueKind: JsonValueKind.Array } packages)
                foreach (var package in packages.EnumerateArray())
                    if (Text(Get(Get(package, "dist"), "type")) != "path")
                        yield return new Entry(Text(Get(package, "name")), Text(Get(package, "version")), scope);
    }

    private static IEnumerable<Entry> Nuget(Lockfile file)
    {
        using var lockfile = Json(file.Text);
        foreach (var packages in Members(Section(lockfile, "dependencies", JsonValueKind.Object)).Values)
            foreach (var (name, package) in Members(packages))
                if (Text(Get(package, "type")) != "Project") yield return new Entry(name, Text(Get(package, "resolved")), Unknown);
    }

    // --- 줄 단위 잠금 파일 ---

    private static readonly string[] LineBreaks = { "\r\n", "\r", "\n" };

    private static string[] Lines(string text)
    {
        var lines = text.Split(LineBreaks, StringSplitOptions.None);
        return lines.Any(line => line.StartsWith("<<<<<<< ", StringComparison.Ordinal) || line.StartsWith(">>>>>>> ", StringComparison.Ordinal))
            ? throw new LockfileException("병합 충돌이 풀리지 않았다") : lines;
    }

    /// <summary>아는 구조가 하나도 없는데 내용이 있으면 의존성 0건이 아니라 다른 파일이다.</summary>
    private static void Require(bool recognized, string[] lines)
    {
        if (!recognized && lines.Any(line => !string.IsNullOrWhiteSpace(line) && line[0] != '#')) throw new LockfileException("잠금 파일의 구조가 아니다");
    }

    [GeneratedRegex(@"\A([A-Za-z0-9_-]+)[ \t]*=[ \t]*(.*)", RegexOptions.None, Timeout)] private static partial Regex TomlKey();
    [GeneratedRegex(@"[""'][^""']+[""']", RegexOptions.None, Timeout)] private static partial Regex TomlString();

    /// <summary>[[package]] 마다 "키 → 값에 든 문자열들". [package.source] 의 키에는 "source." 를 붙인다.
    /// 도구가 만든 잠금 파일은 필요한 값을 한 줄에 하나씩 적어 TOML 해석기 없이 이것으로 충분하다.</summary>
    private static IEnumerable<Dictionary<string, string[]>> TomlPackages(string text)
    {
        var lines = Lines(text);
        Require(lines.Any(line => line.StartsWith('[') || TomlKey().IsMatch(line)), lines);
        Dictionary<string, string[]>? package = null;
        string? prefix = null;   // null 이면 이름이 같은 키가 섞이면 안 되는 다른 표
        foreach (var line in lines)
        {
            if (line.StartsWith('['))
            {
                var table = line.TrimEnd();
                if (table == "[[package]]")
                {
                    if (package is not null) yield return package;
                    (package, prefix) = (new Dictionary<string, string[]>(StringComparer.Ordinal), "");
                }
                else prefix = table == "[package.source]" ? "source." : null;
            }
            else if (package is not null && prefix is not null && TomlKey().Match(line) is { Success: true } pair)
                package[prefix + pair.Groups[1].Value] = TomlStrings(pair.Groups[2].Value);
        }
        if (package is not null) yield return package;
    }

    private static string[] TomlStrings(string value)
    {
        var strings = new List<string>();
        foreach (var quoted in TomlString().EnumerateMatches(value)) strings.Add(value.Substring(quoted.Index + 1, quoted.Length - 2));
        return strings.ToArray();
    }

    private static readonly string[] PoetryDevelopment = { "dev", "test", "docs", "lint" };

    private static IEnumerable<Entry> Poetry(Lockfile file)
    {
        foreach (var package in TomlPackages(file.Text))
        {
            if (package.GetValueOrDefault("source.type") is ["directory" or "file"]) continue;
            var groups = package.GetValueOrDefault("groups", []).Concat(package.GetValueOrDefault("category", [])).ToArray();
            var scope = groups.Contains("main") ? Runtime : groups.Length > 0 && groups.All(PoetryDevelopment.Contains) ? Development : Unknown;
            yield return new Entry(First(package, "name"), First(package, "version"), scope);
        }
    }

    private static string? First(Dictionary<string, string[]> package, string key) => package.GetValueOrDefault(key, []).FirstOrDefault();

    private static IEnumerable<Entry> Cargo(Lockfile file) =>
        TomlPackages(file.Text).Where(package => package.ContainsKey("source"))   // 워크스페이스·경로 크레이트에는 없다
            .Select(package => new Entry(First(package, "name"), First(package, "version"), Unknown));

    private static IEnumerable<Entry> Gemfile(Lockfile file)
    {
        var lines = Lines(file.Text);
        Require(lines.Any(line => line is "GEM" or "GIT" or "PATH" or "DEPENDENCIES"), lines);
        var section = "";
        foreach (var line in lines)
        {
            if (line is [not ' ', ..]) section = line;
            else if (section != "PATH" && line is [' ', ' ', ' ', ' ', not ' ', ..])   // 더 들여 쓴 줄은 그 젬의 요구 조건이다
            {
                var gem = line.Trim(' ', ')').Split(" (", 2);
                yield return new Entry(gem[0], gem.ElementAtOrDefault(1), Unknown);
            }
        }
    }

    private static IEnumerable<Entry> Gradle(Lockfile file)
    {
        foreach (var line in Lines(file.Text).Select(line => line.Trim()))
        {
            var pair = line.Split('=', 2);
            if (pair[0] is "" or "empty" || line[0] == '#') continue;
            var at = pair[0].LastIndexOf(':');
            var package = at < 0 ? "" : pair[0][..at];
            yield return new Entry(package.Contains(':') ? package : null, pair[0][(at + 1)..], GradleScope(pair.ElementAtOrDefault(1) ?? ""));
        }
    }

    private static readonly string[] GradleDevelopment = { "test", "dev", "androidtest" };
    private static readonly string[] GradleRuntime = { "runtimeclasspath", "compileclasspath", "runtimeonly", "implementation", "api" };

    private static string GradleScope(string configurations)
    {
        var names = configurations.ToLowerInvariant().Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (names.Length > 0 && names.All(name => GradleDevelopment.Any(prefix => name.StartsWith(prefix, StringComparison.Ordinal)))) return Development;
        return names.Any(name => GradleRuntime.Any(marker => name.Contains(marker, StringComparison.Ordinal))) ? Runtime : Unknown;
    }

    private static readonly string[] RequirementsDevelopment = { "dev", "test", "lint", "docs", "ci" };

    [GeneratedRegex(@"\A([A-Za-z0-9][A-Za-z0-9._-]*)[ \t]*(?:\[[^\[\]]*\][ \t]*)?={2,3}[ \t]*([^ \t;,#]+)[ \t]*(.*)\z", RegexOptions.None, Timeout)]
    private static partial Regex Pin();

    private static IEnumerable<Entry> Requirements(Lockfile file)
    {
        var words = file.Name.ToLowerInvariant()[..^".txt".Length].Split('-', '_', '.');
        var scope = words.Any(RequirementsDevelopment.Contains) ? Development : Runtime;
        foreach (var line in Joined(Lines(file.Text)).Select(line => line.Trim()))
        {
            if (line is "" or ['#' or '-' or '.' or '/', ..] || line.StartsWith("file:", StringComparison.Ordinal)) continue;   // 주석, 옵션(-e 포함), 로컬 경로
            var pin = Pin().Match(line);
            var rest = pin.Groups[3].Value;
            yield return !pin.Success || rest is not ("" or [';' or '#', ..] or ['-', '-', ..]) ? new Entry(null, null, scope)
                // 조건식이 이 서버에서 참인지는 알 수 없다. 버전은 알리고 범위만 미확인으로 둔다
                : new Entry(pin.Groups[1].Value, pin.Groups[2].Value, rest.StartsWith(';') ? Unknown : scope);
        }
    }

    /// <summary>줄 끝의 역슬래시로 이어진 줄을 합친다.</summary>
    private static IEnumerable<string> Joined(string[] lines)
    {
        var joined = new StringBuilder();
        foreach (var line in lines)
        {
            if (line.EndsWith('\\') && !line.TrimStart().StartsWith('#'))
            {
                joined.Append(line, 0, line.Length - 1);
                continue;
            }
            yield return joined.Append(line).ToString();
            joined.Clear();
        }
        yield return joined.ToString();
    }
}
