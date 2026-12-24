using System.Globalization;
using System.Text.Json;

namespace Swinventory.Agent;

/// <summary>설정이 잘못됐다. 메시지는 그대로 사용자에게 보이므로 토큰·키의 내용을 담지 않는다.</summary>
public sealed class ConfigException(string message) : Exception(message);

/// <summary>설치 스크립트가 제한된 권한으로 만드는 데이터 폴더 안의 기본 위치.</summary>
public static class AgentPaths
{
    private static string Data => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "swinventory");
    public static string Spool => Path.Combine(Data, "spool");
    public static string LogFile => Path.Combine(Data, "logs", "agent.log");
}

/// <summary>토큰은 HTTP 헤더에 그대로 들어가므로 공백 없는 인쇄 가능 ASCII 한 줄만 받는다.</summary>
public static class AgentToken
{
    public static string Parse(string text, string source)
    {
        var token = text.Trim().TrimStart('\uFEFF').Trim();   // 메모장이 붙인 BOM·줄바꿈
        if (token.Length == 0) throw new ConfigException($"{source}에 토큰이 없습니다.");
        if (token.AsSpan().IndexOfAny('\r', '\n') >= 0) throw new ConfigException($"{source}에 여러 줄이 있습니다. 새 토큰 한 줄만 남기세요.");
        if (token.Any(c => c is < '!' or > '~')) throw new ConfigException($"{source}의 토큰에 공백이나 쓸 수 없는 문자가 있습니다. 발급받은 토큰을 그대로 다시 넣으세요.");
        return token;
    }

    public static string ReadFile(string path)
    {
        try { return Parse(File.ReadAllText(path), $"토큰 파일({path})"); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new ConfigException($"토큰 파일을 읽지 못했습니다({path}): {ex.GetType().Name}");
        }
    }
}

/// <summary>에이전트 설정. 우선순위: 설정 파일(JSON) &lt; 환경변수(SWINV_*) &lt; CLI 옵션. 키 이름은 Python 에이전트와 같다.</summary>
public sealed class AgentConfig
{
    private const double MaxTimeout = 3600;
    private static readonly (string, string)[] Either = { ("server_url", "json_dir"), ("token", "token_file") };   // 둘 중 하나만 정하는 설정
    private static readonly string[] Keys =
    {
        "server_url", "token", "token_file", "ca_file", "client_cert", "client_key", "json_dir", "spool_path",
        "spool_max_items", "timeout", "allow_insecure_http", "tls_check_revocation", "project_scan_roots",
    };

    public string? ServerUrl { get; private init; }
    public string? Token { get; private init; }
    public string? TokenFile { get; private init; }
    public string? CaFile { get; private init; }
    public string? ClientCert { get; private init; }
    public string? ClientKey { get; private init; }
    public string? JsonDir { get; private init; }
    public string SpoolPath { get; private init; } = "";
    public int SpoolMaxItems { get; private init; }
    public TimeSpan Timeout { get; private init; }
    public bool AllowInsecureHttp { get; private init; }
    public bool TlsCheckRevocation { get; private init; }

    /// <summary>null 이면 기본 경로를 훑고, 빈 목록이면 프로젝트 스캔을 끈다.</summary>
    public IReadOnlyList<string>? ProjectScanRoots { get; private init; }

    public static AgentConfig Load(string? path, IReadOnlyDictionary<string, string> env, IReadOnlyDictionary<string, string?> overrides)
    {
        var values = new Dictionary<string, string?>();
        if (path is not null) Put(values, ReadFile(path), "설정 파일");
        Put(values, Keys.Where(key => env.ContainsKey(Variable(key))).ToDictionary(key => key, key => (string?)env[Variable(key)]), "환경변수");
        Put(values, overrides, "명령줄");

        string? Get(string key) => values.GetValueOrDefault(key) is { Length: > 0 } v ? v : null;
        bool Flag(string key) => Get(key)?.Trim().ToLowerInvariant() is "1" or "true" or "yes" or "on";
        return new AgentConfig
        {
            ServerUrl = Get("server_url"),
            Token = Get("token"),
            TokenFile = Get("token_file"),
            CaFile = Get("ca_file"),
            ClientCert = Get("client_cert"),
            ClientKey = Get("client_key"),
            JsonDir = Get("json_dir"),
            SpoolPath = Get("spool_path") ?? AgentPaths.Spool,
            SpoolMaxItems = (int)Number(Get("spool_max_items") ?? "200", "spool_max_items", 1, int.MaxValue, whole: true),
            Timeout = TimeSpan.FromSeconds(Number(Get("timeout") ?? "30", "timeout", 0.001, MaxTimeout, whole: false)),
            AllowInsecureHttp = Flag("allow_insecure_http"),
            TlsCheckRevocation = Flag("tls_check_revocation"),
            ProjectScanRoots = values.GetValueOrDefault("project_scan_roots") is { } roots ? ScanRoots(roots) : null,
        };
    }

    private static string Variable(string key) => "SWINV_" + key.ToUpperInvariant();

    /// <summary>layer 가 이긴다. 둘 중 하나만 쓰는 설정은 앞에서 정한 다른 쪽까지 물린다(--json-dir 를 주면 설정 파일의 서버로 나가지 않는다).</summary>
    private static void Put(Dictionary<string, string?> values, IReadOnlyDictionary<string, string?> layer, string source)
    {
        foreach (var (one, other) in Either)
        {
            var chosen = new[] { one, other }.Where(key => !string.IsNullOrEmpty(layer.GetValueOrDefault(key))).ToArray();
            if (chosen.Length > 1) throw new ConfigException($"{source}에서 {one} 과 {other} 를 함께 정할 수 없습니다. 하나만 남기세요.");
            if (chosen.Length == 0) continue;
            values.Remove(one);
            values.Remove(other);
        }
        foreach (var (key, value) in layer) values[key] = value;
    }

    private static double Number(string text, string key, double min, double max, bool whole)
    {
        var style = whole ? NumberStyles.Integer : NumberStyles.Float;
        return double.TryParse(text, style, CultureInfo.InvariantCulture, out var n) && n >= min && n <= max ? n
            : throw new ConfigException($"{key} 는 {min.ToString(CultureInfo.InvariantCulture)} 이상 {max.ToString(CultureInfo.InvariantCulture)} 이하의 {(whole ? "정수" : "숫자")}여야 합니다.");
    }

    private static string[] ScanRoots(string text)
    {
        if (!text.TrimStart().StartsWith('['))
            return text.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        try
        {
            using var document = JsonDocument.Parse(text);
            return document.RootElement.EnumerateArray().Select(item => item.GetString() ?? throw new InvalidOperationException())
                .Where(item => !string.IsNullOrWhiteSpace(item)).ToArray();
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            throw new ConfigException("project_scan_roots 는 경로 문자열 배열이어야 합니다.");
        }
    }

    private static Dictionary<string, string?> ReadFile(string path)
    {
        try
        {
            var values = new Dictionary<string, string?>();
            using var doc = JsonDocument.Parse(File.ReadAllText(path), new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
            if (doc.RootElement.ValueKind != JsonValueKind.Object) throw new ConfigException($"설정 파일의 최상위는 객체여야 합니다({path}).");
            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (!Keys.Contains(prop.Name)) throw new ConfigException($"알 수 없는 설정 키입니다: {prop.Name}");
                values[prop.Name] = (prop.Value.ValueKind, prop.Name) switch
                {
                    (JsonValueKind.String, _) => prop.Value.GetString(),
                    (JsonValueKind.Null, _) => null,
                    (JsonValueKind.Array, "project_scan_roots") => prop.Value.GetRawText(),
                    (not (JsonValueKind.Array or JsonValueKind.Object), "timeout" or "spool_max_items" or "allow_insecure_http" or "tls_check_revocation") => prop.Value.GetRawText(),
                    _ => throw new ConfigException($"{prop.Name} 의 형식이 올바르지 않습니다."),
                };
            }
            return values;
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new ConfigException($"설정 파일을 읽지 못했습니다({path}): {ex.GetType().Name}");
        }
    }

    /// <summary>서버 주소. 요청조차 할 수 없는 주소는 연결 실패가 아니라 설정 오류다(보관만 하면서 성공으로 끝나지 않게 먼저 거른다).</summary>
    public Uri RequireServer()
    {
        if (ServerUrl is null) throw new ConfigException("server_url 이 필요합니다. 설정 파일이나 --server-url 로 서버 주소를 정하세요.");
        if (ServerUrl.Any(c => c is '?' or '#' or '@' || char.IsWhiteSpace(c) || char.IsControl(c))
            || !Uri.TryCreate(ServerUrl, UriKind.Absolute, out var uri) || uri.Host.Length == 0 || uri.Port == 0)
            throw new ConfigException("server_url 이 올바르지 않습니다. https://서버이름[:포트][/경로] 형식으로 적으세요. 공백, 계정 정보(@), ? 와 # 은 넣을 수 없습니다.");
        if (uri.Scheme != Uri.UriSchemeHttps && !(uri.Scheme == Uri.UriSchemeHttp && AllowInsecureHttp))
            throw new ConfigException("server_url 은 https 로 시작해야 합니다(개발할 때만 allow_insecure_http 로 http 를 허용합니다).");
        return uri;
    }

    /// <summary>전송에 쓸 토큰. token(환경변수 포함)이 token_file 보다 우선한다.</summary>
    public string RequireToken() =>
        Token is not null ? AgentToken.Parse(Token, "token 설정")
        : TokenFile is not null ? AgentToken.ReadFile(TokenFile)
        : throw new ConfigException("토큰이 없습니다. token_file 에 토큰 파일의 경로를 지정하세요.");
}
