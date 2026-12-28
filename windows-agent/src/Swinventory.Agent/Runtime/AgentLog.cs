using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Swinventory.Agent.Runtime;

/// <summary>로그·오류·스풀 사유로 나가는 문자열에서 토큰과 주소 속 비밀번호를 가리고 한 줄로 만든다. 자른 뒤에 가리면 토큰 앞부분이 남으므로 자르기 전에 부른다.</summary>
public sealed partial class Redactor
{
    private readonly HashSet<string> _secrets = new(StringComparer.Ordinal);

    [GeneratedRegex(@"\bBearer\s+[^\s'"",;<>]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)] private static partial Regex Bearer();
    [GeneratedRegex(@"(?<=://)[^\s/'""]+(?=@)")] private static partial Regex Account();   // 프록시 오류에는 HTTPS_PROXY 의 주소가 계정까지 그대로 나온다
    [GeneratedRegex(@"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\s]+")] private static partial Regex Unprintable();

    public void Protect(string secret) => _secrets.Add(secret);

    public string Clean(string text)
    {
        foreach (var secret in _secrets.OrderByDescending(s => s.Length)) text = text.Replace(secret, "***", StringComparison.Ordinal);
        text = Account().Replace(Bearer().Replace(text, "Bearer ***"), "***");
        return Unprintable().Replace(text, " ").Trim();
    }

    public string Clean(string text, int maxLength) => Clean(text) is var clean && clean.Length > maxLength ? clean[..maxLength] + "…" : clean;
}

public interface ILogSink
{
    void Write(string line);
}

public sealed class ConsoleSink(TextWriter writer) : ILogSink
{
    public void Write(string line) => writer.WriteLine(line);
}

/// <summary>크기를 넘으면 이전 파일 하나(.1)만 남기는 로그 파일. 예약 작업의 콘솔 출력은 사라지므로 이 파일이 유일한 기록이다.</summary>
public sealed class RotatingFileSink(string path, long maxBytes = 1024 * 1024) : ILogSink
{
    public void Write(string line)
    {
        // 폴더는 설치 스크립트가 제한된 권한으로 만든다. 여기서 만들면 실행한 사람이 소유자가 되어 설치가 거부된다
        if (!Directory.Exists(Path.GetDirectoryName(path))) return;
        Try(Rotate);   // 로그를 연 프로그램 때문에 옮기지 못해도 이번 줄은 남긴다
        Try(() => Append(line));
    }

    private void Rotate()
    {
        if (new FileInfo(path) is { Exists: true } file && file.Length >= maxBytes) File.Move(path, path + ".1", overwrite: true);
    }

    private void Append(string line)
    {
        using var stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
        using var writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));   // BOM 이 없으면 PowerShell 5.1 이 한글을 깨뜨린다
        writer.WriteLine(line);
    }

    // 디스크가 가득 차거나 권한이 없어도 수집은 계속한다
    private static void Try(Action work)
    {
        try { work(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException) { }
    }
}

/// <summary>에이전트의 기록. 모든 명령이 같은 대상(콘솔·파일)에 같은 형식으로 쓰고, 비밀값은 여기서 가린다.</summary>
public sealed class AgentLog(Func<DateTimeOffset> clock, params ILogSink[] sinks)
{
    private const int MaxLength = 2000;

    public Redactor Redactor { get; } = new();
    public bool Verbose { get; init; }

    public void Debug(string message)
    {
        if (Verbose) Write("DEBUG", message);
    }

    public void Info(string message) => Write("INFO", message);
    public void Warning(string message) => Write("WARNING", message);
    public void Error(string message) => Write("ERROR", message);

    private void Write(string level, string message)
    {
        var line = $"{clock().UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture)} {level} {Redactor.Clean(message, MaxLength)}";
        foreach (var sink in sinks) sink.Write(line);
    }
}
