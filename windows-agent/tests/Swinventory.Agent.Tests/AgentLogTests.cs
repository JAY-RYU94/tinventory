using System.Text;
using Swinventory.Agent.Runtime;

namespace Swinventory.Agent.Tests;

public class AgentLogTests : IDisposable
{
    private readonly string _dir = Fx.TempDir();
    private string LogPath => Path.Combine(_dir, "agent.log");
    public void Dispose() => Fx.Remove(_dir);

    [Fact]
    public void Every_line_has_a_utc_time_and_a_level_and_secrets_are_masked()
    {
        var console = new StringWriter();
        var log = new AgentLog(() => new DateTimeOffset(2026, 11, 5, 10, 2, 3, TimeSpan.FromHours(9)), new ConsoleSink(console), new RotatingFileSink(LogPath));
        log.Redactor.Protect("tok-1");
        log.Error("failed with tok-1\r\nsecond line");
        Assert.Equal("2026-11-05T01:02:03Z ERROR failed with *** second line", console.ToString().TrimEnd());
        Assert.Equal(console.ToString(), File.ReadAllText(LogPath));
        log.Info(new string('x', 10_000));
        Assert.True(console.ToString().Length < 3000);
    }

    [Theory]
    [InlineData("Authorization: Bearer abc.def-123", "Authorization: Bearer ***")]
    [InlineData("'authorization: bearer abc'; next", "'authorization: Bearer ***'; next")]
    [InlineData("long-secret and long", "*** and ***")]
    [InlineData("proxy 'http://user:p@ss@10.0.0.1:8080/' failed, see https://example.com/a@b", "proxy 'http://***@10.0.0.1:8080/' failed, see https://example.com/a@b")]
    [InlineData("a\0b\u2028c\u202ed", "a b c d")]
    [InlineData("한글 😀 유지", "한글 😀 유지")]
    public void Untrusted_text_becomes_one_line_without_secrets(string text, string expected)
    {
        var redactor = new Redactor();
        redactor.Protect("long");
        redactor.Protect("long-secret");
        Assert.Equal(expected, redactor.Clean(text));
    }

    [Fact]
    public void The_file_rotates_and_keeps_one_previous_file()
    {
        var sink = new RotatingFileSink(LogPath, maxBytes: 200);
        for (var i = 0; i < 100; i++) sink.Write($"line {i:000} {new string('x', 30)}");
        Assert.Equal(new[] { "agent.log", "agent.log.1" }, Directory.GetFiles(_dir).Select(Path.GetFileName).Order());
        Assert.True(new FileInfo(LogPath).Length < 300);
        var kept = File.ReadAllLines(LogPath + ".1").Concat(File.ReadAllLines(LogPath)).ToArray();
        Assert.StartsWith("line 099", kept[^1]);
        Assert.Equal(kept.Order(StringComparer.Ordinal), kept);
    }

    [Fact]
    public void A_file_that_cannot_be_rotated_keeps_growing_instead_of_losing_lines()
    {
        Directory.CreateDirectory(LogPath + ".1");              // 이전 파일을 누가 열어 두고 있는 것과 같다
        var sink = new RotatingFileSink(LogPath, maxBytes: 10);
        foreach (var line in new[] { "first line", "second line", "third line" }) sink.Write(line);
        Assert.Equal(new[] { "first line", "second line", "third line" }, File.ReadAllLines(LogPath));
    }

    [Fact]
    public void The_file_starts_with_one_byte_order_mark_so_old_powershell_reads_korean()
    {
        var sink = new RotatingFileSink(LogPath);
        sink.Write("한글");
        sink.Write("둘째");
        Assert.Equal(new byte[] { 0xEF, 0xBB, 0xBF }.Concat(Encoding.UTF8.GetBytes($"한글{Environment.NewLine}둘째{Environment.NewLine}")), File.ReadAllBytes(LogPath));
    }

    [Fact]
    public void A_missing_folder_is_not_created_and_a_blocked_file_is_ignored()
    {
        var missing = Path.Combine(_dir, "none", "agent.log");
        new RotatingFileSink(missing).Write("x");
        Assert.False(Directory.Exists(Path.GetDirectoryName(missing)));
        Directory.CreateDirectory(LogPath);
        new RotatingFileSink(LogPath).Write("x");
    }
}
