using System.Text.Json;
using Swinventory.Agent.Collectors;
using Swinventory.Agent.Transport;

namespace Swinventory.Agent.Tests;

public class DoctorTests : IDisposable
{
    private readonly AgentHost _host = new();
    public void Dispose() => _host.Dispose();

    private static HttpResult Identity(string? hostId, string? expiresAt = null, bool scopedRequired = true) =>
        FakeHttp.Status(200, JsonSerializer.Serialize(new { host_id = hostId, enrollment = hostId is null, expires_at = expiresAt, scoped_required = scopedRequired }));

    private int Diagnose(object answer)
    {
        _host.Http = new FakeHttp(answer);
        return _host.Run("doctor", "--config", _host.ServerConfig("super-secret-token"));
    }

    private string[] Lines => _host.Out.Split('\n', StringSplitOptions.RemoveEmptyEntries);
    /// <summary>"PASS 점검이름  상세" 형식에서 점검 이름이 name 으로 시작하는 줄(상세 문구에 우연히 들어 있는 단어에 걸리지 않게).</summary>
    private string Line(string name) => Lines.Single(l => l.Length > 5 && l[5..].StartsWith(name, StringComparison.Ordinal));

    [Fact]
    public void Healthy_windows_host_with_its_own_token_passes_every_check_and_exits_zero()
    {
        var http = new FakeHttp(Identity(AgentHost.HostId));
        _host.Http = http;
        Assert.Equal(0, _host.Run("doctor", "--config", _host.ServerConfig("tok")));
        Assert.All(Lines[..^1], l => Assert.StartsWith("PASS", l));
        Assert.Equal("진단 통과", Lines[^1].Trim());
        Assert.Contains("연결·토큰 정상(만료 없음)", Line("서버 연결"));
        var request = http.Requests.Single();                       // 묻기만 하고 서버에 아무것도 저장하지 않는다
        Assert.Equal((HttpMethod.Get, "https://inv.example.com/v1/ingest/identity", "tok"), (request.Method, request.Url.ToString(), request.Token));
        Assert.Null(request.Body);
        Assert.False(Directory.Exists(_host.Spool));
        Assert.Equal("", _host.Log);
    }

    [Fact]
    public void A_token_issued_for_another_server_fails()
    {
        Assert.Equal(1, Diagnose(Identity("OTHER-HOST")));
        Assert.StartsWith("FAIL", Line("서버 연결"));
        Assert.Contains("다른 서버(OTHER-HOST)", Line("서버 연결"));
        Assert.Contains(AgentHost.HostId, Line("서버 연결"));
    }

    [Theory]
    [InlineData(true, "FAIL", 1)] [InlineData(false, "WARN", 0)]
    public void A_shared_enrollment_token_only_works_where_the_server_allows_it(bool scopedRequired, string status, int exit)
    {
        Assert.Equal(exit, Diagnose(Identity(null, scopedRequired: scopedRequired)));
        Assert.StartsWith(status, Line("서버 연결"));
        Assert.Contains("여러 서버가 함께 쓰는", Line("서버 연결"));
        Assert.Contains("등록", Line("서버 연결"));
    }

    [Theory]
    [InlineData(6.9, "WARN", "만료됩니다")] [InlineData(7.1, "PASS", "까지 유효")]
    public void An_expiry_within_a_week_is_a_warning_that_does_not_change_the_exit_code(double days, string status, string text)
    {
        Assert.Equal(0, Diagnose(Identity(AgentHost.HostId, _host.Now.AddDays(days).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'"))));
        Assert.StartsWith(status, Line("서버 연결"));
        Assert.Contains(text, Line("서버 연결"));
        Assert.Equal(status == "WARN", _host.Log.Contains("만료됩니다"));
    }

    [Theory]
    [InlineData(401)] [InlineData(403)]
    public void Rejected_token_fails_with_a_clear_message_and_never_prints_the_token(int status)
    {
        Assert.Equal(1, Diagnose(FakeHttp.Status(status, "unauthorized super-secret-token")));
        Assert.StartsWith("FAIL", Line("서버 연결"));
        Assert.Contains("서버가 토큰을 거부했습니다", Line("서버 연결"));
        Assert.Contains($"HTTP {status}", _host.Log);
        Assert.DoesNotContain("super-secret-token", _host.Out + _host.Err + _host.Log);
    }

    [Fact]
    public void Unreachable_servers_and_answers_from_something_else_fail()
    {
        foreach (var (answer, reason) in new (object, string)[]
                 {
                     (new HttpRequestException("connection refused by 'Authorization: Bearer super-secret-token'"), "connection refused"),
                     (new TaskCanceledException(), "30초"), (FakeHttp.Status(503), "HTTP 503"), (FakeHttp.Status(404), "server_url"), (FakeHttp.Status(302), "server_url"),
                     (FakeHttp.Status(200, "<html>로그인</html>"), "server_url"), (FakeHttp.Status(200, "[]"), "server_url"), (FakeHttp.Status(200, "{\"host_id\":5}"), "server_url"),
                     (FakeHttp.Status(200, "{\"host_id\":null,\"scoped_required\":true}"), "server_url"),
                 })
        {
            Assert.Equal(1, Diagnose(answer));
            Assert.StartsWith("FAIL", Line("서버 연결"));
            Assert.Contains(reason, Line("서버 연결"));
            Assert.DoesNotContain("super-secret-token", _host.Out + _host.Err + _host.Log);
        }
    }

    [Fact]
    public void Without_a_server_configured_the_server_checks_are_skipped_not_failed()
    {
        Assert.Equal(0, _host.Run("doctor"));
        Assert.StartsWith("SKIP", Line("설정"));
        Assert.StartsWith("SKIP", Line("서버 연결"));
        Assert.Equal(0, _host.Run("doctor", "--config", _host.Config(new { json_dir = Path.Combine(_host.Dir, "out") })));
        Assert.StartsWith("PASS", Line("설정"));
        Assert.StartsWith("SKIP", Line("서버 연결"));
    }

    [Fact]
    public void Configuration_problems_are_reported_as_checks()
    {
        _host.Http = new FakeHttp();
        foreach (var (config, reason) in new[]
                 {
                     (_host.Config(new { server_url = "https://inv.example.com", bogus = 1 }), "bogus"), (_host.Config(new { }), "server_url"),
                     (_host.Config(new { server_url = "https://inv.example.com" }), "토큰이 없습니다"), (_host.Config(new { server_url = "http://inv.example.com", token = "t" }), "https"),
                     (_host.Config(new { server_url = "https://inv.example.com", token_file = _host.Write("token", "one\ntwo") }), "여러 줄"),
                 })
        {
            Assert.Equal(1, _host.Run("doctor", "--config", config));
            Assert.StartsWith("FAIL", Line("설정"));
            Assert.Contains(reason, Line("설정"));
            Assert.StartsWith("SKIP", Line("서버 연결"));
        }
    }

    [Fact]
    public void Tls_file_problems_are_reported_as_their_own_check()
    {
        var config = _host.Config(new { server_url = "https://inv.example.com", token = "t", ca_file = _host.Write("ca.pem", "") });
        Assert.Equal(1, _host.Run("doctor", "--config", config));
        Assert.StartsWith("FAIL", Line("TLS 파일"));
        Assert.Contains("ca_file", Line("TLS 파일"));
        Assert.StartsWith("SKIP", Line("서버 연결"));
    }

    [Fact]
    public void Broken_collectors_are_reported_with_their_reason_and_logged()
    {
        _host.Runner = new FakeCommandRunner().Add(WindowsCommands.Hotfix, 1, "", "액세스가 거부되었습니다");
        _host.Http = new FakeHttp(Identity(AgentHost.HostId));
        Assert.Equal(1, _host.Run("doctor", "--config", _host.ServerConfig()));
        Assert.StartsWith("FAIL", Line("PowerShell"));
        Assert.Contains("진단 실패 1건", _host.Out);
        Assert.Contains("PowerShell Get-HotFix", _host.Log);
        Assert.Equal("", _host.Err);                                 // 표에 적은 것을 콘솔에 또 적지 않는다
    }

    [Fact]
    public void Parts_that_cannot_be_read_are_warnings_with_their_reason()
    {
        _host.Registry.Deny(WindowsKeys.Uninstall + @"\{B}").Deny(WindowsKeys.RebootPending);
        Assert.Equal(0, Diagnose(Identity(AgentHost.HostId)));
        Assert.StartsWith("WARN", Line("레지스트리 읽기(설치 프로그램)"));
        Assert.Contains("프로그램 1개, 읽지 못한 설치 항목 1개", Line("레지스트리 읽기(설치 프로그램)"));
        Assert.Contains("재부팅이 필요한지 알 수 없음", Line("레지스트리 읽기(OS·커널"));
        Assert.Contains("읽지 못한 설치 항목 1개", _host.Log);
    }

    [Fact]
    public void A_missing_machine_id_fails_and_other_checks_still_run()
    {
        using var bare = new AgentHost(registry: false);
        bare.Http = new FakeHttp(Identity("SOMEONE"));
        Assert.Equal(1, bare.Run("doctor", "--config", bare.ServerConfig()));
        Assert.Contains("FAIL 호스트 ID", bare.Out);
        Assert.Contains("FAIL 레지스트리 읽기(OS·커널", bare.Out);
        Assert.Contains("PASS 서버 연결", bare.Out);                 // 이 서버의 ID 를 모르면 토큰의 주인은 판정하지 않는다
    }

    [Fact]
    public void Outside_windows_the_portable_checks_still_run()
    {
        _host.IsWindows = false;
        _host.Http = new FakeHttp(Identity("SOMEONE"));
        Assert.Equal(0, _host.Run("doctor", "--config", _host.ServerConfig()));
        Assert.StartsWith("SKIP", Line("플랫폼"));
        Assert.StartsWith("PASS", Line("네트워크 API"));
        Assert.StartsWith("PASS", Line("JSON 직렬화"));
        Assert.StartsWith("PASS", Line("서버 연결"));
    }
}
