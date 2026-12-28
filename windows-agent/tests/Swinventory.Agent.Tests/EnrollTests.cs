using System.Text.Json;
using Swinventory.Agent.Transport;

namespace Swinventory.Agent.Tests;

public class EnrollTests : IDisposable
{
    private readonly AgentHost _host = new() { Stdin = "shared-token\r\n" };
    public void Dispose() => _host.Dispose();

    private static HttpResult Identity(string? hostId) =>
        FakeHttp.Status(200, JsonSerializer.Serialize(new { host_id = hostId, enrollment = hostId is null, expires_at = (string?)null, scoped_required = true }));
    private static HttpResult Created(string token) => FakeHttp.Status(201, JsonSerializer.Serialize(new { token, host_id = AgentHost.HostId, created = true }));

    private int Enroll(params object[] script) => Enroll(_host.Write("token", "stored-token"), script);

    private int Enroll(string? tokenFile, object[] script)
    {
        _host.Http = new FakeHttp(script);
        return _host.Run("enroll", "--token-stdin", "--config", _host.Config(new { server_url = "https://inv.example.com", token_file = tokenFile }));
    }

    private List<SentRequest> Requests => ((FakeHttp)_host.Http!).Requests;

    [Fact]
    public void A_shared_token_is_exchanged_and_only_the_new_token_goes_to_stdout()
    {
        Assert.Equal(0, Enroll(Path.Combine(_host.Dir, "none"), new object[] { Created("host-token") }));
        Assert.Equal("host-token" + Environment.NewLine, _host.Out);
        var request = Requests.Single();
        Assert.Equal((HttpMethod.Post, "https://inv.example.com/v1/enroll", "shared-token"), (request.Method, request.Url.ToString(), request.Token));
        Assert.Equal("""{"host_id":"GUID-1","hostname":"WIN-SRV01"}""", request.Text);
        Assert.DoesNotContain("token", _host.Err + _host.Log);
        Assert.False(File.Exists(Path.Combine(_host.Dir, "none")));      // 저장은 설치 스크립트가 제한된 권한으로 한다
    }

    [Fact]
    public void A_stored_token_that_still_belongs_to_this_server_is_kept()
    {
        Assert.Equal(0, Enroll(Identity(AgentHost.HostId)));
        Assert.Equal("stored-token", _host.Out.Trim());
        Assert.Equal(("/v1/ingest/identity", "stored-token"), (Requests.Single().Url.AbsolutePath, Requests.Single().Token));
    }

    [Fact]
    public void A_token_written_in_the_settings_file_counts_as_stored()
    {
        _host.Http = new FakeHttp(Identity(AgentHost.HostId));
        Assert.Equal(0, _host.Run("enroll", "--token-stdin", "--config", _host.Config(new { server_url = "https://inv.example.com", token = "stored-token" })));
        Assert.Equal("stored-token", _host.Out.Trim());
        Assert.Equal("stored-token", Requests.Single().Token);
    }

    [Theory]
    [InlineData("OTHER-HOST")] [InlineData(null)]
    public void A_stored_token_of_another_server_or_a_shared_one_is_replaced(string? owner)
    {
        Assert.Equal(0, Enroll(Identity(owner), Created("host-token")));
        Assert.Equal("host-token", _host.Out.Trim());
        Assert.Equal("shared-token", Requests[1].Token);
        Assert.Contains("새로 등록합니다", _host.Err);
    }

    [Theory]
    [InlineData(401)] [InlineData(403)]
    public void A_stored_token_the_server_no_longer_accepts_is_replaced(int status)
    {
        Assert.Equal(0, Enroll(FakeHttp.Status(status), Created("host-token")));
        Assert.Equal("host-token", _host.Out.Trim());
        Assert.Contains("새로 등록합니다", _host.Err);
    }

    [Fact]
    public void A_damaged_token_file_does_not_block_enrollment()
    {
        Assert.Equal(0, Enroll(_host.Write("two", "one\ntwo"), new object[] { Created("host-token") }));
        Assert.Equal("host-token", _host.Out.Trim());
    }

    [Fact]
    public void A_received_token_already_bound_to_this_server_is_used_as_is()
    {
        Assert.Equal(0, Enroll(Identity("OTHER-HOST"), FakeHttp.Status(200, """{"host_id":"GUID-1","created":false}""")));
        Assert.Equal("shared-token", _host.Out.Trim());
    }

    [Theory]
    [InlineData(401, 6, "거부했습니다")] [InlineData(403, 6, "거부했습니다")]
    [InlineData(409, 4, "이미 등록된 서버입니다")] [InlineData(422, 4, "HTTP 422")] [InlineData(400, 4, "HTTP 400")]
    [InlineData(500, 3, "HTTP 500")] [InlineData(503, 3, "HTTP 503")] [InlineData(429, 3, "HTTP 429")] [InlineData(404, 3, "server_url")] [InlineData(302, 3, "server_url")]
    public void Refusals_have_their_own_exit_code_and_print_no_token(int status, int exit, string reason)
    {
        Assert.Equal(exit, Enroll(null, new object[] { FakeHttp.Status(status, """{"detail":"이미 등록된 서버입니다. 관리자가 회수한 뒤 다시 실행하세요. shared-token"}""") }));
        Assert.Equal("", _host.Out);
        Assert.Contains(reason, _host.Err);
        Assert.Contains(reason, _host.Log);
        Assert.DoesNotContain("shared-token", _host.Err + _host.Log);
    }

    [Fact]
    public void An_unreachable_server_exits_3_without_falling_back_to_the_shared_token()
    {
        foreach (var tokenFile in new[] { null, _host.Write("token", "stored-token") })
        {
            Assert.Equal(3, Enroll(tokenFile, new object[] { new HttpRequestException("Connection refused") }));
            Assert.Equal("", _host.Out);
            Assert.Contains("Connection refused", _host.Err);
            Assert.Single(Requests);
        }
    }

    [Theory]
    [InlineData("<html>")] [InlineData("{}")] [InlineData("""{"created":true}""")] [InlineData("""{"created":true,"token":""}""")]
    [InlineData("""{"created":true,"token":"two words"}""")] [InlineData("""{"created":true,"token":"a\nb"}""")] [InlineData("""{"created":"yes","token":"t"}""")]
    public void Answers_that_are_not_from_swinventory_are_not_stored_as_tokens(string body)
    {
        Assert.Equal(3, Enroll(null, new object[] { FakeHttp.Status(200, body) }));
        Assert.Equal("", _host.Out);
    }

    [Theory]
    [InlineData("")] [InlineData("one\ntwo")] [InlineData("two words")]
    public void A_malformed_token_on_stdin_is_a_config_error_and_nothing_is_sent(string stdin)
    {
        _host.Stdin = stdin;
        Assert.Equal(2, Enroll(null, new object[] { Created("host-token") }));
        Assert.Empty(Requests);
        Assert.Equal("", _host.Out);
        Assert.Contains("표준 입력", _host.Err);
    }

    [Fact]
    public void The_token_may_only_come_from_stdin()
    {
        Assert.Equal(2, _host.Run("enroll", "--server-url", "https://inv.example.com"));
        Assert.Contains("--token-stdin", _host.Err);
        _host.IsWindows = false;
        Assert.Equal(3, _host.Run("enroll", "--token-stdin", "--server-url", "https://inv.example.com"));
    }
}
