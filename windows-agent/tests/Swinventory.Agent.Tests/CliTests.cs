using System.Text.Json;
using Swinventory.Agent.Collectors;
using Swinventory.Agent.Runtime;
using Swinventory.Agent.Transport;

namespace Swinventory.Agent.Tests;

public class CliTests : IDisposable
{
    private readonly AgentHost _host = new();
    public void Dispose() => _host.Dispose();

    [Fact]
    public void Print_outputs_the_snapshot_json_without_sending_and_needs_no_token()
    {
        Assert.Equal(0, _host.Run("print", "--config", _host.Config(new { server_url = "https://inv.example.com", token_file = Path.Combine(_host.Dir, "missing") })));
        using var doc = JsonDocument.Parse(_host.Out);
        Assert.Equal("GUID-1", doc.RootElement.GetProperty("host_id").GetString());
        Assert.Equal("WIN-SRV01", doc.RootElement.GetProperty("hostname").GetString());
        Assert.Equal("windows", doc.RootElement.GetProperty("os").GetProperty("family").GetString());
        Assert.Equal(new[] { "os", "kernel", "software.win_registry", "software.win_hotfix", "network.interfaces", "network.ports", "software.project_dependencies" },
            doc.RootElement.GetProperty("collected").EnumerateArray().Select(c => c.GetString()));
    }

    [Fact]
    public void Skipped_and_turned_off_parts_are_reported_next_to_what_was_collected()
    {
        _host.Registry.Deny(WindowsKeys.Uninstall + @"\{B}").Deny(WindowsKeys.RebootPending);
        _host.Env["SWINV_PROJECT_SCAN_ROOTS"] = "";
        Assert.Equal(0, _host.Run("print"));
        using var doc = JsonDocument.Parse(_host.Out);
        var root = doc.RootElement;
        Assert.Equal("""{"software.win_registry":"읽지 못한 설치 항목 1개"}""", root.GetProperty("warnings").GetRawText());
        Assert.Equal("""["software.project_dependencies"]""", root.GetProperty("disabled").GetRawText());
        Assert.Equal(JsonValueKind.Null, root.GetProperty("kernel").GetProperty("reboot_required").ValueKind);
        Assert.Contains("software.win_registry", root.GetProperty("collected").EnumerateArray().Select(name => name.GetString()));
        Assert.Contains("WARNING 일부만 수집함(계속 진행): software.win_registry: 읽지 못한 설치 항목 1개", _host.Err);
    }

    [Fact]
    public void Verbose_names_the_skipped_paths_only_in_the_local_log()
    {
        var broken = Path.GetFullPath(Path.Combine(_host.Dir, "projects", "poetry.lock"));
        File.WriteAllText(broken, "<html>");
        Assert.Equal(0, _host.Run("print"));
        Assert.Contains("해석하지 못한 잠금 파일 1개", _host.Out);
        Assert.DoesNotContain("poetry.lock", _host.Out + _host.Log);
        foreach (var flag in new[] { "-v", "--verbose" })
        {
            Assert.Equal(0, _host.Run("print", flag));
            Assert.Contains($"DEBUG 프로젝트 스캔: 해석하지 못한 잠금 파일(1) '{broken}'", _host.Err);
            Assert.DoesNotContain("poetry.lock", _host.Out);
        }
    }

    [Fact]
    public void Collect_over_https_uses_the_token_file_and_default_endpoint()
    {
        var http = new FakeHttp();
        _host.Http = http;
        var token = _host.Write("token", "\uFEFFtok-123\r\n");              // 메모장 등이 붙인 BOM·CRLF
        Assert.Equal(0, _host.Run("collect", "--config", _host.Config(new { server_url = "https://inv.example.com", token_file = token, spool_path = _host.Spool })));
        var request = http.Requests.Single();
        Assert.Equal((HttpMethod.Post, "https://inv.example.com/v1/ingest", "tok-123"), (request.Method, request.Url.ToString(), request.Token));
        Assert.Contains("\"host_id\":\"GUID-1\"", request.Text);
    }

    [Fact]
    public void Server_down_spools_and_exits_zero_then_flush_delivers()
    {
        var cfg = _host.ServerConfig();
        _host.Http = new FakeHttp(FakeHttp.Status(503));
        Assert.Equal(0, _host.Run("collect", "--config", cfg));
        Assert.Single(_host.Spooled);
        var good = new FakeHttp();
        _host.Http = good;
        Assert.Equal(0, _host.Run("flush", "--config", cfg));
        Assert.Single(good.Requests);
        Assert.Empty(_host.Spooled);
    }

    [Theory]
    [InlineData("collect")] [InlineData("flush")]
    public void The_reason_for_a_failed_delivery_reaches_the_console_and_the_log_file(string command)
    {
        var cfg = _host.ServerConfig("secret-token-1");
        _host.Http = new FakeHttp(new HttpRequestException("Connection refused by proxy for Bearer secret-token-1"));
        _host.Run("collect", "--config", cfg);
        var before = _host.Log;
        _host.Run(command, "--config", cfg);
        foreach (var text in new[] { _host.Err, _host.Log[before.Length..] })
        {
            Assert.Contains("Connection refused", text);
            Assert.DoesNotContain("secret-token-1", text);
        }
    }

    [Fact]
    public void A_failed_collector_is_logged_and_the_rest_is_sent()
    {
        var http = new FakeHttp();
        _host.Http = http;
        _host.Runner = new FakeCommandRunner().Add(WindowsCommands.Hotfix, 1, "", "Access is denied");
        Assert.Equal(0, _host.Run("collect", "--config", _host.ServerConfig()));
        Assert.Contains("WARNING 수집기 실패(계속 진행): software.win_hotfix: ", _host.Log);
        Assert.Contains("Access is denied", _host.Log);
        Assert.Contains("\"Git\"", http.Requests.Single().Text);
    }

    [Fact]
    public void Collection_continues_when_the_log_file_cannot_be_written()
    {
        Directory.CreateDirectory(_host.LogFile);              // 같은 이름의 폴더가 있어 파일을 열 수 없다
        _host.Http = new FakeHttp();
        Assert.Equal(0, _host.Run("collect", "--config", _host.ServerConfig()));
    }

    [Theory]
    [InlineData(401)] [InlineData(403)]
    public void A_rejected_token_keeps_the_snapshot_and_exits_6_with_instructions(int status)
    {
        var cfg = _host.ServerConfig("secret-token-1");
        _host.Http = new FakeHttp(FakeHttp.Status(status, "{\"detail\":\"invalid token secret-token-1\"}"));
        foreach (var command in new[] { new[] { "collect" }, new[] { "run", "--max-runs", "1" }, new[] { "flush" } })
        {
            Assert.Equal(6, _host.Run(command.Concat(new[] { "--config", cfg }).ToArray()));
            Assert.Contains("서버가 수집 토큰을 거부했습니다. 등록을 다시 하세요", _host.Err);
            Assert.Contains($"HTTP {status}", _host.Log);
            Assert.DoesNotContain("secret-token-1", _host.Err + _host.Log);
        }
        Assert.Equal(2, _host.Spooled.Length);
    }

    [Fact]
    public void Require_delivery_tells_a_stored_snapshot_from_a_delivered_one()
    {
        var cfg = _host.ServerConfig();
        _host.Http = new FakeHttp(FakeHttp.Status(503));
        Assert.Equal(5, _host.Run("collect", "--require-delivery", "--config", cfg));
        Assert.Single(_host.Spooled);
        _host.Http = new FakeHttp();
        Assert.Equal(0, _host.Run("--require-delivery", "--config", cfg));
        _host.Http = new FakeHttp(FakeHttp.Status(401));
        Assert.Equal(6, _host.Run("collect", "--require-delivery", "--config", cfg));
    }

    [Fact]
    public void Flush_exit_code_when_still_failing_and_permanent_rejection_exit_code()
    {
        var cfg = _host.ServerConfig();
        _host.Http = new FakeHttp(FakeHttp.Status(503));
        _host.Run("collect", "--config", cfg);
        Assert.Equal(5, _host.Run("flush", "--config", cfg));
        _host.Http = new FakeHttp(FakeHttp.Status(422));
        Assert.Equal(4, _host.Run("collect", "--config", _host.Config(new { server_url = "https://inv.example.com", token = "t", spool_path = Path.Combine(_host.Dir, "spool2") })));
    }

    [Fact]
    public void A_broken_spool_does_not_stop_the_current_snapshot()
    {
        File.WriteAllText(_host.Spool, "폴더여야 할 자리에 있는 파일");
        var http = new FakeHttp();
        _host.Http = http;
        Assert.Equal(0, _host.Run("collect", "--config", _host.ServerConfig()));
        Assert.Single(http.Requests);
        Assert.Contains("스풀을 읽지 못했습니다", _host.Err);                            // 서버가 멈춘 뒤에야 알면 그동안의 수집을 잃는다
        Assert.Equal(5, _host.Run("flush", "--config", _host.ServerConfig()));
        Assert.Contains("스풀을 다 비우지 못했습니다", _host.Err);
        _host.Http = new FakeHttp(new HttpRequestException("Connection refused"));
        Assert.Equal(1, _host.Run("collect", "--config", _host.ServerConfig()));      // 보내지도 보관하지도 못했을 때만 실패
        Assert.Contains("Connection refused", _host.Err);
        Assert.Contains("스풀을 쓰지 못했습니다", _host.Err);
    }

    [Fact]
    public void Json_dir_on_the_command_line_beats_the_configured_server_and_needs_no_token()
    {
        var http = new FakeHttp();
        _host.Http = http;
        var target = Path.Combine(_host.Dir, "out");
        var cfg = _host.Config(new { server_url = "https://inv.example.com", spool_path = _host.Spool });
        Assert.Equal(0, _host.Run("collect", "--config", cfg, "--json-dir", target));
        Assert.Single(Directory.GetFiles(target));
        Assert.Empty(http.Requests);
        Assert.Contains("스냅샷 파일로 저장", _host.Err);
        Assert.DoesNotContain("전송", _host.Err);
        Assert.Equal(2, _host.Run("collect", "--json-dir", target, "--server-url", "https://inv.example.com"));
        Assert.Contains("명령줄에서 server_url 과 json_dir 를 함께 정할 수 없습니다", _host.Err);
        Assert.Equal(1, _host.Run("collect", "--json-dir", _host.Write("file", "")));   // 폴더를 만들 수 없는 위치
        Assert.Contains("json_dir", _host.Err);
    }

    [Fact]
    public void Config_errors_exit_2()
    {
        Assert.Equal(2, _host.Run("collect"));                                                                                     // 목적지 없음
        Assert.Equal(2, _host.Run("flush", "--json-dir", _host.Dir));                                                             // 재전송할 서버 없음
        Assert.Contains("server_url 이 필요합니다", _host.Err);
        Assert.Equal(2, _host.Run("collect", "--config", _host.Config(new { server_url = "http://inv.example.com", token = "t" })));   // 평문 http 거부
        Assert.Equal(2, _host.Run("collect", "--config", _host.Config(new { server_url = "https://inv.example.com" })));              // 토큰 없음
        Assert.Equal(2, _host.Run("collect", "--config", Path.Combine(_host.Dir, "missing.json")));                                // 파일 없음
        Assert.Equal(2, _host.Run("collect", "--config", _host.Write("broken.json", "{ \"server_url\": ")));                       // 깨진 파일
        Assert.Equal(2, _host.Run("collect", "--config", _host.Config(new { server_url = "https://x", token = "t", bogus = 1 })));     // 알 수 없는 키
    }

    [Theory]
    [InlineData("")] [InlineData("not a certificate")]
    [InlineData("-----BEGIN CERTIFICATE-----\nbroken\n-----END CERTIFICATE-----\n")]
    public void Empty_or_broken_certificate_files_are_config_errors(string content)
    {
        var file = _host.Write("bad.pem", content);
        foreach (var command in new[] { "collect", "flush" })
        {
            Assert.Equal(2, _host.Run(command, "--config", _host.Config(new { server_url = "https://inv.example.com", token = "t", spool_path = _host.Spool, ca_file = file })));
            Assert.Contains("ca_file", _host.Err);
            Assert.Equal(2, _host.Run(command, "--config", _host.Config(new { server_url = "https://inv.example.com", token = "t", spool_path = _host.Spool, client_cert = file, client_key = file })));
            Assert.Contains("client_cert", _host.Err);
        }
    }

    [Fact]
    public void Config_error_messages_never_contain_the_token()
    {
        _host.Run("collect", "--config", _host.Config(new { server_url = "http://inv.example.com", token = "super-secret-token" }));
        Assert.DoesNotContain("super-secret-token", _host.Err);
        var two = _host.Write("token", "NEW-TOKEN-VALUE\r\nOLD-TOKEN-VALUE\r\n");
        Assert.Equal(2, _host.Run("collect", "--config", _host.Config(new { server_url = "https://inv.example.com", token_file = two })));
        Assert.Contains("여러 줄이 있습니다. 새 토큰 한 줄만 남기세요", _host.Err);
        Assert.DoesNotContain("TOKEN-VALUE", _host.Err + _host.Log);
    }

    [Fact]
    public void Not_windows_exits_3_with_a_clear_message()
    {
        _host.IsWindows = false;
        Assert.Equal(3, _host.Run("print"));
        Assert.Contains("Windows", _host.Err);
    }

    [Fact]
    public void Run_loop_sleeps_between_iterations_and_survives_a_failing_iteration()
    {
        var target = Path.Combine(_host.Dir, "out");
        Assert.Equal(0, _host.Run("run", "--interval", "600", "--max-runs", "3", "--json-dir", target));
        Assert.Equal(new[] { TimeSpan.FromSeconds(600), TimeSpan.FromSeconds(600) }, _host.Sleeps);
        Assert.Equal(3, Directory.GetFiles(target).Length);

        _host.Sleeps.Clear();
        var calls = 0;
        _host.Hostname = () => ++calls == 1 ? throw new NotSupportedException("이름을 읽지 못함") : "WIN-SRV01";
        Assert.Equal(1, _host.Run("run", "--interval", "5", "--max-runs", "2", "--json-dir", target));
        Assert.Equal(new[] { TimeSpan.FromSeconds(5) }, _host.Sleeps);
        Assert.Contains("이름을 읽지 못함", _host.Err);
        Assert.Equal(4, Directory.GetFiles(target).Length);      // 첫 회차가 실패해도 다음 회차는 수집한다
    }

    [Fact]
    public void A_resident_agent_uses_a_new_token_from_the_next_round_without_a_restart()
    {
        var token = _host.Write("token", "revoked-token");
        _host.Hostname = () => { File.WriteAllText(token, "new-token"); return "WIN-SRV01"; };      // 첫 회차가 도는 동안 다시 등록했다
        _host.Http = new FakeHttp((Func<SentRequest, HttpResult>)(request => request.Token == "new-token" ? FakeHttp.Ok() : FakeHttp.Status(401)));
        Assert.Equal(6, _host.Run("run", "--max-runs", "2", "--config", _host.Config(new { server_url = "https://inv.example.com", token_file = token, spool_path = _host.Spool })));
        Assert.Empty(_host.Spooled);
        Assert.Equal("new-token", ((FakeHttp)_host.Http).Requests[^1].Token);
    }

    [Fact]
    public void A_resident_agent_stops_only_when_the_settings_are_wrong_from_the_start()
    {
        var token = Path.Combine(_host.Dir, "token");
        var cfg = _host.Config(new { server_url = "https://inv.example.com", token_file = token, spool_path = _host.Spool });
        _host.Http = new FakeHttp();
        Assert.Equal(2, _host.Run("run", "--max-runs", "3", "--config", cfg));
        Assert.Empty(_host.Sleeps);

        File.WriteAllText(token, "tok");
        _host.Hostname = () => { if (_host.Sleeps.Count == 0) File.Delete(token); return "WIN-SRV01"; };
        _host.Sleep = _ => { if (_host.Sleeps.Count == 2) File.WriteAllText(token, "tok"); };                  // 둘째 회차에만 토큰 파일이 없다
        Assert.Equal(2, _host.Run("run", "--max-runs", "3", "--config", cfg));
        Assert.Equal(2, ((FakeHttp)_host.Http).Requests.Count);
    }

    [Theory]
    [InlineData("--interval", "-5")] [InlineData("--interval", "0")] [InlineData("--interval", "99999999999")] [InlineData("--interval", "NaN")]
    [InlineData("--max-runs", "0")] [InlineData("--max-runs", "abc")] [InlineData("--interval")] [InlineData("bogus")] [InlineData("print")]
    [InlineData("--token-stdin")] [InlineData("--require-delivery")]
    public void Bad_arguments_print_usage_and_exit_2(params string[] args)
    {
        Assert.Equal(2, _host.Run(args.Prepend("run").ToArray()));
        Assert.Contains("사용법", _host.Err);
        Assert.Empty(_host.Sleeps);
    }

    [Theory]
    [InlineData("--config", "")] [InlineData("--server-url", " ")] [InlineData("--json-dir", "")] [InlineData("--json-dir", " ")] [InlineData("--spool-path", "")]
    public void An_empty_option_is_an_error_because_the_snapshot_would_go_to_the_configured_server(string option, string empty)
    {
        var http = new FakeHttp();
        _host.Http = http;
        var cfg = _host.Config(new { server_url = "https://inv.example.com", token = "t", spool_path = _host.Spool });
        Assert.Equal(2, _host.Run("collect", "--config", cfg, option, empty));
        Assert.Contains($"{option} 의 값이 비어 있습니다", _host.Err);
        Assert.Empty(http.Requests);
    }

    [Fact]
    public void Help_lists_every_command_and_exit_code()
    {
        Assert.Equal(0, _host.Run("--help"));
        foreach (var word in new[] { "collect", "print", "flush", "run", "doctor", "enroll", "6 토큰 거부" }) Assert.Contains(word, _host.Out);
    }

    [Fact]
    public void Unexpected_errors_end_with_a_message_and_exit_1_instead_of_a_stack_trace()
    {
        _host.Http = new FakeHttp();
        Assert.Equal(1, Cli.Run(new[] { "collect", "--config", _host.ServerConfig() }, Broken()));
    }

    private static CliRuntime Broken() => new(new FakeRegistry(), new FakeCommandRunner(), new FakeProbe(), new FakeDirectoryScanner(), _ => throw new InvalidOperationException("뜻밖의 상태"),
        true, _ => { }, new Dictionary<string, string>(), TextReader.Null, TextWriter.Null, TextWriter.Null, null, () => Fx.Now, () => "h", Array.Empty<string>());

    [Fact]
    public void The_http_client_is_closed_after_every_command_so_no_key_copy_is_left_behind()
    {
        var http = new FakeHttp(new HttpRequestException("down"), new InvalidOperationException("unexpected"), FakeHttp.Status(422));
        _host.Http = http;
        var cfg = _host.ServerConfig();
        var expected = 0;
        foreach (var command in new[] { "collect", "flush", "collect", "doctor" })
        {
            _host.Run(command, "--config", cfg);
            Assert.Equal(++expected, http.Disposed);
        }
    }

    [Fact]
    public void The_default_runtime_reports_the_dns_host_name_not_the_15_character_netbios_name()
    {
        var rt = CliRuntime.Default();
        Assert.Equal(nameof(System.Net.Dns.GetHostName), rt.Hostname.Method.Name);          // 이름이 짧거나 Linux 이면 값이 같아서 어느 함수를 쓰는지 본다
        Assert.Equal(OperatingSystem.IsWindows(), rt.LogFile is not null);
        Assert.Contains(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), rt.DefaultScanRoots);
    }
}

public class ConfigTests
{
    private static readonly IReadOnlyDictionary<string, string?> NoOverrides = new Dictionary<string, string?>();

    private static AgentConfig Load(params (string Key, string Value)[] env) =>
        AgentConfig.Load(null, env.ToDictionary(e => e.Key, e => e.Value), NoOverrides);

    [Fact]
    public void Env_overrides_config_and_flags_override_env()
    {
        var cfg = Load(("SWINV_SERVER_URL", "https://a"), ("SWINV_TOKEN", "t"), ("SWINV_SPOOL_PATH", "/tmp/x"));
        Assert.Equal(("https://a", "t", "/tmp/x"), (cfg.ServerUrl, cfg.RequireToken(), cfg.SpoolPath));
        var cfg2 = AgentConfig.Load(null, new Dictionary<string, string> { ["SWINV_SERVER_URL"] = "https://a" }, new Dictionary<string, string?> { ["server_url"] = "https://b" });
        Assert.Equal("https://b", cfg2.ServerUrl);
    }

    [Fact]
    public void Plain_http_needs_the_explicit_development_flag()
    {
        Assert.Throws<ConfigException>(() => Load(("SWINV_SERVER_URL", "http://127.0.0.1:8000")).RequireServer());
        Assert.Equal(8000, Load(("SWINV_SERVER_URL", "http://127.0.0.1:8000"), ("SWINV_ALLOW_INSECURE_HTTP", "True ")).RequireServer().Port);
        Assert.Throws<ConfigException>(() => Load(("SWINV_SERVER_URL", "ftp://x"), ("SWINV_ALLOW_INSECURE_HTTP", "true")).RequireServer());
        Assert.Throws<ConfigException>(() => Load().RequireServer());
    }

    [Theory]
    [InlineData("https://")] [InlineData("https://host:port")] [InlineData("https://host:99999")] [InlineData("https://[bad")] [InlineData("https://user:SECRET@host")]
    [InlineData("https://host/?a=1")] [InlineData("https://host?")] [InlineData("https://host/#a")] [InlineData("https://host:0")] [InlineData("https://ho st")]
    [InlineData("https://host\n")] [InlineData("host")] [InlineData("/v1")]
    public void An_address_that_can_never_work_is_a_config_error_not_a_connection_failure(string url) =>
        Assert.DoesNotContain("SECRET", Assert.Throws<ConfigException>(() => Load(("SWINV_SERVER_URL", url)).RequireServer()).Message);

    [Theory]
    [InlineData("https://inv.example.com")] [InlineData("https://inv.example.com:8443/base/")] [InlineData("https://[::1]:8443")] [InlineData("https://10.0.0.5")]
    public void Usual_addresses_are_accepted(string url) => Assert.Equal(new Uri(url), Load(("SWINV_SERVER_URL", url)).RequireServer());

    [Theory]
    [InlineData("server_url", "https://a", "json_dir", "/out")] [InlineData("json_dir", "/out", "server_url", "https://a")]
    [InlineData("token", "old", "token_file", "/new")] [InlineData("token_file", "/old", "token", "new")]
    public void Of_two_settings_that_exclude_each_other_the_one_closer_to_the_user_wins(string configured, string first, string chosen, string second)
    {
        var dir = Fx.TempDir();
        try
        {
            var file = Path.Combine(dir, "agent.json");
            File.WriteAllText(file, System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, string> { [configured] = first }));
            var environment = new Dictionary<string, string> { ["SWINV_" + chosen.ToUpperInvariant()] = second };
            foreach (var cfg in new[]
                     {
                         AgentConfig.Load(file, environment, NoOverrides),
                         AgentConfig.Load(file, new Dictionary<string, string>(), new Dictionary<string, string?> { [chosen] = second }),
                         AgentConfig.Load(null, new Dictionary<string, string> { ["SWINV_" + configured.ToUpperInvariant()] = first }, new Dictionary<string, string?> { [chosen] = second }),
                     })
                Assert.Equal((null, second), (Value(cfg, configured), Value(cfg, chosen)));
            var unset = AgentConfig.Load(file, new Dictionary<string, string> { ["SWINV_" + chosen.ToUpperInvariant()] = "" }, NoOverrides);
            Assert.Equal((first, null), (Value(unset, configured), Value(unset, chosen)));      // 빈 값은 고른 것이 아니다
            Assert.Contains("하나만 남기세요", Assert.Throws<ConfigException>(() => Load(("SWINV_" + configured.ToUpperInvariant(), first), ("SWINV_" + chosen.ToUpperInvariant(), second))).Message);
        }
        finally { Fx.Remove(dir); }
    }

    private static string? Value(AgentConfig cfg, string key) =>
        key switch { "server_url" => cfg.ServerUrl, "json_dir" => cfg.JsonDir, "token" => cfg.Token, _ => cfg.TokenFile };

    [Theory]
    [InlineData("tok", "tok")] [InlineData("  tok\r\n\r\n", "tok")] [InlineData("\uFEFFtok\n", "tok")] [InlineData("!~aZ09._-", "!~aZ09._-")]
    public void A_single_printable_line_is_a_token(string text, string token) => Assert.Equal(token, AgentToken.Parse(text, "토큰 파일"));

    [Theory]
    [InlineData("", "없습니다")] [InlineData(" \r\n", "없습니다")] [InlineData("SECRET-1\nSECRET-2", "여러 줄")] [InlineData("SECRET-1\rSECRET-2", "여러 줄")]
    [InlineData("SECRET 1", "공백")] [InlineData("SECRET\t1", "공백")] [InlineData("SECRET토큰", "문자")] [InlineData("SECRET\u007f", "문자")] [InlineData("SECRET\u00001", "문자")]
    public void Anything_else_is_refused_without_repeating_the_value(string text, string hint)
    {
        var error = Assert.Throws<ConfigException>(() => AgentToken.Parse(text, "토큰 파일")).Message;
        Assert.Contains(hint, error);
        Assert.StartsWith("토큰 파일", error);
        Assert.DoesNotContain("SECRET", error);
    }

    [Fact]
    public void The_same_check_applies_to_the_environment_variable() =>
        Assert.Contains("여러 줄", Assert.Throws<ConfigException>(() => Load(("SWINV_TOKEN", "a\nb")).RequireToken()).Message);

    [Fact]
    public void Scan_roots_are_default_when_absent_and_off_when_empty()
    {
        Assert.Null(Load().ProjectScanRoots);
        Assert.Empty(Load(("SWINV_PROJECT_SCAN_ROOTS", "")).ProjectScanRoots!);
        Assert.Empty(Load(("SWINV_PROJECT_SCAN_ROOTS", "[]")).ProjectScanRoots!);
        Assert.Equal(new[] { "a", "b" }, Load(("SWINV_PROJECT_SCAN_ROOTS", $"a{Path.PathSeparator} b{Path.PathSeparator}")).ProjectScanRoots);
        Assert.Equal(new[] { @"C:\src" }, Load(("SWINV_PROJECT_SCAN_ROOTS", "[\"C:\\\\src\", \"\"]")).ProjectScanRoots);
        foreach (var bad in new[] { "[1]", "[null]", "[\"a\"" })
            Assert.Throws<ConfigException>(() => Load(("SWINV_PROJECT_SCAN_ROOTS", bad)));
    }

    [Theory]
    [InlineData("""{"token": tSECRET}""", "설정 파일을 읽지 못했습니다")] [InlineData("""{"token": "SECRET" "timeout": 1}""", "설정 파일을 읽지 못했습니다")]
    [InlineData("""{"token": ["SECRET"]}""", "token 의 형식")] [InlineData("""{"server_url": {"url": "https://a"}}""", "server_url 의 형식")]
    [InlineData("""{"project_scan_roots": {"C:\\src": true}}""", "project_scan_roots 의 형식")] [InlineData("""{"project_scan_roots": true}""", "project_scan_roots 의 형식")]
    [InlineData("""{"spool_path": 5}""", "spool_path 의 형식")] [InlineData("""{"timeout": [5]}""", "timeout 의 형식")]
    public void A_malformed_file_is_refused_without_repeating_its_contents(string json, string hint)
    {
        var dir = Fx.TempDir();
        try
        {
            var file = Path.Combine(dir, "agent.json");
            File.WriteAllText(file, json);
            var error = Assert.Throws<ConfigException>(() => AgentConfig.Load(file, new Dictionary<string, string>(), NoOverrides)).Message;
            Assert.StartsWith(hint, error);
            Assert.DoesNotContain("SECRET", error);
        }
        finally { Fx.Remove(dir); }
    }

    [Fact]
    public void Numbers_and_switches_are_read_with_or_without_quotes()
    {
        var dir = Fx.TempDir();
        try
        {
            var file = Path.Combine(dir, "agent.json");
            foreach (var json in new[] { """{"timeout": 2.5, "spool_max_items": 7, "allow_insecure_http": true, "tls_check_revocation": true}""",
                                         """{"timeout": "2.5", "spool_max_items": "7", "allow_insecure_http": "true", "tls_check_revocation": "true"}""" })
            {
                File.WriteAllText(file, json);
                var cfg = AgentConfig.Load(file, new Dictionary<string, string>(), NoOverrides);
                Assert.Equal((2.5, 7, true, true), (cfg.Timeout.TotalSeconds, cfg.SpoolMaxItems, cfg.AllowInsecureHttp, cfg.TlsCheckRevocation));
            }
        }
        finally { Fx.Remove(dir); }
    }

    [Theory]
    [InlineData("SWINV_TIMEOUT", "0")] [InlineData("SWINV_TIMEOUT", "3601")] [InlineData("SWINV_TIMEOUT", "NaN")] [InlineData("SWINV_TIMEOUT", "soon")]
    [InlineData("SWINV_SPOOL_MAX_ITEMS", "0")] [InlineData("SWINV_SPOOL_MAX_ITEMS", "1.5")] [InlineData("SWINV_SPOOL_MAX_ITEMS", "99999999999")]
    public void Out_of_range_numbers_are_config_errors(string key, string value) =>
        Assert.Contains(key["SWINV_".Length..].ToLowerInvariant(), Assert.Throws<ConfigException>(() => Load((key, value))).Message);
}
