using System.Text;
using System.Text.Json;
using Swinventory.Agent.Models;
using Swinventory.Agent.Runtime;
using Swinventory.Agent.Transport;

namespace Swinventory.Agent.Tests;

public class HttpsTransportTests
{
    private DateTimeOffset _now = Fx.Now;

    private HttpsTransport Make(FakeHttp http, string token = "tok-1234", string url = "https://x") =>
        new(new ServerApi(new Uri(url), http, TimeSpan.FromSeconds(7), () => _now, new Redactor()), token);

    private TransportException Fails(object answer, string token = "tok-1234") =>
        Assert.ThrowsAny<TransportException>(() => Make(new FakeHttp(answer), token).Send(Fx.Snap(1)));

    [Fact]
    public void Posts_json_with_bearer_token_to_the_ingest_endpoint()
    {
        var http = new FakeHttp();
        Assert.Equal(SendOutcome.Sent, Make(http, "secret-token", "https://inv.example.com:8443/base/").Send(Fx.Snap(1)));
        var request = http.Requests.Single();
        Assert.Equal((HttpMethod.Post, "https://inv.example.com:8443/base/v1/ingest", "secret-token"), (request.Method, request.Url.ToString(), request.Token));
        Assert.Equal("application/json", request.Headers["Content-Type"]);
        Assert.Equal(TimeSpan.FromSeconds(7), request.Timeout);
        Assert.Equal(SnapshotJson.Serialize(Fx.Snap(1)), request.Text);
    }

    [Fact]
    public void Every_request_carries_the_moment_it_was_sent_in_utc()
    {
        var http = new FakeHttp();
        var transport = Make(http);
        _now = new DateTimeOffset(2026, 11, 5, 10, 2, 3, 456, TimeSpan.FromHours(9));
        transport.Send(Fx.Snap(1));
        _now = _now.AddHours(1);
        transport.Send(Fx.Snap(1));
        Assert.Equal(new[] { "2026-11-05T01:02:03.456Z", "2026-11-05T02:02:03.456Z" }, http.Requests.Select(r => r.Headers["X-Swinventory-Sent-At"]));
    }

    [Theory]
    [InlineData(413, typeof(PermanentTransportException))] [InlineData(422, typeof(PermanentTransportException))]
    [InlineData(401, typeof(TokenRejectedException))] [InlineData(403, typeof(TokenRejectedException))]
    [InlineData(500, typeof(ServerErrorException))] [InlineData(502, typeof(ServerErrorException))] [InlineData(503, typeof(ServerErrorException))]
    [InlineData(302, typeof(TransportException))] [InlineData(404, typeof(TransportException))] [InlineData(408, typeof(TransportException))] [InlineData(429, typeof(TransportException))]
    public void Statuses_decide_whether_a_snapshot_is_retried(int status, Type expected)
    {
        var error = Fails(FakeHttp.Status(status, "nope"));
        Assert.Equal(expected, error.GetType());
        Assert.EndsWith($"(HTTP {status}: nope)", error.Message);
    }

    [Theory]     // 클라이언트 인증서가 만료되면 nginx 가 400 을 준다. 인증서를 바꾸면 풀리므로 밀린 것까지 버리면 안 된다
    [InlineData("<html><title>400 The SSL certificate error</title></html>")] [InlineData("{\"message\":\"Bad Request\"}")] [InlineData("{\"detail\":[\"blocked\"]}")] [InlineData("")]
    public void A_400_from_something_in_front_of_the_server_does_not_throw_the_snapshot_away(string page)
    {
        var error = Fails(FakeHttp.Status(400, page));
        Assert.Equal(typeof(TransportException), error.GetType());
        Assert.Contains("인증서", error.Message);
        Assert.IsType<PermanentTransportException>(Fails(FakeHttp.Status(400, "{\"detail\":\"본문을 읽을 수 없습니다.\"}")));
    }

    [Theory]     // 로그인이나 차단 안내를 200 으로 주는 장비가 있다. 받은 것으로 보면 보관해 둔 것까지 지운다
    [InlineData("<html>login</html>")] [InlineData("")] [InlineData("{}")] [InlineData("[]")] [InlineData("{\"status\":null}")] [InlineData("{\"status\":1}")]
    public void A_200_from_something_else_is_not_a_delivery(string page)
    {
        var error = Fails(FakeHttp.Status(200, page));
        Assert.Equal(typeof(TransportException), error.GetType());
        Assert.Contains("server_url", error.Message);
    }

    [Fact]
    public void Network_errors_and_timeouts_are_retryable_and_say_why()
    {
        var refused = Fails(new HttpRequestException("An error occurred while sending the request.", new IOException("connection reset for super-secret")), "super-secret");
        Assert.Equal(typeof(TransportException), refused.GetType());
        Assert.Contains("connection reset for ***", refused.Message);
        Assert.Contains("7초", Fails(new TaskCanceledException("A task was canceled.")).Message);
        foreach (Exception e in new Exception[] { new IOException("reset"), new System.Security.Authentication.AuthenticationException("tls"), new InvalidOperationException("odd") })
            Assert.Equal(typeof(TransportException), Fails(e).GetType());
    }

    [Fact]
    public void A_body_that_is_too_large_names_its_size_and_the_proxy_limit()
    {
        var big = Fx.Snap(1);
        for (var i = 0; i < 20000; i++) big.Packages.Add(new PackageRecord("win_registry", $"package-with-a-fairly-long-name-{i}", "1.2.3"));
        var error = Assert.Throws<PermanentTransportException>(() => Make(new FakeHttp(FakeHttp.Status(413, "<html>413 Request Entity Too Large</html>"))).Send(big)).Message;
        Assert.Contains($"보낸 크기는 {Encoding.UTF8.GetByteCount(SnapshotJson.Serialize(big)):N0}바이트", error);
        Assert.Contains("프록시(nginx 는 client_max_body_size)의 본문 크기 제한", error);
    }

    [Fact]
    public void Error_details_are_the_servers_sentence_on_one_short_line()
    {
        Assert.EndsWith("(HTTP 422: 이름이 너무 깁니다.)", Fails(FakeHttp.Status(422, "{\"detail\":\"이름이 너무 깁니다.\"}")).Message);
        Assert.EndsWith("(HTTP 502: <h1>Bad</h1> gateway)", Fails(FakeHttp.Status(502, "<h1>Bad</h1>\r\n\u001b gateway\u0000")).Message);
        Assert.True(Fails(FakeHttp.Status(500, new string('x', 5000))).Message.Length < 400);
        Assert.EndsWith("(HTTP 500)", Fails(FakeHttp.Status(500)).Message);
        Assert.IsType<ServerErrorException>(Fails(FakeHttp.Status(500, "{\"detail\":\"\\ud800\"}")));     // 짝 없는 대체 문자는 읽을 수 없다
    }

    [Theory]
    [InlineData("super-secret-token-0123456789")] [InlineData("Authorization: Bearer other-proxy-token-0123456789")]
    public void Secrets_are_masked_before_the_text_is_shortened(string leak)
    {
        for (var padding = 150; padding < 200; padding += 7)      // 토큰이 잘리는 경계에 걸리게 한다
            Assert.DoesNotMatch("super-sec|other-pro", Fails(FakeHttp.Status(500, new string('x', padding) + " " + leak + " tail"), "super-secret-token-0123456789").Message);
    }
}

public class FileSpoolTests : IDisposable
{
    private readonly string _dir = Fx.TempDir();
    private string Dir => Path.Combine(_dir, "s");
    public void Dispose() => Fx.Remove(_dir);

    private static string Second(Snapshot? s) => s!.CollectedAt.Substring(17, 2);
    private static IEnumerable<string> Seconds(FileSpool spool) => spool.Pending().Select(spool.Read).Where(s => s is not null).Select(Second);

    [Fact]
    public void Oldest_first_by_collected_at_regardless_of_insertion_order_and_delete()
    {
        var sp = new FileSpool(Dir, 10);
        foreach (var n in new[] { 3, 1, 2 }) sp.Put(Fx.Snap(n));
        Assert.Equal(new[] { "01", "02", "03" }, Seconds(sp));
        sp.Delete(sp.Pending()[0]);
        Assert.Equal(new[] { "02", "03" }, Seconds(sp));
    }

    [Fact]
    public void Cap_drops_the_oldest_items_and_reports_how_many()
    {
        var sp = new FileSpool(Dir, 3);
        Assert.Equal(new[] { 0, 0, 0, 1, 1 }, Enumerable.Range(1, 5).Select(n => sp.Put(Fx.Snap(n))));
        Assert.Equal(new[] { "03", "04", "05" }, Seconds(sp));
    }

    [Fact]
    public void Pending_and_rejected_payloads_have_separate_size_budgets()
    {
        var size = Encoding.UTF8.GetByteCount(SnapshotJson.Serialize(Fx.Snap(1)));
        var spool = new FileSpool(Dir, 10, size * 2 + 10);
        for (var index = 1; index <= 4; index++) spool.Put(Fx.Snap(index));
        Assert.Equal(new[] { "03", "04" }, Seconds(spool));
        for (var index = 5; index <= 9; index++)
        {
            spool.Put(Fx.Snap(index));
            spool.Reject(spool.Pending()[0], "422");
        }
        Assert.Equal(2, spool.RejectedCount);
        Assert.Throws<SpoolException>(() => new FileSpool(Dir, 10, size - 1).Put(Fx.Snap(1)));
    }

    [Fact]
    public void Rejected_items_keep_their_reason_and_expire_after_two_weeks()
    {
        var sp = new FileSpool(Dir, 10);
        sp.Put(Fx.Snap(1)); sp.Put(Fx.Snap(2));
        foreach (var item in sp.Pending())
        {
            File.SetLastWriteTimeUtc(item.Path, DateTime.UtcNow.AddDays(-20));       // 기한은 보관한 때가 아니라 격리한 때부터 센다
            sp.Reject(item, "서버 응답 422");
        }
        var files = Directory.GetFiles(Path.Combine(Dir, "rejected"), "*.json");
        Assert.All(files, f => Assert.Equal("서버 응답 422", File.ReadAllText(f + ".reason.txt")));
        File.SetLastWriteTimeUtc(files[0], DateTime.UtcNow.AddDays(-15));
        sp.Pending();
        Assert.Equal(files[1..], Directory.GetFiles(Path.Combine(Dir, "rejected"), "*.json"));
        Assert.Single(Directory.GetFiles(Path.Combine(Dir, "rejected"), "*.reason.txt"));
    }

    [Theory]
    [InlineData("{broken")] [InlineData("")] [InlineData("null")] [InlineData("[]")]
    public void Corrupt_files_are_quarantined(string content)
    {
        var sp = new FileSpool(Dir, 10);
        sp.Put(Fx.Snap(2));
        File.WriteAllText(Path.Combine(Dir, "00000000T000000000000Z-broken.json"), content);
        Assert.Equal(new[] { "02" }, Seconds(sp));
        Assert.Equal((1, 1), (sp.Count, sp.RejectedCount));
    }

    [Fact]
    public void Same_timestamp_snapshots_do_not_overwrite_each_other()
    {
        var sp = new FileSpool(Dir, 10);
        sp.Put(Fx.Snap(1)); sp.Put(Fx.Snap(1));
        Assert.Equal(2, sp.Count);
    }

    [Fact]
    public void Failure_counts_survive_a_restart_without_changing_the_order()
    {
        var sp = new FileSpool(Dir, 10);
        for (var n = 1; n <= 3; n++) sp.Put(Fx.Snap(n));             // 횟수가 없는 이름은 옛 버전이 남긴 파일과 같다
        sp.RecordFailure(sp.RecordFailure(sp.Pending()[1]));
        sp.Put(Fx.Snap(4), failures: 1);
        var reopened = new FileSpool(Dir, 10);
        Assert.Equal(new[] { 0, 2, 0, 1 }, reopened.Pending().Select(i => i.Failures));
        Assert.Equal(new[] { "01", "02", "03", "04" }, Seconds(reopened));
    }

    [Fact]
    public void Spool_directory_is_private_on_unix_and_created_only_when_something_is_stored()
    {
        var sp = new FileSpool(Dir, 3);
        Assert.Empty(sp.Pending());
        Assert.False(Directory.Exists(Dir));
        sp.Put(Fx.Snap(1));
        if (OperatingSystem.IsWindows()) return;     // Windows 는 설치 스크립트가 ACL 로 제한한다
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(Dir));
    }

    [Fact]
    public void Invalid_collected_at_still_spools_and_does_not_crash()
    {
        var sp = new FileSpool(Dir, 3);
        var s = Fx.Snap(1);
        s.CollectedAt = "not-a-date";
        sp.Put(s);
        Assert.Equal(1, sp.Count);
    }

    [Fact]
    public async Task A_snapshot_is_written_under_another_name_first()
    {
        Directory.CreateDirectory(Dir);
        var written = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var watcher = new FileSystemWatcher(Dir, "*.json.tmp");
        watcher.Created += (_, _) => written.TrySetResult();
        watcher.EnableRaisingEvents = true;
        new FileSpool(Dir, 3).Put(Fx.Snap(1));
        await written.Task.WaitAsync(TimeSpan.FromSeconds(10));       // 쓰는 도중에 강제로 끝나도 반쪽 파일이 보낼 것으로 남지 않는다
    }

    [Fact]
    public async Task Two_runs_can_use_the_same_spool()
    {
        // 예약 작업이 보관하는 동안 사람이 부른 flush 가 보내고 지운다
        var (stored, stop) = (0, false);
        var sending = Task.Run(() =>
        {
            var other = new FileSpool(Dir, 1000);
            while (!Volatile.Read(ref stop)) foreach (var item in other.Pending()) other.Delete(item);
        });
        var spool = new FileSpool(Dir, 1000);
        try { for (; stored < 1500; stored++) spool.Put(Fx.Snap(stored % 60)); }
        finally { Volatile.Write(ref stop, true); }
        await sending;
        Assert.Equal(1500, stored);
    }

    [Fact]
    public void An_old_item_that_cannot_be_deleted_does_not_block_the_rest()
    {
        var rejected = Path.Combine(Dir, "rejected");
        foreach (var name in new[] { "a.json", "b.json" })
        {
            Directory.CreateDirectory(rejected);
            File.WriteAllText(Path.Combine(rejected, name), "{}");
            File.SetLastWriteTimeUtc(Path.Combine(rejected, name), DateTime.UtcNow.AddDays(-15));
        }
        Directory.CreateDirectory(Path.Combine(rejected, "a.json.reason.txt"));      // 파일로는 지울 수 없다(시험을 root 로 돌리면 권한으로는 막을 수 없다)
        var spool = new FileSpool(Dir, 10);
        spool.Put(Fx.Snap(1));
        Assert.Equal(new[] { "01" }, Seconds(spool));
        Assert.False(File.Exists(Path.Combine(rejected, "b.json")));
    }

    [Fact]
    public void A_place_that_cannot_hold_the_spool_is_a_spool_error()
    {
        File.WriteAllText(Dir, "");                                  // 파일이 있는 자리에는 폴더를 만들 수 없다
        Assert.Contains("스풀을 쓰지 못했습니다", Assert.Throws<SpoolException>(() => new FileSpool(Dir, 3).Put(Fx.Snap(1))).Message);
        Assert.Contains("스풀을 읽지 못했습니다", Assert.Throws<SpoolException>(() => new FileSpool(Dir, 3).Pending()).Message);
    }
}

public class SpoolingTransportTests : IDisposable
{
    private readonly string _dir = Fx.TempDir();
    private readonly StringWriter _log = new();
    private TimeSpan _uptime = TimeSpan.FromDays(3);
    public void Dispose() => Fx.Remove(_dir);

    private sealed class Server(Func<Snapshot, Exception?> answer) : ITransport
    {
        public List<string> Sent { get; } = new();
        public List<string> Tried { get; } = new();
        public SendOutcome Send(Snapshot snapshot)
        {
            Tried.Add(Second(snapshot));
            if (answer(snapshot) is { } error) throw error;
            Sent.Add(Second(snapshot));
            return SendOutcome.Sent;
        }
    }

    private static string Second(Snapshot s) => s.CollectedAt.Substring(17, 2);
    private static TransportException Down() => new("down");
    private static ServerErrorException Error500() => new("서버 응답 500: boom");

    private (SpoolingTransport T, Server Inner, FileSpool Spool) Make(Func<Snapshot, Exception?> answer, string? dir = null)
    {
        var inner = new Server(answer);
        var spool = new FileSpool(dir ?? Path.Combine(_dir, "s"), 50);
        return (new SpoolingTransport(inner, spool, Log(), () => _uptime), inner, spool);
    }

    private AgentLog Log() => new(() => Fx.Now, new ConsoleSink(_log));

    private (SpoolingTransport T, Server Inner, FileSpool Spool) Script(params Exception?[] steps)
    {
        var queue = new Queue<Exception?>(steps);
        return Make(_ => queue.Count > 0 ? queue.Dequeue() : null);
    }

    private static IEnumerable<string> Waiting(FileSpool spool) => spool.Pending().Select(i => Second(spool.Read(i)!));

    [Fact]
    public void Failure_spools_and_the_next_send_flushes_oldest_first()
    {
        var (t, inner, sp) = Script(Down(), Down());
        Assert.Equal(SendOutcome.Spooled, t.Send(Fx.Snap(1)));
        Assert.Equal(SendOutcome.Spooled, t.Send(Fx.Snap(2)));
        Assert.Equal(2, sp.Count);
        Assert.Contains("전송하지 못해 스풀에 보관했습니다(대기 2건): down", _log.ToString());
        Assert.Equal(SendOutcome.Sent, t.Send(Fx.Snap(3)));
        Assert.Equal(new[] { "01", "02", "03" }, inner.Sent);
        Assert.Equal(0, sp.Count);
    }

    [Fact]
    public void Flush_stops_at_the_first_retryable_failure_and_keeps_order()
    {
        var (t, inner, sp) = Script(Down(), Down(), null, Down());
        t.Send(Fx.Snap(1)); t.Send(Fx.Snap(2));
        Assert.Equal(SendOutcome.Spooled, t.Send(Fx.Snap(3)));      // 01 성공, 02 실패 → 03 은 02 뒤에 보관
        Assert.Equal(new[] { "01" }, inner.Sent);
        Assert.Equal(new[] { "02", "03" }, Waiting(sp));
    }

    [Fact]
    public void Permanent_error_during_flush_is_dead_lettered_and_flush_continues()
    {
        var (t, inner, sp) = Script(Down(), Down(), new PermanentTransportException("서버 응답 422"));
        t.Send(Fx.Snap(1)); t.Send(Fx.Snap(2));
        Assert.Equal(SendOutcome.Sent, t.Send(Fx.Snap(3)));
        Assert.Equal(new[] { "02", "03" }, inner.Sent);
        Assert.Equal((0, 1), (sp.Count, sp.RejectedCount));
        Assert.Contains("격리합니다: 서버 응답 422", _log.ToString());
    }

    [Fact]
    public void Permanent_error_on_the_current_snapshot_is_raised_not_spooled()
    {
        var (t, _, sp) = Script(new PermanentTransportException("422"));
        Assert.Throws<PermanentTransportException>(() => t.Send(Fx.Snap(1)));
        Assert.Equal(0, sp.Count);
    }

    [Fact]
    public void Explicit_flush_raises_the_reason_it_stopped()
    {
        var (t, _, sp) = Script(Down(), new TransportException("still down"));
        t.Send(Fx.Snap(1));
        Assert.Equal("still down", Assert.Throws<TransportException>(t.Flush).Message);
        Assert.Equal(1, sp.Count);
        t.Flush();
        Assert.Equal(0, sp.Count);
    }

    [Fact]
    public void A_rejected_token_stores_the_snapshot_and_is_still_raised()
    {
        var (t, inner, sp) = Make(_ => new TokenRejectedException("HTTP 401", 401));
        Assert.Throws<TokenRejectedException>(() => t.Send(Fx.Snap(1)));
        Assert.Throws<TokenRejectedException>(() => t.Send(Fx.Snap(2)));
        Assert.Equal(new[] { "01", "01" }, inner.Tried);             // 토큰이 거부되면 나머지도 거부된다. 더 보내지 않는다
        Assert.Equal(new[] { "01", "02" }, Waiting(sp));
    }

    [Fact]
    public void A_snapshot_the_server_cannot_process_is_quarantined_once_a_later_one_succeeds()
    {
        var poison = new[] { "01", "02", "03" };                     // 스냅샷은 매번 전체 상태라 문제가 있던 동안 쌓인 것이 모두 막는다
        var (t, inner, sp) = Make(s => poison.Contains(Second(s)) ? Error500() : null);
        for (var run = 1; run <= 4; run++) Assert.Equal(SendOutcome.Spooled, t.Send(Fx.Snap(run)));
        Assert.Equal((4, 0), (sp.Count, sp.RejectedCount));          // 04 는 정상이지만 아직 순서가 오지 않았다
        Assert.Equal(SendOutcome.Sent, t.Send(Fx.Snap(5)));
        Assert.Equal(new[] { "04", "05" }, inner.Sent);
        Assert.Equal((0, 3), (sp.Count, sp.RejectedCount));
        Assert.Contains("이 스냅샷만 처리하지 못해 격리합니다", _log.ToString());
    }

    [Fact]
    public void An_explicit_flush_also_moves_past_what_the_server_cannot_process()
    {
        var (t, inner, sp) = Make(s => Second(s) is "01" or "03" ? Error500() : null);
        foreach (var n in new[] { 1, 2, 3, 4 }) sp.Put(Fx.Snap(n), failures: n % 2 * 2);
        t.Flush();
        Assert.Equal(new[] { "02", "04" }, inner.Sent);
        Assert.Equal((0, 2), (sp.Count, sp.RejectedCount));
    }

    [Fact]
    public void An_outage_never_quarantines_healthy_snapshots()
    {
        var down = true;
        var (t, inner, sp) = Make(_ => down ? Error500() : null);
        var tried = new List<string>();
        for (var run = 1; run <= 12; run++)
        {
            Assert.Equal(SendOutcome.Spooled, t.Send(Fx.Snap(run)));
            tried.Add(string.Join(" ", inner.Tried));
            inner.Tried.Clear();
        }
        Assert.Equal("01|01|01 02|01 02 03|01 02 03 04", string.Join("|", tried.Take(5)));     // 고장이 길어질수록 조금씩 더 내다본다
        Assert.Equal((12, 0), (sp.Count, sp.RejectedCount));
        down = false;
        Assert.Equal(SendOutcome.Sent, t.Send(Fx.Snap(13)));
        Assert.Equal(Enumerable.Range(1, 13).Select(n => n.ToString("00")), inner.Sent);
        Assert.Equal((0, 0), (sp.Count, sp.RejectedCount));
    }

    [Fact]
    public void An_item_is_only_suspected_after_failing_in_three_different_runs()
    {
        var (t, inner, sp) = Make(s => Second(s) == "01" ? Error500() : null);
        t.Send(Fx.Snap(1));                                          // 1회: 보내다 실패해 보관
        t.Send(Fx.Snap(2));                                          // 2회: 맨 앞에서 막힌다
        Assert.Equal(new[] { "01", "01" }, inner.Tried);
        Assert.Equal((2, 0), (sp.Count, sp.RejectedCount));
        t.Send(Fx.Snap(3));                                          // 3회: 건너뛰고 다음 것이 성공
        Assert.Equal(new[] { "02", "03" }, inner.Sent);
        Assert.Equal((0, 1), (sp.Count, sp.RejectedCount));
    }

    [Fact]
    public void The_current_snapshot_can_be_the_one_that_proves_the_server_works()
    {
        var (t, inner, sp) = Make(s => Second(s) == "01" ? Error500() : null);
        t.Send(Fx.Snap(1));
        Assert.Throws<ServerErrorException>(t.Flush);
        Assert.Throws<ServerErrorException>(t.Flush);                // 뒤에 성공한 것이 없으면 의심만 하고 남긴다
        Assert.Equal((1, 0), (sp.Count, sp.RejectedCount));
        t.Send(Fx.Snap(2));
        Assert.Equal(new[] { "02" }, inner.Sent);
        Assert.Equal((0, 1), (sp.Count, sp.RejectedCount));
    }

    [Fact]
    public void Only_server_errors_count_towards_suspicion()
    {
        foreach (var failure in new Func<TransportException>[] { Down, () => new TokenRejectedException("HTTP 401", 401), () => new TokenRejectedException("HTTP 403", 403) })
        {
            var (t, _, sp) = Make(s => Second(s) == "01" ? failure() : null, Path.Combine(_dir, Guid.NewGuid().ToString("N")));
            for (var run = 1; run <= 6; run++)
                try { t.Send(Fx.Snap(run)); } catch (TokenRejectedException) { }
            Assert.Equal((6, 0), (sp.Count, sp.RejectedCount));
            Assert.All(sp.Pending(), i => Assert.Equal(0, i.Failures));
        }
    }

    [Fact]
    public void Snapshots_of_a_former_host_id_do_not_block_the_new_one()
    {
        // 복제한 서버의 ID 를 새로 만들어 등록하면 토큰이 새 ID 에 고정된다
        var (t, inner, sp) = Make(s => s.HostId == "old" ? new TokenRejectedException("HTTP 403", 403) : null);
        foreach (var n in new[] { 1, 2 }) sp.Put(Fx.Snap(n, host: "old"));
        Assert.Throws<TokenRejectedException>(t.Flush);               // 지금 ID 를 모르면 버리지 않는다
        Assert.Equal((2, 0), (sp.Count, sp.RejectedCount));
        Assert.Equal(SendOutcome.Sent, t.Send(Fx.Snap(3, host: "new")));
        Assert.Equal(new[] { "03" }, inner.Sent);
        Assert.Equal((0, 2), (sp.Count, sp.RejectedCount));
    }

    [Fact]
    public void An_invalid_token_never_quarantines_the_snapshots_of_a_former_host_id()
    {
        var (t, _, sp) = Make(_ => new TokenRejectedException("HTTP 401", 401));
        sp.Put(Fx.Snap(1, host: "old"));
        Assert.Throws<TokenRejectedException>(() => t.Send(Fx.Snap(2, host: "new")));
        Assert.Equal((2, 0), (sp.Count, sp.RejectedCount));
    }

    [Fact]
    public void A_slow_backlog_leaves_time_to_store_the_current_snapshot()
    {
        var (t, inner, sp) = Make(s => { _uptime += TimeSpan.FromSeconds(50); return null; });
        for (var n = 1; n <= 8; n++) sp.Put(Fx.Snap(n));
        Assert.Equal(SendOutcome.Spooled, t.Send(Fx.Snap(9)));
        Assert.Equal(new[] { "01", "02", "03" }, inner.Sent);         // 두 에이전트 모두 2분까지 다시 보낸다
        Assert.Equal(new[] { "04", "05", "06", "07", "08", "09" }, Waiting(sp));
        t.Flush();                                                   // 사람이 부른 flush 는 끝까지 보낸다
        Assert.Equal(0, sp.Count);
    }

    [Fact]
    public void When_the_spool_cannot_store_the_current_snapshot_is_sent_out_of_order()
    {
        var (t, inner, sp) = Make(s => Second(s) == "01" ? Down() : null);
        t.Send(Fx.Snap(1));
        var tooSmall = new FileSpool(Path.Combine(_dir, "s"), 50, maxBytes: 10);
        var limited = new SpoolingTransport(inner, tooSmall, Log());
        Assert.Equal(SendOutcome.Sent, limited.Send(Fx.Snap(2)));
        Assert.Equal(new[] { "02" }, inner.Sent);
        Assert.Equal(new[] { "01" }, Waiting(sp));
        Assert.Contains("순서를 건너뛰고 바로 보냅니다", _log.ToString());
    }

    [Fact]
    public void A_spool_that_breaks_while_resending_does_not_hold_back_the_current_snapshot()
    {
        var (t, inner, sp) = Make(s => Second(s) == "01" ? new PermanentTransportException("422") : null);
        sp.Put(Fx.Snap(1));
        File.WriteAllText(Path.Combine(_dir, "s", "rejected"), "");  // 격리할 폴더를 만들 수 없다
        Assert.Equal(SendOutcome.Sent, t.Send(Fx.Snap(2)));
        Assert.Equal(new[] { "02" }, inner.Sent);
        Assert.Contains("현재 스냅샷은 바로 보냅니다", _log.ToString());
    }

    [Fact]
    public void A_rejected_token_and_a_snapshot_that_cannot_be_stored_are_both_reported()
    {
        var full = new FileSpool(Path.Combine(_dir, "s"), 50, maxBytes: 10);
        var t = new SpoolingTransport(new Server(_ => new TokenRejectedException("HTTP 401", 401)), full, Log());
        Assert.Throws<TokenRejectedException>(() => t.Send(Fx.Snap(1)));
        Assert.Contains("ERROR 스냅샷이 스풀 용량 상한을 넘었습니다", _log.ToString());
    }

    [Fact]
    public void A_delivered_snapshot_stays_delivered_when_the_suspects_cannot_be_quarantined()
    {
        var (t, _, sp) = Make(s => Second(s) == "01" ? Error500() : null);
        sp.Put(Fx.Snap(1), failures: 2);
        File.WriteAllText(Path.Combine(_dir, "s", "rejected"), "");
        Assert.Equal(SendOutcome.Sent, t.Send(Fx.Snap(2)));
        Assert.Contains("ERROR 스풀을 쓰지 못했습니다", _log.ToString());
        Assert.Equal(new[] { "01" }, Waiting(sp));
    }

    [Fact]
    public void Snapshots_lost_to_the_limit_are_reported()
    {
        var t = new SpoolingTransport(new Server(_ => Down()), new FileSpool(Path.Combine(_dir, "s"), 1), Log());
        t.Send(Fx.Snap(1));
        Assert.DoesNotContain("지웠습니다", _log.ToString());
        t.Send(Fx.Snap(2));
        Assert.Contains("가장 오래된 스냅샷 1건을 지웠습니다", _log.ToString());
    }

    [Fact]
    public void What_another_run_sent_in_the_meantime_is_skipped_without_an_error()
    {
        FileSpool? other = null;
        var (t, inner, sp) = Make(s => { if (Second(s) == "01") other!.Delete(other.Pending()[1]); return null; });
        other = sp;
        for (var n = 1; n <= 3; n++) sp.Put(Fx.Snap(n));
        t.Flush();
        Assert.Equal(new[] { "01", "03" }, inner.Sent);
        Assert.DoesNotContain("ERROR", _log.ToString());
    }

    [Fact]
    public void One_unreadable_file_does_not_hold_back_the_rest()
    {
        if (OperatingSystem.IsWindows()) return;
        var (t, inner, sp) = Make(_ => null);
        Directory.CreateDirectory(Path.Combine(_dir, "s"));
        File.CreateSymbolicLink(Path.Combine(_dir, "s", "00000000T000000000000Z-gone.json"), "/nonexistent/target");
        sp.Put(Fx.Snap(1));
        Assert.Equal(SendOutcome.Sent, t.Send(Fx.Snap(2)));
        Assert.Equal(new[] { "01", "02" }, inner.Sent);
        Assert.Contains("스풀을 읽지 못했습니다", _log.ToString());
        Assert.Throws<TransportException>(t.Flush);
    }

    [Fact]
    public void Json_file_transport_writes_atomically()
    {
        var dir = Path.Combine(_dir, "out");
        var t = new JsonFileTransport(dir);
        Assert.Equal(SendOutcome.Sent, t.Send(Fx.Snap(1)));
        t.Send(Fx.Snap(2));
        var files = Directory.GetFiles(dir);
        Assert.Equal(2, files.Length);
        Assert.All(files, f => Assert.EndsWith(".json", f));                  // .tmp 잔여물 없음
        Assert.Equal("web01", JsonDocument.Parse(File.ReadAllText(files[0])).RootElement.GetProperty("hostname").GetString());
    }
}
