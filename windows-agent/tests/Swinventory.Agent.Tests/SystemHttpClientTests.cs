using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Swinventory.Agent.Transport;

namespace Swinventory.Agent.Tests;

public class SystemHttpClientTests
{
    private static readonly IReadOnlyDictionary<string, string> Headers = new Dictionary<string, string> { ["Authorization"] = "Bearer t", ["Content-Type"] = "application/json" };

    private static HttpResult Get(SystemHttpClient http, RawServer server, int timeoutMs = 5000) =>
        http.Request(HttpMethod.Get, new Uri(server.Url), Headers, null, TimeSpan.FromMilliseconds(timeoutMs));

    [Fact]
    public void Roundtrip_sends_headers_and_body_and_passes_4xx_through_as_responses()
    {
        using var server = new RawServer(_ => "HTTP/1.1 422 Unprocessable\r\nContent-Length: 7\r\nConnection: close\r\n\r\ninvalid");
        using var http = new SystemHttpClient();
        var result = http.Request(HttpMethod.Post, new Uri(server.Url + "v1/ingest"), Headers, Encoding.UTF8.GetBytes("{\"a\":1}"), TimeSpan.FromSeconds(5));
        Assert.Equal((422, "invalid", false), (result.Status, Encoding.UTF8.GetString(result.Body), result.Ok));
        Assert.StartsWith("POST /v1/ingest HTTP/1.1", server.Seen[0]);
        Assert.Contains("Authorization: Bearer t\r\n", server.Seen[0]);
        Assert.Contains("Content-Type: application/json\r\n", server.Seen[0]);
        Assert.EndsWith("{\"a\":1}", server.Seen[0]);
        Get(http, server);
        Assert.StartsWith("GET / HTTP/1.1", server.Seen[1]);
    }

    [Fact]
    public void Redirects_are_not_followed_so_the_bearer_token_cannot_leak_to_another_location()
    {
        using var other = new RawServer(_ => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        using var server = new RawServer(_ => $"HTTP/1.1 302 Found\r\nLocation: {other.Url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        using var http = new SystemHttpClient();
        Assert.Equal(302, Get(http, server).Status);
        Assert.Empty(other.Seen);
    }

    [Fact]
    public void Only_the_first_part_of_an_endless_response_is_read()
    {
        using var server = new RawServer(_ => "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", stream =>
        {
            var chunk = new byte[8192];
            while (true) stream.Write(chunk);                       // 클라이언트가 끊을 때까지 보낸다
        });
        using var http = new SystemHttpClient();
        Assert.Equal(64 * 1024, Get(http, server).Body.Length);
    }

    [Fact]
    public void The_time_limit_also_covers_a_body_that_trickles_in()
    {
        using var server = new RawServer(_ => "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", stream =>
        {
            while (true) { stream.WriteByte((byte)'x'); Thread.Sleep(50); }
        });
        using var http = new SystemHttpClient();
        var watch = Stopwatch.StartNew();
        Assert.ThrowsAny<OperationCanceledException>(() => Get(http, server, 500));
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5));
    }

    [Fact]
    public void A_refusal_is_seen_even_when_the_server_does_not_take_the_body()
    {
        // 상태를 놓치면 영구 거절(413)과 토큰 거부(401)를 네트워크 오류로 알고 같은 스냅샷을 계속 다시 보낸다
        using var server = new RawServer(_ => "HTTP/1.1 413 Too Large\r\nContent-Length: 5\r\nConnection: close\r\n\r\nlarge", readBody: false);
        using var http = new SystemHttpClient();
        for (var round = 0; round < 10; round++)
        {
            var result = http.Request(HttpMethod.Post, new Uri(server.Url), Headers, new byte[8 * 1024 * 1024], TimeSpan.FromSeconds(10));
            Assert.Equal((413, "large"), (result.Status, Encoding.UTF8.GetString(result.Body)));
        }
    }

    [Fact]
    public void A_refusal_keeps_its_status_when_the_explanation_is_cut_off()
    {
        using var server = new RawServer(_ => "HTTP/1.1 401 Unauthorized\r\nContent-Length: 100\r\n\r\nbad to");
        using var http = new SystemHttpClient();
        var result = Get(http, server);
        Assert.Equal((401, "bad to"), (result.Status, Encoding.UTF8.GetString(result.Body)));
    }

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")] [InlineData("not http at all\r\n\r\n")] [InlineData("")]
    public void Cut_off_or_malformed_responses_are_errors_not_results(string response)
    {
        using var server = new RawServer(_ => response);
        using var http = new SystemHttpClient();
        var error = Assert.ThrowsAny<Exception>(() => Get(http, server));
        Assert.True(error is HttpRequestException or IOException, error.GetType().Name);
    }

    [Fact]
    public void Unreachable_server_names_the_reason()
    {
        using var http = new SystemHttpClient();
        var limit = TimeSpan.FromSeconds(15);                       // Windows 는 거절된 연결을 2초쯤 다시 시도한다
        Assert.Contains("127.0.0.1:1", Assert.Throws<HttpRequestException>(() => http.Request(HttpMethod.Get, new Uri("http://127.0.0.1:1/x"), Headers, null, limit)).Message);
    }

    /// <summary>받은 요청을 적어 두고 정해진 바이트를 그대로 돌려주는 서버(HTTP 를 어기는 응답도 만들 수 있다). readBody 가 false 면 머리글만 읽고 답한다.</summary>
    private sealed class RawServer : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        public List<string> Seen { get; } = new();
        public string Url => $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/";

        public RawServer(Func<string, string> answer, Action<NetworkStream>? then = null, bool readBody = true)
        {
            _listener.Start();
            new Thread(() =>
            {
                while (true)
                {
                    TcpClient client;
                    try { client = _listener.AcceptTcpClient(); } catch (Exception ex) when (ex is SocketException or ObjectDisposedException or InvalidOperationException) { return; }
                    try
                    {
                        using (client)
                        {
                            var stream = client.GetStream();
                            var request = Read(stream, readBody);
                            Seen.Add(request);
                            stream.Write(Encoding.UTF8.GetBytes(answer(request)));
                            then?.Invoke(stream);
                        }
                    }
                    catch (IOException) { /* 클라이언트가 먼저 끊었다 */ }
                }
            }) { IsBackground = true }.Start();
        }

        private static string Read(NetworkStream stream, bool readBody)
        {
            var text = "";
            var one = new byte[1];
            while (!text.EndsWith("\r\n\r\n", StringComparison.Ordinal) && stream.Read(one) > 0) text += (char)one[0];
            if (!readBody) return text;
            if (text.Contains("Expect: 100-continue", StringComparison.Ordinal)) stream.Write("HTTP/1.1 100 Continue\r\n\r\n"u8);
            var length = text.Split("\r\n").FirstOrDefault(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))?.Split(':')[1] ?? "0";
            var body = new byte[int.Parse(length)];
            stream.ReadExactly(body);
            return text + Encoding.UTF8.GetString(body);
        }

        public void Dispose() => _listener.Stop();
    }
}

[Collection("mtls-key")]   // 이름을 고정한 키 하나를 쓰므로 차례로 돌린다
public class TlsTests
{
    private static readonly IReadOnlyDictionary<string, string> Headers = new Dictionary<string, string> { ["Authorization"] = "Bearer t" };

    private static int Post(string url, SystemHttpClient http) => http.Request(HttpMethod.Post, new Uri(url), Headers, Encoding.UTF8.GetBytes("{}"), TimeSpan.FromSeconds(15)).Status;

    private static string Refusal(HttpsServer server, SystemHttpClient http, string host = "127.0.0.1")
    {
        using (http) return Assert.Throws<HttpRequestException>(() => Post($"https://{host}:{server.Port}/", http)).Message;
    }

    [Theory]
    [InlineData(false)] [InlineData(true)]
    public void Private_ca_is_trusted_via_ca_file(bool intermediate)
    {
        using var pki = new TestPki(intermediate: intermediate);
        using var server = pki.Serve(false);
        using var http = new SystemHttpClient(pki.CaPem);
        Assert.Equal(200, Post($"https://127.0.0.1:{server.Port}/", http));
    }

    [Fact]
    public void A_certificate_from_another_ca_is_refused_with_its_issuer()
    {
        using var pki = new TestPki();
        using var other = new TestPki(name: "other-ca");
        using var server = pki.Serve(false);
        Assert.Matches("발급자의 인증서가 ca_file 에 없습니다.*test-ca", Refusal(server, new SystemHttpClient(other.CaPem)));
        Assert.Matches("신뢰하지 않는 발급자입니다.*test-ca.*ca_file", Refusal(server, new SystemHttpClient()));
        Assert.Equal(0, server.Handled);
    }

    [Fact]
    public void A_refused_connection_is_not_blamed_on_an_earlier_certificate()
    {
        using var pki = new TestPki();
        using var other = new TestPki();
        using var http = new SystemHttpClient(other.CaPem);
        string Failure(int port) => Assert.Throws<HttpRequestException>(() => Post($"https://127.0.0.1:{port}/", http)).Message;
        int port;
        using (var server = pki.Serve(false)) Assert.Contains("인증서", Failure(port = server.Port));
        Assert.DoesNotContain("인증서", Failure(port));
    }

    [Fact]
    public void A_ca_file_may_hold_several_certificates()
    {
        using var pki = new TestPki(intermediate: true);
        using var other = new TestPki(name: "other-ca");
        using var server = pki.Serve(false, sendIntermediate: false);
        Assert.Contains("CN=test-intermediate", Refusal(server, new SystemHttpClient(pki.CaPem)));      // 중간 CA 를 아무도 주지 않으면 이을 수 없다
        var bundle = Path.Combine(pki.Dir, "bundle.pem");
        File.WriteAllText(bundle, pki.IntermediatePem);
        Assert.Matches("발급자의 인증서가 ca_file 에 없습니다.*CN=test-ca", Refusal(server, new SystemHttpClient(bundle)));
        File.WriteAllLines(bundle, new[] { File.ReadAllText(other.CaPem), pki.IntermediatePem, File.ReadAllText(pki.CaPem) });
        using var http = new SystemHttpClient(bundle);
        Assert.Equal(200, Post($"https://127.0.0.1:{server.Port}/", http));
    }

    [Fact]
    public void Expired_certificates_are_refused_with_their_dates()
    {
        using var pki = new TestPki(expired: true);
        using var server = pki.Serve(false);
        Assert.Matches(@"유효 기간이 아닙니다\(CN=server, \d{4}-\d\d-\d\d ~ \d{4}-\d\d-\d\d\)", Refusal(server, new SystemHttpClient(pki.CaPem)));
    }

    [Fact]
    public void Hostname_verification_is_not_disabled_when_a_custom_ca_is_used()
    {
        using var pki = new TestPki();
        using var server = pki.Serve(false);
        // 인증서 SAN 은 IP 127.0.0.1 뿐이라 'localhost' 는 이름 불일치여야 한다
        var reason = Refusal(server, new SystemHttpClient(pki.CaPem), "localhost");
        Assert.Contains("이름이 서버 주소와 다릅니다", reason);
        Assert.DoesNotContain("발급", reason);                        // 여러 문제 가운데 실제로 있는 것만 말한다
    }

    [Fact]
    public void Private_ca_requires_the_tls_server_certificate_purpose()
    {
        using var pki = new TestPki(serverAuth: false);
        using var server = pki.Serve(false);
        Assert.Contains("서버 인증용으로 발급된 인증서가 아닙니다", Refusal(server, new SystemHttpClient(pki.CaPem)));
    }

    [Fact]
    public void Revocation_checking_still_applies_when_a_private_ca_is_given()
    {
        using var pki = new TestPki();                               // 폐기 목록을 공개하지 않는 CA
        using var server = pki.Serve(false);
        Assert.Contains("폐기 여부를 확인하지 못했습니다", Refusal(server, new SystemHttpClient(pki.CaPem, checkRevocation: true)));
    }

    [Fact]
    public void A_ca_file_excludes_the_certificate_authorities_of_the_system()
    {
        if (!OperatingSystem.IsLinux()) return;                      // 시스템 저장소를 시험용으로 바꿀 수 있는 곳에서만
        using var system = new TestPki();
        using var pinned = new TestPki();
        using var server = system.Serve(false);
        Assert.Contains("swinventory 서버의 형식이 아닙니다", Doctor(system, server));      // 연결은 됐다
        Assert.Contains("ca_file 의 CA 가 발급한 인증서가 아닙니다", Doctor(system, server, $$""","ca_file":"{{pinned.CaPem}}" """));
    }

    [Fact]
    public void Revocation_checking_also_applies_to_the_certificate_authorities_of_the_system()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var system = new TestPki();
        using var server = system.Serve(false);
        Assert.Contains("폐기 여부를 확인하지 못했습니다", Doctor(system, server, ""","tls_check_revocation":true"""));
    }

    // 시스템 저장소에 이 CA 만 있는 컴퓨터에서 진단한 결과
    private static string Doctor(TestPki system, HttpsServer server, string settings = "")
    {
        var file = Path.Combine(system.Dir, "agent.json");
        File.WriteAllText(file, $$"""{"server_url":"https://127.0.0.1:{{server.Port}}","token":"token-0123456789"{{settings}}}""");
        var psi = new ProcessStartInfo(Environment.ProcessPath!) { RedirectStandardOutput = true };
        foreach (var arg in new[] { Path.Combine(AppContext.BaseDirectory, "swinventory-agent.dll"), "doctor", "--config", file }) psi.ArgumentList.Add(arg);
        psi.Environment["SSL_CERT_FILE"] = system.CaPem;             // .NET 이 시스템 저장소로 읽는 파일
        using var process = Process.Start(psi)!;
        return process.StandardOutput.ReadToEnd();
    }

    [Theory]
    [InlineData(false)] [InlineData(true)]
    public void Mtls_with_client_certificate_succeeds_and_without_is_rejected(bool rsa)
    {
        using var pki = new TestPki(rsaClient: rsa);
        using var server = pki.Serve(true);
        using var with = new SystemHttpClient(pki.CaPem, pki.ClientPem, pki.ClientKey);
        Assert.Equal(200, Post($"https://127.0.0.1:{server.Port}/", with));
        using var without = new SystemHttpClient(pki.CaPem);
        Assert.ThrowsAny<Exception>(() => Post($"https://127.0.0.1:{server.Port}/", without));
    }

    [Fact]
    public void Certificate_file_problems_are_config_errors_that_name_the_setting()
    {
        using var pki = new TestPki();
        using var other = new TestPki();
        Assert.Contains("ca_file", Assert.Throws<ConfigException>(() => new SystemHttpClient("/nonexistent/ca.pem")).Message);
        foreach (var (cert, key) in new[] { ("/nonexistent/c.pem", "/nonexistent/c.key"), (pki.ClientPem, other.ClientKey), (pki.ClientPem, pki.CaPem) })
            Assert.Contains("client_cert", Assert.Throws<ConfigException>(() => new SystemHttpClient(null, cert, key)).Message);
    }
}

[Collection("mtls-key")]
public class ClientCertificateTests
{
    private static (int[] Header, byte[][] Parts) Split(byte[] blob, int header, Func<int[], int[]> sizes)
    {
        var fields = Enumerable.Range(0, header).Select(i => BitConverter.ToInt32(blob, i * 4)).ToArray();
        var offset = header * 4;
        var parts = sizes(fields).Select(size => { offset += size; return blob[(offset - size)..offset]; }).ToArray();
        Assert.Equal(blob.Length, offset);
        return (fields, parts);
    }

    [Fact]
    public void Private_keys_are_laid_out_the_way_cng_reads_them()
    {
        using var rsa = RSA.Create(2048);
        var r = rsa.ExportParameters(true);
        var key = CngPrivateKey.Of(r);
        var (header, parts) = Split(key.Blob, 6, f => new[] { f[2], f[3], f[4], f[5] });      // BCRYPT_RSAKEY_BLOB 뒤에 공개 지수·모듈러스·소수 둘
        Assert.Equal(("RSAPRIVATEBLOB", "RSA2", 2048), (key.Property, Encoding.ASCII.GetString(key.Blob, 0, 4), header[1]));
        Assert.Equal(new[] { r.Exponent!, r.Modulus!, r.P!, r.Q! }, parts);

        foreach (var (curve, magic, size) in new[] { (ECCurve.NamedCurves.nistP256, "ECS2", 32), (ECCurve.NamedCurves.nistP384, "ECS4", 48), (ECCurve.NamedCurves.nistP521, "ECS6", 66) })
        {
            using var ec = ECDsa.Create(curve);
            var e = ec.ExportParameters(true);
            key = CngPrivateKey.Of(e);
            (header, parts) = Split(key.Blob, 2, f => new[] { f[1], f[1], f[1] });              // BCRYPT_ECCKEY_BLOB 뒤에 X·Y·개인값
            Assert.Equal(("ECCPRIVATEBLOB", magic, size), (key.Property, Encoding.ASCII.GetString(key.Blob, 0, 4), header[1]));
            Assert.Equal(new[] { e.Q.X!, e.Q.Y!, e.D! }, parts);
        }
    }

    [Theory]
    [InlineData(false)] [InlineData(true)]
    public void On_windows_the_key_exists_only_while_the_client_is_open(bool rsa)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var pki = new TestPki(rsaClient: rsa);
        using var server = pki.Serve(true);
        for (var run = 0; run < 2; run++)                             // 강제 종료로 남은 키가 있어도 다음 실행이 덮어쓴다
        {
            var http = new SystemHttpClient(pki.CaPem, pki.ClientPem, pki.ClientKey);
            Assert.True(CngKey.Exists(ClientCertificate.KeyName));
            Assert.Equal(200, http.Request(HttpMethod.Get, new Uri($"https://127.0.0.1:{server.Port}/"), new Dictionary<string, string>(), null, TimeSpan.FromSeconds(10)).Status);
            if (run == 0) continue;
            http.Dispose();
            Assert.False(CngKey.Exists(ClientCertificate.KeyName));
        }
    }
}
