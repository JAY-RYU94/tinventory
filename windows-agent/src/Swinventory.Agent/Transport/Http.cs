using System.Security.Cryptography.X509Certificates;

namespace Swinventory.Agent.Transport;

public sealed record HttpResult(int Status, byte[] Body)
{
    public bool Ok => Status is >= 200 and < 300;
}

/// <summary>HTTP 요청 추상화. 4xx·5xx 도 예외가 아니라 응답으로 돌려준다. 응답을 받지 못했거나 성공 응답이 중간에 끊겼으면 예외를 던진다.</summary>
public interface IHttpClient : IDisposable
{
    HttpResult Request(HttpMethod method, Uri url, IReadOnlyDictionary<string, string> headers, byte[]? body, TimeSpan timeout);
}

public sealed class SystemHttpClient : IHttpClient
{
    private const int MaxResponseBytes = 64 * 1024;   // 고장 난 서버가 끝없이 보내도 메모리가 늘지 않게 한다
    private readonly HttpClient _client;
    private readonly ServerTrust _trust;
    private readonly ClientCertificate? _identity;

    /// <summary>사설 CA(caFile)와 mTLS(clientCert·clientKey)를 PEM 으로 받는다. 파일에 문제가 있으면 ConfigException.</summary>
    public SystemHttpClient(string? caFile = null, string? clientCert = null, string? clientKey = null, bool checkRevocation = false)
    {
        _trust = new ServerTrust(caFile, checkRevocation);
        _identity = clientCert is null ? null : ClientCertificate.Load(clientCert, clientKey);
        var tls = _trust.Options();
        if (_identity is not null) tls.ClientCertificates = new X509CertificateCollection { _identity.Certificate };
        _client = new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,   // Bearer 토큰을 들고 다른 곳으로 따라가면 유출된다
            SslOptions = tls,
        })
        { Timeout = Timeout.InfiniteTimeSpan };   // 시간 제한은 요청마다 CancellationToken 으로 건다
    }

    // 동기 읽기에는 시간 제한이 걸리지 않아, 본문을 조금씩 흘리는 서버가 수집을 붙잡을 수 있다
    public HttpResult Request(HttpMethod method, Uri url, IReadOnlyDictionary<string, string> headers, byte[]? body, TimeSpan timeout) =>
        RequestAsync(method, url, headers, body, timeout).GetAwaiter().GetResult();

    private async Task<HttpResult> RequestAsync(HttpMethod method, Uri url, IReadOnlyDictionary<string, string> headers, byte[]? body, TimeSpan timeout)
    {
        using var limit = new CancellationTokenSource(timeout);
        using var request = new HttpRequestMessage(method, url) { Content = body is null ? null : new ByteArrayContent(body) };
        foreach (var (name, value) in headers)
            if (!request.Headers.TryAddWithoutValidation(name, value)) request.Content?.Headers.TryAddWithoutValidation(name, value);
        // 본문을 받지 않고 거절하는 서버(401·413)가 있다. 본문부터 보내면 전송이 끊기면서 먼저 온 응답까지 잃는다
        request.Headers.ExpectContinue = body is not null;
        using var response = await SendAsync(request, limit.Token).ConfigureAwait(false);
        var (buffer, length) = (new byte[MaxResponseBytes], 0);
        try
        {
            using var stream = await response.Content.ReadAsStreamAsync(limit.Token).ConfigureAwait(false);
            for (int read; (read = await stream.ReadAsync(buffer.AsMemory(length), limit.Token).ConfigureAwait(false)) > 0;) length += read;
        }
        catch (Exception ex) when (!response.IsSuccessStatusCode && ex is IOException or HttpRequestException or OperationCanceledException)
        {
            // 거절은 상태 코드가 뜻을 정한다. 설명이 끊겼다고 상태까지 버리지 않는다
        }
        return new HttpResult((int)response.StatusCode, buffer[..length]);
    }

    private async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        _trust.Problem = null;
        try { return await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false); }
        catch (HttpRequestException) when (_trust.Problem is not null) { throw new HttpRequestException(_trust.Problem); }
    }

    public void Dispose()
    {
        _client.Dispose();
        _identity?.Dispose();
    }
}
