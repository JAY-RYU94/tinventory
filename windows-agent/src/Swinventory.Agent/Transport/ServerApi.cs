using System.Globalization;
using System.Text;
using System.Text.Json;
using Swinventory.Agent.Models;
using Swinventory.Agent.Runtime;

namespace Swinventory.Agent.Transport;

/// <summary>서버가 알려 준 토큰의 쓰임. HostId 가 없으면 여러 서버가 함께 쓰는 등록용 토큰이다.</summary>
public sealed record TokenIdentity(string? HostId, DateTimeOffset? ExpiresAt, bool ScopedRequired);

/// <summary>서버 API 호출. 토큰과 보낸 시각을 붙이고, 실패를 이유가 담긴 TransportException 으로 바꾼다. 닫으면 HTTP 클라이언트(mTLS 키 포함)도 정리한다.</summary>
public sealed class ServerApi(Uri baseUrl, IHttpClient http, TimeSpan timeout, Func<DateTimeOffset> clock, Redactor redactor) : IDisposable
{
    private const int MaxDetail = 200;

    public void Dispose() => http.Dispose();

    public HttpResult Call(HttpMethod method, string path, string token, byte[]? body = null)
    {
        redactor.Protect(token);
        var headers = new Dictionary<string, string>
        {
            ["Authorization"] = $"Bearer {token}",
            // 시계가 틀린 서버를 가려내는 데 쓴다. 수집 시각과 달리 재전송할 때도 보내는 순간의 값이다
            ["X-Swinventory-Sent-At"] = clock().UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture),
        };
        if (body is not null) headers["Content-Type"] = "application/json";
        try { return http.Request(method, new Uri(baseUrl.AbsoluteUri.TrimEnd('/') + path), headers, body, timeout); }
        catch (OperationCanceledException) { throw new TransportException($"서버가 {timeout.TotalSeconds:0.#}초 안에 응답하지 않았습니다"); }
        catch (Exception ex) { throw new TransportException($"서버에 연결하지 못했거나 응답이 끊겼습니다: {redactor.Clean(Causes(ex), MaxDetail)}"); }
    }

    public TokenIdentity Identity(string token)
    {
        var response = Call(HttpMethod.Get, "/v1/ingest/identity", token);
        if (!response.Ok) throw Failure(response);
        return Read(response, root => new TokenIdentity(
            root.GetProperty("host_id").GetString(),
            root.GetProperty("expires_at") is { ValueKind: JsonValueKind.String } expires ? expires.GetDateTimeOffset() : null,
            root.GetProperty("scoped_required").GetBoolean()));
    }

    /// <summary>2xx 가 아닌 응답을 재시도 여부에 맞는 예외로 바꾼다.</summary>
    public TransportException Failure(HttpResult response, int sentBytes = 0)
    {
        var (status, detail) = (response.Status, Detail(response));
        var answer = detail.Length > 0 ? $"(HTTP {status}: {detail})" : $"(HTTP {status})";
        return status switch
        {
            401 or 403 => new TokenRejectedException($"서버가 토큰을 거부했습니다 {answer}", status),
            413 => new PermanentTransportException(string.Create(CultureInfo.InvariantCulture,
                $"본문이 크다고 거절했습니다. 보낸 크기는 {sentBytes:N0}바이트입니다. 서버(SWINV_MAX_BODY_BYTES)나 프록시(nginx 는 client_max_body_size)의 본문 크기 제한을 확인하세요 {answer}")),
            400 or 422 => new PermanentTransportException($"서버가 내용을 거절했습니다 {answer}"),
            >= 500 => new ServerErrorException($"서버에서 오류가 났습니다 {answer}"),
            < 400 or 404 or 405 => new TransportException($"이 주소에서 swinventory 를 찾지 못했습니다. server_url 을 확인하세요 {answer}"),
            _ => new TransportException($"서버가 지금은 받지 않습니다 {answer}"),
        };
    }

    /// <summary>swinventory 서버가 아닌 곳(로그인 페이지 등)도 200 을 돌려줄 수 있어 형식이 다르면 실패로 본다.</summary>
    public static T Read<T>(HttpResult response, Func<JsonElement, T> read)
    {
        try
        {
            using var document = JsonDocument.Parse(response.Body);
            return read(document.RootElement);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or KeyNotFoundException or FormatException)
        {
            throw new TransportException("이 주소의 응답이 swinventory 서버의 형식이 아닙니다. server_url 을 확인하세요");
        }
    }

    public string Detail(HttpResult response)
    {
        var text = Encoding.UTF8.GetString(response.Body);
        try
        {
            using var document = JsonDocument.Parse(response.Body);
            if (document.RootElement is { ValueKind: JsonValueKind.Object } root && root.TryGetProperty("detail", out var detail) && detail.ValueKind == JsonValueKind.String)
                text = detail.GetString()!;
        }
        catch (JsonException) { /* 프록시의 HTML 오류 페이지 등은 그대로 보여 준다 */ }
        return redactor.Clean(text, MaxDetail);
    }

    // .NET 은 원인을 안쪽 예외에만 적는 경우가 많다("see inner exception")
    private static string Causes(Exception ex)
    {
        var causes = new List<string>();
        for (Exception? e = ex; e is not null; e = e.InnerException)
            if (!causes.Any(c => c.Contains(e.Message, StringComparison.Ordinal))) causes.Add(e.Message);
        return string.Join(" ← ", causes);
    }
}

public sealed class HttpsTransport(ServerApi api, string token) : ITransport
{
    public SendOutcome Send(Snapshot snapshot)
    {
        var body = Encoding.UTF8.GetBytes(SnapshotJson.Serialize(snapshot));
        var response = api.Call(HttpMethod.Post, "/v1/ingest", token, body);
        return response.Ok ? SendOutcome.Sent : throw api.Failure(response, body.Length);
    }
}
