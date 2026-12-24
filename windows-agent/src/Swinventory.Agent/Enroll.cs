using System.Text.Json;
using System.Text.Json.Serialization;
using Swinventory.Agent.Runtime;
using Swinventory.Agent.Transport;

namespace Swinventory.Agent;

internal sealed record EnrollRequest(string HostId, string Hostname);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower)]
[JsonSerializable(typeof(EnrollRequest))]
internal sealed partial class EnrollJsonContext : JsonSerializerContext;

/// <summary>등록 토큰을 이 서버에만 쓸 수 있는 수집 토큰으로 바꿔 표준 출력에 낸다. 저장은 부른 쪽(설치 스크립트)이 한다.</summary>
internal static class Enroll
{
    public static int Run(AgentConfig cfg, CliRuntime rt, AgentLog log)
    {
        if (!rt.IsWindows)
        {
            log.Error("이 에이전트는 Windows 전용입니다");
            return Cli.Unsupported;
        }
        var received = AgentToken.Parse(rt.In.ReadToEnd(), "표준 입력");
        var hostId = rt.Profile().HostId();
        using var api = rt.Connect(cfg, log);
        try
        {
            rt.Out.WriteLine(Stored(cfg, api, hostId, log) ?? Exchange(api, received, new EnrollRequest(hostId, rt.Hostname())));
            return Cli.Ok;
        }
        catch (PermanentTransportException ex) { log.Error($"서버가 등록을 거절했습니다: {ex.Message}"); return Cli.Rejected; }
        catch (TokenRejectedException ex)
        {
            log.Error($"서버가 등록 토큰을 거부했습니다({ex.Message}). 토큰이 만료되거나 회수되지 않았는지 확인하고 새 등록 토큰으로 다시 실행하세요");
            return Cli.TokenRejected;
        }
        catch (TransportException ex) { log.Error($"등록하지 못했습니다: {ex.Message}. 서버 주소와 네트워크를 확인하고 다시 실행하세요"); return Cli.Unreachable; }
    }

    /// <summary>이미 저장된 토큰이 이 서버용으로 유효하면 그대로 쓴다. 다시 설치해도 등록 토큰이 필요 없다.</summary>
    private static string? Stored(AgentConfig cfg, ServerApi api, string hostId, AgentLog log)
    {
        if (cfg.TokenFile is null || !File.Exists(cfg.TokenFile)) return null;
        try
        {
            var token = AgentToken.ReadFile(cfg.TokenFile);
            return api.Identity(token).HostId == hostId ? token : null;
        }
        catch (Exception ex) when (ex is ConfigException or TokenRejectedException)
        {
            log.Warning($"저장된 토큰을 쓸 수 없어 새로 등록합니다: {ex.Message}");
            return null;
        }
    }

    private static string Exchange(ServerApi api, string received, EnrollRequest host)
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(host, EnrollJsonContext.Default.EnrollRequest);
        var response = api.Call(HttpMethod.Post, "/v1/enroll", received, body);
        if (response.Status == 409) throw new PermanentTransportException(api.Detail(response));
        if (!response.Ok) throw api.Failure(response, body.Length);
        // created=false 는 받은 토큰이 이미 이 서버용이라는 뜻이고, 응답에 토큰이 없다
        var token = ServerApi.Read(response, root => root.GetProperty("created").GetBoolean() ? root.GetProperty("token").GetString() ?? "" : received);
        try { return AgentToken.Parse(token, "서버 응답"); }
        catch (ConfigException ex) { throw new TransportException(ex.Message); }
    }
}
