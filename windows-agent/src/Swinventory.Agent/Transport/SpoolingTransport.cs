using Swinventory.Agent.Models;
using Swinventory.Agent.Runtime;

namespace Swinventory.Agent.Transport;

/// <summary>실패하면 스풀에 보관하고 다음 실행에서 오래된 순으로 다시 보낸다. 스풀이 남아 있으면 현재 스냅샷은 항상 맨 뒤다.
/// 맨 앞 항목이 서버 오류(5xx)를 받으면 멈춘다. 서로 다른 실행에서 세 번째부터는 그 뒤의 것을 (받은 횟수 - 2)개까지 보내 본다.
/// 뒤의 것이 성공하면 서버는 정상이고 앞의 것들의 내용이 원인이므로 격리한다. 모두 실패하면 서버 문제로 보고 아무것도 버리지 않는다.</summary>
public sealed class SpoolingTransport(ITransport inner, FileSpool spool, AgentLog log, Func<TimeSpan>? uptime = null) : ITransport
{
    private static readonly TimeSpan ResendBudget = TimeSpan.FromMinutes(2);
    private readonly Func<TimeSpan> _uptime = uptime ?? (() => TimeSpan.FromMilliseconds(Environment.TickCount64));   // 도는 동안 시계를 맞춰도 바뀌지 않는다

    private sealed record Suspect(SpoolItem Item, ServerErrorException Cause);

    /// <summary>스풀을 모두 비운다. 남으면 멈춘 이유를 예외로 알린다.</summary>
    public void Flush()
    {
        var suspects = new List<Suspect>();
        Drain(suspects, null, TimeSpan.MaxValue);
        if (suspects.Count > 0) throw suspects[^1].Cause;
        if (spool.Count > 0) throw new TransportException("보내지 못한 스냅샷이 스풀에 남아 있습니다");
    }

    public SendOutcome Send(Snapshot snapshot)
    {
        var suspects = new List<Suspect>();
        try { Drain(suspects, snapshot.HostId, ResendBudget); }
        catch (SpoolException ex) { log.Error($"{ex.Message}. 현재 스냅샷은 바로 보냅니다"); }
        catch (TransportException ex) { return Keep(snapshot, ex, attempted: false); }

        try { inner.Send(snapshot); }
        catch (PermanentTransportException) { throw; }
        catch (TransportException ex) { return Keep(snapshot, ex, attempted: true); }

        try { Quarantine(suspects); }
        catch (SpoolException ex) { log.Error(ex.Message); }
        return SendOutcome.Sent;
    }

    private SendOutcome Keep(Snapshot snapshot, TransportException cause, bool attempted)
    {
        int dropped;
        try { dropped = spool.Put(snapshot, failures: attempted && cause is ServerErrorException ? 1 : 0); }
        catch (SpoolException ex) when (!attempted)
        {
            log.Error($"{ex.Message}. 현재 스냅샷은 순서를 건너뛰고 바로 보냅니다");
            return inner.Send(snapshot);
        }
        catch (SpoolException ex)
        {
            log.Error(ex.Message);
            throw cause;
        }
        log.Warning($"전송하지 못해 스풀에 보관했습니다(대기 {spool.Count}건): {cause.Message}");
        if (dropped > 0) log.Warning($"스풀 상한을 넘어 가장 오래된 스냅샷 {dropped}건을 지웠습니다");
        return cause is TokenRejectedException ? throw cause : SendOutcome.Spooled;
    }

    /// <summary>보관 항목을 오래된 순으로 보낸다. 멈춰야 하면 그 이유를 던지고, 끝까지 갔으면 이번에 5xx 를 받은 항목이 suspects 에 남는다.</summary>
    private void Drain(List<Suspect> suspects, string? currentHost, TimeSpan budget)
    {
        var started = _uptime();
        var sent = 0;
        foreach (var item in spool.Pending().Where(item => File.Exists(item.Path)))   // 동시에 도는 다른 실행이 그사이 보낸 것은 건너뛴다
        {
            // 예약 작업의 실행 시간 제한에 걸리면 현재 스냅샷을 보내지도 보관하지도 못한다
            if (_uptime() - started > budget) throw new TransportException("보관된 스냅샷을 다시 보내는 데 오래 걸려 나머지는 다음 실행에서 보냅니다");
            if (Read(item) is not { } snapshot) continue;
            try { inner.Send(snapshot); }
            catch (TransportException ex) when (ex is PermanentTransportException || Outdated(snapshot, currentHost, ex))
            {
                log.Error($"보관된 스냅샷({snapshot.CollectedAt})을 서버가 거절해 격리합니다: {ex.Message}");
                spool.Reject(item, ex.Message);
                continue;
            }
            catch (ServerErrorException ex)
            {
                suspects.Add(new Suspect(spool.RecordFailure(item), ex));
                if (suspects.Count > suspects[0].Item.Failures - 2) throw;
                continue;
            }
            spool.Delete(item);
            Quarantine(suspects);
            sent++;
        }
        if (sent > 0) log.Info($"보관된 스냅샷 {sent}건을 보냈습니다");
    }

    // 복제한 서버의 ID 를 새로 만들어 등록하면 토큰이 새 ID 에 고정되어, 옛 ID 로 보관된 것은 언제 보내도 403 이다
    private static bool Outdated(Snapshot stored, string? currentHost, TransportException refusal) =>
        currentHost is not null && stored.HostId != currentHost && refusal is TokenRejectedException { Status: 403 };

    private Snapshot? Read(SpoolItem item)
    {
        try
        {
            if (spool.Read(item) is { } snapshot) return snapshot;
            log.Error($"손상된 보관 파일을 격리했습니다: {Path.GetFileName(item.Path)}");
        }
        catch (SpoolException ex) { log.Error(ex.Message); }   // 파일 하나를 읽지 못해도 나머지는 보낸다
        return null;
    }

    private void Quarantine(List<Suspect> suspects)
    {
        foreach (var (item, cause) in suspects)
        {
            log.Error($"서버가 이 스냅샷만 처리하지 못해 격리합니다({Path.GetFileName(item.Path)}): {cause.Message}");
            spool.Reject(item, cause.Message);
        }
        suspects.Clear();
    }
}
