using System.Globalization;
using System.Text;
using System.Text.Json;
using Swinventory.Agent.Models;

namespace Swinventory.Agent.Transport;

/// <summary>스풀을 읽거나 쓰지 못한다(디스크 가득 참·권한·손상된 폴더).</summary>
public sealed class SpoolException(string message) : Exception(message);

/// <param name="Path">보관 파일</param>
/// <param name="Failures">서로 다른 실행에서 서버 오류(5xx)를 받은 횟수</param>
public sealed record SpoolItem(string Path, int Failures);

/// <summary>전송 실패분 보관소(디렉터리 + JSON 파일). 이름은 `수집시각-임의값[.실패횟수].json` 이라 이름순이 곧 오래된 순이다.
/// 영구 거절·손상 항목은 rejected 폴더로 격리해 큐를 막지 않는다. 임시 파일에 쓴 뒤 이름을 바꿔 반쪽 파일을 남기지 않는다.</summary>
public sealed class FileSpool
{
    private const long MaxDefaultBytes = 128 * 1024 * 1024;
    private readonly string _dir;
    private readonly string _rejected;
    private readonly int _max;
    private readonly long _maxBytes;

    public FileSpool(string dir, int maxItems, long maxBytes = MaxDefaultBytes)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxItems, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxBytes, 1);
        _dir = dir;
        _rejected = Path.Combine(dir, "rejected");
        _max = maxItems;
        _maxBytes = maxBytes;
    }

    public int Count => Guard("읽지", () => Files(_dir).Count());
    public int RejectedCount => Guard("읽지", () => Files(_rejected).Count());

    /// <summary>보관 중인 항목(오래된 순). 보관 기한이 지난 격리 항목은 이때 지운다.</summary>
    public IReadOnlyList<SpoolItem> Pending() => Guard("읽지", () =>
    {
        if (File.Exists(_dir)) throw new IOException($"폴더가 있어야 할 자리에 파일이 있습니다: {_dir}");   // 빈 스풀로 보면 서버가 멈춘 뒤에야 드러난다
        Trim(_rejected);
        return Files(_dir).Order(StringComparer.Ordinal).Select(Parse).ToList();
    });

    /// <summary>항목의 스냅샷. 손상된 파일은 격리하고 null 을 돌려준다.</summary>
    public Snapshot? Read(SpoolItem item)
    {
        var text = Guard("읽지", () => File.ReadAllText(item.Path, Encoding.UTF8));
        try { return SnapshotJson.Deserialize(text); }
        catch (Exception ex) when (ex is JsonException or NotSupportedException or ArgumentException)
        {
            Reject(item, "corrupt payload");
            return null;
        }
    }

    /// <summary>보관하고, 상한을 넘어 지운 오래된 스냅샷 수를 돌려준다.</summary>
    public int Put(Snapshot snapshot, int failures = 0) => Guard("쓰지", () =>
    {
        var payload = Encoding.UTF8.GetBytes(SnapshotJson.Serialize(snapshot));
        if (payload.Length > _maxBytes) throw new SpoolException("스냅샷이 스풀 용량 상한을 넘었습니다");
        Create(_dir);
        var final = Name($"{Stamp(snapshot.CollectedAt)}-{Guid.NewGuid():N}", failures);
        var tmp = final + ".tmp";
        try
        {
            File.WriteAllBytes(tmp, payload);
            File.Move(tmp, final);
        }
        finally { File.Delete(tmp); }
        return Trim(_dir);
    });

    public void Delete(SpoolItem item) => Guard("쓰지", () => File.Delete(item.Path));

    /// <summary>이번 실행에서 서버 오류를 받았음을 파일 이름에 남긴다(다음 실행이 이어서 센다).</summary>
    public SpoolItem RecordFailure(SpoolItem item)
    {
        var failures = item.Failures + 1;
        var renamed = Name(Path.GetFileName(item.Path).Split('.')[0], failures);
        Guard("쓰지", () => File.Move(item.Path, renamed));
        return new SpoolItem(renamed, failures);
    }

    public void Reject(SpoolItem item, string reason) => Guard("쓰지", () =>
    {
        Create(_rejected);
        var target = Path.Combine(_rejected, Path.GetFileName(item.Path));
        File.Move(item.Path, target, overwrite: true);
        File.SetLastWriteTimeUtc(target, DateTime.UtcNow);   // 보관 기한은 격리한 때부터 센다
        File.WriteAllText(Reason(target), reason);
        Trim(_rejected);
    });

    internal static string Stamp(string collectedAt) =>
        DateTimeOffset.TryParse(collectedAt, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var t)
            ? t.UtcDateTime.ToString("yyyyMMdd'T'HHmmssfffffff'Z'", CultureInfo.InvariantCulture)
            : "00000000T0000000000000Z";

    private string Name(string id, int failures) => Path.Combine(_dir, failures == 0 ? $"{id}.json" : $"{id}.{failures.ToString(CultureInfo.InvariantCulture)}.json");

    private static SpoolItem Parse(string path) =>
        new(path, Path.GetFileName(path).Split('.') is [_, var failures, _] && int.TryParse(failures, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : 0);

    private static string Reason(string rejected) => rejected + ".reason.txt";

    private static IEnumerable<string> Files(string dir) => Directory.Exists(dir) ? Directory.GetFiles(dir, "*.json") : Array.Empty<string>();

    // Unix 에서는 소유자만(0700). Windows 는 설치 스크립트가 ACL 로 제한한다.
    private static void Create(string dir)
    {
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(dir);
        else Directory.CreateDirectory(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    /// <summary>개수·용량 상한을 넘은 오래된 항목을 지운다. 격리 항목은 14일이 지나도 지운다.</summary>
    private int Trim(string dir)
    {
        var rejected = dir == _rejected;
        var files = Files(dir).Select(path => new FileInfo(path)).Where(file => file.Exists);   // 동시에 도는 다른 실행이 보내고 지운 것은 뺀다
        files = rejected ? files.OrderByDescending(f => f.LastWriteTimeUtc) : files.OrderByDescending(f => f.Name, StringComparer.Ordinal);
        var expiresBefore = rejected ? DateTime.UtcNow.AddDays(-14) : DateTime.MinValue;
        var (kept, bytes, removed) = (0, 0L, 0);
        foreach (var file in files)
        {
            bytes += file.Length;
            if (++kept <= _max && bytes <= _maxBytes && file.LastWriteTimeUtc >= expiresBefore) continue;
            try
            {
                file.Delete();
                File.Delete(Reason(file.FullName));
                removed++;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // 지우지 못한 파일 하나 때문에 보관과 전송이 멈추지 않게 한다. 다음 실행이 다시 지운다
            }
        }
        return removed;
    }

    private static T Guard<T>(string failed, Func<T> work)
    {
        try { return work(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            throw new SpoolException($"스풀을 {failed} 못했습니다: {ex.Message}");
        }
    }

    private static void Guard(string failed, Action work) => Guard(failed, () => { work(); return true; });
}
