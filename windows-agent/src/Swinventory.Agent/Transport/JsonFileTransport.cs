using System.Text;
using Swinventory.Agent.Models;

namespace Swinventory.Agent.Transport;

/// <summary>개발용: 서버 대신 디렉터리에 JSON 으로 쓴다.</summary>
public sealed class JsonFileTransport(string directory) : ITransport
{
    public SendOutcome Send(Snapshot snapshot)
    {
        var final = Path.Combine(directory, $"snapshot-{FileSpool.Stamp(snapshot.CollectedAt)}-{Guid.NewGuid().ToString("N")[..8]}.json");
        var tmp = final + ".tmp";
        try
        {
            Directory.CreateDirectory(directory);
            File.WriteAllText(tmp, SnapshotJson.Serialize(snapshot), new UTF8Encoding(false));
            File.Move(tmp, final);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { throw new TransportException($"json_dir 에 쓰지 못했습니다: {ex.Message}"); }
        return SendOutcome.Sent;
    }
}
