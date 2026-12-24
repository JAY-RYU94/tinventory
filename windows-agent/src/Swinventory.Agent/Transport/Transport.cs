using Swinventory.Agent.Models;

namespace Swinventory.Agent.Transport;

/// <summary>재시도하면 성공할 수 있는 실패(네트워크·주소 오류·요청 제한 등).</summary>
public class TransportException(string message) : Exception(message);

/// <summary>서버 쪽 오류(5xx). 서버가 고장 났을 수도, 보낸 데이터가 원인일 수도 있다.</summary>
public sealed class ServerErrorException(string message) : TransportException(message);

/// <summary>서버가 토큰을 받지 않는다(401·403). 보관하면 나중에 보낼 수 있지만 사람이 등록을 다시 해야 한다.</summary>
public sealed class TokenRejectedException(string message, int status) : TransportException(message)
{
    public int Status { get; } = status;
}

/// <summary>같은 내용을 다시 보내도 소용없는 거절(스키마 위반·본문 초과). 스풀하지 않고 격리한다.</summary>
public sealed class PermanentTransportException(string message) : TransportException(message);

public enum SendOutcome { Sent, Spooled }

public interface ITransport
{
    /// <summary>보냈거나 보관했으면 돌아오고, 둘 다 아니면 TransportException. 토큰이 거부되면 보관한 뒤에도 TokenRejectedException 을 던진다.</summary>
    SendOutcome Send(Snapshot snapshot);
}
