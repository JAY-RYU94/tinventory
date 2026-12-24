using System.Security;

namespace Swinventory.Agent.Runtime;

public static class AccessFailure
{
    /// <summary>권한이 없거나 그사이 없어져 레지스트리 키·폴더·파일 하나를 읽지 못했다. 그것만 건너뛰면 된다.</summary>
    public static bool Is(Exception ex) => ex is IOException or UnauthorizedAccessException or SecurityException;
}
