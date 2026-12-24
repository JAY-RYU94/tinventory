using System.IO.Enumeration;
using System.Security;

namespace Swinventory.Agent.Runtime;

public static class AccessFailure
{
    /// <summary>권한이 없거나 그사이 없어져 레지스트리 키·폴더·파일 하나를 읽지 못했다. 그것만 건너뛰면 된다.</summary>
    public static bool Is(Exception ex) => ex is IOException or UnauthorizedAccessException or SecurityException;
}

public sealed record DirectoryEntry(string Name, string Path, bool IsDirectory);

/// <summary>읽기 한도보다 큰 파일.</summary>
public sealed class FileTooLargeException(string path) : IOException($"파일이 읽기 한도보다 크다: {path}");

/// <summary>폴더 훑기. 다른 사용자가 바꿀 수 있는 폴더를 다루므로 링크와 정션을 따라가지 않는다. 실패는 AccessFailure 가 알아보는 예외로 알린다.</summary>
public interface IDirectoryScanner
{
    /// <summary>링크를 푼 폴더 경로. 그런 폴더가 없으면 null.</summary>
    string? Resolve(string root);

    /// <summary>바로 아래의 폴더와 파일. 폴더를 가리키는 링크·정션은 내지 않는다.</summary>
    IEnumerable<DirectoryEntry> Entries(string directory);

    /// <summary>파일의 내용. 링크면 null, limit 바이트를 넘으면 FileTooLargeException.</summary>
    byte[]? ReadBytes(string path, int limit);
}

public sealed class LocalDirectoryScanner : IDirectoryScanner
{
    // 기본값은 숨김 폴더와 읽지 못한 폴더를 말없이 건너뛴다
    private static readonly EnumerationOptions Everything = new() { AttributesToSkip = 0, IgnoreInaccessible = false };

    public string? Resolve(string root)
    {
        try
        {
            var path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
            if (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
                path = Directory.ResolveLinkTarget(path, returnFinalTarget: true)?.FullName ?? path;
            return File.GetAttributes(path).HasFlag(FileAttributes.Directory) ? path : null;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or ArgumentException) { return null; }
    }

    public IEnumerable<DirectoryEntry> Entries(string directory) =>
        new FileSystemEnumerable<DirectoryEntry>(directory, (ref FileSystemEntry e) => new DirectoryEntry(e.FileName.ToString(), e.ToFullPath(), e.IsDirectory), Everything)
        {
            // OneDrive 폴더처럼 다른 곳을 가리키지 않는 재분석 지점은 보통 폴더로 본다
            ShouldIncludePredicate = (ref FileSystemEntry e) =>
                !e.IsDirectory || !e.Attributes.HasFlag(FileAttributes.ReparsePoint) || e.ToFileSystemInfo().LinkTarget is null,
        };

    public byte[]? ReadBytes(string path, int limit)
    {
        var file = new FileInfo(path);
        if (file.LinkTarget is not null) return null;
        // 클라우드에만 있는 파일은 여는 순간 내려받기가 시작된다
        if (file.Attributes.HasFlag(FileAttributes.Offline)) throw new IOException($"이 서버에 내용이 없는 파일이다: {path}");
        // 읽는 동안에도 npm 같은 도구가 이 파일을 고치거나 바꿔 놓을 수 있어야 한다
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, bufferSize: 0);
        if (stream.Length > limit) throw new FileTooLargeException(path);
        var data = new byte[stream.Length];
        Array.Resize(ref data, stream.ReadAtLeast(data, data.Length, throwOnEndOfStream: false));   // 그사이 줄었을 수 있다
        return data;
    }
}
