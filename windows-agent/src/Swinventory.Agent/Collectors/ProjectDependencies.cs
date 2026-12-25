using System.Diagnostics;
using Swinventory.Agent.Models;
using Swinventory.Agent.Runtime;

namespace Swinventory.Agent.Collectors;

internal sealed record ScanLimits
{
    public int Depth { get; init; } = 20;
    public int Directories { get; init; } = 50_000;
    public int Listing { get; init; } = 1_000_000;   // 폴더 하나에서 볼 항목 수
    public int Lockfiles { get; init; } = 2_000;
    public int FileBytes { get; init; } = 8 * 1024 * 1024;
    public int Packages { get; init; } = 50_000;
    public TimeSpan Time { get; init; } = TimeSpan.FromSeconds(60);
    // 구역 하나가 이만큼 쓰면 나머지가 끝난 뒤에 이어서 훑는다. 시간으로 미루면 순서가 회차마다 달라지므로 보통은 개수에 먼저 걸리게 둔다
    public int AreaDirectories { get; init; } = 5_000;
    public int AreaLockfiles { get; init; } = 200;
    public TimeSpan AreaTime { get; init; } = TimeSpan.FromSeconds(10);
}

/// <summary>프로젝트 폴더를 훑어 잠금 파일에 고정된 외부 라이브러리를 수집한다. 파일 내용과 경로는 보내지 않는다.
/// 읽지 못한 폴더나 깨진 파일은 건너뛰고 그 수를 부분 수집 사유로 알린다.</summary>
/// <param name="roots">관리자가 정한 경로. null 이면 defaultRoots 를 훑는다.</param>
/// <param name="trace">건너뛴 경로를 남길 곳. 경로는 서버로 보내지 않는다.</param>
internal sealed class ProjectDependencySoftware(IDirectoryScanner scanner, IReadOnlyList<string>? roots, IReadOnlyList<string> defaultRoots,
    Action<string>? trace = null, Func<TimeSpan>? clock = null, ScanLimits? limits = null) : SoftwareCollector<Parsed<List<(Dependency Package, string Scope)>>>
{
    public const string CollectorName = "software.project_dependencies";
    protected override string Source => "project_dependencies";

    public static IReadOnlyList<string> DefaultRoots()
    {
        var user = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return new[] { user, @"C:\src", @"C:\workspace", @"C:\workspaces", @"C:\inetpub\wwwroot" }.Where(path => path.Length > 0).ToArray();
    }

    protected override Parsed<List<(Dependency Package, string Scope)>> Run()
    {
        var watch = Stopwatch.StartNew();
        var scan = new ProjectScan(scanner, clock ?? (() => watch.Elapsed), limits ?? new ScanLimits(), trace);
        try { return scan.Run(roots ?? defaultRoots, configured: roots is not null); }
        catch (OutOfMemoryException)
        {
            throw new InvalidOperationException("메모리가 모자라 프로젝트 폴더를 끝까지 훑지 못했습니다. 서버의 여유 메모리를 확인하거나 " +
                                                "SWINV_PROJECT_SCAN_ROOTS 로 훑을 경로를 줄이세요.");
        }
    }

    protected override Parsed<List<PackageRecord>> Parse(Parsed<List<(Dependency Package, string Scope)>> found) =>
        new(found.Value.Select(item => new PackageRecord(item.Package.Source, item.Package.Name, item.Package.Version, "", "library", item.Scope)).ToList(),
            found.Warning, found.Truncated);
}

/// <summary>잠금 파일을 찾는 대로 해석해 의존성만 모은다. 원문을 모아 두면 잠금 파일 전부가 메모리에 올라간다.
/// 훑는 경로에는 다른 사용자가 무엇이든 놓을 수 있다. 한 사람이 시간·메모리·한도를 다 써서 남의 프로젝트를 밀어내지 못하게 한다.</summary>
internal sealed class ProjectScan(IDirectoryScanner scanner, Func<TimeSpan> clock, ScanLimits limits, Action<string>? trace)
{
    private const string MissingRoot = "찾지 못한 경로", UnreadableDirectory = "읽지 못한 폴더", TooDeep = "너무 깊은 폴더", TooManyEntries = "항목이 너무 많은 폴더",
        UnreadableFile = "읽지 못한 잠금 파일", TooLarge = "너무 큰 잠금 파일", Unparsable = "해석하지 못한 잠금 파일", Unverified = "이름이나 버전을 확인하지 못한 항목";

    // 설치된 패키지·빌드 산출물·OS 폴더. 그 안의 잠금 파일은 이 서버의 프로젝트가 쓰는 의존성이 아니다.
    // 마지막 줄은 드라이브마다 있고 관리자만 읽어, 빼지 않으면 드라이브 전체를 훑는 서버가 늘 부분 수집이 된다.
    private static readonly HashSet<string> SkippedFolders = new(StringComparer.OrdinalIgnoreCase)
    {
        "node_modules", "vendor", "site-packages", "dist-packages", "venv", "env", "__pycache__",
        "dist", "build", "target", "bin", "obj", "lost+found", "containerd",
        "AppData", "Windows", "Program Files", "Program Files (x86)",
        "$Recycle.Bin", "System Volume Information",
    };

    private static readonly Comparer<DirectoryEntry> FilesFirst = Comparer<DirectoryEntry>.Create((a, b) =>
        a.IsDirectory == b.IsDirectory ? string.CompareOrdinal(a.Name, b.Name) : a.IsDirectory.CompareTo(b.IsDirectory));

    /// <summary>경로 바로 아래의 폴더 하나(대개 한 사용자나 한 서비스). 한도를 고르게 나눠 쓰는 단위다.</summary>
    private sealed class Area(string root, DirectoryEntry start, int depth)
    {
        public string Root => root;
        public string Path => start.Path;
        public Queue<(DirectoryEntry Entry, int Depth)> Pending { get; } = new([(start, depth)]);   // 열어 볼 폴더와 읽을 잠금 파일. 얕은 것부터
        public HashSet<Dependency> Found { get; } = new();
        public int Directories { get; set; }
        public int Lockfiles { get; set; }
        public TimeSpan Time { get; set; }
    }

    private readonly List<Area> _areas = new();
    private readonly Dictionary<Dependency, string> _scopes = new();
    private readonly Skipped _skipped = new(MissingRoot, UnreadableDirectory, TooDeep, TooManyEntries, UnreadableFile, TooLarge, Unparsable, Unverified);
    private bool _readable;
    private bool _truncated;
    private readonly HashSet<Area> _postponed = new();   // 시간 때문에 남보다 뒤로 미룬 구역

    public Parsed<List<(Dependency Package, string Scope)>> Run(IReadOnlyList<string> roots, bool configured)
    {
        Walk(Resolved(roots, configured));
        if (!_readable && _skipped.Summary() is { } reason)
            throw new InvalidOperationException($"프로젝트 폴더를 하나도 읽지 못했습니다({reason}). 에이전트 계정의 읽기 권한이나 SWINV_PROJECT_SCAN_ROOTS 의 경로를 확인하세요.");
        var tooMany = _scopes.Count > limits.Packages;
        if (tooMany) _skipped.Stop($"의존성 수 한도({limits.Packages}개)");
        return new((tooMany ? FairShare() : _scopes.Keys).Order().Select(package => (package, _scopes[package])).ToList(), _skipped.Summary(), _truncated);
    }

    private void Skip(string reason, string where, int count = 1)
    {
        _skipped.Add(reason, count);
        trace?.Invoke($"프로젝트 스캔: {reason}({count}) '{where}'");
    }

    private HashSet<string> Resolved(IReadOnlyList<string> roots, bool configured)
    {
        var resolved = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var root in roots)
            try
            {
                if (scanner.Resolve(root) is { } path) resolved.Add(path);
                else if (configured) Skip(MissingRoot, root);   // 기본 경로는 없는 서버가 많다
            }
            catch (Exception ex) when (AccessFailure.Is(ex)) { Skip(UnreadableDirectory, root); }
        return resolved;
    }

    /// <summary>경로끼리, 한 경로 안에서는 구역끼리 번갈아 폴더 하나를 열거나 파일 하나를 읽는다.
    /// 이름순이라 개수 한도에 걸리면 회차마다 같은 것이 빠진다. 시간 때문에 멈추거나 순서를 바꾸면 달라지므로 그때만 이전 회차와 비교할 수
    /// 없다고 알린다. 다른 한도까지 그렇게 알리면 한 사용자가 자기 폴더를 채워 모두의 변경 이력을 끌 수 있다.</summary>
    private void Walk(HashSet<string> roots)
    {
        var now = clock();
        var deadline = now + limits.Time;
        int opened = 0, read = 0;
        var turns = new Queue<Queue<Area>>(roots.Select(root => new Queue<Area>([NewArea(root, new DirectoryEntry(root, root, true), 0)])));
        var late = new List<Area>();
        while (turns.Count > 0 || late.Count > 0)
        {
            if (turns.Count == 0)   // 미룬 차례는 시간에 따라 다를 수 있다. 이름순으로 다시 세운다
            {
                foreach (var waiting in late.OrderBy(area => area.Path, StringComparer.Ordinal)) turns.Enqueue(new Queue<Area>([waiting]));
                late.Clear();
            }
            if (now >= deadline)
            {
                _truncated = true;
                _skipped.Stop($"시간 한도({limits.Time.TotalSeconds}초)");
                return;
            }
            var areas = turns.Dequeue();
            var area = areas.Dequeue();
            var (entry, depth) = area.Pending.Dequeue();
            if (!entry.IsDirectory)
            {
                if (read++ == limits.Lockfiles)
                {
                    Cut($"잠금 파일 수 한도({limits.Lockfiles}개)");
                    return;
                }
                area.Lockfiles++;
                Read(area, entry);
            }
            else if (++opened <= limits.Directories)
            {
                area.Directories++;
                foreach (var child in Open(area, entry.Path, depth, roots)) areas.Enqueue(child);
            }
            else if (opened == limits.Directories + 1) Cut($"폴더 수 한도({limits.Directories}개)");   // 이미 찾은 잠금 파일은 마저 읽으므로 이 뒤의 순서는 결과를 바꾸지 않는다
            var started = now;
            now = clock();
            area.Time += now - started;
            if (area.Pending.Count > 0 && area.Found.Count <= limits.Packages)   // 이 구역만으로 한도를 넘었으면 더 볼 것이 없다
            {
                if (area.Directories > limits.AreaDirectories || area.Lockfiles > limits.AreaLockfiles) late.Add(area);
                else if (area.Time > limits.AreaTime)
                {
                    if (areas.Count + turns.Count + late.Count > 0) _postponed.Add(area);
                    late.Add(area);
                }
                else areas.Enqueue(area);
            }
            else _postponed.Remove(area);
            if (areas.Count > 0) turns.Enqueue(areas);
        }
    }

    /// <summary>개수 한도에 걸렸다. 시간 때문에 미룬 구역이 남아 있으면 빠지는 것이 회차마다 다르므로 그 까닭도 적는다.</summary>
    private void Cut(string limit)
    {
        if (_postponed.Count > 0)
        {
            _truncated = true;
            _skipped.Stop($"폴더 하나의 시간 한도({limits.AreaTime.TotalSeconds}초)");
        }
        _skipped.Stop(limit);
    }

    private Area NewArea(string root, DirectoryEntry start, int depth)
    {
        var area = new Area(root, start, depth);
        _areas.Add(area);
        return area;
    }

    /// <summary>폴더 안의 것을 구역의 차례에 올린다. 경로 바로 아래의 폴더는 새 구역으로 돌려준다.</summary>
    private IEnumerable<Area> Open(Area area, string directory, int depth, HashSet<string> roots)
    {
        var entries = List(directory, room: limits.Directories + limits.Lockfiles - area.Pending.Count);   // 그 뒤의 것은 한도에 걸려 차례가 오지 않는다
        foreach (var file in entries.Where(entry => !entry.IsDirectory)) area.Pending.Enqueue((file, depth));
        // 훑을 경로가 다른 경로 안에 있어도 두 번 훑지 않는다
        var folders = entries.Where(entry => entry.IsDirectory && !roots.Contains(entry.Path)).ToArray();
        if (depth == 0) return folders.Select(folder => NewArea(area.Root, folder, 1)).ToArray();
        if (depth < limits.Depth)
            foreach (var folder in folders) area.Pending.Enqueue((folder, depth + 1));
        else if (folders.Length > 0) Skip(TooDeep, directory, folders.Length);
        return [];
    }

    /// <summary>훑을 하위 폴더와 잠금 파일을 앞에서부터 room 개. 읽다가 실패하면 그때까지 읽은 것을 쓴다.</summary>
    private SortedSet<DirectoryEntry> List(string directory, int room)
    {
        var entries = new SortedSet<DirectoryEntry>(FilesFirst);
        try
        {
            var count = 0;
            foreach (var entry in scanner.Entries(directory))
            {
                if (count++ == limits.Listing)
                {
                    Skip(TooManyEntries, directory);
                    break;
                }
                // 점으로 시작하는 폴더는 도구의 설정·캐시다(.git, .venv, .cargo, .vscode-server …)
                if (entry.IsDirectory ? entry.Name.StartsWith('.') || SkippedFolders.Contains(entry.Name) : !Lockfiles.IsLockfile(entry.Name)) continue;
                entries.Add(entry);
                if (entries.Count > room) entries.Remove(entries.Max!);
            }
            _readable = true;
        }
        catch (Exception ex) when (AccessFailure.Is(ex)) { Skip(UnreadableDirectory, directory); }
        return entries;
    }

    private void Read(Area area, DirectoryEntry file)
    {
        try
        {
            if (scanner.ReadBytes(file.Path, limits.FileBytes) is not { } content) return;
            var (packages, rejected) = Lockfiles.Parse(new Lockfile(file.Name, Lockfiles.Decode(content), Manifest(file)));
            if (rejected > 0) Skip(Unverified, file.Path, rejected);
            foreach (var (package, scope) in packages) Add(area, package, scope);
        }
        catch (FileTooLargeException) { Skip(TooLarge, file.Path); }
        catch (Exception ex) when (AccessFailure.Is(ex)) { Skip(UnreadableFile, file.Path); }
        // 파일 하나가 나머지 프로젝트의 수집을 막지 않는다. 메모리 부족은 이 파일 탓이 아니라서, 넘기면 남은 파일도 모두 같은 이유로 건너뛴다
        catch (Exception ex) when (ex is not OutOfMemoryException) { Skip(Unparsable, file.Path); }
    }

    private string Manifest(DirectoryEntry file)
    {
        if (!Lockfiles.HasManifest(file.Name)) return "";
        try { return Lockfiles.Decode(scanner.ReadBytes(file.Path[..^file.Name.Length] + "package.json", limits.FileBytes)); }
        catch (Exception ex) when (AccessFailure.Is(ex)) { return ""; }   // 의존성의 범위만 덜 정확해진다
    }

    private void Add(Area area, Dependency package, string scope)
    {
        area.Found.Add(package);
        // 여러 프로젝트가 같은 버전을 쓰면 실행 범위가 이긴다
        if (!_scopes.TryAdd(package, scope) && Priority(scope) > Priority(_scopes[package])) _scopes[package] = scope;
    }

    private static int Priority(string scope) => scope switch { Lockfiles.Runtime => 2, Lockfiles.Development => 1, _ => 0 };

    /// <summary>의존성 수 한도만큼 고른다. 훑을 때처럼 경로끼리, 한 경로 안에서는 구역끼리 번갈아 이름순으로 하나씩 담는다.</summary>
    private IEnumerable<Dependency> FairShare() =>
        InTurns(_areas.GroupBy(area => area.Root).Select(root => InTurns(root.Select(area => area.Found.Order())))).Distinct().Take(limits.Packages);

    /// <summary>묶음마다 첫째 것을 먼저, 그다음 둘째 것을 늘어놓는다.</summary>
    private static IEnumerable<Dependency> InTurns(IEnumerable<IEnumerable<Dependency>> groups) =>
        groups.SelectMany(group => group.Select((package, rank) => (rank, package))).OrderBy(turn => turn.rank).ThenBy(turn => turn.package).Select(turn => turn.package);
}
