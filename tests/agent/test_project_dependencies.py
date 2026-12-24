"""프로젝트 폴더 훑기. 읽지 못한 곳이 있어도 나머지를 수집하고 건너뛴 수를 알린다."""
from __future__ import annotations

import json
import os
import shutil
import signal
import tempfile
from contextlib import contextmanager
from pathlib import Path

import pytest

from swinventory.agent.collectors import project_dependencies
from swinventory.agent.collectors.project_dependencies import ProjectDependencyCollector, default_project_scan_roots
from swinventory.agent.runtime.directory import FileTooLargeError, LocalDirectoryScanner
from tests.agent.test_lockfiles import VECTORS
from tests.fakes import FakeDirectoryScanner


def pinned(name: str, version: str = "1.0") -> str:
    return f"{name}=={version}\n"


def names(result) -> list[str]:
    assert result.ok, result.error
    return [p.name for p in result.value]


def collect(scanner, roots=("/srv",), **kwargs):
    return ProjectDependencyCollector(scanner, list(roots), **kwargs).collect()


def test_projects_in_subfolders_are_collected():
    result = collect(FakeDirectoryScanner({"/srv/a/requirements.txt": pinned("django"), "/srv/team/b/requirements.txt": pinned("flask")}))
    assert names(result) == ["django", "flask"] and result.warning is None
    assert result.name == "software.project_dependencies"


def test_unreadable_folders_are_skipped_and_counted():
    result = collect(FakeDirectoryScanner({"/srv/app/requirements.txt": pinned("django")}, unreadable=["/srv/alice", "/srv/bob"]))
    assert names(result) == ["django"] and result.warning == "읽지 못한 폴더 2개"


def test_deep_folders_are_skipped_and_counted(monkeypatch):
    monkeypatch.setattr(project_dependencies, "_MAX_DEPTH", 2)
    result = collect(FakeDirectoryScanner({
        "/srv/a/requirements.txt": pinned("one"), "/srv/a/b/requirements.txt": pinned("two"), "/srv/a/b/c/requirements.txt": pinned("three")},
        folders=["/srv/a/b/d"]))
    assert names(result) == ["one", "two"] and result.warning == "너무 깊은 폴더 2개"


def test_ordinary_java_tree_is_not_too_deep():
    deep = "/home/dev/work/group/shop/order/src/main/java/com/example/shop/order/api/v1"
    result = collect(FakeDirectoryScanner({"/home/dev/work/group/shop/gradle.lockfile": "org.slf4j:slf4j-api:2.0.13=runtimeClasspath\n"},
                                          folders=[deep]), ["/home"])
    assert names(result) == ["org.slf4j:slf4j-api"] and result.warning is None


def test_folder_limit_keeps_the_shallowest_projects(monkeypatch):
    monkeypatch.setattr(project_dependencies, "_MAX_DIRECTORIES", 3)
    result = collect(FakeDirectoryScanner({"/srv/a/requirements.txt": pinned("a"), "/srv/a/deep/requirements.txt": pinned("deep"),
                                           "/srv/b/requirements.txt": pinned("b")}))
    assert names(result) == ["a", "b"] and result.warning == "폴더 수 한도(3개)에서 멈춤"


def test_reaching_a_limit_exactly_is_complete(monkeypatch):
    monkeypatch.setattr(project_dependencies, "_MAX_DIRECTORIES", 3)
    monkeypatch.setattr(project_dependencies, "_MAX_LOCKFILES", 2)
    monkeypatch.setattr(project_dependencies, "_MAX_PACKAGES", 2)
    result = collect(FakeDirectoryScanner({"/srv/a/requirements.txt": pinned("a"), "/srv/b/requirements.txt": pinned("b")}))
    assert names(result) == ["a", "b"] and result.warning is None


@pytest.mark.parametrize("limit, expected", [(1, ["a1"]), (3, ["a1", "a2", "b"])])
def test_lockfile_limit_picks_the_same_files_every_time(monkeypatch, limit, expected):
    """폴더와 파일을 이름순으로 훑는다. 회차마다 다른 파일이 뽑히면 서버에 가짜 설치·제거 이벤트가 쌓인다."""
    monkeypatch.setattr(project_dependencies, "_MAX_LOCKFILES", limit)
    result = collect(FakeDirectoryScanner({
        "/srv/c/requirements.txt": pinned("c"), "/srv/b/requirements.txt": pinned("b"),
        "/srv/a/requirements-2.txt": pinned("a2"), "/srv/a/requirements-1.txt": pinned("a1")}))
    assert names(result) == expected and result.warning == f"잠금 파일 수 한도({limit}개)에서 멈춤"


def test_package_limit_truncates_instead_of_failing(monkeypatch):
    monkeypatch.setattr(project_dependencies, "_MAX_PACKAGES", 3)
    scanner = FakeDirectoryScanner({"/srv/a/requirements.txt": "".join(map(pinned, "edcba")), "/srv/b/requirements.txt": pinned("z")})
    result = collect(scanner)
    assert names(result) == ["a", "b", "c"] and result.warning == "의존성 수 한도(3개)에서 멈춤"
    assert "/srv/b/requirements.txt" not in scanner.read


@pytest.mark.parametrize("expires_after, expected", [(2, []), (3, ["a"]), (4, ["a"]), (5, ["a", "b"])])
def test_time_limit_returns_what_was_found_so_far(expires_after, expected):
    """시계를 읽는 순서: 시작 → /srv → /srv/a → a 의 파일 → /srv/b → b 의 파일."""
    ticks = iter(range(100))
    result = collect(FakeDirectoryScanner({"/srv/a/requirements.txt": pinned("a"), "/srv/b/requirements.txt": pinned("b")}),
                     clock=lambda: 1000.0 if next(ticks) <= expires_after else 1000.0 + 60)
    assert names(result) == expected
    assert result.warning == (None if expected == ["a", "b"] else "시간 한도(60초)에서 멈춤")


def test_unreadable_and_oversized_files_are_skipped_alone(monkeypatch):
    monkeypatch.setattr(project_dependencies, "_MAX_FILE_BYTES", 20)
    result = collect(FakeDirectoryScanner({
        "/srv/a/requirements.txt": pinned("django"), "/srv/b/requirements.txt": pinned("private"), "/srv/c/requirements.txt": pinned("big") * 20},
        unreadable=["/srv/b/requirements.txt"]))
    assert names(result) == ["django"] and result.warning == "읽지 못한 잠금 파일 1개, 너무 큰 잠금 파일 1개"


def test_reasons_are_joined_in_a_fixed_order():
    result = collect(FakeDirectoryScanner({"/srv/a/poetry.lock": "<html>", "/srv/b/requirements.txt": "flask\nrequests>=2\n" + pinned("django")},
                                          unreadable=["/srv/z"]), ["/srv", "/data"])
    assert result.warning == ("찾지 못한 경로 1개, 읽지 못한 폴더 1개, 해석하지 못한 잠금 파일 1개, "
                              "이름이나 버전을 확인하지 못한 항목 2개")


def test_an_unexpected_parser_error_skips_only_that_file(monkeypatch):
    original = project_dependencies.parse_lockfile

    def broken(file):
        if file.name == "Cargo.lock":
            raise AttributeError("결함")
        return original(file)
    monkeypatch.setattr(project_dependencies, "parse_lockfile", broken)
    result = collect(FakeDirectoryScanner({"/srv/a/Cargo.lock": "", "/srv/b/requirements.txt": pinned("django")}))
    assert names(result) == ["django"] and result.warning == "해석하지 못한 잠금 파일 1개"


def test_nothing_readable_is_a_failure_not_an_empty_result():
    """0건을 성공으로 알리면 서버는 의존성이 모두 제거된 것으로 본다."""
    for scanner, reason in ((FakeDirectoryScanner(unreadable=["/srv"]), "읽지 못한 폴더 1개"), (FakeDirectoryScanner(), "찾지 못한 경로 1개")):
        result = collect(scanner)
        assert not result.ok and reason in result.error and "SWINV_PROJECT_SCAN_ROOTS" in result.error


def test_default_roots_include_homes_and_missing_ones_are_not_reported():
    assert "/home" in default_project_scan_roots()
    result = ProjectDependencyCollector(FakeDirectoryScanner({"/home/dev/app/requirements.txt": pinned("django")})).collect()
    assert names(result) == ["django"] and result.warning is None
    assert ProjectDependencyCollector(FakeDirectoryScanner()).collect().value == []


def test_a_root_inside_another_root_is_scanned_once():
    scanner = FakeDirectoryScanner({"/srv/app/requirements.txt": pinned("django")})
    assert names(collect(scanner, ["/srv", "/srv/app", "/srv"])) == ["django"]
    assert sorted(scanner.listed) == ["/srv", "/srv/app"]


@pytest.mark.parametrize("folder", VECTORS["folders"]["skipped"])
def test_installed_packages_and_tool_folders_are_not_projects(folder):
    scanner = FakeDirectoryScanner({f"/srv/{folder}/requirements.txt": pinned("django")})
    result = collect(scanner)
    assert names(result) == [] and result.warning is None and scanner.listed == ["/srv"]
    assert names(collect(scanner, [f"/srv/{folder}"])) == ["django"]  # 직접 지정한 경로는 이름을 가리지 않는다


@pytest.mark.parametrize("folder", VECTORS["folders"]["scanned"])
def test_ordinary_folder_names_are_scanned(folder):
    assert names(collect(FakeDirectoryScanner({f"/srv/{folder}/requirements.txt": pinned("django")}))) == ["django"]


def test_manifest_is_read_only_next_to_a_lockfile_and_never_required():
    lock = json.dumps({"lockfileVersion": 3, "packages": {"node_modules/ms": {"version": "2.1.3"}}})
    scanner = FakeDirectoryScanner({"/srv/a/package.json": "{}", "/srv/b/package.json": "{}", "/srv/b/package-lock.json": lock},
                                   unreadable=["/srv/b/package.json"])
    result = collect(scanner)
    assert names(result) == ["ms"] and result.warning is None
    assert "/srv/a/package.json" not in scanner.read


def test_paths_stay_in_the_local_log(caplog):
    caplog.set_level("DEBUG", logger="swinventory.agent")
    result = collect(FakeDirectoryScanner({"/srv/app/requirements.txt": pinned("django")}, unreadable=["/srv/secret-project"]))
    assert "secret" not in result.warning and "/srv/secret-project" in caplog.text


# --- 실제 파일 시스템 ---

@contextmanager
def unprivileged():
    """root 는 권한 검사를 건너뛴다. 실제 에이전트처럼 일반 사용자 권한으로 확인한다."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        yield
        return
    os.seteuid(65534)
    try:
        yield
    finally:
        os.seteuid(0)


@pytest.fixture
def tree():
    """tmp_path 는 만든 사용자만 들어갈 수 있어 다른 사용자로 읽는 시험에 쓰지 못한다."""
    root = Path(tempfile.mkdtemp(prefix="swinv-scan-"))
    root.chmod(0o755)
    yield root
    for path in [root, *root.rglob("*")]:
        if path.is_dir() and not path.is_symlink():
            path.chmod(0o755)
    shutil.rmtree(root)


def write(path: Path, body: str | bytes = pinned("django")) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body.encode() if isinstance(body, str) else body)
    return path


@pytest.mark.skipif(os.name == "nt", reason="POSIX 권한")
def test_real_folders_with_another_users_permissions(tree):
    write(tree / "app/requirements.txt")
    write(tree / "alice/app/requirements.txt", pinned("hidden"))
    write(tree / "shared/requirements.txt", pinned("secret")).chmod(0o000)
    write(tree / "shared/requirements-dev.txt", pinned("pytest"))
    (tree / "alice").chmod(0o700 if os.geteuid() == 0 else 0o000)
    with unprivileged():
        result = ProjectDependencyCollector(LocalDirectoryScanner(), [str(tree)]).collect()
        blocked = ProjectDependencyCollector(LocalDirectoryScanner(), [str(tree / "alice")]).collect()
    assert names(result) == ["django", "pytest"]
    assert result.warning == "읽지 못한 폴더 1개, 읽지 못한 잠금 파일 1개"
    assert not blocked.ok


@pytest.mark.skipif(os.name == "nt", reason="POSIX 링크·FIFO")
def test_links_loops_and_special_files_are_not_followed(tree):
    write(tree / "app/requirements.txt")
    outside = write(tree.parent / f"{tree.name}-outside" / "requirements.txt", pinned("outside"))
    try:
        (tree / "app/loop").symlink_to(tree)
        (tree / "linked").symlink_to(outside.parent)
        (tree / "app/requirements-link.txt").symlink_to(outside)
        os.mkfifo(tree / "app/requirements-fifo.txt")
        result = ProjectDependencyCollector(LocalDirectoryScanner(), [str(tree)]).collect()
        assert names(result) == ["django"] and result.warning is None
        (tree / "root-link").symlink_to(tree / "app")  # 관리자가 지정한 경로 자체는 링크여도 된다
        assert names(ProjectDependencyCollector(LocalDirectoryScanner(), [str(tree / "root-link")]).collect()) == ["django"]
        assert LocalDirectoryScanner().resolve(str(tree / "root-link")) == LocalDirectoryScanner().resolve(str(tree / "app"))
    finally:
        shutil.rmtree(outside.parent)


@pytest.fixture
def alarm():
    """FIFO 를 여는 결함이 있으면 테스트가 영원히 멈추므로 끊는다."""
    def expire(*_):
        raise AssertionError("파일을 여는 데서 멈췄다")
    previous = signal.signal(signal.SIGALRM, expire)
    signal.alarm(10)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, previous)


@pytest.mark.skipif(os.name == "nt", reason="POSIX 링크·FIFO")
def test_files_swapped_after_listing_are_refused_without_blocking(tree, alarm):
    scanner = LocalDirectoryScanner()
    secret = write(tree / "secret", "token")
    (tree / "link").symlink_to(secret)
    os.mkfifo(tree / "fifo")
    for path in (tree / "link", tree / "fifo", tree, tree / "gone"):
        with pytest.raises(OSError):
            scanner.read_bytes(str(path), 100)
    assert scanner.read_bytes(str(secret), 5) == b"token"
    with pytest.raises(FileTooLargeError):
        scanner.read_bytes(str(secret), 4)


def test_a_folder_removed_while_scanning_is_skipped(tree):
    write(tree / "a/requirements.txt")
    (tree / "b").mkdir()

    class Racing(LocalDirectoryScanner):
        def entries(self, directory):
            yield from super().entries(directory)
            if directory == str(tree):
                (tree / "b").rmdir()
    result = ProjectDependencyCollector(Racing(), [str(tree)]).collect()
    assert names(result) == ["django"] and result.warning == "읽지 못한 폴더 1개"


@pytest.mark.skipif(os.name == "nt", reason="바이트 파일 이름")
def test_undecodable_folder_names_are_scanned(tree):
    folder = os.fsencode(tree) + b"/\xbc\xad\xb9\xf6"  # CP949 로 적힌 이름
    os.mkdir(folder)
    with open(folder + b"/requirements.txt", "w", encoding="utf-8") as file:
        file.write(pinned("django"))
    assert names(ProjectDependencyCollector(LocalDirectoryScanner(), [str(tree)]).collect()) == ["django"]
