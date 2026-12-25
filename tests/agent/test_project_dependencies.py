"""프로젝트 폴더 훑기. 읽지 못한 곳이 있어도 나머지를 수집하고 건너뛴 수를 알린다."""
from __future__ import annotations

import json
import os
import shutil
import signal
import tempfile
import tracemalloc
from contextlib import contextmanager
from pathlib import Path

import pytest

from swinventory.agent.collectors import lockfiles, project_dependencies
from swinventory.agent.collectors.project_dependencies import ProjectDependencyCollector, default_project_scan_roots
from swinventory.agent.runtime.directory import DirectoryEntry, FileTooLargeError, LocalDirectoryScanner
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


@pytest.mark.parametrize("limit, expected", [(1, ["a1"]), (3, ["a1", "b", "c"])])
def test_lockfile_limit_picks_the_same_files_every_time(monkeypatch, limit, expected):
    """폴더와 파일을 이름순으로 훑는다. 회차마다 다른 파일이 뽑히면 서버에 가짜 설치·제거 이벤트가 쌓인다."""
    monkeypatch.setattr(project_dependencies, "_MAX_LOCKFILES", limit)
    result = collect(FakeDirectoryScanner({
        "/srv/c/requirements.txt": pinned("c"), "/srv/b/requirements.txt": pinned("b"),
        "/srv/a/requirements-2.txt": pinned("a2"), "/srv/a/requirements-1.txt": pinned("a1")}))
    assert names(result) == expected and result.warning == f"잠금 파일 수 한도({limit}개)에서 멈춤"


def test_folder_limit_does_not_drop_files_already_found(monkeypatch):
    monkeypatch.setattr(project_dependencies, "_MAX_DIRECTORIES", 4)
    result = collect(FakeDirectoryScanner({"/srv/b/requirements-1.txt": pinned("one"), "/srv/b/requirements-2.txt": pinned("two")},
                                          folders=["/srv/a/1", "/srv/a/2"]))
    assert names(result) == ["one", "two"] and result.warning == "폴더 수 한도(4개)에서 멈춤"


def test_package_limit_truncates_instead_of_failing(monkeypatch):
    monkeypatch.setattr(project_dependencies, "_MAX_PACKAGES", 3)
    scanner = FakeDirectoryScanner({"/srv/a/requirements.txt": "".join(map(pinned, "edcba")), "/srv/a/x/requirements.txt": pinned("x")})
    result = collect(scanner)
    assert names(result) == ["a", "b", "c"] and result.warning == "의존성 수 한도(3개)에서 멈춤"
    assert "/srv/a/x/requirements.txt" not in scanner.read


HOARD = {  # 한 사용자가 자기 폴더에 둘 수 있는 것
    "폴더": {f"/home/alice/{n:03}/x": "" for n in range(200)},
    "잠금 파일": {f"/home/alice/requirements-{n:03}.txt": pinned(f"a{n}") for n in range(200)},
    "의존성": {"/home/alice/requirements.txt": "".join(pinned(f"a{n:03}") for n in range(200)) + pinned("django")},  # 남이 쓰는 것도 적어 둔다
}


@pytest.mark.parametrize("hoard", HOARD)
def test_one_users_folder_cannot_use_up_the_limits(monkeypatch, hoard):
    """한도에 밀려 빠진 의존성은 서버에 제거된 것으로 남는다. 다른 사용자의 프로젝트를 그렇게 지울 수 있으면 안 된다."""
    for limit in ("_MAX_DIRECTORIES", "_MAX_LOCKFILES", "_MAX_PACKAGES"):
        monkeypatch.setattr(project_dependencies, limit, 40)
    result = collect(FakeDirectoryScanner({**HOARD[hoard], "/home/bob/work/api/requirements.txt": pinned("django"),
                                           "/srv/team/shop/web/requirements.txt": pinned("flask")}), ["/home", "/srv"])
    assert {"django", "flask"} <= set(names(result)) and result.warning.startswith(f"{hoard} 수 한도(40개)")


@pytest.mark.parametrize("limit", ["_MAX_DIRECTORIES", "_MAX_LOCKFILES", "_MAX_PACKAGES"])
def test_a_path_with_many_folders_leaves_room_for_the_other_paths(monkeypatch, limit):
    """사용자가 수백 명인 서버. 폴더마다 똑같이 나누면 /srv 의 서비스는 몇 걸음 나아가지 못한다."""
    monkeypatch.setattr(project_dependencies, limit, 60)
    homes = {f"/home/user{n:03}/requirements-{i}.txt": pinned(f"u{n}-{i}") for n in range(100) for i in range(3)}
    service = {f"/srv/shop/requirements-{i}.txt": pinned(f"shop-{i}") for i in range(9)}
    result = collect(FakeDirectoryScanner({**homes, **service, "/srv/shop/web/api/v1/requirements.txt": pinned("shop-9")}), ["/home", "/srv"])
    assert {f"shop-{i}" for i in range(10)} <= set(names(result)) and result.warning.endswith("한도(60개)에서 멈춤")


def test_one_users_lockfiles_do_not_end_the_scan_before_the_others(monkeypatch):
    """폴더가 많은 사용자의 프로젝트는 한참 뒤에 나온다. 그 전에 남의 잠금 파일만으로 한도가 차면 안 된다."""
    monkeypatch.setattr(project_dependencies, "_MAX_LOCKFILES", 40)
    monkeypatch.setattr(project_dependencies, "_AREA_LOCKFILES", 10)
    result = collect(FakeDirectoryScanner({**HOARD["잠금 파일"], "/home/bob/work/api/requirements.txt": pinned("django")},
                                          folders=[f"/home/bob/{n:03}" for n in range(300)]), ["/home"])
    assert "django" in names(result) and len(result.value) == 40 and result.warning == "잠금 파일 수 한도(40개)에서 멈춤"


def test_one_users_slow_files_cannot_use_up_the_time():
    """줄바꿈만 8 MiB 인 파일은 읽는 데 1초가 넘는다. 하드 링크로 이름만 늘리면 디스크도 거의 쓰지 않는다."""
    now = [0.0]

    class Slow(FakeDirectoryScanner):
        def read_bytes(self, path, limit):
            now[0] += 1 if path.startswith("/home/alice/") else 0
            return super().read_bytes(path, limit)
    scanner = Slow({**HOARD["잠금 파일"], "/home/bob/work/api/requirements.txt": pinned("django")},
                   folders=[f"/home/bob/{n:03}" for n in range(300)])
    result = collect(scanner, ["/home"], clock=lambda: now[0])
    assert "django" in names(result) and result.warning == "시간 한도(60초)에서 멈춤"
    assert len(result.value) == 1 + 60, "남은 시간은 미뤄 둔 폴더에 쓴다"


def projects(folder: str, count: int) -> dict[str, str]:
    return {f"{folder}/{n:02}/requirements.txt": pinned(f"{folder.rsplit('/', 1)[1]}-{n:02}") for n in range(count)}


def scan(files: dict[str, str], seconds: dict[str, float]):
    """폴더 하나를 열거나 파일 하나를 읽는 데 seconds 만큼 걸리는 저장 장치에서 훑는다. 적지 않은 곳은 시간이 들지 않는다."""
    now = [0.0]

    def wait(path):
        now[0] += next((each for folder, each in seconds.items() if path.startswith(folder)), 0)

    class Disk(FakeDirectoryScanner):
        def entries(self, directory):
            wait(directory)
            return super().entries(directory)

        def read_bytes(self, path, limit):
            wait(path)
            return super().read_bytes(path, limit)
    result = collect(Disk(files), sorted({"/" + path.split("/")[1] for path in files}), clock=lambda: now[0])
    return names(result), result.warning, result.truncated


def test_the_speed_of_the_disk_does_not_change_what_a_count_limit_keeps(monkeypatch):
    """폴더가 많은 사용자가 둘이면 폴더 수 한도에서 서로의 몫을 다툰다. 누가 먼저 시간을 많이 썼는지로 정해지면 회차마다 다른 프로젝트가 빠져,
    바뀐 것이 없는데 제거와 설치가 되풀이된다."""
    monkeypatch.setattr(project_dependencies, "_MAX_DIRECTORIES", 60)
    monkeypatch.setattr(project_dependencies, "_AREA_DIRECTORIES", 6)
    files = {**projects("/home/alice", 40), **projects("/home/bob", 40)}
    found, *told = scan(files, {"/home/alice": 0.4, "/home/bob": 0.6})
    assert len(found) == 57 and told == ["폴더 수 한도(60개)에서 멈춤", False]
    assert scan(files, {"/home/alice": 0.6, "/home/bob": 0.4}) == (found, *told)


@pytest.mark.parametrize("kind, bob, share", [("폴더", "/srv/bob", 200), ("잠금 파일", "/srv/bob", 200), ("잠금 파일", "/home/bob", 200), ("잠금 파일", "/home/bob", 3)],
                         ids=["폴더 수 한도", "같은 경로의 폴더가 기다림", "다른 경로의 폴더가 기다림", "제 몫을 다 쓴 폴더가 기다림"])
def test_being_put_off_for_time_is_told_when_a_count_limit_cuts_the_rest(monkeypatch, kind, bob, share):
    """미룬 때가 회차마다 달라 한도에 밀려 빠지는 것도 다르다. 그 회차에는 변경 이력이 없으므로 까닭을 함께 알린다."""
    monkeypatch.setattr(project_dependencies, "_AREA_DIRECTORIES", share)
    shop = projects("/srv/shop", 12) if kind == "폴더" else {f"/srv/shop/requirements-{n:02}.txt": pinned(f"shop-{n:02}") for n in range(20)}
    files = {**shop, **projects(bob, 12)}
    assert scan(files, {"/srv/shop": 2.1})[1:] == (None, False), "다 훑었으면 언제 미뤘는지는 상관없다"
    monkeypatch.setattr(project_dependencies, "_MAX_DIRECTORIES" if kind == "폴더" else "_MAX_LOCKFILES", 16)
    fast, slow = scan(files, {"/srv/shop": 0.1}), scan(files, {"/srv/shop": 2.1})
    assert fast[1:] == (f"{kind} 수 한도(16개)에서 멈춤", False)
    assert slow[1:] == (f"폴더 하나의 시간 한도(10초)에서 멈춤, {kind} 수 한도(16개)에서 멈춤", True) and slow[0] != fast[0]


def test_limits_hit_one_after_another_are_told_once_each(monkeypatch):
    monkeypatch.setattr(project_dependencies, "_MAX_DIRECTORIES", 16)
    monkeypatch.setattr(project_dependencies, "_MAX_LOCKFILES", 5)
    result = scan({**projects("/srv/bob", 12), **projects("/srv/shop", 12)}, {"/srv/shop": 2.1})
    assert result[1:] == ("폴더 하나의 시간 한도(10초)에서 멈춤, 폴더 수 한도(16개)에서 멈춤, 잠금 파일 수 한도(5개)에서 멈춤", True)


def test_a_slow_folder_that_was_read_to_the_end_does_not_change_the_result(monkeypatch):
    """큰 파일 몇 개를 둔 사용자 때문에 폴더가 많은 서버의 변경 이력이 없어지면 안 된다. 미룬 때가 남은 폴더들의 차례를 바꾸지도 않는다."""
    monkeypatch.setattr(project_dependencies, "_MAX_DIRECTORIES", 14)
    monkeypatch.setattr(project_dependencies, "_AREA_DIRECTORIES", 3)
    files = {"/home/alice/requirements-1.txt": pinned("big-1"), "/home/alice/requirements-2.txt": pinned("big-2"), **projects("/home/bob", 12),
             "/srv/shop/requirements-1.txt": pinned("web-1"), "/srv/shop/requirements-2.txt": pinned("web-2"), **projects("/srv/shop", 12)}
    fast, slow = scan(files, {"/home/alice": 0.1}), scan(files, {"/home/alice/": 11})
    assert {"big-1", "big-2"} <= set(fast[0]) and fast[1:] == ("폴더 수 한도(14개)에서 멈춤", False)
    assert slow == fast


def test_a_folder_that_gets_slow_after_the_folder_limit_does_not_change_the_result(monkeypatch):
    """폴더를 더 열지 않으면 남은 잠금 파일은 어떤 순서로 읽어도 모두 읽는다. 큰 잠금 파일이 많은 서버가 이력을 잃으면 안 된다."""
    monkeypatch.setattr(project_dependencies, "_MAX_DIRECTORIES", 24)
    files = {f"/home/{user}/{n:02}/{name}": pinned(f"{user}-{n:02}") for user in ("alice", "bob") for n in range(10) for name in ("requirements.txt", "src/app.py")}
    fast, slow = scan(files, {"/home/alice/": 0.1}), scan(files, {"/home/alice/": 0.7})
    assert len(fast[0]) == 20 and fast[1:] == ("폴더 수 한도(24개)에서 멈춤", False) and slow == fast


def test_a_slow_folder_left_alone_does_not_change_the_result(monkeypatch):
    """미룰 상대가 없으면 빠지는 것은 늘 그 폴더의 뒤쪽이다. 이것까지 알리면 한 사용자가 자기 폴더를 채워 모두의 변경 이력을 끈다."""
    monkeypatch.setattr(project_dependencies, "_MAX_DIRECTORIES", 60)
    files = {**projects("/home/alice", 80), "/home/bob/requirements.txt": pinned("django")}
    fast, slow = scan(files, {"/home/alice": 0.1}), scan(files, {"/home/alice": 0.4})
    assert "django" in fast[0] and fast[1:] == ("폴더 수 한도(60개)에서 멈춤", False) and slow == fast


def test_a_folder_with_countless_entries_does_not_fill_the_memory(monkeypatch):
    monkeypatch.setattr(project_dependencies, "_MAX_DIRECTORIES", 100)
    monkeypatch.setattr(project_dependencies, "_MAX_LOCKFILES", 100)

    class Countless(FakeDirectoryScanner):
        def entries(self, directory):
            if directory.startswith("/srv/a/"):
                return
            yield from super().entries(directory)
            if directory == "/srv/a":
                yield from (DirectoryEntry(f"{n:06}", f"/srv/a/{n:06}", True) for n in range(60_000))
    scanner = Countless({"/srv/a/requirements.txt": pinned("django")})
    tracemalloc.start()
    try:
        result = collect(scanner)
        assert tracemalloc.get_traced_memory()[1] < 2_000_000
    finally:
        tracemalloc.stop()
    assert names(result) == ["django"] and result.warning == "폴더 수 한도(100개)에서 멈춤"


def test_listing_one_folder_has_a_limit(monkeypatch):
    """폴더 하나에 이름을 수천만 개 만들어 두면 그 폴더를 읽는 데만 시간 한도를 다 쓴다."""
    monkeypatch.setattr(project_dependencies, "_MAX_LISTING", 3)
    files = {f"/srv/a/z{n}.log": "" for n in range(3)}  # 대역은 이름의 역순으로 낸다
    result = collect(FakeDirectoryScanner({**files, "/srv/a/requirements.txt": pinned("hidden"), "/srv/b/requirements.txt": pinned("django")}))
    assert names(result) == ["django"] and result.warning == "항목이 너무 많은 폴더 1개"


def test_folders_and_files_are_read_only_while_running():
    """_run 이 끝난 뒤에는 폴더와 파일을 다시 보지 않는다. _parse 는 모아 온 것을 바꾸지도 않는다."""
    scanner = FakeDirectoryScanner({"/srv/a/requirements.txt": pinned("django")}, unreadable=["/srv/b"])
    collector = ProjectDependencyCollector(scanner, ["/srv"])
    raw = collector._run()
    scanner.unreadable.update(["/srv", "/srv/a", "/srv/a/requirements.txt"])
    for _ in range(2):
        parsed = collector._parse(raw)
        assert [p.name for p in parsed.value] == ["django"] and parsed.reason == "읽지 못한 폴더 1개"


@pytest.mark.parametrize("expires_after, expected", [(2, []), (3, ["a"]), (4, ["a", "b"])])
def test_time_limit_returns_what_was_found_so_far(expires_after, expected):
    """시작할 때 한 번, 그 뒤로 /srv → /srv/a → /srv/b → a 의 파일 → b 의 파일을 볼 때마다 시계를 읽는다."""
    ticks = iter(range(100))
    result = collect(FakeDirectoryScanner({"/srv/a/requirements.txt": pinned("a"), "/srv/b/requirements.txt": pinned("b")}),
                     clock=lambda: 1000.0 if next(ticks) <= expires_after else 1000.0 + 60)
    assert names(result) == expected
    assert (result.warning, result.truncated) == ((None, False) if expected == ["a", "b"] else ("시간 한도(60초)에서 멈춤", True))


def test_running_out_of_time_is_told_even_if_another_limit_is_hit(monkeypatch):
    """그 회차에는 변경 이력이 없다. 까닭을 알 수 있어야 한다."""
    monkeypatch.setattr(project_dependencies, "_MAX_PACKAGES", 1)
    ticks = iter(range(100))
    result = collect(FakeDirectoryScanner({"/srv/a/requirements.txt": pinned("a1") + pinned("a2"), "/srv/b/requirements.txt": pinned("b")}),
                     clock=lambda: 0.0 if next(ticks) <= 3 else 60.0)
    assert names(result) == ["a1"] and result.truncated
    assert result.warning == "시간 한도(60초)에서 멈춤, 의존성 수 한도(1개)에서 멈춤"


@pytest.mark.parametrize("limit", ["_MAX_DEPTH", "_MAX_DIRECTORIES", "_MAX_LISTING", "_MAX_LOCKFILES", "_MAX_PACKAGES", "_MAX_FILE_BYTES"])
def test_the_other_limits_leave_the_result_comparable(monkeypatch, limit):
    """같은 곳에서 멈추므로 이전 회차와 비교할 수 있다. 비교할 수 없다고 알리면 한 사용자가 자기 폴더를 채워 모두의 변경 이력을 끈다."""
    monkeypatch.setattr(project_dependencies, limit, 1)
    result = collect(FakeDirectoryScanner({"/srv/a/requirements.txt": pinned("a"), "/srv/a/deep/requirements.txt": pinned("deep")}, unreadable=["/srv/b"]))
    assert result.ok and result.warning and not result.truncated


def test_unreadable_and_oversized_files_are_skipped_alone(monkeypatch):
    monkeypatch.setattr(project_dependencies, "_MAX_FILE_BYTES", 20)
    result = collect(FakeDirectoryScanner({
        "/srv/a/requirements.txt": pinned("django"), "/srv/b/requirements.txt": pinned("private"), "/srv/c/requirements.txt": pinned("big") * 20},
        unreadable=["/srv/b/requirements.txt"]))
    assert names(result) == ["django"] and result.warning == "읽지 못한 잠금 파일 1개, 너무 큰 잠금 파일 1개"


def test_running_out_of_memory_fails_the_collection():
    """파일 탓으로 넘기면 뒤의 프로젝트가 모두 제거된 것으로 남는다. 실패로 알리면 서버가 이전 값을 지킨다."""
    class Exhausted(FakeDirectoryScanner):
        def read_bytes(self, path, limit):
            raise MemoryError
    result = collect(Exhausted({"/srv/a/requirements.txt": pinned("django")}))
    assert not result.ok and "메모리" in result.error and "SWINV_PROJECT_SCAN_ROOTS" in result.error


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


def test_shared_limits():
    scan = project_dependencies
    assert VECTORS["limits"] == {
        "depth": scan._MAX_DEPTH, "folders": scan._MAX_DIRECTORIES, "folder_entries": scan._MAX_LISTING, "lockfiles": scan._MAX_LOCKFILES,
        "file_bytes": scan._MAX_FILE_BYTES, "file_entries": lockfiles._MAX_ENTRIES, "packages": scan._MAX_PACKAGES, "seconds": scan._MAX_SECONDS,
        "area_folders": scan._AREA_DIRECTORIES, "area_lockfiles": scan._AREA_LOCKFILES, "area_seconds": scan._AREA_SECONDS}


def test_manifest_is_read_only_next_to_a_lockfile_and_never_required():
    lock = json.dumps({"lockfileVersion": 3, "packages": {"node_modules/ms": {"version": "2.1.3"}}})
    scanner = FakeDirectoryScanner({"/srv/a/package.json": "{}", "/srv/b/package.json": "{}", "/srv/b/Package-Lock.json": lock},
                                   unreadable=["/srv/b/package.json"])
    result = collect(scanner)
    assert names(result) == ["ms"] and result.warning is None
    assert scanner.read == ["/srv/b/Package-Lock.json", "/srv/b/package.json"]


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
        inside = ProjectDependencyCollector(LocalDirectoryScanner(), [str(tree / "app"), str(tree / "alice/app")]).collect()
    assert names(result) == ["django", "pytest"]
    assert result.warning == "읽지 못한 폴더 1개, 읽지 못한 잠금 파일 1개"
    assert not blocked.ok
    assert names(inside) == ["django"] and inside.warning == "읽지 못한 폴더 1개"


@pytest.mark.skipif(os.name == "nt", reason="POSIX 링크·FIFO")
def test_links_loops_and_special_files_are_not_followed(tree, monkeypatch):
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
        with pytest.raises(FileNotFoundError):
            LocalDirectoryScanner().resolve(str(tree / "app/requirements.txt"))
        monkeypatch.setenv("HOME", str(tree))
        assert LocalDirectoryScanner().resolve("~/root-link") == LocalDirectoryScanner().resolve(str(tree / "app"))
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


@pytest.mark.skipif(os.name == "nt", reason="POSIX 파일 번호")
def test_reading_does_not_pile_up_memory_or_open_files(tree):
    """희소 파일은 디스크를 쓰지 않고도 얼마든지 커진다. 닫지 않은 파일이 쌓이면 그 뒤의 파일을 모두 읽지 못한다."""
    huge = write(tree / "huge")
    os.truncate(huge, 200_000_000)
    opened = len(os.listdir("/dev/fd"))
    tracemalloc.start()
    try:
        for path in (huge, tree):
            with pytest.raises(OSError):
                LocalDirectoryScanner().read_bytes(str(path), 100)
        assert tracemalloc.get_traced_memory()[1] < 1_000_000
    finally:
        tracemalloc.stop()
    assert len(os.listdir("/dev/fd")) == opened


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
