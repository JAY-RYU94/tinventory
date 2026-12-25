from __future__ import annotations

import json
from pathlib import Path

import pytest

from swinventory.agent.collectors import windows
from swinventory.agent.collectors.windows import (
    CURRENT_VERSION_KEY, HOTFIX_CMD, REBOOT_PENDING_KEY, REBOOT_REQUIRED_KEY,
    UNINSTALL_KEY, WinHotfixSoftware, WinKernel, WinOs, WinRegistrySoftware,
)
from swinventory.agent.runtime.command import CommandResult
from tests.fakes import FakeCommandRunner, FakeRegistry

HKLM = "HKLM"
VERSIONS = json.loads((Path(__file__).parents[2] / "contracts/windows-version-vectors.json").read_text(encoding="utf-8"))["cases"]


def _uninstall_registry() -> FakeRegistry:
    base = UNINSTALL_KEY
    return FakeRegistry({
        (HKLM, base, 64): {},
        (HKLM, base + r"\{A}", 64): {"DisplayName": "Git", "DisplayVersion": "2.45.0"},
        (HKLM, base + r"\{B}", 64): {"DisplayName": "Hidden Comp", "SystemComponent": 1},
        (HKLM, base + r"\{C}", 64): {"DisplayName": "OS Part", "ParentKeyName": "OperatingSystem"},
        (HKLM, base + r"\KB5034441", 64): {
            "DisplayName": "Security Update for Windows (KB5034441)", "ReleaseType": "Security Update"},
        (HKLM, base + r"\{E}", 64): {"DisplayVersion": "1.0"},  # DisplayName 없음
        (HKLM, base, 32): {},
        (HKLM, base + r"\{D}", 32): {"DisplayName": "Legacy Tool", "DisplayVersion": "1.0"},
        (HKLM, base + r"\{A2}", 32): {"DisplayName": "Git", "DisplayVersion": "2.45.0"},
    })


def test_registry_software_filters_and_tags_arch():
    c = WinRegistrySoftware(_uninstall_registry())
    res = c.collect()
    assert c.name == "software.win_registry"
    assert res.ok
    got = sorted((p.name, p.version, p.arch) for p in res.value)
    # 같은 이름이라도 64/32비트 arch 가 다르면 별개 항목
    assert got == [("Git", "2.45.0", "x64"), ("Git", "2.45.0", "x86"), ("Legacy Tool", "1.0", "x86")]
    assert {(p.source, p.package_type) for p in res.value} == {("win_registry", "application")}   # 서버는 이 종류로 승인 대상을 가린다


def _programs(*denied: str, **entries: dict) -> FakeRegistry:
    keys = {(HKLM, UNINSTALL_KEY, 64): {}, (HKLM, UNINSTALL_KEY, 32): {}}
    keys |= {(HKLM, f"{UNINSTALL_KEY}\\{key}", 64): values for key, values in entries.items()}
    return FakeRegistry(keys, denied=[(HKLM, f"{UNINSTALL_KEY}\\{key}", 64) for key in denied])


def test_one_unreadable_entry_does_not_hide_the_other_programs():
    result = WinRegistrySoftware(_programs("Denied", Git={"DisplayName": "Git", "DisplayVersion": "2.45.0"})).collect()
    assert ([p.name for p in result.value], result.warning) == (["Git"], "읽지 못한 설치 항목 1개")


@pytest.mark.parametrize("bad", [
    {"DisplayName": "x" * 513}, {"DisplayName": b"\x01\x02"}, {"DisplayName": ["a", "b"]},
    {"DisplayName": "Tool", "DisplayVersion": "1" * 257}, {"DisplayName": "Tool", "DisplayVersion": b"\x01"},
], ids=["긴 이름", "REG_BINARY 이름", "REG_MULTI_SZ 이름", "긴 버전", "REG_BINARY 버전"])
def test_entries_with_unusable_names_or_versions_are_dropped_alone(bad):
    longest = {"DisplayName": "x" * 512, "DisplayVersion": 7}   # 정수로 적힌 버전은 쓴다
    result = WinRegistrySoftware(_programs(Bad=bad, Ok=longest)).collect()
    assert ([(p.name, p.version) for p in result.value], result.warning) == ([("x" * 512, "7")], "이름이나 버전이 올바르지 않은 설치 항목 1개")


def test_versions_installed_side_by_side_are_all_sent():
    result = WinRegistrySoftware(_programs(A={"DisplayName": "JDK", "DisplayVersion": "17"}, B={"DisplayName": "JDK", "DisplayVersion": "21"},
                                           C={"DisplayName": "JDK", "DisplayVersion": "21"})).collect()
    assert [(p.name, p.version) for p in result.value] == [("JDK", "17"), ("JDK", "21")]


def test_updates_are_recognized_by_either_their_type_or_their_key():
    programs = _programs(A={"DisplayName": "Update for Office", "ReleaseType": "UPDATE"}, kb2999226={"DisplayName": "Universal C Runtime"},
                         KBTool={"DisplayName": "KB Tool", "ReleaseType": "Release"})
    assert [p.name for p in WinRegistrySoftware(programs).collect().value] == ["KB Tool"]


def test_registry_value_names_are_case_insensitive():
    """설치 프로그램마다 값 이름을 다르게 적는다. Windows 의 프로그램 목록은 대소문자를 가리지 않는다."""
    result = WinRegistrySoftware(_programs(Git={"displayname": "Git", "DISPLAYVERSION": "2.45.0"}, Hidden={"DisplayName": "Part", "systemcomponent": 1})).collect()
    assert [(p.name, p.version) for p in result.value] == [("Git", "2.45.0")]


def test_programs_that_cannot_be_read_at_all_are_a_failure_not_an_empty_list():
    """성공 0건으로 알리면 서버는 모든 프로그램이 제거된 것으로 본다."""
    result = WinRegistrySoftware(_programs("A", "B")).collect()
    assert not result.ok and "읽지 못한 설치 항목 2개" in result.error and UNINSTALL_KEY in result.error
    assert WinRegistrySoftware(_programs()).collect().value == []


def test_hotfix_items_of_an_unexpected_shape_are_dropped_alone():
    def collect(out):
        return WinHotfixSoftware(FakeCommandRunner({HOTFIX_CMD: CommandResult(0, out)})).collect()

    result = collect('[{"HotFixID":"KB1"}, "KB2", {"HotFixID":3}, {}, {"HotFixID":null}, {"HotFixID":" KB1 "}]')
    assert ([p.name for p in result.value], result.warning) == (["KB1"], "형식이 다른 핫픽스 항목 3개")
    assert not collect('["KB1"]').ok and collect("[]").value == []


def test_hotfix_errors_that_leave_the_exit_code_at_zero_are_failures():
    result = WinHotfixSoftware(FakeCommandRunner({HOTFIX_CMD: CommandResult(0, '{"HotFixID":"KB1"}', "Get-HotFix : denied")})).collect()
    assert not result.ok and "denied" in result.error


def test_powershell_always_runs_from_the_system_folder():
    """이름만으로 실행하면 현재 폴더나 PATH 앞쪽에 놓인 powershell.exe 가 먼저 실행될 수 있다."""
    commands = [value for name, value in vars(windows).items() if name.endswith("_CMD")]
    assert len(commands) == 7
    assert {command[0] for command in commands} == {windows.POWERSHELL}
    assert windows.POWERSHELL.endswith(r"\System32\WindowsPowerShell\v1.0\powershell.exe") and windows.POWERSHELL[1] == ":"


def test_hotfix_single_object_json():
    out = '{"HotFixID":"KB5034441","InstalledOn":null}'
    res = WinHotfixSoftware(FakeCommandRunner({HOTFIX_CMD: CommandResult(0, out)})).collect()
    assert res.ok
    assert [(p.source, p.name, p.package_type) for p in res.value] == [("win_hotfix", "KB5034441", "os")]


def test_hotfix_array_json_and_empty_output():
    arr = '[{"HotFixID":"KB1"},{"HotFixID":"KB2"}]'
    res = WinHotfixSoftware(FakeCommandRunner({HOTFIX_CMD: CommandResult(0, arr)})).collect()
    assert [p.name for p in res.value] == ["KB1", "KB2"]
    empty = WinHotfixSoftware(FakeCommandRunner({HOTFIX_CMD: CommandResult(0, "  \n")})).collect()
    assert empty.ok and empty.value == []


def test_hotfix_powershell_failure():
    res = WinHotfixSoftware(FakeCommandRunner({HOTFIX_CMD: CommandResult(1, "", "denied")})).collect()
    assert not res.ok


def _version_registry(values: dict | None, *keys: str) -> FakeRegistry:
    entries = {} if values is None else {(HKLM, CURRENT_VERSION_KEY, 64): values}
    return FakeRegistry({**entries, **{(HKLM, key, 64): {} for key in keys}})


@pytest.mark.parametrize("case", VERSIONS, ids=lambda case: case["name"])
def test_version_vectors(case):
    """C# 에이전트와 함께 쓰는 기준."""
    registry = _version_registry(case["registry"])
    os_, kernel = WinOs(registry).collect(), WinKernel(registry).collect()
    assert (os_.value and {"name": os_.value.name, "version": os_.value.version}) == case["os"]
    assert (kernel.value and kernel.value.running) == case["kernel"]
    assert (os_.ok, kernel.ok) == (case["os"] is not None, case["kernel"] is not None)
    if kernel.ok:
        assert (kernel.value.installed, kernel.value.reboot_required, os_.value.family) == ((case["kernel"],), False, "windows")
    else:
        assert "Windows 버전을 읽지 못했습니다" in kernel.error and CURRENT_VERSION_KEY in kernel.error


def test_os_values_that_are_not_text_are_treated_as_missing():
    values = {"ProductName": b"\x01\x02", "DisplayVersion": ["a", "b"], "ReleaseId": "2009", "CurrentBuildNumber": "19045"}
    os_ = WinOs(_version_registry(values)).collect().value
    assert (os_.name, os_.version) == ("Windows", "2009")


@pytest.mark.parametrize("missing", ["CurrentMajorVersionNumber", "CurrentMinorVersionNumber", "CurrentBuildNumber"])
def test_a_half_known_version_is_a_failure(missing):
    known = {"CurrentMajorVersionNumber": 10, "CurrentMinorVersionNumber": 0, "CurrentBuildNumber": "20348", "UBR": 2461}
    values = {name: value for name, value in known.items() if name != missing}
    assert not WinKernel(_version_registry(values)).collect().ok


def test_a_reboot_marker_that_cannot_be_read_is_unknown_and_does_not_fail_the_collector():
    versions = {(HKLM, CURRENT_VERSION_KEY, 64): VERSIONS[0]["registry"]}
    markers = [(HKLM, key, 64) for key in (REBOOT_PENDING_KEY, REBOOT_REQUIRED_KEY)]
    assert WinKernel(FakeRegistry(versions, denied=markers)).collect().value.reboot_required is None
    for denied, readable in (markers, markers[::-1]):
        assert WinKernel(FakeRegistry(versions, denied=[denied])).collect().value.reboot_required is None
        assert WinKernel(FakeRegistry({**versions, readable: {}}, denied=[denied])).collect().value.reboot_required is True


def test_reboot_pending_keys():
    for key in (REBOOT_PENDING_KEY, REBOOT_REQUIRED_KEY):
        assert WinKernel(_version_registry(VERSIONS[0]["registry"], key)).collect().value.reboot_required is True
