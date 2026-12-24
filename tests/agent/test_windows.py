from __future__ import annotations

import json
from pathlib import Path

import pytest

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


def test_hotfix_single_object_json():
    out = '{"HotFixID":"KB5034441","InstalledOn":null}'
    res = WinHotfixSoftware(FakeCommandRunner({HOTFIX_CMD: CommandResult(0, out)})).collect()
    assert res.ok
    assert [(p.source, p.name) for p in res.value] == [("win_hotfix", "KB5034441")]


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
        assert "버전을 읽지 못했다" in kernel.error


def test_reboot_pending_keys():
    for key in (REBOOT_PENDING_KEY, REBOOT_REQUIRED_KEY):
        assert WinKernel(_version_registry(VERSIONS[0]["registry"], key)).collect().value.reboot_required is True
