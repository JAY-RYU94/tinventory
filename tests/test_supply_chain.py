"""이 서버는 다른 모든 서버에 설치할 파일을 만든다. 빌드에 들어가는 외부 자료를 고정하고, 컨테이너의 권한을 좁게 유지한다."""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import pytest
import yaml
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

ROOT = Path(__file__).resolve().parents[1]
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
LOCKS = {"server.txt": ("server", "postgres"), "dev.txt": ("server", "postgres", "dev", "ui-test"), "lowest.txt": ("server", "postgres", "dev")}


def _locked(name: str) -> dict[str, tuple[str, list[str]]]:
    """잠금 파일의 이름 → (버전, 해시)."""
    text = (ROOT / "requirements" / name).read_text(encoding="utf-8").replace("\\\n", " ")
    found = {}
    for line in text.splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            requirement, *hashes = line.split("--hash=")
            pinned = re.match(r"([A-Za-z0-9._-]+)==([^\s;]+)", requirement)
            assert pinned, f"{name}: 버전이 고정되지 않았다: {requirement.strip()}"
            found[canonicalize_name(pinned[1])] = (pinned[2], hashes)
    return found


def _external_images(dockerfile: str) -> list[str]:
    stages = set(re.findall(r"(?mi)^FROM\s+\S+\s+AS\s+(\S+)", dockerfile))
    return [image for image in re.findall(r"(?mi)^FROM\s+(?:--platform=\S+\s+)?(\S+)", dockerfile) if image not in stages]


@pytest.mark.parametrize("name, extras", LOCKS.items())
def test_every_python_package_is_locked_with_hashes(name, extras):
    locked = _locked(name)
    assert locked and all(hashes for _, hashes in locked.values())
    declared = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["optional-dependencies"]
    for extra in extras:
        for requirement in map(Requirement, declared[extra]):
            version, _ = locked[canonicalize_name(requirement.name)]
            assert version in requirement.specifier, f"{requirement}: 잠금 파일은 {version} (make lock 으로 맞춘다)"


def test_declared_minimums_are_the_versions_ci_really_runs():
    declared = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["optional-dependencies"]
    locked = _locked("lowest.txt")
    for requirement in (Requirement(line) for extra in LOCKS["lowest.txt"] for line in declared[extra]):
        minimum = min(Version(part.version) for part in requirement.specifier if part.operator == ">=")
        assert Version(locked[canonicalize_name(requirement.name)][0]) == minimum, requirement


def test_the_server_image_and_ci_install_only_locked_packages():
    installs = {path.name: re.findall(r"pip install [^&\n\\]+", path.read_text(encoding="utf-8")) for path in (ROOT / "Dockerfile", *WORKFLOWS)}
    assert installs["Dockerfile"] and len(installs) > 1
    assert [f"{name}: {line}" for name, lines in installs.items() for line in lines
            if "--require-hashes" not in line and not ("--no-deps" in line and "--no-build-isolation" in line)] == []
    assert all(hashes for _, hashes in _locked("build.txt").values())


def test_images_are_pinned_by_digest():
    images = _external_images((ROOT / "Dockerfile").read_text(encoding="utf-8"))
    images += [service["image"] for service in COMPOSE["services"].values() if "build" not in service]
    images += [service["image"] for path in WORKFLOWS for job in yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"].values()
               for service in job.get("services", {}).values()]
    assert len(images) >= 4
    assert [image for image in images if not DIGEST.search(image)] == []


def test_windows_agent_is_always_built_with_the_same_sdk():
    """이미지에 담는 exe 와 직접 빌드하는 exe, 시험이 서로 다른 SDK 를 쓰면 확인한 것과 다른 파일이 배포된다."""
    pins = {str(path): set(re.findall(r"mcr\.microsoft\.com/dotnet/sdk:\S*?@sha256:[0-9a-f]{64}|mcr\.microsoft\.com/dotnet/sdk:[^\s}@]+(?!\S*@)", (ROOT / path).read_text(encoding="utf-8")))
            for path in ("Dockerfile", "windows-agent/build.sh", "windows-agent/mutation.sh", "tests/tools/pwsh.Dockerfile")}
    assert len(set().union(*pins.values())) == 1, pins
    assert all(DIGEST.search(pin) for found in pins.values() for pin in found)


def test_workflow_actions_are_pinned_by_commit():
    uses = [line.strip() for path in WORKFLOWS for line in path.read_text(encoding="utf-8").splitlines() if re.match(r"\s*(-\s+)?uses:", line)]
    assert uses
    assert [line for line in uses if not re.search(r"@[0-9a-f]{40}\s+# v\d+\.\d+\.\d+$", line)] == []


def test_frontend_packages_are_exact_and_verified():
    package = json.loads((ROOT / "frontend" / "package.json").read_text(encoding="utf-8"))
    versions = {**package.get("dependencies", {}), **package.get("devDependencies", {})}
    assert versions and all(re.fullmatch(r"\d+\.\d+\.\d+", version) for version in versions.values()), versions
    locked = json.loads((ROOT / "frontend" / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    assert all(entry.get("integrity") for path, entry in locked.items() if path)


@pytest.mark.parametrize("name", COMPOSE["services"])
def test_containers_run_with_only_what_they_need(name):
    service = COMPOSE["services"][name]
    assert service["cap_drop"] == ["ALL"] and "no-new-privileges:true" in service["security_opt"]
    assert service["pids_limit"] and service["mem_limit"]
    if name != "db":
        assert "cap_add" not in service and service["read_only"] is True and "privileged" not in service
