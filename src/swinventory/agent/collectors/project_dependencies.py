"""프로젝트 lockfile에서 고정 버전의 애플리케이션 의존성만 수집한다.

파일 내용이나 프로젝트 경로는 전송하지 않는다. 탐색 깊이·디렉터리 수·파일 크기를
제한하고, 잠금 파일에서 버전을 확인할 수 없는 항목은 추측해 등록하지 않는다.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from swinventory.agent.collectors.software import SoftwareCollector
from swinventory.common.models import PackageRecord

_MAX_DEPTH = 8
_MAX_DIRECTORIES = 6000
_MAX_LOCKFILES = 2000
_MAX_FILE_BYTES = 8 * 1024 * 1024
_MAX_PACKAGES = 50000
_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", ".venv", "venv", "env",
    ".tox", ".cache", "__pycache__", ".pytest_cache", ".mypy_cache", "dist", "build",
    "target", "bin", "obj", "appdata", "windows", "program files", "program files (x86)",
}
_VERSION = re.compile(r"^v?\d+(?:\.\d+)*(?:(?:a|b|rc|alpha|beta|post|dev)\d*|[-+._][0-9A-Za-z][0-9A-Za-z.+_-]*)?$", re.IGNORECASE)
_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^]]+\])?\s*==\s*([^\s;#]+)")
_PEP503 = re.compile(r"[-_.]+")


class ProjectScanIncomplete(RuntimeError):
    """일부 프로젝트 경로를 읽지 못해 기존 의존성 인벤토리를 교체할 수 없다."""


def default_project_scan_roots() -> list[str]:
    if os.name == "nt":
        roots = [os.environ.get("USERPROFILE", ""), r"C:\src", r"C:\workspace", r"C:\workspaces",
                 r"C:\inetpub\wwwroot"]
    else:
        roots = ["/home", "/srv", "/opt", "/var/www", "/workspace", "/workspaces", "/app"]
    return list(dict.fromkeys(root for root in roots if root))


def _project_files(roots: list[str]) -> list[Path]:
    files: list[Path] = []
    visited = 0
    wanted = {"package-lock.json", "npm-shrinkwrap.json", "pipfile.lock", "poetry.lock",
              "cargo.lock", "composer.lock", "packages.lock.json", "gemfile.lock", "gradle.lockfile"}
    for root_index, raw_root in enumerate(roots):
        root = Path(raw_root).expanduser()
        try:
            if not root.is_dir():
                continue
            root = root.resolve()
        except OSError as exc:
            raise ProjectScanIncomplete("프로젝트 스캔 경로를 완전히 읽지 못했다") from exc
        pending: list[tuple[Path, int]] = [(root, 0)]
        while pending:
            if visited >= _MAX_DIRECTORIES:
                raise ProjectScanIncomplete("프로젝트 스캔 디렉터리 한도에 도달했다")
            directory, depth = pending.pop()
            visited += 1
            try:
                with os.scandir(directory) as entries:
                    dirs: list[Path] = []
                    too_deep = False
                    for entry in entries:
                        if entry.is_file(follow_symlinks=False) and (
                                entry.name.casefold() in wanted or (
                                    entry.name.lower().startswith("requirements")
                                    and entry.name.lower().endswith(".txt"))):
                            if len(files) >= _MAX_LOCKFILES:
                                raise ProjectScanIncomplete("프로젝트 잠금 파일 수 한도에 도달했다")
                            files.append(Path(entry.path))
                        elif entry.is_dir(follow_symlinks=False) and entry.name.casefold() not in _SKIP_DIRS:
                            if depth < _MAX_DEPTH:
                                dirs.append(Path(entry.path))
                            else:
                                too_deep = True
                    if too_deep:
                        raise ProjectScanIncomplete("프로젝트 스캔 깊이 한도에 도달했다")
            except ProjectScanIncomplete:
                raise
            except OSError as exc:
                raise ProjectScanIncomplete("프로젝트 스캔 경로를 완전히 읽지 못했다") from exc
            pending.extend(reversed(dirs))
        if visited >= _MAX_DIRECTORIES and any(Path(item).expanduser().is_dir() for item in roots[root_index + 1:]):
            raise ProjectScanIncomplete("프로젝트 스캔 디렉터리 한도에 도달했다")
    return files


def _read(path: Path) -> str | None:
    try:
        if path.is_symlink():
            return None
        if path.stat().st_size > _MAX_FILE_BYTES:
            raise ProjectScanIncomplete("프로젝트 잠금 파일이 크기 제한을 초과했다")
        return path.read_text(encoding="utf-8-sig")
    except ProjectScanIncomplete:
        raise
    except (OSError, UnicodeError) as exc:
        raise ProjectScanIncomplete("프로젝트 잠금 파일을 읽지 못했다") from exc


def _exact_version(value: Any) -> str:
    version = str(value or "").strip()
    return version if _VERSION.fullmatch(version) else ""


def _merge(rows: dict[tuple[str, str, str], str], source: str, name: str, version: str, scope: str) -> None:
    if not name or not version:
        return
    key = (source, name, version)
    old = rows.get(key, "")
    # One runtime occurrence outweighs development-only occurrences across projects.
    if old == "runtime" or scope == "runtime":
        rows[key] = "runtime"
    elif old == "development" or scope == "development":
        rows[key] = "development"
    else:
        rows[key] = "unknown"


def _npm_packages(path: Path, rows: dict[tuple[str, str, str], str]) -> None:
    raw = _read(path)
    if raw is None:
        return
    try:
        lock = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise ProjectScanIncomplete("npm 잠금 파일을 해석하지 못했다") from exc
    root_scopes: dict[str, str] = {}
    manifest_path = path.parent / "package.json"
    manifest = _read(manifest_path) if manifest_path.is_file() else None
    if manifest:
        try:
            package = json.loads(manifest)
            for field, scope in (("dependencies", "runtime"), ("optionalDependencies", "runtime"),
                                 ("devDependencies", "development")):
                deps = package.get(field, {})
                if isinstance(deps, dict):
                    for name in deps:
                        key = str(name)
                        if scope == "runtime" or key not in root_scopes:
                            root_scopes[key] = scope
        except (ValueError, TypeError):
            pass

    packages = lock.get("packages")
    if isinstance(packages, dict) and packages:  # package-lock v2/v3, npm-shrinkwrap v2/v3
        for key, entry in packages.items():
            if not isinstance(entry, dict) or key == "" or entry.get("link"):
                continue
            name = entry.get("name")
            if not name:
                normalized = str(key).replace("\\", "/")
                marker = "/node_modules/"
                if normalized.startswith("node_modules/"):
                    name = normalized[len("node_modules/"):]
                elif marker in normalized:
                    name = normalized.rsplit(marker, 1)[1]
            version = _exact_version(entry.get("version"))
            if not name or not version:
                continue
            top_level = str(key).startswith("node_modules/") and "/node_modules/" not in str(key)
            scope = (root_scopes.get(str(name)) if top_level else None) or (
                "development" if entry.get("dev") is True else
                "runtime" if entry.get("dev") is False else "unknown")
            _merge(rows, "npm", str(name), version, scope)
        return

    def visit(dependencies: Any, inherited_dev: bool = False, top_level: bool = False) -> None:
        if not isinstance(dependencies, dict):
            return
        for name, entry in dependencies.items():
            if not isinstance(entry, dict):
                continue
            version = _exact_version(entry.get("version"))
            if version:
                direct_scope = root_scopes.get(str(name)) if top_level else None
                scope = direct_scope or ("development" if entry.get("dev") is True or inherited_dev else
                                         "runtime" if entry.get("dev") is False else "unknown")
                _merge(rows, "npm", str(name), version, scope)
            visit(entry.get("dependencies"), inherited_dev or entry.get("dev") is True)

    visit(lock.get("dependencies"), top_level=True)


def _pipfile_packages(path: Path, rows: dict[tuple[str, str, str], str]) -> None:
    raw = _read(path)
    if raw is None:
        return
    try:
        lock = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise ProjectScanIncomplete("Python 잠금 파일을 해석하지 못했다") from exc
    for section, scope in (("default", "runtime"), ("develop", "development")):
        packages = lock.get(section, {})
        if not isinstance(packages, dict):
            continue
        for name, entry in packages.items():
            version = _exact_version(str(entry.get("version", "")).removeprefix("==")) if isinstance(entry, dict) else ""
            normalized = _PEP503.sub("-", str(name)).lower()
            _merge(rows, "pypi", normalized, version, scope)


def _poetry_packages(path: Path, rows: dict[tuple[str, str, str], str]) -> None:
    raw = _read(path)
    if raw is None:
        return
    # Extract [[package]] blocks without a TOML dependency (the agent supports Python 3.10).
    blocks = re.split(r"(?m)^\[\[package\]\]\s*$", raw)[1:]
    if not blocks:
        raise ProjectScanIncomplete("Poetry 잠금 파일을 해석하지 못했다")
    for block in blocks:
        name_match = re.search(r"(?m)^name\s*=\s*[\"']([^\"']+)[\"']\s*$", block)
        version_match = re.search(r"(?m)^version\s*=\s*[\"']([^\"']+)[\"']\s*$", block)
        if not name_match or not version_match:
            raise ProjectScanIncomplete("Poetry 잠금 파일에 패키지 이름 또는 버전이 없다")
        version = _exact_version(version_match.group(1))
        groups = re.search(r"(?m)^groups\s*=\s*\[([^]]*)\]", block)
        old_category = re.search(r"(?m)^category\s*=\s*[\"']([^\"']+)[\"']", block)
        group_names = set(re.findall(r"[\"']([^\"']+)[\"']", groups.group(1))) if groups else set()
        if "main" in group_names or (old_category and old_category.group(1) == "main"):
            scope = "runtime"
        elif group_names and group_names <= {"dev", "test", "docs", "lint"}:
            scope = "development"
        else:
            scope = "unknown"
        name = _PEP503.sub("-", name_match.group(1)).lower()
        _merge(rows, "pypi", name, version, scope)


def _requirements_packages(path: Path, rows: dict[tuple[str, str, str], str]) -> None:
    raw = _read(path)
    if raw is None:
        return
    stem = path.stem.casefold()
    scope = "development" if re.search(r"(?:^|[-_.])(dev|test|lint|docs|ci)(?:$|[-_.])", stem) else "runtime"
    for line in raw.splitlines():
        if ";" in line:
            continue  # 조건식은 대상 호스트에서 참인지 확인할 수 없다.
        match = _REQ.match(line)
        if match:
            name = _PEP503.sub("-", match.group(1)).lower()
            _merge(rows, "pypi", name, _exact_version(match.group(2)), scope)


def _cargo_packages(path: Path, rows: dict[tuple[str, str, str], str]) -> None:
    raw = _read(path)
    if raw is None:
        return
    blocks = re.split(r"(?m)^\[\[package\]\]\s*$", raw)[1:]
    if not blocks:
        raise ProjectScanIncomplete("Cargo 잠금 파일을 해석하지 못했다")
    for block in blocks:
        name = re.search(r"(?m)^name\s*=\s*[\"']([^\"']+)[\"']\s*$", block)
        version = re.search(r"(?m)^version\s*=\s*[\"']([^\"']+)[\"']\s*$", block)
        source_info = re.search(r"(?m)^source\s*=\s*[\"']([^\"']+)[\"']\s*$", block)
        # Workspace/path packages have no registry source and are not third-party libraries.
        if source_info and name and version:
            _merge(rows, "cargo", name.group(1), _exact_version(version.group(1)), "unknown")


def _composer_packages(path: Path, rows: dict[tuple[str, str, str], str]) -> None:
    raw = _read(path)
    if raw is None:
        return
    try:
        lock = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise ProjectScanIncomplete("Composer 잠금 파일을 해석하지 못했다") from exc
    for section, scope in (("packages", "runtime"), ("packages-dev", "development")):
        packages = lock.get(section, [])
        if not isinstance(packages, list):
            raise ProjectScanIncomplete("Composer 잠금 파일의 패키지 목록이 올바르지 않다")
        for package in packages:
            if isinstance(package, dict):
                _merge(rows, "composer", str(package.get("name", "")).lower(),
                       _exact_version(package.get("version")), scope)


def _nuget_packages(path: Path, rows: dict[tuple[str, str, str], str]) -> None:
    raw = _read(path)
    if raw is None:
        return
    try:
        lock = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise ProjectScanIncomplete("NuGet 잠금 파일을 해석하지 못했다") from exc
    frameworks = lock.get("dependencies", {})
    if not isinstance(frameworks, dict):
        raise ProjectScanIncomplete("NuGet 잠금 파일의 의존성 목록이 올바르지 않다")
    for packages in frameworks.values():
        if not isinstance(packages, dict):
            continue
        for name, package in packages.items():
            if isinstance(package, dict):
                version = package.get("resolved") or package.get("resolvedVersion")
                _merge(rows, "nuget", str(name).lower(), _exact_version(version), "unknown")


def _ruby_packages(path: Path, rows: dict[tuple[str, str, str], str]) -> None:
    raw = _read(path)
    if raw is None:
        return
    found_specs = False
    in_specs = False
    for line in raw.splitlines():
        if line == "  specs:":
            in_specs = True
            found_specs = True
            continue
        if in_specs and line and not line.startswith("    "):
            in_specs = False
        if in_specs:
            match = re.match(r"^    ([A-Za-z0-9][A-Za-z0-9_.-]*) \(([^)]+)\)$", line)
            if match:
                _merge(rows, "rubygems", match.group(1).lower(),
                       _exact_version(match.group(2)), "unknown")
    if not found_specs:
        raise ProjectScanIncomplete("Gem 잠금 파일을 해석하지 못했다")


def _gradle_packages(path: Path, rows: dict[tuple[str, str, str], str]) -> None:
    raw = _read(path)
    if raw is None:
        return
    for line in raw.splitlines():
        value = line.strip()
        if not value or value.startswith("#") or "=" not in value:
            continue
        coordinate, configurations = value.split("=", 1)
        parts = coordinate.split(":")
        if len(parts) < 3:
            continue
        package_name = ":".join(parts[:-1])
        version = _exact_version(parts[-1])
        scopes = [item.strip().casefold() for item in configurations.split(",") if item.strip()]
        if scopes and all(item.startswith(("test", "dev", "development", "androidtest")) for item in scopes):
            scope = "development"
        elif any(any(marker in item for marker in ("runtimeclasspath", "compileclasspath",
                                                     "runtimeonly", "implementation", "api")) for item in scopes):
            scope = "runtime"
        else:
            scope = "unknown"
        _merge(rows, "maven", package_name, version, scope)


class ProjectDependencyCollector(SoftwareCollector):
    """Lockfile를 찾아 npm·PyPI 의존성을 한 번에 수집한다."""

    source = "project_dependencies"

    def __init__(self, roots: list[str] | None = None):
        self._roots = list(roots) if roots is not None else default_project_scan_roots()
        self._configured = roots is not None

    def _run(self) -> list[Path]:
        if self._configured and any(not Path(root).expanduser().is_dir() for root in self._roots):
            raise ProjectScanIncomplete("설정한 프로젝트 스캔 경로를 찾지 못했다")
        return _project_files(self._roots)

    def _parse(self, raw: Any) -> list[PackageRecord]:
        rows: dict[tuple[str, str, str], str] = {}
        for path in raw:
            name = path.name.casefold()
            if name in {"package-lock.json", "npm-shrinkwrap.json"}:
                _npm_packages(path, rows)
            elif name == "pipfile.lock":
                _pipfile_packages(path, rows)
            elif name == "poetry.lock":
                _poetry_packages(path, rows)
            elif name == "cargo.lock":
                _cargo_packages(path, rows)
            elif name == "composer.lock":
                _composer_packages(path, rows)
            elif name == "packages.lock.json":
                _nuget_packages(path, rows)
            elif name == "gemfile.lock":
                _ruby_packages(path, rows)
            elif name == "gradle.lockfile":
                _gradle_packages(path, rows)
            else:
                _requirements_packages(path, rows)
            if len(rows) > _MAX_PACKAGES:
                raise ProjectScanIncomplete("프로젝트 의존성 수 한도에 도달했다")
        return [PackageRecord(source, name, version, package_type="library", dependency_scope=scope)
                for (source, name, version), scope in sorted(rows.items())]
