"""잠금 파일 해석. 규칙은 C# 에이전트와 함께 쓰는 contracts/lockfile-vectors.json 이 정한다."""
from __future__ import annotations

import base64
import json
import random
import time
from pathlib import Path

import pytest

from swinventory.agent.collectors import lockfiles
from swinventory.agent.collectors.lockfiles import Lockfile, LockfileError, is_lockfile, parse_lockfile
from swinventory.agent.collectors.project_dependencies import ProjectDependencyCollector
from tests.fakes import FakeDirectoryScanner

VECTORS = json.loads((Path(__file__).parents[2] / "contracts" / "lockfile-vectors.json").read_text(encoding="utf-8"))
FORMATS = ["package-lock.json", "npm-shrinkwrap.json", "Pipfile.lock", "poetry.lock", "Cargo.lock", "composer.lock",
           "packages.lock.json", "Gemfile.lock", "gradle.lockfile", "requirements.txt"]


def _content(value) -> str | bytes:
    if isinstance(value, list):
        return "".join(f"{line}\n" for line in value)
    if isinstance(value, dict):
        return base64.b64decode(value["base64"]) if "base64" in value else json.dumps(value["json"])
    return value


def _collect(files: dict, **kwargs):
    scanner = FakeDirectoryScanner({f"/srv/app/{path}": _content(body) for path, body in files.items()}, **kwargs)
    return ProjectDependencyCollector(scanner, ["/srv/app"]).collect()


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda case: case["name"])
def test_shared_vectors(case):
    result = _collect(case["files"])
    assert result.ok, result.error
    assert [[p.source, p.name, p.version, p.dependency_scope] for p in result.value] == case["packages"]
    assert {p.package_type for p in result.value} <= {"library"}
    assert result.warning == case["warning"]


def test_names_are_matched_without_case_and_unsupported_formats_are_ignored():
    assert all(is_lockfile(name) and is_lockfile(name.upper()) for name in FORMATS)
    assert is_lockfile("requirements-dev.txt") and is_lockfile("requirements_test.txt")
    # 해석하지 않는 형식이다. 워크스페이스 패키지를 가려낼 수 없으므로 이름도 보내지 않는다.
    assert not any(is_lockfile(name) for name in ("yarn.lock", "pnpm-lock.yaml", "uv.lock", "package.json", "requirements.in"))


def _npm(packages: dict) -> str:
    return json.dumps({"lockfileVersion": 3, "packages": packages})


@pytest.mark.parametrize("name, version, accepted", [
    ("a" * 256, "1.0.0", True), ("a" * 257, "1.0.0", False), ("left-pad", "1." + "0" * 126, True), ("left-pad", "1." + "0" * 127, False),
])
def test_overlong_names_and_versions_are_dropped_alone(name, version, accepted):
    packages, rejected = parse_lockfile(Lockfile("package-lock.json", _npm({
        f"node_modules/{name}": {"version": version}, "node_modules/ms": {"version": "2.1.3"}})))
    assert ("ms", "2.1.3") in [(p.name, p.version) for p in packages]
    assert (len(packages), rejected) == ((2, 0) if accepted else (1, 1))


@pytest.mark.parametrize("name, accepted", [("@scope/real.name~1!*'()", True), ('quo"te', False), ("back\\slash", False), ("\x7f", False)])
def test_names_use_only_characters_that_json_sends_as_they_are(name, accepted):
    """따옴표·역슬래시로 채운 이름은 전송할 때 두 배로 늘어난다. 항목 수가 한도 안이어도 본문이 서버의 한도를 넘어 수집 전체가 거절된다."""
    packages, rejected = parse_lockfile(Lockfile("package-lock.json", _npm({f"node_modules/{name}": {"version": "1.0.0"}})))
    assert (len(packages), rejected) == ((1, 0) if accepted else (0, 1))


@pytest.mark.parametrize("version, accepted", [
    ("1", True), ("v1.2.3", True), ("1.2.3rc1", True), ("1rc1", True), ("2.0.0-beta.1+build.5", True), ("1.0_1", True), ("1.0.post2", True),
    ("33.2.1-jre", True), ("1.16.7-x86_64-linux", True), ("", False), ("latest", False), ("1.", False), (">=1.0", False),
    ("1.0 ", False), ("1.0\n", False), ("1.x!", False), ("１.0", False), ("1.0-\u212a", False), ("1.0-é", False), ("dev-main", False),
])
def test_only_exact_versions_are_accepted(version, accepted):
    packages, rejected = parse_lockfile(Lockfile("package-lock.json", _npm({"node_modules/left-pad": {"version": version}})))
    assert (len(packages), rejected) == ((1, 0) if accepted else (0, 1))


def test_long_integers_are_not_converted():
    """Python 은 4300자리를 넘는 정수를 거절하거나(최신) 자릿수의 제곱만큼 시간을 쓴다(옛 버전). 쓰지 않는 숫자가 파일을 버리게 하지 않는다."""
    text = '{"lockfileVersion": %s, "packages": {"node_modules/ms": {"version": "2.1.3"}}}' % ("9" * 5000)
    assert [p.name for p in parse_lockfile(Lockfile("package-lock.json", text))[0]] == ["ms"]


@pytest.mark.parametrize("line", ["a==1\n", "a\n"])
def test_a_file_with_too_many_entries_is_refused(monkeypatch, line):
    """항목마다 객체를 만들므로 8 MiB 를 짧은 줄로 채운 파일 하나가 몇 초와 수백 MB 를 쓰게 된다."""
    monkeypatch.setattr(lockfiles, "_MAX_ENTRIES", 3)
    packages, rejected = parse_lockfile(Lockfile("requirements.txt", line * 3))
    assert len(packages) + rejected == 3
    with pytest.raises(LockfileError):
        parse_lockfile(Lockfile("requirements.txt", line * 4))


# 길이의 제곱으로 느려지면 수십 초, 비례하면 수십 밀리초가 걸리는 크기다.
_LONG = 60_000


@pytest.mark.parametrize("name, text", [
    ("package-lock.json", _npm({"node_modules/a": {"version": "1" + ".1" * _LONG + "!"}})),
    ("package-lock.json", _npm({"node_modules/" + "a/" * _LONG: {"version": "1.0"}})),
    ("package-lock.json", '{"lockfileVersion": 3, "n": ' + "1" * _LONG + "}"),
    ("package-lock.json", '{"a":' * _LONG),
    ("requirements.txt", "a==1" + ".1" * _LONG + "!"),
    ("requirements.txt", "a" + " " * _LONG + "!"),
    ("requirements.txt", "a[" + "b" * _LONG),
    ("requirements.txt", "a" * _LONG + "!"),
    ("requirements.txt", "a==1 " + "#" * _LONG),
    ("requirements.txt", "a==1 \\\n" * _LONG),
    ("requirements" + "-dev" * 60 + "x.txt", "a==1"),
    ("poetry.lock", "[[package]]\nname = \"" + "a" * _LONG),
    ("poetry.lock", "[[package]]\nname" + " " * _LONG),
    ("poetry.lock", "[[package]]\ngroups = [" + "\"" * _LONG),
    ("poetry.lock", "[[package]]\ngroups = [" * (_LONG // 10)),
    ("Cargo.lock", "[[package]]\n" * _LONG),
    ("Gemfile.lock", "GEM\n  specs:\n    " + "a" * _LONG + " (" * _LONG),
    ("gradle.lockfile", "a:" * _LONG + "=" + "," * _LONG),
])
def test_hostile_input_takes_time_proportional_to_its_length(name, text):
    started = time.perf_counter()
    try:
        parse_lockfile(Lockfile(name, text))
    except LockfileError:
        pass
    assert time.perf_counter() - started < 1.5


def test_random_structures_never_escape_as_unexpected_errors():
    """형식을 확인하지 않고 값을 쓰는 곳이 있으면 AttributeError·TypeError 로 드러난다."""
    rng = random.Random(20261224)
    keys = ["packages", "packages-dev", "dependencies", "default", "develop", "name", "version", "resolved", "dev", "link", "dist", "type",
            "path", "file", "node_modules/a", "a", "devDependencies"]

    def value(depth: int):
        kind = rng.randrange(8 if depth else 5)
        if kind >= 5:
            return ({rng.choice(keys): value(depth - 1) for _ in range(rng.randrange(4))} if kind > 5
                    else [value(depth - 1) for _ in range(rng.randrange(4))])
        return [None, True, 1, 1.5, rng.choice(["1.0", "file:x", "a", "==1.0", ""])][kind]

    parsed = 0
    for _ in range(4000):
        text, manifest = json.dumps(value(5)), json.dumps(value(3))
        for name in ("package-lock.json", "Pipfile.lock", "composer.lock", "packages.lock.json"):
            try:
                parse_lockfile(Lockfile(name, text, manifest))
                parsed += 1
            except LockfileError:
                pass
    assert parsed > 1000
