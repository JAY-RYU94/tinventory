"""검증 스크립트 자체의 시험. 확인하지 못한 것을 통과로 끝내는 스크립트는 고장 나도 아무도 모른다.

dotnet 과 docker 만 대역으로 바꾸고 스크립트는 그대로 돌린다. 실제 결함 주입은 오래 걸려 CI 에서 돌지 않으므로,
결함 목록이 지금 코드와 맞는지는 여기서 본다.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def bash(tmp_path):
    """대역을 앞세운 PATH 로 저장소에서 스크립트를 돌린다."""
    def run(stubs: dict[str, str], script: Path, *args: str):
        for name, body in stubs.items():
            stub = tmp_path / "bin" / name
            stub.parent.mkdir(exist_ok=True)
            stub.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
            stub.chmod(0o755)
        env = {**os.environ, "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}", "TMPDIR": str(tmp_path)}
        done = subprocess.run(["bash", str(script), *args], cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8", timeout=300)
        return done.returncode, done.stdout + done.stderr
    return run


@pytest.fixture
def inject(bash):
    """결함 주입을 돌린다. 기준 시험, 결함을 넣은 빌드와 시험이 끝나는 종료 코드를 정한다."""
    def run(baseline: int, build: int, test: int, only: str = ""):
        dotnet = f'case "$*" in *--no-build*) exit {test} ;; build*) exit {build} ;; test*) echo Passed!; exit {baseline} ;; esac'
        stubs = {"dotnet": dotnet, "timeout": 'shift; exec "$@"'}   # timeout 은 macOS 에 없다
        return bash(stubs, ROOT / "windows-agent/mutation.sh", "--local", only)
    return run


def test_every_listed_fault_still_fits_the_code(inject):
    code, output = inject(baseline=0, build=0, test=1)
    assert "적용안됨" not in output, "\n".join(line for line in output.splitlines() if "적용안됨" in line)
    assert code == 0, output


@pytest.mark.parametrize("results, only, said", [
    ((1, 0, 1), "", "시작하지 않는다"),   # 이미 실패하는 시험은 어떤 결함도 잡은 것처럼 보인다
    ((0, 0, 0), "TLS: 어떤", "살아남음"),
    ((0, 1, 1), "TLS: 어떤", "적용안됨"),
    ((0, 0, 1), "없는 이름", "결함 0 개"),
])
def test_a_fault_injection_that_proves_nothing_fails(inject, results, only, said):
    code, output = inject(*results, only)
    assert code == 1 and said in output and "잡힘 " not in output, output


@pytest.mark.parametrize("body, code", [
    ('check "된다" true\ncompleted=1', 0),
    ('check "안 된다" false\ncheck "된다" true\ncompleted=1', 1),
    ('exits 1 "없다" grep x /no/such/file\ncompleted=1', 1),   # grep 이 읽지 못한 것(2)은 "없다"가 아니다
    ('check "된다" true\nfalse\ncompleted=1', 1),
    ('check "된다" true\nexit 0', 1),
])
def test_an_end_to_end_run_passes_only_if_every_check_ran_and_passed(bash, tmp_path, body, code):
    script = tmp_path / "e2e.sh"
    script.write_text(f". {ROOT}/scripts/e2e_lib.sh\n{body}\n", encoding="utf-8")
    got, output = bash({"docker": ""}, script)
    assert got == code and "통과 " in output, output
