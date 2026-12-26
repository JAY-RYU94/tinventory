from __future__ import annotations

import shutil

import pytest

from swinventory.agent.collectors.debian import DPKG_KERNEL_CMD, DPKG_LIST_CMD, DebianKernel, DpkgSoftware
from swinventory.agent.runtime.command import CommandResult, SubprocessRunner
from tests.fakes import FakeCommandRunner

UNAME, BUILD = ("uname", "-r"), ("uname", "-v")
GENERIC = "5.15.0-91-generic"


def test_dpkg_reports_names_versions_and_sources():
    out = (
        "bash\t5.1-6ubuntu1\tamd64\tii \tbash\t5.1-6ubuntu1\t\n"
        "libc6\t2.35-0ubuntu3.6\tamd64\tii \tglibc\t2.35-0ubuntu3.6\t\n"
    )
    collector = DpkgSoftware(FakeCommandRunner({DPKG_LIST_CMD: CommandResult(0, out)}))
    result = collector.collect()
    assert collector.name == "software.dpkg" and result.ok
    assert [(p.source, p.name, p.version, p.arch, p.source_name, p.source_version) for p in result.value] == [
        ("dpkg", "bash", "5.1-6ubuntu1", "amd64", "bash", "5.1-6ubuntu1"),
        ("dpkg", "libc6", "2.35-0ubuntu3.6", "amd64", "glibc", "2.35-0ubuntu3.6"),
    ]


# 첫 글자는 원하는 상태(보류 h 등), 둘째 글자가 실제 상태다.
INSTALLED = ["ii ", "hi ", "ri ", "iU ", "iF ", "iFR", "iW ", "it "]  # 업그레이드 중이거나 설정에 실패해도 새 파일은 풀려 있다
NOT_INSTALLED = ["rc ", "pc ", "un ", "pn ", "iH ", "ic ", "", "i"]


@pytest.mark.parametrize("status, installed", [*((s, True) for s in INSTALLED), *((s, False) for s in NOT_INSTALLED)])
def test_dpkg_state_decides_what_is_installed(status, installed):
    packages = CommandResult(0, f"tool\t1.0\tall\t{status}\ttool\t1.0\t\n")
    assert bool(DpkgSoftware(FakeCommandRunner({DPKG_LIST_CMD: packages})).collect().value) is installed
    kernels = CommandResult(0, f"linux-image-{GENERIC}\t5.15.0-91.101\t{status}\n")
    assert (kernel_result(GENERIC, kernels).value.reboot_required is False) is installed


@pytest.mark.skipif(shutil.which("dpkg-query") is None, reason="dpkg 가 없는 환경")
def test_real_dpkg_query_output(tmp_path, monkeypatch):
    """진짜 dpkg-query 로 출력 형식과 상태 문자를 확인한다."""
    states = {"done": "installed", "half": "half-configured", "unpacked": "unpacked", "waiting": "triggers-awaited",
              "pending": "triggers-pending", "broken": "half-installed", "removed": "config-files"}
    extra = {"triggers-awaited": "Triggers-Awaited: pending\n", "triggers-pending": "Triggers-Pending: /usr/share/x\n"}
    paragraphs = [
        f"Package: {name}\nStatus: install ok {state}\nMaintainer: t <t@example.com>\nArchitecture: amd64\n"
        f"Source: src-{name} (1.0-1)\nVersion: 1.0-1+b1\n{extra.get(state, '')}Description: t\n"
        for name, state in {**states, f"linux-image-{GENERIC}": "installed", "linux-image-5.15.0-100-generic": "half-configured"}.items()
    ]
    (tmp_path / "info").mkdir()
    (tmp_path / "updates").mkdir()
    (tmp_path / "status").write_text("\n".join(paragraphs), encoding="utf-8")
    monkeypatch.setenv("DPKG_ADMINDIR", str(tmp_path))

    packages = DpkgSoftware(SubprocessRunner()).collect().value
    assert {p.name for p in packages if "linux" not in p.name} == {"done", "half", "unpacked", "waiting", "pending"}
    assert {(p.version, p.arch, p.source_name.partition("-")[0], p.source_version) for p in packages} == {("1.0-1+b1", "amd64", "src", "1.0-1")}

    kernel = kernel_result(GENERIC, SubprocessRunner().run(DPKG_KERNEL_CMD), "#1 SMP Debian 1.0-1 (2023-07-14)").value
    assert set(kernel.installed) == {GENERIC, "5.15.0-100-generic"} and kernel.reboot_required is True

    (tmp_path / "status").write_text(paragraphs[0], encoding="utf-8")
    nothing = SubprocessRunner().run(DPKG_KERNEL_CMD)
    assert (nothing.returncode, nothing.stdout) == (1, "")


@pytest.mark.parametrize("output", ["bash\t5.1\n", "bash\t5.1\tamd64\tii \n"])
def test_dpkg_output_in_another_shape_is_a_failure(output):
    result = DpkgSoftware(FakeCommandRunner({DPKG_LIST_CMD: CommandResult(0, output)})).collect()
    assert not result.ok and repr(output.rstrip("\n")) in result.error  # 어느 줄인지 알려 준다


def test_dpkg_failure_is_reported_not_raised():
    res = DpkgSoftware(FakeCommandRunner({})).collect()  # dpkg-query 없음
    assert not res.ok and res.value is None and res.error


def kernel_result(running: str, packages: CommandResult, build: str = "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023"):
    return DebianKernel(FakeCommandRunner({UNAME: CommandResult(0, f"{running}\n"), BUILD: CommandResult(0, f"{build}\n"),
                                           DPKG_KERNEL_CMD: packages})).collect()


@pytest.mark.parametrize("running, packages, installed, reboot", [
    pytest.param(GENERIC, [GENERIC, "5.15.0-100-generic", "generic"], [GENERIC, "5.15.0-100-generic"], True, id="새 커널이 있다"),
    pytest.param("5.15.0-100-generic", [GENERIC, "5.15.0-100-generic"], [GENERIC, "5.15.0-100-generic"], False, id="최신을 실행 중"),
    pytest.param("6.1.0-28-amd64", ["6.1.0-28-amd64", "6.1.0-28-amd64-dbg"], ["6.1.0-28-amd64"], False, id="Debian 디버그 기호"),
    pytest.param(GENERIC, [GENERIC, f"{GENERIC}-dbgsym", f"unsigned-{GENERIC}-dbgsym"], [GENERIC], False, id="Ubuntu 디버그 기호"),
    pytest.param("6.1.0-28-amd64", ["6.1.0-28-amd64", "6.1.0-28-amd64-unsigned"], ["6.1.0-28-amd64"], False, id="Debian 서명 없는 패키지"),
    pytest.param(GENERIC, [f"unsigned-{GENERIC}", "unsigned-5.15.0-100-generic"], [GENERIC, "5.15.0-100-generic"], True, id="Ubuntu 서명 없는 패키지"),
    pytest.param("6.8.0-49-generic", ["6.8.0-49-generic", "6.8.0-1018-aws"], ["6.8.0-49-generic", "6.8.0-1018-aws"], False, id="번호 체계가 다른 계열"),
    pytest.param("6.8.0-1017-aws", ["6.8.0-49-generic", "6.8.0-1017-aws", "6.8.0-1018-aws"],
                 ["6.8.0-49-generic", "6.8.0-1017-aws", "6.8.0-1018-aws"], True, id="같은 계열의 새 커널"),
    pytest.param("6.12.38+deb13-amd64", ["6.12.38+deb13-amd64", "6.12.38+deb13-cloud-amd64", "6.12.43+deb13-rt-amd64"],
                 ["6.12.38+deb13-amd64", "6.12.38+deb13-cloud-amd64", "6.12.43+deb13-rt-amd64"], False, id="Debian 13 의 다른 계열"),
    pytest.param("6.1.0-0.deb11.13-amd64", ["5.10.0-28-amd64", "6.1.0-0.deb11.13-amd64", "6.1.0-0.deb11.21-amd64"],
                 ["5.10.0-28-amd64", "6.1.0-0.deb11.13-amd64", "6.1.0-0.deb11.21-amd64"], True, id="Debian 백포트"),
    pytest.param("6.8.4-2-pve", ["6.1.0-28-amd64"], ["6.1.0-28-amd64"], None, id="실행 중 커널이 목록에 없다"),
])
def test_reboot_is_decided_against_newer_kernels_of_the_same_flavor(running, packages, installed, reboot):
    result = kernel_result(running, CommandResult(0, "".join(f"linux-image-{package}\t1.0\tii \n" for package in packages))).value
    assert (result.running, list(result.installed), result.reboot_required) == (running, installed, reboot)


@pytest.mark.parametrize("build, reboot", [
    pytest.param("#1 SMP PREEMPT_DYNAMIC Debian 6.1.38-1 (2023-07-14)", True, id="새 이미지로 부팅하기 전"),
    pytest.param("#1 SMP PREEMPT_DYNAMIC Debian 6.1.38-2 (2023-07-27)", False, id="부팅한 뒤"),
    pytest.param("#1 SMP PREEMPT_DYNAMIC Debian 6.1.38-10 (2023-08-30)", False, id="옛 버전으로 되돌렸다"),
    pytest.param("#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023", False, id="패키지 버전을 적지 않는 배포판"),
])
def test_reboot_is_required_after_an_update_that_keeps_the_kernel_name(build, reboot):
    """Debian 은 ABI 가 그대로면 이름이 같은 패키지로 새 커널을 낸다. 실제로 6.1.0-10-amd64 가 6.1.38-1 에서 6.1.38-2 로 바뀌었다."""
    packages = "linux-image-6.1.0-10-amd64\t6.1.38-2\tii \nlinux-image-6.4.0-0.deb12.2-cloud-amd64\t6.4.4-3~bpo12+1\tii \n"
    result = kernel_result("6.1.0-10-amd64", CommandResult(0, packages), build).value
    assert result.reboot_required is reboot and len(result.installed) == 2


@pytest.mark.parametrize("message", ["dpkg-query: no packages found matching linux-image-*\n",
                                     "dpkg-query: linux-image-* 패턴에 맞는 패키지가 없습니다\n"])
def test_container_without_linux_image_reports_running_kernel_only(message):
    """커널이 호스트의 것이라 재부팅이 필요한지 판정할 수 없다. 안내 문구는 로캘마다 달라 종료 코드로 구분한다."""
    res = kernel_result("6.5.0-1-generic", CommandResult(1, "", message))
    assert res.ok
    assert (res.value.running, res.value.installed, res.value.reboot_required) == ("6.5.0-1-generic", ("6.5.0-1-generic",), None)


def test_other_dpkg_failure_is_a_real_failure():
    res = kernel_result("6.5.0-1-generic", CommandResult(2, "", "dpkg-query: database corrupted"))
    assert not res.ok and "corrupted" in res.error


def test_a_meta_package_with_a_number_is_not_an_installed_kernel():
    packages = "linux-image-6.1.0-0.deb11.21-amd64\t6.1.90-1~deb11u1\tii \nlinux-image-6.1-amd64\t6.1.90-1~deb11u1\tii \n"
    assert kernel_result("6.1.0-0.deb11.21-amd64", CommandResult(0, packages)).value.installed == ("6.1.0-0.deb11.21-amd64",)


def test_empty_uname_is_a_failure():
    assert not kernel_result("", CommandResult(1)).ok


def test_the_kernel_source_behind_a_signed_image_is_reported():
    """서명한 이미지의 소스는 서명용이고 버전도 다르다. 커널 소스가 하나로 적혀 있을 때만 그것을 쓴다."""
    raw = ("linux-image-6.1.0-21-amd64\t6.1.90-1\tamd64\tii \tlinux-signed-amd64\t6.1.90+1\tlinux (= 6.1.90-1)\n"
           "linux-image-6.8.0-1014-aws\t6.8.0-1014.15\tamd64\tii \tlinux-signed-aws\t6.8.0-1014.15\tgcc-13 (= 13.2.0-23ubuntu4),\n linux-aws (= 6.8.0-1014.15)\n"
           "linux-image-6.2.0-other\t6.2+1\tamd64\tii \tlinux-signed\t6.2+1\tlinux (= 6.2), linux-oem (= 6.3)\n"
           "linux-image-generic\t7\tamd64\tii \tlinux-signed\t7\tlinux (= 7.0)\n"
           "docker.io\t20.10.24\tamd64\tii \tdocker.io\t20.10.24\tgolang-1.19 (= 1.19.8-2),\n linux (= 1.0)\n")
    result = DpkgSoftware(FakeCommandRunner({DPKG_LIST_CMD: CommandResult(0, raw)})).collect()
    assert result.ok, result.error
    assert [(p.source_name, p.source_version) for p in result.value] == [
        ("linux", "6.1.90-1"), ("linux-aws", "6.8.0-1014.15"), ("linux-signed", "6.2+1"), ("linux-signed", "7"), ("docker.io", "20.10.24")]
    assert "${Built-Using}" in DPKG_LIST_CMD[-1]
