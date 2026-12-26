from __future__ import annotations

import pytest

from swinventory.agent.collectors.rhel import RPM_KERNEL_CMD, RPM_LIST_CMD, RhelKernel, RpmSoftware
from swinventory.agent.runtime.command import CommandResult
from tests.fakes import FakeCommandRunner

UNAME = ("uname", "-r")
OLD, NEW = "5.14.0-362.8.1.el9_3", "5.14.0-427.13.1.el9_4"


def packages(*rows: tuple[str, str, str, str]):
    out = "".join("\t".join(row) + "\n" for row in rows)
    result = RpmSoftware(FakeCommandRunner({RPM_LIST_CMD: CommandResult(0, out)})).collect()
    assert result.ok, result.error
    return result.value


def test_rpm_excludes_gpg_pubkey_and_keeps_multi_version_kernel():
    found = packages(
        ("bash", "0:5.1.8-6.el9_1", "x86_64", "bash-5.1.8-6.el9_1.src.rpm"),
        ("tool", "2:1.0-1.el9", "x86_64", "tool-1.0-1.el9.src.rpm"),
        ("kernel-core", OLD, "x86_64", f"kernel-{OLD}.src.rpm"),
        ("kernel-core", NEW, "x86_64", f"kernel-{NEW}.src.rpm"),
        ("gpg-pubkey", "5a6340b3-6229229e", "(none)", "(none)"),
    )
    assert [(p.name, p.version, p.arch) for p in found] == [
        ("bash", "5.1.8-6.el9_1", "x86_64"), ("tool", "2:1.0-1.el9", "x86_64"),
        ("kernel-core", OLD, "x86_64"), ("kernel-core", NEW, "x86_64"),
    ]
    assert RpmSoftware(FakeCommandRunner()).name == "software.rpm"


@pytest.mark.parametrize("evr, source_rpm, source", [
    ("2.34-100.el9", "glibc-2.34-100.el9.src.rpm", ("glibc", "2.34-100.el9")),
    ("9.2.10-1.el9", "python-setuptools_scm-9.2.10-1.el9.src.rpm", ("python-setuptools_scm", "9.2.10-1.el9")),
    ("21.3.1-1.el9", "python3-pip-21.3.1-1.el9.nosrc.rpm", ("python3-pip", "21.3.1-1.el9")),
    ("1.0-1", "(none)", ("", "")),
    ("1.0-1", "", ("", "")),
    ("1.0-1", "broken.src.rpm", ("", "")),
    ("1.0-1", "broken-1.src.rpm", ("", "")),
])
def test_rpm_source_comes_from_the_source_rpm_name(evr, source_rpm, source):
    package, = packages(("tool", evr, "x86_64", source_rpm))
    assert (package.source_name, package.source_version) == source


def test_rpm_source_version_keeps_the_epoch():
    """소스 rpm 이름에는 epoch 이 없다. 빠뜨리면 공지의 `1:3.0.7-28` 보다 언제나 옛 버전으로 비교된다."""
    found = packages(
        ("perl-Errno", "1.30-481.el9", "x86_64", "perl-5.32.1-481.el9.src.rpm"),  # 버전이 따로인 하위 패키지
        ("perl-libs", "4:5.32.1-481.el9", "x86_64", "perl-5.32.1-481.el9.src.rpm"),
        ("openssl-libs", "1:3.0.7-28.el9_4", "x86_64", "openssl-3.0.7-28.el9_4.src.rpm"),
        ("perl-Carp", "0:1.50-460.el9", "noarch", "perl-Carp-1.50-460.el9.src.rpm"),
        ("bind-dyndb", "32:11.9-1.el9", "x86_64", "bind-dyndb-ldap-11.10-1.el9.src.rpm"),  # 소스의 epoch 을 알 근거가 없다
    )
    assert {p.name: (p.source_name, p.source_version) for p in found} == {
        "perl-Errno": ("perl", "4:5.32.1-481.el9"), "perl-libs": ("perl", "4:5.32.1-481.el9"),
        "openssl-libs": ("openssl", "1:3.0.7-28.el9_4"), "perl-Carp": ("perl-Carp", "1.50-460.el9"),
        "bind-dyndb": ("bind-dyndb-ldap", "11.10-1.el9"),
    }


@pytest.mark.parametrize("installed, version", [
    pytest.param([("mod_ssl", "1:2.4.53-7.el9"), ("httpd-core", "2.4.53-7.el9"), ("httpd", "2.4.53-7.el9")], "2.4.53-7.el9",
                 id="하위 패키지에만 epoch 이 있다"),
    pytest.param([("httpd-core", "2.4.53-7.el9"), ("httpd", "1:2.4.53-7.el9")], "1:2.4.53-7.el9", id="소스와 이름이 같은 패키지에 있다"),
    pytest.param([("httpd-libs", "1:2.4.53-7.el9"), ("httpd-doc", "2.4.53-7.el9")], "1:2.4.53-7.el9", id="이름이 같은 패키지가 없다"),
    pytest.param([("mod_ssl", "1:2.4.53-7.el9"), ("httpd-core", "2.4.53-7.el9"), ("httpd-tools", "2.4.53-7.el9")], "2.4.53-7.el9",
                 id="이름이 같은 패키지가 없고 하나만 epoch 을 따로 갖는다"),
])
def test_rpm_source_epoch_follows_the_package_named_like_the_source(installed, version):
    """mod_ssl 의 epoch 을 소스의 것으로 보면 httpd 공지의 어떤 수정 버전보다도 새 버전이 되어 취약점이 모두 빠진다."""
    source_rpm = "httpd-2.4.53-7.el9.src.rpm"
    for order in (installed, installed[::-1]):  # rpm -qa 의 순서는 서버마다 다르다
        found = packages(*((name, evr, "x86_64", source_rpm) for name, evr in order))
        assert {(p.source_name, p.source_version) for p in found} == {("httpd", version)}


def test_rpm_output_in_another_shape_is_a_failure():
    result = RpmSoftware(FakeCommandRunner({RPM_LIST_CMD: CommandResult(0, "bash\t5.1.8-6.el9_1\tx86_64\n")})).collect()
    assert not result.ok and "bash" in result.error


def kernel(running: str, *packages: tuple[str, str], arch: str = "x86_64"):
    out = "".join(f"{name}\t{version}\t{arch}\n" for name, version in packages)
    result = RhelKernel(FakeCommandRunner({UNAME: CommandResult(0, f"{running}\n"), RPM_KERNEL_CMD: CommandResult(0, out)})).collect()
    assert result.ok, result.error
    return result.value


UEK_300, UEK_305 = "5.15.0-300.163.18.el9uek", "5.15.0-305.176.4.el9uek"
AMZN_6_1, AMZN_6_12 = "6.1.79-99.164.amzn2023", "6.12.20-23.97.amzn2023"


@pytest.mark.parametrize("running, packages, installed, reboot", [
    pytest.param(f"{OLD}.x86_64", [("kernel-core", OLD), ("kernel-core", NEW), ("kernel", OLD), ("kernel", NEW)],
                 [f"{OLD}.x86_64", f"{NEW}.x86_64"], True, id="새 커널이 있다"),
    pytest.param(f"{NEW}.x86_64", [("kernel-core", OLD), ("kernel-core", NEW)], [f"{OLD}.x86_64", f"{NEW}.x86_64"], False, id="최신을 실행 중"),
    pytest.param("3.10.0-1160.el7.x86_64", [("kernel", "3.10.0-1160.el7")], ["3.10.0-1160.el7.x86_64"], False, id="kernel 패키지뿐인 RHEL 7"),
    pytest.param(f"{AMZN_6_1}.x86_64", [("kernel", AMZN_6_1), ("kernel", "6.1.82-99.168.amzn2023")],
                 [f"{AMZN_6_1}.x86_64", "6.1.82-99.168.amzn2023.x86_64"], True, id="Amazon Linux 2023"),
    pytest.param(f"{AMZN_6_12}.x86_64", [("kernel", AMZN_6_1), ("kernel6.12", AMZN_6_12)],
                 [f"{AMZN_6_1}.x86_64", f"{AMZN_6_12}.x86_64"], False, id="Amazon Linux 2023 의 kernel6.12"),
    pytest.param(f"{UEK_300}.x86_64", [("kernel-core", NEW), ("kernel-uek-core", UEK_300), ("kernel-uek-core", UEK_305), ("kernel-uek", UEK_305)],
                 [f"{NEW}.x86_64", f"{UEK_300}.x86_64", f"{UEK_305}.x86_64"], True, id="Oracle UEK 의 새 커널"),
    pytest.param(f"{NEW}.x86_64", [("kernel-core", NEW), ("kernel-uek-core", UEK_305)],
                 [f"{NEW}.x86_64", f"{UEK_305}.x86_64"], False, id="UEK 가 있어도 기본 커널을 실행 중"),
    pytest.param("5.4.17-2136.330.7.1.el8uek.x86_64", [("kernel-uek", "5.4.17-2136.330.7.1.el8uek")],
                 ["5.4.17-2136.330.7.1.el8uek.x86_64"], False, id="kernel-uek 하나뿐인 UEK 6"),
    pytest.param(f"{OLD}.x86_64+rt", [("kernel-core", OLD), ("kernel-rt-core", OLD), ("kernel-rt-core", NEW), ("kernel-rt", NEW)],
                 [f"{OLD}.x86_64", f"{OLD}.x86_64+rt", f"{NEW}.x86_64+rt"], True, id="실시간 커널(기본 커널과 같은 소스)"),
    pytest.param(f"{OLD}.x86_64", [("kernel-uki-virt", OLD), ("kernel-modules-core", OLD), ("kernel-uki-virt", NEW)],
                 [f"{OLD}.x86_64", f"{NEW}.x86_64"], True, id="가상 머신용 통합 이미지만 있는 서버"),
    pytest.param("4.18.0-553.rt7.342.el8_10.x86_64", [("kernel-core", "4.18.0-553.5.1.el8_10"), ("kernel-rt-core", "4.18.0-553.rt7.342.el8_10")],
                 ["4.18.0-553.5.1.el8_10.x86_64", "4.18.0-553.rt7.342.el8_10.x86_64"], False, id="실시간 커널(버전에 .rt 가 있는 옛 형식)"),
    pytest.param("5.4.265-1.el7.elrepo.x86_64", [("kernel", "3.10.0-1160.el7"), ("kernel-lt", "5.4.265-1.el7.elrepo"), ("kernel-ml", "6.7.4-1.el7.elrepo")],
                 ["3.10.0-1160.el7.x86_64", "5.4.265-1.el7.elrepo.x86_64", "6.7.4-1.el7.elrepo.x86_64"], False, id="ELRepo"),
    pytest.param(f"{NEW}.x86_64", [("kernel-core", NEW), *((name, "9.9-1") for name in (
        "kernel-headers", "kernel-devel", "kernel-tools", "kernel-tools-libs", "kernel-modules", "kernel-modules-core", "kernel-uek-modules",
        "kernel-rt-modules-core", "kernel-rt-kvm", "kernel-uki-virt-addons", "kernel-debug-core", "kernel-srpm-macros",
        "kernel-livepatch-6.1.79-99.164", "kernel6.12-devel", "kernelshark"))],
        [f"{NEW}.x86_64"], False, id="커널 이미지가 아닌 패키지"),
    pytest.param(f"{UEK_300}.x86_64", [("kernel-core", NEW)], [f"{NEW}.x86_64"], None, id="실행 중 커널이 목록에 없다"),
    pytest.param("5.14.0-1.el9.x86_64", [], ["5.14.0-1.el9.x86_64"], None, id="커널 패키지가 없는 컨테이너"),
])
def test_reboot_is_decided_against_newer_kernels_of_the_same_package(running, packages, installed, reboot):
    result = kernel(running, *packages)
    assert (result.running, list(result.installed), result.reboot_required) == (running, installed, reboot)


@pytest.mark.parametrize("variant, arch", [("64k", "aarch64"), ("rt-64k", "aarch64"), ("kvm", "ppc64le")])
def test_variants_of_the_default_kernel_carry_their_name_in_uname(variant, arch):
    result = kernel(f"{OLD}.{arch}+{variant}", ("kernel-core", NEW), (f"kernel-{variant}-core", OLD), arch=arch)
    assert result.installed == (f"{NEW}.{arch}", f"{OLD}.{arch}+{variant}") and result.reboot_required is False


def test_kernels_are_listed_without_depending_on_messages():
    """`rpm -q 이름` 은 설치돼 있지 않으면 로캘마다 다른 문구를 내며 실패한다. `-qa` 는 빈 출력으로 성공한다."""
    assert RPM_KERNEL_CMD[:2] == ("rpm", "-qa") and RPM_KERNEL_CMD[-1] == "kernel*"


def test_rpm_real_error_is_failure():
    result = RhelKernel(FakeCommandRunner({
        UNAME: CommandResult(0, "5.14.0-1.el9.x86_64\n"),
        RPM_KERNEL_CMD: CommandResult(1, "", "error: cannot open Packages database\n"),
    })).collect()
    assert not result.ok and "cannot open" in result.error
