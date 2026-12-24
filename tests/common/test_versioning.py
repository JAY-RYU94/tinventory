import pytest

from swinventory.common.versioning import compare_versions, latest_kernel, latest_version, parse_kernel, version_key


def test_numeric_tokens_compare_as_numbers_not_strings():
    assert compare_versions("5.15.0-100-generic", "5.15.0-91-generic") == 1
    assert compare_versions("5.15.0-91-generic", "5.15.0-100-generic") == -1


def test_equal_versions():
    assert compare_versions("5.15.0-91-generic", "5.15.0-91-generic") == 0


def test_rpm_style_release():
    assert compare_versions("5.14.0-362.8.1.el9_3.x86_64", "5.14.0-427.13.1.el9_4.x86_64") == -1


def test_longer_version_with_same_prefix_is_newer():
    assert compare_versions("10.0.22631.3085", "10.0.22631") == 1


def test_windows_build_numbers():
    assert compare_versions("10.0.22631.3085", "10.0.22631.3155") == -1


@pytest.mark.parametrize("a, b, expected", [
    ("1:3.2.2-6.el9", "3.2.2", 1),
    ("32:9.16.23-18.el9", "9.18", -1),
    ("9.18", "32:9.16.23-18.el9", 1),
    ("1:3.2.2", "3.2.2", 0),
    ("1:3.0.7", "2:1.1.1", -1),
    ("1:3.0.7-27.el9", "1:3.2.2", -1),
    ("0:9.0", "1:1.0", -1),
])
def test_epoch_counts_only_when_both_versions_have_one(a, b, expected):
    assert compare_versions(a, b) == expected


def test_versions_sort_by_epoch_first_and_a_missing_epoch_is_zero():
    assert sorted(["1:3.2.2", "2:1.0", "9.0", "0:9.1", "1:3.10"], key=version_key) == ["9.0", "0:9.1", "1:3.2.2", "1:3.10", "2:1.0"]


def test_latest_version():
    assert latest_version(["5.15.0-91-generic", "5.15.0-100-generic", "5.4.0-1-generic"]) == "5.15.0-100-generic"
    assert latest_version([]) is None


@pytest.mark.parametrize("release, numbers, flavor", [
    ("5.15.0-91-generic", (5, 15, 0, 91), ("generic",)),
    ("5.15.0-1060-azure-fde", (5, 15, 0, 1060), ("azure", "fde")),
    ("5.14.0-427.13.1.el9_4.x86_64", (5, 14, 0, 427, 13, 1), ()),
    ("5.14.0-427.13.1.el9_4.aarch64+64k", (5, 14, 0, 427, 13, 1), ("64k",)),
    ("5.14.0-427.13.1.el9_4.x86_64+rt", (5, 14, 0, 427, 13, 1), ("rt",)),
    ("5.14.0-284.11.1.rt14.296.el9_2.x86_64", (5, 14, 0, 284, 11, 1, 296), ("rt",)),
    ("5.15.0-205.149.5.1.el9uek.x86_64", (5, 15, 0, 205, 149, 5, 1), ("uek",)),
    ("6.8.9-1.el9.elrepo.x86_64", (6, 8, 9, 1), ("elrepo",)),
    ("6.1.90-99.173.amzn2023.x86_64", (6, 1, 90, 99, 173), ()),
    ("6.1.0-18-cloud-amd64", (6, 1, 0, 18), ("cloud",)),
    ("6.1.0-0.deb11.17-amd64", (6, 1, 0, 0, 17), ()),
    ("6.12.41+deb13-amd64", (6, 12, 41), ()),
    ("6.6.13+bpo-amd64", (6, 6, 13), ()),
    ("5.15.146.1-microsoft-standard-WSL2", (5, 15, 146, 1), ("microsoft", "standard", "wsl")),
    ("10.0.20348.2322", (10, 0, 20348, 2322), ()),
    ("", (), ()),
])
def test_kernel_release_is_split_into_numbers_and_flavor(release, numbers, flavor):
    assert parse_kernel(release) == (numbers, flavor)


@pytest.mark.parametrize("arch", ["x86_64", "i686", "aarch64", "ppc64le", "s390x", "riscv64", "amd64", "arm64", "armmp", "powerpc64le"])
def test_the_architecture_is_neither_a_number_nor_a_flavor(arch):
    assert parse_kernel(f"5.14.0-427.el9.{arch}") == parse_kernel(f"5.14.0-427-{arch}") == ((5, 14, 0, 427), ())


@pytest.mark.parametrize("running, installed, latest", [
    ("5.15.0-91-generic", ["5.15.0-91-generic", "5.15.0-100-generic", "5.15.0-1060-aws", "5.15.0-105-lowlatency"], "5.15.0-100-generic"),
    ("5.14.0-427.el9.x86_64", ["5.15.0-205.149.5.1.el9uek.x86_64", "5.14.0-427.13.1.el9_4.x86_64", "5.14.0-427.el9.x86_64"], "5.14.0-427.13.1.el9_4.x86_64"),
    ("5.15.0-205.149.5.1.el9uek.x86_64", ["5.14.0-503.14.1.el9_5.x86_64", "5.15.0-205.149.5.1.el9uek.x86_64"], "5.15.0-205.149.5.1.el9uek.x86_64"),
    ("6.1.0-21-amd64", ["6.1.0-21-amd64", "6.12.41+deb13-amd64"], "6.12.41+deb13-amd64"),
    ("6.6.30", ["5.10.0-28-amd64"], "6.6.30"),
    ("6.18.44-custom", [], "6.18.44-custom"),
])
def test_latest_kernel_stays_within_the_running_flavor(running, installed, latest):
    assert latest_kernel(running, installed) == latest
