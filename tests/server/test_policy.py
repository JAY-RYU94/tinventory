import csv
import io
import json
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from swinventory.common.models import OsInfo
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.policy import KernelPolicy, KernelPolicyStore, PolicyError
from swinventory.server.repo.migrations.m0300_kernel_policy_targets import KernelPolicyTargets
from swinventory.server.timeutil import normalize_ts
from tests.server.conftest import make_snapshot

ING, RD, AD = ({"Authorization": f"Bearer {t}"} for t in ("ing", "rd", "adm"))

# 에이전트가 보내는 (계열, 이름, 버전)
UBUNTU_22, UBUNTU_24 = ("debian", "Ubuntu 22.04.5 LTS", "22.04"), ("debian", "Ubuntu 24.04.1 LTS", "24.04")
DEBIAN_12, DEBIAN_SID = ("debian", "Debian GNU/Linux 12 (bookworm)", "12"), ("debian", "Debian GNU/Linux trixie/sid", "")
RHEL_8, ALMA_8 = ("rhel", "Red Hat Enterprise Linux 8.10 (Ootpa)", "8.10"), ("rhel", "AlmaLinux 8.10 (Cerulean Leopard)", "8.10")
ROCKY_9, ORACLE_9 = ("rhel", "Rocky Linux 9.4 (Blue Onyx)", "9.4"), ("rhel", "Oracle Linux Server 9.4", "9.4")
WINDOWS_2019, WINDOWS_2022 = ("windows", "Windows Server 2019 Standard", "1809"), ("windows", "Windows Server 2022 Datacenter", "21H2")
WINDOWS_2012, WINDOWS_2012_R2 = ("windows", "Windows Server 2012 Standard", "9200"), ("windows", "Windows Server 2012 R2 Standard", "9600")


def policy(*rules):
    return KernelPolicy.from_dicts([{"os": os, "min_kernel": minimum} for os, minimum in rules])


def host(os, running):
    return {**dict(zip(("os_family", "os_name", "os_version"), os)), "running": running}


# --- 규칙 고르기 -----------------------------------------------------------

def test_the_most_specific_rule_applies():
    """버전을 자세히 적은 규칙이 먼저고, 같은 버전이면 배포판 이름이 계열보다 먼저다. 적은 순서는 상관없다."""
    general_first = ["*", "rhel", "rocky", "rhel:9", "rocky:9", "rhel:9.4", "rocky:9.4"]
    for known in range(1, len(general_first) + 1):
        rules = [(os, "5.14") for os in general_first[:known]]
        for ordered in (rules, rules[::-1]):
            assert policy(*ordered).evaluate(host(ROCKY_9, "5.14.0-427.el9.x86_64")).rule == general_first[known - 1]


MIXED = policy(("rhel:8", "4.18.0-553"), ("rhel:9", "5.14.0-427"), ("ubuntu:22.04", "5.15.0-100"), ("Ubuntu:24.4", "6.8.0-31"), ("debian:12", "6.1.0-18"),
               ("windows:2019", "10.0.17763.5458"), ("windows:2022", "10.0.20348.2322"), ("windows:2012", "6.2.9200.24710"), ("windows:2012r2", "6.3.9600.21813"))


@pytest.mark.parametrize("os, running, rule, compliant", [
    (RHEL_8, "4.18.0-553.5.1.el8_10.x86_64", "rhel:8", True),
    (ALMA_8, "4.18.0-513.24.1.el8_9.x86_64", "rhel:8", False),
    (ROCKY_9, "5.14.0-362.8.1.el9_3.x86_64", "rhel:9", False),
    (ROCKY_9, "5.14.0-503.14.1.el9_5.x86_64", "rhel:9", True),
    (UBUNTU_22, "5.15.0-99-generic", "ubuntu:22.04", False),
    (UBUNTU_22, "5.15.0-100-generic", "ubuntu:22.04", True),
    (UBUNTU_24, "6.8.0-30-generic", "ubuntu:24.4", False),
    (("debian", "Ubuntu", "22.04"), "5.15.0-99-generic", "ubuntu:22.04", False),     # 이름에 버전을 적지 않은 이미지
    (DEBIAN_12, "6.1.0-9-amd64", "debian:12", False),
    (DEBIAN_12, "6.1.0-21-cloud-amd64", "debian:12", True),
    (DEBIAN_SID, "6.1.0-21-amd64", None, None),
    (WINDOWS_2019, "10.0.17763.5458", "windows:2019", True),
    (WINDOWS_2022, "10.0.20348.2113", "windows:2022", False),
    (WINDOWS_2012, "6.2.9200.24710", "windows:2012", True),
    (WINDOWS_2012_R2, "6.3.9600.21620", "windows:2012r2", False),
])
def test_each_release_is_judged_by_its_own_rule(os, running, rule, compliant):
    verdict = MIXED.evaluate(host(os, running))
    assert (verdict.rule, verdict.compliant) == (rule, compliant)


@pytest.mark.parametrize("base, r2, minimum, running", [
    ("windows:2012", "windows:2012r2", "6.2.9200.24710", (WINDOWS_2012_R2, "6.3.9600.17031")),
    ("windows:2008", "windows:2008r2", "6.0.6003.22000", (("windows", "Windows Server 2008 R2 Enterprise", "7601"), "6.1.7601.17514")),
])
def test_r2_is_another_windows_not_a_later_patch(base, r2, minimum, running):
    """2012 의 기준으로 2012 R2 를 보면 빌드 번호가 늘 커서 한 번도 패치하지 않은 서버까지 준수가 된다."""
    assert policy((base, minimum)).evaluate(host(*running)) == (None, None, None)
    assert policy((base, minimum), ("windows", "6.3.9600.20000")).evaluate(host(*running)).rule == "windows"
    assert policy((base, minimum), (r2, running[1])).evaluate(host(*running)) == (r2, running[1], True)
    assert policy((r2, running[1])).evaluate(host(("windows", running[0][1].replace(" R2", ""), ""), minimum)).rule is None


def test_a_windows_client_release_covers_its_long_term_editions():
    ltsc = ("windows", "Windows 10 Enterprise LTSC 2021", "21H2")
    assert policy(("windows:10", "10.0.19044.4000")).evaluate(host(ltsc, "10.0.19044.3930")) == ("windows:10", "10.0.19044.4000", False)


OWN_NUMBERING = [
    (UBUNTU_22, "5.15.0-1004-aws"), (UBUNTU_22, "5.15.0-1060-azure-fde"), (UBUNTU_22, "5.15.0-1037-realtime"), (UBUNTU_22, "5.15.0-1040-nvidia-lowlatency"),
    (UBUNTU_22, "6.6.12-linuxkit"), (DEBIAN_12, "6.5.13-5-pve"), (DEBIAN_12, "6.1.0-18-rt-amd64"),
    (ORACLE_9, "5.15.0-205.149.5.1.el9uek.x86_64"), (ROCKY_9, "6.8.9-1.el9.elrepo.x86_64"),
    (ROCKY_9, "5.14.0-284.11.1.rt14.296.el9_2.x86_64"), (ROCKY_9, "5.14.0-427.13.1.el9_4.x86_64+rt"),
]


@pytest.mark.parametrize("os, running", OWN_NUMBERING)
def test_a_kernel_with_its_own_numbering_is_only_judged_by_a_rule_that_names_it(os, running):
    """5.15.0-1004-aws 는 5.15.0-100 보다 오래된 커널이다. 번호 체계가 다른 커널끼리 견주면 어느 쪽 답이든 틀릴 수 있다."""
    general = [("*", "5.15.0-100"), ("debian", "5.15.0-100"), ("rhel", "5.14.0-427"), ("ubuntu:22.04", "5.15.0-100")]
    assert policy(*general).evaluate(host(os, running)) == (None, None, None)
    verdict = policy(*general, ("*", running)).evaluate(host(os, running))
    assert verdict == ("*", running, True)
    assert policy(("*", running)).evaluate(host(UBUNTU_22, "5.15.0-91-generic")) == (None, None, None)  # 일반 커널에는 쓰지 않는다


def test_general_and_variant_rules_live_side_by_side():
    p = policy(("ubuntu:22.04", "5.15.0-100"), ("ubuntu:22.04", "5.15.0-1050-aws"), ("ubuntu", "5.15.0-1055-azure"))
    judged = {running: p.evaluate(host(UBUNTU_22, running)) for running in
              ("5.15.0-101-generic", "5.15.0-1049-aws", "5.15.0-1050-aws", "5.15.0-1054-azure", "5.15.0-1099-gcp")}
    assert judged == {"5.15.0-101-generic": ("ubuntu:22.04", "5.15.0-100", True), "5.15.0-1049-aws": ("ubuntu:22.04", "5.15.0-1050-aws", False),
                      "5.15.0-1050-aws": ("ubuntu:22.04", "5.15.0-1050-aws", True), "5.15.0-1054-azure": ("ubuntu", "5.15.0-1055-azure", False),
                      "5.15.0-1099-gcp": (None, None, None)}


@pytest.mark.parametrize("minimum, running, compliant", [
    ("5.15.0-100-lowlatency", "5.15.0-100-generic", True),
    ("5.15.0-100", "5.15.0-99-generic-64k", False),
    ("5.14.0-427.13.1.el9_4.x86_64", "5.14.0-427.13.1.el9_4.aarch64+64k", True),
    ("5.14.0-427.13.1.el9_4.x86_64", "5.14.0-427.8.1.el9_4.x86_64+debug", False),
    ("4.18.0-553.5.1", "4.18.0-553.el8_10.x86_64", False),
    ("6.1.0-18-cloud-amd64", "6.1.0-18-arm64", True),
    ("6.12.40", "6.12.41+deb13-arm64-16k", True),
    ("6.1.0-18-amd64", "6.12.41+deb13-amd64", True),
    ("6.1.75", "6.1.75+", True),
])
def test_builds_that_share_the_numbering_are_compared_by_number_only(minimum, running, compliant):
    assert policy(("*", minimum)).evaluate(host(ROCKY_9, running)) == ("*", minimum, compliant)


def test_a_missing_kernel_or_windows_revision_is_not_judged():
    """Windows 의 네 번째 숫자가 없으면 패치를 얼마나 했는지 모른다. 미달로 단정하지 않는다."""
    assert policy(("debian", "5.15")).evaluate(host(DEBIAN_12, None)) == ("debian", "5.15", None)
    p = policy(("windows", "6.2.9200.24710"))
    assert p.evaluate(host(WINDOWS_2012, "6.2.9200")).compliant is None
    assert p.evaluate(host(WINDOWS_2012, "6.1.7601")).compliant is False


def test_no_rules_means_nothing_is_judged():
    assert not KernelPolicy().active and MIXED.active
    assert KernelPolicy().evaluate(host(UBUNTU_22, "3.2.0-4-amd64")) == (None, None, None)


# --- 저장할 수 있는 규칙 -----------------------------------------------------

@pytest.mark.parametrize("wrong, told", [
    (("debian", "v5.15.0-100"), "v5.15.0-100"), (("debian", "linux-5.15"), "linux-5.15"), (("debian", ""), "최소 커널"), (("debian", "abc"), "abc"),
    (("debian", "5.15 (generic)"), "5.15 (generic)"), (("debian", "٥.15"), "٥.15"),
    (("freebsd", "13"), "freebsd"), (("", "13"), "OS"), (("ubunut:22.04", "5.15"), "ubunut:22.04"), (("ubuntu:jammy", "5.15"), "ubuntu:jammy"),
    (("windows:21H2", "10.0.20348.1"), "windows:21h2"), (("ubuntu:", "5.15"), "ubuntu:"), (("*:8", "5.15"), "*:8"),
    (("rhel", "5.14.0-503"), "1번째"), ((" RHEL ", "5.14"), "1번째"),
])
def test_a_wrong_rule_is_refused_with_its_place(wrong, told):
    with pytest.raises(PolicyError) as refused:
        policy(("rhel", "5.14.0-427"), wrong)
    assert "2번째 규칙" in str(refused.value) and told in str(refused.value)


def test_the_same_release_written_differently_is_one_target():
    with pytest.raises(PolicyError, match="1번째 규칙과 대상이 같습니다"):
        policy(("ubuntu:22.04", "5.15.0-100"), ("ubuntu:22.4", "5.15.0-101"))
    with pytest.raises(PolicyError, match="aws"):
        policy(("ubuntu", "5.15.0-1050-aws"), ("ubuntu", "5.15.0-1051-aws"))


@pytest.mark.parametrize("stored", ["{broken", "[]", "null", '{"rules": 3}', '{"rules": [3]}', '{"rules": [{"os": "debian"}]}',
                                    '{"rules": [{"os": "debian", "min_kernel": "v5"}]}', '{"rules": [{"os": null, "min_kernel": 5}]}', None])
def test_a_damaged_stored_policy_is_no_policy(repo, clock, stored):
    if stored is not None:
        repo.set_setting(KernelPolicyStore.key, stored, normalize_ts(clock()))
    assert not KernelPolicyStore(repo, clock).load().active


# --- API ------------------------------------------------------------------

@pytest.fixture
def client(repo, clock):
    s = ApiSettings(ingest_tokens=("ing",), read_tokens=("rd",), admin_tokens=("adm",))
    return TestClient(create_app(repo, s, clock=clock))


def push(client, host_id, os, running):
    snapshot = make_snapshot(host_id=host_id, hostname=host_id, kernel=running, sources=("rpm",) if os[0] == "rhel" else ("dpkg",))
    r = client.post("/v1/ingest", json=replace(snapshot, os=OsInfo(*os)).to_dict(), headers=ING)
    assert r.status_code == 200, r.text


def set_policy(client, *rules):
    r = client.put("/v1/settings/kernel-policy", json={"rules": [{"os": os, "min_kernel": minimum} for os, minimum in rules]}, headers=AD)
    assert r.status_code == 200, r.text
    return r.json()["rules"]


def saved_rules(client):
    return client.get("/v1/settings/kernel-policy", headers=RD).json()["rules"]


FLEET = {  # 호스트: (OS, 실행 중 커널, 적용할 규칙, 하한선, 준수)
    "rhel8-latest": (RHEL_8, "4.18.0-553.5.1.el8_10.x86_64", "rhel:8", "4.18.0-553", True),
    "rocky9-old": (ROCKY_9, "5.14.0-362.8.1.el9_3.x86_64", "rhel:9", "5.14.0-427", False),
    "ubuntu-old": (UBUNTU_22, "5.15.0-91-generic", "ubuntu", "5.15.0-100", False),
    "ubuntu-aws": (UBUNTU_22, "5.15.0-1004-aws", None, None, None),
    "windows": (WINDOWS_2022, "10.0.20348.2113", None, None, None),
}
RULES = (("rhel:8", "4.18.0-553"), ("rhel:9", "5.14.0-427"), ("ubuntu", "5.15.0-100"))


@pytest.fixture
def fleet(client):
    for host_id, (os, running, *_) in FLEET.items():
        push(client, host_id, os, running)
    push(client, "no-kernel", UBUNTU_22, None)
    return client


def test_policy_roundtrip_and_permissions(client):
    assert saved_rules(client) == []
    rules = [{"os": "ubuntu:22.04", "min_kernel": "5.15.0-100"}, {"os": "ubuntu:22.04", "min_kernel": "5.15.0-1050-aws"}, {"os": "*", "min_kernel": "4.18"}]
    assert client.put("/v1/settings/kernel-policy", json={"rules": rules}, headers=RD).status_code == 403
    assert client.put("/v1/settings/kernel-policy", json={"rules": rules}).status_code == 401
    assert set_policy(client, *((f" {rule['os']} ".upper(), f" {rule['min_kernel']} ") for rule in rules)) == rules
    assert saved_rules(client) == rules
    set_policy(client)
    assert saved_rules(client) == []


def test_a_wrong_rule_is_422_and_leaves_the_previous_policy(client):
    set_policy(client, ("debian", "5.15"))
    r = client.put("/v1/settings/kernel-policy", json={"rules": [{"os": "rhel", "min_kernel": "5.14"}, {"os": "debian", "min_kernel": "v5.15.0-100"}]}, headers=AD)
    assert r.status_code == 422 and "2번째 규칙" in r.json()["detail"]
    for refused in ([{"os": f"debian:{n}", "min_kernel": "5"} for n in range(101)], [{"os": "debian", "min_kernel": "5" * 129}], [{"os": "debian"}], ["debian"]):
        assert client.put("/v1/settings/kernel-policy", json={"rules": refused}, headers=AD).status_code == 422
    assert saved_rules(client) == [{"os": "debian", "min_kernel": "5.15"}]


def test_every_screen_and_export_gives_the_same_judgement(fleet):
    set_policy(fleet, *RULES)
    want = {host_id: tuple(judged) for host_id, (_, _, *judged) in FLEET.items()}

    kernels = {r["host_id"]: (r["kernel_rule"], r["min_kernel"], r["compliant"]) for r in fleet.get("/v1/kernels/hosts", headers=RD).json()}
    hosts = {r["host_id"]: (r["kernel_rule"], r["min_kernel"], r["kernel_compliant"]) for r in fleet.get("/v1/hosts", headers=RD).json()}
    details = {host_id: fleet.get(f"/v1/hosts/{host_id}", headers=RD).json()["kernel"] for host_id in FLEET}
    assert kernels == want and hosts == {**want, "no-kernel": ("ubuntu", "5.15.0-100", None)}
    assert {host_id: (k["kernel_rule"], k["min_kernel"], k["compliant"]) for host_id, k in details.items()} == want

    exported = csv.DictReader(io.StringIO(fleet.get("/v1/kernels/hosts", params={"format": "csv"}, headers=RD).content.decode("utf-8-sig")))
    text_of = {None: "", True: "true", False: "false"}
    assert {r["host_id"]: (r["kernel_rule"], r["min_kernel"], r["compliant"]) for r in exported} == {
        host_id: (rule or "", minimum or "", text_of[compliant]) for host_id, (rule, minimum, compliant) in want.items()}

    below = [host_id for host_id, judged in want.items() if judged[-1] is False]
    overview, facts = fleet.get("/v1/overview", headers=RD).json(), fleet.get("/v1/reports/facts", headers=RD).json()
    assert overview["noncompliant_count"] == facts["noncompliant_hosts"]["count"] == len(below)
    assert sorted((h["hostname"], h["min_kernel"]) for h in facts["noncompliant_hosts"]["items"]) == sorted((host_id, want[host_id][1]) for host_id in below)


@pytest.mark.parametrize("compliant, count, expected", [
    ("false", "noncompliant_count", ["rocky9-old", "ubuntu-old"]), ("unknown", "kernel_unjudged_count", ["ubuntu-aws", "windows"]), ("true", None, ["rhel8-latest"])])
def test_overview_counts_open_the_same_hosts(fleet, compliant, count, expected):
    """맞는 기준이 없어 판정하지 않은 서버를 감추면 "미달 0대"가 모두 준수로 읽힌다."""
    set_policy(fleet, *RULES)
    rows = fleet.get("/v1/kernels/hosts", params={"compliant": compliant}, headers=RD).json()
    assert [r["host_id"] for r in rows] == expected
    if count:
        assert fleet.get("/v1/overview", headers=RD).json()[count] == len(expected)


def test_without_a_policy_nothing_is_counted(fleet):
    overview = fleet.get("/v1/overview", headers=RD).json()
    assert (overview["policy_active"], overview["noncompliant_count"], overview["kernel_unjudged_count"]) == (False, 0, 0)
    assert {r["kernel_rule"] for r in fleet.get("/v1/kernels/hosts", headers=RD).json()} == {None}


def test_policy_change_applies_immediately_without_new_snapshots(fleet):
    set_policy(fleet, ("ubuntu", "5.15.0-100"))
    assert fleet.get("/v1/overview", headers=RD).json()["noncompliant_count"] == 1
    set_policy(fleet, ("ubuntu", "5.15.0-91"))   # 하한선을 낮추면 바로 준수
    assert fleet.get("/v1/overview", headers=RD).json()["noncompliant_count"] == 0


# --- 이미 저장된 정책 --------------------------------------------------------

@pytest.mark.parametrize("stored, rules", [
    ({"rules": [{"os_family": "debian", "min_kernel": "v5.15.0-100"}, {"os_family": "rhel", "min_kernel": "linux-5.14.0-427.el9"},
                {"os_family": "*", "min_kernel": "1:4.18"}, {"os_family": "windows", "min_kernel": "10.0.20348.2322"}]},
     [{"os": "debian", "min_kernel": "5.15.0-100"}, {"os": "rhel", "min_kernel": "5.14.0-427.el9"}, {"os": "*", "min_kernel": "4.18"},
      {"os": "windows", "min_kernel": "10.0.20348.2322"}]),
    ({"rules": []}, []), (None, []), ("깨진 값", []), ({"rules": [{"os_family": "debian"}]}, []),
])
def test_a_policy_saved_before_targets_had_versions_keeps_working(repo, client, stored, rules):
    """앞에 v 가 붙은 하한선은 저장은 됐지만 아무도 미달로 판정하지 못했다. 적은 뜻대로 되살린다."""
    if stored is not None:
        repo.set_setting("kernel_policy", stored if isinstance(stored, str) else json.dumps(stored), "2026-11-05T00:00:00.000000Z")
    for _ in range(2):
        with repo._engine.begin() as conn:
            KernelPolicyTargets().apply(conn)
    assert saved_rules(client) == rules
    with repo._engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM app_settings WHERE key = 'kernel_policy'")).scalar_one() == (stored is not None)
