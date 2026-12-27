"""수집기별 상태: 꺼진 수집기의 값은 현재 상태에서 빼고, 오래 성공하지 못한 수집기와 판정하지 못한 값을 '정상'과 구분한다."""
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from swinventory.common.models import PackageRecord
from swinventory.server.api import models
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.services import ingest
from swinventory.server.timeutil import normalize_ts
from tests.server.access import STATIC, bearer
from tests.server.conftest import ctr, dpkg, hw, iface, k8s, make_snapshot, port

READ = bearer(STATIC["read"])
EVERYTHING = dict(packages=[dpkg("bash", "5.1"), PackageRecord("npm", "left-pad", "1.3.0")], sources=("dpkg", "project_dependencies"),
                  interfaces=[iface()], ports=[port("tcp", 22)], hardware=hw(serial="SN-1"), containers=[ctr("web")], k8s=k8s())


@pytest.fixture
def client(repo, clock):
    settings = ApiSettings(**{f"{role}_tokens": (token,) for role, token in STATIC.items()}, stale_after_hours=3)
    return TestClient(create_app(repo, settings, clock=clock, env={}))


@pytest.fixture
def collect(service, clock):
    """한 시간 뒤에 온 정기 수집."""
    def run(**snapshot):
        clock.advance(hours=1)
        return service.ingest(make_snapshot(at=clock(), **snapshot))
    return run


def get(client, path, **params):
    response = client.get(path, params=params, headers=READ)
    assert response.status_code == 200, response.text
    return response.json()


def freshness(client):
    return {row["source"]: row for row in get(client, "/v1/hosts/h1")["source_freshness"]}


# --- 꺼진 수집기 ---

@pytest.mark.parametrize("collector, emptied, value", [
    ("containers", "containers", []), ("containers", "k8s", None), ("network.interfaces", "interfaces", []), ("network.ports", "ports", []),
    ("hardware", "hardware", None), ("kernel", "kernel", None), ("kernel", "kernels", []),
])
def test_a_disabled_collector_leaves_no_current_state(client, collect, collector, emptied, value):
    collect(**EVERYTHING)
    before = get(client, "/v1/hosts/h1")
    assert before[emptied] not in ([], None)
    collect(collected=["os"], disabled=[collector])
    after = get(client, "/v1/hosts/h1")
    assert after[emptied] == value
    untouched = {"packages", "interfaces", "ports", "hardware", "containers", "k8s", "kernels"} - {emptied}
    untouched -= {"containers": {"containers", "k8s"}, "kernel": {"kernel", "kernels"}}.get(collector, set())
    assert {key: after[key] for key in untouched} == {key: before[key] for key in untouched}


def test_a_disabled_software_collector_only_clears_its_own_packages(client, collect):
    collect(**EVERYTHING)
    collect(collected=["os", "kernel"], errors={"software.dpkg": "잠김"}, disabled=["software.project_dependencies"])
    assert [p["name"] for p in get(client, "/v1/hosts/h1")["packages"]] == ["bash"]
    collect(collected=["kernel"], disabled=["software.dpkg", "os"])
    shown = get(client, "/v1/hosts/h1")
    assert shown["packages"] == [] and (shown["host"]["os_family"], shown["host"]["os_name"], shown["host"]["os_version"]) == ("", "", "")


def test_turning_a_collector_off_is_one_event_not_one_per_item(client, collect):
    collect(**EVERYTHING)
    off = dict(collected=["os", "kernel"], disabled=["containers", "network.ports", "software.dpkg", "software.project_dependencies", "software.rpm"])
    assert collect(**off).event_count == 4, "한 번도 모은 적이 없는 rpm 은 꺼졌다고 알릴 것이 없다"
    assert collect(**off).event_count == 0
    events = get(client, "/v1/events")
    assert {(e["event_type"], e["subject_type"]) for e in events} == {("collector_disabled", "collector")}
    assert sorted(e["subject_key"] for e in events) == ["containers", "network.ports", "software.dpkg", "software.project_dependencies"]


def test_turning_it_on_again_starts_from_a_new_baseline(client, collect):
    collect(**EVERYTHING)
    collect(collected=[], disabled=["os", "kernel", "containers", "network.interfaces", "network.ports", "software.dpkg", "software.project_dependencies"])
    changed = {**EVERYTHING, "packages": [dpkg("bash", "5.2"), dpkg("vim", "9")], "interfaces": [iface(addresses=("10.0.0.9/24",))],
               "ports": [port("tcp", 443)], "containers": [ctr("api", "redis:7")], "kernel": "6.1-1", "os_family": "rhel"}
    assert collect(**changed).event_count == 0
    assert collect(**{**changed, "ports": []}).event_count == 1, "기준선을 잡은 뒤에는 다시 비교한다"
    assert get(client, "/v1/events", type="port_closed")[0]["subject_key"] == "tcp/443"


def test_a_collector_that_was_never_on_adds_nothing(client, collect):
    collect(collected=["os", "kernel"], disabled=["containers"])
    assert get(client, "/v1/events") == []
    assert freshness(client)["containers"] | {"last_attempt_at": ""} == {"host_id": "h1", "source": "containers", "state": "disabled", "last_success_at": None,
                                                                        "last_attempt_at": "", "last_error": "", "stale": False}


def test_turning_collectors_off_on_one_host_leaves_the_others_alone(client, collect, repo):
    for host_id in ("h1", "h2"):
        collect(host_id=host_id, **EVERYTHING)
    before = get(client, "/v1/hosts/h2"), repo.synced_sources("h2")
    collect(collected=[], disabled=list(freshness(client)))
    assert get(client, "/v1/hosts/h1")["packages"] == [] and (get(client, "/v1/hosts/h2"), repo.synced_sources("h2")) == before


def test_a_source_taken_over_by_another_collector_is_compared_not_reset(client, collect):
    def versions(left_pad):
        return [PackageRecord("npm", "left-pad", left_pad), PackageRecord("npm", "lodash", "4.0")]

    collect(packages=versions("1.3.0"), sources=("project_dependencies",))
    collect(packages=versions("1.3.1"), sources=("npm",), disabled=["software.project_dependencies"])
    collect(packages=versions("1.3.2"), sources=("npm",), disabled=["software.project_dependencies"])
    assert sorted((e["event_type"], e["old_value"], e["new_value"]) for e in get(client, "/v1/events")) == [
        ("collector_disabled", None, None), ("package_version_changed", "1.3.0", "1.3.1"), ("package_version_changed", "1.3.1", "1.3.2")]


def test_silent_collectors_are_remembered_while_there_is_room(client, collect):
    collect(sources=[f"n{i}" for i in range(40)])
    collect(sources=["dpkg"])
    assert len(freshness(client)) == 40 + len(["os", "kernel", "software.dpkg"])


def test_collector_names_that_change_every_time_do_not_pile_up(client, collect, repo):
    """매번 새 이름을 보내는 서버 때문에 그 서버의 상세 화면과 다음 수집이 계속 무거워지지 않게, 오래 보고하지 않은 수집기부터 잊는다."""
    collect(packages=[PackageRecord("dpkg", "junk", "1")], hardware=hw(serial="SN-1"), containers=[ctr("web")])
    first_success = freshness(client)["hardware"]["last_success_at"]
    for n in range(3):
        junk = [f"n{n}-{i}" for i in range(50)]
        collect(packages=[PackageRecord(source, "junk", "1") for source in ("dpkg", *junk)], sources=("dpkg", *junk),
                errors={"hardware": "시간 초과"}, disabled=["containers"])
    rows = freshness(client)
    names = [name.removeprefix("software.") for name in rows]
    assert [sum(name.startswith(f"n{n}-") for name in names) for n in range(3)] == [0, 9, 50] and len(names) == 64
    assert {p["source"] for p in get(client, "/v1/hosts/h1")["packages"]} == {"dpkg", *(name for name in names if name.startswith("n"))}
    assert repo.synced_sources("h1") == {*names} - {"containers"}
    # 이번에 보고한 것은 실패했거나 꺼졌어도 잊지 않는다
    assert get(client, "/v1/hosts/h1")["hardware"]["serial"] == "SN-1"
    assert (rows["hardware"]["last_success_at"], rows["containers"]["last_success_at"]) == (first_success, first_success)
    assert [e["event_type"] for e in get(client, "/v1/events")] == ["collector_disabled"]


@pytest.mark.parametrize("dodge", [{}, {"errors": {f"software.n{n}": "시간 초과" for n in range(9)}}], ids=["보고하지 않음", "실패했다고 보고함"])
def test_packages_do_not_pile_up_under_new_source_names(client, collect, repo, monkeypatch, dodge):
    """한 번에 받는 수에는 상한이 있다. 이름을 바꿔 가며 보낸 것이 그대로 쌓이면 한 서버의 설치가 그 수십 배가 되어, 모든 서버를 훑는 화면이 메모리를 다 쓴다."""
    monkeypatch.setattr(ingest, "_MAX_PACKAGES", 10)
    collect(packages=[dpkg("bash", "5.1"), *(PackageRecord("npm", f"m{i}", "1") for i in range(3))], sources=("dpkg", "project_dependencies"))
    for n in range(9):
        name = f"n{n}"
        errors = {collector: why for collector, why in dodge.get("errors", {}).items() if collector < f"software.{name}"}
        assert collect(packages=[PackageRecord(name, f"p{i}", "1") for i in range(4)], sources=(name,), errors=errors).event_count == 0
        assert len(get(client, "/v1/hosts/h1")["packages"]) <= 10
    # 잊은 것은 다시 오면 기준선이다. 없어졌다거나 새로 설치했다고 하지 않는다
    assert collect(packages=[dpkg("bash", "5.2"), dpkg("vim", "9")], sources=("dpkg",)).event_count == 0
    assert "dpkg" in repo.synced_sources("h1") and "npm" not in repo.synced_sources("h1") and "software.project_dependencies" not in freshness(client)


def test_a_failed_collector_keeps_its_packages_while_there_is_room(client, collect, monkeypatch):
    monkeypatch.setattr(ingest, "_MAX_PACKAGES", 10)
    system, projects = [dpkg(f"d{i}", "1") for i in range(4)], [PackageRecord("npm", f"m{i}", "1") for i in range(6)]
    collect(packages=[*system, *projects], sources=("dpkg", "project_dependencies"))
    collect(packages=system, sources=("dpkg",), errors={"software.project_dependencies": "시간 초과"})
    assert len(get(client, "/v1/hosts/h1")["packages"]) == 10


def test_everything_accepted_at_once_is_kept():
    assert ingest._MAX_PACKAGES == models.MAX_PACKAGES


def test_values_left_by_a_server_that_ignored_disabled_are_cleared(client, collect, repo):
    """옛 서버가 꺼진 수집기의 값을 남겨 둔 DB 도 다음 수집에서 정리된다. 신선도 행이 없어도 마찬가지다."""
    from sqlalchemy import delete

    from swinventory.server.repo import schema

    collect(**EVERYTHING)
    with repo._conn(write=True) as c:
        c.execute(delete(schema.host_source_freshness))
    collect(collected=["os", "kernel"], disabled=["containers"])
    assert get(client, "/v1/hosts/h1")["containers"] == []


# --- 신선도 ---

def test_freshness_tells_disabled_failed_and_outdated_collectors_apart(client, collect, clock):
    collect(**EVERYTHING)
    for _ in range(4):
        collect(collected=["os", "kernel"], errors={"network.ports": "읽지 못함"}, disabled=["containers"])
    rows = freshness(client)
    assert {name: (rows[name]["state"], rows[name]["stale"]) for name in ("os", "network.ports", "software.dpkg", "containers")} == {
        "os": ("ok", False), "network.ports": ("failed", True), "software.dpkg": ("ok", True), "containers": ("disabled", False)}
    assert rows["containers"]["last_success_at"] == rows["software.dpkg"]["last_success_at"], "언제까지 모았는지는 남는다"
    collect(**EVERYTHING)
    assert {(row["state"], row["stale"]) for row in freshness(client).values()} == {("ok", False)}


def test_asking_about_every_host_at_once_gives_what_their_screens_show(client, collect, repo, clock):
    """값이 없는 서버와 오래된 값이 섞인 서버를 한 번에 찾는다. 상세 화면을 하나씩 열어 본 것과 같아야 한다."""
    collect(host_id="gone", **EVERYTHING)
    collect(host_id="failing", **EVERYTHING)
    collect(host_id="turned_off", **EVERYTHING)
    for _ in range(4):
        collect(host_id="fine", **EVERYTHING)
        collect(host_id="failing", collected=["os", "kernel", "software.dpkg", "network.interfaces"], errors={"network.ports": "읽지 못함"})
        collect(host_id="turned_off", collected=["os", "kernel"], disabled=["network.interfaces", "software.dpkg", "software.project_dependencies"])
        collect(host_id="never", collected=["os", "kernel", "network.interfaces"], errors={"network.ports": "읽지 못함"})
    screens = {host["host_id"]: get(client, f"/v1/hosts/{host['host_id']}") for host in get(client, "/v1/hosts")}

    def without(collectors):
        return {host_id for host_id, screen in screens.items() if not any(
            row["source"].startswith(collectors) and row["state"] != "disabled" and row["last_success_at"] for row in screen["source_freshness"])}

    found = {collectors: repo.hosts_without(collectors) for collectors in ("software.", "network.interfaces", "network.ports")}
    assert found == {collectors: without(collectors) for collectors in found} == {
        "software.": {"turned_off", "never"}, "network.interfaces": {"turned_off"}, "network.ports": {"never"}}
    outdated = [(row["host_id"], row["source"], row["last_success_at"]) for row in repo.outdated_sources(normalize_ts(clock() - timedelta(hours=3)))]
    assert outdated == [(host_id, row["source"], row["last_success_at"]) for host_id, screen in sorted(screens.items()) if not screen["host"]["stale"]
                        for row in screen["source_freshness"] if row["stale"]]
    assert [host_id for host_id, source, _ in outdated if source == "network.ports"] == ["failing", "turned_off"]
    assert screens["gone"]["host"]["stale"] and all(row["stale"] for row in screens["gone"]["source_freshness"]), "수집이 끊긴 서버는 따로 센다"


# --- 재부팅 판정 불가 ---

@pytest.fixture
def kernels(service):
    for host_id, reboot in (("needs", True), ("fine", False), ("fresh", False), ("unknown", None)):
        service.ingest(make_snapshot(host_id=host_id, hostname=host_id, reboot=reboot))


def test_an_undecided_reboot_is_not_shown_as_not_needed(client, kernels):
    assert {h["host_id"]: h["reboot_required"] for h in get(client, "/v1/hosts")} == {"needs": True, "fine": False, "fresh": False, "unknown": None}
    assert {h["host_id"]: h["reboot_required"] for h in get(client, "/v1/kernels/hosts")} == {"needs": True, "fine": False, "fresh": False, "unknown": None}
    assert get(client, "/v1/hosts/unknown")["kernel"]["reboot_required"] is None
    assert get(client, "/v1/hosts/fine")["kernel"]["reboot_required"] is False


def test_reboot_states_are_counted_and_filtered_separately(client, kernels):
    overview = get(client, "/v1/overview")
    assert (overview["reboot_required_count"], overview["reboot_unknown_count"]) == (1, 1)
    for wanted, hosts in (("true", ["needs"]), ("false", ["fine", "fresh"]), ("unknown", ["unknown"])):
        assert [h["host_id"] for h in get(client, "/v1/kernels/hosts", reboot_required=wanted)] == hosts
    assert client.get("/v1/kernels/hosts", params={"reboot_required": "maybe"}, headers=READ).status_code == 422


def test_csv_leaves_an_undecided_reboot_blank(client, kernels):
    header, *rows = client.get("/v1/kernels/hosts", params={"format": "csv"}, headers=READ).text.lstrip("\ufeff").splitlines()
    column = header.split(",").index("reboot_required")
    assert {row.split(",")[0]: row.split(",")[column] for row in rows} == {"needs": "true", "fine": "false", "fresh": "false", "unknown": ""}


def test_a_decision_can_become_undecided_and_back(client, collect):
    for reboot in (True, None, False):
        collect(reboot=reboot)
        assert get(client, "/v1/hosts/h1")["kernel"]["reboot_required"] is reboot
