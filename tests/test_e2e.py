"""층간 계약: 에이전트가 만든 스냅샷을 에이전트 전송 계층으로 보내 실제 서버가 적재하는지."""
import io
import json
import string
import time
from datetime import datetime, timedelta, timezone
from functools import partialmethod
from urllib.parse import urlparse

import pytest
from fastapi.testclient import TestClient

from swinventory.agent.cli import main
from swinventory.agent.collectors import project_dependencies
from swinventory.agent.collectors.lockfiles import Lockfile, parse_lockfile
from swinventory.agent.collectors.network import PortCollector
from swinventory.agent.collectors.project_dependencies import ProjectDependencyCollector
from swinventory.agent.transport.base import to_json
from swinventory.agent.transport.http import HttpClient, HttpResponse
from swinventory.agent.transport.spool import SqliteSpool
from swinventory.common.models import ListeningPort
from swinventory.server import sender_limits
from swinventory.server.api.models import MAX_PORTS
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.sql import SqlInventoryRepository
from tests.agent.test_cli import debian_env, write_config
from tests.agent.test_containers import published
from tests.fakes import FakeDirectoryScanner


class AsgiHttpClient(HttpClient):
    def __init__(self, client):
        self.client = client

    def request(self, method, url, headers, body=None, timeout=30.0):
        r = self.client.request(method, urlparse(url).path, content=body, headers=headers)
        return HttpResponse(r.status_code, r.content)


def test_agent_to_server_roundtrip(tmp_path):
    repo = SqlInventoryRepository.from_url("sqlite://")
    client = TestClient(create_app(repo, ApiSettings(ingest_tokens=("tok",), read_tokens=("rd",))))
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="tok",
                       spool_path=str(tmp_path / "spool.db"))
    assert main(["collect", "--config", cfg], http=AsgiHttpClient(client), **debian_env()) == 0

    detail = client.get("/v1/hosts/mid-1", headers={"Authorization": "Bearer rd"}).json()
    assert detail["kernel"]["running"] == "5.15.0-91-generic"
    assert sorted(p["name"] for p in detail["packages"]) == ["bash", "django"]
    assert detail["host"]["os_name"] == "Ubuntu 22.04"


def test_a_hostile_lockfile_costs_only_its_own_entries(tmp_path):
    """스캔 경로에 파일을 쓸 수 있는 사용자가 그 서버의 수집 전체를 막지 못한다."""
    repo = SqlInventoryRepository.from_url("sqlite://")
    client = TestClient(create_app(repo, ApiSettings(ingest_tokens=("tok",), read_tokens=("rd",))))
    spool = tmp_path / "spool.db"
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="tok", spool_path=str(spool))
    env = debian_env()
    hostile = {"node_modules/" + "a" * 600: {"version": "1.0.0"}, "node_modules/bad\ud800": {"version": "1.0.0"},
               "node_modules/slow": {"version": "1" + ".1" * 8000 + "!"}, "node_modules/left-pad": {"version": "1.3.0"}}
    env["scanner"] = FakeDirectoryScanner({"/srv/app/package-lock.json": json.dumps({"lockfileVersion": 3, "packages": hostile})})
    assert main(["collect", "--config", cfg], http=AsgiHttpClient(client), **env) == 0
    detail = client.get("/v1/hosts/mid-1", headers={"Authorization": "Bearer rd"}).json()
    assert sorted(p["name"] for p in detail["packages"]) == ["bash", "left-pad"]
    assert SqliteSpool(spool).count() == SqliteSpool(spool).rejected_count() == 0


def test_no_user_makes_a_snapshot_the_server_refuses():
    """서버는 본문의 크기와 쉼표·여는 괄호의 수로 스냅샷 전체를 거절한다. 일반 사용자가 정하는 값(잠금 파일의 이름과 버전, 여는 포트)을
    어느 글자로 상한까지 실어도 그 안이어야 한다."""
    def cost(item):
        text = f"{to_json(item.to_dict())}, ".encode()
        return len(text), sender_limits.values_in(text)

    port = cost(ListeningPort("tcp", 65535, "2001:0db8:1111:2222:3333:4444:5555:6666"))
    accepted = ""
    for letter in map(chr, range(0x21, 0x7f)):
        lockfile = {"lockfileVersion": 3, "packages": {f"node_modules/{letter * 256}": {"version": "1" * 128}}}
        for package in parse_lockfile(Lockfile("package-lock.json", json.dumps(lockfile)))[0]:
            accepted += letter
            size, values = (of_package * project_dependencies._MAX_PACKAGES + of_port * PortCollector.MOST for of_package, of_port in zip(cost(package), port))
            assert size < 0.9 * ApiSettings().max_body_bytes, letter  # 나머지는 다른 수집기의 몫이다
            assert values < 0.9 * sender_limits.MOST_VALUES, letter
    assert {*"@/:.-_", *string.ascii_letters, *string.digits} <= set(accepted)


@pytest.fixture
def report(tmp_path):
    """같은 서버에서 한 번 수집해 보낸 뒤, 관리 서버가 가진 그 호스트의 상세와 지금까지의 변경 이력."""
    client = TestClient(create_app(SqlInventoryRepository.from_url("sqlite://"), ApiSettings(ingest_tokens=("tok",), read_tokens=("rd",))))
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="tok", spool_path=str(tmp_path / "spool.db"))

    def run(**env):
        assert main(["collect", "--config", cfg], http=AsgiHttpClient(client), **{**debian_env(), **env}) == 0
        host, events = (client.get(path, headers={"Authorization": "Bearer rd"}).json() for path in ("/v1/hosts/mid-1", "/v1/events"))
        return host, [(e["event_type"], e["subject_key"], e["old_value"], e["new_value"]) for e in events]
    return run


def test_a_scan_that_ran_out_of_time_is_not_compared(report, monkeypatch):
    """저장 장치가 느리면 회차마다 훑은 범위가 다르다. 비교하면 바뀐 것이 없어도 뒤쪽 프로젝트의 제거와 설치가 되풀이된다."""
    now = [0.0]
    monkeypatch.setattr(ProjectDependencyCollector, "__init__", partialmethod(ProjectDependencyCollector.__init__, clock=lambda: now[0]))

    def scan(seconds, web="1"):
        """파일 하나를 읽는 데 seconds 초가 걸리는 저장 장치를 훑는다."""
        class Disk(FakeDirectoryScanner):
            def read_bytes(self, path, limit):
                now[0] += seconds
                return super().read_bytes(path, limit)

        host, events = report(scanner=Disk({f"/srv/{name}/requirements.txt": f"{name}=={version}\n" for name, version in (("api", "1"), ("batch", "1"), ("web", web))}))
        return [p["name"] for p in host["packages"] if p["source"] == "pypi"], events

    assert scan(0) == (["api", "batch", "web"], [])
    assert scan(60) == (["api"], [])
    assert scan(30) == (["api", "batch"], [])
    assert scan(0) == (["api", "batch", "web"], []), "다음 온전한 회차가 새 기준선이다"
    assert scan(0, web="2") == (["api", "batch", "web"], [("package_version_changed", "web", "1", "2")])


def test_ports_past_the_limit_do_not_look_closed(report):
    """포트는 누구나 열 수 있다. 한 사용자가 상한까지 열면 번호가 뒤인 서비스가 목록에서 밀려난다."""
    def listen(*ports):
        env = debian_env()
        env["fs"].files["/proc/net/tcp"] = "header\n" + "".join(f"0: 0100007F:{port:04X} 00000000:0000 0A\n" for port in ports)
        host, events = report(fs=env["fs"])
        return [p["port"] for p in host["ports"]], host["host"]["warnings"], events

    service, sockets = 60_000, range(1024, 1024 + MAX_PORTS)
    assert listen(service) == ([service], {}, [])
    reason = f"열린 포트 {MAX_PORTS + 1}개 가운데 {MAX_PORTS}개만 보냄; 이전 회차와 비교할 수 없어 변경 이력은 남기지 않았습니다."
    assert listen(*sockets, service) == ([*sockets], {"network.ports": reason}, [])
    assert listen(service) == ([service], {}, [])
    assert listen() == ([], {}, [("port_closed", f"tcp/{service}", "127.0.0.1", None)])


def test_moving_an_image_tag_is_not_an_image_change(tmp_path):
    """도커에서 태그만 다른 이미지로 옮기면 실행 중인 컨테이너는 그대로다. 컨테이너를 새로 만들어야 변경이다."""
    repo = SqlInventoryRepository.from_url("sqlite://")
    client = TestClient(create_app(repo, ApiSettings(ingest_tokens=("tok",), read_tokens=("rd",))))
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="tok", spool_path=str(tmp_path / "spool.db"))
    old, new = f"sha256:{'a' * 64}", f"sha256:{'b' * 64}"

    def collect(image: str, image_id: str, *, tag_points_to: str, container_id: str = "c" * 64):
        container = {"id": container_id, "name": "/web", "image": image, "image_id": image_id, "state": "running", "created": "2026-12-24T09:24:17Z"}
        listed = {"repository": "team/web", "tag": "1.0", "digest": tag_points_to, "id": tag_points_to}
        env = debian_env()
        env["fs"].files.update(published("docker=ok", collected_at__txt=str(int(time.time())), docker_ps__jsonl=json.dumps(container),
                                         docker_images__jsonl=json.dumps(listed)))
        assert main(["collect", "--config", cfg], http=AsgiHttpClient(client), **env) == 0
        reader = {"Authorization": "Bearer rd"}
        (stored,) = client.get("/v1/hosts/mid-1", headers=reader).json()["containers"]
        events = client.get("/v1/events", headers=reader).json()
        return stored["image_id"], [(e["event_type"], e["old_value"], e["new_value"]) for e in events]

    assert collect("team/web:1.0", old, tag_points_to=old) == (old, [])
    assert collect("team/web:1.0", old, tag_points_to=new) == (old, [])
    assert collect("team/web:2.0", new, tag_points_to=new, container_id="d" * 64) == (new, [("container_image_changed", "1.0", "2.0")])


def test_turning_a_collection_off_empties_the_server_with_one_event_each(tmp_path):
    """끈 것은 실패한 것과 다르다. 실패하면 서버가 이전 값을 남기지만, 끄면 더는 확인하지 않는 값을 현재 상태로 보여 주지 않아야 한다."""
    client = TestClient(create_app(SqlInventoryRepository.from_url("sqlite://"), ApiSettings(ingest_tokens=("tok",), read_tokens=("rd",))))
    base = dict(server_url="https://inv.example.com", token="tok", spool_path=str(tmp_path / "spool.db"))
    image_id = f"sha256:{'a' * 64}"
    container = {"id": "c" * 64, "name": "/web", "image": "team/web:1.0", "image_id": image_id, "state": "running", "created": "2026-12-24T09:24:17Z"}
    image = {"repository": "team/web", "tag": "1.0", "digest": "<none>", "id": image_id}

    def collect(*, helper: bool, **config):
        env = debian_env()
        if helper:
            env["fs"].files.update(published("docker=ok", collected_at__txt=str(int(time.time())), docker_ps__jsonl=json.dumps(container),
                                             docker_images__jsonl=json.dumps(image)))
        assert main(["collect", "--config", write_config(tmp_path, **base, **config)], http=AsgiHttpClient(client), **env) == 0
        host = client.get("/v1/hosts/mid-1", headers={"Authorization": "Bearer rd"}).json()
        return [c["name"] for c in host["containers"]], sorted(p["name"] for p in host["packages"])

    assert collect(helper=True) == (["web"], ["bash", "django"])
    assert collect(helper=False) == ([], ["bash", "django"])
    assert collect(helper=False, project_scan_roots=[]) == ([], ["bash"])
    events = client.get("/v1/events", headers={"Authorization": "Bearer rd"}).json()
    assert [(e["event_type"], e["subject_key"]) for e in events] == [("collector_disabled", "software.project_dependencies"), ("collector_disabled", "containers")]


def test_wrong_token_is_spooled_not_dropped(tmp_path):
    repo = SqlInventoryRepository.from_url("sqlite://")
    client = TestClient(create_app(repo, ApiSettings(ingest_tokens=("right",))))
    spool = tmp_path / "spool.db"
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="wrong", spool_path=str(spool))
    assert main(["collect", "--config", cfg], http=AsgiHttpClient(client), **debian_env()) == 6
    assert repo.list_hosts() == []  # 서버에는 안 들어갔지만
    assert SqliteSpool(spool).count() == 1  # 스풀에 보관돼 토큰 교정 후 재전송된다


class Site:
    """호스트에 고정된 토큰만 받는 서버(기본값)와 그 서버에 등록하는 에이전트들."""

    def __init__(self, tmp_path, monkeypatch, capsys):
        self.now = datetime(2026, 12, 24, 3, tzinfo=timezone.utc)
        self.tmp_path, self.monkeypatch, self.capsys = tmp_path, monkeypatch, capsys
        settings = ApiSettings(ingest_tokens=("shared",), read_tokens=("rd",), admin_tokens=("ad",), require_scoped_ingest=True)
        self.client = TestClient(create_app(SqlInventoryRepository.from_url("sqlite://"), settings, clock=lambda: self.now,
                                            env={"SWINV_JWT_SECRET": "e2e-signing-key-" + "k" * 40}))

    def agent(self, *command, machine="mid-1", home="home", stdin="", ahead=timedelta(0)):
        """에이전트를 한 번 실행한 결과 (종료 코드, 표준 출력). ahead 는 그 서버의 시계가 앞선 만큼이다."""
        self.now += timedelta(minutes=1)
        folder = self.tmp_path / home
        folder.mkdir(exist_ok=True)
        config = write_config(folder, server_url="https://inv.example.com", token_file=str(folder / "token"), spool_path=str(folder / "spool.db"))
        env = debian_env()
        env["fs"].files["/etc/machine-id"] = f"{machine}\n"
        self.monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin.encode())))
        code = main([*command, "--config", config], http=AsgiHttpClient(self.client), clock=lambda: self.now + ahead, **env)
        return code, self.capsys.readouterr().out

    def install(self, home="home", token="shared", **kw):
        """설치 스크립트처럼 교환한 토큰을 저장한다."""
        code, out = self.agent("enroll", "--token-stdin", stdin=token, home=home, **kw)
        if code == 0:
            (self.tmp_path / home / "token").write_text(out)
        return code

    def hosts(self):
        return [h["host_id"] for h in self.client.get("/v1/hosts", headers={"Authorization": "Bearer rd"}).json()]

    def revoke(self, host_id):
        admin = {"Authorization": "Bearer ad"}
        for row in self.client.get("/v1/tokens", headers=admin).json()["items"]:
            if row["host_id"] == host_id and row["revoked_at"] is None:
                assert self.client.delete(f"/v1/tokens/{row['id']}", headers=admin).status_code == 200

    def kept(self, home="home"):
        spool = SqliteSpool(self.tmp_path / home / "spool.db")
        return spool.count(), spool.rejected_count()


@pytest.fixture
def site(tmp_path, monkeypatch, capsys):
    return Site(tmp_path, monkeypatch, capsys)


def test_enrolled_agent_reports_with_its_own_token(site):
    assert site.install() == 0
    issued = (site.tmp_path / "home" / "token").read_text()
    assert issued.count("\n") == 1 and "shared" not in issued
    assert site.agent("collect", "--require-delivery") == (0, "") and site.hosts() == ["mid-1"]


def test_the_enrollment_token_itself_cannot_report(site):
    (site.tmp_path / "home").mkdir()
    (site.tmp_path / "home" / "token").write_text("shared\n")
    assert site.agent("collect")[0] == 6 and site.hosts() == [] and site.kept() == (1, 0)


def test_a_copied_token_cannot_report_as_another_host(site):
    assert site.install() == 0
    assert site.agent("collect", machine="mid-2")[0] == 6 and site.hosts() == []


def test_reinstalling_keeps_the_token_that_works(site):
    assert site.install() == 0 and site.agent("collect")[0] == 0
    before = (site.tmp_path / "home" / "token").read_text()
    assert site.install() == 0 and (site.tmp_path / "home" / "token").read_text() == before


def test_an_install_that_lost_the_token_can_enroll_again_until_it_is_used(site):
    assert site.install(home="lost") == 0  # 받은 토큰을 저장하지 못한 설치
    assert site.install(home="again") == 0 and site.agent("collect", home="again")[0] == 0
    assert site.install(home="other") == 4, "쓰고 있는 서버의 자리는 등록 토큰만으로 빼앗을 수 없다"


@pytest.mark.parametrize("ahead", [timedelta(days=-3), timedelta(hours=5)])
def test_a_host_with_a_wrong_clock_is_recorded_in_the_time_of_the_server(site, ahead):
    assert site.install() == 0 and site.agent("collect", ahead=ahead)[0] == 0
    host = site.client.get("/v1/hosts/mid-1", headers={"Authorization": "Bearer rd"}).json()["host"]
    assert host["last_snapshot_at"][:16] == site.now.isoformat()[:16] and host["clock_skew_seconds"] == ahead.total_seconds()


def test_a_revoked_host_catches_up_after_enrolling_again(site):
    assert site.install() == 0 and site.agent("collect")[0] == 0
    site.revoke("mid-1")
    assert [site.agent("collect")[0] for _ in range(2)] == [6, 6] and site.kept() == (2, 0)
    assert site.install() == 0 and site.agent("collect")[0] == 0 and site.kept() == (0, 0)
    host = site.client.get("/v1/hosts/mid-1", headers={"Authorization": "Bearer rd"}).json()["host"]
    assert host["last_seen"][:16] == site.now.isoformat()[:16]


def test_a_cloned_host_that_gets_its_own_identity_can_enroll(site):
    """식별자를 새로 만들면 옛 식별자로 보관한 스냅샷은 보낼 수 없다. 새 식별자의 수집까지 막으면 안 된다."""
    assert site.install() == 0 and site.agent("collect")[0] == 0
    site.revoke("mid-1")
    assert site.agent("collect")[0] == 6
    assert site.install(machine="mid-new") == 0 and site.agent("collect", machine="mid-new")[0] == 0
    assert sorted(site.hosts()) == ["mid-1", "mid-new"] and site.kept() == (0, 1)


def test_a_wrong_enrollment_token_is_refused(site):
    assert site.install(token="wrong") == 6 and not (site.tmp_path / "home" / "token").exists()
