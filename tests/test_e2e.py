"""층간 계약: 에이전트가 만든 스냅샷을 에이전트 전송 계층으로 보내 실제 서버가 적재하는지."""
import io
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import pytest
from fastapi.testclient import TestClient

from swinventory.agent.cli import main
from swinventory.agent.transport.http import HttpClient, HttpResponse
from swinventory.agent.transport.spool import SqliteSpool
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.sql import SqlInventoryRepository
from tests.agent.test_cli import debian_env, write_config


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
    assert [p["name"] for p in detail["packages"]] == ["bash"]
    assert detail["host"]["os_name"] == "Ubuntu 22.04"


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

    def agent(self, *command, machine="mid-1", home="home", stdin=""):
        """에이전트를 한 번 실행한 결과 (종료 코드, 표준 출력)."""
        self.now += timedelta(minutes=1)
        folder = self.tmp_path / home
        folder.mkdir(exist_ok=True)
        config = write_config(folder, server_url="https://inv.example.com", token_file=str(folder / "token"), spool_path=str(folder / "spool.db"))
        env = debian_env()
        env["fs"].files["/etc/machine-id"] = f"{machine}\n"
        self.monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin.encode())))
        code = main([*command, "--config", config], http=AsgiHttpClient(self.client), clock=lambda: self.now, **env)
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
        for row in self.client.get("/v1/tokens", headers=admin).json():
            if row["host_id"] == host_id and row["status"] == "유효":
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
