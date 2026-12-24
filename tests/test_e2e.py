"""층간 계약: 에이전트가 만든 스냅샷을 에이전트 전송 계층으로 보내 실제 서버가 적재하는지."""
import json
import time
from urllib.parse import urlparse

from fastapi.testclient import TestClient

from swinventory.agent.cli import main
from swinventory.agent.transport.http import HttpPoster, HttpResponse
from swinventory.agent.transport.spool import SqliteSpool
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.sql import SqlInventoryRepository
from tests.agent.test_cli import debian_env, write_config
from tests.agent.test_containers import published
from tests.fakes import FakeDirectoryScanner


class AsgiPoster(HttpPoster):
    def __init__(self, client):
        self.client = client

    def post(self, url, body, headers, timeout):
        r = self.client.post(urlparse(url).path, content=body, headers=headers)
        return HttpResponse(r.status_code, r.content)


def test_agent_to_server_roundtrip(tmp_path):
    repo = SqlInventoryRepository.from_url("sqlite://")
    client = TestClient(create_app(repo, ApiSettings(ingest_tokens=("tok",), read_tokens=("rd",))))
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="tok",
                       spool_path=str(tmp_path / "spool.db"))
    assert main(["collect", "--config", cfg], poster=AsgiPoster(client), **debian_env()) == 0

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
    assert main(["collect", "--config", cfg], poster=AsgiPoster(client), **env) == 0
    detail = client.get("/v1/hosts/mid-1", headers={"Authorization": "Bearer rd"}).json()
    assert sorted(p["name"] for p in detail["packages"]) == ["bash", "left-pad"]
    assert SqliteSpool(spool).count() == SqliteSpool(spool).rejected_count() == 0


def test_moving_an_image_tag_is_not_an_image_change(tmp_path):
    """도커에서 태그만 다른 이미지로 옮기면 실행 중인 컨테이너는 그대로다. 컨테이너를 새로 만들어야 변경이다."""
    repo = SqlInventoryRepository.from_url("sqlite://")
    client = TestClient(create_app(repo, ApiSettings(ingest_tokens=("tok",), read_tokens=("rd",))))
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="tok", spool_path=str(tmp_path / "spool.db"))
    old, new = f"sha256:{'a' * 64}", f"sha256:{'b' * 64}"

    def collect(image: str, image_id: str, *, tag_points_to: str):
        container = {"id": "c" * 64, "name": "/web", "image": image, "image_id": image_id, "state": "running", "created": "2026-12-24T09:24:17Z"}
        listed = {"repository": "team/web", "tag": "1.0", "digest": tag_points_to, "id": tag_points_to}
        env = debian_env()
        env["fs"].files.update(published("docker=ok", collected_at__txt=str(int(time.time())), docker_ps__jsonl=json.dumps(container),
                                         docker_images__jsonl=json.dumps(listed)))
        assert main(["collect", "--config", cfg], poster=AsgiPoster(client), **env) == 0
        reader = {"Authorization": "Bearer rd"}
        (stored,) = client.get("/v1/hosts/mid-1", headers=reader).json()["containers"]
        events = client.get("/v1/events", headers=reader).json()
        return stored["image_id"], [(e["event_type"], e["old_value"], e["new_value"]) for e in events]

    assert collect("team/web:1.0", old, tag_points_to=old) == (old, [])
    assert collect("team/web:1.0", old, tag_points_to=new) == (old, [])
    assert collect("team/web:2.0", new, tag_points_to=new) == (new, [("container_image_changed", "1.0", "2.0")])


def test_wrong_token_is_spooled_not_dropped(tmp_path):
    repo = SqlInventoryRepository.from_url("sqlite://")
    client = TestClient(create_app(repo, ApiSettings(ingest_tokens=("right",))))
    spool = tmp_path / "spool.db"
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="wrong", spool_path=str(spool))
    assert main(["collect", "--config", cfg], poster=AsgiPoster(client), **debian_env()) == 0
    assert repo.list_hosts() == []  # 서버에는 안 들어갔지만
    assert SqliteSpool(spool, max_items=10).count() == 1  # 스풀에 보관돼 토큰 교정 후 재전송된다
