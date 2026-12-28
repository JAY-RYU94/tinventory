"""화면 테스트용 서버: 데모 자료를 넣어 실제 uvicorn 으로 띄운다."""
from __future__ import annotations

import importlib.util
import json
import threading
import time
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

import pytest

pytest.importorskip("uvicorn", reason="uvicorn 이 설치되어 있지 않다")
import uvicorn  # noqa: E402

from swinventory.common.models import KernelInfo, OsInfo, PackageRecord, Snapshot  # noqa: E402
from swinventory.server.app import ApiSettings, create_app  # noqa: E402
from swinventory.server.repo.sql import SqlInventoryRepository  # noqa: E402
from swinventory.server.services.ingest import IngestService  # noqa: E402
from tests.server.access import PASSWORD, TEMPORARY  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
CLUSTER_A = "a1" * 32
BIG_HOST = "b" * 32
RD, ADM, ING = "rd", "adm", "ing"


@contextmanager
def serving(app) -> Iterator[str]:
    """127.0.0.1 의 빈 포트에서 앱을 돌리고 그 주소를 준다."""
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_config=None, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 20
        while not server.started:
            assert thread.is_alive() and time.monotonic() < deadline, "서버가 시작되지 않았다"
            time.sleep(0.01)
        yield f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"
    finally:
        server.should_exit = True
        thread.join(10)


_direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # 기본 것은 처음 쓸 때의 프록시 설정을 기억해 이 컴퓨터의 서버도 프록시에 묻는다


def call(base: str, path: str, token: str = ADM, method: str = "GET", body=None):
    req = urllib.request.Request(base + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with _direct.open(req) as res:
        raw = res.read()
    return json.loads(raw) if raw else None


def sign_in(base: str, username: str, role: str) -> str:
    """개인 계정을 만들고 첫 비밀번호까지 바꾼 로그인 토큰. 승인·판정처럼 누가 했는지 남기는 일은 공용 토큰으로 할 수 없다."""
    account = {"username": username, "password": TEMPORARY}
    call(base, "/v1/users", method="POST", body={**account, "role": role})
    first = call(base, "/v1/auth/login", method="POST", body=account)["access_token"]
    return call(base, "/v1/auth/password", first, "POST", {"current_password": TEMPORARY, "new_password": PASSWORD})["access_token"]


def host_snapshot(host_id: str, hostname: str, at: datetime, packages=()) -> Snapshot:
    """OS·커널·dpkg 만 수집한 Ubuntu 호스트."""
    return Snapshot(host_id=host_id, hostname=hostname, collected_at=at.isoformat(), agent_version="0.1.0",
                    os=OsInfo("debian", "Ubuntu 22.04.4 LTS", "22.04"), kernel=KernelInfo("5.15.0-100-generic", ("5.15.0-100-generic",), False),
                    packages=list(packages), interfaces=[], ports=[], hardware=None, containers=[], k8s=None,
                    collected=["os", "kernel", "software.dpkg"], errors={})


@contextmanager
def host_tags(base: str, host_id: str, tags: dict[str, str] | None):
    """호스트 태그를 잠시 바꾸고(관리자 API) 끝나면 원래대로 돌린다 — 모듈 단위로 공유하는 시드를 뒤의 테스트도 본다. tags 가 None 이면 아무것도 하지 않는다."""
    if tags is None:
        yield
        return
    before = call(base, f"/v1/hosts/{host_id}")["tags"]
    call(base, f"/v1/hosts/{host_id}/tags", method="PUT", body=tags)
    try:
        yield
    finally:
        call(base, f"/v1/hosts/{host_id}/tags", method="PUT", body=before)


# 메뉴마다 목록과 상세를 하나씩. 자료의 번호가 필요한 상세는 Site.routes 가 더한다.
SCREENS = (
    "#/overview", "#/overview/refused", "#/hosts", "#/assets", "#/assets/new", "#/software", "#/software/openssl", "#/kernels",
    "#/containers", "#/containers/images", "#/containers/images/nginx", "#/containers/list", "#/network", "#/network/ports", "#/network/ports/tcp/22",
    "#/business-apps", "#/business-apps/unapproved", "#/business-apps/expiring", "#/business-apps/allowlist", "#/sw-requests", "#/cves",
    "#/events", "#/reports", "#/reports/facts", "#/enroll",
    "#/settings", "#/settings/feeds", "#/settings/ai", "#/accounts", "#/users", "#/tokens", "#/audit",
)
ASSET_TABS = ("overview", "software", "cves", "network", "history")
HOST_SECTIONS = ("software", "cves", "network", "kernel", "containers", "events")      # 첫 탭의 주소에는 section 이 없다


@dataclass
class Site:
    base: str
    base_with_agents: str
    unknown_kind_host: str      # 자산 미등록 + 장비 정보 없음(구분을 알 수 없음)
    unregistered_vm_host: str   # 자산 미등록 + VM 으로 감지
    mismatch_asset: int         # 대장과 수집값이 어긋난 자산(P-1099)
    linked_asset: int
    report_id: int

    def route(self, name: str) -> str:
        return {"host_detail": f"#/hosts/{self.unknown_kind_host}", "cluster": f"#/containers/clusters/{CLUSTER_A}",
                "asset_edit": f"#/assets/{self.mismatch_asset}/edit", "report": f"#/reports/{self.report_id}",
                "big_host": f"#/hosts/{BIG_HOST}?section=software"}[name]

    @property
    def routes(self) -> list[str]:
        """'모든 화면'을 말하는 시험이 도는 주소."""
        details = [self.route(name) for name in ("host_detail", "big_host", "asset_edit", "cluster", "report")]
        return [*SCREENS, *details, *(f"#/assets/{self.linked_asset}?tab={tab}" for tab in ASSET_TABS),
                *(f"{self.route('host_detail')}?section={section}" for section in HOST_SECTIONS)]


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_demo_for_ui", REPO_ROOT / "scripts" / "seed_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _add_big_host(repo, now: datetime) -> None:
    """패키지 450개 호스트 — 200행 상한·'더 보기'·버전 정렬(2.2.x < 2.10.x)을 시험하려면 행이 많아야 한다."""
    packages = [PackageRecord("dpkg", f"pkg-{i:03d}", f"2.{i % 12}.{i % 5}", "amd64") for i in range(450)]
    IngestService(repo, clock=lambda: now).ingest(host_snapshot(BIG_HOST, "big01.corp.example", now, packages))


@contextmanager
def running_site(root: Path) -> Iterator[Site]:
    """scripts/seed_demo.py 의 자료로 띄운 서버. 관리·조회·수집 토큰은 ADM·RD·ING 다."""
    url = f"sqlite:///{root / 'ui.db'}"
    now = datetime.now(timezone.utc)
    _load_seed().seed(url, now)
    repo = SqlInventoryRepository.from_url(url)
    _add_big_host(repo, now)
    repo.add_report(now.isoformat(), "test-model", "# 제목\n\n| 열 | 값 |\n|---|---|\n| a | 1 |\n\n- 항목", {"hosts": 1}, 10, 20)
    settings = ApiSettings(ingest_tokens=(ING,), read_tokens=(RD,), admin_tokens=(ADM,),
                           public_url="https://inventory.example.test")
    empty_agents = root / "agents-empty"
    empty_agents.mkdir()
    full_agents = root / "agents-full"
    full_agents.mkdir()
    for name in ("swinventory-agent.pyz", "install.sh", "swinventory-agent-win-x64.exe", "install.ps1"):
        (full_agents / name).write_bytes(b"x" * 64)
    env = {"SWINV_JWT_SECRET": "ui-test-secret-" + "x" * 48}
    with (serving(create_app(repo, settings, env=env, agent_dir=empty_agents)) as base,
          serving(create_app(repo, settings, env=env, agent_dir=full_agents)) as base_with_agents):
        unregistered = call(base, "/v1/assets?status=unregistered")
        registered = [row for row in call(base, "/v1/assets") if row["asset"]]
        yield Site(base, base_with_agents,
                   unknown_kind_host=next(row["host_id"] for row in unregistered if row["kind"] == "unknown" and row["host_id"] != BIG_HOST),
                   unregistered_vm_host=next(row["host_id"] for row in unregistered if row["kind"] == "virtual"),
                   mismatch_asset=next(row["asset"]["id"] for row in registered if row["flags"]),
                   linked_asset=next(row["asset"]["id"] for row in registered if row["status"] == "linked" and not row["flags"]),
                   report_id=call(base, "/v1/reports")[0]["id"])
