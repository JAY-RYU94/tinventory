"""화면 시험이 저마다 자료를 정하는 작은 서버. 에이전트처럼 수신 API 로 보내므로 보낸 곳·토큰·시계까지 남는다."""
from __future__ import annotations

import json
import re
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

from swinventory.common.models import OsInfo
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.sql import SqlInventoryRepository
from tests.server.conftest import Clock, make_snapshot
from tests.ui.site import ADM, ING, RD, call, serving, sign_in
from tests.ui.test_ui_ux import CONTRAST_JS, NAME_CHECK_JS

UBUNTU = OsInfo("debian", "Ubuntu 22.04.5 LTS", "22.04")
ROCKY = OsInfo("rhel", "Rocky Linux 9.4 (Blue Onyx)", "9.4")
WINDOWS = OsInfo("windows", "Windows Server 2022 Datacenter", "21H2")


def assert_usable(page) -> None:
    """지금 보이는 화면이 가로로 넘치지 않고, 모든 칸과 단추에 이름이 있고, 글자가 읽히고, 빈 값이 글자로 새지 않는다."""
    widths = page.evaluate("() => [document.documentElement.scrollWidth, document.body.scrollWidth, innerWidth]")
    assert max(widths[:2]) <= widths[2], widths
    names = page.evaluate(NAME_CHECK_JS)
    assert names["bad"] == [] and names["skips"] == [], names
    faint = page.evaluate(CONTRAST_JS)["bad"]
    assert faint == [], faint
    leaked = re.findall(r".*\b(?:null|undefined|NaN)\b.*", page.locator("body").inner_text())
    assert leaked == [], leaked
    assert page.problems == []


@dataclass
class Fleet:
    base: str
    clock: Clock
    repo: SqlInventoryRepository    # 지금은 받지 않지만 예전에 저장된 값을 넣을 때
    logins: dict[str, str] = field(default_factory=dict)

    def report(self, host_id: str, hostname: str | None = None, *, os: OsInfo = UBUNTU, ago: timedelta = timedelta(0),
               clock_off: timedelta = timedelta(0), token: str = ING, **snapshot) -> dict:
        """ago 만큼 전에 한 번 수집해 보낸다. clock_off 는 보내는 서버의 시계가 앞선 정도다."""
        self.clock.now = datetime.now(timezone.utc) - ago
        theirs = self.clock.now + clock_off
        body = replace(make_snapshot(host_id=host_id, hostname=hostname or host_id, at=theirs, **snapshot), os=os)
        request = urllib.request.Request(f"{self.base}/v1/ingest", method="POST", data=json.dumps(body.to_dict()).encode(), headers={
            "Authorization": f"Bearer {token}", "Content-Type": "application/json", "X-Swinventory-Sent-At": theirs.isoformat()})
        with urllib.request.urlopen(request) as response:
            self.clock.now = datetime.now(timezone.utc)
            return json.load(response)

    def call(self, path: str, method: str = "GET", body=None, token: str = ADM):
        return call(self.base, path, token, method, body)

    def _login(self, username: str, role: str) -> str:
        """계정은 처음 부를 때 한 번 만든다. 한 모듈의 시험들이 서버 하나를 함께 쓴다."""
        if username not in self.logins:
            self.logins[username] = sign_in(self.base, username, role)
        return self.logins[username]

    def requester(self, *host_ids: str) -> str:
        """host_ids 만 볼 수 있는 요청자의 로그인. 대상 서버는 관리자의 개인 로그인으로만 정한다."""
        token, manager = self._login("requester", "request"), self._login("manager", "admin")
        user_id = self.call("/v1/auth/me", token=token)["user_id"]
        self.call(f"/v1/software-request-scopes/{user_id}", "PUT", {"host_ids": list(host_ids)}, token=manager)
        return token


@contextmanager
def running_fleet(root: Path) -> Iterator[Fleet]:
    """호스트가 하나도 없는 서버."""
    agents, clock = root / "agents", Clock(datetime.now(timezone.utc))
    agents.mkdir()
    settings = ApiSettings(ingest_tokens=(ING,), read_tokens=(RD,), admin_tokens=(ADM,))
    repo = SqlInventoryRepository.from_url(f"sqlite:///{root / 'fleet.db'}")
    app = create_app(repo, settings, clock=clock, env={"SWINV_JWT_SECRET": "ui-fleet-secret-" + "x" * 48}, agent_dir=agents)
    with serving(app) as base:
        yield Fleet(base, clock, repo)
