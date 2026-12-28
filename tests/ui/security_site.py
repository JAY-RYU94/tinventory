"""취약점 화면 시험이 함께 쓰는 서버. 외부 서비스의 대역으로 실제 동기화를 돌려, 화면이 실제 판정을 본다."""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tests.ui.site import ADM, RD, call, serving, sign_in  # 먼저 가져와야 uvicorn 이 없는 환경에서 모듈이 건너뛰어진다
from swinventory.common.models import OsInfo, PackageRecord
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.feeds.osv import OsvFeed
from swinventory.server.impact import Assessment, Finding
from swinventory.server.repo.sql import SqlInventoryRepository
from swinventory.server.services.ingest import IngestService
from swinventory.server.timeutil import normalize_ts
from tests.server.conftest import SYSTEMS, Clock, make_snapshot
from tests.server.feed_fakes import FakeTimer, FakeWeb

EVIDENCE = "배포판의 공지에서 확인했습니다."


def deb(name: str, version: str, arch: str = "amd64") -> PackageRecord:
    """소스 패키지가 자신인 Debian 패키지"""
    return PackageRecord("dpkg", name, version, arch, name)


def npm(name: str, version: str) -> PackageRecord:
    return PackageRecord("npm", name, version)


class SecuritySite:
    base: str

    def __init__(self, root: Path):
        self.clock = Clock(datetime.now(timezone.utc) - timedelta(hours=2))
        self.repo = SqlInventoryRepository.from_url(f"sqlite:///{root / 'security.db'}")
        self.web = FakeWeb(self.clock)
        self.app = create_app(self.repo, ApiSettings(read_tokens=(RD,), admin_tokens=(ADM,)), clock=self.clock,
                              env={"SWINV_JWT_SECRET": "ui-security-secret-" + "x" * 48}, agent_dir=root)
        self._ingest = IngestService(self.repo, clock=self.clock)

    def install(self, host_id: str, system: str, *packages: PackageRecord, kernels: tuple[str, ...] = ("5.15-91",)) -> None:
        """SYSTEMS 의 OS 로 서버 한 대를 만들고 패키지를 설치한다. 같은 서버로 다시 부르면 목록을 바꾼다. kernels 는 설치된 커널이고 첫 번째가 돌고 있다."""
        self.clock.advance(minutes=1)
        sources = sorted({package.source for package in packages} | {"dpkg", "rpm", "npm"})
        snapshot = make_snapshot(host_id=host_id, hostname=f"{host_id}.example", at=self.clock(), packages=packages, sources=sources,
                                 kernel=kernels[0], installed=kernels)
        self._ingest.ingest(replace(snapshot, os=SYSTEMS[system]))

    def windows(self, host_id: str, name: str, build: str) -> None:
        snapshot = make_snapshot(host_id=host_id, hostname=f"{host_id}.example", at=self.clock(), kernel=build)
        self._ingest.ingest(replace(snapshot, os=OsInfo("windows", name, "21H2")))

    def sync(self, *, exclude: tuple[str, ...] = ()) -> None:
        result = OsvFeed(self.repo, self.clock, self.web, FakeTimer(self.clock), exclude).sync(lambda done, total: None)
        assert result.state == "ok", result

    def answered(self, answers: dict[tuple[str, ...], dict[str, str] | None]) -> None:
        """피드의 답을 그대로 정한다: (생태계, 출처, 이름, 버전[, 원본]) → {취약점: 판정}. 비어 있으면 일치하는 공지가 없는 것이고, None 이면 답을 얻지 못한 것이다."""
        at = normalize_ts(self.clock())
        self.repo.record_vulnerability_feed("osv", "ok", at, at)
        self.repo.replace_assessments("osv", [
            Assessment([(*product, "")[:5]], {cve_id: Finding(status, (f"DSA-{cve_id}",)) for cve_id, status in (found or {}).items()},
                       "not_assessed" if found is None else "no_observed_match") for product, found in answers.items()], at)

    def published(self, cve_id: str, **fields) -> None:
        """공지에서 읽은 취약점 하나. NVD 자료는 없다."""
        self.repo.fill_vulnerabilities([{"cve_id": cve_id, "description": f"{cve_id} 설명", "references": [], "malicious": False,
                                         "modified_at": normalize_ts(self.clock()), "cvss_score": None, "cvss_severity": None, "cvss_source": "", **fields}])

    def call(self, path: str, method: str = "GET", body=None, token: str = ADM):
        return call(self.base, path, token, method, body)

    def judge(self, token: str, cve_id: str, name: str, status: str, *, source: str = "dpkg", arch: str = "amd64", **fields) -> dict:
        """관리자의 판정을 저장한다. 이미 판정이 있으면 그것을 고친다."""
        found = self.matches(cve_id).get((name, arch))
        return self.call("/v1/vulnerabilities/matches", "PUT", {
            "cve_id": cve_id, "source": source, "name": name, "arch": arch, "status": status, "evidence": EVIDENCE,
            "expected_revision": found["revision"] if found else None, **fields}, token)

    def matches(self, cve_id: str) -> dict[tuple[str, str], dict]:
        return {(match["name"], match["arch"]): match for match in self.call(f"/v1/vulnerabilities/{cve_id}")["matches"]}

    def person(self, name: str, role: str = "admin") -> str:
        return sign_in(self.base, name, role)

    def requester(self, manager: str, name: str, *host_ids: str) -> str:
        """host_ids 만 볼 수 있는 요청자의 로그인. 대상 서버는 관리자의 개인 로그인으로만 정한다."""
        token = self.person(name, "request")
        user_id = self.call("/v1/auth/me", token=token)["user_id"]
        self.call(f"/v1/software-request-scopes/{user_id}", "PUT", {"host_ids": list(host_ids)}, manager)
        return token


@contextmanager
def running_security_site(root: Path) -> Iterator[SecuritySite]:
    site = SecuritySite(root)
    with serving(site.app) as site.base:
        yield site
