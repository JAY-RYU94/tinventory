"""승인 화면 시험이 함께 쓰는 도우미. 과거의 어느 날에서 지금까지 시계를 옮기며 실제 API 로 신청과 승인을 만든다.

계정과 처음 설치된 앱은 tests/server/approvals.py 의 office 와 같다.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from swinventory.common.models import PackageRecord
from swinventory.server.repo.sql import SqlInventoryRepository
from tests.server.approvals import ApprovalSite, office
from tests.server.conftest import Clock

HTML, QUOTED, LONG = "<img src=x onerror=alert(1)>", """it's "quoted" & more""", "긴이름" * 160


def past_office(root: Path, *, days_ago: float) -> ApprovalSite:
    return office(SqlInventoryRepository.from_url(f"sqlite:///{root / 'office.db'}"), Clock(datetime.now(timezone.utc) - timedelta(days=days_ago)))


def catch_up(site: ApprovalSite) -> None:
    """시계를 지금으로 옮긴다. 브라우저의 시계와 맞아야 남은 날과 기한이 맞는다."""
    site.clock.now = datetime.now(timezone.utc)


def token(site: ApprovalSite, who: str) -> str:
    return site.headers(who)["Authorization"].removeprefix("Bearer ")


def unclassified(name: str, version: str = "1.0", source: str = "win_registry") -> PackageRecord:
    """관리자가 아직 분류하지 않은 설치형 앱"""
    return PackageRecord(source, name, version, "x64", package_type="application")
