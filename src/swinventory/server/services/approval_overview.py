"""개요 화면의 사용 승인 항목."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from swinventory.server.overview import OverviewSection
from swinventory.server.repo.approval_status import ApprovalStatusRepository
from swinventory.server.services.approval import RENEWAL_WINDOW
from swinventory.server.timeutil import normalize_ts


class ApprovalSection(OverviewSection):
    def __init__(self, repo: ApprovalStatusRepository):
        self._repo = repo

    def build(self, now: datetime) -> dict[str, Any]:
        counts = self._repo.approval_counts(normalize_ts(now), normalize_ts(now + RENEWAL_WINDOW))
        return {"software_approvals": {**counts, "expiring": {"approvals": counts["expiring"], "within_days": RENEWAL_WINDOW.days}}}
