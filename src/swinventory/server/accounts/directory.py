"""발급한 API 토큰의 목록과, 관리자가 살펴봐야 하는 토큰."""
from __future__ import annotations

import math
from collections import Counter
from datetime import datetime
from enum import StrEnum
from typing import Any, Callable, Literal

from swinventory.server.accounts.base import AccountPart
from swinventory.server.accounts.tokens import TokenRegistry, TokenStatus

NOTICE_SECONDS = 7 * 86_400  # 만료를 이만큼 앞두면 알린다


class TokenAlert(StrEnum):
    EXPIRING = "expiring"        # 곧 만료된다
    EXPIRED = "expired"          # 만료됐는데 회수하지 않았다
    KEY_CHANGED = "key_changed"  # 서명 키가 바뀌어 쓸 수 없다


TokenSort = Literal["created_at", "name", "owner", "role", "expires_at", "last_used_at", "status"]
_SORT: dict[str, Callable[[dict[str, Any]], Any]] = {
    "created_at": lambda row: row["created_at"],
    "name": lambda row: row["name"].casefold(),
    "owner": lambda row: (row["hostname"] or row["host_id"] or row["username"] or "").casefold(),
    "role": lambda row: row["role"],
    "expires_at": lambda row: math.inf if row["expires_at"] is None else row["expires_at"],
    "last_used_at": lambda row: row["last_used_at"] or "",
    "status": lambda row: row["status"],
}


def _is_short_enrollment(row: dict[str, Any]) -> bool:
    """설치할 때 잠깐 쓰고 버리는 등록 토큰인가. 만료되는 것이 정상이라 알리면 서버를 등록할 때마다 경고가 뜬다."""
    if row["role"] != "ingest" or row["host_id"] is not None or row["expires_at"] is None:
        return False
    return row["expires_at"] - datetime.fromisoformat(row["created_at"]).timestamp() <= NOTICE_SECONDS


class TokenDirectory(AccountPart):
    """상태는 저장하지 않고 인증과 같은 판정(TokenRegistry.status_of)으로 구한다. 그래서 SQL 이 아니라 여기서 거른다."""

    def __init__(self, registry: TokenRegistry):
        super().__init__(registry.repo, registry.clock)
        self._registry = registry

    def find(self, *, q: str = "", role: str | None = None, status: TokenStatus | None = None, alert: TokenAlert | None = None,
             host_id: str | None = None, enrolled_with: str | None = None, sort: TokenSort = "created_at", descending: bool = True) -> list[dict[str, Any]]:
        """조건에 맞는 토큰 전부. q 는 토큰·서버·사용자 이름의 일부이거나 서버 ID 의 앞부분, 또는 토큰 번호다.
        ID 는 무작위 16진수라 한가운데까지 찾으면 db1 같은 이름에 상관없는 서버가 걸린다."""
        term = q.strip().casefold()
        rows = [self._judged(row) for row in self.repo.list_tokens(role=role, host_id=host_id, enrolled_with=enrolled_with)]
        found = [row for row in rows if status in (None, row["status"]) and alert in (None, row["alert"])
                 and (not term or term == row["id"] or (row["host_id"] or "").casefold().startswith(term)
                      or any(term in (row[key] or "").casefold() for key in ("name", "hostname", "username")))]
        return sorted(found, key=_SORT[sort], reverse=descending)

    def alerts(self) -> dict[str, int]:
        """살펴봐야 하는 이유마다 토큰의 수. find(alert=…) 로 나오는 수와 같다."""
        counts = Counter(self._judged(row)["alert"] for row in self.repo.tokens_that_can_end(self._registry.keys.accepted))
        return {alert: counts[alert] for alert in TokenAlert}

    def _judged(self, row: dict[str, Any]) -> dict[str, Any]:
        status = self._registry.status_of(row)
        return {**row, "status": status, "alert": self._alert(row, status), "previous_key": self._registry.needs_previous_key(row)}

    def _alert(self, row: dict[str, Any], status: TokenStatus) -> TokenAlert | None:
        if _is_short_enrollment(row):
            return None
        if status is TokenStatus.EXPIRED:
            return TokenAlert.EXPIRED
        if status is TokenStatus.KEY_CHANGED:
            return TokenAlert.KEY_CHANGED
        soon = row["expires_at"] is not None and row["expires_at"] <= self.now() + NOTICE_SECONDS
        return TokenAlert.EXPIRING if status is TokenStatus.VALID and soon else None
