"""서버 등록: 여러 서버가 함께 쓰는 등록 토큰을 그 서버에만 쓸 수 있는 수집 토큰으로 바꾼다.

수집 토큰은 호스트에 고정되고 만료가 없다. 만료를 두면 서버마다 재발급해야 해서 결국 공용 토큰을 그대로 쓰게 된다.
대신 관리자가 언제든 회수할 수 있고, 마지막 사용 시각과 발급 기록이 남는다.
"""
from __future__ import annotations

from typing import Any

from swinventory.server.accounts import Accounts
from swinventory.server.accounts.tokens import TokenStatus
from swinventory.server.audit import Recorder
from swinventory.server.auth import Collector

_NEWCOMERS = 100  # 등록 화면에 한 번에 보여 줄 서버 수. 전체 수는 따로 센다


class EnrollmentRefused(Exception):
    """등록할 수 없는 요청. 하위 예외가 이유를 구분한다."""


class InvalidEnrollmentToken(EnrollmentRefused):
    """확인과 발급 사이에 등록 토큰이 회수됐다."""


class OtherHostToken(EnrollmentRefused):
    """다른 호스트에 고정된 수집 토큰으로 등록하려 했다."""


class AlreadyEnrolled(EnrollmentRefused):
    """이미 쓰고 있는 토큰이 있다. 등록 토큰만으로 남의 서버 자리를 빼앗을 수 없다."""


class HostEnrollment:
    def __init__(self, accounts: Accounts):
        self._accounts = accounts
        self._repo = accounts.repo

    def exchange(self, collector: Collector, host_id: str, hostname: str, record: Recorder) -> str | None:
        """이 호스트의 새 수집 토큰. 이미 이 호스트용 토큰으로 요청했으면 None(그 토큰을 계속 쓴다)."""
        if collector.host_id is not None:
            if not collector.may_report(host_id):
                raise OtherHostToken
            return None
        with self._repo.auth_lock():
            if collector.token_id and not self._usable(self._repo.get_token(collector.token_id)):
                raise InvalidEnrollmentToken
            self._release(host_id, record)
            name = f"{hostname[:80]} (자동 등록)"
            issued = self._accounts.tokens.issue_host_token(host_id, name)
            record("token.create", "token", issued["id"], after={"name": name, "role": "ingest", "host_id": host_id, "expires_at": None})
        return issued["access_token"]

    def _release(self, host_id: str, record: Recorder) -> None:
        """새 토큰을 내주기 전에 이 호스트의 이전 토큰을 회수한다. 한 번이라도 쓴 토큰이 살아 있으면 내주지 않는다.

        쓰지 않은 토큰은 응답을 받지 못한 설치의 흔적이다. 키가 바뀌어 무효가 된 토큰도 회수해 두어야 키를 되돌릴 때 살아나지 않는다."""
        status = self._accounts.tokens.status_of
        alive = [token for token in self._repo.host_tokens(host_id) if status(token) in (TokenStatus.VALID, TokenStatus.KEY_CHANGED)]
        if any(self._usable(token) and (not token["enrolled"] or token["last_used_at"] is not None) for token in alive):
            raise AlreadyEnrolled
        for token in alive:
            self._repo.revoke_token(token["id"])
            record("token.revoke", "token", token["id"], before={k: token[k] for k in ("name", "role", "user_id", "host_id")})

    def _usable(self, token: dict[str, Any] | None) -> bool:
        return token is not None and self._accounts.tokens.in_force(token)

    def newcomers(self, after: int | None) -> dict[str, Any]:
        """after 커서 뒤에 처음 수집된 서버. 커서를 주지 않으면 지금 위치만 돌려준다."""
        if after is None:
            return {"cursor": self._repo.latest_report(), "total": 0, "hosts": []}
        total, hosts = self._repo.first_reported_after(after, _NEWCOMERS)
        return {"cursor": after, "total": total, "hosts": hosts}
