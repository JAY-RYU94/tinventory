"""사용자·토큰·로그인 시도 SQL. 상태 변경은 auth_lock 안에서 직렬화한다."""
from __future__ import annotations

from contextlib import contextmanager
from typing import Any

from sqlalchemy import delete, insert, select, update

from swinventory.server.repo import schema as S
from swinventory.server.repo.errors import ADMIN_TOKEN_ACTOR_ID
from swinventory.server.repo.accounts import AccountRepository
from swinventory.server.repo.sql_base import SqlMethods


class SqlAccountMethods(SqlMethods, AccountRepository):
    @contextmanager
    def auth_lock(self):
        """계정 변경·최종 관리자 보호·세션 발급을 하나의 DB 직렬화 경계로 묶는다."""
        with self._auth_thread_lock, self.transaction():
            with self._conn(write=True) as c:
                c.execute(update(S.auth_guard).where(S.auth_guard.c.id == 1).values(revision=S.auth_guard.c.revision + 1))
            yield

    def get_user(self, key: str, *, by_name: bool = False) -> dict[str, Any] | None:
        col = S.users.c.username if by_name else S.users.c.id
        with self._conn() as c:
            row = c.execute(select(S.users).where(col == key)).mappings().first()
            return dict(row) if row else None

    def list_users(self) -> list[dict[str, Any]]:
        with self._conn() as c:
            cols = [v for v in S.users.c if v.name not in {"password_hash", "failed_logins", "locked_until"}]
            members = select(*cols).where(S.users.c.id != ADMIN_TOKEN_ACTOR_ID).order_by(S.users.c.username)
            return [dict(row) for row in c.execute(members).mappings()]

    def create_user(self, values: dict[str, Any]) -> None:
        with self._conn(write=True) as c:
            c.execute(insert(S.users).values(**values))

    def update_user(self, user_id: str, values: dict[str, Any]) -> None:
        with self._conn(write=True) as c:
            c.execute(update(S.users).where(S.users.c.id == user_id).values(**values))

    def add_token(self, values: dict[str, Any]) -> None:
        with self._conn(write=True) as c:
            c.execute(insert(S.access_tokens).values(**values))

    def find_token(self, digest: str) -> dict[str, Any] | None:
        with self._conn() as c:
            # 계정의 세대·활성·역할도 동일한 SELECT 스냅샷에서 읽는다.
            t, u = S.access_tokens, S.users
            row = c.execute(select(t, u.c.active.label("user_active"), u.c.generation.label("user_generation"),
                u.c.role.label("user_role"), u.c.username).select_from(t.outerjoin(u, t.c.user_id == u.c.id))
                .where(t.c.token_hash == digest)).mappings().first()
            return dict(row) if row else None

    @staticmethod
    def _token_columns() -> list[Any]:
        return [column for column in S.access_tokens.c if column.name != "token_hash"]

    def list_tokens(self) -> list[dict[str, Any]]:
        with self._conn() as c:
            return [dict(row) for row in c.execute(select(*self._token_columns()).where(S.access_tokens.c.kind == "api")
                .order_by(S.access_tokens.c.created_at.desc())).mappings()]

    def get_token(self, token_id: str) -> dict[str, Any] | None:
        with self._conn() as c:
            row = c.execute(select(*self._token_columns()).where(S.access_tokens.c.id == token_id)).mappings().first()
            return dict(row) if row else None

    def host_tokens(self, host_id: str) -> list[dict[str, Any]]:
        with self._conn() as c:
            return [dict(row) for row in c.execute(select(*self._token_columns()).where(S.access_tokens.c.host_id == host_id)).mappings()]

    def touch_token(self, token_id: str, at: str) -> None:
        with self._conn(write=True) as c:
            c.execute(update(S.access_tokens).where(S.access_tokens.c.id == token_id).values(last_used_at=at))

    def revoke_token(self, token_id: str) -> dict[str, Any] | None:
        token = S.access_tokens.c.id == token_id
        with self.transaction(), self._conn(write=True) as c:
            c.execute(update(S.access_tokens).where(token).values(revoked=True))
            row = c.execute(select(*self._token_columns()).where(token)).mappings().first()
            return dict(row) if row else None

    def login_attempt(self, key: str, now: int) -> int:
        """해시된 IP/사용자 키의 15분 창을 센다. 만료 행은 같이 정리한다."""
        with self._conn(write=True) as c:
            c.execute(delete(S.login_attempts).where(S.login_attempts.c.started_at <= now - 900))
            row = c.execute(select(S.login_attempts).where(S.login_attempts.c.key == key)).mappings().first()
            if row:
                count = row["count"] + 1
                c.execute(update(S.login_attempts).where(S.login_attempts.c.key == key).values(count=count))
            else:
                count = 1
                c.execute(insert(S.login_attempts).values(key=key, started_at=now, count=count))
            return count

    def forgive_login_attempt(self, key: str) -> None:
        attempt = S.login_attempts
        with self._conn(write=True) as c:
            c.execute(update(attempt).where(attempt.c.key == key).values(count=attempt.c.count - 1))

    def clear_login_attempt(self, key: str) -> None:
        with self._conn(write=True) as c:
            c.execute(delete(S.login_attempts).where(S.login_attempts.c.key == key))
