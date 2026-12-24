"""사용자·토큰·로그인 실패 SQL. 상태 변경은 auth_lock 안에서 직렬화한다."""
from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Collection

from sqlalchemy import Select, delete, insert, select, update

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
            u = S.users.c
            members = select(u.id, u.username, u.role, u.active, u.generation, u.must_change_password,
                             u.mfa_enabled_at.is_not(None).label("mfa_enabled"), u.created_at)
            members = members.where(u.id != ADMIN_TOKEN_ACTOR_ID).order_by(u.username)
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

    @staticmethod
    def _token_columns() -> list[Any]:
        return [column for column in S.access_tokens.c if column.name != "token_hash"]

    def _owned_tokens(self) -> Select:
        """토큰과 주인의 지금 상태. 같은 SELECT 에서 읽어 서로 다른 시점의 값이 섞이지 않는다."""
        t, u = S.access_tokens, S.users
        return select(*self._token_columns(), u.c.active.label("user_active"), u.c.generation.label("user_generation"),
                      u.c.role.label("user_role"), u.c.must_change_password.label("user_must_change_password"),
                      u.c.mfa_enabled_at.label("user_mfa_enabled_at"), u.c.username).select_from(t.outerjoin(u, t.c.user_id == u.c.id))

    def find_token(self, digest: str) -> dict[str, Any] | None:
        with self._conn() as c:
            row = c.execute(self._owned_tokens().where(S.access_tokens.c.token_hash == digest)).mappings().first()
            return dict(row) if row else None

    def list_tokens(self) -> list[dict[str, Any]]:
        api = self._owned_tokens().where(S.access_tokens.c.kind == "api").order_by(S.access_tokens.c.created_at.desc())
        with self._conn() as c:
            return [dict(row) for row in c.execute(api).mappings()]

    def list_sessions(self, user_id: str, now: int) -> list[dict[str, Any]]:
        t = S.access_tokens.c
        sessions = self._owned_tokens().where(t.user_id == user_id, t.kind == "session", t.revoked.is_(False), t.expires_at > now)
        with self._conn() as c:
            return [dict(row) for row in c.execute(sessions.order_by(t.created_at.desc(), t.id)).mappings()]

    def get_token(self, token_id: str) -> dict[str, Any] | None:
        with self._conn() as c:
            row = c.execute(select(*self._token_columns()).where(S.access_tokens.c.id == token_id)).mappings().first()
            return dict(row) if row else None

    def host_tokens(self, host_id: str) -> list[dict[str, Any]]:
        with self._conn() as c:
            return [dict(row) for row in c.execute(select(*self._token_columns()).where(S.access_tokens.c.host_id == host_id)).mappings()]

    def touch_token(self, token_id: str, at: str, key_id: str) -> None:
        with self._conn(write=True) as c:
            c.execute(update(S.access_tokens).where(S.access_tokens.c.id == token_id).values(last_used_at=at, key_id=key_id))

    def revoke_token(self, token_id: str) -> dict[str, Any] | None:
        token = S.access_tokens.c.id == token_id
        with self.transaction(), self._conn(write=True) as c:
            c.execute(update(S.access_tokens).where(token).values(revoked=True))
            row = c.execute(select(*self._token_columns()).where(token)).mappings().first()
            return dict(row) if row else None

    def login_failures(self, keys: Collection[str], since: int) -> dict[str, tuple[int, int]]:
        t = S.login_attempts
        with self._conn() as c:
            rows = c.execute(select(t.c.key, t.c.started_at, t.c.count).where(t.c.key.in_(keys), t.c.started_at > since))
            return {key: (started_at, count) for key, started_at, count in rows}

    def add_login_failure(self, key: str, subject: str, now: int, since: int) -> None:
        t = S.login_attempts
        with self.transaction(), self._conn(write=True) as c:
            c.execute(delete(t).where(t.c.started_at <= since))
            if not c.execute(update(t).where(t.c.key == key).values(count=t.c.count + 1)).rowcount:
                c.execute(insert(t).values(key=key, subject=subject, started_at=now, count=1))

    def clear_login_failures(self, key: str) -> None:
        with self._conn(write=True) as c:
            c.execute(delete(S.login_attempts).where(S.login_attempts.c.key == key))

    def clear_user_login_failures(self, subject: str) -> None:
        with self._conn(write=True) as c:
            c.execute(delete(S.login_attempts).where(S.login_attempts.c.subject == subject))
