"""암호화 키를 바꾼 뒤 이전 키로 된 값을 지금 키로 옮긴다."""
from __future__ import annotations

from collections.abc import Sequence

from sqlalchemy import Column, Table, select, update

from swinventory.server.repo import schema as S
from swinventory.server.repo.crypto import DataKeys, keys_of
from swinventory.server.repo.errors import DeadlockError, retry_once_on
from swinventory.server.repo.protection import ENCRYPTED, ProtectionRepository, Reencrypted, Row, name_of, read_page, set_asset_keys, write_page
from swinventory.server.repo.sql_base import SqlMethods
from swinventory.server.secrets import SecretError


class SqlProtectionMethods(SqlMethods, ProtectionRepository):
    def reencrypt(self) -> Reencrypted:
        result, keys = Reencrypted(), keys_of(self._engine.dialect)
        if keys is None:
            return result
        for table, columns in ENCRYPTED:
            after: Row | None = None
            while True:
                with self._conn() as c:
                    rows = read_page(c, table, columns, after)
                if not rows:
                    break
                count, complete = self._renew(keys, table, columns, rows, result.unreadable)
                result.count += count
                after = rows[-1] if complete else after
        self._adopt_current_key(keys)  # 읽지 못한 값이 남아도 바꾼다. 이전 키로도 읽지 못한 값이라 이전 키를 두어도 되살아나지 않는다
        return result

    @retry_once_on(DeadlockError)
    def _renew(self, keys: DataKeys, table: Table, columns: Sequence[Column], rows: Sequence[Row], unreadable: set[str]) -> tuple[int, bool]:
        def renewed(column: Column, value: str) -> str:
            try:
                return keys.renewed(value)
            except SecretError:
                unreadable.add(name_of(column))
                return value

        with self.transaction(), self._conn(write=True) as c:
            if hosts := {row["host_id"] for row in rows if row.get("host_id")}:
                self._lock_hosts(c, hosts)
            return write_page(c, table, columns, rows, renewed)

    @retry_once_on(DeadlockError)
    def _adopt_current_key(self, keys: DataKeys) -> None:
        """자산번호의 색인 키와 확인값을 함께 바꾼다. 다 옮기기 전에 바꾸면 이전 키를 지운 서버가 읽지 못할 값이 남은 채로 뜬다."""
        t = S.data_protection_state
        with self.asset_transaction(), self._conn(write=True) as c:
            if c.scalar(select(t.c.key_check)) != keys.check:
                set_asset_keys(c, keys, keys.check)
                c.execute(update(t).values(key_check=keys.check))
