"""자산 대장 SQL."""
from __future__ import annotations

from contextlib import contextmanager, nullcontext
from datetime import datetime
from functools import partial
from typing import Any, Callable, Collection, Iterator, Sequence

from sqlalchemy import Connection, bindparam, delete, false, insert, select, text, update

from swinventory.server.repo import schema as S
from swinventory.server.repo.assets import AssetRepository
from swinventory.server.repo.crypto import keys_of
from swinventory.server.repo.sql_base import SqlMethods
from swinventory.server.repo.sql_query import one_of


def _first_revision(at: str) -> int:
    """등록한 시각(분)에서 시작한다. 모두 1 에서 시작하면, 지우고 같은 번호로 다시 등록한 자산을 예전 파일이 같은 자산으로 알고 덮는다."""
    return int(datetime.fromisoformat(at).timestamp()) // 60


class SqlAssetMethods(SqlMethods, AssetRepository):
    _ASSET_FIELDS = ("asset_no", "kind", "serial", "hostname", "domain", "ip", "parent_asset_id", "host_id", "note",
                     "primary_owner", "secondary_owner")

    def _asset_values(self, values: dict[str, Any], key_of: Callable[[str], str]) -> dict[str, Any]:
        # 구형 저장소 호출자도 담당자 없이 자산을 저장할 수 있다.
        out = {k: values.get(k, "") if k in {"primary_owner", "secondary_owner"} else values[k] for k in self._ASSET_FIELDS}
        out["asset_no_key"] = key_of(values["asset_no"])
        return out

    @staticmethod
    def _key_of(c: Connection) -> Callable[[str], str]:
        """자산번호의 유일성을 지키는 값. 암호화 키를 바꾸는 동안에는 DB 가 아직 쓰는 키로 만들어야 서로 견줄 수 있다."""
        keys = keys_of(c.dialect)
        if keys is None:
            return str.casefold
        return partial(keys.asset_no_key, check=c.execute(select(S.data_protection_state.c.key_check)).scalar_one())

    @contextmanager
    def asset_transaction(self) -> Iterator[None]:
        postgres = self._engine.dialect.name == "postgresql"
        # SQLite 인메모리 연결은 스레드가 공유한다. 파일 DB 에서는 읽기 전에 쓰기 잠금을 건다. PostgreSQL 의 이 잠금은 읽기를 막지 않는다
        with (nullcontext() if postgres else self._auth_thread_lock), self.transaction(), self._conn(write=True) as c:
            c.execute(text("LOCK TABLE assets IN SHARE ROW EXCLUSIVE MODE") if postgres
                      else update(S.assets).where(false()).values(revision=S.assets.c.revision))
            yield

    def list_assets(self) -> list[dict[str, Any]]:
        with self._conn() as c:
            return [{k: v for k, v in r.items() if k != "asset_no_key"}
                    for r in c.execute(select(S.assets).order_by(S.assets.c.id)).mappings()]

    def get_asset(self, asset_id: int) -> dict[str, Any] | None:
        with self._conn() as c:
            row = c.execute(select(S.assets).where(S.assets.c.id == asset_id)).mappings().first()
        return {k: v for k, v in row.items() if k != "asset_no_key"} if row else None

    def create_asset(self, values: dict[str, Any], at: str) -> int:
        return self.create_assets([values], at)[0]

    def create_assets(self, rows: Sequence[dict[str, Any]], at: str) -> list[int]:
        if not rows:
            return []
        with self.transaction(), self._conn(write=True) as c:    # 돌아오는 순서는 정해져 있지 않으므로 유일한 자산번호로 맞춘다
            key_of = self._key_of(c)
            values = [{**self._asset_values(row, key_of), "created_at": at, "updated_at": at, "revision": _first_revision(at)} for row in rows]
            ids = {r.asset_no_key: r.id for r in c.execute(insert(S.assets).returning(S.assets.c.asset_no_key, S.assets.c.id), values)}
        return [ids[row["asset_no_key"]] for row in values]

    def update_assets(self, changes: Sequence[tuple[int, dict[str, Any]]], at: str) -> None:
        if not changes:
            return
        t = S.assets
        with self.transaction(), self._conn(write=True) as c:
            key_of = self._key_of(c)
            c.execute(update(t).where(t.c.id == bindparam("asset_id"))
                      .values(revision=t.c.revision + 1, updated_at=at, **{key: bindparam(key) for key in (*self._ASSET_FIELDS, "asset_no_key")}),
                      [{**self._asset_values(values, key_of), "asset_id": asset_id} for asset_id, values in changes])

    def delete_asset(self, asset_id: int) -> None:
        with self.transaction(), self._conn(write=True) as c:
            c.execute(delete(S.assets).where(S.assets.c.id == asset_id))

    def release_hosts(self, asset_ids: Sequence[int]) -> None:
        if not asset_ids:
            return
        with self.transaction(), self._conn(write=True) as c:
            c.execute(update(S.assets).where(S.assets.c.id.in_(asset_ids)).values(host_id=None))

    def host_ids(self) -> set[str]:
        with self._conn() as c:
            return set(c.execute(select(S.hosts.c.host_id)).scalars())

    def deleted_hostnames(self, host_ids: Collection[str]) -> dict[str, str]:
        gone = S.deleted_hosts
        with self._conn() as c:
            return {r.host_id: r.hostname for r in c.execute(select(gone).where(one_of(gone.c.host_id, host_ids)))}
