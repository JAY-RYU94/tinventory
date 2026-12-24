"""자산 대장 SQL."""
from __future__ import annotations

from typing import Any, Collection

from sqlalchemy import and_, delete, insert, select, update

from swinventory.server.repo import schema as S
from swinventory.server.repo.assets import AssetRepository, StaleAssetError
from swinventory.server.repo.sql_base import SqlMethods


class SqlAssetMethods(SqlMethods, AssetRepository):
    _ASSET_FIELDS = ("asset_no", "kind", "serial", "hostname", "domain", "ip", "parent_asset_id", "host_id", "note",
                     "primary_owner", "secondary_owner")

    def _asset_values(self, values: dict[str, Any]) -> dict[str, Any]:
        # 구형 저장소 호출자도 담당자 없이 자산을 저장할 수 있다.
        out = {k: values.get(k, "") if k in {"primary_owner", "secondary_owner"} else values[k] for k in self._ASSET_FIELDS}
        out["asset_no_key"] = values["asset_no"].casefold()
        return out

    def list_assets(self) -> list[dict[str, Any]]:
        with self._conn() as c:
            return [{k: v for k, v in r.items() if k != "asset_no_key"}
                    for r in c.execute(select(S.assets).order_by(S.assets.c.id)).mappings()]

    def get_asset(self, asset_id: int) -> dict[str, Any] | None:
        with self._conn() as c:
            row = c.execute(select(S.assets).where(S.assets.c.id == asset_id)).mappings().first()
        return {k: v for k, v in row.items() if k != "asset_no_key"} if row else None

    def create_asset(self, values: dict[str, Any], at: str) -> int:
        with self.transaction(), self._conn(write=True) as c:
            res = c.execute(insert(S.assets).values(**self._asset_values(values), created_at=at, updated_at=at))
            return int(res.inserted_primary_key[0])

    def update_asset(self, asset_id: int, values: dict[str, Any], at: str, expected_revision: int | None = None) -> bool:
        with self.transaction(), self._conn(write=True) as c:
            where = S.assets.c.id == asset_id
            update_values = {**self._asset_values(values), "updated_at": at}
            if expected_revision is not None:
                where = and_(where, S.assets.c.revision == expected_revision)
                update_values["revision"] = expected_revision + 1
            else:  # 구형 클라이언트와의 호환 쓰기도 revision 을 증가시켜 열린 폼을 무효화한다.
                update_values["revision"] = S.assets.c.revision + 1
            res = c.execute(update(S.assets).where(where).values(**update_values))
            if res.rowcount == 0 and expected_revision is not None:
                if c.execute(select(S.assets.c.id).where(S.assets.c.id == asset_id)).first():
                    raise StaleAssetError("다른 요청이 먼저 바꾼 자산입니다")
            return res.rowcount > 0

    def delete_asset(self, asset_id: int) -> bool:
        with self.transaction(), self._conn(write=True) as c:
            return c.execute(delete(S.assets).where(S.assets.c.id == asset_id)).rowcount > 0

    def existing_hosts(self, host_ids: Collection[str]) -> set[str]:
        with self._conn() as c:
            return set(c.execute(select(S.hosts.c.host_id).where(S.hosts.c.host_id.in_(sorted(host_ids)))).scalars())

    def deleted_hostnames(self, host_ids: Collection[str]) -> dict[str, str]:
        gone = S.deleted_hosts
        with self._conn() as c:
            return {r.host_id: r.hostname for r in c.execute(select(gone).where(gone.c.host_id.in_(sorted(host_ids))))}
