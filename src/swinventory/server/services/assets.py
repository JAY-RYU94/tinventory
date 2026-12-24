"""자산 대장 변경. 규칙 검사와 저장, 감사 기록을 묶는다. 규칙은 assetledger 가, 연결 계산은 assetview 가 정한다."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
from typing import Any, Callable, Iterable, Iterator, Mapping

from swinventory.server.assetcsv import Change, Mode, plan_import
from swinventory.server.assetledger import FIELDS, AssetConflict, AssetIn, AssetNotFound, Ledger, listed
from swinventory.server.audit import AuditedChange, Recorder
from swinventory.server.repo.assets import StaleAssetError
from swinventory.server.repo.base import ConflictError, InventoryRepository
from swinventory.server.timeutil import normalize_ts

_NEW = 0    # 저장하기 전의 새 자산. DB 가 주는 번호는 1 부터다


def _audited(asset: Mapping[str, Any]) -> dict[str, Any]:
    return {field: asset[field] for field in FIELDS}


class AssetLedgerService:
    def __init__(self, repo: InventoryRepository, clock: Callable[[], datetime]):
        self._repo = repo
        self._clock = clock

    def create(self, asset: AssetIn, record: Recorder) -> dict[str, Any]:
        ledger, values = self._ledger(), asset.values()
        ledger.put(_NEW, values)
        ledger.check(_NEW)
        with self._saving() as at:
            return self._saved(self._repo.create_asset(values, at), "asset.create", record, before=None)

    def update(self, asset_id: int, asset: AssetIn, expected_revision: int | None, record: Recorder) -> dict[str, Any]:
        """expected_revision 이 없어도, 규칙을 검사한 다음 저장하기 전에 바뀐 자산은 덮어쓰지 않는다."""
        ledger, values = self._ledger(), asset.values()
        before = ledger.get(asset_id)
        if before is None:
            raise AssetNotFound
        ledger.put(asset_id, values)
        ledger.check(asset_id)
        with self._saving() as at:
            self._repo.update_assets([(asset_id, expected_revision or before["revision"], values)], at)
            return self._saved(asset_id, "asset.update", record, before=_audited(before))

    def delete(self, asset_id: int, record: Recorder) -> None:
        ledger = self._ledger()
        asset = ledger.get(asset_id)
        if asset is None:
            raise AssetNotFound
        if vms := ledger.vms_on(asset_id):
            raise AssetConflict(f"이 장비 위에 등록된 VM 이 있어 삭제할 수 없습니다: {listed(vms)}. VM 의 상위 자산을 먼저 바꿔 주세요.")
        with self._saving():
            if not self._repo.delete_asset(asset_id):
                raise AssetNotFound
            record("asset.delete", "asset", asset_id, before=_audited(asset))

    def import_rows(self, rows: Iterable[Mapping[str, str | int]], mode: Mode, record: Recorder) -> dict[str, Any]:
        """고친 행만 저장한다. 한 행이라도 문제가 있으면 전부 취소한다. 검증을 끝낸 뒤에 트랜잭션을 연다."""
        plan = plan_import(rows, mode, self._ledger())
        if plan.changes:
            try:
                with self._repo.transaction():
                    self._apply(plan.changes, normalize_ts(self._clock()), record)
            except ConflictError:
                raise AssetConflict("파일을 확인하는 동안 다른 사용자가 대장을 바꿔 아무것도 저장하지 않았습니다. 파일을 다시 올려 주세요.") from None
        done = [{"line": change.row.line, "asset_no": change.values["asset_no"], "action": "updated" if change.before else "inserted"}
                for change in plan.changes]
        inserted = sum(row["action"] == "inserted" for row in done)
        return {"mode": mode, "total": len(done), "inserted": inserted, "updated": len(done) - inserted,
                "unchanged": plan.unchanged, "skipped": plan.skipped, "rows": done}

    def _apply(self, changes: Iterable[Change], at: str, record: Recorder) -> None:
        # 같은 자산을 다른 순서로 올린 두 파일이 상대가 잡은 행을 서로 기다리지 않도록 자산번호 순으로 쓴다
        changes = sorted(changes, key=lambda change: change.values["asset_no"].casefold())
        updated = [change for change in changes if change.before]
        self._repo.release_hosts([change.asset_id for change in updated if change.before["host_id"] not in (None, change.values["host_id"])])
        saved: dict[int, int] = {}    # 계획에서 쓴 새 자산의 번호 → 저장된 번호
        for kind in ("physical", "virtual"):    # VM 이 같은 파일의 새 장비 위에 있을 수 있다
            batch = [change for change in changes if not change.before and change.values["kind"] == kind]
            created = self._repo.create_assets([self._final(change, saved) for change in batch], at)
            saved.update(zip((change.asset_id for change in batch), created))
        self._repo.update_assets([(change.asset_id, change.before["revision"], self._final(change, saved)) for change in updated], at)
        record.many(
            AuditedChange("asset.update", "asset", change.asset_id, _audited(change.before), self._final(change, saved)) if change.before
            else AuditedChange("asset.create", "asset", saved[change.asset_id], None, self._final(change, saved)) for change in changes)

    @staticmethod
    def _final(change: Change, saved: Mapping[int, int]) -> dict[str, Any]:
        parent = change.values["parent_asset_id"]
        return {**change.values, "parent_asset_id": saved.get(parent, parent)}

    def _ledger(self) -> Ledger:
        return Ledger(self._repo.list_assets(), self._repo.host_ids())

    def _saved(self, asset_id: int, action: str, record: Recorder, before: dict[str, Any] | None) -> dict[str, Any]:
        saved = self._repo.get_asset(asset_id)
        assert saved is not None    # 같은 트랜잭션에서 방금 썼다
        record(action, "asset", asset_id, before=before, after=_audited(saved))
        return saved

    @contextmanager
    def _saving(self) -> Iterator[str]:
        try:
            with self._repo.transaction():
                yield normalize_ts(self._clock())
        except StaleAssetError:
            raise AssetConflict("자산이 다른 사용자에 의해 변경되었습니다. 최신 값을 다시 불러오세요.") from None
