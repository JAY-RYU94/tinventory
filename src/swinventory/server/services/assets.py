"""자산 대장 변경. 규칙 검사와 저장, 감사 기록을 묶는다. 규칙은 assetledger 가, 연결 계산은 assetview 가 정한다."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
from typing import Any, Callable, Iterator, Mapping, Sequence

from swinventory.server.assetcsv import Change, ImportPlan, Mode, plan_import
from swinventory.server.assetledger import FIELDS, AssetConflict, AssetIn, AssetNotFound, Ledger, listed
from swinventory.server.audit import AuditedChange, Recorder
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.timeutil import normalize_ts

_NEW = 0    # 저장하기 전의 새 자산. DB 가 주는 번호는 1 부터다


def _audited(asset: Mapping[str, Any]) -> dict[str, Any]:
    return {field: asset[field] for field in FIELDS}


class AssetLedgerService:
    def __init__(self, repo: InventoryRepository, clock: Callable[[], datetime]):
        self._repo = repo
        self._clock = clock

    def create(self, asset: AssetIn, record: Recorder) -> dict[str, Any]:
        values = asset.values()
        with self._changing() as (ledger, at):
            ledger.put(_NEW, values)
            ledger.check(_NEW)
            return self._saved(self._repo.create_asset(values, at), "asset.create", record, before=None)

    def update(self, asset_id: int, asset: AssetIn, expected_revision: int | None, record: Recorder) -> dict[str, Any]:
        values = asset.values()
        with self._changing() as (ledger, at):
            before = ledger.get(asset_id)
            if before is None:
                raise AssetNotFound
            if values == _audited(before):    # 답만 잃고 다시 보낸 것일 수 있다. 번호를 올리면 같은 자산을 열어 둔 다른 사람의 저장이 거절된다
                return dict(before)
            if expected_revision not in (None, before["revision"]):
                raise AssetConflict("자산이 다른 사용자에 의해 변경되었습니다. 최신 값을 다시 불러오세요.")
            ledger.put(asset_id, values)
            ledger.check(asset_id)
            self._repo.update_assets([(asset_id, values)], at)
            return self._saved(asset_id, "asset.update", record, before=_audited(before))

    def delete(self, asset_id: int, record: Recorder) -> None:
        with self._changing() as (ledger, _):
            asset = ledger.get(asset_id)
            if asset is None:
                raise AssetNotFound
            if vms := ledger.vms_on(asset_id):
                raise AssetConflict(f"이 장비 위에 등록된 VM 이 있어 삭제할 수 없습니다: {listed(vms)}. VM 의 상위 자산을 먼저 바꿔 주세요.")
            self._repo.delete_asset(asset_id)
            record("asset.delete", "asset", asset_id, before=_audited(asset))

    def preview_import(self, rows: Sequence[Mapping[str, str | int]], mode: Mode) -> dict[str, Any]:
        """저장하지 않고 무엇이 바뀌는지만 알려 준다. 문제가 있으면 저장할 때와 똑같이 거절한다."""
        return self._outcome(mode, plan_import(rows, mode, Ledger(self._repo.list_assets(), self._repo.host_ids())))

    def import_rows(self, rows: Sequence[Mapping[str, str | int]], mode: Mode, record: Recorder) -> dict[str, Any]:
        """고친 행만 저장한다. 한 행이라도 문제가 있으면 전부 취소한다. 저장하는 동안 SQLite 는 수집도 막으므로 파일을 먼저 검사한다."""
        assets = self._repo.list_assets()
        plan = plan_import(rows, mode, Ledger(assets, self._repo.host_ids()))
        if plan.changes:
            with self._repo.asset_transaction():
                if (latest := self._repo.list_assets()) != assets:    # 검사하는 사이에 다른 요청이 대장을 바꿨다
                    plan = plan_import(rows, mode, Ledger(latest, self._repo.host_ids()))
                self._apply(plan.changes, normalize_ts(self._clock()), record)
        return self._outcome(mode, plan)

    @staticmethod
    def _outcome(mode: Mode, plan: ImportPlan) -> dict[str, Any]:
        inserted = sum(change.before is None for change in plan.changes)
        return {"mode": mode, "total": len(plan.rows), "inserted": inserted, "updated": len(plan.rows) - inserted,
                "unchanged": plan.unchanged, "skipped": plan.skipped, "rows": plan.rows}

    def _apply(self, changes: Sequence[Change], at: str, record: Recorder) -> None:
        updated = [change for change in changes if change.before]
        self._repo.release_hosts([change.asset_id for change in updated if change.before["host_id"] not in (None, change.values["host_id"])])
        saved: dict[int, int] = {}    # 계획에서 쓴 새 자산의 번호 → 저장된 번호
        for kind in ("physical", "virtual"):    # VM 이 같은 파일의 새 장비 위에 있을 수 있다
            batch = [change for change in changes if not change.before and change.values["kind"] == kind]
            created = self._repo.create_assets([self._final(change, saved) for change in batch], at)
            saved.update(zip((change.asset_id for change in batch), created))
        self._repo.update_assets([(change.asset_id, self._final(change, saved)) for change in updated], at)
        record.many(
            AuditedChange("asset.update", "asset", change.asset_id, _audited(change.before), self._final(change, saved)) if change.before
            else AuditedChange("asset.create", "asset", saved[change.asset_id], None, self._final(change, saved)) for change in changes)

    @staticmethod
    def _final(change: Change, saved: Mapping[int, int]) -> dict[str, Any]:
        parent = change.values["parent_asset_id"]
        return {**change.values, "parent_asset_id": saved.get(parent, parent)}

    def _saved(self, asset_id: int, action: str, record: Recorder, before: dict[str, Any] | None) -> dict[str, Any]:
        saved = self._repo.get_asset(asset_id)
        assert saved is not None    # 같은 트랜잭션에서 방금 썼다
        record(action, "asset", asset_id, before=before, after=_audited(saved))
        return saved

    @contextmanager
    def _changing(self) -> Iterator[tuple[Ledger, str]]:
        """저장할 때까지 바뀌지 않는 대장과 저장 시각."""
        with self._repo.asset_transaction():
            yield Ledger(self._repo.list_assets(), self._repo.host_ids()), normalize_ts(self._clock())
