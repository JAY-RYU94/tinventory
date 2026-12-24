"""자산 대장 변경. 규칙 검사와 저장, 감사 기록을 묶는다. 규칙은 assetledger 가, 연결 계산은 assetview 가 정한다."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
from typing import Any, Callable, Iterator, Mapping

from swinventory.server.assetledger import FIELDS, AssetConflict, AssetIn, AssetNotFound, InvalidAsset, Ledger, listed
from swinventory.server.audit import Recorder
from swinventory.server.repo.assets import StaleAssetError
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
        self._check(Ledger(self._repo.list_assets()), _NEW, values)
        with self._saving() as at:
            asset_id = self._repo.create_asset(values, at)
            return self._saved(asset_id, "asset.create", record, before=None)

    def update(self, asset_id: int, asset: AssetIn, expected_revision: int | None, record: Recorder) -> dict[str, Any]:
        """expected_revision 이 없어도, 규칙을 검사한 다음 저장하기 전에 바뀐 자산은 덮어쓰지 않는다."""
        ledger = Ledger(self._repo.list_assets())
        before = ledger.get(asset_id)
        if before is None:
            raise AssetNotFound
        values = asset.values()
        self._check(ledger, asset_id, values)
        with self._saving() as at:
            if not self._repo.update_asset(asset_id, values, at, expected_revision or before["revision"]):
                raise AssetNotFound
            return self._saved(asset_id, "asset.update", record, before=_audited(before))

    def delete(self, asset_id: int, record: Recorder) -> None:
        ledger = Ledger(self._repo.list_assets())
        asset = ledger.get(asset_id)
        if asset is None:
            raise AssetNotFound
        if vms := ledger.vms_on(asset_id):
            raise AssetConflict(f"이 장비 위에 등록된 VM 이 있어 삭제할 수 없습니다: {listed(vms)}. VM 의 상위 자산을 먼저 바꿔 주세요.")
        with self._saving():
            if not self._repo.delete_asset(asset_id):
                raise AssetNotFound
            record("asset.delete", "asset", asset_id, before=_audited(asset))

    def _check(self, ledger: Ledger, asset_id: int, values: Mapping[str, Any]) -> None:
        linked_before = (ledger.get(asset_id) or {}).get("host_id")
        ledger.put(asset_id, values)
        ledger.check(asset_id)
        if values["host_id"] not in (None, linked_before):    # 지정해 둔 호스트가 지워졌어도 다른 값은 고칠 수 있어야 한다
            self._require_host(values["host_id"])

    def _require_host(self, host_id: str) -> None:
        if not self._repo.existing_hosts([host_id]):
            raise InvalidAsset("연결할 수집 호스트를 찾을 수 없습니다. 삭제됐거나 아직 수집되지 않은 호스트입니다. "
                               "다른 호스트를 고르거나 자동 연결로 바꿔 주세요.")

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
