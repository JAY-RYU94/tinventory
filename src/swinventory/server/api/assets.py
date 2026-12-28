"""자산 대장 API. 쓰기는 관리자, 읽기는 read 토큰. 수집 호스트와의 연결은 assetview 가 읽을 때 계산한다."""
from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Iterator

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from swinventory.server.api.csvutil import csv_response, unguarded
from swinventory.server.api.params import FORMAT, DbInt
from swinventory.server.assetcsv import EXPORT_COLUMNS, MAX_ROWS, Mode, export_row
from swinventory.server.assetledger import AssetConflict, AssetIn, AssetNotFound, InvalidAsset, LedgerError
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access
from swinventory.server.inventory import Inventory
from swinventory.server.services.assets import AssetLedgerService

_HTTP_STATUS = {InvalidAsset: 422, AssetConflict: 409, AssetNotFound: 404}


class AssetCreateIn(AssetIn):
    parent_asset_id: DbInt | None = Field(default=None, description="VM 이 올라간 물리 장비의 자산 id")


class AssetUpdateIn(AssetCreateIn):
    expected_revision: DbInt | None = Field(default=None, description="화면을 열 때 읽은 revision. 그 사이 바뀐 자산이면 409")


class AssetCsvImportIn(BaseModel):
    mode: Mode = "upsert"
    dry_run: bool = Field(default=False, description="저장하지 않고 무엇이 바뀌는지만 알려 준다")
    rows: list[dict[str, str | int]] = Field(description=f"CSV 한 행의 열 이름과 글자. 한 번에 {MAX_ROWS:,}행까지. _line 은 오류 문구에 쓸 행 번호")


_STATUS = Query(None, pattern="^(linked|uncollected|unregistered|registered|mismatch)$",
                description="linked=연결됨, uncollected=대장에만 있음(미수집), unregistered=수집됐지만 대장에 없음, "
                            "registered=대장에 등록된 자산(연결·미수집 포함), mismatch=대장과 수집값이 어긋난 행(flags 가 있는 모든 상태)")
_KIND = Query(None, pattern="^(physical|virtual|container|unknown)$")


def _status_matches(row: dict[str, Any], status: str | None) -> bool:
    """mismatch 는 연결 상태가 아니라 대장과 수집값이 다르다는 표시(flags)가 하나라도 있는지로 판정한다."""
    if status is None:
        return True
    if status == "registered":
        return row["asset"] is not None
    return bool(row["flags"]) if status == "mismatch" else row["status"] == status


def _matches(row: dict[str, Any], needle: str) -> bool:
    a = row["asset"] or {}
    hay = [row["hostname"], row["domain"], row["serial"], row["ip"], *row["ips"], row["parent_asset_no"] or "",
           *(str(a.get(k) or "") for k in ("asset_no", "serial", "hostname", "domain", "ip", "note", "primary_owner", "secondary_owner"))]
    return any(needle in h.lower() for h in hay)


@contextmanager
def _ledger_errors() -> Iterator[None]:
    try:
        yield
    except LedgerError as exc:
        raise HTTPException(_HTTP_STATUS[type(exc)], str(exc)) from None


def build_router(ledger: AssetLedgerService, access: Access) -> APIRouter:
    router = APIRouter(prefix="/v1/assets")
    admin = [Depends(access.admin)]

    @router.get("", response_model=None)
    def list_(kind: str | None = _KIND, status: str | None = _STATUS, q: str | None = Query(None, max_length=200),
              fmt: str = FORMAT, seen: Inventory = Depends(access.inventory)) -> Response:
        needle = (q or "").strip().lower()
        book = seen.assets.book()
        rows = [r for r in book.rows()
                if (kind is None or r["kind"] == kind) and _status_matches(r, status) and (not needle or _matches(r, needle))]
        rows.sort(key=lambda r: (r["status"] == "unregistered", (r["asset"] or {}).get("asset_no", "").casefold(), r["hostname"].casefold()))
        if fmt == "csv":
            return csv_response([export_row(r, book.collected(r["host_id"]) if r["host_id"] else {}) for r in rows], EXPORT_COLUMNS, "assets.csv")
        return JSONResponse(rows)

    @router.get("/summary")
    def summary(seen: Inventory = Depends(access.inventory)) -> dict:
        return seen.assets.book().summary()

    @router.post("/import", dependencies=admin)
    def import_csv(body: AssetCsvImportIn, record: Recorder = Depends(access.audited)) -> dict[str, Any]:
        """내보낸 CSV 의 행을 받는다. 대장 열과 revision 만 읽고, 내보낸 값과 다른 칸만 저장한다. 한 행이라도 문제가 있으면 전부 취소한다.

        rows[].changes 는 바뀐 열마다 대장에 있던 글자(before)와 새 글자(after)다."""
        rows = [{column: unguarded(cell) if isinstance(cell, str) else cell for column, cell in row.items()} for row in body.rows]
        with _ledger_errors():
            return ledger.preview_import(rows, body.mode) if body.dry_run else ledger.import_rows(rows, body.mode, record)

    @router.get("/{asset_id}")
    def detail(asset_id: DbInt, seen: Inventory = Depends(access.inventory)) -> dict:
        rows = seen.assets.book().rows()
        found = next((r for r in rows if r["asset"] and r["asset"]["id"] == asset_id), None)
        if found is None:
            raise HTTPException(404, str(AssetNotFound()))
        vms = [{"id": r["asset"]["id"], "asset_no": r["asset"]["asset_no"], "hostname": r["hostname"]}
               for r in rows if r["parent_asset_id"] == asset_id]
        return {**found, "vms": vms}

    @router.post("", dependencies=admin, status_code=201)
    def create(body: AssetCreateIn, record: Recorder = Depends(access.audited)) -> dict:
        with _ledger_errors():
            return ledger.create(body, record)

    @router.put("/{asset_id}", dependencies=admin)
    def update(asset_id: DbInt, body: AssetUpdateIn, record: Recorder = Depends(access.audited)) -> dict:
        """전체 교체다. 빠진 선택 필드는 비워진다."""
        with _ledger_errors():
            return ledger.update(asset_id, body, body.expected_revision, record)

    @router.delete("/{asset_id}", dependencies=admin)
    def delete(asset_id: DbInt, record: Recorder = Depends(access.audited)) -> dict:
        with _ledger_errors():
            ledger.delete(asset_id, record)
        return {"deleted": asset_id}

    return router
