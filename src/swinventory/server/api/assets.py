"""자산 대장 API. 쓰기는 관리자, 읽기는 read 토큰. 수집 호스트와의 연결은 assetview 가 읽을 때 계산한다."""
from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Iterator, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field, ValidationError

from swinventory.server.api.csvutil import csv_response
from swinventory.server.api.params import FORMAT
from swinventory.server.assetledger import AssetConflict, AssetIn, AssetNotFound, InvalidAsset, LedgerError
from swinventory.server.assets import AssetService
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.services.assets import AssetLedgerService

_HTTP_STATUS = {InvalidAsset: 422, AssetConflict: 409, AssetNotFound: 404}


class AssetUpdateIn(AssetIn):
    expected_revision: int | None = Field(default=None, ge=1, description="화면을 열 때 읽은 revision. 그 사이 바뀐 자산이면 409")


class AssetCsvImportIn(BaseModel):
    mode: Literal["upsert", "update", "insert"] = "upsert"
    rows: list[dict[str, Any]] = Field(min_length=1, max_length=5000)


_STATUS = Query(None, pattern="^(linked|uncollected|unregistered|registered|mismatch)$",
                description="linked=연결됨, uncollected=대장에만 있음(미수집), unregistered=수집됐지만 대장에 없음, "
                            "registered=대장에 등록된 자산(연결·미수집 포함), mismatch=대장과 수집값이 어긋난 행(flags 가 있는 모든 상태)")
_KIND = Query(None, pattern="^(physical|virtual|container|unknown)$")
_CSV_COLUMNS = ["asset_no", "kind", "status", "hostname", "domain", "ip", "serial", "virt", "parent_asset_no", "host_id",
                "match_by", "flags", "note", "primary_owner", "secondary_owner"]


def _flat(row: dict[str, Any]) -> dict[str, Any]:
    a = row["asset"] or {}
    return {**row, "asset_no": a.get("asset_no"), "note": a.get("note", ""),
            "primary_owner": a.get("primary_owner", ""), "secondary_owner": a.get("secondary_owner", ""),
            "flags": ";".join(row["flags"])}


def _status_matches(row: dict[str, Any], status: str | None) -> bool:
    """mismatch 는 연결 상태가 아니라 flags(kind·serial·ip 불일치)가 하나라도 있는지로 판정한다."""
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


def build_router(repo: InventoryRepository, service: AssetService, ledger: AssetLedgerService, access: Access) -> APIRouter:
    router = APIRouter(prefix="/v1/assets")
    read, admin = [Depends(access.read)], [Depends(access.admin)]

    @router.get("", dependencies=read, response_model=None)
    def list_(kind: str | None = _KIND, status: str | None = _STATUS, q: str | None = Query(None, max_length=200),
              fmt: str = FORMAT) -> Response | list[dict]:
        needle = (q or "").strip().lower()
        rows = [r for r in service.book().rows()
                if (kind is None or r["kind"] == kind) and _status_matches(r, status) and (not needle or _matches(r, needle))]
        rows.sort(key=lambda r: (r["status"] == "unregistered", (r["asset"] or {}).get("asset_no", "").casefold(), r["hostname"].casefold()))
        if fmt == "csv":
            return csv_response([_flat(r) for r in rows], _CSV_COLUMNS, "assets.csv")
        return rows

    @router.get("/summary", dependencies=read)
    def summary() -> dict:
        return service.book().summary()

    @router.post("/import", dependencies=admin)
    def import_csv(body: AssetCsvImportIn, record: Recorder = Depends(access.audited)) -> dict[str, Any]:
        assets_by_no = {asset["asset_no"].casefold(): asset for asset in repo.list_assets()}
        normalized_rows: list[dict[str, Any]] = []
        seen: dict[str, int] = {}
        for index, raw in enumerate(body.rows):
            line = raw.get("_line", index + 2)
            try:
                line = int(line)
            except (TypeError, ValueError):
                line = index + 2
            row: dict[str, str] = {}
            for key, value in raw.items():
                if key == "_line":
                    continue
                if not isinstance(value, str):
                    raise HTTPException(422, f"CSV {line}행: {key} 값은 문자열이어야 한다")
                row[str(key).strip().casefold()] = value.strip()
            asset_no = row.get("asset_no", "")
            if not asset_no:
                raise HTTPException(422, f"CSV {line}행: 자산번호가 비어 있다")
            key = asset_no.casefold()
            if key in seen:
                raise HTTPException(422, f"CSV {seen[key]}행과 {line}행의 자산번호가 중복된다: {asset_no}")
            seen[key] = line
            existing = assets_by_no.get(key)
            if body.mode == "insert" and existing is not None:
                raise HTTPException(409, f"CSV {line}행: 자산번호 {asset_no!r} 가 이미 있어 추가할 수 없다")
            if body.mode == "update" and existing is None:
                raise HTTPException(404, f"CSV {line}행: 수정할 자산번호 {asset_no!r} 를 찾지 못했다")
            normalized_rows.append({"line": line, "row": row})

        def priority(item: dict[str, Any]) -> int:
            row = item["row"]
            existing = assets_by_no.get(row["asset_no"].casefold())
            kind = row.get("kind", existing["kind"] if existing else "")
            return 0 if kind == "physical" else 1 if kind == "virtual" else 2

        normalized_rows.sort(key=lambda item: (priority(item), item["line"]))
        imported: list[dict[str, Any]] = []
        try:
            with repo.transaction():
                for item in normalized_rows:
                    line, row = item["line"], item["row"]
                    asset_no = row["asset_no"]
                    existing = assets_by_no.get(asset_no.casefold())
                    if body.mode == "insert" and existing is not None:
                        raise HTTPException(409, f"CSV {line}행: 자산번호 {asset_no!r} 가 이미 있어 추가할 수 없다")
                    if body.mode == "update" and existing is None:
                        raise HTTPException(404, f"CSV {line}행: 수정할 자산번호 {asset_no!r} 를 찾지 못했다")

                    values: dict[str, Any] = {}
                    for field, default in (("asset_no", ""), ("kind", ""), ("serial", ""), ("hostname", ""),
                                           ("domain", ""), ("ip", ""), ("host_id", None), ("note", ""),
                                           ("primary_owner", ""), ("secondary_owner", "")):
                        if field in row:
                            values[field] = row[field]
                        elif existing is not None:
                            values[field] = existing.get(field, default)
                        else:
                            values[field] = default

                    if "parent_asset_no" in row:
                        parent_no = row["parent_asset_no"].strip()
                        if parent_no:
                            parent = assets_by_no.get(parent_no.casefold())
                            if parent is None:
                                raise HTTPException(422, f"CSV {line}행: 상위 자산번호 {parent_no!r} 를 찾지 못했다")
                            values["parent_asset_id"] = parent["id"]
                        else:
                            values["parent_asset_id"] = None
                    else:
                        values["parent_asset_id"] = existing.get("parent_asset_id") if existing else None
                    try:
                        asset = AssetIn.model_validate(values)
                        saved = ledger.update(existing["id"], asset, None, record) if existing else ledger.create(asset, record)
                    except ValidationError as exc:
                        messages = "; ".join(error["msg"] for error in exc.errors())
                        raise HTTPException(422, f"CSV {line}행 ({asset_no}): {messages}") from None
                    except LedgerError as exc:
                        raise HTTPException(_HTTP_STATUS[type(exc)], f"CSV {line}행 ({asset_no}): {exc}") from None
                    assets_by_no[saved["asset_no"].casefold()] = saved
                    imported.append({"line": line, "asset_no": asset_no, "action": "updated" if existing else "inserted"})
        except HTTPException:
            raise

        imported.sort(key=lambda row: row["line"])
        return {"mode": body.mode, "total": len(imported),
                "inserted": sum(row["action"] == "inserted" for row in imported),
                "updated": sum(row["action"] == "updated" for row in imported), "rows": imported}

    @router.get("/{asset_id}", dependencies=read)
    def detail(asset_id: int) -> dict:
        rows = service.book().rows()
        found = next((r for r in rows if r["asset"] and r["asset"]["id"] == asset_id), None)
        if found is None:
            raise HTTPException(404, str(AssetNotFound()))
        vms = [{"id": r["asset"]["id"], "asset_no": r["asset"]["asset_no"], "hostname": r["hostname"]}
               for r in rows if r["parent_asset_id"] == asset_id]
        return {**found, "vms": vms}

    @router.post("", dependencies=admin, status_code=201)
    def create(body: AssetIn, record: Recorder = Depends(access.audited)) -> dict:
        with _ledger_errors():
            return ledger.create(body, record)

    @router.put("/{asset_id}", dependencies=admin)
    def update(asset_id: int, body: AssetUpdateIn, record: Recorder = Depends(access.audited)) -> dict:
        """전체 교체다. 빠진 선택 필드는 비워진다."""
        with _ledger_errors():
            return ledger.update(asset_id, body, body.expected_revision, record)

    @router.delete("/{asset_id}", dependencies=admin)
    def delete(asset_id: int, record: Recorder = Depends(access.audited)) -> dict:
        with _ledger_errors():
            ledger.delete(asset_id, record)
        return {"deleted": asset_id}

    return router
