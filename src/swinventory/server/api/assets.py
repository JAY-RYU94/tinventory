"""자산 대장 API. 쓰기는 관리자, 읽기는 read 토큰. 수집 호스트와의 연결은 assetview 가 읽을 때 계산한다."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Callable, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

from swinventory.common.hardware import clean_text
from swinventory.server.api.csvutil import csv_response
from swinventory.server.api.models import strip_controls
from swinventory.server.api.params import FORMAT, DbInt
from swinventory.server.assetview import canonical_ip
from swinventory.server.assets import AssetService
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access
from swinventory.server.repo.base import ConflictError, InventoryRepository
from swinventory.server.timeutil import normalize_ts

_HOSTNAME = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")
_DOMAIN = re.compile(r"^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$")


class AssetIn(BaseModel):
    """PUT 은 전체 교체다 — 빠진 선택 필드는 비워진다."""

    asset_no: str = Field(min_length=1, max_length=64, description="자산번호(대소문자 무시 유일)")
    kind: Literal["physical", "virtual"]
    serial: str = Field(default="", max_length=128)
    hostname: str = Field(default="", max_length=255)
    domain: str = Field(default="", max_length=255)
    ip: str = Field(default="", max_length=45, description="관리 IP(대장 값). 수집된 IP 와 다르면 불일치로 표시")
    parent_asset_id: DbInt | None = Field(default=None, description="VM 이 올라간 물리 장비의 자산 id")
    host_id: str | None = Field(default=None, max_length=128, description="수집 호스트와 자동 연결이 안 될 때 관리자가 지정하는 명시 연결")
    note: str = Field(default="", max_length=500)
    primary_owner: str = Field(default="", max_length=128, description="정 담당자(계정 연결 없이 입력)")
    secondary_owner: str = Field(default="", max_length=128, description="부 담당자(계정 연결 없이 입력)")
    expected_revision: DbInt | None = None

    @field_validator("asset_no", "serial", "hostname", "domain", "ip", "host_id", "note", "primary_owner", "secondary_owner", mode="before")
    @classmethod
    def _clean(cls, v: Any) -> Any:  # NUL·제어문자는 PostgreSQL 에서 500 이 되므로 거부하지 않고 제거한다
        return clean_text(strip_controls(v)) if isinstance(v, str) else v

    @field_validator("hostname")
    @classmethod
    def _hostname(cls, v: str) -> str:
        if v and not _HOSTNAME.match(v):
            raise ValueError("호스트명 형식이 아니다")
        return v

    @field_validator("domain")
    @classmethod
    def _domain(cls, v: str) -> str:
        v = v.lower().strip(".")
        if v and not _DOMAIN.match(v):
            raise ValueError("도메인 형식이 아니다")
        return v

    @field_validator("ip")
    @classmethod
    def _ip(cls, v: str) -> str:
        if not v:
            return v
        canon = canonical_ip(v)
        if not canon:
            raise ValueError("IP 주소 형식이 아니다")
        return canon

    @field_validator("host_id")
    @classmethod
    def _host_id(cls, v: str | None) -> str | None:
        return v or None

    @model_validator(mode="after")
    def _parent_only_for_virtual(self) -> "AssetIn":
        if self.kind == "physical" and self.parent_asset_id is not None:
            raise ValueError("물리 장비는 상위 호스트를 가질 수 없다")
        return self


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


_AUDITED = ("asset_no", "kind", "serial", "hostname", "domain", "ip", "parent_asset_id", "host_id", "note", "primary_owner", "secondary_owner")


def _audited(asset: dict[str, Any] | None) -> dict[str, Any]:
    return {key: asset[key] for key in _AUDITED} if asset else {}


def build_router(repo: InventoryRepository, service: AssetService, access: Access, clock: Callable[[], datetime]) -> APIRouter:
    router = APIRouter(prefix="/v1/assets")
    read, admin = [Depends(access.read)], [Depends(access.admin)]

    def now() -> str:
        return normalize_ts(clock())

    def validate(body: AssetIn, self_id: int | None) -> dict[str, Any]:
        values = body.model_dump()
        assets = repo.list_assets()
        by_id = {a["id"]: a for a in assets}
        if body.parent_asset_id is not None:
            parent = by_id.get(body.parent_asset_id)
            if parent is None or body.parent_asset_id == self_id:
                raise HTTPException(422, "상위 호스트로 지정한 자산이 없거나 자기 자신이다")
            if parent["kind"] != "physical":
                raise HTTPException(422, "상위 호스트는 물리 장비 자산이어야 한다")
        key = body.asset_no.casefold()
        if any(a["id"] != self_id and a["asset_no"].casefold() == key for a in assets):
            raise HTTPException(409, f"자산번호 {body.asset_no!r} 가 이미 있다")
        if body.host_id is not None:
            if repo.get_host(body.host_id) is None:
                raise HTTPException(422, "명시 연결로 지정한 호스트가 없다")
            if any(a["id"] != self_id and a["host_id"] == body.host_id for a in assets):
                raise HTTPException(409, "그 호스트는 이미 다른 자산에 연결돼 있다")
        if self_id is not None and body.kind != "physical":
            children = [a["asset_no"] for a in assets if a["parent_asset_id"] == self_id]
            if children:
                raise HTTPException(409, f"이 장비 위에 VM 이 있어 가상으로 바꿀 수 없다: {', '.join(children[:10])}")
        return values

    def row_of(asset_id: int) -> dict[str, Any] | None:
        return next((r for r in service.book().rows() if r["asset"] and r["asset"]["id"] == asset_id), None)

    @router.get("", dependencies=read, response_model=None)
    def list_(kind: str | None = _KIND, status: str | None = _STATUS, q: str | None = Query(None, max_length=200),
              fmt: str = FORMAT) -> Response | list[dict]:
        needle = (q or "").strip().lower()
        rows = [r for r in service.book().rows()
                if (kind is None or r["kind"] == kind) and _status_matches(r, status) and (not needle or _matches(r, needle))]
        rows.sort(key=lambda r: (r["status"] == "unregistered", (r["asset"] or {}).get("asset_no", "").casefold(), r["hostname"].casefold()))
        if fmt == "csv":
            return csv_response([_flat(r) for r in rows], _CSV_COLUMNS, "assets.csv")
        return JSONResponse(rows)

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
                    values["expected_revision"] = existing.get("revision") if existing else None

                    try:
                        body_row = AssetIn.model_validate(values)
                        clean_values = validate(body_row, existing["id"] if existing else None)
                    except ValidationError as exc:
                        messages = "; ".join(error["msg"] for error in exc.errors())
                        raise HTTPException(422, f"CSV {line}행 ({asset_no}): {messages}") from None
                    except HTTPException as exc:
                        raise HTTPException(exc.status_code, f"CSV {line}행 ({asset_no}): {exc.detail}") from None

                    if existing is None:
                        asset_id = repo.create_asset(clean_values, now())
                        action = "inserted"
                    else:
                        asset_id = existing["id"]
                        try:
                            if not repo.update_asset(asset_id, clean_values, now(), body_row.expected_revision):
                                raise HTTPException(404, "자산을 찾지 못했다")
                        except ConflictError as exc:
                            raise HTTPException(409, f"CSV {line}행 ({asset_no}): 자산이 변경되었거나 중복 정보가 있다") from exc
                        action = "updated"
                    saved = repo.get_asset(asset_id)
                    if saved is not None:
                        assets_by_no[saved["asset_no"].casefold()] = saved
                    if existing is None:
                        record("asset.create", "asset", asset_id, after=_audited(saved))
                    else:
                        record("asset.update", "asset", asset_id, before=_audited(existing), after=_audited(saved))
                    imported.append({"line": line, "asset_no": asset_no, "action": action})
        except HTTPException:
            raise
        except ConflictError:
            raise HTTPException(409, "CSV 가져오기 중 충돌이 발생해 전체 변경을 취소했다. 최신 자산 목록을 다시 받은 뒤 재시도하세요.") from None

        imported.sort(key=lambda row: row["line"])
        return {"mode": body.mode, "total": len(imported),
                "inserted": sum(row["action"] == "inserted" for row in imported),
                "updated": sum(row["action"] == "updated" for row in imported), "rows": imported}

    @router.get("/{asset_id}", dependencies=read)
    def detail(asset_id: DbInt) -> dict:
        row = row_of(asset_id)
        if row is None:
            raise HTTPException(404, "asset not found")
        row["vms"] = [{"id": a["id"], "asset_no": a["asset_no"], "hostname": a["hostname"]}
                      for a in repo.list_assets() if a["parent_asset_id"] == asset_id]
        return row

    @router.post("", dependencies=admin, status_code=201)
    def create(body: AssetIn, record: Recorder = Depends(access.audited)) -> dict:
        values = validate(body, None)
        try:
            with repo.transaction():
                asset_id = repo.create_asset(values, now())
                saved = repo.get_asset(asset_id)
                record("asset.create", "asset", asset_id, after=_audited(saved))
        except ConflictError:
            raise HTTPException(409, "자산번호 또는 호스트 연결이 이미 사용 중이다") from None
        return saved or {}

    @router.put("/{asset_id}", dependencies=admin)
    def update(asset_id: DbInt, body: AssetIn, record: Recorder = Depends(access.audited)) -> dict:
        current = repo.get_asset(asset_id)
        if current is None:
            raise HTTPException(404, "asset not found")
        # expected_revision 은 신규 UI가 stale 폼을 보호하는 선택적 precondition이다. 구형 API 호출은
        # 유지하지만 revision 을 전진시켜 다른 열린 폼이 그 변경을 덮어쓰지 못하게 한다.
        values = validate(body, asset_id)
        try:
            with repo.transaction():
                if not repo.update_asset(asset_id, values, now(), body.expected_revision):
                    raise HTTPException(404, "asset not found")
                saved = repo.get_asset(asset_id)
                record("asset.update", "asset", asset_id, before=_audited(current), after=_audited(saved))
        except ConflictError as exc:
            message = ("자산이 다른 사용자에 의해 변경되었습니다. 최신 값을 다시 불러오세요."
                       if "revision changed" in str(exc) else "자산번호 또는 호스트 연결이 이미 사용 중이다")
            raise HTTPException(409, message) from None
        return saved or {}

    @router.delete("/{asset_id}", dependencies=admin)
    def delete(asset_id: DbInt, record: Recorder = Depends(access.audited)) -> dict:
        children = [a["asset_no"] for a in repo.list_assets() if a["parent_asset_id"] == asset_id]
        if children:
            raise HTTPException(409, f"이 장비 위에 VM 이 있어 삭제할 수 없다: {', '.join(children[:10])}")
        with repo.transaction():
            asset = repo.get_asset(asset_id)
            if asset is None or not repo.delete_asset(asset_id):
                raise HTTPException(404, "asset not found")
            record("asset.delete", "asset", asset_id, before=_audited(asset))
        return {"deleted": asset_id}

    return router
