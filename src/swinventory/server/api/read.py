from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta
from typing import Any, Callable, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from swinventory.server.api.csvutil import csv_response
from swinventory.server.api.models import has_control
from swinventory.server.netview import annotate_port, is_internal
from swinventory.server.api.params import FORMAT as _FORMAT
from swinventory.server.api.params import DbInt, parse_time
from swinventory.server.api.params import parse_tags as _parse_tags
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access
from swinventory.server.domain import host_status
from swinventory.server.errors import CodedError
from swinventory.server.inventory import Inventory
from swinventory.server.overview import Overview
from swinventory.server.policy import KernelPolicy
from swinventory.server.repo.base import DeadlockError, HostHasRequestsError, InventoryRepository, retry_once_on
from swinventory.server.repo.hosts import EventSort
from swinventory.server.repo.software import Direction
from swinventory.server.timeutil import normalize_ts

_NO_HOST = "호스트를 찾을 수 없습니다. 목록에서 다시 고르세요."
_HOST_SEARCH = ("hostname", "os_name", "asset_no", "domain")       # 호스트 목록 q 가 보는 열(ID 와 IP 는 따로 본다)
_KERNEL_SEARCH = ("hostname", "asset_no")                          # 커널 호스트 목록 q 가 보는 열(ID 는 따로 본다)
_REBOOT = Query(None, description="재부팅이 필요한가. unknown=판정 불가(실행 중 커널이 설치 목록에 없음)")
_HOST_CSV = ["hostname", "host_id", "asset_no", "kind", "domain", "ips", "os_name", "running", "kernel_compliant", "reboot_required",
             "status", "last_seen", "tags"]


class TagUpdate(BaseModel):
    """호스트의 태그 전체와, 고치기 시작할 때 읽은 태그."""

    model_config = ConfigDict(extra="forbid")

    tags: dict[str, str]
    expected_tags: dict[str, str] | None = None


def _has_text(row: dict[str, Any], keys: tuple[str, ...], needle: str) -> bool:
    """소문자 needle 이 서버 ID 의 앞부분이거나 row[keys] 중 하나의 일부인가(`sql_query.found_in` 과 같은 규칙)."""
    return row["host_id"].lower().startswith(needle) or any(needle in str(row.get(k) or "").lower() for k in keys)


def _host_matches(host: dict[str, Any], needle: str) -> bool:
    return _has_text(host, _HOST_SEARCH, needle) or any(needle in ip.lower() for ip in host["ips"])


def build_router(repo: InventoryRepository, access: Access, clock: Callable[[], datetime],
                 stale_after_hours: float, load_policy: Callable[[], KernelPolicy], overview: Overview) -> APIRouter:
    router = APIRouter(prefix="/v1")
    admin = [Depends(access.admin)]

    def stale_before() -> str:
        return normalize_ts(clock() - timedelta(hours=stale_after_hours))

    def with_status(host: dict[str, Any], cutoff: str) -> dict[str, Any]:
        host["status"] = host_status(host, cutoff)
        host["stale"] = host["status"] == "stale"
        return host

    def with_compliance(row: dict[str, Any], policy: KernelPolicy) -> dict[str, Any]:
        """커널 하한선 판정(실행 중 커널 기준). 맞는 규칙이 없거나 커널 정보가 없으면 compliant 는 None."""
        row["kernel_rule"], row["min_kernel"], row["compliant"] = policy.evaluate(row)
        return row

    @router.get("/overview")
    def overview_page(seen: Inventory = Depends(access.inventory)) -> dict:
        """담당자에게는 할당된 서버의 현황만 준다. 서버를 운영하는 데 필요한 항목(작업, 토큰, 거절한 수집, 승인)은 빠진다."""
        return overview.within(seen).build()

    @router.get("/hosts", response_model=None)
    def hosts(tag: list[str] = Query(default=[]), ip: str | None = Query(None, max_length=64, description="이 IP 를 가진 호스트(정확히 일치)"),
              q: str | None = Query(None, max_length=200, description="호스트명·OS 이름·자산번호·도메인·IP 의 일부나 호스트 ID 의 앞부분(대소문자 무시)"),
              status: str | None = Query(None, pattern="^(ok|error|stale)$", description="ok=정상, error=마지막 수집에 실패한 수집기가 있음, stale=수집이 끊김"),
              reboot_required: bool | Literal["unknown"] | None = _REBOOT,
              has: Literal["warnings", "clock_skew_seconds", "identity_conflict"] | None = Query(
                  None, description="이 값이 있는 호스트만. warnings=일부만 수집함, clock_skew_seconds=시계가 어긋남, identity_conflict=여러 서버가 같은 식별자로 보고하는 것으로 의심됨"),
              fmt: str = _FORMAT, seen: Inventory = Depends(access.inventory)) -> Response | list[dict]:
        cutoff, policy = stale_before(), load_policy()
        out = []
        for h in seen.repo.list_hosts(_parse_tags(tag)):
            if ip is not None and ip not in h["ips"]:
                continue
            if reboot_required is not None and h["reboot_required"] is not (None if reboot_required == "unknown" else reboot_required):
                continue
            with_status(h, cutoff)
            h["kernel_rule"], h["min_kernel"], h["kernel_compliant"] = policy.evaluate(h)
            out.append(h)
        seen.assets.annotate(out)
        needle = (q or "").strip().lower()   # 자산번호·도메인은 annotate 로 붙는 열이라 q·status 는 그 뒤에 거른다
        out = [h for h in out if (status is None or h["status"] == status) and (has is None or h[has]) and (not needle or _host_matches(h, needle))]
        if fmt == "csv":
            return csv_response([{**h, "ips": ";".join(h["ips"])} for h in out], _HOST_CSV, "hosts.csv")   # CSV 에서만 ips 를 ';' 로 잇는다
        return JSONResponse(out)

    # 새로 받는 host_id 에는 '/' 가 없지만, 그 전에 저장된 것도 열고 지울 수 있게 경로 전체를 받는다
    @router.get("/hosts/{host_id:path}/snapshots", dependencies=admin)
    def snapshots(host_id: str, limit: int = Query(50, ge=1, le=500)) -> list[dict]:
        """이 호스트로 받은 스냅샷을 누가 어디서 보냈는가. token_id 가 null 이면 환경변수로 정한 공용 토큰이다."""
        if repo.get_host(host_id) is None:
            raise HTTPException(404, _NO_HOST)
        return repo.list_snapshots(host_id, limit)

    @router.get("/hosts/{host_id:path}")
    def host(host_id: str, seen: Inventory = Depends(access.inventory)) -> dict:
        detail = seen.repo.host_detail(host_id)
        if detail is None:
            raise HTTPException(404, _NO_HOST)
        cutoff = stale_before()
        with_status(detail["host"], cutoff)
        detail["host"]["silent"] = detail["host"]["last_seen"] < cutoff  # 통신까지 끊겼는가
        for row in detail["source_freshness"]:  # 지금 보이는 값이 오래된 수집기. 꺼진 수집기는 보이는 값이 없다
            row["stale"] = row["state"] != "disabled" and row["last_success_at"] is not None and row["last_success_at"] < cutoff
        for interface in detail["interfaces"]:
            interface["internal"] = is_internal(interface["name"])
        detail["ports"] = [annotate_port(p) for p in detail["ports"]]
        detail["asset"] = seen.assets.book().host_view(host_id)
        if detail["kernel"]:
            rule, minimum, compliant = load_policy().evaluate({**detail["host"], "running": detail["kernel"]["running"]})
            detail["kernel"].update(kernel_rule=rule, min_kernel=minimum, compliant=compliant)
        return detail

    @router.put("/hosts/{host_id:path}/tags", dependencies=admin)
    @retry_once_on(DeadlockError)
    def put_tags(host_id: str, body: TagUpdate | dict[str, str], record: Recorder = Depends(access.audited)) -> dict:
        """태그 전체를 바꾼다. 태그만 {"이름": "값"} 으로 보내거나, 앞서 읽은 태그를 expected_tags 로 함께 보낸다. 함께 보내면 그사이 바뀐 태그는 덮지 않고 409 로 답한다."""
        tags, expected = (body.tags, body.expected_tags) if isinstance(body, TagUpdate) else (body, None)
        if any(not k or len(k) > 64 or len(v) > 255 or ":" in k for k, v in tags.items()):
            raise HTTPException(422, "태그 이름은 ':' 없이 1~64자, 값은 255자까지 적으세요.")
        if any(has_control(k) or has_control(v) for k, v in tags.items()):
            raise HTTPException(422, "태그에 제어문자를 넣을 수 없습니다. 지우고 다시 저장하세요.")
        with repo.transaction():
            previous = repo.set_tags(host_id, tags)
            if previous is None:
                raise HTTPException(404, _NO_HOST)
            if expected not in (None, previous) and previous != tags:    # 이미 같으면 답만 잃고 다시 보낸 것이다
                raise HTTPException(409, "저장하지 않았습니다. 그사이 다른 관리자가 이 호스트의 태그를 바꿨습니다.")
            record("host.tags", "host", host_id, before=previous, after=tags)
        return {"tags": tags}

    @router.delete("/hosts/{host_id:path}", dependencies=admin)
    @retry_once_on(DeadlockError)
    def delete_host(host_id: str, close_requests: bool = Query(False, description="true 면 처리 중인 신청을 닫고 유효한 승인을 끝낸 뒤 지운다"),
                    record: Recorder = Depends(access.audited)) -> dict:
        """폐기된 서버 정리. SW 신청 범위나 신청·승인 이력이 있으면 close_requests 로 확인하기 전에는 409(host_has_requests)다.
        이력은 남는다. 같은 host_id 로 다시 수집되면 새 호스트(기준선)로 등록된다."""
        with repo.transaction():
            host = repo.get_host(host_id)
            try:
                if host is None or not repo.delete_host(host_id, normalize_ts(clock()), close_requests=close_requests):
                    raise HTTPException(404, _NO_HOST)
            except HostHasRequestsError:
                raise CodedError(409, "host_has_requests", "SW 신청 범위 또는 신청·승인 이력이 연결된 호스트는 삭제할 수 없습니다.") from None
            record("host.delete", "host", host_id, before={"hostname": host.hostname, "os_name": host.os_name, "first_seen": host.first_seen,
                                                           "last_seen": host.last_seen})
        return {"deleted": host_id}

    @router.get("/kernels")
    def kernels(seen: Inventory = Depends(access.inventory)) -> list[dict]:
        return seen.repo.kernel_distribution()

    @router.get("/kernels/hosts", response_model=None)
    def kernel_hosts(reboot_required: bool | Literal["unknown"] | None = _REBOOT,
                     running: str | None = None,
                     compliant: bool | Literal["unknown"] | None = Query(None, description="커널 하한선. unknown=판정 안 함(맞는 규칙이 없음)"),
                     platform: str | None = Query(None, pattern="^(windows|linux|unknown)$"),
                     distribution: str | None = Query(None, max_length=255),
                     tag: list[str] = Query(default=[]), q: str | None = Query(None, max_length=200, description="호스트명·자산번호의 일부나 호스트 ID 의 앞부분(대소문자 무시)"),
                     fmt: str = _FORMAT, seen: Inventory = Depends(access.inventory)) -> Response | list[dict]:
        policy = load_policy()
        rows = [with_compliance(r, policy) for r in
                seen.repo.kernel_hosts(reboot_required=reboot_required, running=running, tags=_parse_tags(tag))]
        seen.assets.annotate(rows)
        for row in rows:
            family = str(row.get("os_family") or "").casefold()
            row["platform"] = "windows" if family == "windows" else "linux" if family else "unknown"
        if platform is not None:
            rows = [row for row in rows if row["platform"] == platform]
        if distribution == "__unknown__":
            rows = [row for row in rows if not str(row.get("os_name") or "").strip()]
        elif distribution is not None:
            rows = [row for row in rows if str(row.get("os_name") or "").casefold() == distribution.casefold()]
        needle = (q or "").strip().lower()
        if needle:  # 자산번호는 annotate 로 붙는 열이라 그 뒤에 거른다
            rows = [r for r in rows if _has_text(r, _KERNEL_SEARCH, needle)]
        if compliant is not None:
            rows = [r for r in rows if r["compliant"] is (None if compliant == "unknown" else compliant)]
        if fmt == "csv":
            return csv_response(rows, ["host_id", "hostname", "os_family", "running", "kernel_rule", "min_kernel", "compliant",
                                       "latest_installed", "reboot_required", "asset_no", "kind", "domain", "tags"], "kernels-hosts.csv")
        return JSONResponse(rows)

    @router.get("/events", response_model=None)
    def events(host: str | None = None, type: str | None = None,
               since: str | None = Query(None, max_length=64, description="이 시각부터"),
               until: str | None = Query(None, max_length=64, description="이 시각 전까지"),
               sort: EventSort = "occurred_at", direction: Direction = "desc",
               limit: int = Query(100, ge=1, le=1000), page: DbInt | None = None,
               page_size: int | None = Query(None, ge=1, le=500), fmt: str = _FORMAT,
               seen: Inventory = Depends(access.inventory)) -> Response | list[dict] | dict:
        """변경 이력. 정렬은 조건에 맞는 전체에 걸고 쪽으로 나눈다. CSV 는 같은 조건과 순서로 전체를 내보낸다."""
        where = {"host_id": host, "event_type": type, "since": parse_time(since, "since"), "until": parse_time(until, "until")}
        order = {"sort": sort, "direction": direction}
        total = seen.repo.count_events(**where)
        if fmt == "csv":
            with closing(seen.repo.every_event(**where, **order)) as rows:
                response = csv_response(seen.assets.annotated(rows), ["id", "occurred_at", "hostname", "host_id", "asset_no", "kind", "event_type",
                                                                 "subject_key", "old_value", "new_value"], "events.csv")
            response.headers["X-Total-Count"] = str(total)
            return response
        if page is not None or page_size is not None:
            requested_page = page or 1
            requested_size = page_size or min(limit, 200)
            rows = seen.assets.annotate(seen.repo.list_events(**where, **order, limit=requested_size, offset=(requested_page - 1) * requested_size))
            return {"items": rows, "total": total, "page": requested_page, "page_size": requested_size}
        rows = seen.assets.annotate(seen.repo.list_events(**where, **order, limit=limit))
        return JSONResponse(content=rows, headers={"X-Total-Count": str(total),
            "X-Result-Truncated": str(total > limit).lower()})

    return router
