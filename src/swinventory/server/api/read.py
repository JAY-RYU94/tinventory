from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Callable

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import JSONResponse

from swinventory.server.api.csvutil import csv_response
from swinventory.server.api.models import has_control
from swinventory.server.netview import annotate_port, ip_conflicts
from swinventory.server import containerview
from swinventory.server.assets import AssetService
from swinventory.server.api.params import FORMAT as _FORMAT
from swinventory.server.api.params import parse_tags as _parse_tags
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access, HostScope
from swinventory.server.policy import KernelPolicy
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.timeutil import normalize_ts

_HOST_SEARCH = ("hostname", "host_id", "os_name", "asset_no", "domain")       # 호스트 목록 q 가 보는 열(IP 는 따로 본다)
_KERNEL_SEARCH = ("hostname", "host_id", "asset_no")                          # 커널 호스트 목록 q 가 보는 열
_HOST_CSV = ["hostname", "host_id", "asset_no", "kind", "domain", "ips", "os_name", "running", "kernel_compliant", "reboot_required",
             "status", "last_seen", "tags"]


def _has_text(row: dict[str, Any], keys: tuple[str, ...], needle: str) -> bool:
    """소문자 needle 이 row[keys] 중 하나에 부분 일치하는가. 값이 None(자산이 없는 asset_no 등)이면 빈 문자열로 본다."""
    return any(needle in str(row.get(k) or "").lower() for k in keys)


def _host_matches(host: dict[str, Any], needle: str) -> bool:
    return _has_text(host, _HOST_SEARCH, needle) or any(needle in ip.lower() for ip in host["ips"])


def build_router(repo: InventoryRepository, access: Access, clock: Callable[[], datetime],
                 stale_after_hours: float, load_policy: Callable[[], KernelPolicy], assets: AssetService) -> APIRouter:
    router = APIRouter(prefix="/v1")
    read, admin = [Depends(access.read)], [Depends(access.admin)]

    def stale_before() -> str:
        return normalize_ts(clock() - timedelta(hours=stale_after_hours))

    def with_status(host: dict[str, Any], cutoff: str) -> dict[str, Any]:
        """status: stale(수집이 끊김) > error(마지막 수집에 실패한 수집기가 있음) > ok."""
        host["stale"] = host["last_seen"] < cutoff
        host["status"] = "stale" if host["stale"] else ("error" if host["last_errors"] else "ok")
        return host

    def with_compliance(row: dict[str, Any], policy: KernelPolicy) -> dict[str, Any]:
        """커널 하한선 판정(실행 중 커널 기준). 정책이 없거나 커널 정보가 없으면 compliant 는 None."""
        row["min_kernel"], row["compliant"] = policy.evaluate(row.get("os_family"), row.get("running"))
        return row

    @router.get("/overview", dependencies=read)
    def overview() -> dict:
        data = repo.overview(stale_before())
        data["stale_after_hours"] = stale_after_hours
        book = assets.book()
        assets.annotate(data["recent_events"], book)
        data["containers"] = containerview.summary(repo.list_k8s_nodes(), repo.list_containers())
        data["assets"] = book.summary()                                                    # 자산 미등록·미수집 카드용
        policy = load_policy()
        data["policy_active"] = policy.active
        ips, ports = repo.list_ips(), [annotate_port(r) for r in repo.list_ports()]
        data["ip_conflict_count"] = len(ip_conflicts(ips))                               # 같은 IP 를 둘 이상의 호스트가 쓰는 IP 수
        data["notable_exposed_host_count"] = len({r["host_id"] for r in ports if r["notable"]})   # 주의 포트를 비루프백 주소로 연 호스트 수
        data["noncompliant_count"] = sum(
            1 for h in repo.list_hosts() if policy.evaluate(h["os_family"], h["running"])[1] is False) if policy.active else 0
        return data

    @router.get("/hosts", response_model=None)
    def hosts(tag: list[str] = Query(default=[]), ip: str | None = Query(None, max_length=64, description="이 IP 를 가진 호스트(정확히 일치)"),
              q: str | None = Query(None, max_length=200, description="호스트명·호스트 ID·OS 이름·자산번호·도메인·IP 부분 일치(대소문자 무시)"),
              status: str | None = Query(None, pattern="^(ok|error|stale)$", description="ok=정상, error=마지막 수집에 실패한 수집기가 있음, stale=수집이 끊김"),
              fmt: str = _FORMAT, scope: HostScope = Depends(access.host_scope)) -> Response | list[dict]:
        cutoff, policy = stale_before(), load_policy()
        out = []
        for h in scope.filter(repo.list_hosts(_parse_tags(tag))):
            if ip is not None and ip not in h["ips"]:
                continue
            with_status(h, cutoff)
            h["min_kernel"], h["kernel_compliant"] = policy.evaluate(h["os_family"], h["running"])
            out.append(h)
        assets.annotate(out)
        needle = (q or "").strip().lower()   # 자산번호·도메인은 annotate 로 붙는 열이라 q·status 는 그 뒤에 거른다
        out = [h for h in out if (status is None or h["status"] == status) and (not needle or _host_matches(h, needle))]
        if fmt == "csv":
            return csv_response([{**h, "ips": ";".join(h["ips"])} for h in out], _HOST_CSV, "hosts.csv")   # CSV 에서만 ips 를 ';' 로 잇는다
        return out

    @router.get("/hosts/{host_id}")
    def host(host_id: str, scope: HostScope = Depends(access.host_scope)) -> dict:
        detail = repo.host_detail(host_id) if scope.allows(host_id) else None
        if detail is None:
            raise HTTPException(404, "host not found")
        with_status(detail["host"], stale_before())
        detail["ports"] = [annotate_port(p) for p in detail["ports"]]
        detail["asset"] = assets.book().host_view(host_id)
        if detail["kernel"]:
            minimum, compliant = load_policy().evaluate(detail["host"]["os_family"], detail["kernel"]["running"])
            detail["kernel"].update(min_kernel=minimum, compliant=compliant)
        return detail

    @router.put("/hosts/{host_id}/tags", dependencies=admin)
    def put_tags(host_id: str, tags: dict[str, str], record: Recorder = Depends(access.audited)) -> dict:
        if any(not k or len(k) > 64 or len(v) > 255 or ":" in k for k, v in tags.items()):
            raise HTTPException(422, "tag key 1~64자(':' 불가), value 255자 이하")
        if any(has_control(k) or has_control(v) for k, v in tags.items()):
            raise HTTPException(422, "tag 에 제어문자를 넣을 수 없다")
        with repo.transaction():
            previous = repo.set_tags(host_id, tags)
            if previous is None:
                raise HTTPException(404, "host not found")
            record("host.tags", "host", host_id, before=previous, after=tags)
        return {"tags": tags}

    @router.delete("/hosts/{host_id}", dependencies=admin)
    def delete_host(host_id: str, record: Recorder = Depends(access.audited)) -> dict:
        """폐기된 서버 정리. 같은 host_id 로 다시 수집되면 새 호스트(기준선)로 등록된다."""
        with repo.transaction():
            host = repo.get_host(host_id)
            if host is None or not repo.delete_host(host_id):
                raise HTTPException(404, "host not found")
            record("host.delete", "host", host_id, before={"hostname": host.hostname, "os_name": host.os_name, "first_seen": host.first_seen,
                                                           "last_seen": host.last_seen})
        return {"deleted": host_id}

    @router.get("/kernels", dependencies=read)
    def kernels() -> list[dict]:
        return repo.kernel_distribution()

    @router.get("/kernels/hosts", dependencies=read, response_model=None)
    def kernel_hosts(reboot_required: bool | None = None, running: str | None = None, compliant: bool | None = None,
                     platform: str | None = Query(None, pattern="^(windows|linux|unknown)$"),
                     distribution: str | None = Query(None, max_length=255),
                     tag: list[str] = Query(default=[]), q: str | None = Query(None, max_length=200, description="호스트명·호스트 ID·자산번호 부분 일치(대소문자 무시)"),
                     fmt: str = _FORMAT) -> Response | list[dict]:
        policy = load_policy()
        rows = [with_compliance(r, policy) for r in
                repo.kernel_hosts(reboot_required=reboot_required, running=running, tags=_parse_tags(tag))]
        assets.annotate(rows)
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
        if compliant is not None:  # 판정 대상이 아닌 호스트(None)는 어느 쪽 필터에도 포함하지 않는다
            rows = [r for r in rows if r["compliant"] is compliant]
        if fmt == "csv":
            return csv_response(rows, ["host_id", "hostname", "os_family", "running", "min_kernel", "compliant",
                                       "latest_installed", "reboot_required", "asset_no", "kind", "domain", "tags"], "kernels-hosts.csv")
        return rows

    @router.get("/events", response_model=None)
    def events(host: str | None = None, type: str | None = None, since: str | None = None,
               limit: int = Query(100, ge=1, le=1000), page: int | None = Query(None, ge=1),
               page_size: int | None = Query(None, ge=1, le=500), fmt: str = _FORMAT,
               scope: HostScope = Depends(access.host_scope)) -> Response | list[dict] | dict:
        try:
            since_ts = normalize_ts(since) if since else None
        except ValueError:
            raise HTTPException(422, "since 는 ISO-8601 형식이어야 한다") from None
        where = {"host_id": host, "event_type": type, "since": since_ts, "host_ids": scope.host_ids}
        if fmt == "csv":
            rows = assets.annotate(repo.list_events(**where, limit=None))
            response = csv_response(rows, ["id", "occurred_at", "hostname", "host_id", "asset_no", "kind", "event_type",
                                           "subject_key", "old_value", "new_value"], "events.csv")
            response.headers["X-Total-Count"] = str(len(rows))
            return response
        total = repo.count_events(**where)
        if page is not None or page_size is not None:
            requested_page = page or 1
            requested_size = page_size or min(limit, 200)
            rows = assets.annotate(repo.list_events(**where, limit=requested_size, offset=(requested_page - 1) * requested_size))
            return {"items": rows, "total": total, "page": requested_page, "page_size": requested_size}
        rows = assets.annotate(repo.list_events(**where, limit=limit))
        return JSONResponse(content=rows, headers={"X-Total-Count": str(total),
            "X-Result-Truncated": str(total > limit).lower()})

    return router
