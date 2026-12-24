from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Any, Callable

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import JSONResponse

from swinventory.common.ports import notable_reason, service_name
from swinventory.server.api.csvutil import csv_response
from swinventory.server.api.params import FORMAT, parse_tags
from swinventory.server.netview import annotate_port, ip_conflicts, is_internal, matches_exposure
from swinventory.server.assets import AssetService
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.ip_ranges import SETTING_KEY, IpRangeSettings, IpRangeUpdate, annotate_ip_regions, normalize_rules
from swinventory.server.timeutil import normalize_ts

_EXPOSURE = Query(None, pattern="^(any|specific|loopback|exposed)$",
                  description="any=모든 인터페이스 바인딩, specific=특정 주소, loopback=이 호스트만, exposed=loopback 이 아닌 전부")
_PROTO = Query(None, pattern="^(tcp|udp)$")
_IP_SEARCH = ("ip", "mac", "hostname", "interface", "asset_no", "region")  # 지역명은 대역 설정으로 annotate 된다


def build_router(repo: InventoryRepository, access: Access, assets: AssetService, clock: Callable[[], datetime]) -> APIRouter:
    router = APIRouter(prefix="/v1/network", dependencies=[Depends(access.read)])

    @router.get("/ips", response_model=None)
    def ips(q: str | None = Query(None, max_length=200), tag: list[str] = Query(default=[]),
            host: str | None = Query(None, max_length=128),
            conflicts: bool = Query(False, description="true 면 다른 호스트도 쓰는 IP(duplicate)의 행만. false 는 필터가 아니다"),
            fmt: str = FORMAT) -> Response | list[dict]:
        """IP·MAC 인벤토리. q 는 IP·MAC·호스트명·인터페이스·자산번호 부분 일치(대소문자 무시). duplicate=같은 IP 를 다른 호스트도 쓴다.
        internal=docker0 처럼 서버 안에서만 쓰는 장치의 주소. 여러 서버가 같은 값을 쓰는 것이 정상이라 duplicate 로 세지 않는다."""
        tags = parse_tags(tag)
        rows = repo.list_ips(tags)
        shared = ip_conflicts(repo.list_ips() if tags else rows)   # 충돌은 태그와 무관하게 전체 기준으로 판정
        if host is not None:
            rows = [row for row in rows if row["host_id"] == host]
        out = [{**{k: v for k, v in r.items() if k != "address"}, "cidr": r["address"], "internal": is_internal(r["interface"])} for r in rows]
        for r in out:
            r["duplicate"] = r["ip"] in shared and not r["internal"]
        if conflicts:
            out = [r for r in out if r["duplicate"]]
        assets.annotate(out)
        annotate_ip_regions(out, IpRangeSettings.from_setting(repo.get_setting(SETTING_KEY)).rules)
        needle = (q or "").strip().lower()   # 자산번호·지역명은 annotate 로 붙는 열이라 q 는 그 뒤에 거른다.
        if needle:
            out = [r for r in out if any(needle in str(r.get(k) or "").lower() for k in _IP_SEARCH)]
        if fmt == "csv":
            return csv_response(out, ["ip", "cidr", "region", "region_cidr", "family", "interface", "mac", "state", "hostname", "host_id", "asset_no", "kind", "duplicate", "internal"], "ips.csv")
        return JSONResponse(out)

    @router.get("/ip-ranges")
    def ip_ranges() -> IpRangeSettings:
        """IP 대역과 표시할 지역명, 저장 충돌 확인용 버전. 대역이 겹치면 가장 좁은 것을 쓴다."""
        return IpRangeSettings.from_setting(repo.get_setting(SETTING_KEY))

    @router.put("/ip-ranges", dependencies=[Depends(access.admin)])
    def put_ip_ranges(body: IpRangeUpdate, record: Recorder = Depends(access.audited)) -> IpRangeSettings:
        conflict = "다른 IP 대역 변경이 저장되었습니다. 최신 목록을 불러온 뒤 다시 편집하세요."
        raw = repo.get_setting(SETTING_KEY)
        current = IpRangeSettings.from_setting(raw)
        if body.expected_revision != current.revision:
            raise HTTPException(409, conflict)
        try:
            rules = normalize_rules(body.rules)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        updated = IpRangeSettings(rules=rules, revision=current.revision + 1)
        with repo.transaction():
            if not repo.replace_setting(SETTING_KEY, raw, updated.model_dump_json(), normalize_ts(clock())):
                raise HTTPException(409, conflict)
            record("settings.ip_ranges", "setting", "ip_ranges", before=current.model_dump(), after=updated.model_dump())
        return updated

    @router.get("/ip-conflicts")
    def conflicts() -> list[dict]:
        """둘 이상의 호스트가 쓰는 IP. docker0 처럼 서버 안에서만 쓰는 장치의 주소는 세지 않는다."""
        return [{"ip": ip, "hosts": [{"host_id": r["host_id"], "hostname": r["hostname"], "interface": r["interface"]} for r in rows]}
                for ip, rows in sorted(ip_conflicts(repo.list_ips()).items())]

    @router.get("/ports")
    def ports_summary(proto: str | None = _PROTO, exposure: str | None = _EXPOSURE, tag: list[str] = Query(default=[]),
                      host: str | None = Query(None, max_length=128)) -> list[dict]:
        """(프로토콜, 포트)별 호스트 수. exposed_count=루프백이 아닌 주소에 바인딩한 호스트 수."""
        groups: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
        for r in map(annotate_port, repo.list_ports(parse_tags(tag))):
            if (host is None or r["host_id"] == host) and (proto is None or r["proto"] == proto) and matches_exposure(r, exposure):
                groups[(r["proto"], r["port"])].append(r)
        out = [{"proto": p, "port": n, "service": service_name(n), "host_count": len({r["host_id"] for r in rows}),
                "exposed_count": len({r["host_id"] for r in rows if r["exposure"] != "loopback"}),
                "notable": any(r["notable"] for r in rows), "notable_reason": notable_reason(p, n)}
               for (p, n), rows in groups.items()]
        return sorted(out, key=lambda r: (-r["host_count"], r["port"], r["proto"]))

    @router.get("/listening", response_model=None)
    def listening(proto: str | None = _PROTO, port: int | None = Query(None, ge=1, le=65535), exposure: str | None = _EXPOSURE,
                  host: str | None = Query(None, max_length=128),
                  notable: bool | None = None, tag: list[str] = Query(default=[]),
                  q: str | None = Query(None, max_length=200, description="포트·서비스·프로토콜 부분 일치 — 화면의 포트 검색(\"<포트> <서비스> <프로토콜>\")과 같은 규칙"),
                  fmt: str = FORMAT) -> Response | list[dict]:
        """호스트×리슨 포트 평면 목록(감사·내보내기용)."""
        needle = (q or "").strip().lower()
        rows = [r for r in map(annotate_port, repo.list_ports(parse_tags(tag)))
                if (host is None or r["host_id"] == host) and (proto is None or r["proto"] == proto) and (port is None or r["port"] == port)
                and matches_exposure(r, exposure) and (notable is None or r["notable"] is notable)
                and (not needle or needle in f"{r['port']} {r['service']} {r['proto']}".lower())]
        assets.annotate(rows)
        if fmt == "csv":
            return csv_response(rows, ["hostname", "host_id", "asset_no", "kind", "proto", "port", "service", "bind", "exposure", "notable", "notable_reason"],
                                "listening-ports.csv")
        return JSONResponse(rows)

    return router
