from __future__ import annotations

from datetime import datetime
from typing import Callable

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import JSONResponse

from swinventory.common.ports import NOTABLE_PORTS, notable_reason, service_name
from swinventory.server.api.csvutil import csv_response
from swinventory.server.api.params import FORMAT, parse_tags
from swinventory.server.netview import annotate_port, ip_conflicts, is_internal, matches_exposure
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access
from swinventory.server.inventory import Inventory
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.ip_ranges import IpRangeRules, IpRangeSettings, IpRangeStore, IpRangeUpdate, annotate_ip_regions, normalize_rules

_EXPOSURE = Query(None, pattern="^(any|specific|loopback|exposed)$",
                  description="any=모든 인터페이스 바인딩, specific=특정 주소, loopback=이 호스트만, exposed=loopback 이 아닌 전부")
_PROTO = Query(None, pattern="^(tcp|udp)$")
_PORT_SEARCH = Query(None, max_length=200, description="'<포트> <서비스> <프로토콜>' 의 부분 일치(대소문자 무시)")
_IP_SEARCH = ("ip", "mac", "hostname", "interface", "asset_no", "region")  # 지역명은 대역 설정으로 annotate 된다


def _asked_ports(proto: str | None, q: str | None) -> Callable[[dict], bool]:
    """프로토콜과 검색어에 맞는 포트인지. 서버마다의 수와 그 서버의 목록이 같은 답을 낸다."""
    needle = (q or "").strip().lower()
    return lambda row: proto in (None, row["proto"]) and needle in f"{row['port']} {service_name(row['port'])} {row['proto']}".lower()


def build_router(repo: InventoryRepository, access: Access, clock: Callable[[], datetime]) -> APIRouter:
    router = APIRouter(prefix="/v1/network")
    ranges = IpRangeStore(repo, clock)

    @router.get("/ips", response_model=None)
    def ips(q: str | None = Query(None, max_length=200), tag: list[str] = Query(default=[]),
            host: str | None = Query(None, max_length=128),
            conflicts: bool = Query(False, description="true 면 다른 호스트도 쓰는 IP(duplicate)의 행만. false 는 필터가 아니다"),
            fmt: str = FORMAT, seen: Inventory = Depends(access.inventory)) -> Response | list[dict]:
        """IP·MAC 인벤토리. q 는 IP·MAC·호스트명·인터페이스·자산번호 부분 일치(대소문자 무시). duplicate=같은 IP 를 다른 호스트도 쓴다.
        internal=docker0 처럼 서버 안에서만 쓰는 장치의 주소. 여러 서버가 같은 값을 쓰는 것이 정상이라 duplicate 로 세지 않는다."""
        tags = parse_tags(tag)
        rows = seen.repo.list_ips(tags)
        shared = ip_conflicts(seen.repo.list_ips() if tags else rows)   # 충돌은 태그와 무관하게 전체 기준으로 판정
        if host is not None:
            rows = [row for row in rows if row["host_id"] == host]
        out = [{**{k: v for k, v in r.items() if k != "address"}, "cidr": r["address"], "internal": is_internal(r["interface"])} for r in rows]
        for r in out:
            r["duplicate"] = r["ip"] in shared and not r["internal"]
        if conflicts:
            out = [r for r in out if r["duplicate"]]
        seen.assets.annotate(out)
        annotate_ip_regions(out, ranges.load())
        needle = (q or "").strip().lower()   # 자산번호·지역명은 annotate 로 붙는 열이라 q 는 그 뒤에 거른다.
        if needle:
            out = [r for r in out if any(needle in str(r.get(k) or "").lower() for k in _IP_SEARCH)]
        if fmt == "csv":
            return csv_response(out, ["ip", "cidr", "region", "region_cidr", "family", "interface", "mac", "state", "hostname", "host_id", "asset_no", "kind", "duplicate", "internal"], "ips.csv")
        return JSONResponse(out)

    @router.get("/ip-ranges", dependencies=[Depends(access.read)])
    def ip_ranges() -> IpRangeSettings:
        """IP 대역과 표시할 지역명. 대역이 겹치면 가장 좁은 것을 쓴다."""
        rules, revision = ranges.read()
        return IpRangeSettings(rules=rules, revision=revision)

    @router.put("/ip-ranges", dependencies=[Depends(access.admin)])
    def put_ip_ranges(body: IpRangeUpdate, record: Recorder = Depends(access.audited)) -> IpRangeSettings:
        try:
            rules = normalize_rules(body.rules)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        with repo.transaction():
            changed = ranges.change(lambda _: rules, body.expected_revision)
            record("settings.ip_ranges", "setting", "ip_ranges", before=IpRangeRules(rules=changed.before).model_dump(), after=IpRangeRules(rules=rules).model_dump())
        return IpRangeSettings(rules=rules, revision=changed.revision)

    @router.get("/ip-conflicts")
    def conflicts(seen: Inventory = Depends(access.inventory)) -> list[dict]:
        """둘 이상의 호스트가 쓰는 IP. docker0 처럼 서버 안에서만 쓰는 장치의 주소는 세지 않는다."""
        return [{"ip": ip, "hosts": [{"host_id": r["host_id"], "hostname": r["hostname"], "interface": r["interface"]} for r in rows]}
                for ip, rows in sorted(ip_conflicts(seen.repo.list_ips()).items())]

    @router.get("/ports")
    def ports_summary(proto: str | None = _PROTO, exposure: str | None = _EXPOSURE, tag: list[str] = Query(default=[]),
                      host: str | None = Query(None, max_length=128), seen: Inventory = Depends(access.inventory)) -> list[dict]:
        """(프로토콜, 포트)별 호스트 수. exposed_count=루프백이 아닌 주소에 바인딩한 호스트 수."""
        out = [{**r, "service": service_name(r["port"]), "notable_reason": (reason := notable_reason(r["proto"], r["port"])),
                "notable": bool(reason) and r["exposed_count"] > 0}
               for r in seen.repo.port_summary(parse_tags(tag), host_id=host, exposure=exposure) if proto in (None, r["proto"])]
        return sorted(out, key=lambda r: (-r["host_count"], r["port"], r["proto"]))

    @router.get("/port-hosts", response_model=None)
    def port_hosts(proto: str | None = _PROTO, exposure: str | None = _EXPOSURE, host: str | None = Query(None, max_length=128),
                   notable: bool = Query(False, description="true 면 주의 포트만. false 는 필터가 아니다"),
                   tag: list[str] = Query(default=[]), q: str | None = _PORT_SEARCH, seen: Inventory = Depends(access.inventory)) -> Response:
        """서버별 리슨 포트 수(port_count)와 그중 루프백이 아닌 것(exposed_count), 주의 포트의 수와 이름(notable_count, notable_ports).
        조건은 /listening 과 같고, 맞는 포트가 없는 서버는 빠진다."""
        tags = parse_tags(tag)
        ports = [(r["proto"], r["port"]) for r in filter(_asked_ports(proto, q), seen.repo.port_summary(tags, host_id=host))] if proto or q else None
        rows = seen.repo.port_hosts(tags, host_id=host, exposure=exposure, notable=notable, ports=ports)
        return JSONResponse([{**row, "notable_ports": [{**found, "service": service_name(found["port"])} for found in row["notable_ports"]]} for row in rows])

    @router.get("/listening", response_model=None)
    def listening(proto: str | None = _PROTO, port: int | None = Query(None, ge=1, le=65535), exposure: str | None = _EXPOSURE,
                  host: str | None = Query(None, max_length=128),
                  notable: bool | None = None, tag: list[str] = Query(default=[]),
                  q: str | None = _PORT_SEARCH, fmt: str = FORMAT, seen: Inventory = Depends(access.inventory)) -> Response | list[dict]:
        """호스트×리슨 포트 평면 목록(감사·내보내기용)."""
        wanted = [("tcp", port), ("udp", port)] if port else NOTABLE_PORTS if notable else None
        rows = [r for r in map(annotate_port, filter(_asked_ports(proto, q), seen.repo.list_ports(parse_tags(tag), host_id=host, ports=wanted)))
                if matches_exposure(r, exposure) and notable in (None, r["notable"])]
        seen.assets.annotate(rows)
        if fmt == "csv":
            return csv_response(rows, ["hostname", "host_id", "asset_no", "kind", "proto", "port", "service", "bind", "exposure", "notable", "notable_reason"],
                                "listening-ports.csv")
        return JSONResponse(rows)

    return router
