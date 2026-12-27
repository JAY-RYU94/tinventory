"""수신(ingest) 계약. 이 모델에서 contracts/snapshot.v1.schema.json 이 생성된다."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from itertools import batched
from typing import Annotated, Any, Literal, Self

from pydantic import AfterValidator, BaseModel, BeforeValidator, Field, SkipValidation, TypeAdapter, ValidationError, model_validator

from swinventory.common.hardware import clean_serial, domain_of
from swinventory.common.models import (
    ContainerRecord, HardwareInfo, K8sNodeInfo, KernelInfo, ListeningPort, NetworkInterface, OsInfo, PackageRecord, Snapshot,
)
from swinventory.common.net import parse_ip
from swinventory.server.api.intake import (
    MAX_COLLECTORS, MAX_COLLECTOR_NAME, MAX_REASON, Intake, Item, Mend, Tally, Text, Trimmed, clean_text, collector_names, collector_reasons,
    has_control, strip_controls, usable,
)
from swinventory.server.containerview import api_host
from swinventory.server.domain import SOFTWARE_PREFIX, software_collector
from swinventory.server.impact import WINDOWS_SOURCE
from swinventory.server.timeutil import normalize_ts

__all__ = ["Accepted", "HostId", "IngestSnapshot", "has_control", "strip_controls"]

MAX_PACKAGES = 100_000
MAX_INTERFACES = 2048    # 컨테이너 노드는 파드마다 인터페이스가 하나씩 있다
MAX_ADDRESSES = 10_000   # IPVS 모드의 kube-proxy 는 모든 서비스 주소를 한 인터페이스에 붙인다
MAX_PORTS = 20_000
MAX_CONTAINERS = 5000
MAX_KERNELS = 256


def _exact_host_id(value: str) -> str:
    """host_id 는 권한을 가르는 식별자다. 다듬어서 받으면 다른 호스트의 식별자와 같아질 수 있어 그대로 맞는 것만 받는다.

    API 주소의 한 마디이기도 하다. 주소를 나누거나 옮기는 값을 받으면 그 호스트는 열 수도 지울 수도 없다."""
    if value != value.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in value) or "/" in value or value in (".", ".."):
        raise ValueError("host_id 에는 앞뒤 공백, 제어문자, '/' 를 쓸 수 없고 '.' 이나 '..' 일 수도 없습니다. 고쳐서 다시 보내세요.")
    return value


HostId = Annotated[str, Field(min_length=1, max_length=128), AfterValidator(_exact_host_id)]


class PackageIn(Item):
    # 네 값은 설치 항목의 키다. PostgreSQL 은 색인 한 행이 2,704바이트를 넘으면 저장을 거절하므로 host_id(최대 512바이트)를 뺀 만큼만 받는다.
    _MAX_KEY_BYTES = 2048

    source: Text = Field(min_length=1, max_length=64)
    name: Text = Field(min_length=1, max_length=512)
    version: Text = Field(default="", max_length=256)
    arch: Text = Field(default="", max_length=32)
    source_name: Annotated[Text, Mend.BLANK] = Field(default="", max_length=512)
    source_version: Annotated[Text, Mend.BLANK] = Field(default="", max_length=256)
    package_type: Annotated[Literal["", "os", "library", "application"], Mend.DEFAULT] = ""
    dependency_scope: Annotated[Literal["", "runtime", "development", "unknown"], Mend.DEFAULT] = ""

    @model_validator(mode="after")
    def _is_storable(self) -> Self:
        if len(f"{self.source}{self.name}{self.arch}{self.version}".encode()) > self._MAX_KEY_BYTES:
            raise ValueError("이름과 버전이 너무 길다")
        if self.source == WINDOWS_SOURCE:
            raise ValueError("서버가 OS 와 커널로 만드는 제품이다")
        return self

    @classmethod
    def accept_all(cls, entries, tally_of):
        """수만 건일 수 있어 묶음째 검증하고, 틀린 것이 있는 묶음만 항목마다 본다."""
        accepted: list[Self] = []
        for chunk in batched(entries, 500):
            try:
                accepted += _PACKAGES.validate_python(chunk)
            except ValidationError:
                accepted += super().accept_all(chunk, tally_of)
        return accepted


_PACKAGES = TypeAdapter(list[PackageIn])
_UNKNOWN_SOFTWARE = "software"  # source 를 읽을 수 없어 어느 수집기 것인지 모르는 항목
_NOT_COMPARED = "이전 회차와 비교할 수 없어 변경 이력은 남기지 않았습니다."


def _package_collector(entry: Any) -> str:
    source = entry.source if isinstance(entry, PackageIn) else clean_text(entry.get("source")) if isinstance(entry, dict) else ""
    return software_collector(source) if 0 < len(source) <= 64 else _UNKNOWN_SOFTWARE


class OsIn(Item):
    family: Annotated[Text, Mend.BLANK] = Field(default="", max_length=32)
    name: Annotated[Text, Mend.CUT] = Field(max_length=255)
    version: Annotated[Text, Mend.CUT] = Field(default="", max_length=64)


class KernelIn(Item):
    running: Text = Field(min_length=1, max_length=128)
    installed: list[str] = Field(default_factory=list, max_length=MAX_KERNELS)
    reboot_required: Annotated[bool | None, Mend.DEFAULT] = Field(default=None, description="null 이면 판정 불가(실행 중 커널이 설치 목록에 없음)")

    @classmethod
    def normalized(cls, raw: dict[str, Any], tally: Tally) -> dict[str, Any]:
        return {**raw, "installed": usable(raw.get("installed"), lambda v: v if 0 < len(v) <= 128 else None, MAX_KERNELS, tally)}


_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def _mac(value: Any) -> str:
    """터널 장치의 '주소'는 MAC 이 아니라 끝점 IP 다. MAC 모양일 때만 MAC 으로 본다."""
    mac = value.lower().replace("-", ":") if isinstance(value, str) else ""
    return mac if _MAC.match(mac) else ""


def _cidr(value: str) -> str | None:
    try:
        return None if "%" in value else str(ipaddress.ip_interface(value))
    except ValueError:
        return None


def _bind(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(parse_ip("0.0.0.0" if value == "*" else value))
    except ValueError:
        return None


class InterfaceIn(Item):
    name: Text = Field(min_length=1, max_length=64)
    mac: str = Field(default="", max_length=17)
    state: Annotated[Literal["up", "down", "unknown"], Mend.DEFAULT] = "unknown"
    addresses: list[str] = Field(default_factory=list, max_length=MAX_ADDRESSES, description="CIDR. 상한은 모든 인터페이스를 합한 수다")

    @classmethod
    def normalized(cls, raw: dict[str, Any], tally: Tally) -> dict[str, Any]:
        return {**raw, "mac": _mac(raw.get("mac")), "addresses": usable(raw.get("addresses"), _cidr, MAX_ADDRESSES, tally)}


class PortIn(Item):
    proto: Literal["tcp", "udp"]
    port: int = Field(strict=True, ge=1, le=65535)
    bind: str = Field(max_length=64)

    @classmethod
    def normalized(cls, raw: dict[str, Any], tally: Tally) -> dict[str, Any]:
        return {**raw, "bind": _bind(raw.get("bind"))}


class HardwareIn(Item):
    kind: Annotated[Literal["physical", "virtual", "container", "unknown"], Mend.DEFAULT] = "unknown"
    virt: Annotated[Trimmed, Mend.CUT] = Field(default="", max_length=64, description="하이퍼바이저·컨테이너 이름(vmware, kvm, hyperv, docker …)")
    vendor: Annotated[Trimmed, Mend.CUT] = Field(default="", max_length=255)
    model: Annotated[Trimmed, Mend.CUT] = Field(default="", max_length=255)
    serial: Annotated[Trimmed, Mend.BLANK] = Field(default="", max_length=128, description="root 가 아니면 읽지 못해 비어 있을 수 있다")
    fqdn: Annotated[Trimmed, Mend.BLANK] = Field(default="", max_length=255)
    domain: Annotated[Trimmed, Mend.BLANK] = Field(default="", max_length=255)

    @model_validator(mode="after")
    def _derive(self) -> Self:
        self.serial = clean_serial(self.serial)
        self.domain = self.domain.lower() or domain_of(self.fqdn)
        return self


class ContainerIn(Item):
    """컨테이너 하나. 라벨처럼 모르는 필드는 무시한다(비밀이 들어 있을 수 있다)."""

    runtime: Annotated[Trimmed, Mend.CUT] = Field(default="", max_length=32)
    container_id: Trimmed = Field(min_length=1, max_length=64)
    name: Annotated[Trimmed, Mend.CUT] = Field(min_length=1, max_length=255)
    image: Trimmed = Field(min_length=1, max_length=512)
    image_id: Annotated[Trimmed, Mend.BLANK] = Field(default="", max_length=80)
    image_digest: Annotated[Trimmed, Mend.BLANK] = Field(default="", max_length=80)
    state: Annotated[Literal["running", "exited", "created", "paused", "unknown"], Mend.DEFAULT] = "unknown"
    created_at: Annotated[Trimmed, Mend.BLANK] = Field(default="", max_length=32)
    pod: Annotated[Trimmed, Mend.CUT] = Field(default="", max_length=255, description="쿠버네티스 파드(노드의 CRI 라벨에서)")
    namespace: Annotated[Trimmed, Mend.CUT] = Field(default="", max_length=255)


_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _api_server(value: str) -> str:
    if value and not api_host(value):
        raise ValueError("http(s)://호스트[:포트][/경로] 형식이 아니다")
    return value


class K8sIn(Item):
    cluster_id: str = Field(default="", max_length=64, description="클러스터 CA 인증서 SHA-256(소문자 hex 64자). 비면 클러스터 미확인")
    api_server: Annotated[Trimmed, AfterValidator(_api_server), Mend.BLANK] = Field(
        default="", max_length=255, description="표시용. http(s)://호스트[:포트][/경로] 가 아니면 비운다")
    version: Annotated[Trimmed, Mend.CUT] = Field(default="", max_length=64)
    runtime: Annotated[Trimmed, Mend.CUT] = Field(default="", max_length=32)

    @classmethod
    def normalized(cls, raw: dict[str, Any], tally: Tally) -> dict[str, Any]:
        cluster = clean_text(raw.get("cluster_id")).strip().lower()
        return {**raw, "cluster_id": cluster if _HEX64.match(cluster) else ""}


@dataclass(frozen=True)
class Accepted:
    """받은 스냅샷. truncated 는 일부만 담겨 이전 상태와 비교할 수 없는 수집기다. 상한을 넘었거나 보낸 쪽이 그렇다고 알린 것이다."""

    snapshot: Snapshot
    truncated: frozenset[str]


def _valid_ts(value: str) -> str:
    try:
        normalize_ts(value)
    except ValueError:
        raise ValueError("ISO-8601 시각으로 보내세요(예: 2026-12-24T09:00:00Z).") from None
    return value


_CollectorNames = Annotated[list[Annotated[str, Field(max_length=MAX_COLLECTOR_NAME)]], Field(max_length=MAX_COLLECTORS)]
_CollectorReasons = Annotated[dict[str, Annotated[str, Field(max_length=MAX_REASON)]], Field(max_length=MAX_COLLECTORS)]


class IngestSnapshot(BaseModel):
    """host_id·hostname·collected_at 이 틀리면 거절한다. 나머지는 규칙에 맞지 않는 항목만 버리거나 줄이고 받는다. 모르는 필드는 무시한다."""

    host_id: HostId
    hostname: Annotated[Text, BeforeValidator(strip_controls)] = Field(min_length=1, max_length=255)
    collected_at: Annotated[str, AfterValidator(_valid_ts)] = Field(description="ISO-8601. 타임존이 없으면 UTC 로 간주")
    # 아래는 계약 문서에 형식만 싣고, 검사는 accept 가 항목마다 한다.
    agent_version: SkipValidation[Annotated[str, Field(max_length=32)]] = ""
    os: SkipValidation[OsIn | None] = None
    kernel: SkipValidation[KernelIn | None] = None
    packages: SkipValidation[Annotated[list[PackageIn], Field(max_length=MAX_PACKAGES)]] = Field(default_factory=list)
    interfaces: SkipValidation[Annotated[list[InterfaceIn], Field(max_length=MAX_INTERFACES)]] = Field(
        default_factory=list, description="네트워크 인터페이스(전역 주소만). 수집기 network.interfaces")
    ports: SkipValidation[Annotated[list[PortIn], Field(max_length=MAX_PORTS)]] = Field(
        default_factory=list, description="리슨 중인 포트. 수집기 network.ports")
    hardware: SkipValidation[HardwareIn | None] = Field(default=None, description="장비 정보(VM/물리·제조사·시리얼·FQDN). 수집기 hardware")
    containers: SkipValidation[Annotated[list[ContainerIn], Field(max_length=MAX_CONTAINERS)]] = Field(
        default_factory=list, description="컨테이너(노드의 CRI·Docker). 수집기 containers")
    k8s: SkipValidation[K8sIn | None] = Field(default=None, description="이 호스트가 쿠버네티스 노드일 때의 식별 정보")
    collected: SkipValidation[_CollectorNames] = Field(default_factory=list, description="성공한 수집기 이름")
    errors: SkipValidation[_CollectorReasons] = Field(default_factory=dict, description="실패한 수집기 이름 → 사유")
    warnings: SkipValidation[_CollectorReasons] = Field(
        default_factory=dict, description="성공했지만 일부를 건너뛴 수집기 이름 → 사유(부분 수집)")
    truncated: SkipValidation[_CollectorNames] = Field(
        default_factory=list, description="일부만 담았고 무엇이 빠졌는지가 회차마다 달라 이전 회차와 비교할 수 없는 수집기 이름. 서버는 저장하되 변경 이력을 남기지 않는다")
    disabled: SkipValidation[_CollectorNames] = Field(
        default_factory=list, description="꺼졌거나 이 서버에 해당하지 않는 수집기 이름. 서버는 옛 데이터를 비운다")

    def accept(self) -> Accepted:
        """항목마다 받거나 고치거나 버린 결과. 수만 건을 검사하므로 이벤트 루프가 아닌 작업 스레드에서 부른다."""
        intake = Intake()
        k8s = K8sIn.accept(self.k8s, intake.tallies["containers"]) if self.k8s is not None else None
        snapshot = Snapshot(
            host_id=self.host_id, hostname=self.hostname, collected_at=self.collected_at, agent_version=clean_text(self.agent_version)[:32],
            os=_record(OsInfo, intake.one(OsIn, self.os, "os")),
            kernel=_record(KernelInfo, intake.one(KernelIn, self.kernel, "kernel")),
            packages=_records(PackageRecord, intake.many(PackageIn, self.packages, MAX_PACKAGES, _package_collector)),
            interfaces=_records(NetworkInterface, intake.many(InterfaceIn, self.interfaces, MAX_INTERFACES, lambda _: "network.interfaces")),
            ports=_records(ListeningPort, intake.many(PortIn, self.ports, MAX_PORTS, lambda _: "network.ports")),
            hardware=_record(HardwareInfo, intake.one(HardwareIn, self.hardware, "hardware")),
            containers=_records(ContainerRecord, intake.many(ContainerIn, self.containers, MAX_CONTAINERS, lambda _: "containers")),
            k8s=_record(K8sNodeInfo, k8s) if k8s and any(vars(k8s).values()) else None,
        )
        self._settle(snapshot, intake)
        return Accepted(snapshot, intake.truncated().union(snapshot.truncated))

    def _settle(self, snapshot: Snapshot, intake: Intake) -> None:
        """수집기마다 결과를 하나로 정한다. 보낸 것을 하나도 받지 못한 수집기는 실패다. 성공으로 두면 전부 제거된 것이 된다."""
        errors, names = collector_reasons(self.errors), collector_names(self.collected)
        orphans = intake.tallies[_UNKNOWN_SOFTWARE]
        for name in names:
            tally = intake.tallies[name]
            if name.startswith(SOFTWARE_PREFIX) and not tally.lost:
                tally = orphans
            if tally.lost and name not in intake.stored and name not in errors:
                errors[name] = f"받은 값을 하나도 저장하지 못해 이전 상태를 유지합니다. {tally.notice()}"
        collected = [name for name in names if name not in errors]
        snapshot.truncated = [name for name in collector_names(self.truncated) if name in collected]
        not_compared = intake.truncated().union(snapshot.truncated).intersection(collected)
        warnings = {name: reason for name, reason in collector_reasons(self.warnings).items() if name in collected}
        for name in (*collected, _UNKNOWN_SOFTWARE):
            if notice := " ".join(filter(None, (intake.tallies[name].notice(), _NOT_COMPARED if name in not_compared else ""))):
                reported = warnings.get(name, "")[:MAX_REASON - len(notice) - 2]
                warnings[name] = f"{reported}; {notice}" if reported else notice
        snapshot.collected, snapshot.errors, snapshot.warnings = collected, errors, warnings
        snapshot.disabled = [name for name in collector_names(self.disabled) if name not in errors and name not in collected]


def _record(kind: type, item: Item | None) -> Any:
    return kind.from_dict(vars(item)) if item is not None else None


def _records(kind: type, items: list[Item]) -> list[Any]:
    return [kind.from_dict(vars(item)) for item in items]
