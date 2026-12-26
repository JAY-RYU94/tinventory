from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal, Mapping

SOFTWARE_PREFIX = "software."
_PROJECT_COLLECTOR = "software.project_dependencies"
_PROJECT_SOURCES = ("npm", "pypi", "cargo", "composer", "nuget", "rubygems", "maven")


def software_collector(source: str) -> str:
    """이 source 의 설치 항목을 모으는 수집기. 프로젝트 의존성은 수집기 하나가 여러 source 를 모은다."""
    return _PROJECT_COLLECTOR if source in _PROJECT_SOURCES else SOFTWARE_PREFIX + source


def software_sources(collector: str) -> tuple[str, ...]:
    """수집기가 모으는 설치 항목의 source. 소프트웨어 수집기가 아니면 없다."""
    if collector == _PROJECT_COLLECTOR:
        return _PROJECT_SOURCES
    return (collector.removeprefix(SOFTWARE_PREFIX),) if collector.startswith(SOFTWARE_PREFIX) else ()


def host_status(host: Mapping[str, Any], stale_before: str) -> Literal["ok", "error", "stale"]:
    """stale(수집이 끊김) > error(마지막 수집에 실패한 수집기가 있음) > ok.

    보이는 자료를 모은 때로 판정한다. 통신은 되는데 새 자료가 없는 서버도 끊긴 것이다."""
    if host["last_snapshot_at"] < stale_before:
        return "stale"
    return "error" if host["last_errors"] else "ok"


class EventType(str, Enum):
    PACKAGE_INSTALLED = "package_installed"
    PACKAGE_REMOVED = "package_removed"
    PACKAGE_VERSION_CHANGED = "package_version_changed"
    KERNEL_CHANGED = "kernel_changed"
    OS_CHANGED = "os_changed"
    IP_ADDED = "ip_added"
    IP_REMOVED = "ip_removed"
    MAC_CHANGED = "mac_changed"
    PORT_OPENED = "port_opened"
    PORT_CLOSED = "port_closed"
    CONTAINER_IMAGE_ADDED = "container_image_added"
    CONTAINER_IMAGE_REMOVED = "container_image_removed"
    CONTAINER_IMAGE_CHANGED = "container_image_changed"
    COLLECTOR_DISABLED = "collector_disabled"
    HOSTNAME_CHANGED = "hostname_changed"
    IDENTITY_CONFLICT = "identity_conflict"
    EVENTS_OMITTED = "events_omitted"


@dataclass(frozen=True)
class ChangeEvent:
    """변경 1건. subject_type/subject_key 로 일반화해 CVE·컨테이너 같은 새 대상도 같은 테이블에 담는다."""

    event_type: EventType
    subject_type: str  # package | kernel | os | ...
    subject_key: str
    old_value: str | None = None
    new_value: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    @property
    def open_to_any_user(self) -> bool:
        """그 서버의 일반 사용자도 일으킬 수 있는가. 잠금 파일은 누구나 제 폴더에 두고 포트는 누구나 연다."""
        return self.subject_type == "port" or self.detail.get("source") in _PROJECT_SOURCES


@dataclass
class HostRecord:
    host_id: str
    hostname: str
    agent_version: str
    first_seen: str
    last_seen: str
    last_snapshot_at: str  # 현재 상태를 모은 시각(이 서버의 시계)
    os_family: str = ""
    os_name: str = ""
    os_version: str = ""
    last_errors: dict[str, str] = field(default_factory=dict)
    last_warnings: dict[str, str] = field(default_factory=dict)
    clock_skew_seconds: int | None = None
    identity_conflict: dict[str, Any] | None = None  # hostnames, first_detected_at, last_detected_at


@dataclass(frozen=True)
class KernelState:
    running: str
    latest_installed: str
    reboot_required: bool | None  # None: 판정 불가
