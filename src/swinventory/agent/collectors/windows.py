from __future__ import annotations

import hashlib
import json
import ntpath
import os
import re
from typing import Any

from swinventory.agent.collectors.base import Partial
from swinventory.agent.collectors.hardware import HardwareCollector
from swinventory.agent.collectors.kernel import KernelCollector
from swinventory.agent.collectors.network import InterfaceCollector, PortCollector
from swinventory.agent.collectors.os_info import OsCollector
from swinventory.agent.collectors.software import SoftwareCollector
from swinventory.agent.runtime.command import CommandError, CommandRunner, run_checked
from swinventory.agent.runtime.registry import HKLM, RegistryReader
from swinventory.common.hardware import classify_virtualization, clean_serial, clean_text, domain_of
from swinventory.common.models import HardwareInfo, KernelInfo, ListeningPort, NetworkInterface, OsInfo, PackageRecord

UNINSTALL_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
CURRENT_VERSION_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
REBOOT_PENDING_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"
REBOOT_REQUIRED_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"

# 이름만으로 실행하면 현재 폴더에 놓인 powershell.exe 가 먼저 실행될 수 있다
POWERSHELL = ntpath.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")


def _ps(script: str) -> tuple[str, ...]:
    return (POWERSHELL, "-NoProfile", "-NonInteractive", "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script + " | ConvertTo-Json -Compress")


# Win32_Product(WMI)는 느리고 MSI 복구를 유발하므로 쓰지 않는다.
HOTFIX_CMD = _ps("$ErrorActionPreference='Stop'; Get-HotFix | Select-Object HotFixID")
# 둘은 번호로 잇는다. 같은 어댑터를 서로 다른 이름으로 부르는 서버가 있다(Docker 가 만든 'Ethernet 4' 와 'vEthernet (nat)')
ADAPTERS_CMD = _ps("Get-NetAdapter | Select-Object InterfaceIndex,Name,MacAddress,Status")
ADDRS_CMD = _ps("Get-NetIPAddress | Select-Object InterfaceIndex,IPAddress,PrefixLength")
TCP_LISTEN_CMD = _ps("Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort")
UDP_ENDPOINT_CMD = _ps("Get-NetUDPEndpoint | Select-Object LocalAddress,LocalPort")
# Win32_BIOS.SerialNumber 는 관리자 권한 없이 조회된다(실제 Windows 에서 LOCAL SERVICE 로 검증하지 못함 — README 한계 참고).
# HypervisorPresent 는 Hyper-V 역할이 있는 물리 서버에서도 참이라 쓰지 않는다 — 제조사·모델 문자열로만 판정한다.
WIN_SYSTEM_CMD = _ps("Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer,Model,Domain,PartOfDomain,DNSHostName")
WIN_BIOS_CMD = _ps("Get-CimInstance Win32_BIOS | Select-Object SerialNumber")
_FIRST_WINDOWS_11_BUILD = 22000
_MAX_NAME, _MAX_VERSION, _MAX_INTERFACE_NAME = 512, 256, 64  # 서버가 받는 길이
WIN_EPHEMERAL_START = 49152  # Windows 기본 동적 포트 범위(49152-65535)


def _ps_json_list(text: str) -> list[dict]:
    """PowerShell 은 1건이면 객체, 여러 건이면 배열, 0건이면 빈 출력을 낸다."""
    text = text.strip()
    if not text:
        return []
    data = json.loads(text)
    return [data] if isinstance(data, dict) else data


def _remedy(key: str) -> str:
    return rf"에이전트 계정이 HKLM\{key} 키를 읽을 수 있는지 확인하세요."


def _text(values: dict[str, Any], key: str) -> str | None:
    """값이 없으면 빈 문자열, 글자나 정수가 아니면(REG_BINARY·REG_MULTI_SZ) None. 레지스트리의 값 이름은 대소문자를 가리지 않는다."""
    value = next((value for name, value in values.items() if name.lower() == key.lower()), None)
    if value is None:
        return ""
    return str(value).strip() if isinstance(value, (str, int)) else None


def _rest(packages: list[PackageRecord], skipped: dict[str, int], remedy: str) -> list[PackageRecord] | Partial[list[PackageRecord]]:
    """하나도 얻지 못한 것을 성공으로 알리면 서버는 모두 제거된 것으로 보므로 실패로 바꾼다."""
    reason = ", ".join(f"{name} {count}개" for name, count in skipped.items() if count)
    if reason and not packages:
        raise LookupError(f"하나도 읽지 못했습니다({reason}). {remedy}")
    return Partial(packages, reason) if reason else packages


_UPDATE_RELEASE_TYPES = {"update", "hotfix", "security update", "update rollup", "service pack", "critical update"}
_KB_KEY = re.compile(r"^KB\d+$", re.IGNORECASE)


class WinRegistrySoftware(SoftwareCollector):
    source = "win_registry"
    _VIEWS = ((64, "x64"), (32, "x86"))

    def __init__(self, registry: RegistryReader):
        self._reg = registry

    def _run(self) -> tuple[list[tuple[str, str, dict[str, Any]]], int]:
        entries, unreadable = [], 0
        for view, arch in self._VIEWS:
            for sub in self._reg.subkeys(HKLM, UNINSTALL_KEY, view):
                try:
                    vals = self._reg.values(HKLM, f"{UNINSTALL_KEY}\\{sub}", view)
                except OSError:
                    unreadable += 1
                    continue
                if vals is not None:
                    entries.append((arch, sub, vals))
        return entries, unreadable

    def _parse(self, raw: Any) -> list[PackageRecord] | Partial[list[PackageRecord]]:
        entries, unreadable = raw
        unusable = 0
        seen: dict[tuple[str, str, str], PackageRecord] = {}
        for arch, sub, vals in entries:
            name, version = _text(vals, "DisplayName"), _text(vals, "DisplayVersion")
            if name == "":
                continue
            if _text(vals, "SystemComponent") == "1" or _text(vals, "ParentKeyName") != "":
                continue
            if (_text(vals, "ReleaseType") or "").lower() in _UPDATE_RELEASE_TYPES or _KB_KEY.match(sub):
                continue
            if name is None or version is None or len(name) > _MAX_NAME or len(version) > _MAX_VERSION:
                unusable += 1
                continue
            seen.setdefault((name, version, arch), PackageRecord(
                self.source, name, version, arch, package_type="application", dependency_scope="unknown"))
        return _rest(list(seen.values()), {"읽지 못한 설치 항목": unreadable, "이름이나 버전이 올바르지 않은 설치 항목": unusable}, _remedy(UNINSTALL_KEY))


class WinHotfixSoftware(SoftwareCollector):
    source = "win_hotfix"

    def __init__(self, runner: CommandRunner):
        self._runner = runner

    def _run(self) -> str:
        res = run_checked(self._runner, HOTFIX_CMD, timeout=120.0)
        if res.stderr.strip():
            raise CommandError(f"핫픽스를 조회하지 못했습니다: {res.stderr.strip()}")
        return res.stdout

    def _parse(self, raw: Any) -> list[PackageRecord] | Partial[list[PackageRecord]]:
        ids, unrecognized = {}, 0
        for item in _ps_json_list(raw):
            kb = item.get("HotFixID", "") if isinstance(item, dict) and "HotFixID" in item else 0
            if kb is None or isinstance(kb, str):
                ids[(kb or "").strip()] = None
            else:
                unrecognized += 1
        ids.pop("", None)
        return _rest([PackageRecord(self.source, kb, "", "", package_type="os", dependency_scope="unknown") for kb in ids],
                     {"형식이 다른 핫픽스 항목": unrecognized}, "이 서버에서 Get-HotFix 의 출력을 확인하세요.")


class WinKernel(KernelCollector):
    def __init__(self, registry: RegistryReader):
        self._reg = registry

    def _run(self) -> tuple[dict[str, Any] | None, bool | None]:
        return self._reg.values(HKLM, CURRENT_VERSION_KEY), self._reboot_required()

    def _reboot_required(self) -> bool | None:
        """재부팅을 기다린다는 표시가 하나라도 있으면 참이다. 읽지 못한 표시가 있으면 없다고 할 수 없어 None 이다."""
        required: bool | None = False
        for marker in (REBOOT_PENDING_KEY, REBOOT_REQUIRED_KEY):
            try:
                if self._reg.key_exists(HKLM, marker):
                    return True
            except OSError:
                required = None
        return required

    def _parse(self, raw: Any) -> KernelInfo:
        values, reboot = raw
        running = _full_version(values or {})
        return KernelInfo(running=running, installed=(running,), reboot_required=reboot)


def _full_version(values: dict[str, Any]) -> str:
    """10.0.20348.2461 형식(주.부.빌드.UBR)."""
    # 2012 R2 까지는 CurrentVersion 만 있고, Windows 10 부터 CurrentVersion 은 6.3 에 멈춰 있다.
    release = ("CurrentMajorVersionNumber", "CurrentMinorVersionNumber") if _text(values, "CurrentMajorVersionNumber") != "" else ("CurrentVersion",)
    build = [_text(values, name) for name in (*release, "CurrentBuildNumber")]
    if not all(build):
        raise LookupError(f"Windows 버전을 읽지 못했습니다. {_remedy(CURRENT_VERSION_KEY)}")
    # UBR 이 없을 때 0 으로 채우면 패치를 하나도 하지 않은 서버로 보인다.
    return ".".join(part for part in (*build, _text(values, "UBR")) if part)


class WinOs(OsCollector):
    def __init__(self, registry: RegistryReader):
        self._reg = registry

    def _run(self) -> dict[str, Any] | None:
        return self._reg.values(HKLM, CURRENT_VERSION_KEY)

    def _parse(self, raw: Any) -> OsInfo:
        if not raw:
            raise LookupError(f"Windows 의 이름을 읽지 못했습니다. {_remedy(CURRENT_VERSION_KEY)}")
        name, build = _text(raw, "ProductName") or "Windows", _text(raw, "CurrentBuildNumber") or ""
        if build.isdecimal() and int(build) >= _FIRST_WINDOWS_11_BUILD:
            name = re.sub(r"^Windows 10\b", "Windows 11", name)  # 레지스트리에는 Windows 11 도 10 으로 적혀 있다
        return OsInfo(family="windows", name=name, version=_text(raw, "DisplayVersion") or _text(raw, "ReleaseId") or build)


def _short_interface_name(name: str) -> str:
    """서버가 받는 길이를 넘으면 그 인터페이스가 주소째 버려진다. 앞부분이 같은 이름끼리 합쳐지지 않게 해시를 붙인다."""
    if len(name) <= _MAX_INTERFACE_NAME:
        return name
    return f"{name[:_MAX_INTERFACE_NAME - 9]}~{hashlib.sha256(name.encode()).hexdigest()[:8].upper()}"


class WinInterfaces(InterfaceCollector):
    def __init__(self, runner: CommandRunner):
        self._runner = runner

    def _run(self) -> tuple[str, str]:
        return (run_checked(self._runner, ADAPTERS_CMD, timeout=120.0).stdout,
                run_checked(self._runner, ADDRS_CMD, timeout=120.0).stdout)

    def _parse(self, raw: Any) -> list[NetworkInterface]:
        import ipaddress  # noqa: PLC0415

        adapters, addrs = _ps_json_list(raw[0]), _ps_json_list(raw[1])
        by_index: dict[int, list[str]] = {}
        for a in addrs:
            ip = ipaddress.ip_address(str(a["IPAddress"]).split("%", 1)[0])
            if ip.is_loopback or ip.is_link_local:
                continue
            by_index.setdefault(a["InterfaceIndex"], []).append(f"{ip}/{int(a['PrefixLength'])}")
        out = []
        for ad in adapters:
            mac = str(ad.get("MacAddress") or "").lower().replace("-", ":")
            out.append(NetworkInterface(_short_interface_name(ad["Name"]), mac, "up" if str(ad.get("Status", "")).lower() == "up" else "down",
                                        tuple(sorted(by_index.get(ad["InterfaceIndex"], [])))))
        return sorted(out, key=lambda i: i.name)


class WinPorts(PortCollector):
    def __init__(self, runner: CommandRunner):
        self._runner = runner

    def _run(self) -> tuple[str, str]:
        return (run_checked(self._runner, TCP_LISTEN_CMD, timeout=120.0).stdout,
                run_checked(self._runner, UDP_ENDPOINT_CMD, timeout=120.0).stdout)

    def _parse(self, raw: Any) -> list[ListeningPort]:
        found = {ListeningPort("tcp", int(r["LocalPort"]), str(r["LocalAddress"]).split("%", 1)[0]) for r in _ps_json_list(raw[0])}
        found |= {ListeningPort("udp", int(r["LocalPort"]), str(r["LocalAddress"]).split("%", 1)[0])
                  for r in _ps_json_list(raw[1]) if int(r["LocalPort"]) < WIN_EPHEMERAL_START}  # 동적 포트는 클라이언트 소켓
        return sorted(found, key=lambda p: (p.proto, p.port, p.bind))


class WinHardware(HardwareCollector):
    def __init__(self, runner: CommandRunner):
        self._runner = runner

    def _run(self) -> tuple[str, str]:
        system = run_checked(self._runner, WIN_SYSTEM_CMD, timeout=60.0).stdout
        try:  # 시리얼만 못 얻어도 나머지 장비 정보는 남긴다
            bios = run_checked(self._runner, WIN_BIOS_CMD, timeout=60.0).stdout
        except Exception:  # noqa: BLE001
            bios = ""
        return system, bios

    def _parse(self, raw: Any) -> HardwareInfo:
        systems, bioses = _ps_json_list(raw[0]), _ps_json_list(raw[1]) if raw[1].strip() else []
        sys_ = systems[0] if systems else {}
        vendor, model = clean_text(sys_.get("Manufacturer")), clean_text(sys_.get("Model"))
        kind, virt = classify_virtualization(vendor=vendor, model=model)
        host = clean_text(sys_.get("DNSHostName"))
        joined = bool(sys_.get("PartOfDomain"))
        domain = clean_text(sys_.get("Domain")).lower() if joined else ""   # 워크그룹명은 도메인이 아니다
        fqdn = f"{host}.{domain}" if host and domain else host
        serial = clean_serial((bioses[0] if bioses else {}).get("SerialNumber"))
        return HardwareInfo(kind, virt, vendor, model, serial, fqdn, domain_of(fqdn) or domain)
