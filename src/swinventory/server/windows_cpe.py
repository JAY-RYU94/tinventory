"""NVD CPE 적용 조건과 Windows 빌드·설치 프로그램의 자동 매핑."""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Mapping

from swinventory.server.feed_common import _record_failed, _safe_feed_error, _text
from swinventory.server.repo.base import ADMIN_TOKEN_ACTOR_ID
from swinventory.server.timeutil import normalize_ts

_NUMERIC_VERSION = re.compile(r"^\d+(?:\.\d+)*$")


def _version_parts(value: str) -> tuple[int, ...] | None:
    if not _NUMERIC_VERSION.fullmatch(value):
        return None
    return tuple(int(part) for part in value.split("."))


def _compare_versions(left: str, right: str) -> int | None:
    a, b = _version_parts(left), _version_parts(right)
    if a is None or b is None:
        return None
    length = max(len(a), len(b))
    a += (0,) * (length - len(a))
    b += (0,) * (length - len(b))
    return (a > b) - (a < b)


def _windows_cpe_aliases(row: Mapping[str, Any]) -> set[str]:
    name = str(row.get("os_name") or row.get("name") or "").casefold()
    release = re.sub(r"[^a-z0-9]+", "", str(row.get("os_version") or "").casefold())
    aliases: set[str] = set()
    server = re.search(r"windows\s+server\s+(2012\s*r2|\d{4})", name)
    if server:
        year = server.group(1).replace(" ", "_")
        aliases.add(f"windows_server_{year}")
        if release:
            aliases.add(f"windows_server_{year}_{release}")
    else:
        client = re.search(r"windows\s+(10|11|8\.1|8|7)\b", name)
        if client:
            version = client.group(1).replace(".", "_")
            base = f"windows_{version}"
            aliases.add(base)
            if release:
                aliases.add(f"{base}_{release}")
    return aliases


def _title(value: str) -> str:
    # CPE의 단어 구분자만 정규화한다. 부분 문자열·유사도만으로 다른 제품과 연결하지 않는다.
    return re.sub(r"[_\s-]+", " ", value.casefold()).strip()


def _application_title(row: Mapping[str, Any]) -> str:
    name = str(row["name"]).strip()
    name = re.sub(r"\s+\((?:x86|x64|32-bit|64-bit)\)$", "", name, flags=re.I)
    return _title(name.removesuffix(" " + str(row["version"])))


def _parts(match: Mapping[str, Any]) -> list[str]:
    value = match.get("criteria")
    parts = value.split(":") if isinstance(value, str) else []
    if len(parts) != 13 or parts[:2] != ["cpe", "2.3"]:
        return []
    return [p.casefold() for p in parts]


def _keys(parts: list[str]) -> list[tuple[str, str]]:
    if not parts or parts[4] in ("", "*", "-"):
        return []
    if parts[2:4] == ["o", "microsoft"] and parts[4].startswith("windows_"):
        return [("windows_os", parts[4])]
    if parts[2] != "a" or parts[3] in ("", "*", "-"):
        return []
    product, vendor = _title(parts[4]), _title(parts[3])
    full = product if product.startswith(vendor + " ") else f"{vendor} {product}"
    return [("win_registry", full), ("win_registry", product)]


def _terms(node: dict):
    for match in node.get("cpeMatch") or []:
        if isinstance(match, dict) and match.get("vulnerable") is True:
            yield match
    for child in node.get("nodes") or []:
        if isinstance(child, dict):
            yield from _terms(child)


_BOUNDS = (("versionStartIncluding", True, True), ("versionStartExcluding", False, True),
           ("versionEndIncluding", True, False), ("versionEndExcluding", False, False))
_ARCH = {"x64": "x64", "amd64": "x64", "x86_64": "x64", "x86": "x86", "i386": "x86",
         "arm64": "arm64", "aarch64": "arm64"}


def _version_applies(match: dict, parts: list[str], installed: str, *, os_build: bool) -> bool | None:
    unknown = not installed
    for key, inclusive, lower in _BOUNDS:
        if key not in match:
            continue
        order = _compare_versions(installed, str(match[key]))
        if order is None:
            unknown = True
        elif (lower and order < 0) or (not lower and order > 0) or (order == 0 and not inclusive):
            return False
    expected = parts[5]
    if expected not in {"*", "-"} and installed:
        if os_build:
            prefix, actual = _version_parts(expected), _version_parts(installed)
            if not prefix or not actual:
                unknown = True
            elif actual[:len(prefix)] != prefix:
                return False
        elif "*" in expected or "?" in expected:
            unknown = True
        elif expected != installed.casefold():
            return False
    if os_build and not _version_parts(installed):
        unknown = True
    if any(parts[i] not in ("*", "-") for i in (6, 7, 8, 9, 12)):
        unknown = True
    return None if unknown else True


def _application_applies(match: dict, parts: list[str], row: dict, full_name: bool) -> bool | None:
    if parts[10] in {"linux", "android", "macos", "mac_os_x", "ios", "unix"}:
        return False
    unresolved = not full_name or parts[10] not in {"windows", "*", "-"}
    if parts[11] not in {"*", "-"}:
        wanted, actual = _ARCH.get(parts[11]), _ARCH.get(row["arch"].casefold())
        if not wanted or not actual:
            unresolved = True
        elif wanted != actual:
            return False
    applies = _version_applies(match, parts, row["version"], os_build=False)
    return None if unresolved and applies is True else applies


# 첫 값은 조건식의 성립 여부, 둘째는 그 안에서 현재 설치가 취약 대상으로 성립하는지다.
# None은 근거가 부족한 상태이며, 다른 OR 분기 하나가 참이어도 대상의 불확실성을 지우지 않는다.
_Result = tuple[bool | None, bool | None]


def _term_result(match: dict, row: dict, keys: set[tuple[str, str]], evidence: set[str]) -> _Result:
    parts = _parts(match)
    names = _keys(parts)
    if not names:
        return None, False
    target = bool(keys.intersection(names))
    if names[0][0] == "windows_os":
        if parts[4] not in _windows_cpe_aliases(row):
            return False, False
        # 설치 버전과 OS 빌드를 별도로 검사한다.
        build = row["version"] if target else row.get("os_build", "")
        if not build and parts[5] in {"*", "-"} and not any(key in match for key, _, _ in _BOUNDS):
            applies = True
        else:
            applies = _version_applies(match, parts, build, os_build=True)
        if applies is True and (parts[11] not in {"*", "-"} or parts[10] not in {"*", "-", "windows"}):
            applies = None
    elif target:
        applies = _application_applies(match, parts, row, names[0] in keys)
    else:
        return None, False
    if not target or match.get("vulnerable") is not True or applies is False:
        return applies, False
    bounds = " ".join(f"{key}={match[key]}" for key, _, _ in _BOUNDS if key in match)
    evidence.add(f"{match['criteria']} {bounds}".strip())
    return applies, applies


def _node_result(node: dict, row: dict, keys: set[tuple[str, str]], evidence: set[str]) -> _Result:
    results = [_term_result(match, row, keys, evidence)
               for match in node.get("cpeMatch") or [] if isinstance(match, dict)]
    results.extend(_node_result(child, row, keys, evidence)
                   for child in node.get("nodes") or [] if isinstance(child, dict))
    if not results:
        return None, False
    states, targets = zip(*results)
    found = True if True in targets else None if None in targets else False
    if str(node.get("operator") or "OR").upper() == "AND":
        state = False if False in states else None if None in states else True
        if state is False:
            found = False
        elif state is None and found:
            found = None
    else:
        state = True if True in states else None if None in states else False
    if node.get("negate") is True:
        return (None if state is None else not state), False
    return state, found


def _windows_matches(installations, cves) -> list[dict]:
    # 모든 CVE와 모든 설치의 곱을 순회하지 않고 제품명이 일치하는 후보만 평가한다.
    index = defaultdict(set)
    keys = []
    for i, row in enumerate(installations):
        names = _windows_cpe_aliases(row) if row["source"] == "windows_os" else {_application_title(row)}
        keys.append({(row["source"], name) for name in names if name})
        for key in keys[-1]:
            index[key].add(i)
    grouped = {}
    if not index:
        return []
    for cve in cves:
        root = {"nodes": cve["configurations"]}
        candidates = {i for match in _terms(root) for key in _keys(_parts(match)) for i in index.get(key, ())}
        for i in sorted(candidates):
            row = installations[i]
            evidence = set()
            _, applies = _node_result(root, row, keys[i], evidence)
            if applies is False:
                continue
            key = (cve["cve_id"], row["source"], row["name"], row["arch"])
            match = grouped.setdefault(key, {"cve_id": cve["cve_id"], "source": row["source"],
                "name": row["name"], "arch": row["arch"], "confirmed_versions": [], "review_versions": [],
                "contexts": [], "criteria": set()})
            match["criteria"].update(evidence)
            match["contexts"].append({**row, "status": "affected_confirmed" if applies else "needs_review",
                                      "advisories": _text(" · ".join(sorted(evidence)), 2000)})
            match["confirmed_versions" if applies else "review_versions"].append(row["version"])
    matches = []
    for match in grouped.values():
        criteria = " · ".join(sorted(match.pop("criteria")))
        match["evidence"] = ("NVD CPE와 Windows 제품·빌드 대조" if match["source"] == "windows_os"
                             else "NVD CPE와 Windows 설치 프로그램 이름·버전·아키텍처 대조")
        match["conditions"] = _text(criteria, 1000)
        matches.append(match)
    return matches


class WindowsCpeMapping:
    def sync_windows_matches(self, actor_id: str = ADMIN_TOKEN_ACTOR_ID) -> dict[str, Any]:
        """Windows 빌드와 설치 프로그램을 동일한 NVD 갱신 단위로 교체한다."""
        attempted = normalize_ts(self.clock())
        try:
            matches = _windows_matches(self.repo.windows_vulnerability_inputs(), self.repo.windows_vulnerability_cves())
            with self.repo.auth_lock():
                count = self.repo.replace_automated_vulnerability_matches(matches, actor_id, attempted,
                                                                          match_source="nvd_cpe")
                data_version = "nvd-windows-cpe-v2"
                self.repo.record_vulnerability_feed("nvd_cpe", "ok", attempted, attempted, "", data_version, count)
            return {"source": "nvd_cpe", "state": "ok", "records": count, "data_version": data_version}
        except Exception as exc:  # noqa: BLE001 — 실패하면 마지막 정상 자동 판정을 보존한다
            error = _safe_feed_error(exc)
            _record_failed(self.repo, "nvd_cpe", attempted, error)
            return {"source": "nvd_cpe", "state": "failed", "error": error}
