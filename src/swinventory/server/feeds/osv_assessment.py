"""OSV 판정 규칙. 설치 목록을 질의로 바꾸고, 걸린 공지를 제품 버전의 판정으로 바꾼다. 통신과 저장소를 모른다."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator, Mapping
from itertools import groupby
from typing import Any

from swinventory.server.feeds.base import CVE_ID

type Query = tuple[str, str, str]                # (생태계, 공지에 적힌 패키지 이름, 버전)
type ProductVersion = tuple[str, str, str, str]  # (source, name, arch, version)
type Plan = dict[ProductVersion, set[Query | None]]

_LIBRARY_ECOSYSTEMS = {
    "npm": "npm", "pypi": "PyPI", "cargo": "crates.io", "maven": "Maven",
    "composer": "Packagist", "nuget": "NuGet", "rubygems": "RubyGems",
}
_SHOWN_ADVISORIES = 8


def ecosystem(row: Mapping[str, Any]) -> str | None:
    """조회할 수 없으면 None. RHEL 공지는 저장소 스트림까지 알아야 맞출 수 있는데 그 정보는 수집하지 않는다."""
    source, name, version = row["source"], row["os_name"].casefold(), row["os_version"].strip()
    if source in _LIBRARY_ECOSYSTEMS:
        return _LIBRARY_ECOSYSTEMS[source]
    major = version.partition(".")[0]
    if not major:
        return None
    if source == "dpkg" and "ubuntu" in name:
        return f"Ubuntu:{version}:LTS" if " lts" in name else f"Ubuntu:{version}"
    if source == "dpkg" and "debian" in name:
        return f"Debian:{major}"
    if source == "rpm" and "rocky" in name:
        return f"Rocky Linux:{major}"
    if source == "rpm" and "alma" in name:
        return f"AlmaLinux:{major}"
    return None


def lacks_source(row: Mapping[str, Any]) -> bool:
    """우분투 공지는 소스 패키지 이름으로만 적혀 있다. 그 이름을 보내지 않은 설치는 OSV 에 따로 물어야 한다."""
    return not row["source_name"] and (ecosystem(row) or "").startswith("Ubuntu:")


def plan(rows: Iterable[Mapping[str, Any]], ubuntu_sources: Mapping[tuple[str, str], Collection[str]]) -> Plan:
    """제품 버전마다 판정에 쓸 질의. None 은 그 버전이 설치된 곳 가운데 조회할 수 없는 곳이 있다는 표시다."""
    questions: Plan = defaultdict(set)
    for row in rows:
        asked, found = questions[row["source"], row["name"], row["arch"], row["version"]], ecosystem(row)
        if found is None or not row["version"]:  # 버전 없이 물으면 OSV 는 그 패키지의 공지를 모두 돌려준다
            asked.add(None)
        elif row["source"] in _LIBRARY_ECOSYSTEMS:
            asked.add((found, row["name"], row["version"]))
        else:
            names = [row["source_name"]] if row["source_name"] else ubuntu_sources.get((found, row["name"]), [row["name"]])
            asked.update({(found, name, row["source_version"] or row["version"]) for name in names} or {None})
    return questions


def cve_numbers(advisory: Mapping[str, Any]) -> frozenset[str]:
    """공지가 가리키는 CVE. GitHub 공지는 aliases 에, 배포판 공지는 upstream 에 적는다. 철회된 공지는 아무것도 가리키지 않는다."""
    if advisory["withdrawn"]:
        return frozenset()
    return frozenset(number for number in (advisory["id"], *advisory["aliases"], *advisory["upstream"]) if CVE_ID.fullmatch(number))


def assess(questions: Plan, listed: Mapping[Query, Collection[str]], cves: Mapping[str, Collection[str]]) -> Iterator[dict[str, Any]]:
    """CVE 와 제품마다 판정 하나. 그 버전이 설치된 모든 배포판이 영향을 받을 때만 확정하고, 일부만이면 확인 필요로 둔다.

    커널 하나에 공지가 1만 건 넘게 걸린다. 제품 하나씩 만들어 넘겨 메모리가 공지 수보다 빨리 늘지 않게 한다.
    """
    for product, versions in groupby(sorted(questions), key=lambda key: key[:3]):
        confirmed, review = defaultdict(list), defaultdict(list)
        reasons: dict[str, set[tuple[str, str]]] = defaultdict(set)  # CVE → (공지, 생태계)
        for key in versions:
            affected = []
            for query in questions[key]:
                numbers = set()
                for advisory_id in listed.get(query, ()):
                    for cve_id in cves.get(advisory_id, ()):
                        numbers.add(cve_id)
                        reasons[cve_id].add((advisory_id, query[0]))
                affected.append(numbers)
            certain = set.intersection(*affected)
            for cve_id in set.union(*affected):
                (confirmed if cve_id in certain else review)[cve_id].append(key[3])
        for cve_id in sorted(reasons):
            yield {"cve_id": cve_id, **dict(zip(("source", "name", "arch"), product)),
                   "confirmed_versions": confirmed[cve_id], "review_versions": review[cve_id], **_grounds(product[0], reasons[cve_id])}


def _grounds(source: str, reasons: set[tuple[str, str]]) -> dict[str, str]:
    advisories, ecosystems = (sorted(set(names)) for names in zip(*reasons))
    subject, scope = (("라이브러리 패키지", "생태계") if source in _LIBRARY_ECOSYSTEMS else ("배포판 보안 공지의 설치 패키지", "영향 배포판"))
    rest = f" 외 {len(advisories) - _SHOWN_ADVISORIES}건" if len(advisories) > _SHOWN_ADVISORIES else ""
    return {"evidence": f"OSV {subject}·정확한 버전 조회: {', '.join(advisories[:_SHOWN_ADVISORIES])}{rest}",
            "conditions": f"자동 매핑 출처 OSV; {scope}: {', '.join(ecosystems)}"[:1000]}
