"""제품 하나의 판정을 화면과 편집기가 쓰는 모양으로 만든다."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import Any

from swinventory.server.impact import (CONFIRMED, IMPACTS, LIBRARY_ECOSYSTEMS, NEEDS_REVIEW, NO_MATCH, NOT_AFFECTED, NOT_ASSESSED, PENDING, PROGRAM_SOURCE,
                                       WINDOWS_SOURCE)

_SHOWN_GROUNDS = 8
_ANSWERS = (CONFIRMED, NEEDS_REVIEW, NO_MATCH)  # 피드가 답을 준 판정
_HOST = ("host_id", "hostname", "last_snapshot_at", "source", "name", "arch", "version", "source_name", "source_version", "os_name", "os_version",
         "os_build", "ecosystem", "unassessed_reason", "match_source", "advisories", "assessed_at")
_KERNEL = ("kernel_release", "is_running_kernel")  # 커널 패키지에만 있다


def match_view(cve_id: str, product: tuple[str, str, str], rows: Sequence[Mapping[str, Any]], person: Mapping[str, Any] | None) -> dict[str, Any]:
    """rows 는 그 제품의 설치마다 판정(rank)과 피드만 본 판정(feed_rank), person 은 사람이 남긴 판정이나 문구다."""
    source, name, arch = product
    feed = _feed_view(source, rows)
    manual = person is not None and person["match_source"] == "manual"
    text = person or feed
    judged = person if manual else feed
    return {
        "cve_id": cve_id, "source": source, "name": name, "arch": arch, "status": judged["status"],
        "impact_status": IMPACTS[min((row["rank"] for row in rows), default=NOT_ASSESSED)],
        "evidence": text["evidence"], "conditions": text["conditions"],
        "affected_versions": judged["affected_versions"], "not_affected_versions": person["not_affected_versions"] if manual else [],
        "needs_review_versions": _versions(rows, "rank", NEEDS_REVIEW), "pending_versions": _versions(rows, "rank", PENDING),
        "match_source": "manual" if manual else feed["match_source"], "edited": person is not None,
        "updated_by": person["updated_by"] if person else None, "updated_by_name": person["updated_by_name"] if person else None,
        "updated_at": person["updated_at"] if person else feed["checked_at"], "edit_count": person["revision"] if person else None,
        "revision": _revision(cve_id, product, feed, person), "feed": feed,
        "feed_differs": manual and any(row["feed_rank"] in _ANSWERS and _affected(row["feed_rank"]) != _affected(row["rank"]) for row in rows),
        "observed_installations": [{**{key: row[key] for key in (*_HOST, *_KERNEL) if key in row}, "impact_status": IMPACTS[row["rank"]]} for row in rows],
    }


def _affected(rank: int) -> int:
    """일치가 없는 것과 영향이 없다는 판정은 서로 어긋나지 않는다."""
    return NO_MATCH if rank == NOT_AFFECTED else rank


def _feed_view(source: str, rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    certain = _versions(rows, "feed_rank", CONFIRMED)
    uncertain = [version for version in _versions(rows, "feed_rank", NEEDS_REVIEW) if version not in certain]
    found = {(row["ecosystem"], row["grounds"]) for row in rows if row["grounds"]}
    grounds = sorted({ground for _, listed in found for ground in json.loads(listed)})
    evidence, conditions = _grounds(source, grounds, sorted({ecosystem for ecosystem, _ in found})) if found else ("", "")
    return {"status": "affected_confirmed" if certain else "needs_review" if uncertain else None,
            "affected_versions": certain, "needs_review_versions": uncertain, "evidence": evidence, "conditions": conditions,
            "match_source": "nvd_cpe" if source in (WINDOWS_SOURCE, PROGRAM_SOURCE) else "osv", "checked_at": max((row["checked_at"] or "" for row in rows), default="") or None}


def _grounds(source: str, grounds: Sequence[str], ecosystems: Collection[str]) -> tuple[str, str]:
    if source in (WINDOWS_SOURCE, PROGRAM_SOURCE):
        subject = "Windows 제품·빌드 대조" if source == WINDOWS_SOURCE else "Windows 설치 프로그램 이름·버전·아키텍처 대조"
        return f"NVD CPE와 {subject}", " · ".join(grounds)[:1000]
    subject, scope = (("라이브러리 패키지", "생태계") if source in LIBRARY_ECOSYSTEMS else ("배포판 보안 공지의 설치 패키지", "영향 배포판"))
    rest = f" 외 {len(grounds) - _SHOWN_GROUNDS}건" if len(grounds) > _SHOWN_GROUNDS else ""
    return (f"OSV {subject}·정확한 버전 조회: {', '.join(grounds[:_SHOWN_GROUNDS])}{rest}",
            f"자동 매핑 출처 OSV; {scope}: {', '.join(ecosystems)}")


def _versions(rows: Iterable[Mapping[str, Any]], key: str, rank: int) -> list[str]:
    return sorted({row["version"] for row in rows if row[key] == rank})


def _revision(cve_id: str, product: tuple[str, str, str], feed: Mapping[str, Any], person: Mapping[str, Any] | None) -> str:
    """보고 있던 판정과 지금 판정이 같은지 견주는 값. 제품이 들어 있어 다른 제품의 값으로는 저장되지 않는다."""
    seen = [cve_id, *product, person and [person["revision"], person["updated_at"]], feed["status"], feed["affected_versions"], feed["needs_review_versions"]]
    return hashlib.sha256(json.dumps(seen).encode()).hexdigest()[:20]
