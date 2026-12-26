"""설치별 CVE 판정. 개요·목록·상세·호스트·승인 모두 같은 행을 집계한다."""
from __future__ import annotations

from sqlalchemy import and_, case, distinct, func, literal, select, union_all

from swinventory.server.repo import schema as S
from swinventory.server.visibility import host_scope
from swinventory.server.repo.sql_query import visible_host

PRODUCT = ("source", "name", "arch")
VERSION = (*PRODUCT, "version")
ENVIRONMENT = ("os_family", "os_name", "os_version", "os_build", "source_name", "source_version")
ACTIONABLE = ("confirmed", "needs_review")
STATES = ("confirmed", "needs_review", "not_assessed", "no_observed_match", "not_affected")


def same(left, right, fields):
    return and_(*(left.c[key] == right.c[key] for key in fields))


def installations(*, windows=True):
    p, h, k = S.installed_packages, S.hosts, S.host_kernel_state
    host = (h.c.host_id, h.c.hostname, h.c.last_seen, h.c.last_snapshot_at,
            h.c.os_family, h.c.os_name, h.c.os_version)
    # Windows 앱의 OS 선행 조건은 해당 빌드에서만 유효하다. 빌드가 바뀌면 이전 판정을 제외한다.
    app_build = case((p.c.source == "win_registry", func.coalesce(k.c.running, "")), else_="").label("os_build")
    installed = p.join(h, h.c.host_id == p.c.host_id).outerjoin(k, and_(
        k.c.host_id == h.c.host_id, p.c.source == "win_registry", k.c.updated_at == h.c.last_seen))
    packages = select(*host, p.c.source, p.c.name, p.c.arch, p.c.version,
                      p.c.source_name, p.c.source_version, app_build).select_from(installed).where(visible_host(h.c.host_id))
    if not windows:
        return packages.subquery()
    builds = (select(*host, literal("windows_os"), h.c.os_name, literal(""), k.c.running, literal(""), literal(""), literal(""))
              .select_from(h.join(k, k.c.host_id == h.c.host_id))
              .where(visible_host(h.c.host_id), func.lower(h.c.os_family) == "windows", h.c.os_name != "", k.c.running != ""))
    return union_all(packages, builds).subquery()


def installation_impacts(*, windows=True):
    p = installations(windows=windows)
    m, v, a = S.vulnerability_product_matches, S.vulnerability_match_versions, S.vulnerability_contexts
    joined = (p.join(m, same(p, m, PRODUCT))
              .outerjoin(v, and_(v.c.cve_id == m.c.cve_id, same(p, v, VERSION)))
              .outerjoin(a, and_(a.c.cve_id == m.c.cve_id, same(p, a, VERSION), same(p, a, ENVIRONMENT))))
    manual = and_(m.c.match_source == "manual", v.c.status.is_not(None))
    # 수동 판정은 지정한 버전에서 우선한다. 다른 버전은 해당 환경의 자동 판정을 따른다.
    effective = case((manual, v.c.status), else_=a.c.status)
    state = case((effective == "affected_confirmed", "confirmed"),
                 (effective.is_not(None), effective),
                 (v.c.status.is_not(None), "not_assessed"),
                 (and_(m.c.match_source == "manual", m.c.status != "affected_confirmed"), "not_assessed"),
                 else_="no_observed_match")
    result = select(p, m.c.cve_id, state.label("impact_status"),
                  case((manual, m.c.match_source), else_=a.c.match_source).label("match_source"),
                  case((manual, m.c.updated_at), else_=a.c.updated_at).label("assessed_at"),
                  case((manual, ""), else_=a.c.advisories).label("advisories")).select_from(joined)
    if host_scope.get() is not None:
        result = result.where(state.in_(ACTIONABLE))
    return result.subquery()


def representative(status):
    """여러 설치 또는 CVE 중 가장 먼저 확인해야 할 상태. 미평가는 영향 없음으로 합치지 않는다."""
    rank = func.min(case({s: i for i, s in enumerate(STATES)}, value=status))
    return case(dict(enumerate(STATES)), value=rank, else_="not_assessed")


def request_impacts():
    r, targets = S.software_requests, S.software_request_hosts
    i = installation_impacts(windows=False)
    joined = r.join(targets, targets.c.request_id == r.c.id).join(
        i, and_(i.c.host_id == targets.c.host_id, same(i, r, PRODUCT)))
    return (select(r.c.id.label("request_id"), representative(i.c.impact_status).label("status"),
                   func.count(distinct(i.c.cve_id)).label("cve_count"))
            .select_from(joined).group_by(r.c.id).cte())
