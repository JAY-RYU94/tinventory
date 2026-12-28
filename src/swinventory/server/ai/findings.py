"""근거 집계(facts)에서 리포트에 적을 것을 고른다. 할 일은 AI 가 서술하고, 판정하지 못한 것은 빠뜨리지 않도록 서버가 직접 적는다."""
from __future__ import annotations

from typing import Any, Iterable, Mapping

from swinventory.server.accounts.directory import NOTICE_SECONDS, TokenAlert
from swinventory.server.feeds.kev import KevFeed
from swinventory.server.feeds.nvd import NvdFeed
from swinventory.server.feeds.osv import OsvFeed
from swinventory.server.feeds.sync import FeedSyncJob
from swinventory.server.feeds.windows import WindowsFeed
from swinventory.server.retention import PruneJob

_FEEDS = {feed.source: feed.title for feed in (KevFeed, NvdFeed, OsvFeed, WindowsFeed)}
_JOBS = {job.name: job.title for job in (PruneJob, FeedSyncJob)}
_JOB_PROBLEMS = {"failed": "실패함", "interrupted": "도중에 끊김", "overdue": "예정된 때에 끝나지 않음"}
_TOKEN_ALERTS = {TokenAlert.EXPIRING: f"{NOTICE_SECONDS // 86_400}일 안에 만료됨", TokenAlert.EXPIRED: "만료됐지만 회수하지 않음",
                 TokenAlert.KEY_CHANGED: "서명 키가 바뀌어 쓸 수 없음"}
_NAMED = 5  # 한 문장에 적는 이름의 수

type _Listing = Mapping[str, Any]  # facts.listed() 가 만든 목록


def build_action_facts(facts: Mapping[str, Any]) -> dict[str, Any]:
    """AI 에 보내는 전부. 현황이나 버전 분포는 할 일이 아니라서 넣지 않는다."""
    jobs = [{"name": _JOBS.get(job["name"], job["name"]), "problem": _JOB_PROBLEMS[job["problem"]], "last_success_at": job["last_success_at"],
             "error": job["error"]} for job in facts["jobs"] if job["problem"]]
    tokens = {_TOKEN_ALERTS[alert]: number for alert, number in facts["tokens"].items() if number}
    items = [
        _item("confirmed_cve", "설치 버전 영향이 확인된 취약점", _update_advice(facts["confirmed_cves"]["items"]), facts["confirmed_cves"],
              label="건", kev_count=facts["vulnerability_summary"]["confirmed_kev_cve_count"]),
        _item("cve_impact_review", "설치 버전 영향 판정 재검토 필요", "취약점 화면에서 제품·버전 근거를 확인해 영향이 있는지 판정한다.",
              facts["needs_review_cves"], label="건"),
        _item("kernel_policy_missing", "커널 최소 버전 정책 미설정", "OS 별 최소 허용 커널 버전을 정하고 정책을 활성화한다.",
              count=0 if facts["kernel_policy"]["active"] else facts["host_count"]),
        _item("kernel_below_minimum", "최소 커널 버전 미달", "대상 호스트의 실행 커널을 OS 별 최소 기준 이상으로 업데이트한다.", facts["noncompliant_hosts"]),
        _item("reboot_required", "커널 적용을 위한 재부팅 필요", "업무 영향을 조율한 뒤 대상 호스트를 재부팅하고 실행 커널을 확인한다.",
              facts["reboot_required_hosts"]),
        _item("collection_error", "수집 오류", "오류가 난 수집기와 에이전트 상태를 확인해 정상 수집을 복구한다.", facts["error_hosts"]),
        _item("stale_host", "수집이 끊긴 호스트", "호스트 가동 여부와 에이전트의 서버 연결 상태를 확인한다.", facts["stale_hosts"],
              stale_after_hours=facts["stale_after_hours"],
              note="이 호스트의 다른 항목은 마지막으로 받은 값으로 판정했다. last_seen 이 최근이면 통신은 되고 새 자료만 없는 것이다"),
        _item("refused_agent", "수집을 거절당한 에이전트", "개요 화면에서 거절한 이유를 확인하고 토큰이나 에이전트 설정을 고친다.",
              count=facts["refused_agent_count"], label="에이전트", note="거절한 자료는 이 보고서에 들어 있지 않다"),
        _item("identity_conflict", "여러 서버가 같은 식별자로 보고하는 것으로 의심됨", "이미지를 복제한 서버라면 복제본의 식별자를 새로 만들고 다시 등록한다.",
              facts["identity_conflict_hosts"], note="서로의 값을 덮어쓰므로 이 호스트의 다른 항목은 어느 서버의 것인지 알 수 없다"),
        _item("clock_skew", "시계가 맞지 않는 호스트", "시각 동기화(chrony·NTP, Windows 시간 서비스)를 확인한다.", facts["clock_skew_hosts"],
              note="clock_skew_seconds 는 관리 서버보다 앞선 초이고 음수는 늦은 초다. 수집 시각과 변경 이력은 관리 서버의 시계로 기록한다"),
        _item("ip_conflict", "IP 중복 사용", "네트워크 할당 현황과 대조해 중복 IP 를 사용하는 호스트를 확인하고 할당을 바로잡는다.",
              facts["ip_conflicts"], label="IP 주소"),
        _item("notable_port_exposure", "주의 포트 바인딩 확인 필요",
              "서비스와 바인딩 주소를 확인하고 불필요한 리스너는 제한한다. 방화벽 규칙을 확인해 실제 외부 접근 가능 여부를 검증한다.",
              facts["notable_ports"], count=facts["notable_exposed_host_count"], note="노출 판정은 바인딩 주소 기준이며 방화벽 규칙은 반영하지 않는다"),
        _item("unapproved_software", "승인 없이 쓰는 업무용 소프트웨어", "업무에 필요하면 사용 승인을 신청하고, 필요 없으면 제거한다.",
              facts["unapproved_software"], label="건"),
        _item("expiring_approval", "곧 끝나는 사용 승인", "계속 쓸 소프트웨어는 끝나기 전에 갱신을 신청하고, 쓰지 않을 것은 제거한다.",
              facts["expiring_approvals"], label="건", within_days=facts["software_approvals"]["expiring"]["within_days"]),
        _item("token_attention", "살펴볼 API 토큰", "토큰 화면에서 대상을 확인해 쓰는 것은 다시 발급하고 쓰지 않는 것은 회수한다.",
              count=sum(tokens.values()), label="토큰", count_by_reason=tokens),
        _item("server_job_problem", "인벤토리 서버의 작업 문제", "작업이 남긴 오류를 확인해 원인을 고치고 다시 실행한다.",
              {"count": len(jobs), "items": jobs, "truncated": False}, label="작업"),
    ]
    return {"generated_at": facts["generated_at"], "action_items": [item for item in items if item["count"]]}


def _item(kind: str, title: str, action: str, targets: _Listing | None = None, *, count: int | None = None, label: str = "호스트",
          **details: Any) -> dict[str, Any]:
    """count 는 대상 목록이 없거나, 규모의 단위가 목록의 단위와 다를 때 준다."""
    return {"type": kind, "title": title, "count": targets["count"] if count is None else count, "count_label": label, **details,
            **({"targets": targets} if targets else {}), "recommended_action": action}


def _update_advice(vulnerabilities: Iterable[Mapping[str, Any]]) -> str:
    advice = "CVE 별 공급업체 보안 권고를 확인해 수정 버전으로 업데이트하거나 완화 조치를 적용한다. CISA KEV 에 포함된 항목은 우선 검토한다."
    if any(row["malicious"] for row in vulnerabilities):  # 악성 패키지는 목록의 맨 앞에 온다
        advice += " 악성 패키지(malicious)는 업데이트하지 말고 제거한 뒤 침해 여부를 조사한다."
    return advice


def describe_gaps(facts: Mapping[str, Any]) -> list[str]:
    """판정하지 못했거나 근거가 온전하지 않은 부분을 하나씩 적은 문장."""
    if not facts["host_count"]:
        return ["수집된 호스트가 없습니다. 에이전트를 설치해 수집을 시작하세요."]
    summary, without, unclassified = facts["vulnerability_summary"], facts["hosts_without"], facts["software_approvals"]["unclassified"]
    feeds = {feed["source"]: feed for feed in facts["feeds"]}  # 한 번도 돌리지 않은 자료는 행이 없다
    late = [f"{title}({_received(feeds.get(source))})" for source, title in _FEEDS.items() if source not in feeds or feeds[source]["problem"]]
    gaps = [
        _gap("OS 의 취약점을 평가하지 못한 호스트", summary["unassessed_host_count"], "대", _systems(summary),
             "지원하지 않는 배포판이거나, 취약점 자료를 아직 받지 않았거나 받지 않도록 설정한 배포판입니다."),
        _gap("취약점을 평가하지 않은 소프트웨어", summary["unassessed_software_count"], "건",
             ", ".join(f"{_code(row['source'])} {row['software_count']:,}건" for row in summary["unassessed_sources"]),
             "평가하지 못한 배포판의 패키지, Windows 에 설치한 앱처럼 취약점 자료가 다루지 않는 것, 조회를 끄거나 제외했거나 아직 조회하지 않은 것입니다."),
        _gap("취약점 재판정을 기다리는 호스트", summary["pending_host_count"], "대", "",
             "새로 설치된 버전의 취약점을 아직 판정하지 않았습니다. 취약점 자료를 동기화하고, 그래도 남으면 취약점 화면에서 직접 판정하세요."),
        _gap("제때 받지 못한 취약점 자료", len(late), "건", ", ".join(late),
             "알려진 취약점이 이 보고서에 빠져 있을 수 있습니다. 취약점 화면에서 동기화하고 결과를 확인하세요."),
        _host_gap("소프트웨어 목록을 받지 못한 호스트", without["software"], "취약점과 사용 승인을 판정하지 못했습니다."),
        _gap("업무용인지 분류하지 않은 소프트웨어", unclassified["software"], "건", "",
             f"호스트 {unclassified['hosts']:,}대에 설치돼 있으며 승인이 필요한지 판정하지 못했습니다. 업무용 앱 화면에서 분류하세요."),
        _host_gap("커널 정보를 받지 못한 호스트", without["kernel"], "커널 하한선과 재부팅 필요 여부를 판정하지 못했습니다."),
        _host_gap("커널 하한선을 판정하지 못한 호스트", facts["kernel_unjudged_hosts"], "맞는 규칙이 없거나 커널의 빌드 번호를 받지 못했습니다."),
        _host_gap("재부팅이 필요한지 판정하지 못한 호스트", facts["reboot_unknown_hosts"],
                  "실행 중인 커널의 패키지를 찾지 못했거나 Windows 의 재부팅 표시를 읽지 못했습니다."),
        _host_gap("IP 주소를 받지 못한 호스트", without["addresses"], "IP 중복을 판정하지 못했습니다."),
        _host_gap("열린 포트를 받지 못한 호스트", without["ports"], "주의 포트를 판정하지 못했습니다."),
        _host_gap("일부만 수집한 호스트", facts["partial_hosts"], "건너뛴 것은 판정에 들어 있지 않습니다. 호스트 화면에서 이유를 확인하세요."),
        _host_gap("오래된 값이 섞인 호스트", facts["outdated_hosts"],
                  f"{facts['stale_after_hours']:g}시간 넘게 성공하지 못한 수집기가 있어 그 전에 모은 값으로 판정했습니다."),
    ]
    return [gap for gap in gaps if gap]


def _gap(title: str, count: int, unit: str, names: str, meaning: str) -> str:
    return f"**{title} {count:,}{unit}**{f': {names}' if names else ''}. {meaning}" if count else ""


def _host_gap(title: str, hosts: _Listing, meaning: str) -> str:
    names = [_code(host["hostname"]) for host in hosts["items"][:_NAMED]]
    return _gap(title, hosts["count"], "대", ", ".join(names) + _others(hosts["count"] - len(names)), meaning)


def _systems(summary: Mapping[str, Any]) -> str:
    shown = summary["unassessed_systems"][:_NAMED]
    names = (f"{_code(row['os_name'] if row['os_version'] in row['os_name'] else f'{row['os_name']} {row['os_version']}')} {row['host_count']:,}대" for row in shown)
    return ", ".join(names) + _others(summary["unassessed_host_count"] - sum(row["host_count"] for row in shown))


def _others(count: int) -> str:
    return f" 외 {count:,}대" if count else ""


def _received(feed: Mapping[str, Any] | None) -> str:
    return f"마지막 {feed['last_success_at'][:16].replace('T', ' ')} UTC" if feed and feed["last_success_at"] else "받은 적 없음"


def _code(name: str) -> str:
    """에이전트가 보낸 이름을 마크다운의 서식으로 읽히지 않게 적는다."""
    return f"`{name.replace('`', "'") or '알 수 없음'}`"
