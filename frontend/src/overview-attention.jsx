import { badge, number, problemLabel } from "./labels";
import { isAdmin } from "./session";
import { timeEl } from "./time";
import { SortableGrid } from "./ui-table";
import { titleOf } from "./vulnerability-feeds";

const FEEDS = "#/settings/feeds";
const JOBS = { prune: { label: "보존 기간 정리" }, vulnerability_feeds: { label: "취약점 자료 동기화", href: FEEDS } };
const JOB_REASONS = {
  interrupted: "실행하던 중에 끊겼습니다. 예약한 작업이면 저절로 다시 합니다.",
  overdue: "예약한 때가 지나도록 끝나지 않았습니다. 관리 서버의 로그를 확인하세요.",
};
const NOT_ARRIVING = "오래 받지 못해 알려진 취약점이 판정에 빠져 있을 수 있습니다.";

// 정리 작업은 여는 화면이 없으므로 이유와 할 일을 여기에 다 적는다.
const brokenRow = ({ problem, last_success_at: at }, { label, href }, reason) => ({ label, href, mark: problemLabel(problem), level: "err", count: null,
  detail: <>{reason}<div className="cell-note">{at ? <>마지막 성공 {timeEl(at)}</> : "성공한 적이 없습니다."}</div></> });

function countedRows(level, rows) {
  return rows.filter((row) => row.count > 0).map(({ label, count, unit = "대", detail, href, adminOnly }) => ({
    label, level, count, mark: `${number(count)}${unit}`,
    ...(adminOnly && !isAdmin() ? { detail: `${detail}. 관리자에게 알려 주세요.` } : { detail, href }),
  }));
}

// 급한 것부터 적는다: 지금 잘못된 것과 이 화면의 다른 수까지 믿을 수 없게 하는 것, 위험하거나 곧 끊길 것, 아직 등록하거나 판정하지 못한 것.
function rowsOf({ tokens, software_approvals: approvals, assets, ...o }) {
  const jobs = o.jobs.filter((job) => job.problem);
  // 동기화가 실패하면 자료마다 실패한다. 같은 일을 두 번 알리지 않는다.
  const feeds = jobs.some((job) => job.name === "vulnerability_feeds") ? [] : o.feeds.filter((feed) => feed.problem);
  return [
    ...countedRows("err", [
      { label: "IP 충돌", count: o.ip_conflict_count, unit: "개", detail: "같은 IP를 사용하는 서버", href: "#/network?conflicts=1" },
      { label: "수집 끊김", count: o.stale_count, detail: `${o.stale_after_hours}시간 이상 수집되지 않음`, href: "#/hosts?status=stale" },
      { label: "수집 거절", count: o.refused_agent_count, unit: "건", detail: "토큰이 맞지 않는 등의 이유로 받지 않음", href: "#/overview/refused", adminOnly: true },
      { label: "식별자 중복 의심", count: o.identity_conflict_count, detail: "여러 서버가 서로의 값을 덮어씀", href: "#/hosts?has=identity_conflict" },
    ]),
    ...jobs.map((job) => brokenRow(job, JOBS[job.name] || { label: job.name }, JOB_REASONS[job.problem] || job.error)),
    ...feeds.map((feed) => brokenRow(feed, { label: `취약점 자료 ${titleOf(feed)}`, href: FEEDS }, feed.last_error || NOT_ARRIVING)),
    ...countedRows("err", [
      { label: "키가 바뀌어 무효가 된 토큰", count: tokens.key_changed, unit: "개", detail: "이 토큰을 쓰는 서버와 프로그램이 끊겼음", href: "#/tokens?alert=key_changed", adminOnly: true },
      { label: "악성 패키지", count: o.vulnerability_summary.malicious_count, unit: "건", detail: "공격용으로 올린 패키지가 설치됨. 제거하고 침해 여부를 조사해야 함", href: "#/cves" },
    ]),
    ...countedRows("warn", [
      { label: "수집 오류", count: o.error_count, detail: "일부 수집 항목 실패", href: "#/hosts?status=error" },
      { label: "주의 포트", count: o.notable_exposed_host_count, detail: "민감 서비스의 외부 바인딩 확인 필요", href: "#/network/ports?notable=1" },
      { label: "커널 하한선 미달", count: o.noncompliant_count, detail: "최소 커널 버전보다 낮음", href: "#/kernels?compliant=false" },
      { label: "재부팅 필요", count: o.reboot_required_count, detail: "설치한 커널이 아직 적용되지 않음", href: "#/kernels?reboot=1" },
      { label: "시계 어긋남", count: o.clock_skew_count, detail: "관리 서버와 시각이 다름. 시각 동기화 확인 필요", href: "#/hosts?has=clock_skew_seconds" },
      { label: "곧 만료되는 토큰", count: tokens.expiring, unit: "개", detail: "만료되면 쓰는 서버나 프로그램이 끊김", href: "#/tokens?alert=expiring", adminOnly: true },
      { label: "만료된 토큰", count: tokens.expired, unit: "개", detail: "만료됐지만 회수하지 않음", href: "#/tokens?alert=expired", adminOnly: true },
      { label: "승인 없는 소프트웨어", count: approvals.unapproved.software, unit: "개", detail: `승인 없이 쓰는 업무용 앱. 서버 ${number(approvals.unapproved.hosts)}대에 설치됨`, href: "#/business-apps/unapproved?category=business_app" },
      { label: "곧 끝나는 승인", count: approvals.expiring.approvals, unit: "건", detail: `${approvals.expiring.within_days}일 안에 끝나는 사용 승인`, href: "#/business-apps/expiring" },
    ]),
    ...countedRows("", [
      { label: "자산 미등록", count: assets.unregistered, detail: "자산 대장에 없는 서버", href: "#/assets?status=unregistered" },
      { label: "자산 미수집", count: assets.uncollected, detail: "대장에 있지만 수집되지 않은 자산", href: "#/assets?status=uncollected" },
      { label: "커널 하한선을 판정하지 못함", count: o.kernel_unjudged_count, detail: "맞는 규칙이 없거나 커널 번호를 모름", href: "#/kernels?compliant=unknown" },
      { label: "재부팅 여부를 확인하지 못함", count: o.reboot_unknown_count, detail: "재부팅이 필요한 서버가 더 있을 수 있음", href: "#/kernels?reboot=unknown" },
      { label: "분류하지 않은 소프트웨어", count: approvals.unclassified.software, unit: "개", detail: `승인이 필요한 업무용 앱인지 모름. 서버 ${number(approvals.unclassified.hosts)}대에 설치됨`, href: "#/business-apps/unapproved?category=needs_review" },
    ]),
  ];
}

const columns = [
  { title: "항목", render: ({ label, href }) => href ? <a href={href}>{label}</a> : <strong>{label}</strong> },
  { title: "영향", render: (row) => row.detail },
  { title: "건수", align: "right", desc: true, sort: (row) => row.count, render: ({ label, mark, level, href }) => href
    ? <a href={href} className={`badge ${level}`} aria-label={`${label} ${mark} 목록 보기`}>{mark}</a> : badge(mark, level) },
];

export const Attention = ({ overview }) => <SortableGrid frame={{ title: "우선 확인" }} columns={columns} rows={rowsOf(overview)}
  options={{ rowKey: (row) => row.label }} emptyMessage="현재 조치가 필요한 항목이 없습니다." />;
