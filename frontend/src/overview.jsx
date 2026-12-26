import { assetCols, eventColumns } from "./cells";
import { impactLabel, labelOptions, number, STATUS } from "./labels";
import { enc } from "./navigation";
import { Attention } from "./overview-attention";
import { canOpenScreen, session } from "./session";
import { SortableGrid } from "./ui-table";
import { FeedNotice } from "./vulnerability-feeds";

function CollectionHealth({ overview }) {
  const { host_count: total, healthy_count: healthy, error_count: errors, stale_count: stale } = overview;
  const share = (value) => total ? value / total * 100 : 0;
  const counts = { ok: healthy, error: errors, stale };
  return <section className="collection-profile">
    <div className="section-heading"><h2>호스트 수집 상태</h2><span className="muted">총 {number(total)}대</span></div>
    <div className={`health-ring${total ? "" : " no-hosts"}`}
      style={{ "--healthy-end": `${share(healthy)}%`, "--error-end": `${share(healthy + errors)}%` }}>
      <span>수집 정상률<strong>{total ? `${share(healthy).toFixed(1)}%` : "—"}</strong></span>
    </div>
    <div className="health-legend">{labelOptions(STATUS).map(([state, label]) =>
      <a href={`#/hosts?status=${state}`} key={state}><i className={`health-${state}`} aria-hidden="true" />{label}<strong>{number(counts[state])}대</strong></a>
    )}</div>
  </section>;
}

function AssetCoverage({ assets }) {
  const comparisons = [
    { label: "수집 호스트의 대장 등록", missing: "자산 미등록", count: assets.unregistered, status: "unregistered" },
    { label: "등록 자산의 수집 연결", missing: "미수집", count: assets.uncollected, status: "uncollected" },
  ];
  return <section className="collection-profile asset-coverage">
    <div className="section-heading"><h2>자산 연결 현황</h2></div>
    {comparisons.map(({ label, missing, count, status }) => {
      const total = assets.linked + count;
      const linkedShare = total ? assets.linked / total * 100 : 0;
      return <div className="coverage-row" key={status}>
        <div className="coverage-heading"><span>{label}</span><strong>{total ? `${Math.round(linkedShare)}%` : "—"}</strong></div>
        <div className="coverage-track" aria-hidden="true">
          <span style={{ width: `${linkedShare}%` }} />
        </div>
        <div className="coverage-legend">
          <a href="#/assets?status=linked">연결 {number(assets.linked)}대</a>
          <a href={`#/assets?status=${status}`}>{missing} {number(count)}대</a>
        </div>
      </div>;
    })}
  </section>;
}

export function KernelDistribution({ entries, selected, change }) {
  if (!entries.length) return <div className="empty">수집된 커널 정보가 없습니다.</div>;
  const maxCount = Math.max(...entries.map((entry) => entry.host_count));
  const roughStep = Math.max(1, Math.ceil(maxCount / 4));
  const scale = 10 ** Math.floor(Math.log10(roughStep));
  const step = [1, 2, 5, 10].map((value) => value * scale).find((value) => value >= roughStep);
  const maximum = Math.ceil(maxCount / step) * step;
  const ticks = Array.from({ length: maximum / step + 1 }, (_, index) => maximum - index * step);
  return <div className="panel kernel-chart">
    <div className="kernel-chart-axis" aria-hidden="true">
      <span>대</span>
      <div>{ticks.map((value) => <span key={value}>{number(value)}</span>)}</div>
    </div>
    <div className="kernel-chart-scroll">
      <div className="bars kernel-chart-series" style={{ "--kernel-tick-size": `${100 / (ticks.length - 1)}%` }}>
        <div className="kernel-chart-guides" aria-hidden="true" />
        {entries.map(({ version, host_count: count }) => <button type="button"
          className={`bar kernel-column${selected === version ? " active" : ""}`} key={version}
          aria-label={`${version}, ${number(count)}대`}
          aria-pressed={selected === undefined ? undefined : selected === version}
          style={{ "--kernel-share": `${count / maximum * 100}%` }}
          title={`${version} · ${number(count)}대`} onClick={() => change(version)}>
          <span className="kernel-column-plot" aria-hidden="true"><span className="kernel-column-fill" /><span className="kernel-column-count">{number(count)}</span></span>
          <span className="name mono">{version}</span>
        </button>)}
      </div>
    </div>
  </div>;
}

const vulnerabilitySeverities = [
  ["CRITICAL", "치명", "critical"], ["HIGH", "높음", "high"], ["MEDIUM", "보통", "medium"],
  ["LOW", "낮음", "low"], ["UNSCORED", "심각도 미산정", "unscored"],
];

const NAMED_SYSTEMS = 5;
function systemsText({ unassessed_host_count: total, unassessed_systems: systems }) {
  const named = systems.slice(0, NAMED_SYSTEMS);
  const others = total - named.reduce((sum, system) => sum + system.host_count, 0);
  const names = named.map(({ os_name: name, os_version: version, host_count: count }) =>
    `${(name.includes(version) ? name : `${name} ${version}`) || "OS 를 모르는 서버"} ${number(count)}대`);
  return `${names.join(", ")}${others ? ` 외 ${number(others)}대` : ""}`;
}

// 0건이 '취약점이 없다'로 읽히지 않게, 아래의 수에 들어 있지 않은 서버를 먼저 알린다.
function AssessmentGaps({ summary }) {
  const { unassessed_host_count: unassessed, pending_host_count: pending } = summary;
  if (!unassessed && !pending) return null;
  return <div className="notice vulnerability-gaps">
    {unassessed > 0 && <p><strong>평가하지 못한 서버 {number(unassessed)}대</strong> {systemsText(summary)}.
      지원하지 않는 배포판이거나, 취약점 자료를 아직 받지 않았거나 받지 않도록 설정한 배포판입니다. 이 서버의 OS 패키지는 아래의 수에 없습니다.</p>}
    {pending > 0 && <p><strong>재판정을 기다리는 서버 {number(pending)}대</strong> 새로 설치된 버전을 아직 판정하지 않았습니다.{" "}
      {session.assigned ? "관리자에게 알려 주세요." : "취약점 자료를 동기화하고, 그래도 남으면 취약점 화면에서 직접 판정하세요."}</p>}
    {canOpenScreen("settings/feeds") && <a href="#/settings/feeds">취약점 자료 상태</a>}
  </div>;
}

function VulnerabilityDistribution({ summary, feeds }) {
  const counts = Object.fromEntries(summary.severity_distribution.map(({ severity, cve_count }) => [severity, cve_count]));
  const maximum = Math.max(1, ...Object.values(counts));
  const tiles = [
    [impactLabel("needs_review"), summary.needs_review_cve_count, "impact=needs_review"],
    [impactLabel("pending"), summary.pending_cve_count, "impact=pending"],
    ["CISA KEV 중 영향 확인", summary.confirmed_kev_cve_count, "kev=true&impact=confirmed"],
  ];
  return <section className="panel vulnerability-overview" aria-labelledby="vulnerability-overview-title">
    <div className="vulnerability-overview-heading">
      <div><h2 id="vulnerability-overview-title">설치 제품 취약점</h2>
        <p>정확한 설치 버전과 현재 제품 영향 판정 기준</p></div>
      <a className="button-link" href="#/cves?impact=confirmed">영향 확인 {number(summary.confirmed_cve_count)}건</a>
    </div>
    <FeedNotice feeds={feeds} />
    <AssessmentGaps summary={summary} />
    <div className="vulnerability-severity-chart" role="list" aria-label="영향 확인 CVE의 심각도별 분포">
      {vulnerabilitySeverities.map(([severity, label, tone]) => {
        const count = counts[severity];
        return <div className={`vulnerability-severity-row severity-${tone}`} role="listitem" key={severity}>
          <span>{label}</span>
          <span className="vulnerability-severity-track" aria-hidden="true">
            <span style={{ width: `${count / maximum * 100}%` }} />
          </span>
          <strong>{number(count)}건</strong>
        </div>;
      })}
    </div>
    <div className="vulnerability-overview-links">{tiles.map(([label, count, query]) =>
      <a href={`#/cves?${query}`} key={query}><span>{label}</span><strong>{number(count)}</strong><span>CVE</span></a>)}</div>
    {summary.unassessed_software_count > 0 && <p className="table-note">취약점 자료가 다루지 않거나 아직 조회하지 않은 소프트웨어 {number(summary.unassessed_software_count)}개는
      평가하지 않아 위의 수에 없습니다.</p>}
    <p className="table-note">OSV 배포판 공지와 설치된 패키지·정확한 버전을 비교해 자동 매핑하고, 자동으로 확정할 수 없는 경우는 확인 필요로 표시합니다. 관리자 수동 판정은 자동 갱신이 덮어쓰지 않습니다. CISA KEV는 악용 정보입니다.</p>
  </section>;
}

// 이 표는 좁다. 자산 열을 두면 무엇이 바뀌었는지가 화면 밖으로 밀려난다. 자산은 전체 변경 이력에 있다.
const changeColumns = eventColumns().filter((column) => !assetCols.includes(column));

const RecentChanges = ({ events, label }) => <SortableGrid
  frame={{ title: "최근 변경", icon: "events", actions: <a href="#/events" className="button-link">{label}</a> }}
  columns={changeColumns} rows={events.slice(0, 8)} emptyMessage="변경 이력이 없습니다." />;

const Cards = ({ cards }) => <div className="cards stat-strip">{cards.map(([label, value, sub, href]) => (
  <a className="card" href={href} key={label}><div className="label">{label}</div><div className="value">{value === null ? "—" : number(value)}</div><div className="sub">{sub}</div></a>
))}</div>;

// 담당자의 첫 화면. pending 은 처리를 기다리는 본인의 신청 수다. 읽지 못했으면 null, 신청할 수 없는 로그인이면 undefined.
export function AssignedOverview({ overview, pending }) {
  const impact = overview.vulnerability_summary;
  const submits = pending !== undefined;
  return <div className="overview-page">
    <div className="page-heading"><h1>내 현황</h1>
      {submits && overview.host_count > 0 && <a className="button-link" href="#/sw-requests/new">SW 사용 신청</a>}
    </div>
    {!overview.host_count && <p className="notice">할당된 서버가 없습니다. 관리자에게 서버 할당을 요청하세요.</p>}
    <Cards cards={[
      ["할당 서버", overview.host_count, `정상 ${number(overview.healthy_count)}대`, "#/hosts"],
      ["영향 확인 취약점", impact.confirmed_cve_count, `확인 필요 ${number(impact.needs_review_cve_count)}건`, "#/cves?impact=confirmed"],
      ["재부팅 필요", overview.reboot_required_count, "커널 업데이트", "#/hosts?reboot=1"],
      ...(submits ? [["승인 대기", pending, pending === null ? "신청 내역에서 확인" : "내 SW 사용 신청", "#/sw-requests?scope=pending"]] : []),
    ]} />
    <div className="assigned-health">
      <CollectionHealth overview={overview} />
      <VulnerabilityDistribution summary={impact} feeds={overview.feeds} />
    </div>
    <RecentChanges events={overview.recent_events} label="변경 이력" />
  </div>;
}

export function Overview({ overview }) {
  const cards = [
    ["전체 서버", overview.host_count, "", "#/hosts"],
    ["등록 자산", overview.assets.assets, `호스트 연결 ${number(overview.assets.linked)}대`, "#/assets?status=registered"],
    ["실행 중 컨테이너", overview.containers.running_container_count, "", "#/containers/list?state=running"],
    ["클러스터", overview.containers.cluster_count, `노드 ${number(overview.containers.node_count)}대`, "#/containers"],
  ];
  return <div className="overview-page">
    <div className="page-heading"><div><h1>개요</h1></div><a className="button-link" href="#/enroll">서버 등록</a></div>
    {!overview.host_count && <div className="notice">아직 등록된 서버가 없습니다. <a href="#/enroll">서버 등록</a>에서 설치 명령을 복사해 대상 서버에서 실행하세요.</div>}
    <Cards cards={cards} />
    <div className="overview-analysis">
      <section className="attention-panel"><Attention overview={overview} /></section>
      <div className="overview-status">
        <CollectionHealth overview={overview} />
        <AssetCoverage assets={overview.assets} />
      </div>
      <section className="overview-events"><RecentChanges events={overview.recent_events} label="전체 변경 이력" /></section>
    </div>
    <VulnerabilityDistribution summary={overview.vulnerability_summary} feeds={overview.feeds} />
    <h2>실행 중 커널 분포</h2>
    <KernelDistribution entries={overview.kernel_distribution} change={(version) => { location.hash = `#/kernels?running=${enc(version)}`; }} />
  </div>;
}
