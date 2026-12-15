import { FeedNotice } from "./vulnerabilities";
import { SortableGrid } from "./ui-table";

function CollectionHealth({ overview }) {
  const { host_count: total, healthy_count: healthy, error_count: errors, stale_count: stale } = overview;
  const share = (value) => total ? value / total * 100 : 0;
  const states = [["ok", "정상", healthy], ["error", "수집 오류", errors], ["stale", "수집 끊김", stale]];
  return <section className="collection-profile">
    <div className="section-heading"><h2>호스트 수집 상태</h2><span className="muted">총 {total}대</span></div>
    <div className={`health-ring${total ? "" : " no-hosts"}`}
      style={{ "--healthy-end": `${share(healthy)}%`, "--error-end": `${share(healthy + errors)}%` }}>
      <span>수집 정상률<strong>{total ? `${share(healthy).toFixed(1)}%` : "—"}</strong></span>
    </div>
    <div className="health-legend">{states.map(([state, label, count]) =>
      <a href={`#/hosts?status=${state}`} key={state}><i className={`health-${state}`} aria-hidden="true" />{label}<strong>{count}대</strong></a>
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
          <a href="#/assets?status=linked">연결 {assets.linked}대</a>
          <a href={`#/assets?status=${status}`}>{missing} {count}대</a>
        </div>
      </div>;
    })}
  </section>;
}

export function Distribution({ entries, labelOf, countOf, selected, change, canClick = () => true, mono }) {
  const max = Math.max(1, ...entries.map(countOf));
  return <div className="panel">
    {!entries.length && <div className="empty">데이터가 없습니다.</div>}
    <div className="bars">{entries.map((entry) => {
      const label = labelOf(entry);
      const count = countOf(entry);
      const active = selected === label;
      const content = <><span className={mono ? "name mono" : "name"} title={label}>{label}</span>
        <span className="track" aria-hidden="true"><span className="fill" style={{ width: `${count / max * 100}%` }} /></span>
        <span className="n">{count}</span></>;
      return change && canClick(entry) ? <button className={`bar${active ? " active" : ""}`} key={label} type="button"
        title={`${label} · ${count}호스트`} aria-pressed={selected === undefined ? undefined : active} onClick={() => change(entry)}>
        {content}
      </button> : <div className="bar" key={label}>{content}</div>;
    })}</div>
  </div>;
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
      <div>{ticks.map((value) => <span key={value}>{value.toLocaleString("ko-KR")}</span>)}</div>
    </div>
    <div className="kernel-chart-scroll">
      <div className="bars kernel-chart-series" style={{ "--kernel-tick-size": `${100 / (ticks.length - 1)}%` }}>
        <div className="kernel-chart-guides" aria-hidden="true" />
        {entries.map(({ version, host_count: count }) => <button type="button"
          className={`bar kernel-column${selected === version ? " active" : ""}`} key={version}
          aria-label={`${version}, ${count.toLocaleString("ko-KR")}대`}
          aria-pressed={selected === undefined ? undefined : selected === version}
          style={{ "--kernel-share": `${count / maximum * 100}%` }}
          title={`${version} · ${count.toLocaleString("ko-KR")}대`} onClick={() => change(version)}>
          <span className="kernel-column-plot" aria-hidden="true"><span className="kernel-column-fill" /><span className="kernel-column-count">{count}</span></span>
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

function VulnerabilityDistribution({ summary, feeds }) {
  const counts = Object.fromEntries((summary.severity_distribution || []).map(({ severity, cve_count }) => [severity, cve_count]));
  const maximum = Math.max(1, ...vulnerabilitySeverities.map(([severity]) => Number(counts[severity]) || 0));
  return <section className="panel vulnerability-overview" aria-labelledby="vulnerability-overview-title">
    <div className="vulnerability-overview-heading">
      <div><h2 id="vulnerability-overview-title">설치 제품 취약점</h2>
        <p>정확한 설치 버전과 현재 제품 영향 판정 기준</p></div>
      <a className="button-link" href="#/cves?impact=confirmed">영향 확인 {summary.confirmed_cve_count || 0}건</a>
    </div>
    <FeedNotice feeds={feeds} />
    <div className="vulnerability-severity-chart" role="list" aria-label="영향 확인 CVE의 심각도별 분포">
      {vulnerabilitySeverities.map(([severity, label, tone]) => {
        const count = Number(counts[severity]) || 0;
        return <div className={`vulnerability-severity-row severity-${tone}`} role="listitem" key={severity}>
          <span>{label}</span>
          <span className="vulnerability-severity-track" aria-hidden="true">
            <span style={{ width: `${count / maximum * 100}%` }} />
          </span>
          <strong>{count.toLocaleString("ko-KR")}건</strong>
        </div>;
      })}
    </div>
    <div className="vulnerability-overview-links">
      <a href="#/cves?impact=needs_review"><span>검토 필요</span><strong>{summary.needs_review_cve_count || 0}</strong><span>CVE</span></a>
      <a href="#/cves?kev=true&impact=confirmed"><span>CISA KEV 중 영향 확인</span><strong>{summary.confirmed_kev_cve_count || 0}</strong><span>CVE</span></a>
    </div>
    <p className="table-note">OSV 배포판 공지와 설치된 패키지·정확한 버전을 비교해 자동 매핑하고, 자동으로 확정할 수 없는 경우는 확인 필요로 표시합니다. 관리자 수동 판정은 자동 갱신이 덮어쓰지 않습니다. CISA KEV는 악용 정보입니다.</p>
  </section>;
}

export function AssignedOverview({ overview, pending, eventColumns }) {
  const impact = overview.vulnerability_summary;
  const cards = [
    ["할당 서버", overview.host_count, `정상 ${overview.healthy_count}대`, "#/hosts"],
    ["영향 확인 취약점", impact.confirmed_cve_count, `확인 필요 ${impact.needs_review_cve_count}건`, "#/cves"],
    ["재부팅 필요", overview.reboot_required_count, "커널 업데이트", "#/hosts?reboot=1"],
    ...(pending === undefined ? [] : [["승인 대기", pending ?? "—", pending === null ? "신청 내역에서 확인" : "내 SW 사용 신청", "#/sw-requests?scope=pending"]]),
  ];
  return <div className="overview-page">
    <div className="page-heading"><h1>내 현황</h1>
      {pending !== undefined && overview.host_count > 0 && <a className="button-link" href="#/sw-requests/new">SW 사용 신청</a>}
    </div>
    {!overview.host_count && <p className="notice">할당된 서버가 없습니다. 관리자에게 서버 할당을 요청하세요.</p>}
    <div className="cards stat-strip">{cards.map(([label, value, sub, href]) => (
      <a className="card" href={href} key={label}><div className="label">{label}</div><div className="value">{value}</div><div className="sub">{sub}</div></a>
    ))}</div>
    <div className="assigned-health">
      <CollectionHealth overview={overview} />
      <VulnerabilityDistribution feeds={overview.vulnerability_feeds} summary={impact} />
    </div>
    <SortableGrid frame={{ title: "최근 변경", icon: "events", actions: <a href="#/events" className="button-link">변경 이력</a> }}
      columns={eventColumns} rows={overview.recent_events.slice(0, 8)} emptyMessage="변경 이력이 없습니다." />
  </div>;
}

export function Overview({ overview, attention, eventColumns }) {
  const columns = [
    { title: "항목", render: (row) => <a href={row.href} className="attention-link">{row.label}</a> },
    { title: "영향", render: (row) => row.detail },
    { title: "건수", align: "right", sort: (row) => row.count, desc: true, render: (row) =>
      <a href={row.href} className={`badge ${row.level}`} aria-label={`${row.label} ${row.count}건 목록 보기`}>{row.count}</a> },
  ];
  const cards = [
    ["전체 서버", overview.host_count, "", "#/hosts"],
    ["등록 자산", overview.assets.assets, `호스트 연결 ${overview.assets.linked}대`, "#/assets?status=registered"],
    ["실행 중 컨테이너", overview.containers.running_container_count, "", "#/containers/list?state=running"],
    ["클러스터", overview.containers.cluster_count, `노드 ${overview.containers.node_count}대`, "#/containers"],
  ];
  return <div className="overview-page">
    <div className="page-heading"><div><h1>개요</h1></div><a className="button-link" href="#/enroll">서버 등록</a></div>
    {!overview.host_count && <div className="notice">아직 등록된 서버가 없습니다. <a href="#/enroll">서버 등록</a>에서 설치 명령을 복사해 대상 서버에서 실행하세요.</div>}
    <div className="cards stat-strip">{cards.map(([label, value, sub, href]) => (
      <a className="card" href={href} key={label}><div className="label">{label}</div><div className="value">{value}</div><div className="sub">{sub}</div></a>
    ))}</div>
    <div className="overview-analysis">
      <section className="attention-panel">
        <SortableGrid frame={{ title: "우선 확인" }} columns={columns} rows={attention} emptyMessage="현재 조치가 필요한 항목이 없습니다." />
      </section>
      <div className="overview-status">
        <CollectionHealth overview={overview} />
        <AssetCoverage assets={overview.assets} />
      </div>
      <section className="overview-events">
        <SortableGrid frame={{ title: "최근 변경", icon: "events", actions: <a href="#/events" className="button-link">전체 변경 이력</a> }}
          columns={eventColumns} rows={overview.recent_events.slice(0, 8)} emptyMessage="변경 이력이 없습니다." />
      </section>
    </div>
    <VulnerabilityDistribution feeds={overview.vulnerability_feeds} summary={overview.vulnerability_summary || {}} />
    <h2>실행 중 커널 분포</h2>
    <KernelDistribution entries={overview.kernel_distribution} change={(version) => { location.hash = `#/kernels?running=${encodeURIComponent(version)}`; }} />
  </div>;
}
