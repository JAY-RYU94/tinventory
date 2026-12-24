import { createRef } from "react";
import { openHostRequest, registerPreapproval, softwareAccess } from "./approval-actions";
import { assetLink, assetOwnerDetails, assetOwnerValue, link } from "./cells";
import { CollectionGrid } from "./collection-grid";
import { HostSoftware } from "./host-software";
import {
  ASSET_STATUS, badge, eventBadge, exposureBadge, IMPACT_STATUS, kindLabel, MATCH_LABELS, workflowImpactLabel, workflowRequestLabel,
} from "./labels";
import { enc, hashOf, hashOfExact, reloadScreen, replaceQuery, returnHash, setQuery } from "./navigation";
import { api, errMsg, isAdmin, isAdminSession, session } from "./session";
import { compactKstTime, timeEl } from "./time";
import { GridSelect, SortableGrid } from "./ui-table";
import { vulnerabilityColumns, vulnerabilityOptions } from "./vulnerabilities";

export async function assetDetail(id, q) {
  const detail = await api(`/v1/assets/${enc(id)}`);
  let hostDetail = null, hostError = null;
  if (detail.host_id) {
    try { hostDetail = await api(`/v1/hosts/${enc(detail.host_id)}`); }
    catch (err) { hostError = err; }
  }
  const tabKey = q.get("tab") || "overview";
  const softwareState = {
    q: q.get("software_q") || "", category: q.get("software_category") || "",
    approval: q.get("software_approval") || "", impact: q.get("software_impact") || "",
  };
  const cveState = { q: q.get("asset_cve_q") || "", impact: q.get("asset_cve_impact") || "", page: Math.max(1, Number(q.get("page") || 1)) };
  let softwareSummary = null, softwareSummaryError = null;
  let access = {};
  if (tabKey === "software" && detail.host_id && !hostError) {
    try { softwareSummary = await api(`/v1/hosts/${enc(detail.host_id)}/software-summary`); }
    catch (err) { softwareSummaryError = err; }
    if (softwareSummary) access = await softwareAccess(detail.host_id, softwareSummary.items);
  }
  const back = returnHash(q) || "#/assets";
  const base = `#/assets/${enc(id)}`;
  const saved = q.get("saved") === "1";
  if (saved) history.replaceState(null, "", `${location.pathname}${location.search}${hashOfExact(base, {
    ...Object.fromEntries(q.entries()), return: back, tab: tabKey,
  })}`);
  const tabHref = (key) => hashOf(base, {
    return: back, tab: key, software_q: softwareState.q, software_category: softwareState.category,
    software_approval: softwareState.approval, software_impact: softwareState.impact,
    asset_cve_q: cveState.q, asset_cve_impact: cveState.impact, page: cveState.page === 1 ? "" : cveState.page,
  });
  const editLink = isAdmin() && <a className="button-link" href={hashOf(`${base}/edit`, { return: back, success: location.hash })}>자산 정보 편집</a>;
  const asset = detail.asset;
  const retry = () => setQuery(base, { return: back, tab: tabKey, retry: Date.now() });
  let content;
  if (tabKey === "overview") {
    const errors = Object.entries(hostDetail?.host.last_errors || {});
    content = <section className="panel">
      <dl className="kv">
        <dt>자산번호</dt><dd>{asset.asset_no}</dd><dt>종류</dt><dd>{kindLabel(asset.kind)}</dd>
        <dt>시리얼</dt><dd>{asset.serial || "-"}</dd>
        <dt>호스트명 / 도메인</dt><dd>{asset.hostname || "-"} · {asset.domain || "-"}</dd>
        <dt>대장 관리 IP</dt><dd className="mono">{asset.ip || "-"}</dd>
        {assetOwnerDetails(asset)}
        <dt>비고</dt><dd>{asset.note || "-"}</dd>
        <dt>상태 / 연결 근거</dt><dd>{badge(...(ASSET_STATUS[detail.status] || [detail.status]))}{detail.match_by ? ` · ${MATCH_LABELS[detail.match_by]}` : ""}</dd>
        <dt>수집 호스트</dt><dd>{detail.host_id ? link(detail.hostname, `#/hosts/${enc(detail.host_id)}`) : <span className="muted">호스트 미수집</span>}</dd>
        <dt>상위 물리 자산</dt><dd>{detail.parent_asset_no
          ? <>{assetLink(`#/assets/${detail.parent_asset_id}`, detail.parent_asset_no)} · {detail.parent_hostname || ""}</> : "없음"}</dd>
        <dt>VM 자산</dt><dd>{detail.vms.length ? detail.vms.map((vm) => <div key={vm.id}>
          {assetLink(`#/assets/${vm.id}`, `${vm.asset_no} · ${vm.hostname || "호스트 미수집"}`)}
        </div>) : "없음"}</dd>
        <dt>마지막 수집</dt><dd>{hostDetail ? timeEl(hostDetail.host.last_seen) : "-"}</dd>
      </dl>
      {hostError ? <><div className="error" role="alert">호스트 세부 정보를 불러오지 못했습니다. 대장 정보는 표시했으며 호스트 조회 오류: {hostError.message}</div>
        <button type="button" onClick={retry}>호스트 정보 다시 시도</button>
      </> : errors.length > 0 && <div className="notice"><strong>마지막 수집의 항목 오류</strong>
        {errors.map(([source, error]) => <div key={source}>{source}: {error}</div>)}</div>}
    </section>;
  } else if (!detail.host_id) {
    content = <div className="notice">수집 호스트가 연결되지 않아 설치 소프트웨어·취약점·네트워크·수집 이력을 조회할 수 없습니다. 자산 대장 정보는 계속 확인할 수 있습니다.</div>;
  } else if (hostError) {
    content = <div className="error" role="alert">연결된 호스트 {detail.hostname} 정보를 불러오지 못했습니다: {hostError.message}{" "}
      <button type="button" onClick={retry}>다시 시도</button></div>;
  } else if (tabKey === "software") {
    const rows = softwareSummary?.items || [];
    const hostId = detail.host_id;
    const searchRef = createRef();
    const softwareParams = (term, facets) => ({ return: back, tab: "software", software_q: term,
      software_category: facets.category, software_approval: facets.approval, software_impact: facets.impact,
      asset_cve_q: cveState.q, asset_cve_impact: cveState.impact });
    const sourceRows = (hostDetail.source_freshness || []).filter((row) => row.source.startsWith("software."));
    const freshness = [
      { title: "수집기", render: (row) => row.source },
      { title: "상태", render: (row) => <span className={`badge ${row.state === "ok" ? "ok" : "err"}`}>{row.state === "ok" ? "성공" : "실패"}</span> },
      { title: "마지막 성공", render: (row) => timeEl(row.last_success_at) },
      { title: "마지막 시도 / 오류", render: (row) => <>{timeEl(row.last_attempt_at)}
        {row.last_error && <span className="error-text"> · {row.last_error}</span>}</> },
    ];
    content = softwareSummaryError ? <div className="error" role="alert">설치 소프트웨어 요약을 불러오지 못했습니다: {errMsg(softwareSummaryError)}</div>
      : <>
        <HostSoftware summary={rows} hostId={hostId} role={session.role} {...access} admin={isAdminSession()}
          initialQuery={softwareState.q} initialFilter="" searchRef={searchRef}
          setLocation={(term, _filter, facets) => {
            Object.assign(softwareState, facets, { q: term });
            cveState.page = 1;
            replaceQuery(base, softwareParams(term, facets));
          }}
          assetView={{ initial: { ...softwareState }, href: (term, facets) => hashOf(base, softwareParams(term, facets)),
            impacts: [["", "모든 영향 판정"], ...Object.entries(IMPACT_STATUS).map(([key, [label]]) => [key, label])] }}
          detailHref={(row) => hashOf(`#/software/${enc(row.name)}`, { host: hostId, version: row.version, return: location.hash })}
          requestLabel={workflowRequestLabel} impactLabel={workflowImpactLabel}
          openRequest={(items, opener, onClear) => openHostRequest(hostId, hostDetail.host.hostname || detail.hostname, detail.asset.asset_no, items, opener, onClear)}
          onPreapprove={isAdminSession() ? (row, opener) => registerPreapproval(opener, reloadScreen, row) : null} />
        <p className="table-note">업무용 앱과 분류 확인 필요 항목은 사용 승인을 신청할 수 있습니다. 분류 확인 필요 항목은 관리자가 업무용 앱으로 분류한 뒤 승인할 수 있습니다. 모든 설치 항목은 보안 조회에 포함됩니다.</p>
        <details className="asset-collection-details"><summary>소프트웨어 수집기 상태</summary>
          <SortableGrid frame={{ title: "수집기 상태", icon: "software" }} columns={freshness} rows={sourceRows}
            emptyMessage="소프트웨어 수집기별 성공 시각이 아직 없습니다. 다음 정상 수집 후 표시됩니다." />
        </details>
      </>;
  } else if (tabKey === "cves") {
    const searchRef = createRef();
    const stateHash = ({ q: term, impact, page }) => ({
      return: back, tab: "cves", software_q: softwareState.q, software_category: softwareState.category,
      software_approval: softwareState.approval, software_impact: softwareState.impact,
      asset_cve_q: term, asset_cve_impact: impact, page: page === 1 ? "" : page,
    });
    const load = async ({ q: term, impact, page }) => {
      const params = new URLSearchParams({ host: detail.host_id, page: String(page), page_size: "50" });
      if (term.trim()) params.set("q", term.trim());
      if (impact) params.set("impact", impact);
      const result = await api(`/v1/vulnerabilities?${params}`);
      return { rows: result.items, total: result.total };
    };
    const detailHref = (row, status) => hashOf(`#/cves/${enc(row.cve_id)}`, { return: location.hash, host: detail.host_id, impact: status || "" });
    try {
      content = <CollectionGrid frame={{ title: "호스트 취약점", icon: "cves", as: "h2", count: null }}
        initial={cveState} initialResult={await load(cveState)} load={load} pageSize={50} options={vulnerabilityOptions}
        columns={vulnerabilityColumns(detailHref, compactKstTime)}
        search={{ label: "자산 CVE 검색", placeholder: "CVE ID·설명·제품 검색", inputRef: searchRef }}
        replace={(criteria) => { Object.assign(cveState, criteria); replaceQuery(base, stateHash(criteria)); }}
        navigate={(criteria) => setQuery(base, stateHash(criteria))} emptyMessage="CVE가 없습니다."
        filters={(criteria, _go, apply, result, resetSearch) => <>
          <GridSelect label="영향 판정" ariaLabel="자산 CVE 영향 판정 필터" value={criteria.impact}
            options={[["", "모든 영향 판정"], ...Object.entries(IMPACT_STATUS).map(([key, [label]]) => [key, label])]}
            onChange={(impact) => apply({ impact, page: 1 })} />
          <button type="button" className="link table-filter-reset" onClick={() => { resetSearch({ impact: "" }); searchRef.current.focus(); }}>초기화</button>
          <span className="table-toolbar-result" role="status">전체 {result.total}건</span>
        </>}
        after={<p className="table-note">판정별 호스트 수는 설치 제품 매핑 기준입니다. 여러 제품이 설치된 호스트는 상태 간 중복될 수 있습니다.</p>} />;
    } catch (err) {
      content = <div className="error" role="alert">취약점 조회 실패: {err.message}</div>;
    }
  } else if (tabKey === "network") {
    const interfaces = [
      { title: "인터페이스", mono: true, sort: (row) => row.name, render: (row) => row.name },
      { title: "MAC", mono: true, sort: (row) => row.mac, render: (row) => row.mac || "-" },
      { title: "상태", sort: (row) => row.state, render: (row) => row.state },
      { title: "주소", mono: true, render: (row) => row.addresses.join(", ") || "전역 주소 없음" },
    ];
    const ports = [
      { title: "프로토콜 / 포트", sort: (row) => row.port, render: (row) => `${row.proto}/${row.port}` },
      { title: "바인딩", mono: true, sort: (row) => row.bind, render: (row) => row.bind },
      { title: "노출", sort: (row) => row.exposure, render: (row) => exposureBadge(row.exposure) },
    ];
    content = <div className="grid-stack">
      <SortableGrid frame={{ title: "네트워크 인터페이스", icon: "network",
        actions: <a className="button-link" href={`#/hosts/${enc(detail.host_id)}`}>호스트 상세에서 모든 네트워크 정보 보기 →</a> }}
        columns={interfaces} rows={hostDetail.interfaces} emptyMessage="수집된 네트워크 인터페이스가 없습니다." />
      <SortableGrid frame={{ title: "열린 포트", icon: "network" }} columns={ports} rows={hostDetail.ports}
        emptyMessage="수집된 열린 포트가 없습니다." />
    </div>;
  } else if (tabKey === "history") {
    try {
      const page = Math.max(1, Number(q.get("page") || 1));
      const result = await api(`/v1/events?host=${enc(detail.host_id)}&page=${page}&page_size=100`);
      const columns = [
        { title: "시각", sort: (row) => row.occurred_at, render: (row) => timeEl(row.occurred_at) },
        { title: "변경", render: (row) => eventBadge(row.event_type) }, { title: "대상", render: (row) => row.subject_key },
        { title: "이전 / 이후", render: (row) => `${row.old_value || "-"} → ${row.new_value || "-"}` },
      ];
      content = <CollectionGrid frame={{ title: "호스트 변경 이력", icon: "events", as: "h2", countUnit: "건" }}
        initial={{ page }} initialResult={{ rows: result.items, total: result.total }} pageSize={100} columns={columns}
        navigate={(criteria) => setQuery(base, { return: back, tab: tabKey, ...criteria })}
        emptyMessage="이 호스트의 변경 이력이 없습니다." />;
    } catch (err) { content = <div className="error" role="alert">이력 조회 실패: {err.message}</div>; }
  } else content = <div className="empty">알 수 없는 자산 상세 탭입니다.</div>;
  const osName = hostDetail?.host?.os_name ? `${hostDetail.host.os_name}${hostDetail.host.os_version ? ` ${hostDetail.host.os_version}` : ""}` : "OS 미기록";
  const tabs = [["overview", "기본 정보"], ["software", "설치 소프트웨어"], ["cves", "취약점"],
    ["network", "네트워크"], ["history", "변경 이력"]];
  const title = `자산 ${asset.asset_no}`;
  return <div data-title={title}>
    {saved && <p className="notice" role="status">자산 정보를 저장했습니다.</p>}
    <div className="page-heading"><div><h1>{title}</h1><p className="muted">
      {asset.hostname || detail.hostname || "호스트 미연결"} · {kindLabel(asset.kind)}
    </p></div><div className="page-actions"><a href={back}>← 이전 화면</a>{editLink}</div></div>
    <div className="asset-context-strip" aria-label="자산 요약 정보">
      <span><b>호스트</b>{detail.hostname || asset.hostname || "호스트 미연결"}</span>
      <span><b>관리 IP</b>{asset.ip || "미기록"}</span>
      <span><b>OS</b>{osName}</span>
      <span><b>담당자</b>정 {assetOwnerValue(asset.primary_owner) || "미지정"} · 부 {assetOwnerValue(asset.secondary_owner) || "미지정"}</span>
      <span><b>연결</b>{ASSET_STATUS[detail.status]?.[0] || detail.status}</span>
      <span><b>마지막 수집</b>{hostDetail ? compactKstTime(hostDetail.host.last_seen) : <span className="muted">미수집</span>}</span>
    </div>
    <nav className="view-tabs" aria-label="자산 상세 보기">
      {tabs.map(([key, label]) => <a href={tabHref(key)} key={key} className={tabKey === key ? "active" : undefined}
        aria-current={tabKey === key ? "page" : undefined} onClick={(event) => {
          event.preventDefault();
          location.hash = tabHref(key);
        }}>{label}</a>)}
    </nav>
    {content}
  </div>;
}
