import { createRef } from "react";
import { softwareAccess } from "./approval-actions";
import { assetLink, assetOwnerDetails, assetOwnerValue, eventColumns, hostLink, interfaceName, interfaceState } from "./cells";
import { CollectionGrid } from "./collection-grid";
import { CollectionNotices, CollectorTable } from "./host-collection";
import { HostSoftware } from "./host-software";
import {
  assetStatusBadge, assetStatusLabel, exposureBadge, IMPACT_STATUS, kindLabel, labelOptions, MATCH_LABELS,
} from "./labels";
import { enc, hashOf, pageNumber, reloadScreen, replaceQuery, returnHash, setQuery } from "./navigation";
import { serverSortControl, sortFrom } from "./server-sort";
import { api, errMsg, isAdmin } from "./session";
import { timeEl } from "./time";
import { GridSelect, SortableGrid } from "./ui-table";
import { vulnerabilityColumns, vulnerabilityOptions } from "./vulnerabilities";
import { ImpactLegend } from "./vulnerability-status";

const tabs = [["overview", "기본 정보"], ["software", "설치 소프트웨어"], ["cves", "취약점"],
  ["network", "네트워크"], ["history", "변경 이력"]];
const historyColumns = eventColumns(false);
const cveColumns = (detailHref) => vulnerabilityColumns(detailHref, { oneHost: true });

// 탭을 오가도 각 탭의 검색 조건과 쪽이 남도록 모든 탭의 조건을 주소에 함께 싣는다.
const tabParams = (tab, { back, software, cves, history }) => ({
  return: back, tab, software_q: software.q, software_category: software.category,
  software_approval: software.approval, software_impact: software.impact,
  asset_cve_q: cves.q, asset_cve_impact: cves.impact, asset_cve_sort: cves.sort, asset_cve_direction: cves.direction,
  asset_cve_page: cves.page > 1 ? cves.page : "",
  history_sort: history.sort, history_direction: history.direction, history_page: history.page > 1 ? history.page : "",
});
const tabSort = (q, name, columns) =>
  sortFrom(new URLSearchParams({ sort: q.get(`${name}_sort`) || "", direction: q.get(`${name}_direction`) || "" }), columns);

export async function viewAssetDetail(id, q) {
  const tab = q.get("tab") || "overview";
  const base = `#/assets/${enc(id)}`;
  const back = returnHash(q) || "#/assets";
  // 탭 안에서 바꾼 조건은 여기에 적는다. 탭과 편집 링크는 다시 그려지지 않으므로 누르는 순간에 주소를 새로 만든다.
  const state = {
    back,
    software: {
      q: q.get("software_q") || "", category: q.get("software_category") || "",
      approval: q.get("software_approval") || "", impact: q.get("software_impact") || "",
    },
    cves: {
      q: q.get("asset_cve_q") || "", impact: q.get("asset_cve_impact") || "", ...tabSort(q, "asset_cve", cveColumns()), page: pageNumber(q, "asset_cve_page"),
    },
    history: { ...tabSort(q, "history", historyColumns), page: pageNumber(q, "history_page") },
  };
  const tabHref = (key) => hashOf(base, tabParams(key, state));
  const linkTo = (href) => ({ href: href(), onClick: (event) => { event.currentTarget.href = href(); } });
  const saved = q.get("saved") === "1";
  if (saved) replaceQuery(base, tabParams(tab, state));

  const detail = await api(`/v1/assets/${enc(id)}`);
  const asset = detail.asset;
  let hostDetail = null, hostError = null;
  if (detail.host_id) {
    try { hostDetail = await api(`/v1/hosts/${enc(detail.host_id)}`); }
    catch (err) { hostError = err; }
  }
  let content;
  if (tab === "overview") content = overviewTab(detail, hostDetail, hostError);
  else if (!detail.host_id) {
    content = <div className="notice">수집 호스트가 연결되지 않아 설치 소프트웨어·취약점·네트워크·수집 이력을 조회할 수 없습니다. 자산 대장 정보는 계속 확인할 수 있습니다.</div>;
  } else if (hostError) {
    content = <div className="error" role="alert">연결된 호스트 {detail.hostname} 정보를 불러오지 못했습니다: {hostError.message}{" "}
      <button type="button" onClick={reloadScreen}>다시 시도</button></div>;
  } else if (tab === "software") content = await softwareTab(asset.asset_no, hostDetail, base, state);
  else if (tab === "cves") content = await cvesTab(detail.host_id, base, state);
  else if (tab === "network") content = networkTab(hostDetail);
  else if (tab === "history") content = await historyTab(detail.host_id, base, state);
  else content = <div className="empty">알 수 없는 자산 상세 탭입니다.</div>;

  const osName = hostDetail?.host?.os_name ? `${hostDetail.host.os_name}${hostDetail.host.os_version ? ` ${hostDetail.host.os_version}` : ""}` : "OS 미기록";
  const title = `자산 ${asset.asset_no}`;
  return <div data-title={title}>
    {saved && <p className="notice" role="status">자산 정보를 저장했습니다.</p>}
    <div className="page-heading"><div><h1>{title}</h1><p className="muted">
      {asset.hostname || detail.hostname || "호스트 미연결"} · {kindLabel(asset.kind)}
    </p></div><div className="page-actions"><a href={back}>← 이전 화면</a>
      {isAdmin() && <a className="button-link" {...linkTo(() => hashOf(`${base}/edit`, { return: back, success: tabHref(tab) }))}>자산 정보 편집</a>}</div></div>
    <div className="asset-context-strip" aria-label="자산 요약 정보">
      <span><b>호스트</b>{detail.hostname || asset.hostname || "호스트 미연결"}</span>
      <span><b>관리 IP</b>{asset.ip || "미기록"}</span>
      <span><b>OS</b>{osName}</span>
      <span><b>담당자</b>정 {assetOwnerValue(asset.primary_owner) || "미지정"} · 부 {assetOwnerValue(asset.secondary_owner) || "미지정"}</span>
      <span><b>연결</b>{assetStatusLabel(detail.status)}</span>
      <span><b>마지막 수집</b>{hostDetail ? timeEl(hostDetail.host.last_seen) : <span className="muted">미수집</span>}</span>
    </div>
    <nav className="view-tabs" aria-label="자산 상세 보기">
      {tabs.map(([key, label]) => <a key={key} {...linkTo(() => tabHref(key))} className={tab === key ? "active" : undefined}
        aria-current={tab === key ? "page" : undefined}>{label}</a>)}
    </nav>
    {content}
  </div>;
}

function overviewTab(detail, hostDetail, hostError) {
  const asset = detail.asset;
  return <section className="panel">
    <dl className="kv">
      <dt>자산번호</dt><dd>{asset.asset_no}</dd><dt>종류</dt><dd>{kindLabel(asset.kind)}</dd>
      <dt>시리얼</dt><dd>{asset.serial || "-"}</dd>
      <dt>호스트명 / 도메인</dt><dd>{asset.hostname || "-"} · {asset.domain || "-"}</dd>
      <dt>대장 관리 IP</dt><dd className="mono">{asset.ip || "-"}</dd>
      {assetOwnerDetails(asset)}
      <dt>비고</dt><dd>{asset.note || "-"}</dd>
      <dt>상태 / 연결 근거</dt><dd>{assetStatusBadge(detail.status)}{detail.match_by ? ` · ${MATCH_LABELS[detail.match_by]}` : ""}</dd>
      <dt>수집 호스트</dt><dd>{detail.host_id ? hostLink(detail) : <span className="muted">호스트 미수집</span>}</dd>
      <dt>상위 물리 자산</dt><dd>{detail.parent_asset_no
        ? <>{assetLink(`#/assets/${detail.parent_asset_id}`, detail.parent_asset_no)} · {detail.parent_hostname || ""}</> : "없음"}</dd>
      <dt>VM 자산</dt><dd>{detail.vms.length ? detail.vms.map((vm) => <div key={vm.id}>
        {assetLink(`#/assets/${vm.id}`, `${vm.asset_no} · ${vm.hostname || "호스트 미수집"}`)}
      </div>) : "없음"}</dd>
      <dt>마지막 수집</dt><dd>{hostDetail ? timeEl(hostDetail.host.last_seen) : "-"}</dd>
    </dl>
    {hostError ? <><div className="error" role="alert">호스트 세부 정보를 불러오지 못했습니다. 대장 정보는 표시했으며 호스트 조회 오류: {hostError.message}</div>
      <button type="button" onClick={reloadScreen}>호스트 정보 다시 시도</button>
    </> : hostDetail && <CollectionNotices host={hostDetail.host} freshness={hostDetail.source_freshness} />}
  </section>;
}

async function softwareTab(assetNo, hostDetail, base, state) {
  const { host, source_freshness: freshness } = hostDetail;
  let summary;
  try { summary = (await api(`/v1/hosts/${enc(host.host_id)}/software-summary`)).items; }
  catch (err) { return <div className="error" role="alert">설치 소프트웨어 요약을 불러오지 못했습니다: {errMsg(err)}</div>; }
  const access = await softwareAccess(host.host_id, summary);
  const changed = (term, facets) => ({ ...state, software: { ...facets, q: term } });
  return <>
    <HostSoftware summary={summary} hostId={host.host_id} host={host.hostname} assetNo={assetNo} {...access}
      initialQuery={state.software.q} initialFilter="" searchRef={createRef()}
      setLocation={(term, _filter, facets) => {
        Object.assign(state, changed(term, facets));
        replaceQuery(base, tabParams("software", state));
      }}
      assetView={{ initial: state.software, href: (term, facets) => hashOf(base, tabParams("software", changed(term, facets))) }}
      onPreapproved={reloadScreen} />
    <p className="table-note">업무용 앱과 분류 확인 필요 항목은 사용 승인을 신청할 수 있습니다. 분류 확인 필요 항목은 관리자가 업무용 앱으로 분류한 뒤 승인할 수 있습니다. 모든 설치 항목은 보안 조회에 포함됩니다.</p>
    <details className="asset-collection-details"><summary>소프트웨어 수집기 상태</summary>
      <CollectorTable rows={freshness.filter((row) => row.source.startsWith("software."))} warnings={host.warnings}
        emptyMessage="소프트웨어 수집기별 성공 시각이 아직 없습니다. 다음 정상 수집 후 표시됩니다." />
    </details>
  </>;
}

async function cvesTab(hostId, base, state) {
  const searchRef = createRef();
  const load = async ({ q, impact, sort, direction, page }) => {
    const params = new URLSearchParams({ host: hostId, impact: impact || "all", page: String(page), page_size: "50", ...(sort && { sort, direction }) });
    if (q.trim()) params.set("q", q.trim());
    const result = await api(`/v1/vulnerabilities?${params}`);
    return { rows: result.items, total: result.total };
  };
  let initialResult;
  try { initialResult = await load(state.cves); }
  catch (err) { return <div className="error" role="alert">취약점 조회 실패: {err.message}</div>; }
  const columns = cveColumns((row, status) => hashOf(`#/cves/${enc(row.cve_id)}`, { return: location.hash, host: hostId, impact: status || "" }));
  return <CollectionGrid frame={{ title: "호스트 취약점", icon: "cves", as: "h2", count: null }}
    initial={state.cves} initialResult={initialResult} load={load} pageSize={50} options={vulnerabilityOptions}
    columns={columns} sortControl={serverSortControl(columns)}
    search={{ label: "자산 CVE 검색", placeholder: "CVE ID·설명·제품 검색", inputRef: searchRef }}
    replace={(criteria) => { state.cves = criteria; replaceQuery(base, tabParams("cves", state)); }}
    navigate={(criteria) => setQuery(base, tabParams("cves", { ...state, cves: criteria }))} emptyMessage="CVE가 없습니다."
    filters={(criteria, _go, apply, result, resetSearch) => <>
      <GridSelect label="영향 판정" ariaLabel="자산 CVE 영향 판정 필터" value={criteria.impact}
        options={[["", "모든 영향 판정"], ...labelOptions(IMPACT_STATUS)]}
        onChange={(impact) => apply({ impact, page: 1 })} />
      <button type="button" className="link table-filter-reset" onClick={() => { resetSearch({ impact: "" }); searchRef.current.focus(); }}>초기화</button>
      <span className="table-toolbar-result" role="status">전체 {result.total}건</span>
    </>}
    after={<ImpactLegend />} />;
}

function networkTab({ host, interfaces, ports }) {
  const interfaceColumns = [
    { title: "인터페이스", mono: true, sort: (row) => row.name, render: (row) => interfaceName(row.name, row.internal) },
    { title: "MAC", mono: true, sort: (row) => row.mac, render: (row) => row.mac || "-" },
    { title: "상태", sort: (row) => row.state, render: (row) => interfaceState(row.state) },
    { title: "주소", mono: true, render: (row) => row.addresses.join(", ") || "전역 주소 없음" },
  ];
  const portColumns = [
    { title: "프로토콜 / 포트", sort: (row) => row.port, render: (row) => `${row.proto}/${row.port}` },
    { title: "바인딩", mono: true, sort: (row) => row.bind, render: (row) => row.bind },
    { title: "노출", sort: (row) => row.exposure, render: (row) => exposureBadge(row.exposure) },
  ];
  return <div className="grid-stack">
    <SortableGrid frame={{ title: "네트워크 인터페이스", icon: "network",
      actions: <a className="button-link" href={`#/hosts/${enc(host.host_id)}`}>호스트 상세에서 모든 네트워크 정보 보기 →</a> }}
      columns={interfaceColumns} rows={interfaces} emptyMessage="수집된 네트워크 인터페이스가 없습니다." />
    <SortableGrid frame={{ title: "열린 포트", icon: "network" }} columns={portColumns} rows={ports}
      emptyMessage="수집된 열린 포트가 없습니다." />
  </div>;
}

async function historyTab(hostId, base, state) {
  const load = async ({ sort, direction, page }) => {
    const params = new URLSearchParams({ host: hostId, page: String(page), page_size: "100", ...(sort && { sort, direction }) });
    const { items, total } = await api(`/v1/events?${params}`);
    return { rows: items, total };
  };
  let initialResult;
  try { initialResult = await load(state.history); }
  catch (err) { return <div className="error" role="alert">이력 조회 실패: {err.message}</div>; }
  return <CollectionGrid frame={{ title: "호스트 변경 이력", icon: "events", as: "h2", countUnit: "건" }}
    initial={state.history} initialResult={initialResult} load={load} pageSize={100}
    columns={historyColumns} sortControl={serverSortControl(historyColumns)}
    replace={(criteria) => { state.history = criteria; replaceQuery(base, tabParams("history", state)); }}
    navigate={(history) => setQuery(base, tabParams("history", { ...state, history }))} emptyMessage="이 호스트의 변경 이력이 없습니다." />;
}
