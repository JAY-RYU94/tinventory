import { compactKstTime, IMPACT_STATUS, workflowImpactLabel, workflowRequestLabel } from "./approval-routes";
import { currentReturn, hashOf, hashOfExact, replaceQuery, returnHash, setQuery, withFormat } from "./navigation";
import { createElement, createRef } from "react";
import { InventoryList } from "./inventory-list";
import { GridSelect, SortableGrid } from "./ui-table";
import { HostSoftware } from "./host-software";
import { CollectionGrid } from "./collection-grid";
import { AssetEditor } from "./asset-editor";
import { AssetCsvImportDialog } from "./asset-csv-import";
import { cveParams, cveSort, cveSortControl, vulnerabilityColumns, vulnerabilityOptions } from "./vulnerabilities";
import { Icon } from "./workspace";

const enc = encodeURIComponent;

export function createAssetRoutes({
  api, download, errMsg, isAdmin, isAdminSession, getRole, ADMIN_ONLY, showDialog, render, drafts,
  assetLink, assetOwnerCell, assetOwnerDetails, assetOwnerValue, kindLabel, kindBadge, link, badge,
  ASSET_STATUS, MATCH_LABELS, flagBadges, inventorySort, adminNote, softwareAccess, timeEl,
  openHostRequest, registerPreapproval, exposureBadge, eventBadge, empty,
}) {
  // ---------- 자산 ----------
  async function viewAssets(rest, q, alive) {
    if (rest[0] === "new") return assetForm(null, q, alive);
    if (rest[0] && rest[1] === "edit") return assetForm(rest[0], q, alive);
    if (rest[0]) return assetDetail(rest[0], q, alive);
    const st = { kind: q.get("kind") || "", status: q.get("status") || "", q: q.get("q") || "" };
    const saved = q.get("saved") === "1";
    const imported = q.get("imported") === "1";
    if (saved || imported) history.replaceState(null, "", `${location.pathname}${location.search}${hashOf("#/assets", st)}`);
    const params = (query = st.q) => {
      const p = new URLSearchParams();
      if (st.kind) p.set("kind", st.kind);
      if (st.status) p.set("status", st.status);
      if (query.trim()) p.set("q", query.trim());
      return p;
    };
    const [first, sum] = await Promise.all([api(`/v1/assets?${params()}`), api("/v1/assets/summary")]);
    const viewLink = (label, count, status, hint) => <a href={hashOf("#/assets", { status })}
      title={hint} aria-current={st.status === status ? "page" : undefined}>{label}<span>{count}</span></a>;
    const rowAction = (row) => {
      if (row.asset) return <span className="row-actions asset-row-actions">
        {assetLink(`#/assets/${row.asset.id}`, <><Icon name="eye" />보기</>, "asset-row-action")}
        {isAdmin() && assetLink(`#/assets/${row.asset.id}/edit`, <><Icon name="edit" />편집</>, "asset-row-action")}
      </span>;
      return <span className="row-actions asset-row-actions">
        {isAdmin() ? assetLink(`#/assets/new?host=${enc(row.host_id)}`, <><Icon name="plus" />등록</>, "asset-row-action")
          : <span className="asset-row-action is-disabled" title={ADMIN_ONLY} aria-disabled="true"><Icon name="plus" />등록</span>}
      </span>;
    };
    const addBtn = <button className="primary asset-register-button" type="button" disabled={!isAdmin()} title={isAdmin() ? undefined : ADMIN_ONLY}
      onClick={() => { location.hash = `#/assets/new?return=${enc(currentReturn())}`; }}><Icon name="plus" />자산 추가</button>;
    const importBtn = <button type="button" disabled={!isAdmin()} title={isAdmin() ? undefined : ADMIN_ONLY}
      onClick={(event) => showDialog(<AssetCsvImportDialog opener={event.currentTarget} errorMessage={errMsg}
        submit={(payload) => api("/v1/assets/import", { method: "POST", body: JSON.stringify(payload) })}
        onClose={(value) => {
          showDialog(null);
          if (value === "imported") location.hash = hashOf("#/assets", { ...st, imported: "1" });
        }} />)}>CSV 가져오기</button>;
    const columns = [
      { title: "자산번호", icon: "assets", nowrap: true, sort: (r) => (r.asset ? r.asset.asset_no : null), render: (r) => (r.asset ? assetLink(`#/assets/${r.asset.id}`, r.asset.asset_no) : <span className="muted">-</span>) },
      { title: "담당자", icon: "accounts", cls: "asset-owners", sort: (r) => `${r.asset?.primary_owner || ""} ${r.asset?.secondary_owner || ""}`, render: (r) => assetOwnerCell(r.asset) },
      { title: "구분", sort: (r) => kindLabel(r.kind), render: kindBadge },
      { title: "호스트", icon: "hosts", sort: (r) => r.hostname, render: (r) => (r.host_id ? link(r.hostname, `#/hosts/${enc(r.host_id)}`, "record-link") : <span className="muted" title="에이전트가 아직 수집하지 않음">{r.hostname || "-"}</span>) },
      { title: "도메인", sort: (r) => r.domain, render: (r) => r.domain || "-" },
      { title: "IP", icon: "network", mono: true, nowrap: true, sort: (r) => r.ip, render: (r) => r.ip || "-" },
      { title: "시리얼", mono: true, sort: (r) => r.serial, render: (r) => r.serial || "-" },
      { title: "상위 호스트", sort: (row) => row.parent_asset_no, render: (row) => row.parent_asset_no
        ? <>{assetLink(`#/assets/${row.parent_asset_id}`, row.parent_asset_no)} {row.parent_hostname || ""}</>
        : row.vm_count ? badge(`VM ${row.vm_count}대`, "neutral") : "" },
      { title: "상태", sort: (row) => (ASSET_STATUS[row.status] || [row.status])[0], render: (row) => <>
        {badge(...(ASSET_STATUS[row.status] || [row.status]))}
        {row.match_by && <span className="muted" title="연결 근거"> {MATCH_LABELS[row.match_by]}</span>}{flagBadges(row.flags)}
      </> },
      { title: "", srTitle: "작업", nowrap: true, render: rowAction },
    ];
    return createElement(InventoryList, {
      icon: "assets", title: "자산", initialQuery: st.q, initialRows: first, columns,
      sortMemory: inventorySort,
      loadRows: (query) => api(`/v1/assets?${params(query)}`),
      applySearch: (query) => replaceQuery("#/assets", { ...st, q: query }),
      applyFilters: (patch, query) => setQuery("#/assets", { ...st, q: query.trim(), ...patch }),
      download: (query) => download(`/v1/assets?${withFormat(params(query))}`, "assets.csv"),
      searchLabel: "자산 검색", placeholder: "자산번호·호스트·IP·시리얼·도메인·담당자 검색",
      emptyMessage: "조건에 맞는 자산이 없습니다.",
      before: imported ? <p className="notice" role="status">CSV 자산 정보를 반영했습니다.</p>
        : saved ? <p className="notice" role="status">자산 정보를 저장했습니다.</p> : null,
      actions: <>{importBtn}{addBtn}</>,
      filters: (apply) => <>
        <GridSelect label="구분" ariaLabel="구분 필터" value={st.kind} onChange={(kind) => apply({ kind })}
          options={[["", "전체"], ["physical", "물리"], ["virtual", "VM"], ["container", "컨테이너"], ["unknown", "알 수 없음"]]} />
        <GridSelect label="상태" ariaLabel="상태 필터" value={st.status} onChange={(status) => apply({ status })}
          options={[["", "전체"], ["registered", "등록 자산"], ["linked", "연결됨"], ["uncollected", "미수집"], ["unregistered", "자산 미등록"], ["mismatch", "불일치"]]} />
      </>,
      renderContext: (query) => ({
        navigation: <nav className="asset-views" aria-label="자산 범위">
          {viewLink("전체", sum.assets + sum.unregistered, "", "전체 자산과 미등록 호스트")}
          {viewLink("등록 자산", sum.assets, "registered", "자산 대장")}
          {viewLink("연결됨", sum.linked, "linked", "수집 호스트와 연결")}
          {viewLink("미수집", sum.uncollected, "uncollected", "대장에만 있고 에이전트 수집이 없음")}
          {viewLink("자산 미등록", sum.unregistered, "unregistered", "수집됐지만 대장에 없음")}
          <a className="asset-kind-count" href="#/assets" title="대장 값, 미등록은 감지 값">물리 {sum.physical} / VM {sum.virtual}</a>
        </nav>,
        notice: (sum.kind_mismatch || sum.serial_mismatch || sum.ip_mismatch) ? <div className="notice">
          대장 값과 수집된 값이 다른 자산: 구분 {sum.kind_mismatch}건 · 시리얼 {sum.serial_mismatch}건 · IP {sum.ip_mismatch}건{" "}
          <a href={hashOf("#/assets", { ...st, q: query.trim(), status: "mismatch" })}>현재 조건의 불일치 보기</a>
        </div> : null,
      }),
      after: <>{adminNote()}<p className="hint">
        수집 호스트와의 연결은 시리얼 → 호스트명 → IP 순으로 자동 계산합니다(모호하면 연결하지 않음). 자동 연결이 안 되는 장비는 편집 화면에서 호스트를 직접 지정하세요.
      </p></>,
    });
  }

  async function assetDetail(id, q, alive) {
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
    const cveState = { sort: cveSort(q.get("asset_cve_sort")), q: q.get("asset_cve_q") || "", impact: q.get("asset_cve_impact") || "", page: Math.max(1, Number(q.get("page") || 1)) };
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
      asset_cve_sort: cveState.sort, asset_cve_q: cveState.q, asset_cve_impact: cveState.impact, page: cveState.page === 1 ? "" : cveState.page,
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
          <dt>마지막 수집</dt><dd>{hostDetail ? timeEl(hostDetail.host.last_snapshot_at) : "-"}</dd>
          <dt>마지막 통신</dt><dd>{hostDetail ? timeEl(hostDetail.host.last_seen) : "-"}</dd>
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
        asset_cve_sort: cveState.sort, asset_cve_q: cveState.q, asset_cve_impact: cveState.impact });
      const sourceRows = (hostDetail.source_freshness || []).filter((row) => row.source.startsWith("software."));
      const freshness = [
        { title: "수집기", render: (row) => row.source },
        { title: "상태", render: (row) => <>
          <span className={`badge ${row.state === "ok" ? "ok" : "err"}`}>{row.state === "ok" ? "성공" : "실패"}</span>
          {row.stale && <span className="badge warn">{row.last_success_at ? "자료가 오래됨" : "성공 기록 없음"}</span>}
        </> },
        { title: "마지막 성공", render: (row) => timeEl(row.last_success_at) },
        { title: "마지막 시도 / 오류", render: (row) => <>{timeEl(row.last_attempt_at)}
          {row.last_error && <span className="error-text"> · {row.last_error}</span>}</> },
      ];
      content = softwareSummaryError ? <div className="error" role="alert">설치 소프트웨어 요약을 불러오지 못했습니다: {errMsg(softwareSummaryError)}</div>
        : <>
          <HostSoftware summary={rows} hostId={hostId} role={getRole()} {...access} admin={isAdminSession()}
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
            onPreapprove={isAdminSession() ? (row, opener) => registerPreapproval(opener, render, row) : null} />
          <p className="table-note">업무용 앱과 분류 확인 필요 항목은 사용 승인을 신청할 수 있습니다. 분류 확인 필요 항목은 관리자가 업무용 앱으로 분류한 뒤 승인할 수 있습니다. 모든 설치 항목은 보안 조회에 포함됩니다.</p>
          <details className="asset-collection-details"><summary>소프트웨어 수집기 상태</summary>
            <SortableGrid frame={{ title: "수집기 상태", icon: "software" }} columns={freshness} rows={sourceRows}
              emptyMessage="소프트웨어 수집기별 성공 시각이 아직 없습니다. 다음 정상 수집 후 표시됩니다." />
          </details>
        </>;
    } else if (tabKey === "cves") {
      const searchRef = createRef();
      const stateHash = ({ q: term, impact, page, sort }) => ({
        return: back, tab: "cves", software_q: softwareState.q, software_category: softwareState.category,
        software_approval: softwareState.approval, software_impact: softwareState.impact,
        asset_cve_sort: sort, asset_cve_q: term, asset_cve_impact: impact, page: page === 1 ? "" : page,
      });
      const load = async (criteria) => {
        const params = cveParams({ ...criteria, host: detail.host_id });
        const result = await api(`/v1/vulnerabilities?${params}`);
        return { rows: result.items, total: result.total };
      };
      const detailHref = (row, status) => hashOf(`#/cves/${enc(row.cve_id)}`, { return: location.hash, host: detail.host_id, impact: status || "" });
      try {
        content = <CollectionGrid frame={{ title: "호스트 취약점", icon: "cves", as: "h2", count: null }}
          initial={cveState} initialResult={await load(cveState)} load={load} pageSize={50} options={vulnerabilityOptions} sortControl={cveSortControl}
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
    } else content = empty("알 수 없는 자산 상세 탭입니다.");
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
        <span><b>마지막 수집</b>{hostDetail ? compactKstTime(hostDetail.host.last_snapshot_at) : <span className="muted">미수집</span>}</span>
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

  async function assetForm(id, q, alive) {
    const explicitBack = returnHash(q);
    const back = explicitBack || "#/assets";
    const path = id ? `/v1/assets/${enc(id)}` : "/v1/assets";
    const getHost = (hostId) => api(`/v1/hosts/${enc(hostId)}`);
    const [physical, hosts, row, selectedHost] = await Promise.all([
      api("/v1/assets?kind=physical"), api("/v1/hosts"), id ? api(path) : null,
      !id && q.get("host") ? getHost(q.get("host")) : null,
    ]);
    const hardware = selectedHost?.hardware;
    const kindUnclear = !!selectedHost && !["physical", "virtual"].includes(hardware?.kind);
    const asset = row?.asset || (selectedHost ? {
      kind: kindUnclear ? "" : hardware.kind, serial: hardware?.serial || "",
      hostname: selectedHost.host.hostname, domain: hardware?.domain || "", host_id: selectedHost.host.host_id,
      ip: selectedHost.interfaces.flatMap((item) => item.addresses).map((address) => address.split("/")[0]).find((address) => !address.includes(":")) || "",
    } : {});
    let collected = null, collectionError = null;
    if (row?.host_id) {
      try { collected = await getHost(row.host_id); }
      catch (failure) { collectionError = failure; }
    }
    const detected = collected?.hardware;
    const title = id ? `자산 ${asset.asset_no}` : "자산 추가";
    return <AssetEditor asset={asset} title={title} back={back} backLabel={explicitBack ? "← 돌아가기" : "← 자산 목록"}
      kindUnclear={kindUnclear} hosts={hosts} physical={physical.filter((item) => item.asset && String(item.asset.id) !== String(id))}
      collected={collected} kindLabel={kindLabel} disabledReason={isAdmin() ? undefined : ADMIN_ONLY} errorMessage={errMsg}
      registerDraft={(isDirty) => {
        const guard = { hash: location.hash, isDirty };
        drafts.current = guard;
        return () => { if (drafts.current === guard) drafts.current = null; };
      }}
      getLatest={id ? () => api(path) : null}
      save={async (data, revision) => {
        await api(path, { method: id ? "PUT" : "POST", body: JSON.stringify({ ...data, ...(id ? { expected_revision: revision } : {}) }) });
        if (!alive()) return;
        drafts.current = null;
        const requested = q.get("success");
        const target = requested && /^#\//.test(requested) ? requested : back;
        const [targetPath, query] = target.split("?");
        const params = new URLSearchParams(query);
        params.set("saved", "1");
        location.hash = `${targetPath}?${params}`;
      }}
      remove={id ? async () => {
        await api(path, { method: "DELETE" });
        if (!alive()) return;
        drafts.current = null;
        location.hash = back;
      } : null}
      summary={row && <div className="panel"><dl className="kv">
        <dt>상태</dt><dd>{badge(...(ASSET_STATUS[row.status] || [row.status]))}{flagBadges(row.flags)}</dd>
        <dt>수집 호스트</dt><dd>{row.host_id ? <>
          <a href={`#/hosts/${enc(row.host_id)}`}>{row.hostname}</a> · 연결 근거: {MATCH_LABELS[row.match_by]}
        </> : <span className="muted">아직 연결된 수집 호스트가 없습니다</span>}</dd>
        {detected && <><dt>수집된 장비</dt><dd>
          {kindLabel(detected.kind)}{detected.virt ? ` (${detected.virt})` : ""} · {detected.vendor} {detected.model} · 시리얼 {detected.serial || "읽지 못함"}
        </dd></>}
        {collectionError && <div className="error full" role="alert">연결된 호스트의 비교 정보를 불러오지 못했습니다: {collectionError.message}. 자산 대장 입력과 저장은 계속할 수 있습니다.</div>}
        {row.vms?.length > 0 && <><dt>올라간 VM</dt><dd>{row.vms.map((vm) => <div key={vm.id}>
          <a href={`#/assets/${vm.id}`}>{vm.asset_no}</a> {vm.hostname || ""}
        </div>)}</dd></>}
      </dl></div>} />;
  }

  return { viewAssets };
}
