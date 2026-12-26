import { VersionStatus, versionViolation } from "./version-policy";
import { useState } from "react";
import { GridSearch, GridSelect, SortableGrid } from "./ui-table";

const pending = (row) => ["submitted", "reviewing", "needs_changes"].includes(row.request_status);
const tupleKey = (row) => JSON.stringify([row.source || "", row.name || "", row.arch || ""]);
export const requestableSoftware = (row) => ["business_app", "needs_review"].includes(row.category)
  && ((row.category === "business_app" && row.approval_status === "not_active")
    || (row.category === "needs_review" && row.approval_status === "classification_required"))
  && !row.has_pending && !pending(row);

const softwareOptions = {
  fixed: true, pinFirst: true, wrapClass: "software-grid", tableClass: "software-table",
  ariaLabel: "설치 소프트웨어 및 승인·취약점 상태", caption: "설치 소프트웨어",
};
const categories = {
  business_app: "업무용 앱", os_package: "OS 패키지",
  development_dependency: "개발 라이브러리·의존성", needs_review: "분류 확인 필요",
};
const approval = { active: "승인됨", not_active: "미승인", not_required: "대상 제외", classification_required: "분류 확인 필요" };
const dependencyScopes = { runtime: "실행", development: "개발", unknown: "범위 미확인" };
const impacts = { confirmed: 0, needs_review: 1, not_assessed: 2, no_observed_match: 3, not_affected: 4 };

export function softwareColumns({ hostId, role, detailHref, onPreapprove, requestLabel, impactLabel }) {
  const statusAccess = role === "admin" || role === "request";
  return [
    { title: "소프트웨어", cls: "software-name", sort: (row) => row.product_name || row.name,
      render: (row) => <a className="workflow-primary-link" href={detailHref?.(row) || `#/software/${encodeURIComponent(row.name)}`}>
        {row.product_name || row.name}
      </a> },
    { title: "설치 버전", cls: "software-version", sort: (row) => row.version, render: (row) => <>{row.version || "버전 미기록"}<VersionStatus row={row} /></> },
    { title: "출처", cls: "software-source", render: (row) => <span title={row.source || "출처 미기록"}>
      {row.source || "—"}{row.arch ? ` · ${row.arch}` : ""}
    </span> },
    { title: "의존 범위", cls: "software-scope", sort: (row) => row.dependency_scope || "",
      render: (row) => row.package_type === "library" ? dependencyScopes[row.dependency_scope] || "범위 미확인" : "—" },
    { title: "분류", cls: "software-category",
      render: (row) => row.category_label || categories[row.category] || row.category || "분류 확인 필요" },
    { title: "사용 승인", cls: "software-approval", sort: (row) => row.approval_status,
      render: (row) => row.centrally_allowed ? <span className="central-permission">중앙 사전 허용</span> : <>
        {approval[row.approval_status] || "확인 필요"}
        {onPreapprove && <button type="button" className="link inline-permission"
          aria-label={`${row.name} ${row.version} 중앙 사전 허용`}
          onClick={(event) => onPreapprove(row, event.currentTarget)}>사전 허용</button>}
      </> },
    { title: "요청 상태", cls: "software-request-state", sort: (row) => row.request_status,
      render: (row) => {
        if (row.request_status) {
          const href = row.batch_id ? `#/sw-requests/batches/${encodeURIComponent(row.batch_id)}`
            : row.request_id ? `#/sw-requests/${encodeURIComponent(row.request_id)}` : "";
          return href ? <a className="workflow-state-link" href={href}>{requestLabel(row.request_status)}</a>
            : <span className={`workflow-state request-${row.request_status}`}>{requestLabel(row.request_status)}</span>;
        }
        return statusAccess ? <span className="workflow-state">요청 없음</span>
          : <span className="workflow-state" title="요청 이력은 권한 범위에 따라 표시됩니다.">—</span>;
      } },
    { title: "취약점 영향", cls: "software-impact", sort: (row) => impacts[row.impact_status] ?? 5,
      render: (row) => {
        const label = impactLabel(row.impact_status);
        const state = row.impact_status === "confirmed" ? " is-confirmed" : "";
        if (!(row.impact_cve_count > 0)) return <span className={`workflow-impact${state}`}>{label}</span>;
        const params = new URLSearchParams({
          ...(hostId ? { host: hostId } : {}), product_source: row.source || "",
          product_name: row.name || "", product_arch: row.arch || "", product_version: row.version || "",
        });
        const count = `연결된 CVE ${row.impact_cve_count}건`;
        return <a className={`workflow-impact-link${state}`} href={`#/cves?${params}`} title={count} aria-label={`${label}, ${count}`}>{label}</a>;
      } },
  ];
}

export function HostSoftware({
  summary, summaryError, fallback, host, assetNo, hostId, role, requester, allowed, scopeMessage, admin,
  initialQuery, initialFilter, setLocation, detailHref, onPreapprove, requestLabel, impactLabel, openRequest, searchRef, assetView,
}) {
  const [query, setQuery] = useState(initialQuery);
  const [filter, setFilter] = useState(initialFilter);
  const [facets, setFacets] = useState(assetView?.initial || {});
  const [selected, setSelected] = useState(() => new Map());
  const [limitMessage, setLimitMessage] = useState("");
  const matching = (row, value) => value === "allowed" ? row.approval_status === "active"
    : value === "violation" ? versionViolation(row)
    : value === "requestable" ? requestableSoftware(row)
    : !value || row.category === value;
  const term = query.trim().toLocaleLowerCase("ko-KR");
  const filtered = summary ? summary.filter((row) =>
    matching(row, filter) && (!facets.category || row.category === facets.category)
    && (!facets.approval || row.approval_status === facets.approval)
    && (!facets.impact || row.impact_status === facets.impact)
    && [row.name, row.product_name, row.publisher, row.source, row.arch, row.version, assetView && row.category]
      .some((value) => String(value || "").toLowerCase().includes(term)))
    : fallback.filter((row) => row.name.toLowerCase().includes(term));
  function change(nextQuery, nextFilter, nextFacets = facets) {
    setQuery(nextQuery);
    setFilter(nextFilter);
    setFacets(nextFacets);
    setLocation(nextQuery.trim(), nextFilter, nextFacets);
  }
  function clearSelection() {
    setSelected(new Map());
    setLimitMessage("");
  }
  function toggle(row, checked) {
    setSelected((previous) => {
      const next = new Map(previous);
      if (checked && requestableSoftware(row) && next.size < 100) next.set(tupleKey(row), row);
      if (!checked) next.delete(tupleKey(row));
      return next;
    });
    setLimitMessage("");
  }
  function disabledReason(row) {
    if (row.centrally_allowed) return "중앙 사전 허용 항목으로 신청 없이 사용할 수 있습니다.";
    if (row.category === "os_package") return "OS 패키지는 사용 승인 요청 대상이 아닙니다.";
    if (row.category === "development_dependency") return "개발 라이브러리·의존성은 사용 승인 요청 대상이 아닙니다.";
    if (!["business_app", "needs_review"].includes(row.category)) return "제품 분류를 확인해야 요청할 수 있습니다.";
    if (row.approval_status === "active") return "현재 유효한 승인이 있습니다.";
    if (pending(row)) return admin ? "이 호스트에서 해당 제품의 요청을 처리하고 있습니다." : "진행 중인 본인 요청을 상세에서 보완·철회할 수 있습니다.";
    if (selected.size >= 100) return "한 번에 최대 100개까지 요청할 수 있습니다.";
    return "현재 승인 상태를 확인할 수 없습니다.";
  }
  const columns = summary ? softwareColumns({ hostId, role, detailHref, onPreapprove, requestLabel, impactLabel }) : [
    { title: "패키지", sort: (row) => row.name, render: (row) => <a href={detailHref(row)}>{row.name}</a> },
    { title: "버전", mono: true, sort: (row) => row.version, render: (row) => row.version || "-" },
    { title: "아키텍처", sort: (row) => row.arch, render: (row) => row.arch || "-" },
    { title: "출처", sort: (row) => row.source, render: (row) => row.source },
  ];
  if (summary && allowed) columns.unshift({
    title: "선택", cls: "software-select-column", render: (row) => {
      const key = tupleKey(row);
      const label = `${row.product_name || row.name} ${row.version || "버전 미기록"} 선택`;
      const checked = selected.has(key);
      const eligible = requestableSoftware(row) && (checked || selected.size < 100);
      return <label className="batch-selection-label">
        <input className="batch-selection-checkbox" type="checkbox" data-software-key={key} aria-label={label}
          checked={checked} disabled={!eligible} title={eligible ? undefined : disabledReason(row)}
          onChange={(event) => toggle(row, event.target.checked)} />
        <span className="sr-only">{label}</span>
      </label>;
    },
  });
  const selectionBar = summary && requester ? (shown) => {
    const keys = new Set(shown.map(tupleKey));
    const hidden = [...selected.keys()].filter((key) => !keys.has(key)).length;
    const candidates = [...new Map(shown.filter((row) => requestableSoftware(row) && !selected.has(tupleKey(row)))
      .map((row) => [tupleKey(row), row])).values()];
    return <div className="batch-selection-toolbar">
      <span className="batch-selection-count" role="status" aria-live="polite">
        선택 {selected.size}개 · 필터로 숨긴 항목 {hidden}개 · 한 번에 최대 100개
      </span>
      <div className="batch-selection-actions">
        <button type="button" data-batch-select-visible="" disabled={!allowed || !candidates.length || selected.size >= 100} onClick={() => {
          if (selected.size + candidates.length > 100) {
            setLimitMessage(`현재 화면의 항목을 모두 선택하면 100개를 넘습니다. 이미 ${selected.size}개를 선택했습니다. 필터를 좁히거나 개별 선택하세요.`);
            return;
          }
          setSelected(new Map([...selected, ...candidates.map((row) => [tupleKey(row), row])]));
          setLimitMessage("");
        }}>현재 화면에 보이는 항목 선택</button>
        <button type="button" data-batch-clear="" disabled={!allowed || !selected.size} onClick={clearSelection}>선택 해제</button>
        <button type="button" className="primary" data-batch-open-request="" disabled={!allowed || !selected.size}
          onClick={(event) => openRequest([...selected.values()], event.currentTarget, clearSelection)}>선택 항목 승인 요청</button>
      </div>
      <span className="batch-selection-limit" role="alert">{limitMessage}</span>
      <p className="batch-selection-note">여러 앱을 선택해 묶어서 또는 SW별로 신청할 수 있습니다. 중앙 사전 허용 항목은 자동으로 허용 목록에 표시됩니다.</p>
      {scopeMessage && <p className="batch-selection-scope" role="status">{scopeMessage}</p>}
    </div>;
  } : undefined;
  const assetControls = assetView && <>
    <GridSelect label="사용 승인" ariaLabel="사용 승인 필터" value={facets.approval}
      options={[["", "모든 승인 상태"], ...Object.entries(approval)]} onChange={(value) => change(query, filter, { ...facets, approval: value })} />
    <GridSelect label="취약점 영향" ariaLabel="취약점 영향 필터" value={facets.impact}
      options={assetView.impacts} onChange={(value) => change(query, filter, { ...facets, impact: value })} />
    <button type="button" className="link table-filter-reset" onClick={() => {
      change("", "", { category: "", approval: "", impact: "" });
      searchRef.current.focus();
    }}>초기화</button>
    <span className="table-toolbar-result" role="status" aria-live="polite">{filtered.length}개 표시 · 전체 {summary.length}개</span>
  </>;
  return <>
    {!assetView && <p className="asset-context-strip">호스트: {host}{assetNo ? ` · 자산 ${assetNo}` : " · 자산 미등록"}</p>}
    {assetView && <nav className="view-tabs" aria-label="설치 소프트웨어 분류">
      {[["", "전체"], ...Object.entries(categories)].map(([key, label]) =>
        <a key={key} href={assetView.href(query, { ...facets, category: key })} data-category={key}
          className={key === facets.category ? "active" : undefined} aria-current={key === facets.category ? "page" : undefined}
          onClick={(event) => { event.preventDefault(); change(query, filter, { ...facets, category: key }); }}>
          {label} {key ? summary.filter((row) => row.category === key).length : summary.length}
        </a>)}
    </nav>}
    {!assetView && summary && <div className="software-filter-bar" role="group" aria-label="호스트 소프트웨어 목록">
      {[["", "설치 전체"], ["allowed", "허용 목록"], ["requestable", "신청 대상"], ["violation", "버전 위반"], ["os_package", "OS 패키지"], ["development_dependency", "개발 의존성"]].map(([key, label]) => <button type="button" key={key}
        data-filter={key} aria-pressed={filter === key} onClick={() => change(query, key)}>
        {label}<span>{summary.filter((row) => matching(row, key)).length}</span>
      </button>)}
    </div>}
    {summaryError && <div className="error" role="alert">승인·취약점 요약을 불러오지 못했습니다. 기본 설치 목록을 표시합니다: {summaryError}</div>}
    <SortableGrid frame={{ title: "설치 항목", icon: "software" }} columns={columns} rows={filtered}
      beforeRows={selectionBar} options={summary ? softwareOptions : undefined}
      emptyMessage={summary ? "설치된 소프트웨어가 없습니다." : "일치하는 패키지가 없습니다."}
      toolbar={<><GridSearch label={assetView ? "설치 소프트웨어 검색" : "설치된 소프트웨어 검색"} placeholder="이름·버전·출처 검색" value={query}
        inputRef={searchRef} onChange={(next) => change(next, filter)} />{assetControls}</>} />
  </>;
}
