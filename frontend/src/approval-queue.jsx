import { FeedNotice } from "./vulnerabilities";
import { useEffect, useRef, useState } from "react";
import { GridBody, GridFrame, GridSearch, GridSelect, orderedRows, SortableGrid, SortSelect } from "./ui-table";
import { Icon } from "./workspace";

const base = "#/sw-requests";
const pageSize = 50;
const scopeLabels = { pending: "검토 대기", all: "전체", assigned: "내 검토", overdue: "기한 초과" };

function queueQuery(filters) {
  return {
    q: filters.q.trim(), host: filters.host.trim(), status: filters.status, security_impact: filters.security,
    scope: filters.scope, sort: filters.sort, direction: filters.direction, page: filters.page === 1 ? "" : filters.page,
  };
}

function getQueue(api, filters) {
  const args = queueQuery(filters);
  const params = new URLSearchParams({ page: String(filters.page), page_size: String(pageSize), scope: filters.scope });
  for (const key of ["q", "host", "status", "security_impact", "sort"]) {
    if (args[key]) params.set(key, args[key]);
  }
  if (filters.scope === "assigned") params.set("assigned_to_me", "true");
  if (filters.sort) params.set("direction", filters.direction);
  return api(`/v1/software-request-batches?${params}`);
}

export function RequestStartLinks() {
  return <>
    <a className="button-link" href="#/sw-requests/new">호스트에서 신청</a>
    <a className="button-link primary" href="#/sw-requests/new?view=software">SW 목록에서 신청</a>
  </>;
}

export function RequestHostPicker({ hosts, href, emptyMessage }) {
  const [query, setQuery] = useState("");
  const needle = query.trim().toLocaleLowerCase();
  const columns = [
    { title: "호스트", sort: (host) => host.hostname, render: (host) =>
      <a className="record-link" href={href(host)}>{host.hostname || host.host_id}</a> },
    { title: "자산번호", render: (host) => host.asset_no || "미등록" },
    { title: "운영체제", render: (host) => host.os_name || "미기록" },
  ];
  const matched = hosts.filter((host) => [host.hostname, host.host_id, host.asset_no]
    .some((value) => String(value || "").toLocaleLowerCase().includes(needle)));
  return <div className="list-workspace">
    <a href={base} className="back-link">← 호스트별 승인 요청</a>
    <SortableGrid frame={{ title: "신청할 호스트 선택", icon: "hosts", as: "h1", countUnit: "대" }}
      columns={columns} rows={matched} emptyMessage={hosts.length ? "검색 조건에 맞는 호스트가 없습니다." : emptyMessage}
      toolbar={<GridSearch label="신청할 호스트 검색" placeholder="호스트명·자산번호 검색" value={query} onChange={setQuery} />} />
    <p className="hint">사용할 호스트를 열고 신청할 소프트웨어를 선택하세요.</p>
  </div>;
}

export function ApprovalQueue({
  initialFilters, allowedScopes, personal, canSubmit, accessHint, api, errorMessage, hashOf, replaceQuery,
  requestStatuses, impacts, href, statusSummary, securitySummary, compactTime,
}) {
  const [filters, setFilters] = useState(initialFilters);
  const currentFilters = useRef(filters);
  const [search, setSearch] = useState(filters.q);
  const searchRef = useRef(null);
  const searchTimer = useRef(null);
  const [result, setResult] = useState({ items: [], total: 0, error: "", loading: true });
  const [hostInfo, setHostInfo] = useState(null);
  const [localSort, setLocalSort] = useState("");
  const query = queueQuery(filters);

  useEffect(() => {
    let active = true;
    setResult((previous) => ({ ...previous, loading: true, error: "" }));
    getQueue(api, filters).then((next) => {
      if (active) setResult({ ...next, loading: false, error: "" });
    }).catch((error) => {
      if (active) setResult({ items: [], total: 0, error: errorMessage(error), loading: false });
    });
    return () => { active = false; };
  }, [api, errorMessage, filters]);
  useEffect(() => {
    if (!filters.host) return;
    let active = true;
    api(`/v1/hosts/${encodeURIComponent(filters.host)}`)
      .then((host) => { if (active) setHostInfo(host); }).catch(() => { if (active) setHostInfo(null); });
    return () => { active = false; };
  }, [api, filters.host]);
  useEffect(() => () => clearTimeout(searchTimer.current), []);

  function apply(patch) {
    clearTimeout(searchTimer.current);
    const next = { ...currentFilters.current, ...patch, page: 1 };
    if (next.scope === "pending" && next.status) next.scope = "all";
    currentFilters.current = next;
    replaceQuery(base, queueQuery(next));
    setFilters(next);
  }

  const batchLink = (row, label) => <a href={href(row)} className="batch-queue-link" data-batch-id={String(row.id)}>{label}</a>;
  const columns = [
    { title: "호스트 / 자산", icon: "hosts", cls: "batch-queue-host", serverSort: "host",
      render: (row) => <span>{batchLink(row, row.host?.hostname || row.host_id)}
        <span className="batch-queue-sub">{row.host?.asset_no || "자산 미등록"}</span></span> },
    { title: "소프트웨어 수", cls: "batch-queue-items", align: "right", sort: (row) => row.item_count,
      render: (row) => `${Number(row.item_count) || 0}개` },
    { title: "진행 / 결과", cls: "batch-queue-status", serverSort: "status", render: (row) => <span className="batch-status">{statusSummary(row)}</span> },
    ...(personal ? [] : [{ title: "보안 영향 (참고)", cls: "batch-queue-security", render: (row) => <span className="batch-impact">{securitySummary(row)}</span> }]),
    { title: "요청자", cls: "batch-queue-requester", render: (row) => row.requester_name || "—" },
    { title: "검토자", cls: "batch-queue-reviewer", render: (row) => (row.assignees || []).join(", ") || "미배정" },
    { title: "처리 기한", cls: "batch-queue-due", serverSort: "due", render: (row) => compactTime(row.due_at) },
    { title: "요청 번호", cls: "batch-queue-number", serverSort: "batch_no", render: (row) => batchLink(row, row.batch_no) },
  ];
  const [localIndex, localDirection] = localSort.split(":");
  const direction = localSort ? (localDirection === "-1" ? "desc" : "asc") : filters.sort ? filters.direction : "asc";
  const sorted = localSort ? Number(localIndex) : columns.findIndex((column) => column.serverSort === (filters.sort || "due"));
  const rows = localSort ? orderedRows(result.items, columns[Number(localIndex)], Number(localDirection)) : result.items;
  const sortedValue = sorted < 0 ? "" : `${sorted}:${direction === "desc" ? -1 : 1}`;
  function changeSort(value) {
    const [index, dir] = value.split(":");
    const column = index !== "" ? columns[Number(index)] : null;
    if (column?.sort) setLocalSort(value);
    else {
      setLocalSort("");
      apply({ q: search, sort: column?.serverSort || "", direction: dir === "-1" ? "desc" : "asc" });
    }
  }
  function toggle(index) {
    const first = `${index}:1`;
    const reverse = `${index}:-1`;
    changeSort(sortedValue === first ? reverse : sortedValue === reverse && columns[index].sort ? "" : first);
  }

  function pageLink(next) {
    location.hash = hashOf(base, { ...query, page: next === 1 ? "" : next });
  }
  const label = hostInfo?.host?.hostname || hostInfo?.hostname || "선택한 호스트";
  const assetNo = hostInfo?.asset?.asset_no || hostInfo?.asset_no;
  const actions = <>
    {!personal && <a className="button-link" href="#/business-apps/allowlist">중앙 허용 목록</a>}
    {canSubmit && <RequestStartLinks />}
  </>;
  return <div className="workflow-page batch-queue-page list-workspace">
    <div className="page-heading"><h1><Icon name="sw-requests" />{personal ? "SW 사용 신청" : "호스트별 승인 요청"}</h1></div>
    {!personal && filters.security && <FeedNotice feeds={result.vulnerability_feeds} />}
    {accessHint && <p className="notice">{accessHint}</p>}
    <nav className="view-tabs" aria-label="승인 요청 범위">
      {allowedScopes.map((scope) => <a key={scope} className={scope === filters.scope ? "active" : undefined}
        data-scope={scope} aria-current={scope === filters.scope ? "page" : undefined}
        href={hashOf(base, { ...query, scope, status: "", page: "" })}>{scopeLabels[scope]}</a>)}
    </nav>
    <div className="batch-host-filter">
      {filters.host && <span className="table-filter-context" title={`host_id: ${filters.host}`}>
        호스트 범위: {label}{assetNo ? ` · 자산 ${assetNo}` : ""}{" "}
        <button type="button" className="link" aria-label="호스트 범위 해제" onClick={() => apply({ host: "", q: search })}>해제</button>
      </span>}
    </div>
    <GridFrame title="요청 목록" icon="sw-requests" actions={actions} toolbar={<>
        <SortSelect columns={columns} value={sortedValue} onChange={changeSort} label="표 정렬 기준" />
        <GridSelect label="요청 상태" ariaLabel="요청 상태 필터" value={filters.status}
          options={[["", "모든 상태"], ...Object.entries(requestStatuses).map(([value, [name]]) => [value, name])]}
          onChange={(status) => apply({ status, q: search })} />
        {!personal && <GridSelect label="보안 영향" ariaLabel="보안 영향 필터" value={filters.security}
          options={[["", "모든 보안 영향"], ...Object.entries(impacts).map(([value, [name]]) => [value, name])]}
          onChange={(security) => apply({ security, q: search })} />}
        <GridSearch label="승인 요청 검색" placeholder="호스트명·제품·요청자·요청 번호" value={search} inputRef={searchRef} onChange={(value) => {
          setSearch(value);
          clearTimeout(searchTimer.current);
          searchTimer.current = setTimeout(() => apply({ q: value }), 250);
        }} />
        <span className="table-toolbar-result" role="status" aria-live="polite">
          {result.loading ? "불러오는 중…" : result.error ? "조회 실패" : `전체 ${result.total}건`}
        </span>
        <button type="button" className="link table-filter-reset" onClick={() => {
          setSearch(""); apply({ q: "", status: "", security: "" }); searchRef.current.focus();
        }}>초기화</button>
    </>}>
      {result.error ? <div className="error" role="alert">{result.error}</div> : result.loading
        ? <p className="muted" role="status">승인 요청을 불러오는 중…</p>
        : <GridBody columns={columns} rows={rows} sortIndex={sorted} direction={direction} toggle={toggle}
          options={{ fixed: true, wrapClass: "batch-queue-grid", tableClass: "batch-queue-table", ariaLabel: "호스트별 승인 요청" }}
          emptyMessage="승인 요청이 없습니다." footer={<>
            {sorted >= 0 && <div className="more"><span className="muted" role="status">
              현재 페이지 {rows.length}건 표시 · {localSort ? "현재 페이지 안에서 정렬" : "전체 결과 기준 정렬"}
            </span></div>}
            <div className="pagination" role="group" aria-label="페이지 이동">
              <span className="muted" role="status">전체 {result.total}건 · {Math.min(result.total, (filters.page - 1) * pageSize + 1)}–{Math.min(result.total, filters.page * pageSize)}건 · {filters.page}페이지</span>
              <button type="button" disabled={filters.page === 1} onClick={() => pageLink(filters.page - 1)}>이전</button>
              <button type="button" disabled={filters.page * pageSize >= result.total} onClick={() => pageLink(filters.page + 1)}>다음</button>
            </div>
          </>} />}
    </GridFrame>
    <p className="table-note">SW 사용 승인은 취약점 판정과 별개입니다. 취약점은 <a href="#/cves">취약점 메뉴</a>에서 확인하세요.</p>
  </div>;
}
