import { useEffect, useRef, useState } from "react";
import { RequestStartLinks, SubmitAccessNote } from "./approval-actions";
import { batchStatusSummary, ImpactCounts } from "./approval-detail";
import { emptyPageMessage, Pagination } from "./collection-grid";
import { IMPACT_STATUS, labelOptions, number, REQUEST_STATUS } from "./labels";
import { FilterChip } from "./list-controls";
import { enc, hashOf, replaceQuery } from "./navigation";
import { api, canSubmitSoftware, errMsg, session } from "./session";
import { deadlineEl } from "./time";
import { GridBody, GridFrame, GridSearch, GridSelect, orderedRows, SortSelect } from "./ui-table";
import { FeedNotice } from "./vulnerability-feeds";
import { Icon } from "./workspace";

const base = "#/sw-requests";
const pageSize = 50;
const scopeLabels = { pending: "검토 대기", all: "전체", assigned: "내 검토", overdue: "기한 초과" };
export const requestStatuses = [["", "모든 상태"], ...labelOptions(REQUEST_STATUS)];
export const securityImpacts = [["", "모든 보안 영향"], ...labelOptions(IMPACT_STATUS)];

export const queueTitle = () => (session.assigned ? "SW 사용 신청" : "호스트별 승인 요청");

// 담당자에게는 취약점 판정을 보이지 않는다. 신청할지는 업무에 필요한지로 정하고, 판정은 취약점 메뉴에 있다.
export function queueColumns(href) {
  const batchLink = (row, label) => <a href={href(row)} className="batch-queue-link" data-batch-id={String(row.id)}>{label}</a>;
  return [
    { title: "호스트 / 자산", icon: "hosts", cls: "batch-queue-host", serverSort: "host",
      render: (row) => <span>{batchLink(row, row.host.hostname || row.host_id)}
        <span className="batch-queue-sub">{row.host.deleted ? "삭제된 호스트" : row.host.asset_no || "자산 미등록"}</span></span> },
    { title: "소프트웨어 수", cls: "batch-queue-items", align: "right", sort: (row) => row.item_count,
      render: (row) => `${Number(row.item_count) || 0}개` },
    { title: "진행 / 결과", cls: "batch-queue-status", serverSort: "status", render: (row) => <span className="batch-status">{batchStatusSummary(row)}</span> },
    ...(session.assigned ? [] : [{ title: "보안 영향 (참고)", cls: "batch-queue-security",
      render: (row) => <ImpactCounts counts={row.security_impact_counts} shown={2} /> }]),
    { title: "요청자", cls: "batch-queue-requester", render: (row) => row.requester_name || "—" },
    { title: "검토자", cls: "batch-queue-reviewer", render: (row) => (row.assignees || []).join(", ") || "미배정" },
    { title: "처리 기한", cls: "batch-queue-due", serverSort: "due", render: (row) => deadlineEl(row.due_at) },
    { title: "요청 번호", cls: "batch-queue-number", serverSort: "batch_no", render: (row) => batchLink(row, row.batch_no) },
  ];
}

function queueQuery(filters) {
  return {
    q: filters.q.trim(), host: filters.host.trim(), status: filters.status, security_impact: filters.security,
    scope: filters.scope, sort: filters.sort, direction: filters.sort && filters.direction, page: filters.page === 1 ? "" : filters.page,
  };
}

function getQueue(filters) {
  const args = queueQuery(filters);
  const params = new URLSearchParams({ page: String(filters.page), page_size: String(pageSize), scope: filters.scope });
  for (const key of ["q", "host", "status", "security_impact", "sort"]) {
    if (args[key]) params.set(key, args[key]);
  }
  if (filters.scope === "assigned") params.set("assigned_to_me", "true");
  if (filters.sort) params.set("direction", filters.direction);
  return api(`/v1/software-request-batches?${params}`);
}

export function ApprovalQueue({ initialFilters, allowedScopes, href }) {
  const [filters, setFilters] = useState(initialFilters);
  const loadedSearch = useRef(filters.q);
  const searchRef = useRef(null);
  const [result, setResult] = useState({ items: [], total: 0 });
  const loading = result.filters !== filters; // 앞의 조건으로 받은 답은 지금 조건의 결과로 보이지 않게 한다
  const [hostInfo, setHostInfo] = useState(null);
  const [localSort, setLocalSort] = useState("");
  const query = queueQuery(filters);

  useEffect(() => {
    let active = true;
    // 친 글자는 곧바로 주소에 남기고, 서버에는 입력이 멎은 뒤에 묻는다.
    const timer = setTimeout(() => {
      getQueue(filters).then((next) => {
        if (!active) return;
        loadedSearch.current = filters.q;
        setResult({ ...next, filters });
      }).catch((error) => {
        if (active) setResult({ items: [], total: 0, error: errMsg(error), filters });
      });
    }, filters.q === loadedSearch.current ? 0 : 250);
    return () => { active = false; clearTimeout(timer); };
  }, [filters]);
  useEffect(() => {
    if (!filters.host) return;
    let active = true;
    api(`/v1/hosts/${enc(filters.host)}`)
      .then((host) => { if (active) setHostInfo(host); }).catch(() => { if (active) setHostInfo(null); });
    return () => { active = false; };
  }, [filters.host]);

  function apply(patch) {
    const next = { ...filters, ...patch, page: 1 };
    if (next.scope === "pending" && next.status) next.scope = "all";
    replaceQuery(base, queueQuery(next));
    setFilters(next);
  }

  const columns = queueColumns(href);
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
      apply({ sort: column?.serverSort || "", direction: dir === "-1" ? "desc" : "asc" });
    }
  }
  function toggle(index) {
    const first = `${index}:1`;
    const reverse = `${index}:-1`;
    changeSort(sortedValue === first ? reverse : sortedValue === reverse && columns[index].sort ? "" : first);
  }

  const label = hostInfo?.host?.hostname || hostInfo?.hostname || "선택한 호스트";
  const assetNo = hostInfo?.asset?.asset_no || hostInfo?.asset_no;
  const actions = <>
    {session.assigned ? <a className="button-link" href="#/business-apps/expiring">곧 끝나는 승인</a>
      : <a className="button-link" href="#/business-apps/allowlist">중앙 허용 목록</a>}
    {canSubmitSoftware() && <RequestStartLinks />}
  </>;
  return <div className="workflow-page batch-queue-page list-workspace">
    <div className="page-heading"><h1><Icon name="sw-requests" />{queueTitle()}</h1></div>
    <SubmitAccessNote />
    {filters.security && result.vulnerability_feeds && <FeedNotice feeds={result.vulnerability_feeds} />}
    <nav className="view-tabs" aria-label="승인 요청 범위">
      {allowedScopes.map((scope) => <a key={scope} className={scope === filters.scope ? "active" : undefined}
        data-scope={scope} aria-current={scope === filters.scope ? "page" : undefined}
        href={hashOf(base, { ...query, scope, status: "", page: "" })}>{scopeLabels[scope]}</a>)}
    </nav>
    <GridFrame title="요청 목록" icon="sw-requests" actions={actions} waiting={loading} toolbar={<>
        <SortSelect columns={columns} value={sortedValue} onChange={changeSort} label="표 정렬 기준" />
        <GridSelect label="요청 상태" ariaLabel="요청 상태 필터" value={filters.status}
          options={requestStatuses}
          onChange={(status) => apply({ status })} />
        {!session.assigned && <GridSelect label="보안 영향" ariaLabel="보안 영향 필터" value={filters.security}
          options={securityImpacts}
          onChange={(security) => apply({ security })} />}
        <GridSearch label="승인 요청 검색" placeholder="호스트·제품·요청자·번호" value={filters.q} inputRef={searchRef}
          onChange={(q) => apply({ q })} />
        {filters.host && <FilterChip text={`호스트: ${label}${assetNo ? ` · 자산 ${assetNo}` : ""}`} label="호스트"
          onRemove={() => { apply({ host: "" }); searchRef.current.focus(); }} />}
        <span className="table-toolbar-result" role="status" aria-live="polite">
          {loading ? "불러오는 중…" : result.error ? "조회 실패" : `전체 ${number(result.total)}건`}
        </span>
        <button type="button" className="link table-filter-reset" onClick={() => {
          apply({ q: "", status: "", security: "" }); searchRef.current.focus();
        }}>초기화</button>
    </>}>
      {loading ? <p className="muted" role="status">승인 요청을 불러오는 중…</p>
        : result.error ? <div className="error" role="alert">{result.error}{" "}
          <button type="button" onClick={() => setFilters({ ...filters })}>다시 시도</button></div>
        : <GridBody columns={columns} rows={rows} sortIndex={sorted} direction={direction} toggle={toggle}
          options={{ fixed: true, wrapClass: "batch-queue-grid", tableClass: "batch-queue-table", ariaLabel: "호스트별 승인 요청" }}
          emptyMessage={emptyPageMessage(result.total, "조건에 맞는 승인 요청이 없습니다.")} footer={<>
            {sorted >= 0 && <div className="more"><span className="muted" role="status">
              현재 페이지 {rows.length}건 표시 · {localSort ? "현재 페이지 안에서 정렬" : "전체 결과 기준 정렬"}
            </span></div>}
            <Pagination page={filters.page} size={pageSize} total={result.total}
              navigate={({ page }) => { location.hash = hashOf(base, { ...query, page: page === 1 ? "" : page }); }} />
          </>} />}
    </GridFrame>
    <p className="table-note">SW 사용 승인은 취약점 판정과 별개입니다. 취약점은 <a href="#/cves">취약점 메뉴</a>에서 확인하세요.
      {" "}{session.assigned ? "상태" : "상태·보안"} 필터는 요청한 소프트웨어 중 하나라도 조건에 맞으면 해당 요청을 표시합니다.</p>
  </div>;
}
