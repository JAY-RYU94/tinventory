import { useEffect, useRef, useState } from "react";
import { useFeedback } from "./form-controls";
import { HostGroups, orderGroups } from "./host-groups";
import { GridFrame, GridSearch, HostGroupSort, SortableGrid } from "./ui-table";
import { Icon } from "./workspace";

function GroupedGrid({ frame, groups, rows, columns, toolbar, notice, error }) {
  const [sort, setSort] = useState("");
  const byHost = new Map();
  for (const row of rows) {
    if (!byHost.has(row.host_id)) byHost.set(row.host_id, []);
    byHost.get(row.host_id).push(row);
  }
  const entries = [...byHost.values()].map((items) => ({
    host: items[0], items, count: items.length, preview: groups.preview?.(items),
  }));
  return <GridFrame count={rows.length} {...frame} toolbar={<>
    <HostGroupSort value={sort} onChange={setSort} />{toolbar}
  </>}>
    {error || notice}
    {!error && <HostGroups entries={orderGroups(entries, sort)} {...groups}
      renderGroup={({ items }) => <SortableGrid columns={columns} rows={items} />} />}
  </GridFrame>;
}

function Pagination({ page, size, total, navigate }) {
  return <div className="pagination" role="group" aria-label="페이지 이동">
    <span className="muted" role="status">
      전체 {total}건{total > 0 && <> · {Math.min(total, (page - 1) * size + 1)}–{Math.min(total, page * size)}건 · {page}페이지</>}
    </span>
    <button type="button" disabled={page <= 1} onClick={() => navigate({ page: page - 1 })}>이전</button>
    <button type="button" disabled={page * size >= total} onClick={() => navigate({ page: page + 1 })}>다음</button>
  </div>;
}

export function CollectionGrid({
  frame, title, titleClass, tabs, summary, before, after, initial, initialResult, columns, groups, filters, notice,
  load, replace, navigate, search, download, downloadLabel = "CSV 내보내기", emptyMessage, pageSize, sortMemory, sortControl, sortLabel, options,
}) {
  const [criteria, setCriteria] = useState(() => initialResult.page == null ? initial : { ...initial, page: initialResult.page });
  const [result, setResult] = useState(initialResult);
  const [query, setQuery] = useState(initial.q || "");
  const [error, setError] = useState("");
  const [exporting, setExporting] = useState(false);
  const [revision, setRevision] = useState(0);
  const [notify, feedback] = useFeedback();
  const lastLoaded = useRef({ criteria, revision: 0 });
  const trimmed = query.trim();

  function apply(patch) {
    const next = { ...criteria, ...(search ? { q: trimmed } : {}), ...patch };
    setCriteria(next);
    replace?.(next);
  }
  const go = (patch) => navigate ? navigate({ ...criteria, ...(search ? { q: trimmed } : {}), ...patch }) : apply(patch);
  const refresh = () => setRevision((value) => value + 1);
  const resetSearch = (patch = {}) => {
    setQuery("");
    apply({ q: "", ...(pageSize ? { page: 1 } : {}), ...patch });
  };
  useEffect(() => {
    if (!search || trimmed === (criteria.q || "").trim()) return;
    const timer = setTimeout(() => apply({ q: trimmed, ...(pageSize ? { page: 1 } : {}) }), 250);
    return () => clearTimeout(timer);
  }, [criteria, pageSize, search, trimmed]);

  useEffect(() => {
    if (lastLoaded.current.criteria === criteria && lastLoaded.current.revision === revision) return;
    let ignore = false;
    load(criteria).then((next) => {
      if (ignore) return;
      const normalized = next.page == null || next.page === criteria.page ? criteria : { ...criteria, page: next.page };
      lastLoaded.current = { criteria: normalized, revision };
      setResult(next);
      setError("");
      if (normalized !== criteria) {
        setCriteria(normalized);
        replace?.(normalized);
      }
    }).catch((failure) => {
      if (!ignore) setError(failure.message);
    });
    return () => { ignore = true; };
  }, [criteria, load, replace, revision]);

  async function exportCsv() {
    setExporting(true);
    try { await download({ ...criteria, ...(search ? { q: trimmed } : {}) }); }
    catch (failure) { alert(`내보내기 실패: ${failure.message}`); }
    finally { setExporting(false); }
  }

  const tools = <>
    {search && <GridSearch {...search} value={query} onChange={setQuery} />}
    {filters?.(criteria, go, apply, result, resetSearch)}
  </>;
  const actions = typeof frame.actions === "function" ? frame.actions({ refresh, resetSearch, notify }) : frame.actions;
  const heading = { count: result.count ?? result.total ?? result.rows.length, ...frame,
    as: frame.as || (title ? "h2" : "h1"), actions: <>
      {actions}
      {download && <button type="button" disabled={exporting || (search && trimmed !== (criteria.q || "").trim())}
        onClick={exportCsv}>{exporting ? "CSV 준비 중…" : downloadLabel}</button>}
    </> };
  const resolvedColumns = typeof columns === "function" ? columns(refresh, criteria, notify) : columns;
  const errorView = error ? <div className="error" role="alert">{error} <button type="button" onClick={refresh}>다시 시도</button></div> : null;
  const pager = pageSize && <Pagination page={criteria.page} size={pageSize} total={result.total} navigate={go} />;
  return <div className="list-workspace">
    {typeof before === "function" ? before(criteria, apply) : before}
    {title && <div className="page-heading"><h1 className={titleClass}><Icon name={frame.icon} />{title}</h1></div>}
    {tabs}
    {summary}
    {groups ? <GroupedGrid frame={heading} groups={groups} rows={result.rows} columns={resolvedColumns} toolbar={tools}
      notice={notice?.(result.rows, criteria, apply)} error={errorView} /> :
      <SortableGrid frame={heading} columns={resolvedColumns} rows={result.rows} toolbar={tools} sortMemory={sortMemory} options={typeof options === "function" ? options(criteria, result) : options}
        sortControl={sortControl?.(criteria, apply)} sortLabel={sortLabel}
        emptyMessage={emptyMessage} footer={pager} pageKey={criteria.q} status={errorView} />}
    {feedback}
    {typeof after === "function" ? after(result) : after}
  </div>;
}
