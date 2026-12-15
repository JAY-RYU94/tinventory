import { useEffect, useMemo, useRef, useState } from "react";
import { Icon } from "./workspace";
import { GridFrame, GridSearch, SortableGrid } from "./ui-table";

export function InventoryList({
  icon, title, leading, sectionTitle, initialQuery, initialRows, searchLabel, placeholder, columns, emptyMessage,
  loadRows, applySearch, applyFilters, filters, download, actions, before, after, renderContext, sortMemory,
}) {
  const [query, setQuery] = useState(initialQuery);
  const [result, setResult] = useState({ rows: initialRows, error: "" });
  const [pending, setPending] = useState(false);
  const [retry, setRetry] = useState(0);
  const queryRef = useRef(query);
  queryRef.current = query;
  const lastQuery = useRef(initialQuery.trim());
  const [exporting, setExporting] = useState(false);

  useEffect(() => {
    const term = query.trim();
    const cached = term === lastQuery.current;
    setPending(!cached);
    setResult((prev) => prev.error ? { ...prev, error: "" } : prev);
    if (cached) { applySearch(term); return; }
    let ignore = false;
    const timer = setTimeout(() => {
      applySearch(term);
      loadRows(term).then((rows) => {
        if (ignore) return;
        setPending(false);
        lastQuery.current = term;
        setResult({ rows, error: "" });
      }).catch((error) => {
        if (ignore) return;
        setPending(false);
        setResult((previous) => ({ ...previous, error: error.message }));
      });
    }, 250);
    return () => { ignore = true; clearTimeout(timer); };
  }, [applySearch, loadRows, query, retry]);

  const controls = useMemo(() => filters((patch) => applyFilters(patch, queryRef.current)), [applyFilters, filters]);
  const context = useMemo(() => renderContext?.(query), [renderContext, query]);
  const rows = result.rows;
  async function exportCsv() {
    setExporting(true);
    try { await download(queryRef.current); }
    catch (error) { alert(`내보내기 실패: ${error.message}`); }
    finally { setExporting(false); }
  }
  const frame = { icon, title: sectionTitle || <>{title} <span className="list-count">({rows.length})</span></>,
    as: sectionTitle ? "h2" : "h1", count: sectionTitle ? rows.length : null,
    actions: <><button type="button" disabled={exporting} onClick={exportCsv}>CSV 내보내기</button>{actions}</> };
  const toolbar = <><GridSearch label={searchLabel} placeholder={placeholder} value={query} onChange={setQuery} />
    {controls}{pending && <span role="status" className="muted">검색 중…</span>}</>;
  return <div className="list-workspace">
    {before}
    {sectionTitle && <div className="page-heading"><h1><Icon name={icon} />{title}</h1></div>}
    {leading}
    {context?.navigation}
    {result.error ? <GridFrame {...frame} toolbar={toolbar}>
      <div className="error" role="alert">불러오지 못했습니다. {result.error} <button type="button"
        onClick={() => setRetry((value) => value + 1)}>다시 시도</button></div>
    </GridFrame> : <SortableGrid frame={frame} toolbar={toolbar} columns={columns} rows={rows}
      pageKey={lastQuery.current} sortMemory={sortMemory} emptyMessage={emptyMessage} />}
    {context?.notice}
    {after}
  </div>;
}
