import { useEffect, useMemo, useRef, useState } from "react";
import { inventorySort } from "./screen-state";
import { GridFrame, GridSearch, SortableGrid } from "./ui-table";
import { Icon } from "./workspace";

export function InventoryList({
  icon, title, leading, sectionTitle, initialQuery, initialRows, searchLabel, placeholder, columns, emptyMessage,
  loadRows, applySearch, applyFilters, filters, download, actions, before, after, renderContext,
}) {
  const [query, setQuery] = useState(initialQuery);
  const [result, setResult] = useState({ rows: initialRows, error: "" });
  const queryRef = useRef(query);
  queryRef.current = query;
  const lastQuery = useRef(initialQuery.trim());
  const [exporting, setExporting] = useState(false);

  useEffect(() => {
    const term = query.trim();
    if (term === lastQuery.current) { applySearch(term); return; }
    let ignore = false;
    const timer = setTimeout(() => {
      applySearch(term);
      loadRows(term).then((rows) => {
        if (ignore) return;
        lastQuery.current = term;
        setResult({ rows, error: "" });
      }).catch((error) => {
        if (ignore) return;
        setResult((previous) => ({ ...previous, error: error.message }));
      });
    }, 250);
    return () => { ignore = true; clearTimeout(timer); };
  }, [applySearch, loadRows, query]);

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
    {controls}</>;
  return <div className="list-workspace">
    {before}
    {sectionTitle && <div className="page-heading"><h1><Icon name={icon} />{title}</h1></div>}
    {leading}
    {context?.navigation}
    {result.error ? <GridFrame {...frame} toolbar={toolbar}>
      <div className="error" role="alert">불러오지 못했습니다: {result.error}</div>
    </GridFrame> : <SortableGrid frame={frame} toolbar={toolbar} columns={columns} rows={rows}
      pageKey={lastQuery.current} sortMemory={inventorySort} emptyMessage={emptyMessage} />}
    {context?.notice}
    {after}
  </div>;
}
