import { useEffect, useMemo, useRef, useState } from "react";
import { number } from "./labels";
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
  const lastQuery = useRef(initialQuery.trim()); // 지금 보이는 행의 검색어. 실패했으면 null 이라 같은 검색어도 다시 묻는다
  const [attempt, setAttempt] = useState(0);
  const [exporting, setExporting] = useState(false);

  // 친 글자는 곧바로 주소에 남기고, 서버에는 입력이 멎은 뒤에 묻는다. 그 사이 화면을 옮겨도 검색어를 잃지 않는다.
  function search(value) {
    setQuery(value);
    applySearch(value.trim());
  }
  useEffect(() => {
    const term = query.trim();
    if (term === lastQuery.current) return;
    let ignore = false;
    const timer = setTimeout(() => {
      loadRows(term).then((rows) => {
        if (ignore) return;
        lastQuery.current = term;
        setResult({ rows, error: "" });
      }).catch((error) => {
        if (ignore) return;
        lastQuery.current = null;
        setResult((previous) => ({ ...previous, error: error.message }));
      });
    }, 250);
    return () => { ignore = true; clearTimeout(timer); };
  }, [attempt, loadRows, query]);

  const controls = useMemo(() => filters((patch) => applyFilters(patch, queryRef.current)), [applyFilters, filters]);
  const context = useMemo(() => renderContext?.(query), [renderContext, query]);
  const rows = result.rows;
  async function exportCsv() {
    setExporting(true);
    try { await download(queryRef.current); }
    catch (error) { alert(`내보내기 실패: ${error.message}`); }
    finally { setExporting(false); }
  }
  const frame = { icon, title: sectionTitle || <>{title} <span className="list-count">({number(rows.length)})</span></>,
    as: sectionTitle ? "h2" : "h1", count: sectionTitle ? rows.length : null,
    actions: <><button type="button" disabled={exporting} onClick={exportCsv}>CSV 내보내기</button>{actions}</> };
  const toolbar = <><GridSearch label={searchLabel} placeholder={placeholder} value={query} onChange={search} />
    {controls}</>;
  return <div className="list-workspace">
    {before}
    {sectionTitle && <div className="page-heading"><h1><Icon name={icon} />{title}</h1></div>}
    {leading}
    {context?.navigation}
    {result.error ? <GridFrame {...frame} toolbar={toolbar}>
      <div className="error" role="alert">불러오지 못했습니다: {result.error}{" "}
        <button type="button" onClick={() => setAttempt((count) => count + 1)}>다시 시도</button></div>
    </GridFrame> : <SortableGrid frame={frame} toolbar={toolbar} columns={columns} rows={rows}
      pageKey={lastQuery.current} sortMemory={inventorySort} emptyMessage={emptyMessage} />}
    {context?.notice}
    {after}
  </div>;
}
