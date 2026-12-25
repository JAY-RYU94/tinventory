import { useEffect, useMemo, useRef, useState } from "react";
import { number } from "./labels";
import { inventorySort } from "./screen-state";
import { GridSearch, SortableGrid } from "./ui-table";
import { Icon } from "./workspace";

export function InventoryList({
  icon, title, leading, sectionTitle, initialQuery, initialRows, searchLabel, placeholder, columns, emptyMessage,
  loadRows, applySearch, applyFilters, filters, download, actions, before, after, renderContext,
}) {
  const [query, setQuery] = useState(initialQuery);
  const [attempt, setAttempt] = useState(0);
  const [result, setResult] = useState({ rows: initialRows, term: initialQuery.trim(), attempt }); // 답과 그 답을 물은 검색어
  const queryRef = useRef(query);
  queryRef.current = query;
  const [exporting, setExporting] = useState(false);
  const term = query.trim();
  const asking = result.term !== term || result.attempt !== attempt;

  // 친 글자는 곧바로 주소에 남기고, 서버에는 입력이 멎은 뒤에 묻는다. 그 사이 화면을 옮겨도 검색어를 잃지 않는다.
  function search(value) {
    setQuery(value);
    applySearch(value.trim());
  }
  useEffect(() => {
    if (!asking) return undefined;
    let ignore = false;
    const settle = (answer) => { if (!ignore) setResult({ ...answer, term, attempt }); };
    const timer = setTimeout(() =>
      loadRows(term).then((rows) => settle({ rows }), (error) => settle({ rows: [], error: error.message })), 250);
    return () => { ignore = true; clearTimeout(timer); };
  }, [asking, attempt, loadRows, term]);

  const controls = useMemo(() => filters((patch) => applyFilters(patch, queryRef.current)), [applyFilters, filters]);
  const context = useMemo(() => renderContext?.(query), [renderContext, query]);
  const { rows, error } = result;
  // 답을 기다리는 동안에는 앞의 행을 그대로 둔다. 둘 행이 없으면 기다린다고만 한다. 앞의 검색어로 받은 0건은 지금 검색어의 결과가 아니다.
  const status = asking ? !rows.length && <p className="muted" role="status">불러오는 중…</p>
    : error && <div className="error" role="alert">불러오지 못했습니다: {error}{" "}
      <button type="button" onClick={() => setAttempt((count) => count + 1)}>다시 시도</button></div>;
  async function exportCsv() {
    setExporting(true);
    try { await download(queryRef.current); }
    catch (error) { alert(`내보내기 실패: ${error.message}`); }
    finally { setExporting(false); }
  }
  const frame = { icon, waiting: asking, title: sectionTitle || <>{title}{!status && <> <span className="list-count">({number(rows.length)})</span></>}</>,
    as: sectionTitle ? "h2" : "h1", count: sectionTitle && !status ? rows.length : null,
    actions: <><button type="button" disabled={exporting} onClick={exportCsv}>CSV 내보내기</button>{actions}</> };
  const toolbar = <><GridSearch label={searchLabel} placeholder={placeholder} value={query} onChange={search} />
    {controls}</>;
  return <div className="list-workspace">
    {before}
    {sectionTitle && <div className="page-heading"><h1><Icon name={icon} />{title}</h1></div>}
    {leading}
    {context?.navigation}
    <SortableGrid frame={frame} toolbar={toolbar} columns={columns} rows={rows} status={status}
      pageKey={result.term} sortMemory={inventorySort} emptyMessage={emptyMessage} />
    {context?.notice}
    {after}
  </div>;
}
