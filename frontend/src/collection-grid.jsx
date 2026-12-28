import { useCallback, useEffect, useRef, useState } from "react";
import { useFeedback } from "./form-controls";
import { HostGroups, orderGroups } from "./host-groups";
import { number } from "./labels";
import { Lazy } from "./lazy";
import { GridFrame, GridSearch, HostGroupSort, SortableGrid } from "./ui-table";
import { Icon } from "./workspace";

// itemsOf 가 있으면 rows 는 서버마다의 요약이고, 내용은 펼친 서버의 것만 받는다.
function GroupItems({ hostId, itemsOf, label, columns }) {
  const load = useCallback(() => itemsOf(hostId), [itemsOf, hostId]);
  return <Lazy what={`${label} 목록을`} load={load}>{(items) => <SortableGrid columns={columns} rows={items} />}</Lazy>;
}

function GroupedGrid({ frame, groups, rows, itemsOf, columns, toolbar, notice, status, emptyMessage }) {
  const [sort, setSort] = useState("");
  const byHost = new Map();
  for (const row of rows) {
    if (!byHost.has(row.host_id)) byHost.set(row.host_id, []);
    byHost.get(row.host_id).push(row);
  }
  const entries = [...byHost.values()].map((items) => ({
    host: items[0], items, count: groups.count?.(items) ?? items.length, preview: groups.preview?.(items),
  }));
  return <GridFrame count={rows.length} {...frame} toolbar={<>
    <HostGroupSort value={sort} onChange={setSort} />{toolbar}
  </>}>
    {status || notice}
    {!status && <HostGroups entries={orderGroups(entries, sort)} {...groups} emptyMessage={emptyMessage}
      renderGroup={({ host, items }, open, opened) => opened && (itemsOf
        ? <GroupItems hostId={host.host_id} itemsOf={itemsOf} label={groups.label} columns={columns} />
        : <SortableGrid columns={columns} rows={items} />)} />}
  </GridFrame>;
}

// shown 은 지금 보이는 행의 쪽이다. 조건을 바꾸고 답이 오기 전까지는 요청한 쪽(page)과 다르다.
// stale 은 total 이 지금 조건으로 센 수가 아니라는 뜻이다. 그 수로 넘기면 없는 쪽이 열린다.
export function Pagination({ page, shown = page, size, total, stale = false, navigate }) {
  const last = Math.max(1, Math.ceil(total / size));
  return <div className="pagination" role="group" aria-label="페이지 이동">
    <span className="muted" role="status">
      전체 {number(total)}건{shown <= last && total > 0 && ` · ${number((shown - 1) * size + 1)}–${number(Math.min(total, shown * size))}건`}{total > 0 && ` · ${shown}페이지`}
    </span>
    <button type="button" disabled={stale || page <= 1} onClick={() => navigate({ page: Math.min(page - 1, last) })}>이전</button>
    <button type="button" disabled={stale || page >= last} onClick={() => navigate({ page: page + 1 })}>다음</button>
  </div>;
}
// 처리하거나 삭제한 사이 목록이 짧아져 없어진 쪽을 열었을 때. '없습니다'라고만 하면 남은 항목이 없는 줄 안다.
export const emptyPageMessage = (total, emptyMessage) => total > 0 ? "이 페이지에는 표시할 항목이 없습니다. 이전 페이지로 이동하세요." : emptyMessage;

export function ExportButton({ label = "CSV 내보내기", run }) {
  const [busy, setBusy] = useState(false);
  return <button type="button" disabled={busy} onClick={async () => {
    setBusy(true);
    try { await run(); }
    catch (failure) { alert(`내보내기 실패: ${failure.message}`); }
    finally { setBusy(false); }
  }}>{busy ? "CSV 준비 중…" : label}</button>;
}

export function CollectionGrid({
  frame, title, titleClass, tabs, summary, before, after, initial, initialResult, columns, groups, filters, notice,
  load, replace, navigate, search, download, downloadLabel, emptyMessage, pageSize, sortControl, sortLabel, options,
}) {
  const [criteria, setCriteria] = useState(() => initialResult.page == null ? initial : { ...initial, page: initialResult.page });
  const [result, setResult] = useState(initialResult);
  const [query, setQuery] = useState(initial.q || "");
  const [failure, setFailure] = useState(null); // 실패한 조회의 문구와 그 조회(criteria, revision)
  const [revision, setRevision] = useState(0);
  const [notify, feedback] = useFeedback();
  const lastLoaded = useRef({ criteria, revision: 0 });

  function apply(patch) {
    const next = { ...criteria, ...patch };
    setCriteria(next);
    replace?.(next);
  }
  // 치는 칸은 apply 로 제자리에서 바꾼다. go 로 화면을 새로 그리면 다음 칸에 이어서 치던 글자를 잃는다.
  const go = (patch) => navigate ? navigate({ ...criteria, ...patch }) : apply(patch);
  const refresh = () => setRevision((value) => value + 1);
  const searchFor = (q, patch) => apply({ q, ...(pageSize ? { page: 1 } : {}), ...patch });
  const resetSearch = (patch) => {
    setQuery("");
    searchFor("", patch);
  };

  useEffect(() => {
    const loaded = lastLoaded.current;
    if (loaded.criteria === criteria && loaded.revision === revision) return;
    let ignore = false;
    // 친 글자는 곧바로 조건과 주소에 남고, 서버에는 입력이 멎은 뒤에 묻는다. 그 사이 화면을 옮겨도 검색어를 잃지 않는다.
    const timer = setTimeout(() => load(criteria).then((next) => {
      if (ignore) return;
      const normalized = next.page == null || next.page === criteria.page ? criteria : { ...criteria, page: next.page };
      lastLoaded.current = { criteria: normalized, revision };
      setResult(next);
      setFailure(null);
      if (normalized !== criteria) {
        setCriteria(normalized);
        replace?.(normalized);
      }
    }).catch(({ message }) => {
      if (!ignore) setFailure({ message, criteria, revision });
    }), criteria.q === loaded.criteria.q ? 0 : 250);
    return () => { ignore = true; clearTimeout(timer); };
  }, [criteria, load, replace, revision]);

  // 지금 보이는 행을 받은 조회. 행을 설명하는 것(notice, options)은 물은 조건이 아니라 이것으로 그린다.
  const { criteria: shown, revision: seen } = lastLoaded.current;
  const failed = failure?.criteria === criteria && failure.revision === revision;
  const waiting = !failed && (shown !== criteria || seen !== revision);
  // 답을 기다리는 동안에는 앞의 행을 그대로 둔다. 둘 행이 없으면 기다린다고만 한다. 앞의 조건으로 받은 0건은 지금 조건의 결과가 아니다.
  const status = failed ? <div className="error" role="alert">{failure.message} <button type="button" onClick={refresh}>다시 시도</button></div>
    : waiting && (failure || !result.rows.length) ? <p className="muted" role="status">불러오는 중…</p> : null;
  const tools = <>
    {search && <GridSearch {...search} value={query} onChange={(value) => {
      setQuery(value);
      if (value.trim() !== criteria.q.trim()) searchFor(value.trim());
    }} />}
    {filters?.(criteria, go, apply, status ? { ...result, total: null } : result, resetSearch)}
  </>;
  const actions = typeof frame.actions === "function" ? frame.actions({ criteria, refresh, resetSearch, notify }) : frame.actions;
  const heading = { waiting, count: status ? null : result.count ?? result.total ?? result.rows.length, ...frame,
    as: frame.as || (title ? "h2" : "h1"), actions: <>
      {actions}
      {download && <ExportButton label={downloadLabel} run={() => download(criteria)} />}
    </> };
  const resolvedColumns = typeof columns === "function" ? columns(refresh, notify) : columns;
  const nothing = typeof emptyMessage === "function" ? emptyMessage(criteria, result) : emptyMessage;
  const pager = pageSize && <Pagination page={criteria.page} shown={shown.page} size={pageSize} total={result.total}
    stale={Object.keys(criteria).some((key) => key !== "page" && criteria[key] !== shown[key])} navigate={go} />;
  return <div className="list-workspace">
    {typeof before === "function" ? before(result, criteria, go) : before}
    {title && <div className="page-heading"><h1 className={titleClass}><Icon name={frame.icon} />{title}</h1></div>}
    {tabs}
    {summary}
    {groups ? <GroupedGrid frame={heading} groups={groups} rows={result.rows} itemsOf={result.itemsOf} columns={resolvedColumns} toolbar={tools}
      notice={notice?.(result.rows, shown, apply)} status={status} emptyMessage={nothing} /> :
      <SortableGrid frame={heading} columns={resolvedColumns} rows={result.rows} toolbar={tools}
        options={typeof options === "function" ? options(shown, result) : options}
        beforeRows={(rows) => notice?.(rows, shown, apply, { refresh, notify })}
        sortControl={sortControl?.(criteria, apply)} sortLabel={sortLabel}
        emptyMessage={emptyPageMessage(result.total, nothing)} footer={pager} pageKey={shown.q} status={status} />}
    {feedback}
    {typeof after === "function" ? after(result) : after}
  </div>;
}
