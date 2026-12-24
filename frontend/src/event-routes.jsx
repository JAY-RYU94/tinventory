import { useId, useState } from "react";
import { eventColumns } from "./cells";
import { CollectionGrid } from "./collection-grid";
import { hostOptions } from "./host-groups";
import { EVENT_LABELS } from "./labels";
import { setQuery, withFormat } from "./navigation";
import { api, download } from "./session";
import { localMidnightUtc } from "./time";
import { GridSelect } from "./ui-table";

function EventHostFilter({ hosts, selected, apply }) {
  const id = useId();
  const options = hostOptions(hosts, "").slice(1).map(([key, name]) => {
    const suffix = ` (${key})`;
    return [key, name.endsWith(suffix) ? `${name.slice(0, -suffix.length)} (${key.slice(0, 8)})` : name];
  });
  const labels = new Map(options);
  const ids = new Map(options.map(([key, name]) => [name, key]));
  const initial = labels.get(selected) || selected;
  const [query, setQueryText] = useState(initial);
  const [invalid, setInvalid] = useState(false);
  function commit(value) {
    if (value === initial) return;
    const host = ids.get(value) || (labels.has(value) ? value : "");
    if (value && !host) {
      setInvalid(true);
      return;
    }
    apply({ host });
  }
  return <>
    <input id={id} type="text" list={`${id}-list`} aria-label="호스트 (이름으로 선택)" placeholder="호스트 이름" size={22}
      value={query} aria-invalid={invalid || undefined} aria-describedby={invalid ? `${id}-error` : undefined}
      onChange={(event) => { setQueryText(event.target.value); setInvalid(false); }}
      onBlur={(event) => commit(event.currentTarget.value.trim())}
      onKeyDown={(event) => { if (event.key === "Enter" && !event.nativeEvent.isComposing) commit(event.currentTarget.value.trim()); }} />
    <datalist id={`${id}-list`}>{options.map(([key, label]) => <option key={key} value={label} />)}</datalist>
    {invalid && <span className="field-error" role="alert" id={`${id}-error`}>목록에 없는 호스트입니다. 이름을 목록에서 고르세요.</span>}
  </>;
}

export async function viewEvents(_, q) {
  const base = "#/events";
  const state = { type: q.get("type") || "", host: q.get("host") || "", since: q.get("since") || "",
    page: Math.max(1, Number(q.get("page") || 1)), page_size: q.get("page_size") || q.get("limit") || "200" };
  const sizes = ["50", "100", "200"];
  if (!sizes.includes(state.page_size)) state.page_size = "200";
  const filters = new URLSearchParams();
  if (state.type) filters.set("type", state.type);
  if (state.host) filters.set("host", state.host);
  if (state.since) filters.set("since", localMidnightUtc(state.since));
  const params = new URLSearchParams([...filters, ["page", String(state.page)], ["page_size", state.page_size]]);
  const [result, hosts] = await Promise.all([api(`/v1/events?${params}`), api("/v1/hosts").catch(() => [])]);
  const navigate = (criteria) => setQuery(base, criteria);
  return <CollectionGrid frame={{ title: "변경 이력", icon: "events", countUnit: "건" }}
    initial={state} initialResult={{ rows: result.items, total: result.total }} pageSize={Number(state.page_size)}
    navigate={navigate} columns={eventColumns()} emptyMessage="변경 이력이 없습니다."
    download={() => download(`/v1/events?${withFormat(filters)}`, "events.csv")}
    filters={(criteria, go) => {
      const apply = (patch) => go({ ...patch, page: 1 });
      return <>
        <GridSelect label="유형" ariaLabel="이벤트 유형" value={criteria.type} onChange={(type) => apply({ type })}
          options={[["", "모든 유형"], ...Object.entries(EVENT_LABELS).map(([key, [label]]) => [key, label])]} />
        <EventHostFilter hosts={hosts} selected={criteria.host} apply={apply} />
        <label>이후<input type="date" defaultValue={criteria.since} onChange={(event) => apply({ since: event.target.value })} /></label>
        <GridSelect label="페이지 크기" value={criteria.page_size} onChange={(page_size) => apply({ page_size })}
          options={sizes.map((size) => [size, `${size}건`])} />
      </>;
    }} />;
}
