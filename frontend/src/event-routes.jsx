import { useId, useState } from "react";
import { eventColumns } from "./cells";
import { CollectionGrid } from "./collection-grid";
import { hostOptions } from "./host-groups";
import { EVENT_LABELS, labelOptions } from "./labels";
import { DateFilter, nothingInPeriod } from "./list-controls";
import { optionFrom, pageNumber, replaceQuery, setQuery, withFormat } from "./navigation";
import { serverSortControl, sortFrom } from "./server-sort";
import { api, download } from "./session";
import { localMidnightUtc } from "./time";
import { GridSelect } from "./ui-table";

const base = "#/events";
const columns = eventColumns();
const types = [["", "모든 유형"], ...labelOptions(EVENT_LABELS)];
const sizes = ["50", "100", "200"];

function EventHostFilter({ hosts, selected, apply }) {
  const id = useId();
  const options = hostOptions(hosts ?? [], "").slice(1).map(([key, name]) => {
    const suffix = ` (${key})`;
    return [key, name.endsWith(suffix) ? `${name.slice(0, -suffix.length)} (${key.slice(0, 8)})` : name];
  });
  const labels = new Map(options);
  const ids = new Map(options.map(([key, name]) => [name, key]));
  const applied = labels.get(selected) || selected;
  const [query, setQueryText] = useState(applied);
  const [invalid, setInvalid] = useState(false);
  function commit(value) {
    if (value === applied) return;
    const host = ids.get(value) || (labels.has(value) ? value : "");
    if (value && !host) {
      setInvalid(true);
      return;
    }
    setQueryText(labels.get(host) || "");
    apply({ host });
  }
  return <>
    <input id={id} type="text" list={`${id}-list`} aria-label="호스트 (이름으로 선택)" placeholder="호스트 이름" size={22}
      value={query} aria-invalid={invalid || undefined} aria-describedby={invalid ? `${id}-error` : undefined}
      onChange={(event) => { setQueryText(event.target.value); setInvalid(false); }}
      onBlur={(event) => commit(event.currentTarget.value.trim())}
      onKeyDown={(event) => { if (event.key === "Enter" && !event.nativeEvent.isComposing) commit(event.currentTarget.value.trim()); }} />
    <datalist id={`${id}-list`}>{options.map(([key, label]) => <option key={key} value={label} />)}</datalist>
    {invalid && <span className="field-error" role="alert" id={`${id}-error`}>{hosts ? "목록에 없는 호스트입니다. 이름을 목록에서 고르세요."
      : "호스트 목록을 받지 못해 이름으로 찾을 수 없습니다. 화면을 새로 고치세요."}</span>}
  </>;
}

// 화면과 CSV 가 함께 쓰는 조건. 종료일은 그날이 다 들어가도록 다음 날 0시 전까지로 보낸다.
const conditions = ({ type, host, since, until, sort, direction }) => new URLSearchParams(Object.entries({
  type, host, since: since && localMidnightUtc(since), until: until && localMidnightUtc(until, 1), sort, direction,
}).filter(([, value]) => value));

async function load(criteria) {
  const params = new URLSearchParams([...conditions(criteria), ["page", criteria.page], ["page_size", criteria.page_size]]);
  const { items, total } = await api(`/v1/events?${params}`);
  return { rows: items, total };
}
const replace = (criteria) => replaceQuery(base, criteria);

export async function viewEvents(_, q) {
  const size = q.get("page_size") || q.get("limit");
  const initial = {
    type: optionFrom(q, "type", types), host: q.get("host") || "", since: q.get("since") || "", until: q.get("until") || "",
    ...sortFrom(q, columns), page: pageNumber(q), page_size: sizes.includes(size) ? size : "200",
  };
  const [initialResult, hosts] = await Promise.all([load(initial), api("/v1/hosts").catch(() => null)]);
  return <CollectionGrid frame={{ title: "변경 이력", icon: "events", countUnit: "건" }}
    initial={initial} initialResult={initialResult} load={load} replace={replace} navigate={(criteria) => setQuery(base, criteria)}
    columns={columns} sortControl={serverSortControl(columns)} pageSize={Number(initial.page_size)}
    emptyMessage={nothingInPeriod("조건에 맞는 변경 이력이 없습니다.")}
    download={(criteria) => download(`/v1/events?${withFormat(conditions(criteria))}`, "events.csv")}
    filters={(criteria, go, apply) => {
      const choose = (patch) => go({ ...patch, page: 1 });
      const typed = (patch) => apply({ ...patch, page: 1 });
      return <>
        <GridSelect label="유형" ariaLabel="이벤트 유형" value={criteria.type} onChange={(type) => choose({ type })} options={types} />
        <EventHostFilter hosts={hosts} selected={criteria.host} apply={typed} />
        <DateFilter label="시작일" value={criteria.since} onChange={(since) => typed({ since })} />
        <DateFilter label="종료일" value={criteria.until} onChange={(until) => typed({ until })} />
        <GridSelect label="페이지 크기" value={criteria.page_size} onChange={(page_size) => choose({ page_size })}
          options={sizes.map((size) => [size, `${size}건`])} />
      </>;
    }} />;
}
