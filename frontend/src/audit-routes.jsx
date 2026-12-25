import { allChanges, changeCell } from "./audit-detail";
import { CollectionGrid } from "./collection-grid";
import { AUDIT_ACTION, AUDIT_TARGET, auditActionLabel, auditActorLabel, auditTargetLabel, labelOptions } from "./labels";
import { DateFilter, FilterChip } from "./list-controls";
import { enc, hashOf, optionFrom, pageNumber, queryOf, replaceQuery, setQuery, withFormat } from "./navigation";
import { ADMIN_ONLY, api, download, isAdmin } from "./session";
import { localMidnightUtc, timeEl } from "./time";
import { GridSelect } from "./ui-table";

const base = "#/audit";
const PAGE_SIZE = 50;
const ACTIONS = [["", "모든 동작"], ...labelOptions(AUDIT_ACTION)];
const TARGETS = [["", "모든 대상"], ...labelOptions(AUDIT_TARGET)];

// 이름을 받은 대상은 지금도 있으므로 그 화면으로 보낸다
const SCREEN = {
  user: (_, name) => `#/users?q=${enc(name)}`, token: (id) => `#/tokens?q=${enc(id)}`,
  host: (id) => `#/hosts/${enc(id)}`, asset: (id) => `#/assets/${enc(id)}`,
  software_request: (id) => `#/sw-requests/${enc(id)}`, software_request_batch: (id) => `#/sw-requests/batches/${enc(id)}`,
};
const FIXED = {
  setting: { kernel_policy: "커널 하한선", ai: "AI 연결", ip_ranges: "IP 대역", encryption_key: "암호화 키" }, vulnerability_feed: { all: "모든 자료" },
};
// 이름이 없는 대상. 토큰과 클러스터의 번호는 길고 뜻이 없어 앞만 보인다.
const unnamed = (type, id) => FIXED[type]?.[id] || (/^[0-9a-f]{32,}$/.test(id) ? <span title={id}>{id.slice(0, 8)}</span> : id);

function targetCell({ target_type: type, target_id: id, target_name: name }) {
  const href = name && SCREEN[type]?.(id, name);
  return <>{href ? <a href={href}>{name}</a> : name || unnamed(type, id)}
    <div className="cell-note">{auditTargetLabel(type)} · <a href={hashOf(base, { target_type: type, target_id: id })}>이 대상의 기록</a></div></>;
}
function actorCell({ actor_name: name, actor_kind: kind }) {
  const label = auditActorLabel(kind);
  return <>{name}{label !== name && <div className="cell-note">{label}</div>}</>;
}
const columns = [
  { title: "시각", nowrap: true, render: (entry) => timeEl(entry.occurred_at) },
  { title: "사용자", cls: "audit-actor", icon: "accounts", render: actorCell },
  { title: "접속 주소", cls: "audit-address", mono: true, icon: "network", render: (entry) => entry.address || "-" },
  { title: "동작", cls: "audit-action", render: (entry) => auditActionLabel(entry.action) },
  { title: "대상", cls: "audit-target", render: targetCell },
  { title: "바뀐 내용", cls: "audit-change", render: changeCell },
];

// 화면과 CSV 가 함께 쓰는 조건. 종료일은 그날이 다 들어가도록 다음 날 0시 전까지로 보낸다.
const conditions = ({ q, actor, action, target_type, target_id, since, until }) => ({
  q, actor, action, target_type, target_id, since: since && localMidnightUtc(since), until: until && localMidnightUtc(until, 1),
});
async function load(criteria) {
  const { items, total, page } = await api(`/v1/audit?${queryOf({ ...conditions(criteria), page: criteria.page, page_size: PAGE_SIZE })}`);
  return { rows: items, total, page };
}
const inAddress = (criteria) => ({ ...criteria, page: criteria.page > 1 && criteria.page });
const replace = (criteria) => replaceQuery(base, inAddress(criteria));

// 치는 동안에는 기다렸다가 Enter 를 누르거나 칸을 벗어날 때 적용한다
function ActorFilter({ value, onChange }) {
  const commit = ({ currentTarget: { value: typed } }) => { if (typed.trim() !== value) onChange(typed.trim()); };
  return <input type="text" aria-label="사용자" placeholder="사용자·토큰 이름" size={16} maxLength={200} defaultValue={value} onBlur={commit}
    onKeyDown={(event) => { if (event.key === "Enter" && !event.nativeEvent.isComposing) commit(event); }} />;
}

export async function viewAudit(_, q) {
  if (!isAdmin()) return <div><h1>감사 기록</h1><div className="panel">{ADMIN_ONLY}</div></div>;
  const initial = {
    q: q.get("q") || "", actor: q.get("actor") || "", action: optionFrom(q, "action", ACTIONS),
    target_type: optionFrom(q, "target_type", TARGETS), target_id: q.get("target_id") || "",
    since: q.get("since") || "", until: q.get("until") || "", page: pageNumber(q),
  };
  const initialResult = await load(initial);
  const reversed = initial.since && initial.until && initial.until < initial.since;
  return <CollectionGrid frame={{ title: "감사 기록", icon: "audit", countUnit: "건" }}
    initial={initial} initialResult={initialResult} load={load} replace={replace} navigate={(criteria) => setQuery(base, inAddress(criteria))}
    columns={columns} pageSize={PAGE_SIZE}
    options={{ ariaLabel: "감사 기록 목록", wrapClass: "audit-table", renderExpanded: allChanges }}
    search={{ label: "대상·내용 검색", placeholder: "대상 이름·ID, 바뀐 내용", maxLength: 200 }}
    emptyMessage={reversed ? "종료일이 시작일보다 빠릅니다. 날짜를 확인하세요." : "조건에 맞는 감사 기록이 없습니다."}
    download={(criteria) => download(`/v1/audit?${withFormat(queryOf(conditions(criteria)))}`, "audit.csv")}
    filters={(criteria, go, _apply, { rows }) => {
      const filter = (patch) => go({ ...patch, page: 1 });
      return <>
        <ActorFilter value={criteria.actor} onChange={(actor) => filter({ actor })} />
        <GridSelect label="동작" options={ACTIONS} value={criteria.action} onChange={(action) => filter({ action })} />
        <GridSelect label="대상" ariaLabel="대상 종류" options={TARGETS} value={criteria.target_type}
          onChange={(target_type) => filter({ target_type, target_id: "" })} />
        <DateFilter label="시작일" value={criteria.since} onChange={(since) => filter({ since })} />
        <DateFilter label="종료일" value={criteria.until} onChange={(until) => filter({ until })} />
        {criteria.target_id && <FilterChip text={<>대상 {rows[0]?.target_name || unnamed(criteria.target_type, criteria.target_id)}</>} label="대상" onRemove={() => filter({ target_id: "" })} />}
      </>;
    }} />;
}
