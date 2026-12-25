import { actorNote, changeCell, targetName, wholeEntry } from "./audit-detail";
import { link } from "./cells";
import { CollectionGrid } from "./collection-grid";
import { AUDIT_ACTION, AUDIT_TARGET, auditActionLabel, auditTargetLabel, labelOptions } from "./labels";
import { DateFilter, FilterChip, nothingInPeriod } from "./list-controls";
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

function targetCell(entry) {
  const { target_type: type, target_id: id, target_name: name } = entry;
  const { line } = targetName(entry), href = name && SCREEN[type]?.(id, name);
  return <><div className="one-line">{href ? link(line, href) : line}</div>
    <div className="cell-note">{auditTargetLabel(type)} · <a href={hashOf(base, { target_type: type, target_id: id })}>이 대상의 기록</a></div></>;
}
const actorCell = (entry) => <><div className="one-line">{entry.actor_name}</div><div className="one-line cell-note">{actorNote(entry)}</div></>;
const columns = [
  { title: "시각", cls: "audit-time", render: (entry) => timeEl(entry.occurred_at) },
  { title: "사용자·접속 주소", cls: "audit-actor", icon: "accounts", render: actorCell },
  { title: "동작", cls: "audit-action", render: (entry) => auditActionLabel(entry.action) },
  { title: "대상", cls: "audit-target", render: targetCell },
  { title: "바뀐 내용", cls: "audit-change", render: changeCell },
];

const NOTHING = "조건에 맞는 감사 기록이 없습니다.";
// 기록에는 password, admin 으로 남는다. 없다고만 하면 그런 변경이 없었던 줄 안다.
const NOT_FOUND = `${NOTHING} '비밀번호', '관리자'처럼 표에서 바꿔 보여 주는 말로는 찾지 못합니다. 동작이나 대상을 골라 찾으세요.`;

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
  return <CollectionGrid frame={{ title: "감사 기록", icon: "audit", countUnit: "건" }}
    initial={initial} initialResult={initialResult} load={load} replace={replace} navigate={(criteria) => setQuery(base, inAddress(criteria))}
    columns={columns} pageSize={PAGE_SIZE}
    options={{ ariaLabel: "감사 기록 목록", wrapClass: "audit-table", renderExpanded: wholeEntry }}
    search={{ label: "대상·내용 검색", placeholder: "대상 이름·ID, 바뀐 내용" }}
    emptyMessage={(criteria) => nothingInPeriod(criteria.q ? NOT_FOUND : NOTHING)(criteria)}
    download={(criteria) => download(`/v1/audit?${withFormat(queryOf(conditions(criteria)))}`, "audit.csv")}
    filters={(criteria, go, apply, { rows }) => {
      const choose = (patch) => go({ ...patch, page: 1 });
      const typed = (patch) => apply({ ...patch, page: 1 });
      return <>
        <ActorFilter value={criteria.actor} onChange={(actor) => typed({ actor })} />
        <GridSelect label="동작" options={ACTIONS} value={criteria.action} onChange={(action) => choose({ action })} />
        <GridSelect label="대상" ariaLabel="대상 종류" options={TARGETS} value={criteria.target_type}
          onChange={(target_type) => choose({ target_type, target_id: "" })} />
        <DateFilter label="시작일" value={criteria.since} onChange={(since) => typed({ since })} />
        <DateFilter label="종료일" value={criteria.until} onChange={(until) => typed({ until })} />
        {criteria.target_id && <FilterChip text={`대상 ${targetName(rows[0] || criteria).line}`} label="대상" onRemove={() => choose({ target_id: "" })} />}
      </>;
    }} />;
}
