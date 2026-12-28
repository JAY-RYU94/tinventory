import { useState } from "react";
import { hostLink } from "./cells";
import { CollectionGrid } from "./collection-grid";
import { draftProps } from "./form-controls";
import { badge, labelOptions, number, roleLabel, TOKEN_ALERT, TOKEN_STATUS, tokenStatusBadge } from "./labels";
import { FilterChip } from "./list-controls";
import { enc, optionFrom, pageNumber, queryOf, replaceQuery } from "./navigation";
import { serverSortControl, sortFrom } from "./server-sort";
import { ADMIN_ONLY, api, errMsg, isAdmin } from "./session";
import { agoEl, epochEl, epochIso, remaining, timeEl } from "./time";
import { CONFIGURED, isEnrollment, IssueTokenDialog, NEW_TOKEN, RevokeDialog, RevokeEnrolledDialog, tokenRole } from "./token-dialogs";
import { GridSelect } from "./ui-table";
import { closeDialog, showDialog } from "./workspace";

const base = "#/tokens";
const PAGE_SIZE = 50;
const MOST_AT_ONCE = 1000; // 서버가 한 번에 회수하는 수
const STATUSES = [["", "모든 상태"], ...labelOptions(TOKEN_STATUS)];
const ROLES = [["", "모든 권한"], ...["ingest", "read", "admin"].map((role) => [role, roleLabel(role)])];
const ALERTS = [["", "모두"], ...labelOptions(TOKEN_ALERT)];

const PREVIOUS_KEYS = "SWINV_JWT_SECRET_PREVIOUS 나 SWINV_SECRET_KEY_PREVIOUS";
const ADVICE = {
  expiring: "만료되면 이 토큰을 쓰는 서버나 프로그램이 바로 끊깁니다. 서버의 토큰은 회수한 뒤 그 서버를 다시 등록하면 만료 없는 토큰을 받습니다. 조회·관리자 토큰은 새로 발급해 바꿔 넣은 뒤 회수하세요.",
  expired: "만료돼 쓸 수 없는 토큰입니다. 아직 쓰는 서버나 프로그램이 있으면 새 토큰으로 바꾸고, 없으면 회수하세요. 회수하면 이 목록에서 빠집니다.",
  key_changed: `키 변경으로 무효: 서명 키가 바뀌어 쓸 수 없습니다. 이전 키를 설정(${PREVIOUS_KEYS})에 적고 관리 서버를 다시 시작하면 다시 쓸 수 있습니다. 이전 키를 잃었으면 서버는 다시 등록하고, 조회·관리자 토큰은 새로 발급하세요.`,
};
const ENROLLMENT_ENDS = "등록 토큰이 만료되면 새 서버를 등록할 수 없고, 등록하면서 전용 토큰을 받은 서버는 계속 보고합니다.";
const PREVIOUS_KEY = `이전 키: 이전 서명 키로 만든 토큰입니다. 설정(${PREVIOUS_KEYS})에서 이전 키를 지우면 끊깁니다. 지우기 전에 서버의 토큰은 회수한 뒤 다시 등록하고, 조회·관리자 토큰은 새로 발급해 바꿔 넣으세요.`;

const enrolledHref = (id) => `${base}?enrolled_with=${enc(id)}`;
const Owner = ({ token }) => token.host_id ? <>
  <div className="one-line" title={token.hostname}>{token.hostname ? hostLink(token, { cls: "record-link" }) : <span className="muted">수집 기록 없음</span>}</div>
  <div className="one-line cell-note mono" title={token.host_id}>{token.host_id}</div>
</> : isEnrollment(token) ? <>여러 서버<div className="cell-note"><a href={enrolledHref(token.id)}>등록한 서버</a></div></> : token.username || "-";

const columns = ({ picked, pick, revoke }) => [
  { title: "선택", cls: "software-select-column", render: (token) => !token.revoked_at && <label className="batch-selection-label">
    <input className="batch-selection-checkbox" type="checkbox" aria-label={`${token.name} 선택`} checked={picked.has(token.id)}
      onChange={(event) => pick([token], event.target.checked)} /></label> },
  { title: "이름", cls: "token-name", icon: "tokens", serverSort: "name", render: (token) => <><div className="one-line" title={token.name}>{token.name}</div>
    <div className="cell-note">{timeEl(token.created_at)} {token.enrolled ? <a href={enrolledHref(token.enrolled_with)}>등록으로 받음</a> : "발급"}</div></> },
  { title: "서버·사용자", cls: "token-owner", icon: "hosts", serverSort: "owner", render: (token) => <Owner token={token} /> },
  { title: "권한", nowrap: true, serverSort: "role", render: tokenRole },
  { title: "만료", nowrap: true, icon: "events", serverSort: "expires_at", render: (token) => token.expires_at === null ? "만료 없음" : <>{epochEl(token.expires_at)}
    {token.alert === "expiring" && <div className="cell-note">{remaining(epochIso(token.expires_at))}</div>}</> },
  { title: "마지막 사용", nowrap: true, serverSort: "last_used_at", desc: true,
    render: (token) => token.last_used_at ? agoEl(token.last_used_at) : <span className="muted">사용한 적 없음</span> },
  { title: "상태", cls: "token-status", serverSort: "status", render: (token) => <><span className="badges">{tokenStatusBadge(token.status)}
    {token.alert === "expiring" && badge("곧 만료", "warn")}{token.previous_key && badge("이전 키", "warn")}</span>
    {token.notice && <div className="cell-note">{token.notice}</div>}</> },
  { title: "작업", render: (token) => !token.revoked_at && <button type="button" onClick={(event) => revoke([token], event.currentTarget)}>회수</button> },
];
const sorting = columns({});

async function load(criteria) {
  const { items, total, page, scoped_required: scopedRequired } = await api(`/v1/tokens?${queryOf({ ...criteria, page_size: PAGE_SIZE })}`);
  return { rows: items, total, page, scopedRequired };
}
const replace = (criteria) => replaceQuery(base, { ...criteria, page: criteria.page > 1 && criteria.page });

function PickedTokens({ rows, picked, pick, clear, revoke }) {
  const revocable = rows.filter((token) => !token.revoked_at);
  const elsewhere = picked.size - rows.filter((token) => picked.has(token.id)).length;
  if (!revocable.length && !picked.size) return null;
  return <div className="batch-selection-toolbar" role="group" aria-label="고른 토큰">
    <span className="batch-selection-count" role="status">{!picked.size ? "고른 토큰이 없습니다."
      : `${number(picked.size)}개를 골랐습니다.${elsewhere ? ` 이 가운데 ${number(elsewhere)}개는 이 쪽에 없습니다.` : ""}${
        picked.size > MOST_AT_ONCE ? ` 한 번에 ${number(MOST_AT_ONCE)}개까지 회수할 수 있습니다.` : ""}`}</span>
    <div className="batch-selection-actions">
      <button type="button" disabled={revocable.every((token) => picked.has(token.id))} onClick={() => pick(revocable, true)}>이 쪽 모두 고르기</button>
      <button type="button" disabled={!picked.size} onClick={clear}>고르기 취소</button>
      <button type="button" className="danger" disabled={!picked.size || picked.size > MOST_AT_ONCE}
        onClick={(event) => revoke([...picked.values()], event.currentTarget)}>고른 토큰 회수</button>
    </div>
  </div>;
}

const EnrolledTogether = ({ enrolledWith, revokeAll }) => <div className="notice">
  <p>{enrolledWith === CONFIGURED ? "관리 서버의 설정(SWINV_INGEST_TOKENS)에 적은 등록 토큰으로 등록한 서버의 토큰입니다."
    : <>같은 등록 토큰으로 등록한 서버의 토큰입니다. <a href={`${base}?q=${enc(enrolledWith)}`}>등록 토큰 보기</a></>} 등록 토큰이 샜으면 한 번에 회수할 수 있습니다.</p>
  <button type="button" className="danger" onClick={(event) => revokeAll(event.currentTarget)}>모두 회수</button>
</div>;

function TokenList({ initial, initialResult }) {
  const { scopedRequired } = initialResult;
  const [picked, setPicked] = useState(() => new Map());
  function pick(tokens, on) {
    const next = new Map(picked);
    for (const token of tokens) if (on) next.set(token.id, token); else next.delete(token.id);
    setPicked(next);
  }
  // target 은 POST /v1/tokens/revoke 의 본문
  const revoking = ({ refresh, notify }) => async (target) => {
    const { revoked } = await api("/v1/tokens/revoke", { method: "POST", body: JSON.stringify(target) });
    const already = target.ids ? target.ids.length - revoked : 0;
    notify(!revoked ? "이미 회수된 토큰입니다." : `토큰 ${number(revoked)}개를 회수했습니다.${
      already ? ` 나머지 ${number(already)}개는 이미 회수된 토큰입니다.` : ""}`);
    setPicked((current) => new Map([...current].filter(([id, token]) => target.ids ? !target.ids.includes(id)
      : ![id, token.enrolled_with].includes(target.enrolled_with))));
    refresh();
  };
  const revoke = (grid) => (tokens, opener) => showDialog(<RevokeDialog tokens={tokens} scopedRequired={scopedRequired} opener={opener}
    onClose={closeDialog} reread={grid.refresh} submit={revoking(grid)} />);
  async function issue(opener, { refresh, notify }) {
    let users;
    try { users = await api("/v1/users"); }
    catch (failure) { notify(errMsg(failure, "사용자 목록을 불러오지 못했습니다"), "alert"); return; }
    if (!opener.isConnected) return;
    showDialog(<IssueTokenDialog users={users} scopedRequired={scopedRequired} opener={opener} {...draftProps("new-token", NEW_TOKEN)} reread={refresh} submit={async (values) => {
      const issued = await api("/v1/tokens", { method: "POST", body: JSON.stringify(values) });
      refresh();
      return issued;
    }} />);
  }
  return <CollectionGrid frame={{ title: "API 토큰", icon: "tokens",
    actions: (grid) => <button className="primary" type="button" onClick={(event) => issue(event.currentTarget, grid)}>API 토큰 발급</button> }}
    initial={initial} initialResult={initialResult} load={load} replace={replace} pageSize={PAGE_SIZE}
    columns={(refresh, notify) => columns({ picked, pick, revoke: revoke({ refresh, notify }) })}
    sortControl={serverSortControl(sorting)} sortLabel="토큰 정렬 기준" options={{ ariaLabel: "API 토큰 목록" }}
    search={{ label: "토큰 검색", placeholder: "이름·서버·사용자·호스트 ID" }}
    filters={(criteria, go, _apply, { rows }) => {
      const filter = (patch) => go({ ...patch, page: 1 });
      return <>
        <GridSelect label="상태" ariaLabel="토큰 상태" options={STATUSES} value={criteria.status} onChange={(status) => filter({ status })} />
        <GridSelect label="권한" ariaLabel="토큰 권한" options={ROLES} value={criteria.role} onChange={(role) => filter({ role })} />
        <GridSelect label="살펴볼 토큰" options={ALERTS} value={criteria.alert} onChange={(alert) => filter({ alert })} />
        {criteria.host_id && <FilterChip text={`서버 ${rows[0]?.hostname || criteria.host_id}`} onRemove={() => filter({ host_id: "" })} />}
        {criteria.enrolled_with && <FilterChip text="함께 등록한 서버" onRemove={() => filter({ enrolled_with: "" })} />}
      </>;
    }}
    notice={(rows, criteria, apply, grid) => {
      const advice = new Set([ADVICE[criteria.alert], criteria.alert === "expiring" && rows.some(isEnrollment) && ENROLLMENT_ENDS,
        rows.some((token) => token.alert === "key_changed") && ADVICE.key_changed,
        rows.some((token) => token.previous_key) && PREVIOUS_KEY].filter(Boolean));
      return <>
        {criteria.enrolled_with && <EnrolledTogether enrolledWith={criteria.enrolled_with} revokeAll={(opener) =>
          showDialog(<RevokeEnrolledDialog enrolledWith={criteria.enrolled_with} scopedRequired={scopedRequired} opener={opener} onClose={closeDialog}
            reread={grid.refresh} submit={revoking(grid)} />)} />}
        {advice.size > 0 && <div className="notice">{[...advice].map((text) => <p key={text}>{text}</p>)}</div>}
        <PickedTokens rows={rows} picked={picked} pick={pick} clear={() => setPicked(new Map())} revoke={revoke(grid)} />
      </>;
    }}
    emptyMessage="조건에 맞는 API 토큰이 없습니다." />;
}

export async function viewTokens(_, q) {
  if (!isAdmin()) return <div><h1>API 토큰</h1><div className="panel">{ADMIN_ONLY}</div></div>;
  const initial = {
    q: q.get("q") || "", status: optionFrom(q, "status", STATUSES), role: optionFrom(q, "role", ROLES), alert: optionFrom(q, "alert", ALERTS),
    host_id: q.get("host_id") || "", enrolled_with: q.get("enrolled_with") || "", ...sortFrom(q, sorting), page: pageNumber(q),
  };
  return <TokenList initial={initial} initialResult={await load(initial)} />;
}
