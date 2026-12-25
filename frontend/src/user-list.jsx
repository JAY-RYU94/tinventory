import { useRef, useState } from "react";
import { flushSync } from "react-dom";
import { draftProps, useFeedback } from "./form-controls";
import { badge, roleLabel } from "./labels";
import { enc, optionFrom, replaceQuery } from "./navigation";
import { api, errMsg, isAdminSession, loginOnlyReason, session } from "./session";
import { fmtClock } from "./time";
import { GridSearch, GridSelect, SortableGrid } from "./ui-table";
import { EditUserDialog, EndLoginsDialog, NewUserDialog, ResetMfaDialog, ScopeDialog } from "./user-dialogs";
import { closeDialog, showDialog } from "./workspace";

export const loadUserList = () => api("/v1/users");

const STATES = {
  "": ["전체", () => true],
  active: ["활성", (user) => user.active],
  inactive: ["비활성", (user) => !user.active],
  locked: ["잠김", (user) => user.locked_until],
  temporary: ["임시 비밀번호", (user) => user.must_change_password],
  no_mfa: ["다중 인증 꺼짐", (user) => !user.mfa_enabled],
};
const STATE_OPTIONS = Object.entries(STATES).map(([value, [label]]) => [value, label]);
export const userCriteria = (q) => ({ q: q.get("q") || "", state: optionFrom(q, "state", STATE_OPTIONS) });

const Status = ({ user }) => <span className="badges">
  {badge(user.active ? "활성" : "비활성", user.active ? "ok" : "neutral")}
  {user.must_change_password && badge("임시 비밀번호", "warn")}
  {user.locked_until && badge(`잠김 · ${fmtClock(user.locked_until * 1000)}까지`, "err")}
</span>;

export function UserList({ initialRows, initial }) {
  const [rows, setRows] = useState(initialRows);
  const [criteria, setCriteria] = useState(initial);
  const [notify, feedback] = useFeedback();
  const loginOnly = loginOnlyReason();
  const list = useRef(null);
  const shownSince = useRef(0); // 지금 보이는 목록을 물은 때
  function filter(patch) {
    const next = { ...criteria, ...patch };
    setCriteria(next);
    replaceQuery("#/users", { ...next, q: next.q.trim() });
  }
  // 누른 단추는 거른 조건에서 벗어난 행과 함께 사라지기도 한다. 초점을 표에 두어 이어서 쓴다.
  const focusTable = () => list.current?.querySelector("[role=region]").focus({ preventScroll: true });
  async function reread(notice = "") {
    const asked = performance.now();
    let latest;
    try { latest = await loadUserList(); }
    catch (failure) {
      notify(`${notice}목록은 새로 불러오지 못했습니다. ${errMsg(failure)}`, "alert");
      return;
    }
    if (asked < shownSince.current) return; // 나중에 물은 답이 먼저 왔다
    shownSince.current = asked;
    flushSync(() => setRows(latest));
    if (document.activeElement === document.body) focusTable();
  }
  // 바꾼 것은 이미 저장됐다. 임시 비밀번호를 보여 주는 창은 이 답을 기다리지 않고, 목록을 읽지 못해도 저장의 실패로 보이지 않게 한다.
  function finish(notice) {
    notify(notice);
    return reread(`${notice} `);
  }
  const send = (method, path, body) => api(`/v1/users${path}`, { method, ...(body && { body: JSON.stringify(body) }) });

  function open(Dialog, opener, { onClose = closeDialog, ...props }) {
    showDialog(<Dialog opener={opener} reread={reread} {...props} onClose={() => {
      onClose();
      if (!opener.isConnected) focusTable(); // 창이 열린 동안 목록이 먼저 바뀌었다
    }} />);
  }
  function create(opener) {
    let created;
    open(NewUserDialog, opener, { ...draftProps("new-user", { username: "", role: "read" }), assignScope: (from) => assignScope(created, opener, from),
      submit: async (values) => {
        created = await send("POST", "", values);
        finish(`${created.username} 사용자를 생성했습니다.`);
        return created;
      } });
  }
  function edit(user, opener) {
    open(EditUserDialog, opener, { ...draftProps(`user:${user.id}`, {}), user,
      assignScope: (from) => assignScope(user, opener, from),
      submit: async (values) => {
        await send("PATCH", `/${enc(user.id)}`, values);
        finish(`${user.username} 계정을 변경했습니다.`);
      } });
  }
  // from 은 누른 단추다. 사용자를 만들거나 바꾼 창에서 이어 가는 것이면 그 창에 있고, 기다리는 동안 닫혔으면 열지 않는다.
  async function assignScope(user, opener, from = opener) {
    const path = `/v1/software-request-scopes/${enc(user.id)}`;
    const load = async () => {
      const [hosts, { host_ids }, history] = await Promise.all([api("/v1/hosts"), api(path), api(`${path}/history`)]);
      return { hosts, host_ids, history };
    };
    const initial = await load();
    if (!from.isConnected) return;
    if (from !== opener) closeDialog();
    open(ScopeDialog, opener, { user, initial, load, submit: async (host_ids, expected_host_ids) => {
      await api(path, { method: "PUT", body: JSON.stringify({ host_ids, expected_host_ids }) });
      notify(`${user.username} 요청 가능 호스트 범위를 저장했습니다.`);
    } });
  }
  const endLogins = (user, opener) => open(EndLoginsDialog, opener, { user, submit: async () => {
    const { ended } = await send("DELETE", `/${enc(user.id)}/sessions`);
    notify(ended ? `${user.username} 사용자의 로그인 ${ended}개를 끝냈습니다.` : `${user.username} 사용자가 로그인한 곳이 없었습니다.`);
  } });
  const resetMfa = (user, opener) => open(ResetMfaDialog, opener, { user, submit: async () => {
    await send("DELETE", `/${enc(user.id)}/mfa`);
    await finish(`${user.username} 사용자의 다중 인증을 초기화했습니다.`);
  } });

  const columns = [
    { title: "ID", icon: "accounts", cls: "user-id", sort: (user) => user.username, render: (user) => user.username },
    { title: "권한", sort: (user) => roleLabel(user.role), render: (user) => roleLabel(user.role) },
    { title: "상태", cls: "user-status", sort: (user) => (user.locked_until ? 0 : user.must_change_password ? 1 : user.active ? 2 : 3), render: (user) => <Status user={user} /> },
    { title: "다중 인증", sort: (user) => Number(user.mfa_enabled), render: (user) => user.mfa_enabled ? badge("켜짐", "ok") : badge("꺼짐") },
    { title: "작업", cls: "user-actions", render: (user) => {
      const mine = user.id === session.userId; // 본인의 로그인과 다중 인증은 내 계정에서 다룬다
      return <span className="row-actions">
        <button type="button" disabled={!!loginOnly} title={loginOnly} onClick={(event) => edit(user, event.currentTarget)}>권한·계정 변경</button>
        {user.role === "request" && isAdminSession() && <button type="button"
          onClick={(event) => assignScope(user, event.currentTarget).catch((failure) => notify(errMsg(failure), "alert"))}>요청 호스트 범위</button>}
        {user.active && !mine && <button type="button" onClick={(event) => endLogins(user, event.currentTarget)}>로그인 끝내기</button>}
        {user.mfa_enabled && !mine && <button type="button" disabled={!!loginOnly} title={loginOnly}
          onClick={(event) => resetMfa(user, event.currentTarget)}>다중 인증 초기화</button>}
      </span>;
    } },
  ];
  const [, matches] = STATES[criteria.state];
  const term = criteria.q.trim().toLowerCase();
  const visible = rows.filter((user) => matches(user) && user.username.includes(term));
  return <div className="list-workspace" ref={list}>
    {loginOnly && <p className="hint">계정을 만들거나 바꾸는 일은 {loginOnly}</p>}
    <SortableGrid columns={columns} rows={visible} emptyMessage="일치하는 사용자가 없습니다."
      frame={{ title: "사용자 관리", icon: "users", as: "h1", actions: <button className="primary" type="button" disabled={!!loginOnly} title={loginOnly}
        onClick={(event) => create(event.currentTarget)}>사용자 추가</button> }}
      toolbar={<>
        <GridSearch label="사용자 검색" placeholder="ID 검색" value={criteria.q} onChange={(q) => filter({ q })} />
        <GridSelect label="상태" ariaLabel="계정 상태" value={criteria.state} onChange={(state) => filter({ state })} options={STATE_OPTIONS} />
      </>}
      beforeRows={(shown) => {
        const locked = shown.filter((user) => user.locked_until);
        return locked.length > 0 && <div className="notice">
          잠긴 계정은 비밀번호나 인증 코드를 여러 번 틀려, 적힌 시각까지 로그인하거나 비밀번호를 바꾸지 못할 수 있습니다.{
            locked.some((user) => user.id !== session.userId) && " 급하면 '권한·계정 변경'에서 비밀번호를 초기화하면 바로 풀립니다."}
        </div>;
      }} />
    {feedback}
  </div>;
}
