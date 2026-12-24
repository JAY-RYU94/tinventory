import { IssueTokenDialog, RevokeTokenDialog, ScopeDialog, UserDialog } from "./account-dialogs";
import { AccountGrid, PersonalAccount } from "./account-settings";
import { roleLabel } from "./labels";
import { enc, replaceQuery } from "./navigation";
import { formDrafts } from "./screen-state";
import { ADMIN_ONLY, api, endSession, errMsg, isAdmin, isAdminSession } from "./session";
import { fmtTime, timeEl } from "./time";
import { closeDialog, showDialog } from "./workspace";

export async function viewMyAccount() {
  const me = await api("/v1/auth/me");
  return <PersonalAccount account={me} errorMessage={errMsg} changePassword={async (data) => {
    await api("/v1/auth/password", { method: "POST", body: JSON.stringify(data) });
    endSession("비밀번호를 변경했습니다. 새 비밀번호로 로그인하세요.");
  }} />;
}

export async function viewUsers(_, q, alive) {
  if (!isAdmin()) return <div><h1>사용자 관리</h1><div className="panel">{ADMIN_ONLY}</div></div>;
  const loadRows = () => api("/v1/users");
  const users = await loadRows();
  const columns = (refresh, notice) => [
    { title: "ID", icon: "accounts", sort: (user) => user.username, render: (user) => user.username },
    { title: "권한", sort: (user) => roleLabel(user.role), render: (user) => roleLabel(user.role) },
    { title: "상태", sort: (user) => Number(user.active),
      render: (user) => <span className={`badge ${user.active ? "ok" : "neutral"}`}>{user.active ? "활성" : "비활성"}</span> },
    { title: "작업", render: (user) => <span className="row-actions">
      <button type="button" onClick={(event) => editUser(user, event.currentTarget, refresh, notice)}>권한·계정 변경</button>
      {user.role === "request" && isAdminSession() && <button type="button"
        onClick={(event) => manageScope(user, event.currentTarget, refresh, notice)}>요청 호스트 범위</button>}
    </span> },
  ];
  function editUser(user, opener, refresh, notice) {
    const key = user ? `user:${user.id}` : "new-user";
    const initial = formDrafts.get(key) || (user ? { role: user.role, active: user.active } : { username: "", role: "read" });
    showDialog(<UserDialog user={user} initial={initial} opener={opener} roleLabel={roleLabel} errorMessage={errMsg}
      remember={(draft) => formDrafts.set(key, draft)}
      onClose={() => { formDrafts.delete(key); closeDialog(); }}
      submit={async (payload) => {
        const result = await api(user ? `/v1/users/${enc(user.id)}` : "/v1/users", {
          method: user ? "PATCH" : "POST", body: JSON.stringify(payload),
        });
        formDrafts.delete(key);
        await refresh();
        if (alive()) notice(user ? `${user.username} 계정을 변경했습니다.` : `${result.username} 사용자를 생성했습니다.`);
      }} />);
  }
  async function manageScope(user, opener, refresh, notice) {
    try {
      const path = `/v1/software-request-scopes/${enc(user.id)}`;
      const [hosts, current, history] = await Promise.all([api("/v1/hosts"), api(path), api(`${path}/history`)]);
      if (!alive() || !opener.isConnected) return;
      showDialog(<ScopeDialog user={user} hosts={hosts} initialIds={current.host_ids} history={history} time={timeEl}
        opener={opener} onClose={closeDialog} errorMessage={errMsg} submit={async (host_ids) => {
          await api(path, { method: "PUT", body: JSON.stringify({ host_ids }) });
          await refresh();
          if (alive()) notice(`${user.username} 요청 가능 호스트 범위를 저장했습니다.`);
        }} />);
    } catch (failure) { if (alive()) notice(errMsg(failure)); }
  }
  return <AccountGrid frame={{ title: "사용자 관리", icon: "users", actions: (refresh, notice) =>
    <button className="primary" type="button" onClick={(event) => editUser(null, event.currentTarget, refresh, notice)}>사용자 추가</button> }}
    initialRows={users} initialQuery={q.get("q") || ""} loadRows={loadRows} columns={columns}
    search={{ label: "사용자 검색", placeholder: "ID 검색" }}
    matches={(user, term) => user.username.toLowerCase().includes(term)} sync={({ q: term }) => replaceQuery("#/users", { q: term })}
    emptyMessage="일치하는 사용자가 없습니다." />;
}

export async function viewTokens(_, q, alive) {
  if (!isAdmin()) return <div><h1>API 토큰</h1><div className="panel">{ADMIN_ONLY}</div></div>;
  const loadRows = () => api("/v1/tokens");
  const [users, tokens] = await Promise.all([api("/v1/users"), loadRows()]);
  const ownerName = (row) => row.role === "ingest" ? row.host_id || "공용 수집"
    : users.find((user) => user.id === row.user_id)?.username || "—";
  const columns = (refresh, notice) => [
    { title: "이름", sort: (row) => row.name, render: (row) => row.name },
    { title: "사용자·호스트", icon: "accounts", sort: ownerName, render: ownerName },
    { title: "권한", sort: (row) => roleLabel(row.role), render: (row) => roleLabel(row.role) },
    { title: "만료", icon: "events", sort: (row) => row.expires_at, render: (row) => timeEl(new Date(row.expires_at * 1000).toISOString()) },
    { title: "상태", sort: (row) => row.status, render: (row) => <span className={`badge ${row.status === "유효" ? "ok" : "neutral"}`}>{row.status}</span> },
    { title: "작업", render: (row) => <span className="row-actions"><button type="button" disabled={row.status !== "유효"}
      onClick={(event) => showDialog(<RevokeTokenDialog token={row} owner={ownerName(row)} roleLabel={roleLabel}
        opener={event.currentTarget} onClose={closeDialog} errorMessage={errMsg} submit={async () => {
          await api(`/v1/tokens/${enc(row.id)}`, { method: "DELETE" });
          await refresh();
          if (alive()) notice(`${row.name} 토큰을 회수했습니다.`);
        }} />)}>회수</button></span> },
  ];
  function issue(opener, refresh, notice) {
    const key = "new-token";
    const initial = formDrafts.get(key) || { name: "", role: "read", owner: "", hours: "24", custom: 24 };
    showDialog(<IssueTokenDialog users={users} initial={initial} opener={opener} roleLabel={roleLabel} time={fmtTime}
      errorMessage={errMsg} remember={(draft) => formDrafts.set(key, draft)}
      onClose={() => { formDrafts.delete(key); closeDialog(); }}
      submit={async (payload) => {
        const result = await api("/v1/tokens", { method: "POST", body: JSON.stringify(payload) });
        formDrafts.delete(key);
        await refresh();
        if (alive()) notice(`${payload.name} 토큰을 발급했습니다.`);
        return result;
      }} />);
  }
  const statusOptions = ["전체", "유효", "회수됨", "만료", "계정 변경으로 무효"].map((value) => [value, value]);
  return <AccountGrid frame={{ title: "API 토큰", icon: "tokens", actions: (refresh, notice) =>
    <button className="primary" type="button" onClick={(event) => issue(event.currentTarget, refresh, notice)}>API 토큰 발급</button> }}
    initialRows={tokens} initialQuery={q.get("q") || ""} initialStatus={q.get("status") || "전체"}
    loadRows={loadRows} columns={columns} search={{ label: "토큰 검색", placeholder: "이름·사용자·호스트 검색" }}
    statusOptions={statusOptions} matches={(row, term, status) => (status === "전체" || row.status === status)
      && `${row.name} ${ownerName(row)}`.toLowerCase().includes(term)}
    sync={({ q: term, status }) => replaceQuery("#/tokens", { q: term, status: status === "전체" ? "" : status })}
    emptyMessage="조건에 맞는 API 토큰이 없습니다." />;
}
