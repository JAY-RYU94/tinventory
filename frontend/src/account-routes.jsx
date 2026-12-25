import { IssueTokenDialog, RevokeTokenDialog } from "./account-dialogs";
import { AccountGrid } from "./account-settings";
import { roleLabel } from "./labels";
import { loadMyAccount, MyAccount } from "./my-account";
import { enc, replaceQuery } from "./navigation";
import { formDrafts } from "./screen-state";
import { ADMIN_ONLY, api, isAdmin } from "./session";
import { timeEl } from "./time";
import { loadUserList, UserList } from "./user-list";
import { closeDialog, showDialog } from "./workspace";

export const viewMyAccount = async () => <MyAccount initial={await loadMyAccount()} />;

export async function viewUsers(_, q) {
  if (!isAdmin()) return <div><h1>사용자 관리</h1><div className="panel">{ADMIN_ONLY}</div></div>;
  return <UserList initialRows={await loadUserList()} initial={{ q: q.get("q") || "", state: q.get("state") || "" }} />;
}

export async function viewTokens(_, q, alive) {
  if (!isAdmin()) return <div><h1>API 토큰</h1><div className="panel">{ADMIN_ONLY}</div></div>;
  const loadRows = async () => (await api("/v1/tokens?page_size=200")).items;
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
      onClick={(event) => showDialog(<RevokeTokenDialog token={row} owner={ownerName(row)}
        opener={event.currentTarget} onClose={closeDialog} submit={async () => {
          await api(`/v1/tokens/${enc(row.id)}`, { method: "DELETE" });
          await refresh();
          if (alive()) notice(`${row.name} 토큰을 회수했습니다.`);
        }} />)}>회수</button></span> },
  ];
  function issue(opener, refresh, notice) {
    const key = "new-token";
    const initial = formDrafts.get(key) || { name: "", role: "read", owner: "", hours: "24", custom: 24 };
    showDialog(<IssueTokenDialog users={users} initial={initial} opener={opener}
      remember={(draft) => formDrafts.set(key, draft)}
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
