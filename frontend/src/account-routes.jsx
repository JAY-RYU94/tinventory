import { loadMyAccount, MyAccount } from "./my-account";
import { ADMIN_ONLY, isAdmin } from "./session";
import { loadUserList, UserList } from "./user-list";

export const viewMyAccount = async () => <MyAccount initial={await loadMyAccount()} />;

export async function viewUsers(_, q) {
  if (!isAdmin()) return <div><h1>사용자 관리</h1><div className="panel">{ADMIN_ONLY}</div></div>;
  return <UserList initialRows={await loadUserList()} initial={{ q: q.get("q") || "", state: q.get("state") || "" }} />;
}
