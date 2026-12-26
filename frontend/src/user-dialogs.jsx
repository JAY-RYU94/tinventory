import { useRef, useState } from "react";
import { ActionFormDialog, CopyButton, FormField, FormMessage, useDraft } from "./form-controls";
import { findHosts } from "./host-groups";
import { number, roleLabel } from "./labels";
import { errMsg, isAdminSession, session } from "./session";
import { fmtClock, timeEl } from "./time";
import { SortableGrid } from "./ui-table";

// 불러 주거나 옮겨 적을 때 헷갈리는 l·o·0·1 을 뺀 32자. 글자마다 5비트를 그대로 쓰므로 어느 글자도 더 자주 나오지 않는다.
const LETTERS = "abcdefghijkmnpqrstuvwxyz23456789";
const randomPassword = () => Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => LETTERS[byte & 31]).join("").replace(/.{4}(?=.)/g, "$&-");

function TemporaryPassword() {
  const [value, setValue] = useState(randomPassword);
  return <FormField label="임시 비밀번호" hint="자동으로 만든 값입니다. 직접 정하려면 12~128자로 적으세요.">
    <input type="text" name="password" className="mono" autoComplete="off" autoCapitalize="none" spellCheck={false} required minLength={12} maxLength={128}
      value={value} onChange={(event) => setValue(event.target.value)} />
  </FormField>;
}

const HandOver = ({ username, password }) => <div className="full">
  <p><strong>임시 비밀번호는 지금만 볼 수 있습니다.</strong> 본인에게 직접 전하세요. 로그인하면 새 비밀번호부터 정하게 됩니다.</p>
  <dl className="kv"><dt>ID</dt><dd className="mono">{username}</dd><dt>임시 비밀번호</dt><dd className="mono">{password}</dd></dl>
  <CopyButton autoFocus className="primary" text={`ID: ${username}\n임시 비밀번호: ${password}`} label="ID와 임시 비밀번호 복사" />
</div>;

function ScopeNext({ assignScope }) {
  const [state, setState] = useState({});
  async function next({ currentTarget }) {
    setState({ busy: true });
    try { await assignScope(currentTarget); }
    catch (failure) { setState({ error: errMsg(failure) }); }
  }
  return <div className="full">
    <p>담당자는 할당된 서버만 볼 수 있습니다. 아직 할당된 서버가 없습니다.{!isAdminSession() && " 개인 관리자 계정으로 로그인하면 서버를 할당할 수 있습니다."}</p>
    {isAdminSession() && <><button type="button" disabled={state.busy} onClick={next}>서버 할당</button> <FormMessage message={state} /></>}
  </div>;
}

const ROLES = {
  read: ["전체 조회", "모든 서버를 조회할 수 있습니다. SW 사용 신청은 할 수 없습니다."],
  request: [roleLabel("request"), "할당된 서버만 조회하고 SW 사용을 신청할 수 있습니다. 사용자 목록의 서버 할당에서 범위를 지정하세요."],
  admin: [roleLabel("admin"), "전체 서버와 사용자, 설정을 관리할 수 있습니다."],
};
const RoleField = ({ label, draft, change }) => <>
  <FormField label={label}>
    <select value={draft.role} onChange={(event) => change({ role: event.target.value })}>
      {Object.entries(ROLES).map(([role, [name]]) => <option value={role} key={role}>{name}</option>)}
    </select>
  </FormField>
  <p className="hint full">{ROLES[draft.role][1]}</p>
</>;

// assignScope 는 이 창을 서버 할당 창으로 바꾼다.
export function NewUserDialog({ initial, remember, submit, assignScope, ...dialog }) {
  const [draft, change] = useDraft(initial, remember);
  return <ActionFormDialog title="사용자 추가" label="사용자 생성" {...dialog} submit={async (data) => {
    const password = data.get("password");
    const { username } = await submit({ username: draft.username.trim(), role: draft.role, password });
    remember(null);
    return <><HandOver username={username} password={password} />{draft.role === "request" && <ScopeNext assignScope={assignScope} />}</>;
  }}>
    <FormField label="새 사용자 ID" hint="영문·숫자·점·밑줄·하이픈, 3~64자">
      <input type="text" autoComplete="off" autoCapitalize="none" spellCheck={false} required minLength={3} maxLength={64} value={draft.username}
        onChange={(event) => change({ username: event.target.value })} />
    </FormField>
    <TemporaryPassword />
    <RoleField label="초기 권한" draft={draft} change={change} />
  </ActionFormDialog>;
}

export function EditUserDialog({ user, initial, remember, submit, assignScope, ...dialog }) {
  const changed = (values) => Object.fromEntries(Object.entries(values).filter(([key, value]) => value !== user[key]));
  // 지금 값과 다른 칸만 남긴다. 나머지까지 남기면 그 사이 다른 관리자가 바꾼 것을 되돌린다.
  const [touched, change] = useDraft(initial, (values) => remember(changed(values)));
  const draft = { role: user.role, active: user.active, ...touched };
  const [reset, setReset] = useState(false);
  const mine = user.id === session.userId;
  const changes = changed(touched);
  return <ActionFormDialog title={`${user.username} 계정 변경`} label="변경 적용" {...dialog} canSubmit={reset || Object.keys(changes).length > 0}
    submit={async (data) => {
      const password = data.get("password");
      await submit(reset ? { ...changes, password } : changes);
      remember(null);
      return (reset || changes.role === "request") && <>
        {reset && <HandOver username={user.username} password={password} />}
        {reset && <p className="hint full">로그인 제한도 풀렸습니다.{user.mfa_enabled
          && " 다중 인증은 켜져 있어 인증 앱의 코드도 필요합니다. 인증 앱과 복구 코드를 모두 잃었으면 다중 인증도 초기화하세요."}</p>}
        {changes.role === "request" && <ScopeNext assignScope={assignScope} />}
      </>;
    }}>
    <RoleField label="사용자 권한" draft={draft} change={change} />
    <FormField label="계정 활성"><input type="checkbox" checked={draft.active} onChange={(event) => change({ active: event.target.checked })} /></FormField>
    {!mine && <FormField label="비밀번호 초기화"><input type="checkbox" checked={reset} onChange={(event) => setReset(event.target.checked)} /></FormField>}
    {reset && <TemporaryPassword />}
    {user.locked_until && <p className="hint full">비밀번호나 인증 코드를 여러 번 틀려 {fmtClock(user.locked_until * 1000)}까지 로그인하거나 비밀번호를 바꾸지 못할 수 있습니다.{
      !mine && " 비밀번호를 초기화하면 바로 풀립니다."}</p>}
    <p className="hint full">{mine ? <>본인 계정입니다. 변경하면 지금 로그인도 끝나 다시 로그인해야 합니다. 비밀번호는 <a href="#/accounts">내 계정</a>에서 바꾸세요.</>
      : "변경하면 이 사용자의 기존 로그인과 API 토큰이 해제됩니다."}
    {user.role === "request" && draft.role !== "request" && " 할당한 서버도 비워집니다."}</p>
  </ActionFormDialog>;
}

export const EndLoginsDialog = ({ user, ...dialog }) => <ActionFormDialog title={`${user.username} 로그인 끝내기`} label="로그인 끝내기" danger {...dialog}>
  <div className="full">
    <p>이 사용자가 로그인한 모든 곳에서 로그아웃합니다. API 토큰은 그대로입니다.</p>
    <p>비밀번호를 알면 다시 로그인할 수 있습니다. 막으려면 계정을 비활성으로 바꾸거나 비밀번호를 초기화하세요.</p>
  </div>
</ActionFormDialog>;

export const ResetMfaDialog = ({ user, ...dialog }) => <ActionFormDialog title={`${user.username} 다중 인증 초기화`} label="다중 인증 초기화" danger {...dialog}>
  <div className="full">
    <p>인증 앱과 복구 코드를 모두 잃은 사용자를 위한 기능입니다. 본인이 요청한 것이 맞는지 먼저 확인하세요.</p>
    <p>초기화하면 비밀번호만으로 로그인할 수 있게 되고, 지금 로그인은 모두 끝납니다. 다중 인증이 필수인 서버라면 다음 로그인 때 다시 등록합니다.</p>
  </div>
</ActionFormDialog>;

const MOST_IN_SCOPE = 1000; // 서버가 한 번에 받는 수
const SHOWN = 200;

// initial 과 load 의 답은 { hosts: 고를 수 있는 호스트, host_ids: 지금 범위, history }
export function ScopeDialog({ user, initial, load, submit, ...dialog }) {
  const [saved, setSaved] = useState(initial);
  const [selected, setSelected] = useState(() => new Set(initial.host_ids));
  const [search, setSearch] = useState("");
  const unanswered = useRef([]); // 저장하려 했지만 답을 받지 못한 범위들
  const assigned = new Set(saved.host_ids);
  const found = findHosts(saved.hosts, search).sort((a, b) => assigned.has(b.host_id) - assigned.has(a.host_id));
  const columns = [
    { title: "시각", sort: (row) => row.occurred_at, render: (row) => timeEl(row.occurred_at) },
    { title: "변경자", render: (row) => row.actor_name },
    { title: "이전 범위", render: (row) => `${number(row.old_host_ids.length)}대` },
    { title: "새 범위", render: (row) => `${number(row.new_host_ids.length)}대` },
  ];
  // 지금 범위에 여기서 넣고 뺀 것만 다시 적용한다. 고른 것을 그대로 두면 다음 저장이 다른 관리자의 변경을 되돌리거나, 지워진 호스트 때문에 또 거절된다.
  async function catchUp() {
    const latest = await load();
    const next = new Set(latest.host_ids);
    // 답을 잃은 저장이 닿았는지는 알 수 없어 그것과도 견준다. 처음 범위와만 견주면 그 저장으로 들어간 호스트를 여기서 다시 빼도 남의 것으로 보인다.
    for (const before of [assigned, ...unanswered.current]) {
      for (const { host_id: id } of latest.hosts) if (selected.has(id) && !before.has(id)) next.add(id);
      for (const id of before) if (!selected.has(id)) next.delete(id);
    }
    unanswered.current = [];
    setSaved(latest);
    setSelected(next);
  }
  async function save() {
    try { await submit([...selected], saved.host_ids); }
    catch (failure) {
      if (failure.unanswered) unanswered.current.push(selected);
      if (![409, 422].includes(failure.status)) throw failure; // 409 는 바뀐 범위, 422 는 지워진 호스트
      await catchUp();
      throw new Error("저장하지 않았습니다. 그사이 범위나 호스트 목록이 바뀌어, 지금 상태에 여기서 넣고 뺀 것을 합쳤습니다. 확인하고 다시 저장하세요.");
    }
  }
  return <ActionFormDialog title={`${user.username} · 서버 할당`} label="범위 저장" {...dialog} canSubmit={selected.size <= MOST_IN_SCOPE}
    submit={save}>
    <div className="full scope-editor">
      <p className="hint">담당자는 할당된 서버만 조회하고 SW 사용을 신청할 수 있습니다. 할당을 해제하면 해당 서버의 기존 신청 내역도 보이지 않습니다.</p>
      <input type="search" aria-label="호스트 범위 검색" placeholder="호스트명·호스트 ID·자산번호·IP 검색"
        value={search} onChange={(event) => setSearch(event.target.value)} />
      <p className="hint" role="status">선택 {number(selected.size)}대{selected.size > MOST_IN_SCOPE && ` · ${number(MOST_IN_SCOPE)}대까지 지정할 수 있습니다`}
        {found.length > SHOWN && ` · ${number(found.length)}대 중 ${SHOWN}대 표시. 검색어를 더 입력하세요.`}</p>
      <div className="scope-list" role="group" aria-label="할당할 서버">
        {!found.length && <div className="empty">조건에 맞는 호스트가 없습니다.</div>}
        {found.slice(0, SHOWN).map((host) => <label className="scope-row" key={host.host_id}>
          <input type="checkbox" aria-label={`${host.hostname} (${host.host_id})`} checked={selected.has(host.host_id)}
            onChange={(event) => {
              const next = new Set(selected);
              if (event.target.checked) next.add(host.host_id);
              else next.delete(host.host_id);
              setSelected(next);
            }} />
          <span><strong>{host.hostname}</strong><span className="muted">{[host.asset_no || "미등록 자산", host.host_id, host.ips.join(", ")].filter(Boolean).join(" · ")}</span></span>
        </label>)}
      </div>
      <details className="scope-history"><summary>권한 변경 이력 보기</summary>
        <SortableGrid frame={{ title: "범위 변경 이력", icon: "events" }} columns={columns} rows={saved.history}
          emptyMessage="범위 변경 이력이 없습니다." />
      </details>
    </div>
  </ActionFormDialog>;
}
