import { useLayoutEffect, useRef, useState } from "react";
import { ActionFormDialog, EditorDialog, FormField, FormMessage } from "./form-controls";
import { SortableGrid } from "./ui-table";

export function UserDialog({ user, initial, remember, roleLabel, submit, onClose, opener, errorMessage }) {
  const [draft, setDraft] = useState(initial);
  const [reset, setReset] = useState(false);
  function change(patch) {
    const next = { ...draft, ...patch };
    setDraft(next);
    remember(next);
  }
  const canSubmit = !user || draft.role !== user.role || draft.active !== user.active || reset;
  return <ActionFormDialog title={user ? `${user.username} 계정 변경` : "사용자 추가"} opener={opener} onClose={onClose}
    errorMessage={errorMessage} label={user ? "변경 적용" : "사용자 생성"} canSubmit={canSubmit} clearPasswordOnError
    submit={async (data) => {
      const password = data.get("password");
      const changes = user ? {
        ...(user.role !== draft.role ? { role: draft.role } : {}),
        ...(user.active !== draft.active ? { active: draft.active } : {}),
        ...(password ? { password } : {}),
      } : { username: draft.username.trim(), role: draft.role, password };
      try { await submit(changes); }
      catch (error) { setReset(false); throw error; }
    }}>
    {!user && <FormField label="새 사용자 ID" hint="영문·숫자·점·밑줄·하이픈, 3~64자">
      <input type="text" autoComplete="off" required minLength={3} maxLength={64} value={draft.username}
        onChange={(event) => change({ username: event.target.value })} />
    </FormField>}
    {!user && <FormField label="초기 비밀번호" hint="12~128자">
      <input type="password" name="password" autoComplete="new-password" required minLength={12} maxLength={128} />
    </FormField>}
    <FormField label={user ? "사용자 권한" : "초기 권한"}>
      <select value={draft.role} onChange={(event) => change({ role: event.target.value })}>
        {["read", "request", "admin"].map((role) => <option value={role} key={role}>{role === "read" ? "전체 조회" : roleLabel(role)}</option>)}
      </select>
    </FormField>
    <p className="hint full">{{ read: "모든 서버를 조회할 수 있습니다. SW 사용 신청은 할 수 없습니다.",
      request: "할당된 서버만 조회하고 SW 사용을 신청할 수 있습니다. 사용자 목록의 서버 할당에서 범위를 지정하세요.",
      admin: "전체 서버와 사용자, 설정을 관리할 수 있습니다." }[draft.role]}</p>
    {user && <>
      <FormField label="계정 활성"><input type="checkbox" checked={draft.active} onChange={(event) => change({ active: event.target.checked })} /></FormField>
      <FormField label="비밀번호 초기화" hint="비워 두면 유지합니다.">
        <input type="password" name="password" autoComplete="new-password" minLength={12} maxLength={128}
          onChange={(event) => setReset(!!event.target.value)} />
      </FormField>
      <p className="hint full">변경하면 이 사용자의 기존 로그인과 API 토큰이 해제됩니다.</p>
    </>}
  </ActionFormDialog>;
}

export function ScopeDialog({ user, hosts, initialIds, history, time, opener, onClose, submit, errorMessage }) {
  const [selected, setSelected] = useState(() => new Set(initialIds));
  const [search, setSearch] = useState("");
  const term = search.trim().toLowerCase();
  const filtered = hosts.filter((host) => [host.hostname, host.host_id, host.asset_no, ...(host.ips || [])].join(" ").toLowerCase().includes(term));
  const columns = [
    { title: "시각", sort: (row) => row.occurred_at, render: (row) => time(row.occurred_at) },
    { title: "변경자", render: (row) => row.actor_name },
    { title: "이전 범위", render: (row) => `${row.old_host_ids.length}대` },
    { title: "새 범위", render: (row) => `${row.new_host_ids.length}대` },
  ];
  return <ActionFormDialog title={`${user.username} · 서버 할당`} opener={opener} onClose={onClose}
    submit={() => submit([...selected])} errorMessage={errorMessage} label="범위 저장">
    <div className="full">
      <p className="hint">담당자는 할당된 서버만 조회하고 SW 사용을 신청할 수 있습니다. 할당을 해제하면 해당 서버의 기존 신청 내역도 보이지 않습니다.</p>
      <input type="search" aria-label="호스트 범위 검색" placeholder="호스트명·호스트 ID·자산번호·IP 검색"
        value={search} onChange={(event) => setSearch(event.target.value)} />
      <p className="hint" role="status">선택 {selected.size}대</p>
      <div className="scope-list" role="group" aria-label="할당할 서버">
        {!filtered.length && <div className="empty">조건에 맞는 호스트가 없습니다.</div>}
        {filtered.map((host) => <label className="scope-row" key={host.host_id}>
          <input type="checkbox" aria-label={`${host.hostname} (${host.host_id})`} checked={selected.has(host.host_id)}
            onChange={(event) => {
              const next = new Set(selected);
              if (event.target.checked) next.add(host.host_id);
              else next.delete(host.host_id);
              setSelected(next);
            }} />
          <span><strong>{host.hostname}</strong><span className="muted"> · {host.asset_no || "미등록 자산"} · {host.host_id} · {(host.ips || []).join(", ")}</span></span>
        </label>)}
      </div>
      <details className="scope-history"><summary>권한 변경 이력 보기</summary>
        <SortableGrid frame={{ title: "범위 변경 이력", icon: "events" }} columns={columns} rows={history}
          emptyMessage="범위 변경 이력이 없습니다." />
      </details>
    </div>
  </ActionFormDialog>;
}

export function RevokeTokenDialog({ token, owner, roleLabel, opener, onClose, submit, errorMessage }) {
  return <ActionFormDialog title="API 토큰 회수" opener={opener} onClose={onClose} submit={submit}
    errorMessage={errorMessage} label="토큰 회수" danger>
    <div className="full">
      <p><strong>{token.name}</strong></p><p className="muted">{owner} · {roleLabel(token.role)}</p>
      <p>{token.role === "ingest" ? "이 토큰을 사용하는 수집기의 전송이 즉시 중단됩니다. 새 토큰으로 수집기 설정을 변경해야 합니다."
        : "이 토큰을 사용하는 API 연결이 즉시 차단됩니다. 회수한 토큰은 다시 사용할 수 없습니다."}</p>
    </div>
  </ActionFormDialog>;
}

export function IssueTokenDialog({ users, initial, remember, roleLabel, time, opener, onClose, submit, errorMessage }) {
  const [draft, setDraft] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [secret, setSecret] = useState("");
  const [message, setMessage] = useState({});
  const copyButton = useRef(null);
  const secretField = useRef(null);
  const ingest = draft.role === "ingest";
  const canAdmin = users.some((user) => user.id === draft.owner && user.role === "admin");
  const duration = Number(draft.hours === "custom" ? draft.custom : draft.hours);
  useLayoutEffect(() => { if (secret) copyButton.current.focus(); }, [secret]);
  function change(patch) {
    const next = { ...draft, ...patch };
    if (next.role === "ingest") next.owner = "";
    if (next.role === "admin" && !users.some((user) => user.id === next.owner && user.role === "admin")) next.role = "read";
    setDraft(next);
    remember(next);
  }
  return <EditorDialog title="API 토큰 발급" opener={opener} onClose={onClose} busy={busy}>
    {(close) => secret ? <div className="form">
      <p className="full">발급된 JWT는 이 화면에서만 확인할 수 있습니다. 닫기 전에 복사하세요.</p>
      <div className="full"><textarea readOnly ref={secretField} aria-label="발급된 JWT" rows={5} value={secret} /></div>
      <div className="full"><FormMessage message={message} /></div>
      <div className="dialog-actions full">
        <button className="primary" type="button" ref={copyButton} onClick={async () => {
          try { await navigator.clipboard.writeText(secret); setMessage({ success: "복사했습니다." }); }
          catch (_) { secretField.current.focus(); secretField.current.select(); setMessage({ pending: "토큰을 선택했습니다. 직접 복사하세요." }); }
        }}>토큰 복사</button>
        <button type="button" onClick={() => close("saved")}>닫기</button>
      </div>
    </div> : <form className="form" onSubmit={async (event) => {
      event.preventDefault();
      if (busy) return;
      setBusy(true);
      setMessage({});
      try {
        const result = await submit({ name: draft.name.trim(), role: draft.role, user_id: ingest ? null : draft.owner,
          host_id: ingest ? (draft.hostId || "").trim() : null, expires_hours: duration });
        setSecret(result.access_token);
      } catch (failure) { setMessage({ error: errorMessage(failure) }); }
      finally { setBusy(false); }
    }}>
      <FormField label="토큰 이름"><input type="text" required maxLength={100} value={draft.name}
        onChange={(event) => change({ name: event.target.value })} /></FormField>
      <FormField label="토큰 사용자"><select required={!ingest} disabled={ingest} value={draft.owner}
        onChange={(event) => change({ owner: event.target.value })}>
        <option value="">사용자 선택</option>{users.filter((user) => user.active).map((user) => <option key={user.id} value={user.id}>{user.username}</option>)}
      </select></FormField>
      <FormField label="발급 권한"><select value={draft.role} onChange={(event) => change({ role: event.target.value })}>
        {["read", "ingest", "admin"].map((role) => <option key={role} value={role} disabled={role === "admin" && !canAdmin}>{roleLabel(role)}</option>)}
      </select></FormField>
      {ingest && <FormField label="호스트 ID" hint="호스트 상세의 ID를 입력하세요. 새 호스트는 Linux machine-id 또는 Windows MachineGuid를 사용합니다.">
        <input type="text" required maxLength={128} value={draft.hostId || ""} onChange={(event) => change({ hostId: event.target.value })} />
      </FormField>}
      <p className="hint full">{{ read: users.find((user) => user.id === draft.owner)?.role === "request"
        ? "이 담당자에게 할당된 서버만 조회할 수 있습니다." : "전체 서버·소프트웨어·네트워크 정보를 조회합니다.",
        admin: "사용자·권한·설정 변경과 데이터 삭제를 포함한 관리 작업을 허용합니다.", ingest: "지정한 호스트의 수집 정보만 전송할 수 있습니다." }[draft.role]}</p>
      <FormField label="만료 기간"><select value={draft.hours} onChange={(event) => change({ hours: event.target.value })}>
        {[["24", "1일"], ["168", "7일"], ["720", "30일"], ["custom", "직접 입력"]].map(([value, label]) => <option key={value} value={value}>{label}</option>)}
      </select></FormField>
      {draft.hours === "custom" && <div className="full"><input type="number" aria-label="유효 시간(시간)" min={1} max={720} required
        value={draft.custom ?? 24} onChange={(event) => change({ custom: event.target.value })} /></div>}
      <p className="hint full">{duration >= 1 && duration <= 720 ? `만료 예정: ${time(new Date(Date.now() + duration * 3600000).toISOString())}`
        : "유효 시간은 1~720시간입니다."}</p>
      <div className="full"><FormMessage message={message} /></div>
      <div className="dialog-actions full"><button type="button" disabled={busy} onClick={() => close()}>취소</button>
        <button type="submit" className="primary" disabled={busy}>JWT 발급</button></div>
    </form>}
  </EditorDialog>;
}
