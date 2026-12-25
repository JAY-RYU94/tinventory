import { useLayoutEffect, useRef, useState } from "react";
import { ActionFormDialog, EditorDialog, FormField, FormMessage } from "./form-controls";
import { roleLabel } from "./labels";
import { errMsg } from "./session";
import { fmtTime } from "./time";

export function RevokeTokenDialog({ token, owner, opener, onClose, submit }) {
  return <ActionFormDialog title="API 토큰 회수" opener={opener} onClose={onClose} submit={submit}
    label="토큰 회수" danger>
    <div className="full">
      <p><strong>{token.name}</strong></p><p className="muted">{owner} · {roleLabel(token.role)}</p>
      <p>{token.role === "ingest" ? "이 토큰을 사용하는 수집기의 전송이 즉시 중단됩니다. 새 토큰으로 수집기 설정을 변경해야 합니다."
        : "이 토큰을 사용하는 API 연결이 즉시 차단됩니다. 회수한 토큰은 다시 사용할 수 없습니다."}</p>
    </div>
  </ActionFormDialog>;
}

export function IssueTokenDialog({ users, initial, remember, opener, onClose, submit }) {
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
          catch { secretField.current.focus(); secretField.current.select(); setMessage({ pending: "토큰을 선택했습니다. 직접 복사하세요." }); }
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
      } catch (failure) { setMessage({ error: errMsg(failure) }); }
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
      <p className="hint full">{{ read: "서버·소프트웨어·네트워크 정보를 조회합니다.",
        admin: "사용자·권한·설정 변경과 데이터 삭제를 포함한 관리 작업을 허용합니다.", ingest: "지정한 호스트의 수집 정보만 전송할 수 있습니다." }[draft.role]}</p>
      <FormField label="만료 기간"><select value={draft.hours} onChange={(event) => change({ hours: event.target.value })}>
        {[["24", "1일"], ["168", "7일"], ["720", "30일"], ["custom", "직접 입력"]].map(([value, label]) => <option key={value} value={value}>{label}</option>)}
      </select></FormField>
      {draft.hours === "custom" && <div className="full"><input type="number" aria-label="유효 시간(시간)" min={1} max={720} required
        value={draft.custom ?? 24} onChange={(event) => change({ custom: event.target.value })} /></div>}
      <p className="hint full">{duration >= 1 && duration <= 720 ? `만료 예정: ${fmtTime(new Date(Date.now() + duration * 3600000).toISOString())}`
        : "유효 시간은 1~720시간입니다."}</p>
      <div className="full"><FormMessage message={message} /></div>
      <div className="dialog-actions full"><button type="button" disabled={busy} onClick={() => close()}>취소</button>
        <button type="submit" className="primary" disabled={busy}>JWT 발급</button></div>
    </form>}
  </EditorDialog>;
}
