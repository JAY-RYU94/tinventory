import { useRef, useState } from "react";
import { cidrRange } from "./cidr";
import { EditorDialog, FormField, FormMessage } from "./form-controls";
import { api, errMsg } from "./session";

const rangesPath = "/v1/network/ip-ranges";
const MAX_RANGES = 100;

export function IpRangesManager({ refresh, notify }) {
  const [settings, setSettings] = useState(null);
  const [opener, setOpener] = useState(null);
  const [draft, setDraft] = useState({ cidr: "", label: "" });
  const [editing, setEditing] = useState(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState({});
  const [error, setError] = useState("");
  const [conflict, setConflict] = useState(false);
  const cidrInput = useRef(null);
  const failed = useRef(false); // 저장하지 못한 적이 있다. 답만 잃었거나 다른 관리자가 먼저 바꿨으면 뒤의 목록에 붙은 지역명이 서버와 다르다
  const preview = cidrRange(draft.cidr);
  const same = preview && settings?.rules.find((rule) => rule.cidr === preview.cidr && rule.cidr !== editing);
  const full = !editing && settings?.rules.length >= MAX_RANGES;
  const ready = !!preview && !same && !full && !!draft.label.trim() && !busy && !conflict;

  function startEditing(rule = null) {
    setEditing(rule?.cidr || null);
    setDraft(rule ? { ...rule } : { cidr: "", label: "" });
    setError("");
    setMessage({});
    cidrInput.current?.focus();
  }

  async function load() {
    setBusy(true);
    setError("");
    try {
      const latest = await api(rangesPath);
      setSettings(latest);
      setConflict(false);
      // 적던 것은 그대로 둔다. 고치던 대역을 다른 관리자가 지웠으면 새로 등록하는 것이 된다.
      setEditing((cidr) => (latest.rules.some((rule) => rule.cidr === cidr) ? cidr : null));
      cidrInput.current?.focus();
    } catch (failure) {
      setError(errMsg(failure));
    } finally { setBusy(false); }
  }

  async function save(nextRules, successText, keepsDraft = false) {
    if (busy || conflict || !settings) return;
    setBusy(true);
    setError("");
    setMessage({ pending: "저장 중…" });
    try {
      const result = await api(rangesPath, {
        method: "PUT", body: JSON.stringify({ rules: nextRules, expected_revision: settings.revision }),
      });
      setSettings(result);
      if (keepsDraft) cidrInput.current?.focus(); else startEditing();
      setMessage({ success: successText });
      refresh();
      notify(successText);
    } catch (failure) {
      failed.current = true;
      setMessage({});
      setError(errMsg(failure));
      setConflict(failure.status === 409);
    } finally { setBusy(false); }
  }

  async function submit(event) {
    event.preventDefault();
    if (!ready) return;
    const next = settings.rules.filter((rule) => rule.cidr !== editing);
    next.push({ cidr: preview.cidr, label: draft.label.trim() });
    await save(next, editing ? "IP 지역 대역을 수정했습니다." : "IP 지역 대역을 등록했습니다.");
  }

  async function remove(rule) {
    if (busy || conflict || !confirm(`${rule.cidr} · ${rule.label} 대역을 삭제할까요?`)) return;
    await save(settings.rules.filter((item) => item.cidr !== rule.cidr), "IP 지역 대역을 삭제했습니다.", rule.cidr !== editing);
  }

  return <>
    <button type="button" onClick={(event) => {
      setOpener(event.currentTarget);
      setSettings(null);
      failed.current = false;
      startEditing();
      load();
    }}>IP 대역 설정</button>
    {opener && <EditorDialog title="IP 지역 대역 설정" className="ip-range-dialog" opener={opener}
      onClose={() => { setOpener(null); setError(""); setMessage({}); if (failed.current) refresh(); }} busy={busy}>
      {(close) => <>
        <p className="hint">IP 대역에 지역명을 붙이면 IP 목록에 함께 보입니다. 대역이 겹치면 더 좁은 대역의 이름을 씁니다.</p>
        {error && <div className="error" role="alert">{error}</div>}
        {!settings ? <>
          {busy && <p role="status">IP 대역을 불러오는 중…</p>}
          <div className="dialog-actions">
            <button type="button" disabled={busy} onClick={() => close()}>닫기</button>
            {error && <button type="button" disabled={busy} onClick={load}>다시 불러오기</button>}
          </div>
        </> : <>
          <div className="ip-range-list" role="group" aria-label="등록된 IP 대역">
            {!settings.rules.length && <p className="empty">등록된 대역이 없습니다. 대역을 추가하면 IP 목록에 지역명이 표시됩니다.</p>}
            {settings.rules.map((rule) => <div className="ip-range-row" key={rule.cidr}>
              <div><strong>{rule.label}</strong><code>{rule.cidr}</code><span className="muted">{cidrRange(rule.cidr)?.range}</span></div>
              <span className="row-actions">
                <button type="button" aria-label={`${rule.label} 편집`} disabled={busy || conflict} onClick={() => startEditing(rule)}>편집</button>
                <button type="button" aria-label={`${rule.label} 삭제`} disabled={busy || conflict} onClick={() => remove(rule)}>삭제</button>
              </span>
            </div>)}
          </div>
          <form className="form ip-range-form" onSubmit={submit}>
            <h3 className="full">{editing ? "대역 수정" : "대역 추가"}</h3>
            <FormField label="IP 대역" hint="예: 10.20.4.0/22, 192.168.30.64/26, 2001:db8::/32. 길이를 적지 않으면 주소 하나입니다.">
              <input ref={cidrInput} type="text" autoComplete="off" spellCheck="false" placeholder="10.20.4.0/22" value={draft.cidr}
                onChange={(event) => setDraft((current) => ({ ...current, cidr: event.target.value }))} required />
            </FormField>
            <div className="ip-range-preview full" aria-live="polite">
              <span>적용 IP 범위</span>
              {preview ? <><strong>{preview.range}</strong><small>{preview.cidr}</small></>
                : <span className="muted">10.20.4.0/22 나 2001:db8::/32 처럼 적으면 범위가 표시됩니다.</span>}
              {same && <span className="full">이미 ‘{same.label}’(으)로 등록된 대역입니다. 위 목록에서 편집하세요.</span>}
            </div>
            <FormField label="지역명">
              <input type="text" maxLength={80} placeholder="예: 서울 연구망" value={draft.label}
                onChange={(event) => setDraft((current) => ({ ...current, label: event.target.value }))} required />
            </FormField>
            {full && <p className="hint full">대역은 {MAX_RANGES}개까지 등록할 수 있습니다. 쓰지 않는 대역을 지운 뒤 등록하세요.</p>}
            <div className="full"><FormMessage message={message} /></div>
            <div className="dialog-actions full">
              {conflict
                ? <button type="button" disabled={busy} onClick={load}>최신 목록 불러오기</button>
                : <button type="button" disabled={busy} onClick={() => startEditing()}>새 대역 작성</button>}
              <button type="button" disabled={busy} onClick={() => close()}>닫기</button>
              <button type="submit" className="primary" disabled={!ready}>
                {busy ? "저장 중…" : editing ? "수정 저장" : "대역 등록"}
              </button>
            </div>
          </form>
        </>}
      </>}
    </EditorDialog>}
  </>;
}
