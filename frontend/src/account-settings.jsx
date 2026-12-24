import { useId, useState } from "react";
import { useFeedback } from "./form-controls";
import { errMsg } from "./session";
import { GridSearch, GridSelect, SortableGrid } from "./ui-table";

export function PersonalAccount({ account, changePassword }) {
  const id = useId();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(event) {
    event.preventDefault();
    if (busy) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    setBusy(true);
    setError("");
    try {
      await changePassword({ current_password: data.get("current"), new_password: data.get("next") });
      form.reset();
    } catch (failure) {
      form.elements.current.value = "";
      setError(errMsg(failure));
    } finally {
      setBusy(false);
    }
  }

  return <div>
    <div className="page-heading"><div><h1>내 계정</h1>{account.kind === "session" && <p className="muted">{account.username}</p>}</div></div>
    {account.kind === "session" ? <>
      <h2>내 비밀번호 변경</h2>
      <p className="hint section-hint">변경하면 이 계정의 기존 로그인과 API 토큰이 해제됩니다.</p>
      <form className="panel form personal-form" onSubmit={submit}>
        <label htmlFor={`${id}-current`}>현재 비밀번호</label>
        <div><input id={`${id}-current`} name="current" type="password" autoComplete="current-password" required maxLength={128} /></div>
        <label htmlFor={`${id}-next`}>새 비밀번호</label>
        <div><input id={`${id}-next`} name="next" type="password" autoComplete="new-password" required minLength={12} maxLength={128}
          aria-describedby={`${id}-hint`} /><p id={`${id}-hint`} className="hint">12~128자</p></div>
        <div className="full form-actions"><button type="submit" className="primary" disabled={busy}>비밀번호 변경</button>
          {error && <span className="error" role="alert">{error}</span>}
        </div>
      </form>
    </> : <div className="panel">토큰으로 접속했습니다. 비밀번호 변경은 ID·비밀번호로 로그인한 계정에서 사용할 수 있습니다.</div>}
  </div>;
}

export function AccountGrid({ frame, initialRows, initialQuery, initialStatus = "", search, statusOptions, loadRows,
  columns, matches, emptyMessage, sync }) {
  const [rows, setRows] = useState(initialRows);
  const [query, setQuery] = useState(initialQuery);
  const [status, setStatus] = useState(initialStatus);
  const [notice, feedback] = useFeedback();
  const update = (nextQuery, nextStatus) => {
    setQuery(nextQuery);
    setStatus(nextStatus);
    sync({ q: nextQuery.trim(), status: nextStatus });
  };
  const refresh = async () => setRows(await loadRows());
  const visible = rows.filter((row) => matches(row, query.trim().toLowerCase(), status));
  return <div className="list-workspace">
    <SortableGrid frame={{ ...frame, as: "h1", actions: frame.actions(refresh, notice) }} columns={columns(refresh, notice)} rows={visible}
      emptyMessage={emptyMessage} toolbar={<>
        <GridSearch {...search} value={query} onChange={(next) => update(next, status)} />
        {statusOptions && <GridSelect label="상태" ariaLabel="토큰 상태" value={status} options={statusOptions}
          onChange={(next) => update(query, next)} />}
      </>} />
    {feedback}
  </div>;
}
