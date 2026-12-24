import { cloneElement, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { ADMIN_ONLY, errMsg, isAdmin } from "./session";

export function FormField({ label, hint, error, children }) {
  const id = useId();
  const inputId = children.props.id || id;
  const described = [children.props["aria-describedby"], hint && `${inputId}-hint`, error && `${inputId}-error`].filter(Boolean);
  return <>
    <label htmlFor={inputId}>{label}</label>
    <div>
      {cloneElement(children, { id: inputId, "aria-invalid": error ? true : children.props["aria-invalid"],
        "aria-describedby": described.length ? described.join(" ") : undefined })}
      {error && <div className="field-error" id={`${inputId}-error`} role="alert">{error}</div>}
      {hint && <div className="hint" id={`${inputId}-hint`}>{hint}</div>}
    </div>
  </>;
}

// 조회 전용이면 관리자 전용 컨트롤을 끄고 이유를 먼저 알린다 — 폼을 채우고 눌러 본 뒤에야 403 을 만나지 않게.
export const AdminNote = () => isAdmin() ? null : <p className="hint admin-note">조회 권한으로 접속했습니다. 변경·삭제·생성은 {ADMIN_ONLY}.</p>;

export function FormMessage({ message = {} }) {
  return <span className="msg">
    <span className={message.success ? "result-ok" : "muted"} role="status">{message.success || message.pending}</span>
    <span className="result-err" role="alert">{message.error}</span>
  </span>;
}

// canClose 는 취소·Escape 로 닫기 전에만 묻는다. 처리를 마친 close(값)은 묻지 않고 닫는다.
export function EditorDialog({ title, opener, onClose, busy, canClose = () => true, className = "", children }) {
  const id = useId();
  const dialog = useRef(null);
  useLayoutEffect(() => {
    dialog.current.showModal();
    return () => { if (opener?.isConnected) opener.focus(); };
  }, [opener]);
  return <dialog ref={dialog} className={`editor-dialog ${className}`} aria-labelledby={id}
    onCancel={(event) => { if (busy || !canClose(event.currentTarget)) event.preventDefault(); }}
    onClose={(event) => onClose(event.currentTarget.returnValue)}>
    <h2 id={id}>{title}</h2>
    {children((value) => { if (value || canClose(dialog.current)) dialog.current?.close(value); })}
  </dialog>;
}

export function useFeedback() {
  const [message, setMessage] = useState(null);
  useEffect(() => {
    if (!message) return;
    const timer = setTimeout(() => setMessage(null), 8000);
    return () => clearTimeout(timer);
  }, [message]);
  const feedback = message && <div className="feedback" role={message.role}>{message.text}
    <button type="button" aria-label="알림 닫기" onClick={() => setMessage(null)}>닫기</button>
  </div>;
  return [(text, role = "status") => setMessage(text ? { text, role } : null), feedback];
}

export function ActionFormDialog({
  title, opener, onClose, submit, label, children, danger, canSubmit = true, clearPasswordOnError,
}) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState({});
  return <EditorDialog title={title} opener={opener} onClose={onClose} busy={busy}>
    {(close) => <form className="form" onSubmit={async (event) => {
      event.preventDefault();
      if (busy || !canSubmit) return;
      const form = event.currentTarget;
      setBusy(true);
      setMessage({});
      try {
        await submit(new FormData(form));
        close("saved");
      } catch (error) {
        if (clearPasswordOnError) for (const input of form.querySelectorAll("input[type=password]")) input.value = "";
        setMessage({ error: errMsg(error) });
      } finally { setBusy(false); }
    }}>
      {typeof children === "function" ? children(busy) : children}
      <div className="full"><FormMessage message={message} /></div>
      <div className="dialog-actions full">
        <button type="button" disabled={busy} onClick={() => close()}>취소</button>
        <button type="submit" className={danger ? "danger" : "primary"} disabled={busy || !canSubmit}>{label}</button>
      </div>
    </form>}
  </EditorDialog>;
}
