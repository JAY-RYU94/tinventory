import { cloneElement, isValidElement, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { formDrafts } from "./screen-state";
import { ADMIN_ONLY, errMsg, isAdmin, isAdminSession } from "./session";
import { closeDialog } from "./workspace";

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
export const AdminNote = () => isAdmin() ? null : <p className="hint admin-note">변경·삭제·생성은 {ADMIN_ONLY}.</p>;

// 누가 했는지 남겨야 하는 일은 관리자라도 토큰으로 할 수 없다. 단추가 없는 까닭을 적는다.
export const PersonalLoginNote = ({ work }) => isAdmin() && !isAdminSession()
  ? <p className="hint">{work} 관리자 개인 계정으로 로그인한 뒤 할 수 있습니다.</p> : null;

export function FormMessage({ message = {} }) {
  return <span className="msg">
    <span className={message.success ? "result-ok" : "muted"} role="status">{message.success || message.pending}</span>
    <span className="result-err" role="alert">{message.error}</span>
  </span>;
}

// https 가 아닌 주소에서는 브라우저가 클립보드를 주지 않는다. 그때 source(ref)가 있으면 그 글자를 선택해 두고, 없으면 failed 로 다른 방법을 알린다.
export function CopyButton({ text, label, source, failed = "복사하지 못했습니다. 직접 선택해 복사하세요.", ...button }) {
  const [result, setResult] = useState("");
  return <><button type="button" {...button} onClick={async () => {
    try { await navigator.clipboard.writeText(text); setResult("복사했습니다."); }
    catch {
      if (source) document.getSelection().selectAllChildren(source.current);
      setResult(source ? "복사하지 못해 선택해 두었습니다. Ctrl+C 로 복사하세요." : failed);
    }
  }}>{label}</button><span className="muted" role="status">{result}</span></>;
}

// 여러 줄로 쓴 글은 취소나 Escape 한 번에 사라지지 않게 묻는다.
function mayDiscard(dialog) {
  const written = [...dialog.querySelectorAll("textarea")].some((field) => field.value !== field.defaultValue);
  return !written || confirm("쓰던 글을 지우고 닫을까요?");
}

// 취소·Escape 로 닫을 때만 묻는다. 처리를 마친 close(값)은 묻지 않고 닫는다.
export function EditorDialog({ title, opener, onClose, busy, className = "", children }) {
  const id = useId();
  const dialog = useRef(null);
  const mayLeave = () => !busy && mayDiscard(dialog.current);
  const close = (value) => { if (value || mayLeave()) dialog.current?.close(value); };
  useLayoutEffect(() => {
    dialog.current.showModal();
    return () => { if (opener?.isConnected) opener.focus(); };
  }, [opener]);
  // Chromium 은 Escape 를 이어서 누르면 cancel 을 막아도 창을 닫는다. 그래서 글쇠를 먼저 받는다. 누른 단추가 꺼지면 초점이 창 밖에 있으므로 문서에서 듣는다.
  // 처리가 끝난 것이 보이는 순간부터 닫을 수 있어야 하므로 화면과 함께 바꾼다.
  useLayoutEffect(() => {
    function keydown(event) {
      const clearsSearch = event.target.type === "search" && event.target.value;
      if (event.key !== "Escape" || event.defaultPrevented || event.isComposing || clearsSearch) return;
      event.preventDefault();
      close();
    }
    document.addEventListener("keydown", keydown);
    return () => document.removeEventListener("keydown", keydown);
  });
  return <dialog ref={dialog} className={`editor-dialog ${className}`} aria-labelledby={id}
    onCancel={(event) => { if (!mayLeave()) event.preventDefault(); }}
    onClose={(event) => onClose(event.currentTarget.returnValue)}>
    <h2 id={id}>{title}</h2>
    {children(close)}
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

// 쓰던 값을 key 로 남기는 창에 넘기는 것. 다른 화면에 다녀와도 이어서 쓰고, 창을 닫거나 remember(null) 을 부르면 버린다. 비밀번호와 토큰은 넣지 않는다.
export const draftProps = (key, empty) => ({
  initial: formDrafts.get(key) || empty,
  remember: (draft) => formDrafts.set(key, draft),
  onClose: () => { formDrafts.delete(key); closeDialog(); },
});
export function useDraft(initial, remember) {
  const [draft, setDraft] = useState(initial);
  return [draft, (patch) => {
    const next = { ...draft, ...patch };
    setDraft(next);
    remember(next);
  }];
}

// submit 이 요소를 돌려주면 창을 닫지 않고 양식 자리에 보여 준다. 한 번만 볼 수 있는 값이나 이어서 할 일을 알릴 때 쓴다.
// reread 는 실패한 채 닫을 때 부른다. 처리됐는데 답만 잃었거나 그사이 다른 사람이 바꿔 거절됐으면, 뒤에 보이는 목록이 서버와 다르다.
export function ActionFormDialog({
  title, opener, onClose, submit, label, children, danger, canSubmit = true, reread,
}) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState({});
  const [result, setResult] = useState(null);
  return <EditorDialog title={title} opener={opener} busy={busy} onClose={(value) => { onClose(value); if (message.error) reread?.(); }}>
    {(close) => result ? <div className="form">
      {result}
      <div className="dialog-actions full"><button type="button" onClick={() => close("saved")}>닫기</button></div>
    </div> : <form className="form" onSubmit={async (event) => {
      event.preventDefault();
      if (busy || !canSubmit) return;
      const data = new FormData(event.currentTarget);
      setBusy(true);
      setMessage({});
      try {
        const shown = await submit(data);
        if (isValidElement(shown)) setResult(shown); else close("saved"); // API 의 응답을 그대로 돌려주는 submit 도 있다
      } catch (error) {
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
