import { useId, useLayoutEffect, useRef, useState } from "react";
import { CopyButton } from "./form-controls";
import { QrCode } from "./qr-code";
import { saveFile } from "./save-file";
import { api, errMsg } from "./session";

const PASSWORD_RULES = "12~128자. 사용자 ID와 제품 이름은 넣을 수 없고, 흔히 쓰는 말, 이어지는 숫자나 자판, 되풀이한 글자만으로는 정할 수 없습니다. "
  + "대문자나 기호를 섞지 않아도 되니 서로 관계없는 낱말을 여러 개 이어 보세요.";

const post = (path, body) => api(path, { method: "POST", body: JSON.stringify(body) });

// 비밀번호나 코드로 본인을 확인하는 양식. wrong 은 거절의 code(없으면 상태 코드) → 고쳐야 할 칸의 name 이다.
// 틀렸으면 그 칸을 골라 두고, 맞는지 듣지 못했으면 입력을 그대로 둔 채 단추로 돌아온다.
function ConfirmForm({ submit, label, wrong, danger, onCancel, className, children }) {
  const [state, setState] = useState({});
  const form = useRef(null);
  const wanted = useRef(null); // 다시 그린 뒤 초점을 둘 칸. 답을 기다리느라 꺼져 있던 단추는 그 전에는 초점을 받지 못한다
  useLayoutEffect(() => {
    if (!state.error) return;
    const field = form.current.elements[wanted.current];
    field.focus();
    field.select?.();
  }, [state]);
  return <form ref={form} className={className} onSubmit={async (event) => {
    event.preventDefault();
    setState({ busy: true });
    try {
      await submit(Object.fromEntries(new FormData(form.current)));
      form.current?.reset();
      setState({});
    } catch (error) {
      wanted.current = wrong[error.code || error.status] || "go";
      setState({ error: errMsg(error) });
    }
  }}>
    {children}
    {state.error && <div className="error full" role="alert">{state.error}</div>}
    <div className="form-actions full">
      <button type="submit" name="go" className={danger ? "danger" : "primary"} disabled={state.busy}>{state.busy ? "확인하는 중…" : label}</button>
      {onCancel && <button type="button" disabled={state.busy} onClick={onCancel}>취소</button>}
    </div>
  </form>;
}

function Field({ label, hint, ...input }) {
  const id = useId();
  return <>
    <label htmlFor={id}>{label}</label>
    <div><input id={id} required maxLength={128} aria-describedby={hint && `${id}-hint`} {...input} />
      {hint && <p id={`${id}-hint`} className="hint">{hint}</p>}</div>
  </>;
}
const CurrentPassword = (props) => <Field label="현재 비밀번호" type="password" autoComplete="current-password" {...props} />;
const Code = (props) => <Field label="인증 코드" name="code" type="text" autoComplete="one-time-code" autoCapitalize="none" spellCheck={false}
  maxLength={64} {...props} />;

export const PasswordForm = ({ change, className }) => <ConfirmForm className={className} submit={change} label="비밀번호 변경"
  wrong={{ password_invalid: "current_password", 422: "new_password" }}>
  <CurrentPassword name="current_password" />
  <Field label="새 비밀번호" name="new_password" type="password" autoComplete="new-password" minLength={12} hint={PASSWORD_RULES} />
</ConfirmForm>;

export const MfaOffForm = ({ turnOff, className, onCancel }) => <ConfirmForm className={className} submit={turnOff} label="다중 인증 끄기" danger
  wrong={{ password_invalid: "password", mfa_invalid: "code" }} onCancel={onCancel}>
  <CurrentPassword name="password" autoFocus />
  <Code hint="인증 앱에 보이는 6자리 코드나 복구 코드" />
</ConfirmForm>;

// 다음 단계의 첫 문장. 앞 단계의 단추가 사라지므로 초점을 여기로 옮겨 이어서 읽게 한다.
function StepIntro({ children }) {
  const text = useRef(null);
  useLayoutEffect(() => { text.current.focus(); }, []);
  return <p ref={text} tabIndex={-1}>{children}</p>;
}

function Registration({ secret, uri, children }) {
  return <div className="mfa-step">
    <StepIntro>1. 휴대전화의 인증 앱(Google Authenticator, Microsoft Authenticator 등)으로 QR 코드를 찍으세요.</StepIntro>
    <QrCode text={uri} label="인증 앱으로 찍을 QR 코드" />
    <p className="hint">휴대전화로 보고 있으면 <a href={uri}>이 기기의 인증 앱에서 여세요</a>. 찍을 수 없으면 아래 키를 직접 입력하세요.</p>
    <dl className="kv"><dt>직접 입력할 키</dt>
      <dd><span className="mono">{secret.match(/.{1,4}/g).join(" ")}</span>{" "}<CopyButton text={secret} label="키 복사" /></dd></dl>
    <p>2. 인증 앱에 보이는 6자리 코드를 입력하세요.</p>
    {children}
  </div>;
}

function RecoveryCodes({ username, codes, onDone }) {
  const [kept, setKept] = useState(false);
  const list = codes.join("\n");
  return <div className="mfa-step">
    <StepIntro>다중 인증을 켰습니다. 인증 앱을 쓸 수 없을 때는 아래 복구 코드로 로그인합니다. 코드마다 한 번씩만 쓸 수 있습니다.</StepIntro>
    <p><strong>복구 코드는 지금만 볼 수 있습니다.</strong> 휴대전화와 다른 곳에 보관하세요.</p>
    <ul className="recovery-codes mono" aria-label="복구 코드">{codes.map((code) => <li key={code}>{code}</li>)}</ul>
    <div className="row-actions">
      <CopyButton text={list} label="모두 복사" />
      <button type="button" onClick={() => saveFile(new Blob([`swinventory ${username} 복구 코드\n\n${list}\n`], { type: "text/plain" }),
        "swinventory-recovery-codes.txt")}>파일로 저장</button>
    </div>
    <label className="check"><input type="checkbox" checked={kept} onChange={(event) => setKept(event.target.checked)} />
      복구 코드를 안전한 곳에 적어 두었습니다</label>
    <button type="button" className="primary" disabled={!kept} onClick={onDone}>계속</button>
  </div>;
}

// 켜거나 끈 답을 받지 못했거나 다른 탭에서 먼저 바꿨으면 409 가 온다. 그때는 recover 를 불러 지금 상태를 다시 읽게 한다.
export const whenStale = (request, recover) => async (data) => {
  try { await request(data); }
  catch (error) {
    if (error.status !== 409) throw error;
    await recover(error.message);
  }
};

// 비밀번호 확인 → 인증 앱에 키 옮기기 → 복구 코드 보관. 키와 복구 코드는 이 화면에서만 보이고 어디에도 남기지 않는다.
export function MfaSetup({ username, className, autoFocus, onDone, onCancel }) {
  const [registration, setRegistration] = useState(null);
  const [codes, setCodes] = useState(null);
  const [notice, setNotice] = useState("");
  if (codes) return <RecoveryCodes username={username} codes={codes} onDone={onDone} />;
  if (registration) return <Registration {...registration}>
    <ConfirmForm className={className} label="다중 인증 켜기" wrong={{ mfa_invalid: "code" }} onCancel={onCancel}
      submit={whenStale(async (data) => setCodes((await post("/v1/auth/mfa/enable", data)).recovery_codes),
        (message) => { setRegistration(null); setNotice(message); })}>
      <Code />
    </ConfirmForm>
  </Registration>;
  return <>
    {notice && <p className="error" role="alert">{notice}</p>}
    <ConfirmForm className={className} label="인증 앱 등록" wrong={{ password_invalid: "password" }} onCancel={onCancel}
      submit={whenStale(async (data) => setRegistration(await post("/v1/auth/mfa/setup", data)), onDone)}>
      <CurrentPassword name="password" autoFocus={autoFocus} />
    </ConfirmForm>
  </>;
}
