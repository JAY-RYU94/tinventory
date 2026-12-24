import { useLayoutEffect, useRef, useState } from "react";
import { MfaSetup, PasswordForm } from "./account-security";
import { changePassword, resumeSession, session, signInWithAccount, signInWithToken } from "./session";
import { reloadScreen } from "./navigation";
import { Brand } from "./workspace";

const Logo = () => <div className="brand-lockup"><Brand /><strong className="brand">SWInventory</strong></div>;

export function Login({ message }) {
  const [account, setAccount] = useState({}); // question 은 비밀번호가 맞은 뒤 서버가 인증 코드를 물은 문구
  const [token, setToken] = useState({ error: message });
  const accountForm = useRef(null);
  const wanted = useRef("username"); // 다시 그린 뒤 초점을 둘 칸
  useLayoutEffect(() => { if (!account.busy) accountForm.current.elements[wanted.current]?.focus(); }, [account]);

  async function submitAccount(event) {
    event.preventDefault();
    const { question } = account;
    const { username, password, code } = event.currentTarget.elements;
    setAccount({ question, busy: true });
    try {
      await signInWithAccount({ username: username.value.trim(), password: password.value, code: code?.value });
    } catch ({ status, code: reason, message: error }) {
      if (reason === "mfa_required") {
        wanted.current = "code";
        setAccount({ question: error });
      } else if (reason === "mfa_invalid") {
        code.value = "";
        wanted.current = "code";
        setAccount({ question, error });
      } else if (status === 401) {
        password.value = "";
        wanted.current = "password";
        setAccount({ error });
      } else { // 맞는지 듣지 못했다. 그대로 다시 보낼 수 있게 둔다
        wanted.current = "go";
        setAccount({ question, error });
      }
    }
  }

  async function submitToken(event) {
    event.preventDefault();
    const input = event.currentTarget.elements.token;
    const candidate = input.value.trim();
    if (!candidate) return;
    setToken({ busy: true });
    try {
      await signInWithToken(candidate);
    } catch (error) {
      if (error.status === 401 || error.status === 403) input.value = "";
      setToken({ error: error.message });
    }
  }

  return <div className="login panel">
    <Logo />
    <h1>로그인</h1>
    {token.error ? <div className="error" role="alert">{token.error}</div>
      : <p className="muted">관리자에게 발급받은 계정으로 로그인하세요.</p>}
    <form ref={accountForm} onSubmit={submitAccount}>
      <label htmlFor="login-id">ID</label>
      <input id="login-id" name="username" autoComplete="username" required maxLength={64}
        onChange={() => { if (account.question) { wanted.current = "username"; setAccount({}); } }} />
      <label htmlFor="login-password">비밀번호</label>
      <input id="login-password" name="password" type="password" autoComplete="current-password" required maxLength={128} />
      {account.question && <>
        <label htmlFor="login-code">인증 코드</label>
        <input id="login-code" name="code" autoComplete="one-time-code" autoCapitalize="none" spellCheck={false} required maxLength={64}
          aria-describedby="login-code-hint" />
        <p className="hint" id="login-code-hint">{account.question}</p>
      </>}
      <button className="primary" type="submit" name="go" disabled={account.busy}>{account.busy ? "확인하는 중…" : "로그인"}</button>
      {account.error && <div className="error" role="alert">{account.error}</div>}
    </form>
    <details className="token-login">
      <summary>JWT·기존 토큰으로 로그인</summary>
      <form onSubmit={submitToken}>
        <label htmlFor="login-token" className="muted">토큰</label>
        <input id="login-token" name="token" type="password" placeholder="조회 토큰 또는 관리자 토큰" autoComplete="off" required />
        <button type="submit" disabled={token.busy}>토큰으로 접속</button>
      </form>
    </details>
  </div>;
}

const STEPS = {
  password_change_required: {
    title: "새 비밀번호 정하기",
    reason: "관리자가 정해 준 비밀번호로 로그인했습니다. 앞으로 쓸 비밀번호로 바꾸면 이어서 사용할 수 있습니다.",
    form: () => <PasswordForm change={async (passwords) => { await changePassword(passwords); reloadScreen(); }} />,
  },
  mfa_setup_required: {
    title: "다중 인증 켜기",
    reason: "이 서버에서는 비밀번호와 함께 인증 앱의 코드도 확인합니다. 인증 앱을 등록하면 이어서 사용할 수 있습니다.",
    form: () => <MfaSetup username={session.username} onDone={resumeSession} />,
  },
};
const UNKNOWN_STEP = { title: "로그인 마치기", reason: "이 화면이 모르는 절차가 남아 있습니다. 화면을 새로 고쳐도 같으면 관리자에게 알려 주세요.", form: () => null };

// 로그인했지만 먼저 끝내야 할 일이 남았을 때. 서버가 그 일 말고는 모두 거절하므로 메뉴 없이 이것만 보여 준다.
export function unfinishedSignIn(pending, keptAsset, onLogout) {
  const { title, reason, form } = Object.hasOwn(STEPS, pending) ? STEPS[pending] : UNKNOWN_STEP;
  return { title, element: <div className="login panel" key={pending}>
    <Logo />
    <h1>{title}</h1>
    <p className="muted">{reason}{keptAsset && " 입력하던 자산 정보는 남아 있습니다. 마치면 이어서 편집할 수 있습니다."}</p>
    {form()}
    <button type="button" className="link" onClick={onLogout}>로그아웃</button>
  </div> };
}
