import { Component, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { createRoot } from "react-dom/client";

// 세 번째 값은 누가 여는지다: 없음=조회 역할 이상, "all"=로그인한 모두, "request"=요청자와 관리자, "admin"=관리자.
// 요청자는 지정된 호스트만 볼 수 있어, 서버가 범위를 적용하는 화면만 보인다.
const menus = [
  ["현황", [["overview", "개요"]]],
  ["인벤토리", [
    ["hosts", "호스트", "all"], ["assets", "자산"], ["software", "소프트웨어"], ["kernels", "커널"],
    ["containers", "컨테이너"], ["network", "네트워크"],
  ]],
  ["보안·승인", [["business-apps", "업무용 앱"], ["sw-requests", "SW 사용 승인", "request"], ["cves", "취약점"]]],
  ["운영", [["events", "변경 이력", "all"], ["reports", "AI 리포트"], ["enroll", "서버 등록"]]],
  ["관리", [["users", "사용자 관리", "admin"], ["tokens", "API 토큰", "admin"], ["settings", "설정"]]],
  ["계정", [["accounts", "내 계정", "all"]]],
];

function canOpen(access, role, authKind) {
  if (role === "admin" || access === "all") return true;
  if (access === "request") return role === "request" && authKind === "session";
  return !access && role === "read";
}

export const screenNames = Object.fromEntries(menus.flatMap(([, links]) => links.map(([route, label]) => [route, label])));

const roleLabels = {
  admin: ["관리자", "ok", "관리자 권한으로 로그인했습니다"],
  request: ["요청자", "warn", "지정된 호스트를 보고 업무용 SW 사용 승인을 요청할 수 있습니다"],
  read: ["조회 전용", "neutral", "조회 권한으로 접속했습니다."],
};

export function Icon({ name }) {
  return <svg className="icon" aria-hidden="true" focusable="false"><use href={`/icons.svg#${name}`} /></svg>;
}

export const SCREEN_BROKEN = "화면을 표시하지 못했습니다. 다시 시도해도 같으면 관리자에게 알려 주세요.";
const ScreenError = ({ message, retry }) => <>
  <div className="error" role="alert">{message}</div><button type="button" onClick={retry}>다시 시도</button>
</>;

// 화면이나 창을 그리다 난 오류가 메뉴까지 지우지 않게 한다. 다음 화면은 '불러오는 중'을 거쳐 새로 만들어지므로 오류가 남지 않는다.
class ScreenBoundary extends Component {
  state = { broken: false };
  static getDerivedStateFromError() { return { broken: true }; }
  render() { return this.state.broken ? <ScreenError message={SCREEN_BROKEN} retry={this.props.retry} /> : this.props.children; }
}

function Brand() {
  return <span className="brand-mark"><Icon name="brand" /></span>;
}

function Login({ message, onAccount, onToken }) {
  const [account, setAccount] = useState({ busy: false, error: "" });
  const [token, setToken] = useState({ busy: false, error: message || "" });
  const userInput = useRef(null);
  useLayoutEffect(() => userInput.current.focus(), []);

  async function submitAccount(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    setAccount({ busy: true, error: "" });
    try {
      await onAccount(String(data.get("username")).trim(), String(data.get("password")));
    } catch (error) {
      form.elements.password.value = "";
      setAccount({ busy: false, error: error.message });
    }
  }

  async function submitToken(event) {
    event.preventDefault();
    const input = event.currentTarget.elements.token;
    const candidate = input.value.trim();
    if (!candidate) return;
    setToken({ busy: true, error: "" });
    try {
      await onToken(candidate);
    } catch (error) {
      input.value = "";
      setToken({ busy: false, error: error.message });
    }
  }

  return (
    <div className="login panel">
      <div className="brand-lockup"><Brand /><strong className="brand">SWInventory</strong></div>
      <h1>로그인</h1>
      {token.error ? <div className="error" role="alert">{token.error}</div>
        : <p className="muted">관리자에게 발급받은 계정으로 로그인하세요.</p>}
      <form onSubmit={submitAccount}>
        <label htmlFor="login-id">ID</label>
        <input id="login-id" name="username" autoComplete="username" required maxLength={64} ref={userInput} />
        <label htmlFor="login-password">비밀번호</label>
        <input id="login-password" name="password" type="password" autoComplete="current-password" required maxLength={128} />
        <button className="primary" type="submit" disabled={account.busy}>로그인</button>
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
    </div>
  );
}

function Workspace({ signedIn, route, role, authKind, view, retry, onLogout, dialog }) {
  const [menuOpen, setMenuOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [loggingOut, setLoggingOut] = useState(false);
  const sidebar = useRef(null);
  const menuButton = useRef(null);
  const picker = useRef(null);
  const pickerInput = useRef(null);
  const firstResult = useRef(null);
  const main = useRef(null);
  const groups = menus.map(([group, links]) => [group, links.filter(([, , access]) => canOpen(access, role, authKind))])
    .filter(([, links]) => links.length);
  const groupName = groups.find(([, links]) => links.some(([id]) => id === route))?.[0] || "현황";
  const term = query.trim().toLowerCase();
  const results = groups.flatMap(([group, links]) => links
    .filter(([id, label]) => `${group} ${label} ${id}`.toLowerCase().includes(term))
    .map(([id, label]) => ({ id, label, group })));
  const [roleLabel, roleClass, roleHint] = roleLabels[role] || [];

  useLayoutEffect(() => {
    document.body.classList.toggle("signed-in", signedIn);
    if (!signedIn && picker.current.open) picker.current.close();
  }, [signedIn]);
  useLayoutEffect(() => { setMenuOpen(false); }, [route, signedIn, view]);

  const openPicker = useCallback(() => {
    if (!role || document.querySelector("dialog[open]")) return;
    setMenuOpen(false);
    setQuery("");
    picker.current.showModal();
    pickerInput.current.focus();
  }, [role]);

  useEffect(() => {
    function keydown(event) {
      if (event.key === "Escape" && sidebar.current.classList.contains("nav-open")) {
        setMenuOpen(false);
        menuButton.current.focus();
      }
      if (role && (event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k"
          && !event.isComposing && !document.querySelector("dialog[open]")) {
        event.preventDefault();
        openPicker();
      }
    }
    function outsideClick(event) {
      if (!sidebar.current.contains(event.target)) setMenuOpen(false);
    }
    document.addEventListener("keydown", keydown);
    document.addEventListener("click", outsideClick);
    return () => {
      document.removeEventListener("keydown", keydown);
      document.removeEventListener("click", outsideClick);
    };
  }, [openPicker, role]);

  async function logout() {
    setLoggingOut(true);
    try { await onLogout(); }
    finally { setLoggingOut(false); }
  }

  return <>
    <a className="skip-link" href="#app" onClick={(event) => {
      event.preventDefault();
      main.current.focus();
      main.current.scrollIntoView({ block: "start" });
    }}>본문으로 건너뛰기</a>
    <div className="app-wrapper">
      <header id="top" ref={sidebar} className={`app-sidebar${menuOpen ? " nav-open" : ""}`} hidden={!signedIn}>
        <div className="brand-row sidebar-brand">
          <a className="brand-lockup" href="#/overview" aria-label="SWInventory 개요">
            <Brand /><span className="brand-copy"><strong className="brand">SWInventory</strong><small>IT 자산 관리</small></span>
          </a>
          <button id="nav-toggle" ref={menuButton} type="button" aria-label="메뉴" aria-expanded={menuOpen} aria-controls="nav"
            onClick={() => setMenuOpen((open) => !open)}><Icon name="menu" /></button>
        </div>
        <div className="sidebar-wrapper">
          <nav id="nav" className="sidebar-menu" aria-label="주 메뉴">
            {groups.map(([group, links]) => (
              <div className={`nav-group${group === "계정" ? " mobile-personal" : ""}`} key={group}>
                <span className="nav-label nav-header">{group}</span>
                {links.map(([id, label]) => (
                  <a className={`nav-link${route === id ? " active" : ""}`} href={`#/${id}`} data-route={id}
                    aria-current={route === id ? "page" : undefined} key={id}><Icon name={id} />{label}</a>
                ))}
              </div>
            ))}
          </nav>
        </div>
      </header>
      <header id="workspace-bar" className="app-header">
        <div className="workspace-path" aria-label="현재 위치">
          <span id="nav-section">{groupName}</span><span aria-hidden="true">/</span><strong id="nav-page">{screenNames[route]}</strong>
        </div>
        <button id="find-screen" type="button" aria-haspopup="dialog" aria-controls="screen-picker"
          onClick={openPicker}>
          <Icon name="search" /><span>메뉴 검색</span><kbd id="find-shortcut" aria-hidden="true">{/Mac|iPhone|iPad/.test(navigator.platform) ? "⌘ K" : "Ctrl K"}</kbd>
        </button>
        <div className="account-tools">
          <span id="role" className={roleClass ? `badge ${roleClass}` : "badge"} title={roleHint} hidden={!role}>{roleLabel}</span>
          <a href="#/accounts" id="my-account" aria-current={route === "accounts" ? "page" : "false"}><Icon name="accounts" />내 계정</a>
          <button id="logout" className="link" type="button" disabled={loggingOut} onClick={logout}>로그아웃</button>
        </div>
      </header>
      <div className="app-main">
        <main id="app" className="app-content" tabIndex={-1} ref={main}>
          {view.login && <Login key={view.login.id} {...view.login} />}
          {view.loading && <div className="muted" role="status">불러오는 중…</div>}
          {view.error && <ScreenError message={view.error} retry={retry} />}
          {view.element && <ScreenBoundary retry={retry}>{view.element}{dialog}</ScreenBoundary>}
        </main>
      </div>
    </div>
    <dialog id="screen-picker" className="picker" aria-labelledby="picker-title" ref={picker}>
      <div className="picker-title"><h2 id="picker-title">메뉴 검색</h2><button id="picker-close" type="button" onClick={() => picker.current.close()}>닫기</button></div>
      <input id="picker-query" ref={pickerInput} type="search" aria-label="이동할 메뉴 검색" placeholder="메뉴 이름 또는 그룹 검색…"
        autoComplete="off" value={query} onChange={(event) => setQuery(event.target.value)} onKeyDown={(event) => {
          if (event.nativeEvent.isComposing || !firstResult.current) return;
          if (event.key === "ArrowDown") { event.preventDefault(); firstResult.current.focus(); }
          if (event.key === "Enter") { event.preventDefault(); firstResult.current.click(); }
        }} />
      <nav id="picker-results" aria-label="검색 결과">
        {results.length ? results.map(({ id, label, group }, index) => (
          <a href={`#/${id}`} key={id} ref={index === 0 ? firstResult : null} onClick={() => picker.current.close()}>
            <Icon name={id} />{label}<small>{group}</small>
          </a>
        )) : <div className="empty">일치하는 메뉴가 없습니다.</div>}
      </nav>
    </dialog>
  </>;
}

let root;
let state = { signedIn: false, route: "overview", role: "", authKind: "", view: {} };

export function updateWorkspace(patch) {
  state = { ...state, ...(patch.view ? { dialog: null } : {}), ...patch };
  flushSync(() => root.render(<Workspace {...state} />));
}
export const showDialog = (dialog) => updateWorkspace({ dialog });
export const closeDialog = () => showDialog(null);

export function mountWorkspace(container) {
  root = createRoot(container);
  updateWorkspace({});
}
