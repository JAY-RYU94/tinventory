import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { createRoot } from "react-dom/client";

// 경로와 제목은 기존 북마크와 공유한다. 메뉴·하위 탐색·검색은 같은 구조를 사용한다.
export const screenNames = {
  overview: "개요", events: "변경 이력", reports: "AI 리포트", hosts: "호스트", assets: "자산",
  kernels: "커널", enroll: "서버 등록", software: "소프트웨어", "business-apps": "업무용 앱",
  "business-apps/allowlist": "중앙 허용 목록", containers: "컨테이너", network: "네트워크",
  cves: "취약점", "sw-requests": "SW 사용 승인", settings: "설정", "settings/feeds": "취약점 동기화",
  "settings/ai": "AI 연결", users: "사용자 관리", tokens: "API 토큰", accounts: "내 계정",
};
const personalNames = { overview: "내 현황", hosts: "내 서버", "sw-requests": "SW 사용 신청" };
export const screenName = (id, assigned) => (assigned && personalNames[id]) || screenNames[id];

function navigation(role, assigned, canSubmit) {
  if (!role) return [];
  const item = (id, label = screenName(id, assigned), tabs = [], related = []) => ({ id, label, tabs, related });
  if (assigned) return [
    [item("overview"), item("hosts", "내 서버", [], ["software", "events"])],
    [item("cves"), ...(canSubmit ? [item("sw-requests")] : [])],
  ];
  const admin = role === "admin";
  return [
    [item("overview", "개요", [["overview", "현황"], ["events"], ["reports"]])],
    [item("hosts", "호스트·자산", [["hosts"], ["assets", "자산대장"], ["kernels"]], ["enroll"]),
      item("software", "소프트웨어", [["software", "설치 현황"], ["business-apps"], ["business-apps/allowlist"]]),
      item("containers"), item("network")],
    [item("cves"), ...(admin ? [item("sw-requests")] : [])],
    [item("settings", "설정", [["settings", "일반"], ["settings/feeds"], ...(admin ? [["settings/ai"], ["users"], ["tokens"]] : [])])],
  ];
}

export function SectionLinks({ label, links }) {
  return <nav className="section-links" aria-label={label}>
    {links.map(({ href, title, active }) => <a key={href} href={href} aria-current={active ? "page" : undefined}>{title}</a>)}
  </nav>;
}

const roleLabels = {
  admin: ["관리자", "ok", "관리자 권한으로 로그인했습니다"],
  request: ["담당자", "warn", "할당 서버를 조회하고 개인 계정으로 SW 사용을 신청할 수 있습니다"],
  read: ["조회 전용", "neutral", "조회 권한으로 접속했습니다."],
};

export function Icon({ name }) {
  return <svg className="icon" aria-hidden="true" focusable="false"><use href={`/icons.svg#${name}`} /></svg>;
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

function Workspace({ signedIn, route, path, role, assigned, authKind, view, retry, onLogout, dialog }) {
  const [menuOpen, setMenuOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [loggingOut, setLoggingOut] = useState(false);
  const sidebar = useRef(null);
  const menuButton = useRef(null);
  const picker = useRef(null);
  const pickerInput = useRef(null);
  const firstResult = useRef(null);
  const main = useRef(null);
  const groups = navigation(role, assigned, role === "request" && authKind === "session");
  const current = Object.hasOwn(screenNames, path) ? path : route;
  const section = groups.flat().find(({ id, tabs, related }) =>
    id === route || related.includes(route) || tabs.some(([key]) => key === current));
  const tab = section?.tabs.find(([key]) => key === current);
  const pageName = tab?.[1] || screenName(current, assigned);
  const term = query.trim().toLowerCase();
  const catalog = groups.flat().flatMap(({ id, label, tabs, related }) => [
    { id, label, group: tabs[0]?.[1] || "" },
    ...tabs.slice(1).map(([key, text]) => ({ id: key, label: text || screenNames[key], group: label })),
    ...related.filter((key) => key !== "software").map((key) => ({ id: key, label: screenNames[key], group: label })),
  ]);
  catalog.push({ id: "accounts", label: "내 계정", group: "" });
  const results = catalog.filter(({ id, label, group }) => `${group} ${label} ${id}`.toLowerCase().includes(term));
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
      if (event.key === "Escape" && !event.isComposing && picker.current.open) {
        event.preventDefault();
        picker.current.close();
        return;
      }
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
            {groups.map((links) => (
              <div className={`nav-group${links[0].id === "settings" ? " nav-settings" : ""}`} key={links[0].id}>
                {links.map(({ id, label }) => (
                  <a className={`nav-link${section?.id === id ? " active" : ""}`} href={`#/${id}`} data-route={id}
                    aria-current={section?.id === id ? "page" : undefined} key={id}><Icon name={id} />{label}</a>
                ))}
              </div>
            ))}
          </nav>
        </div>
      </header>
      <header id="workspace-bar" className="app-header">
        <div className="workspace-path" aria-label="현재 위치">
          {section && section.label !== pageName && <><span id="nav-section">{section.label}</span><span aria-hidden="true">/</span></>}
          <strong id="nav-page">{pageName}</strong>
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
          {view.error && <><div className="error" role="alert">불러오지 못했습니다: {view.error}</div><button type="button" onClick={retry}>다시 시도</button></>}
          {signedIn && section?.tabs.length > 0 && <SectionLinks label={section.label + " 하위 메뉴"}
            links={section.tabs.map(([id, title]) => ({ href: "#/" + id, title: title || screenNames[id], active: id === current }))} />}
          {view.element}
          {dialog}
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
            <Icon name={id.split("/")[0]} />{label}<small>{group}</small>
          </a>
        )) : <div className="empty">일치하는 메뉴가 없습니다.</div>}
      </nav>
    </dialog>
  </>;
}

export function mountWorkspace(container) {
  const root = createRoot(container);
  let state = { signedIn: false, route: "overview", role: "", authKind: "", view: {} };
  function update(patch) {
    state = { ...state, ...(patch.view ? { dialog: null } : {}), ...patch };
    flushSync(() => root.render(<Workspace {...state} />));
  }
  update({});
  return { update, main: container.querySelector("#app") };
}
