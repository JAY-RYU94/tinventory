import { Component, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { createRoot } from "react-dom/client";
import { locate, menuFor, searchable } from "./menu";

const roleLabels = {
  admin: ["관리자", "ok", "관리자 권한으로 로그인했습니다"],
  request: ["담당자", "warn", "할당 서버를 조회하고 개인 계정으로 SW 사용을 신청할 수 있습니다"],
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

export function Brand() {
  return <span className="brand-mark"><Icon name="brand" /></span>;
}

export function LogoutButton({ onLogout, id }) {
  const [busy, setBusy] = useState(false);
  return <button type="button" id={id} className="link" disabled={busy} onClick={async () => {
    setBusy(true);
    try { await onLogout(); }
    finally { setBusy(false); }
  }}>로그아웃</button>;
}

// 본문 위의 탭. 메뉴의 하위 화면과 상세 화면 안의 탭이 함께 쓴다.
export function SectionLinks({ label, links }) {
  return <nav className="section-links" aria-label={label}>
    {links.map(({ href, title, active }) => <a key={href} href={href} aria-current={active ? "page" : undefined}>{title}</a>)}
  </nav>;
}

function Workspace({ signedIn, path, role, assigned, submits, view, retry, onLogout, dialog }) {
  const [menuOpen, setMenuOpen] = useState(false);
  const [query, setQuery] = useState("");
  const sidebar = useRef(null);
  const menuButton = useRef(null);
  const picker = useRef(null);
  const pickerInput = useRef(null);
  const firstResult = useRef(null);
  const main = useRef(null);
  const menu = menuFor({ role, assigned, submits });
  const { screen, section, name: pageName } = locate(menu, path, assigned);
  const term = query.trim().toLowerCase();
  const results = searchable(menu).filter(({ id, label, group }) => `${group} ${label} ${id}`.toLowerCase().includes(term));
  const [roleLabel, roleClass, roleHint] = roleLabels[role] || [];

  useLayoutEffect(() => {
    document.body.classList.toggle("signed-in", signedIn);
    if (!signedIn && picker.current.open) picker.current.close();
  }, [signedIn]);
  useLayoutEffect(() => { setMenuOpen(false); }, [path, signedIn, view]);

  const openPicker = useCallback(() => {
    if (!role || document.querySelector("dialog[open]")) return;
    setMenuOpen(false);
    setQuery("");
    picker.current.showModal();
    pickerInput.current.focus();
  }, [role]);

  useEffect(() => {
    function keydown(event) {
      if (event.key === "Escape" && !event.isComposing && picker.current.open) { // 검색칸은 첫 Escape 에 글자만 지운다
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
            {menu.map((links) => (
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
          <a href="#/accounts" id="my-account" aria-current={screen === "accounts" ? "page" : "false"}><Icon name="accounts" />내 계정</a>
          <LogoutButton id="logout" onLogout={onLogout} />
        </div>
      </header>
      <div className="app-main">
        <main id="app" className="app-content" tabIndex={-1} ref={main}>
          {signedIn && section?.tabs.length > 0 && <SectionLinks label={`${section.label} 하위 메뉴`}
            links={section.tabs.map(([id, title]) => ({ href: `#/${id}`, title, active: id === screen }))} />}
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
            <Icon name={id.split("/")[0]} />{label}<small>{group}</small>
          </a>
        )) : <div className="empty">일치하는 메뉴가 없습니다.</div>}
      </nav>
    </dialog>
  </>;
}

let root;
let state = { signedIn: false, path: "overview", role: "", assigned: false, submits: false, view: {} };

export function updateWorkspace(patch) {
  state = { ...state, ...(patch.view ? { dialog: null } : {}), ...patch };
  flushSync(() => root.render(<Workspace {...state} />));
}
// 창은 하나씩 연다. 열려 있는 동안 또 여는 것은 늦게 온 답이라 버린다. 창에서 다음 창으로 이어 가려면 먼저 닫는다.
export const showDialog = (dialog) => { if (!state.dialog) updateWorkspace({ dialog }); };
export const closeDialog = () => updateWorkspace({ dialog: null });

export function mountWorkspace(container) {
  root = createRoot(container);
  updateWorkspace({});
}
