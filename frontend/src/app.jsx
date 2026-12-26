import { ApiError, createApiClient, NET_DOWN } from "./api-client";
import { createApprovalRoutes } from "./approval-routes";
import { currentReturn, hashOf, parseHash, replaceQuery, setQuery, withFormat } from "./navigation";
import { createSoftwareView } from "./software-routes";
import { Distribution, Overview, AssignedOverview, KernelDistribution } from "./overview";
import { createElement, createRef, useId, useState } from "react";
import { InventoryList } from "./inventory-list";
import { GridSelect, GridToggle, SortableGrid } from "./ui-table";
import { AccountGrid, PersonalAccount } from "./account-settings";
import { IssueTokenDialog, RevokeTokenDialog, ScopeDialog, UserDialog } from "./account-dialogs";
import { CollectionGrid } from "./collection-grid";
import { ReportMarkdown, ReportsList } from "./reports";
import { Settings } from "./settings";
import { Enrollment } from "./enrollment";
import { IpRangesManager } from "./ip-ranges";
import { hostOptions } from "./host-groups";
import { Icon, screenName } from "./workspace";
import { createHostRoutes } from "./host-routes";
import { createAssetRoutes } from "./asset-routes";
import { createVulnerabilityRoutes } from "./vulnerability-routes";

export function startApp(workspace) {
  const $app = workspace.main;
  const TOKEN_KEY = "swinv.token";
  let token = sessionStorage.getItem(TOKEN_KEY) || "";
  let role = ""; // /v1/whoami 결과: admin | request | read
  let authKind = ""; // 승인 워크플로는 요청·관리자 개인 세션에 한한다
  let callerUserId = null;
  let assigned = false;
  const assignedOnly = () => assigned;
  let generation = 0; // 느린 응답이 나중 화면을 덮어쓰지 않게 한다
  const expandedServers = new Set();
  let groupPath = "";
  const inventorySort = { value: "" };
  const formDrafts = new Map(); // 비밀번호·발급된 JWT 는 넣지 않는다.
  let currentName = "overview"; // 지금 메뉴 이름 — 문서 제목과 표 정렬 기억의 범위
  const drafts = { current: null };
  const getRole = () => role;

  // 권한 부족(403)과 '관리자 전용 컨트롤을 끈 이유'는 이 문구 하나로 통일한다.
  const ADMIN_ONLY = "관리자 권한으로 로그인해야 합니다";
  const PAGE_ROWS = 200; // 표는 한 번에 이만큼만 그리고 '더 보기'로 늘린다

  const EVENT_LABELS = {
    package_installed: ["설치", "ok"], package_removed: ["삭제", "err"],
    package_version_changed: ["버전 변경", "warn"], kernel_changed: ["커널 변경", "warn"],
    os_changed: ["OS 변경", "warn"], ip_added: ["IP 추가", "ok"], ip_removed: ["IP 제거", "err"],
    mac_changed: ["MAC 변경", "warn"], port_opened: ["포트 열림", "warn"], port_closed: ["포트 닫힘", ""],
    container_image_added: ["이미지 추가", "ok"], container_image_removed: ["이미지 제거", ""], container_image_changed: ["이미지 변경", "warn"],
  };
  const EXPOSURE = { any: ["모든 인터페이스", "warn"], specific: ["특정 주소", "neutral"], loopback: ["로컬 전용", "ok"] };
  const STATUS = { ok: ["정상", "ok"], error: ["수집 오류", "warn"], stale: ["수집 끊김", "err"] };
  const STATUS_ORDER = { stale: 0, error: 1, ok: 2 }; // 정렬할 때 문제 있는 쪽이 먼저 오게
  const CONTAINER_STATE = { running: ["실행 중", "ok"], exited: ["종료", ""], created: ["생성됨", ""], paused: ["일시정지", "warn"], unknown: ["알 수 없음", ""] };
  const KIND = { physical: ["물리", "neutral"], virtual: ["VM", "neutral"], container: ["컨테이너", ""], unknown: ["알 수 없음", ""] };
  const ASSET_STATUS = { linked: ["연결됨", "ok"], uncollected: ["미수집", "err"], unregistered: ["자산 미등록", "warn"] };
  const FLAG_LABELS = { kind_mismatch: "구분 불일치", serial_mismatch: "시리얼 불일치", ip_mismatch: "IP 불일치" };
  const MATCH_LABELS = { explicit: "수동 지정", serial: "시리얼", hostname: "호스트명", ip: "IP" };

  const enc = encodeURIComponent;
  const link = (text, hash, cls) => <a href={hash} className={cls}>{text}</a>;
  const badge = (text, kind) => <span className={`badge ${kind || ""}`}>{text}</span>;
  const tagsView = (tags) => Object.entries(tags || {}).map(([key, value]) => <span className="tag" key={key}>{key}={value}</span>);
  const empty = (message) => <div className="empty">{message}</div>;
  const kindLabel = (kind) => (KIND[kind] || [kind])[0];
  const kindBadge = (r) => {
    const [t, k] = KIND[r.kind] || [r.kind, ""];
    const source = r.kind_source === "asset" ? "자산 대장 값" : "에이전트 감지 값";
    return <span className={`badge ${k}`} title={`${r.virt ? r.virt + " · " : ""}${source}`}>{t}</span>;
  };
  const flagBadges = (flags) => (flags || []).map((flag) => <span key={flag} className="badge warn"
    title="자산 대장 값과 수집된 값이 다릅니다">{FLAG_LABELS[flag] || flag}</span>);

  // 자산 화면으로 가는 링크는 '지금 보던 화면'을 return 으로 싣는다 — 저장·삭제 뒤 같은 자리로 돌아오기 위해서다.
  // 검색어 입력으로 주소가 바뀌었을 수 있으므로 클릭하는 순간의 화면으로 다시 계산한다(아래 $app click 핸들러).
  const withReturn = (path) => `${path}${path.includes("?") ? "&" : "?"}return=${enc(currentReturn())}`;
  // 자산번호(P-1099 처럼 하이픈이 있는 토큰)는 하이픈에서 끊기면 읽을 수 없다 — 링크 자체만 줄바꿈 금지(.nobreak). 칸을 통째로 nowrap 으로 두면 옆의 불일치 배지까지 한 줄로 묶여 열이 넓어진다.
  const assetLink = (path, text, className = "") => assigned ? <span className="nobreak">{text}</span> : <a href={withReturn(path)} data-ret={path} className={`nobreak ${className}`.trim()}>{text}</a>;
  function hostLink(row, section) {
    const path = hashOf(`#/hosts/${enc(row.host_id)}`, { section });
    return <a href={withReturn(path)} data-ret={path} data-focus-key={path}>{row.hostname}</a>;
  }
  let hostPosition = null;
  $app.addEventListener("click", (e) => {
    const a = e.target.closest && e.target.closest("a[data-ret]");
    if (a) a.setAttribute("href", withReturn(a.dataset.ret));
    if (a?.dataset.ret.startsWith("#/hosts/")) {
      hostPosition = { url: currentReturn(), focus: controlKey(a), scrollY: window.scrollY };
    }
  });

  // 호스트를 가진 모든 목록이 같은 두 열을 쓴다. 자산이 없어도 수집된 구분(감지)이 보이고 자산번호만 '미등록'이다.
  // 자산번호 칸은 nowrap 이 아니다: 링크만 끊기지 않고 불일치 배지는 아래 줄로 내려갈 수 있어야 한다(cls: "asset" 은 칸의 최소 너비).
  const assetCell = (r) => <>{r.asset_no ? assetLink(`#/assets/${r.asset_id}`, r.asset_no)
    : <span className="muted" title="자산 대장에 없음">미등록</span>}{flagBadges(r.asset_flags)}</>;
  const assetCols = [
    { title: "자산번호", cls: "asset", sort: (r) => r.asset_no || null, render: assetCell },
    { title: "구분", sort: (r) => kindLabel(r.kind), render: kindBadge },
  ];

  // 시각: 목록은 'YYYY-MM-DD HH:mm' 로 줄이고 전체 시각은 툴팁(title)에 둔다.
  const pad2 = (n) => String(n).padStart(2, "0");
  function fmtTime(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (isNaN(d)) return String(iso);
    return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  }
  function fmtFull(iso) {
    const d = new Date(iso);
    return isNaN(d) ? String(iso) : d.toLocaleString("ko-KR", { hour12: false });
  }
  // 날짜 입력(YYYY-MM-DD)은 '브라우저 로컬 자정'이다 — 표의 시각(fmtTime)도 로컬로 보인다. 시간대 없이 보내면 서버가 UTC 로 읽어(한국은 9시간 어긋남)
  // 로컬 자정~UTC 자정 사이의 이벤트가 빠진다. 그래서 그 순간을 UTC 시각(Z)으로 바꿔 보낸다. 형식이 틀린 값은 그대로 보내 서버가 422 로 알리게 한다.
  function localMidnightUtc(ymd) {
    const d = new Date(`${ymd}T00:00:00`); // 오프셋 없는 날짜-시각 문자열은 로컬 시각으로 해석된다(ES 명세)
    return Number.isNaN(d.getTime()) ? `${ymd}T00:00:00` : d.toISOString().replace(/\.\d{3}Z$/, "Z");
  }
  const timeEl = (iso) => iso ? <time dateTime={iso} title={fmtFull(iso)}>{fmtTime(iso)}</time> : "-";
  const stamp = (iso) => { const t = Date.parse(iso); return Number.isNaN(t) ? null : t; };
  function ago(iso) {
    const d = new Date(iso);
    if (isNaN(d)) return "-";
    const s = Math.max(0, (Date.now() - d.getTime()) / 1000);
    if (s < 90) return "방금 전";
    if (s < 5400) return `${Math.round(s / 60)}분 전`;
    if (s < 129600) return `${Math.round(s / 3600)}시간 전`;
    return `${Math.round(s / 86400)}일 전`;
  }
  const agoEl = (iso) => iso ? <time dateTime={iso} title={fmtFull(iso)}>{ago(iso)}</time> : "-";
  const statusBadge = (host) => { const [t, k] = STATUS[host.status] || [host.status, ""]; return badge(t, k); };
  const eventBadge = (type) => { const [t, k] = EVENT_LABELS[type] || [type, ""]; return badge(t, k); };

  // ---------- 표 ----------
  const collator = new Intl.Collator("ko", { numeric: true, sensitivity: "base" });
  // 적용 중인 필터를 보여 주고 하나씩 끈다.
  function FilterChip({ text, onRemove, label }) {
    return <span className="chip">{text}<button type="button" aria-label={`${label || text} 필터 해제`}
      title="필터 해제" onClick={onRemove}>✕</button></span>;
  }
  // ---------- 권한 ----------
  const isAdmin = () => role === "admin";
  const isAdminSession = () => role === "admin" && authKind === "session";
  const canSubmitSoftware = () => role === "admin" || (role === "request" && authKind === "session");
  // 조회 전용 토큰이면 관리자 전용 컨트롤을 끈다 — 폼을 채우고 눌러 본 뒤에야 403 을 만나지 않게 이유를 툴팁으로 남긴다.
  const adminNote = () => isAdmin() ? null : <p className="hint admin-note">조회 권한으로 접속했습니다. 변경·삭제·생성은 {ADMIN_ONLY}.</p>;
  const errMsg = (err, prefix) => (err.status === 403 ? ADMIN_ONLY : prefix ? `${prefix}: ${err.message}` : err.message);

  const { api, download } = createApiClient({ getToken: () => token, onUnauthorized: logout });

  // 태그 필터는 `team:infra` 와 `team=infra` 둘 다 받는다(서버 규약은 key:value).
  const normTags = (s) => (s || "").split(",").map((t) => t.trim()).filter(Boolean).map((t) => (t.includes(":") || !t.includes("=") ? t : t.replace("=", ":"))).join(",");
  const tagList = (s) => (s || "").split(",").filter(Boolean);
  function TagFilter({ initial, apply }) {
    const id = useId();
    const [value, setValue] = useState(initial);
    const [error, setError] = useState("");
    function commit(raw) {
      const tags = normTags(raw);
      const bad = tagList(tags).find((tag) => tag.startsWith(":") || !tag.includes(":"));
      if (bad) { setError(`'${bad}' — key:value 형식으로 입력하세요(예: team:infra).`); return; }
      setError("");
      if (tags !== initial) apply(tags);
    }
    return <>
      <input type="text" aria-label="태그 필터" placeholder="태그 team:infra 또는 team=infra" value={value} size={26}
        aria-invalid={error ? true : undefined} aria-describedby={error ? id : undefined}
        onChange={(event) => { setValue(event.target.value); setError(""); }}
        onBlur={(event) => commit(event.currentTarget.value)}
        onKeyDown={(event) => { if (event.key === "Enter" && !event.nativeEvent.isComposing) commit(event.currentTarget.value); }} />
      {error && <span className="field-error" id={id} role="alert">{error}</span>}
    </>;
  }

  const documentTitle = (name, sub) => [sub, screenName(name, assigned), "swinventory"].filter(Boolean).join(" · ");

  async function loadRole() {
    try {
      const identity = await api("/v1/whoami");
      const me = await api("/v1/auth/me");
      role = identity.role; assigned = role === "request" || !!me.assigned_only;
      authKind = me.kind; callerUserId = me.user_id;
    } catch (err) {
      if (err.status === 401) return false; // request() 가 이미 로그인 화면으로 보냈다
      if (err.status === 403) { logout("이 토큰으로는 조회할 수 없습니다(수집 전용)."); return false; }
      throw err; // 네트워크·서버 오류는 아래 render 가 '다시 시도' 안내를 띄운다
    }
    return true;
  }

  // 초점: 화면(경로)을 옮기면 제목(h1)으로 보낸다. 같은 화면에서 주소의 query 만 바뀌어 다시 그릴 때(필터 select·체크박스 등)는
  // 새로 그려진 컨트롤은 고정 키 또는 접근 가능한 이름으로 찾아 초점을 되돌린다.
  // 접근 가능한 이름이 같은 컨트롤이 한 화면에 둘이면 첫 번째로 돌아간다(지금 화면에는 그런 필터 컨트롤이 없다).
  let lastPath = "";
  let pendingFocus = null; // 다시 그리기 직전에 초점이 있던 컨트롤의 키(afterRender 가 쓰고 비운다)
  const FOCUSABLE = "a[href], button, input, select, textarea";
  const controlKey = (el) => `${el.localName}|${(el.dataset.focusKey || el.getAttribute("aria-label") || el.textContent || "").trim()}`;
  const findControl = (key) => [...$app.querySelectorAll(FOCUSABLE)].find((el) => controlKey(el) === key);
  const rememberFocus = () => { const el = document.activeElement; return el && $app.contains(el) && el.matches(FOCUSABLE) ? controlKey(el) : null; };
  function restoreFocus(key) {
    const el = findControl(key);
    if (el) el.focus(); // 화면 밖이면 브라우저가 필요한 만큼만 스크롤한다. 꺼진(disabled) 컨트롤은 초점을 받지 못한다
    return !!el && document.activeElement === el;
  }
  function focusTitle() {
    const title = $app.querySelector("h1");
    if (title) { title.setAttribute("tabindex", "-1"); title.focus({ preventScroll: true }); }
  }
  function afterRender(segments) {
    const key = segments.join("/");
    const moved = key !== lastPath; // 다른 화면으로 옮겼는가(같은 화면에서 필터 query 만 바뀐 것은 아니다)
    const mark = pendingFocus;
    lastPath = key; pendingFocus = null;
    if (moved && key === "hosts" && hostPosition?.url === currentReturn()) {
      const { focus, scrollY } = hostPosition;
      hostPosition = null;
      window.scrollTo(0, scrollY);
      if (restoreFocus(focus)) return;
    }
    if (moved) window.scrollTo(0, 0);
    // 같은 화면이면 만지던 컨트롤로 돌려보내고, 그 컨트롤이 사라졌을 때(필터 칩 해제 등)만 제목으로 — 초점이 문서 처음으로 떨어지지 않게.
    // 초점이 화면 바깥(메뉴 링크 등)에 있었다면 건드리지 않는다.
    if (moved || (mark && !restoreFocus(mark))) focusTitle();
  }

  async function render() {
    if (drafts.current && location.hash !== drafts.current.hash) {
      if (drafts.current.isDirty() && !confirm("저장하지 않은 자산 변경 내용이 있습니다. 이 화면을 떠날까요?")) {
        // location.hash 로 되돌리면 두 번째 hashchange 가 폼을 다시 읽어 초안을 지운다.
        // 현재 항목만 replaceState 로 복구해 입력 중인 DOM 과 초점을 그대로 둔다.
        history.replaceState(history.state, "", drafts.current.hash);
        return;
      }
      drafts.current = null;
    }
    if (!token) return renderLogin();
    const { segments, query } = parseHash();
    const name = Object.hasOwn(VIEWS, segments[0]) ? segments[0] : "overview";
    if (name !== currentName) { inventorySort.value = ""; currentName = name; }
    const path = segments.join("/");
    if (path !== groupPath) { expandedServers.clear(); groupPath = path; }
    document.title = documentTitle(name);
    const mine = ++generation;
    // Preserve the focused control across a route refresh.
    pendingFocus = rememberFocus() || pendingFocus;
    workspace.update({ signedIn: true, route: name, path, role, assigned, authKind, retry: render, view: { loading: true } });
    try {
      if (!role && !(await loadRole())) return;
      if (mine !== generation) return;
      if (assigned && !["overview", "accounts", "hosts", "cves", "events"].includes(name)
          && !(name === "software" && segments[1]) && !(name === "sw-requests" && canSubmitSoftware())) {
        history.replaceState(null, "", "#/overview");
        return render();
      }
      if (name === "settings" && segments[1] === "ai" && !isAdmin()) {
        history.replaceState(null, "", "#/settings");
        return render();
      }
      workspace.update({ role, assigned, authKind });
      const node = await VIEWS[name](segments.slice(1), query, () => mine === generation);
      if (mine === generation && node) {
        workspace.update({ view: { element: node } });
        document.title = documentTitle(name, node.props?.documentTitle || node.props?.["data-title"]);
        afterRender(name === "hosts" && segments[1] ? [...segments, query.get("section") || "base"] : segments);
      }
    } catch (err) {
      if (mine !== generation || err.status === 401) return;
      lastPath = ""; // 오류 화면은 어느 화면도 아니다 — 다시 그려지면(원래 보던 화면으로 돌아와도) 새 화면으로 보고 제목으로 초점을 보낸다
      workspace.update({ view: { error: err.message } });
    }
  }

  function logout(message) {
    drafts.current = null;
    generation++; token = ""; role = ""; assigned = false; authKind = ""; callerUserId = null; sessionStorage.removeItem(TOKEN_KEY);
    formDrafts.clear(); expandedServers.clear(); inventorySort.value = ""; groupPath = "";
    renderLogin(message);
  }
  // 로그인 확인은 request() 를 쓰지 않는다(401 일 때 request 가 로그인 화면을 한 번 더 그리지 않게).
  async function probeRole(candidate) {
    // 헤더 값에는 ASCII 만 넣을 수 있다 — 한글 등이 섞이면 fetch 가 TypeError 를 던져 '서버 연결 실패'로 오해하게 된다. 서버에 보내기 전에 잘못된 토큰으로 판정한다.
    if (!/^[\x20-\x7e]+$/.test(candidate)) throw new ApiError(401, "invalid token");
    let res;
    try { res = await fetch("/v1/whoami", { headers: { Authorization: `Bearer ${candidate}` } }); } catch (_) { throw new ApiError(0, NET_DOWN); }
    if (!res.ok) throw new ApiError(res.status, res.statusText);
    const identity = await res.json();
    const principalRes = await fetch("/v1/auth/me", { headers: { Authorization: `Bearer ${candidate}` } });
    if (!principalRes.ok) throw new ApiError(principalRes.status, principalRes.statusText);
    return { ...await principalRes.json(), role: identity.role };
  }
  const loginError = (err) => (err.status === 401 ? "토큰이 올바르지 않습니다." : err.status === 403 ? "이 토큰으로는 조회할 수 없습니다(수집 전용)." : NET_DOWN);
  function continueAfterLogin() {
    if (location.hash) render(); else location.hash = "#/overview";
  }

  async function loginWithToken(candidate) {
    try {
      const identity = await probeRole(candidate);
      role = identity.role; assigned = role === "request" || !!identity.assigned_only; authKind = identity.kind; callerUserId = identity.user_id;
      token = candidate;
      sessionStorage.setItem(TOKEN_KEY, token);
      continueAfterLogin();
    } catch (error) {
      token = ""; role = ""; authKind = "";
      throw new Error(loginError(error));
    }
  }

  async function loginWithAccount(username, password) {
    const res = await fetch("/v1/auth/login", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }) }).catch(() => { throw new Error(NET_DOWN); });
    const result = await res.json().catch(() => { throw new Error(NET_DOWN); });
    if (!res.ok) throw new Error(typeof result.detail === "string" ? result.detail : "로그인에 실패했습니다.");
    token = result.access_token; role = ""; authKind = "";
    sessionStorage.setItem(TOKEN_KEY, token);
    continueAfterLogin();
  }

  let loginViewId = 0;
  function renderLogin(message) {
    lastPath = "";
    document.title = "로그인 · swinventory";
    workspace.update({ signedIn: false, role: "", authKind: "",
      view: { login: { id: ++loginViewId, message, onAccount: loginWithAccount, onToken: loginWithToken } },
    });
  }

  // ---------- 개요 ----------
  async function viewOverview() {
    if (assigned) {
      const [overview, pending] = await Promise.all([
        api("/v1/overview"),
        canSubmitSoftware() ? api("/v1/software-request-batches?scope=pending&page_size=1")
          .then((result) => result.total).catch(() => null) : undefined,
      ]);
      return <AssignedOverview overview={overview} pending={pending} eventColumns={eventColumns(false)} />;
    }
    const o = await api("/v1/overview");
    const attention = [
      { label: "IP 충돌", count: o.ip_conflict_count, detail: "같은 IP를 사용하는 서버", level: "err", href: "#/network?conflicts=1" },
      { label: "수집 끊김", count: o.stale_count, detail: `${o.stale_after_hours}시간 이상 수집되지 않음`, level: "err", href: "#/hosts?status=stale" },
      { label: "수집 오류", count: o.error_count, detail: "일부 수집 항목 실패", level: "warn", href: "#/hosts?status=error" },
      { label: "주의 포트", count: o.notable_exposed_host_count, detail: "민감 서비스의 외부 바인딩 확인 필요", level: "warn", href: "#/network/ports?notable=1" },
      { label: "커널 하한선 미달", count: o.noncompliant_count, detail: "최소 커널 버전보다 낮음", level: "warn", href: "#/kernels?compliant=false" },
      { label: "재부팅 필요", count: o.reboot_required_count, detail: "설치한 커널이 아직 적용되지 않음", level: "warn", href: "#/kernels?reboot=1" },
      { label: "자산 미등록", count: o.assets.unregistered, detail: "자산 대장에 없는 서버", level: "", href: "#/assets?status=unregistered" },
      { label: "자산 미수집", count: o.assets.uncollected, detail: "대장에 있지만 수집되지 않은 자산", level: "", href: "#/assets?status=uncollected" },
    ].filter((row) => row.count > 0);
    return createElement(Overview, { overview: o, attention, eventColumns: eventColumns() });
  }

  function eventColumns(withAsset = true) {
    return [
      { title: "시각", desc: true, sort: (e) => stamp(e.occurred_at), render: (e) => timeEl(e.occurred_at) },
      { title: "호스트", sort: (e) => e.hostname, render: (e) => hostLink(e, "events") },
      ...(withAsset ? assetCols : []),
      { title: "유형", sort: (e) => (EVENT_LABELS[e.event_type] || [e.event_type])[0], render: (e) => eventBadge(e.event_type) },
      { title: "대상", mono: true, sort: (e) => e.subject_key, render: (e) => e.subject_key },
      { title: "변경", mono: true, render: (e) => `${e.old_value ?? "∅"} → ${e.new_value ?? "∅"}` },
    ];
  }

  // ---------- 커널 ----------
  async function viewKernels(_, q) {
    const st = { reboot: q.get("reboot") || "", running: q.get("running") || "", compliant: q.get("compliant") || "",
      platform: q.get("platform") || "", distribution: q.get("distribution") || "", tag: normTags(q.get("tag")), q: q.get("q") || "" };
    const params = (query = st.q) => {
      const p = new URLSearchParams();
      if (st.reboot) p.set("reboot_required", "true");
      if (st.running) p.set("running", st.running);
      if (st.compliant) p.set("compliant", st.compliant);
      if (st.platform) p.set("platform", st.platform);
      if (st.distribution) p.set("distribution", st.distribution);
      tagList(st.tag).forEach((t) => p.append("tag", t));
      if (query.trim()) p.set("q", query.trim());
      return p;
    };
    const [dist, policy, first] = await Promise.all([api("/v1/kernels"), api("/v1/settings/kernel-policy"), api(`/v1/kernels/hosts?${params()}`)]);
    const hasPolicy = policy.rules.length > 0;
    const distributionNames = [...new Set(first.map((row) => String(row.os_name || "").trim()).filter(Boolean))]
      .sort((left, right) => collator.compare(left, right));
    if (st.distribution && st.distribution !== "__unknown__" && !distributionNames.includes(st.distribution)) {
      distributionNames.unshift(st.distribution);
    }
    const distributionOptions = [["", "모든 배포판·제품"],
      ...distributionNames.map((name) => [name, name]),
      ...(first.some((row) => !String(row.os_name || "").trim()) ? [["__unknown__", "미확인"]] : [])];
    if (st.distribution === "__unknown__" && !distributionOptions.some(([value]) => value === "__unknown__")) {
      distributionOptions.push(["__unknown__", "미확인"]);
    }
    const platformCell = (row) => {
      const platform = row.platform || (row.os_family ? "linux" : "unknown");
      const label = platform === "windows" ? "Windows" : platform === "linux" ? "Linux" : "미확인";
      return <span className={`kernel-platform is-${platform}`}>{label}</span>;
    };
    const distributionCell = (row) => {
      const name = String(row.os_name || "").trim();
      const version = String(row.os_version || "").trim();
      if (!name) return version || <span className="muted">미확인</span>;
      return version && !name.toLocaleLowerCase().includes(version.toLocaleLowerCase()) ? `${name} · ${version}` : name;
    };
    const columns = [
      { title: "호스트", sort: (r) => r.hostname, render: (r) => hostLink(r, "kernel") },
      ...assetCols,
      { title: "OS 계열", sort: (r) => r.platform, render: platformCell },
      { title: "배포판 / 제품·버전", cls: "kernel-distribution", sort: (r) => `${r.os_name || ""} ${r.os_version || ""}`, render: distributionCell },
      { title: "실행 중 커널", mono: true, sort: (r) => r.running, render: (r) => r.running },
      { title: "설치된 최신 커널", mono: true, sort: (r) => r.latest_installed, render: (r) => r.latest_installed },
      { title: "하한선", mono: true, sort: (r) => r.min_kernel, render: (r) => r.min_kernel || "-" },
      { title: "준수", sort: (r) => (r.compliant === null ? null : Number(r.compliant)), render: (r) => (r.compliant === null ? "" : r.compliant ? badge("준수", "ok") : badge("미달", "err")) },
      { title: "재부팅", desc: true, sort: (r) => Number(!!r.reboot_required), render: (r) => (r.reboot_required ? badge("재부팅 필요", "warn") : badge("최신", "ok")) },
      { title: "태그", render: (r) => tagsView(r.tags) },
    ];
    return createElement(InventoryList, {
      icon: "kernels", title: "커널 버전", sectionTitle: "호스트별 커널", initialQuery: st.q, initialRows: first, columns,
      leading: [createElement("h2", { key: "heading" }, "실행 중 커널 분포"), createElement(KernelDistribution, {
        key: "distribution", entries: dist, selected: st.running,
        change: (version) => setQuery("#/kernels", { ...st, q: parseHash().query.get("q") || "", running: st.running === version ? "" : version }),
      })],
      sortMemory: inventorySort, searchLabel: "호스트 검색", placeholder: "호스트·자산번호 검색",
      emptyMessage: "조건에 맞는 호스트가 없습니다.",
      loadRows: (query) => api(`/v1/kernels/hosts?${params(query)}`),
      applySearch: (query) => replaceQuery("#/kernels", { ...st, q: query }),
      applyFilters: (patch, query) => setQuery("#/kernels", { ...st, q: query.trim(), ...patch }),
      download: (query) => download(`/v1/kernels/hosts?${withFormat(params(query))}`, "kernels-hosts.csv"),
      filters: (apply) => <>
        <GridSelect label="OS 계열" ariaLabel="OS 계열 필터" value={st.platform}
          options={[["", "모든 OS"], ["linux", "Linux"], ["windows", "Windows"], ["unknown", "미확인"]]}
          onChange={(platform) => apply({ platform, distribution: "" })} />
        <GridSelect label="배포판·제품" ariaLabel="배포판 및 제품 필터" value={st.distribution}
          options={distributionOptions} onChange={(distribution) => apply({ distribution })} />
        <GridSelect label="실행 중 커널" value={st.running} onChange={(running) => apply({ running })}
          options={[["", "모든 커널"], ...dist.map((kernel) => [kernel.version, `${kernel.version} (${kernel.host_count})`])]} />
        <GridSelect label="하한선" ariaLabel="하한선 준수 여부" value={st.compliant} onChange={(compliant) => apply({ compliant })}
          options={[["", "전체"], ["false", "하한선 미달만", !hasPolicy], ["true", "하한선 준수만", !hasPolicy]]} />
        <GridToggle label="재부팅 필요만" checked={!!st.reboot} onChange={(value) => apply({ reboot: value ? "1" : "" })} />
        <TagFilter initial={st.tag} apply={(tag) => apply({ tag })} />
        {!hasPolicy && <span className="muted">하한선이 설정되지 않았습니다 — <a href="#/settings">설정에서 지정</a></span>}
      </>,
    });
  }

  const assetOwnerValue = (value) => String(value || "").trim();
  const assetOwnerDetails = (asset) => <>
    <dt>담당자(정)</dt><dd>{assetOwnerValue(asset?.primary_owner) || <span className="muted">미지정</span>}</dd>
    <dt>담당자(부)</dt><dd>{assetOwnerValue(asset?.secondary_owner) || <span className="muted">미지정</span>}</dd>
  </>;
  const assetOwnerCell = (asset) => {
    const owners = [["정", assetOwnerValue(asset?.primary_owner)], ["부", assetOwnerValue(asset?.secondary_owner)]];
    if (owners.every(([, name]) => !name)) return <span className="muted">미지정</span>;
    return <div className="asset-owner-cell">{owners.map(([label, value]) => <div className="asset-owner-line" key={label}>
      <span className="asset-owner-label">{label}</span>
      <span className={value ? "asset-owner-value" : "asset-owner-value muted"} title={value || "미지정"}>{value || "미지정"}</span>
    </div>)}</div>;
  };

  function assetPanel(data) {
    const asset = data.asset;
    return <div className="panel"><dl className="kv">
      <dt>자산번호</dt><dd>{asset.asset_id ? assetLink(`#/assets/${asset.asset_id}`, asset.asset_no) : <span className="muted">자산 대장에 없음</span>}</dd>
      <dt>구분</dt><dd>{kindBadge(asset)} {!asset.asset_id && <span className="muted">에이전트가 감지한 값</span>}</dd>
      {asset.asset_id && <><dt>도메인</dt><dd>{asset.domain || "-"}</dd><dt>시리얼</dt><dd className="mono">{asset.serial || "-"}</dd></>}
      {assetOwnerDetails(asset)}
      {asset.asset_id && <>
        <dt>상위 호스트</dt><dd>{asset.parent_asset_no ? <>{assetLink(`#/assets/${asset.parent_asset_id}`, asset.parent_asset_no)} {asset.parent_hostname || ""}</> : "-"}</dd>
        <dt>연결 근거</dt><dd>{MATCH_LABELS[asset.match_by] || asset.match_by}{flagBadges(asset.flags)}</dd>
      </>}
    </dl>{!assigned && !asset.asset_id && <div className="toolbar"><button className="primary asset-register-button" type="button" disabled={!isAdmin()}
      title={isAdmin() ? undefined : ADMIN_ONLY} onClick={() => {
        location.hash = `#/assets/new?host=${enc(data.host.host_id)}&return=${enc(currentReturn())}`;
      }}><Icon name="plus" />자산으로 등록</button></div>}</div>;
  }

  const stateBadge = (state) => badge(...(CONTAINER_STATE[state] || [state, ""]));
  // 이미지 태그는 현재 클러스터 범위를 유지하며 컨테이너 목록을 연다.
  const imageRef = (repo, tag) => (!tag ? repo : tag.startsWith("sha256:") ? `${repo}@${tag}` : `${repo}:${tag}`);
  const containerListHash = (params) => hashOf("#/containers/list", params);
  const tagBadges = (repo, tags, cluster) => tags.map((tag) => <a className="badge neutral" key={tag.tag}
    title={`호스트 ${tag.host_count}대 · 컨테이너 ${tag.container_count}개 — 이 이미지를 쓰는 컨테이너 보기`}
    href={containerListHash({ image: imageRef(repo, tag.tag), cluster: cluster || "", active: "1" })}>{tag.tag || "(태그 없음)"} ×{tag.host_count}</a>);

  function containerPanel(data) {
    const k = data.k8s;
    const columns = [
      { title: "컨테이너", mono: true, sort: (row) => row.name, render: (row) => row.name },
      { title: "파드", mono: true, sort: (row) => row.pod ? `${row.namespace}/${row.pod}` : null,
        render: (row) => row.pod ? `${row.namespace}/${row.pod}` : "-" },
      { title: "이미지", mono: true, sort: (row) => row.image,
        render: (row) => assigned ? row.image : link(row.image, `#/containers/images/${enc(row.image.split("@")[0].replace(/:[^:/]*$/, ""))}`) },
      { title: "상태", sort: (row) => (CONTAINER_STATE[row.state] || [row.state])[0], render: (row) => stateBadge(row.state) },
      { title: "런타임", sort: (row) => row.runtime, render: (row) => row.runtime },
    ];
    return <>{k && <div className="panel"><dl className="kv">
      <dt>클러스터</dt><dd>{assigned ? (k.cluster_id || "미확인") : link(k.cluster_id ? k.cluster_id.slice(0, 8) : "(클러스터 미확인)", `#/containers/clusters/${enc(k.cluster_id || "unknown")}`)}</dd>
      <dt>쿠버네티스</dt><dd className="mono">{k.version || "-"}</dd>
      <dt>API 서버</dt><dd className="mono">{k.api_server || "-"}</dd>
      <dt>런타임</dt><dd className="mono">{k.runtime || "-"}</dd>
    </dl></div>}
      <SortableGrid frame={{ title: "수집된 컨테이너", icon: "containers" }} columns={columns} rows={data.containers} emptyMessage="컨테이너가 없습니다." />
    </>;
  }

  function hardwarePanel(hardware) {
    if (!hardware) return <div className="panel"><span className="muted">장비 정보가 아직 수집되지 않았습니다(에이전트 0.2 이상 필요).</span></div>;
    return <div className="panel"><dl className="kv">
      <dt>구분(감지)</dt><dd>{kindBadge({ kind: hardware.kind, virt: hardware.virt, kind_source: "detected" })} {hardware.virt || ""}</dd>
      <dt>제조사</dt><dd>{hardware.vendor || "-"}</dd><dt>모델</dt><dd>{hardware.model || "-"}</dd>
      <dt>시리얼</dt><dd className="mono">{hardware.serial || <span className="muted" title="Linux 는 root 만 읽을 수 있는 경우가 많습니다">읽지 못함</span>}</dd>
      <dt>FQDN</dt><dd className="mono">{hardware.fqdn || "-"}</dd><dt>도메인</dt><dd>{hardware.domain || "-"}</dd>
    </dl></div>;
  }

  // ---------- 컨테이너·쿠버네티스 ----------
  function ViewTabs({ label, active, links }) {
    return <nav className="view-tabs" aria-label={label}>
      {links.map(([key, text, href]) => <a key={key} href={href} className={key === active ? "tab active" : "tab"}
        aria-current={key === active ? "page" : undefined}>{text}</a>)}
    </nav>;
  }
  const containerTabs = (active) => <ViewTabs label="컨테이너 보기" active={active} links={[
    ["clusters", "클러스터", "#/containers"], ["images", "이미지", "#/containers/images"],
    ["list", "컨테이너", "#/containers/list"],
  ]} />;
  function ServerFilter({ hosts, value, onChange }) {
    return <GridSelect label="서버" ariaLabel="서버 필터" value={value}
      options={hostOptions(hosts, value)} onChange={onChange} />;
  }
  const clusterLabel = (id) => (id === "unknown" ? "미확인" : String(id).slice(0, 8));

  async function viewContainers(rest, q, alive) {
    if (rest[0] === "images") return rest[1] ? imageDetail(rest.slice(1).join("/"), q) : imagesView(q, alive);
    if (rest[0] === "list") return containersList(q, alive);
    if (rest[0] === "clusters" && rest[1]) return clusterDetail(rest[1]);
    return clustersView();
  }

  async function clustersView() {
    const [clusters, overview] = await Promise.all([api("/v1/k8s/clusters"), api("/v1/overview")]);
    const summary = overview.containers;
    const stats = [
      ["클러스터", summary.cluster_count, "노드의 CA 인증서로 구분"],
      ["쿠버네티스 노드", summary.node_count, "에이전트가 설치된 노드"],
      ["실행 중 컨테이너", summary.running_container_count, "서버 위 도커 포함", "#/containers/list?state=running"],
      ["이미지", summary.image_count, "실행 중인 이미지 종류", "#/containers/images"],
    ];
    const columns = [
      { title: "클러스터", icon: "containers", sort: (x) => x.name,
        render: (x) => <a href={`#/containers/clusters/${enc(x.cluster_id || "unknown")}`}>{x.name}</a> },
      { title: "API 서버", mono: true, sort: (x) => x.api_servers[0] || null, render: (x) => x.api_servers.join(", ") || "-" },
      { title: "버전", mono: true, sort: (x) => x.versions[0] || null, render: (x) => <>
        {x.versions.join(", ") || "-"} {x.versions.length > 1 && <span className="badge warn">버전 혼재</span>}
      </> },
      { title: "노드", desc: true, sort: (x) => x.node_count, render: (x) => x.node_count },
      { title: "파드", desc: true, sort: (x) => x.pod_count, render: (x) => x.pod_count },
      { title: "네임스페이스", desc: true, sort: (x) => x.namespace_count, render: (x) => x.namespace_count },
      { title: "컨테이너", desc: true, sort: (x) => x.container_count, render: (x) => x.container_count },
      { title: "이미지", desc: true, sort: (x) => x.image_count, render: (x) => x.image_count },
    ];
    return <CollectionGrid title="컨테이너·쿠버네티스" tabs={containerTabs("clusters")}
      frame={{ title: "클러스터", icon: "containers" }} initial={{}} initialResult={{ rows: clusters }} columns={columns}
      summary={<><div className="cards">{stats.map(([label, value, description, href]) => {
        const Card = href ? "a" : "div";
        return <Card key={label} className="card" href={href}><div className="label">{label}</div>
          <div className="value">{value}</div><div className="sub">{description}</div></Card>;
      })}</div>{clusters.some((cluster) => !cluster.cluster_id) && <div className="notice">
        클러스터를 알아내지 못한 노드가 있습니다(클러스터 CA 인증서를 읽지 못함). 노드 설치를 다시 실행하면 식별됩니다.
      </div>}</>}
      emptyMessage="쿠버네티스 노드가 없습니다. 노드에 에이전트를 설치하세요(crictl 이 있으면 컨테이너 헬퍼가 함께 설치됩니다)."
      after={<p className="hint">파드·컨테이너는 에이전트가 설치된 노드만 보입니다. 쿠버네티스 API 는 사용하지 않아 Deployment 같은 워크로드 단위는 알 수 없습니다.</p>} />;
  }

  function ClusterNameForm({ cluster, save }) {
    const [saving, setSaving] = useState(false);
    const [message, setMessage] = useState({});
    const editable = isAdmin();
    return <form className="toolbar" onSubmit={async (event) => {
      event.preventDefault();
      const name = new FormData(event.currentTarget).get("name").trim();
      setSaving(true);
      try { await save(name); setMessage({ ok: "저장했습니다." }); }
      catch (err) { setMessage({ error: errMsg(err) }); }
      finally { setSaving(false); }
    }}>
      <label htmlFor="cluster-name">이름</label>
      <input id="cluster-name" name="name" type="text" defaultValue={cluster.name} maxLength={64}
        placeholder={cluster.name} size={28} disabled={!editable} title={editable ? undefined : ADMIN_ONLY} />
      <button className="primary" type="submit" disabled={!editable || saving} title={editable ? undefined : ADMIN_ONLY}>저장</button>
      <span role="status">{message.ok}</span><span className="error" role="alert" hidden={!message.error}>{message.error}</span>
    </form>;
  }

  async function clusterDetail(id) {
    const d = await api(`/v1/k8s/clusters/${enc(id)}`);
    const target = (namespace) => containerListHash({ cluster: id, namespace, active: "1" });
    const nodeColumns = [
      { title: "노드", icon: "hosts", sort: (n) => n.hostname,
        render: (n) => hostLink(n, "containers") }, ...assetCols,
      { title: "버전", mono: true, sort: (n) => n.version, render: (n) => n.version || "-" },
      { title: "런타임", sort: (n) => n.runtime, render: (n) => n.runtime || "-" },
      { title: "파드", desc: true, sort: (n) => n.pod_count, render: (n) => n.pod_count },
      { title: "컨테이너", desc: true, sort: (n) => n.container_count, render: (n) => n.container_count },
    ];
    const namespaceColumns = [
      { title: "네임스페이스", mono: true, sort: (n) => n.namespace, render: (n) => <a href={target(n.namespace)}>{n.namespace}</a> },
      { title: "파드", desc: true, sort: (n) => n.pod_count, render: (n) => n.pod_count },
      { title: "컨테이너", desc: true, sort: (n) => n.container_count, render: (n) => n.container_count },
    ];
    return <div className="list-workspace grid-stack" data-title={d.name}>
      <a className="back-link" href="#/containers">← 클러스터</a>
      <h1>{d.name}</h1>
      {d.cluster_id && <>
        {adminNote()}
        <ClusterNameForm cluster={d} save={(name) => api(`/v1/k8s/clusters/${enc(id)}/name`,
          { method: "PUT", body: JSON.stringify({ name }) })} />
      </>}
      <p className="hint mono">{d.cluster_id ? `CA 해시 ${d.cluster_id}` : "CA 인증서를 읽지 못한 노드들입니다."}</p>
      <SortableGrid columns={nodeColumns} rows={d.nodes} frame={{ title: "노드", icon: "hosts",
        actions: <a className="button-link" href={target()}>컨테이너 {d.containers.length}개 보기 →</a> }} />
      <SortableGrid columns={namespaceColumns} rows={d.namespaces} frame={{ title: "네임스페이스", icon: "containers" }}
        emptyMessage="실행 중인 파드가 없습니다." />
      <SortableGrid columns={imageColumns(id)} rows={d.images} frame={{ title: "이미지", icon: "containers" }}
        emptyMessage="이미지가 없습니다." />
    </div>;
  }

  // cluster 를 주면 이미지 링크·태그 배지가 그 클러스터 범위로 이어진다.
  function imageColumns(cluster) {
    return [
      { title: "이미지", mono: true, sort: (i) => i.repo, render: (i) => link(i.repo, hashOf(`#/containers/images/${enc(i.repo)}`, { cluster: cluster || "" })) },
      { title: "호스트", desc: true, sort: (i) => i.host_count, render: (i) => i.host_count }, { title: "컨테이너", desc: true, sort: (i) => i.container_count, render: (i) => i.container_count },
      { title: "태그(호스트 수)", sort: (i) => i.tag_count, render: (i) => <>{tagBadges(i.repo, i.tags, cluster)}{i.tag_count > 1 && badge("버전 혼재", "warn")}</> },
    ];
  }
  async function imagesView(q) {
    const base = "#/containers/images";
    const initial = { all: q.get("all") || "", q: q.get("q") || "" };
    const load = async ({ all, q: term }) => {
      const params = new URLSearchParams({ active: all ? "false" : "true" });
      if (term.trim()) params.set("q", term.trim().toLowerCase());
      return { rows: await api(`/v1/images?${params}`) };
    };
    return <CollectionGrid title="컨테이너·쿠버네티스" tabs={containerTabs("images")}
      frame={{ title: "이미지", icon: "containers" }} initial={initial} initialResult={await load(initial)}
      load={load} columns={imageColumns()} replace={(criteria) => replaceQuery(base, criteria)} navigate={(criteria) => setQuery(base, criteria)}
      search={{ label: "이미지 검색", placeholder: "이미지 검색 (예: nginx)" }}
      filters={(criteria, go) => <GridToggle label="종료된 컨테이너 포함" checked={!!criteria.all}
        onChange={(all) => go({ all: all ? "1" : "" })} />}
      emptyMessage="이미지가 없습니다."
      after={<p className="hint">태그가 호스트마다 다르면 ‘버전 혼재’로 표시합니다. 태그를 선택하면 해당 컨테이너 목록을 볼 수 있습니다.</p>} />;
  }

  async function imageDetail(repo, q) {
    const cluster = q.get("cluster") || "";
    const path = `/v1/images/${repo.split("/").map(enc).join("/")}`;
    const base = `#/containers/images/${enc(repo)}`;
    const scope = cluster && <FilterChip text={`클러스터: ${clusterLabel(cluster)}`} label="클러스터 범위" onRemove={() => setQuery(base, {})} />;
    const back = <a className="back-link" href="#/containers/images">← 이미지</a>;
    let detail;
    try { detail = await api(cluster ? `${path}?cluster=${enc(cluster)}` : path); }
    catch (err) {
      if (err.status !== 404 || !cluster) throw err;
      return <div data-title={repo}>{back}<h1 className="mono">{repo}</h1>
        <div className="toolbar">{scope}</div>
        <div className="empty">이 클러스터에는 이 이미지를 쓰는 컨테이너가 없습니다. 범위를 해제하면 전체를 볼 수 있습니다.</div>
      </div>;
    }
    const href = containerListHash({ image: detail.repo, cluster, active: "1" });
    return <CollectionGrid before={back} title={detail.repo} titleClass="mono" documentTitle={detail.repo}
      frame={{ title: "이 이미지를 쓰는 컨테이너", icon: "containers", actions: <a className="button-link" href={href}>목록에서 검색·CSV 내보내기 →</a> }}
      initial={{}} initialResult={{ rows: detail.containers }} columns={containerColumns()}
      groups={{ expandedServers, label: "컨테이너", previewTitle: "이미지", preview: containerPreview }}
      summary={<>{scope && <div className="toolbar">{scope}</div>}<h2>태그 분포</h2>
        <Distribution entries={detail.tags} labelOf={(tag) => tag.tag || "(태그 없음)"} countOf={(tag) => tag.host_count}
          change={(tag) => { location.hash = containerListHash({ image: imageRef(detail.repo, tag.tag), cluster, active: "1" }); }} />
      </>} />;
  }

  function containerColumns() {
    return [
      { title: "호스트", sort: (r) => r.hostname, render: (r) => hostLink(r, "containers") }, ...assetCols,
      { title: "클러스터", sort: (r) => (r.cluster_id === null ? null : r.cluster_id || "미확인"), render: (r) => (r.cluster_id === null ? <span className="muted">-</span> : link((r.cluster_id || "미확인").slice(0, 8), `#/containers/clusters/${enc(r.cluster_id || "unknown")}`)) },
      { title: "파드", mono: true, sort: (r) => (r.pod ? `${r.namespace}/${r.pod}` : null), render: (r) => (r.pod ? `${r.namespace}/${r.pod}` : "-") },
      { title: "컨테이너", mono: true, sort: (r) => r.name, render: (r) => r.name }, { title: "이미지", mono: true, sort: (r) => r.image, render: (r) => r.image },
      { title: "상태", sort: (r) => (CONTAINER_STATE[r.state] || [r.state])[0], render: (r) => stateBadge(r.state) },
    ];
  }
  const containerPreview = (items) => items[0].image || "—";
  async function containersList(q) {
    const base = "#/containers/list";
    const fields = ["cluster", "namespace", "runtime", "state", "active", "host", "image", "q"];
    const initial = Object.fromEntries(fields.map((key) => [key, q.get(key) || ""]));
    const params = (criteria) => new URLSearchParams(fields.map((key) => [key, criteria[key].trim()]).filter(([, value]) => value));
    const load = async (criteria) => ({ rows: await api(`/v1/containers?${params(criteria)}`) });
    const [initialResult, hosts] = await Promise.all([load(initial), api("/v1/hosts")]);
    const scopes = [
      ["cluster", "클러스터", clusterLabel(initial.cluster)], ["namespace", "네임스페이스", initial.namespace],
      ["host", "호스트", hosts.find((host) => host.host_id === initial.host)?.hostname || initial.host.slice(0, 8)],
      ["image", "이미지", initial.image],
    ];
    return <CollectionGrid title="컨테이너·쿠버네티스" tabs={containerTabs("list")}
      frame={{ title: "호스트별 컨테이너", icon: "containers" }} initial={initial} initialResult={initialResult}
      columns={containerColumns()} groups={{ expandedServers, label: "컨테이너", previewTitle: "이미지", preview: containerPreview }}
      load={load} replace={(criteria) => replaceQuery(base, criteria)} navigate={(criteria) => setQuery(base, criteria)}
      download={(criteria) => download(`/v1/containers?${withFormat(params(criteria))}`, "containers.csv")}
      search={{ label: "컨테이너 검색", placeholder: "컨테이너·이미지·파드 검색" }}
      filters={(criteria, go) => <>
        <ServerFilter hosts={hosts} value={criteria.host} onChange={(host) => go({ host })} />
        <GridSelect label="런타임" ariaLabel="런타임 필터" value={criteria.runtime} onChange={(runtime) => go({ runtime })}
          options={[["", "모든 런타임"], ["docker", "docker"], ["containerd", "containerd"], ["cri-o", "cri-o"]]} />
        <GridSelect label="상태" ariaLabel="상태 필터" value={criteria.state} onChange={(state) => go({ state })}
          options={[["", "모든 상태"], ["running", "실행 중"], ["exited", "종료"], ["created", "생성됨"], ["paused", "일시정지"]]} />
        <GridToggle label="종료된 컨테이너 제외" checked={!!criteria.active} onChange={(active) => go({ active: active ? "1" : "" })} />
        {scopes.filter(([key]) => criteria[key]).map(([key, label, value]) => <FilterChip key={key}
          text={`${label}: ${value}`} label={label} onRemove={() => go({ [key]: "" })} />)}
      </>} />;
  }

  // ---------- 변경 이력 ----------
  function EventHostFilter({ hosts, selected, apply }) {
    const id = useId();
    const options = hostOptions(hosts, "").slice(1).map(([key, name]) => {
      const suffix = ` (${key})`;
      return [key, name.endsWith(suffix) ? `${name.slice(0, -suffix.length)} (${key.slice(0, 8)})` : name];
    });
    const labels = new Map(options);
    const ids = new Map(options.map(([key, name]) => [name, key]));
    const initial = labels.get(selected) || selected;
    const [query, setQueryText] = useState(initial);
    const [invalid, setInvalid] = useState(false);
    function commit(value) {
      if (value === initial) return;
      const host = ids.get(value) || (labels.has(value) ? value : "");
      if (value && !host) {
        setInvalid(true);
        return;
      }
      apply({ host });
    }
    return <>
      <input id={id} type="text" list={`${id}-list`} aria-label="호스트 (이름으로 선택)" placeholder="호스트 이름" size={22}
        value={query} aria-invalid={invalid || undefined} aria-describedby={invalid ? `${id}-error` : undefined}
        onChange={(event) => { setQueryText(event.target.value); setInvalid(false); }}
        onBlur={(event) => commit(event.currentTarget.value.trim())}
        onKeyDown={(event) => { if (event.key === "Enter" && !event.nativeEvent.isComposing) commit(event.currentTarget.value.trim()); }} />
      <datalist id={`${id}-list`}>{options.map(([key, label]) => <option key={key} value={label} />)}</datalist>
      {invalid && <span className="field-error" role="alert" id={`${id}-error`}>목록에 없는 호스트입니다. 이름을 목록에서 고르세요.</span>}
    </>;
  }

  async function viewEvents(_, q) {
    const base = "#/events";
    const state = { type: q.get("type") || "", host: q.get("host") || "", since: q.get("since") || "",
      page: Math.max(1, Number(q.get("page") || 1)), page_size: q.get("page_size") || q.get("limit") || "200" };
    const sizes = ["50", "100", "200"];
    if (!sizes.includes(state.page_size)) state.page_size = "200";
    const filters = new URLSearchParams();
    if (state.type) filters.set("type", state.type);
    if (state.host) filters.set("host", state.host);
    if (state.since) filters.set("since", localMidnightUtc(state.since));
    const params = new URLSearchParams([...filters, ["page", String(state.page)], ["page_size", state.page_size]]);
    const [result, hosts] = await Promise.all([api(`/v1/events?${params}`), api("/v1/hosts").catch(() => [])]);
    const navigate = (criteria) => setQuery(base, criteria);
    return <CollectionGrid frame={{ title: "변경 이력", icon: "events", countUnit: "건" }}
      initial={state} initialResult={{ rows: result.items, total: result.total }} pageSize={Number(state.page_size)}
      navigate={navigate} columns={eventColumns()} emptyMessage="변경 이력이 없습니다."
      download={() => download(`/v1/events?${withFormat(filters)}`, "events.csv")}
      filters={(criteria, go) => {
        const apply = (patch) => go({ ...patch, page: 1 });
        return <>
          <GridSelect label="유형" ariaLabel="이벤트 유형" value={criteria.type} onChange={(type) => apply({ type })}
            options={[["", "모든 유형"], ...Object.entries(EVENT_LABELS).map(([key, [label]]) => [key, label])]} />
          <EventHostFilter hosts={hosts} selected={criteria.host} apply={apply} />
          <label>이후<input type="date" defaultValue={criteria.since} onChange={(event) => apply({ since: event.target.value })} /></label>
          <GridSelect label="페이지 크기" value={criteria.page_size} onChange={(page_size) => apply({ page_size })}
            options={sizes.map((size) => [size, `${size}건`])} />
        </>;
      }} />;
  }


  // ---------- 네트워크 ----------
  const netTabs = (active) => <ViewTabs label="네트워크 보기" active={active} links={[
    ["ips", "IP·MAC", "#/network"], ["ports", "열린 포트", "#/network/ports"],
  ]} />;
  const exposureBadge = (e) => { const [t, k] = EXPOSURE[e] || [e, ""]; return badge(t, k); };

  async function viewNetwork(rest, q, alive) {
    if (rest[0] === "ports") return rest[2] ? portDetail(rest[1], rest[2], q) : portsView(q, alive);
    return ipsView(q, alive);
  }

  async function ipsView(q) {
    const base = "#/network";
    const initial = { q: q.get("q") || "", host: q.get("host") || "", conflicts: q.get("conflicts") ? "1" : "" };
    const params = ({ q: term, host, conflicts }) => {
      const result = new URLSearchParams();
      if (term.trim()) result.set("q", term.trim());
      if (host) result.set("host", host);
      if (conflicts) result.set("conflicts", "true");
      return result;
    };
    const load = async (criteria) => ({ rows: await api(`/v1/network/ips?${params(criteria)}`) });
    const [initialResult, hosts] = await Promise.all([load(initial), api("/v1/hosts")]);
    const toggleRef = createRef();
    const columns = [
      { title: "IP", mono: true, sort: (r) => r.cidr, render: (r) => r.cidr },
      { title: "지역", sort: (r) => r.region, render: (r) => r.region
        ? <span title={`${r.region_cidr} 대역`}>{r.region}</span> : <span className="muted">미지정</span> },
      { title: "호스트", sort: (r) => r.hostname, render: (r) => hostLink(r, "network") },
      ...assetCols,
      { title: "인터페이스", mono: true, sort: (r) => r.interface, render: (r) => r.interface },
      { title: "MAC", mono: true, sort: (r) => r.mac, render: (r) => r.mac || "-" },
      { title: "상태", sort: (r) => r.state, render: (r) => <span className={`badge ${r.state === "up" ? "ok" : ""}`}>
        {r.state === "up" || r.state === "down" ? r.state : "?"}</span> },
      { title: "", srTitle: "충돌", sort: (r) => Number(!!r.duplicate), desc: true,
        render: (r) => r.duplicate && <span className="badge err">IP 충돌</span> },
    ];
    const preview = (items) => {
      const duplicate = items.find((item) => item.duplicate);
      return <>{(duplicate || items[0]).cidr}{duplicate && <span className="badge err">IP 충돌</span>}</>;
    };
    const actions = ({ refresh, notify }) => isAdmin() && <IpRangesManager api={api} refresh={refresh} notify={notify} />;
    return <CollectionGrid title="네트워크" tabs={netTabs("ips")} frame={{ title: "호스트별 IP·MAC", icon: "network", actions }}
      initial={initial} initialResult={initialResult} columns={columns}
      groups={{ expandedServers, label: "네트워크 주소", previewTitle: "IP 주소", preview }}
      load={load} replace={(criteria) => replaceQuery(base, criteria)} navigate={(criteria) => setQuery(base, criteria)}
      download={(criteria) => download(`/v1/network/ips?${withFormat(params(criteria))}`, "ips.csv")}
      search={{ label: "IP·MAC 검색", placeholder: "IP·지역명·MAC·호스트·인터페이스 검색" }}
      filters={(criteria, go, apply) => <>
        <ServerFilter hosts={hosts} value={criteria.host} onChange={(host) => go({ host })} />
        <GridToggle label="충돌만" checked={!!criteria.conflicts} inputRef={toggleRef}
          onChange={(checked) => apply({ conflicts: checked ? "1" : "" })} />
      </>}
      notice={(rows, criteria, apply) => {
        const duplicates = [...new Set(rows.filter((r) => r.duplicate).map((r) => r.ip))];
        if (!duplicates.length) return null;
        return <div className="notice conflict-notice">
          <strong>IP 충돌 {duplicates.length}건</strong>
          <span>여러 호스트가 사용 중인 주소 · {duplicates.slice(0, 5).join(", ")}{duplicates.length > 5 ? " …" : ""}</span>
          {!criteria.conflicts && <button type="button" onClick={() => {
            apply({ conflicts: "1" });
            toggleRef.current?.focus();
          }}>충돌 호스트 보기</button>}
        </div>;
      }} />;
  }

  function listeningColumns() {
    return [
      { title: "포트", mono: true, sort: (r) => r.port, render: (r) => link(`${r.proto}/${r.port}`, `#/network/ports/${r.proto}/${r.port}?host=${enc(r.host_id)}`) },
      { title: "호스트", sort: (r) => r.hostname, render: (r) => hostLink(r, "network") },
      ...assetCols,
      { title: "서비스", sort: (r) => r.service, render: (r) => r.service || "-" },
      { title: "바인딩", mono: true, sort: (r) => r.bind, render: (r) => r.bind },
      { title: "노출", sort: (r) => r.exposure, render: (r) => <>{exposureBadge(r.exposure)}{r.notable && <span className="badge err" title={r.notable_reason}>주의</span>}</> },
    ];
  }

  async function portsView(q) {
    const base = "#/network/ports";
    const initial = { proto: q.get("proto") || "", exposure: q.get("exposure") || "", notable: q.get("notable") || "", q: q.get("q") || "", host: q.get("host") || "" };
    const params = (criteria) => {
      const result = new URLSearchParams();
      for (const key of ["proto", "exposure", "host"]) if (criteria[key]) result.set(key, criteria[key]);
      if (criteria.notable) result.set("notable", "true");
      if (criteria.q.trim()) result.set("q", criteria.q.trim());
      return result;
    };
    const load = async (criteria) => ({ rows: await api(`/v1/network/listening?${params(criteria)}`) });
    const [initialResult, hosts] = await Promise.all([load(initial), api("/v1/hosts")]);
    const preview = (items) => items.slice(0, 2).map((row) => `${row.service || row.proto}/${row.port}`).join(", ");
    return <CollectionGrid title="네트워크" tabs={netTabs("ports")} frame={{ title: "호스트별 열린 포트", icon: "network" }}
      initial={initial} initialResult={initialResult} columns={listeningColumns()}
      groups={{ expandedServers, label: "열린 포트", previewTitle: "서비스 · 포트", preview }}
      load={load} replace={(criteria) => replaceQuery(base, criteria)} navigate={(criteria) => setQuery(base, criteria)}
      download={(criteria) => download(`/v1/network/listening?${withFormat(params(criteria))}`, "listening-ports.csv")}
      search={{ label: "포트·서비스 검색", placeholder: "포트·서비스 검색 (예: 22, ssh)" }}
      filters={(criteria, go) => <>
        <ServerFilter hosts={hosts} value={criteria.host} onChange={(host) => go({ host })} />
        <GridSelect label="프로토콜" ariaLabel="프로토콜 필터" value={criteria.proto} onChange={(proto) => go({ proto })}
          options={[["", "tcp·udp"], ["tcp", "tcp"], ["udp", "udp"]]} />
        <GridSelect label="노출" ariaLabel="노출 필터" value={criteria.exposure} onChange={(exposure) => go({ exposure })}
          options={[["", "모든 바인딩"], ["exposed", "외부 바인딩(루프백 제외)"], ["any", "모든 인터페이스(0.0.0.0/::)"], ["specific", "특정 주소"], ["loopback", "로컬 전용"]]} />
        <GridToggle label="주의 포트만" checked={!!criteria.notable} onChange={(notable) => go({ notable: notable ? "1" : "" })} />
      </>}
      after={<p className="hint">노출은 바인딩 주소 기준입니다. 방화벽 규칙은 반영되지 않습니다.</p>} />;
  }

  async function portDetail(proto, port, q) {
    const host = q.get("host") || "";
    const params = new URLSearchParams({ proto, port });
    if (host) params.set("host", host);
    const [rows, hosts] = await Promise.all([api(`/v1/network/listening?${params}`), api("/v1/hosts")]);
    const base = `#/network/ports/${enc(proto)}/${enc(port)}`;
    const key = `${proto}/${port}`;
    const back = `#/network/ports${host ? `?host=${enc(host)}` : ""}`;
    return <CollectionGrid before={<a className="back-link" href={back}>← 포트 목록</a>}
      title={rows[0]?.service ? `${key} · ${rows[0].service}` : key} titleClass="mono" documentTitle={key}
      frame={{ title: "호스트별 열린 포트", icon: "network" }} initial={{ host }} initialResult={{ rows }}
      columns={listeningColumns()} groups={{ label: "열린 포트", expandedServers }}
      navigate={(criteria) => setQuery(base, criteria)}
      download={() => download(`/v1/network/listening?${withFormat(params)}`, `ports-${proto}-${port}.csv`)}
      filters={(criteria, go) => <ServerFilter hosts={hosts} value={criteria.host} onChange={(value) => go({ host: value })} />} />;
  }

  // ---------- 서버 등록 ----------
  async function viewEnroll() {
    let since = "initial";
    const getHosts = async () => {
      const rows = await api("/v1/hosts", { headers: { "X-Registration-Since": since } });
      if (since === "initial") since = rows.reduce((last, row) => row.first_seen > last ? row.first_seen : last, "0");
      return rows;
    };
    const hosts = await getHosts().catch(() => null);
    const known = hosts ? new Set(hosts.map((host) => host.host_id)) : null;
    const columns = [
      { title: "호스트", sort: (host) => host.hostname, render: (host) => <a href={`#/hosts/${enc(host.host_id)}`}>{host.hostname}</a> },
      { title: "OS", cls: "os", sort: (host) => host.os_name, render: (host) => host.os_name || "-" },
      { title: "IP", mono: true, render: (host) => host.ips.slice(0, 2).join(", ") || "-" },
      { title: "등록 시각", sort: (host) => stamp(host.first_seen), render: (host) => timeEl(host.first_seen) },
    ];
    return <Enrollment initialHosts={known} getHosts={getHosts} columns={columns}
      disabledReason={isAdmin() ? undefined : ADMIN_ONLY}
      load={(options) => api(`/v1/enrollment?${new URLSearchParams(options)}`)}
      errorMessage={(err) => err.status === 403 ? `공용 수집 토큰을 조회하려면 ${ADMIN_ONLY}.` : `명령을 만들지 못했습니다: ${err.message}`} />;
  }

  // ---------- AI 리포트 ----------
  async function viewReports(rest, _query, alive) {
    if (rest[0] === "facts") return reportFacts();
    if (rest[0]) return reportDetail(rest[0], alive);
    const reports = await api("/v1/reports");
    const columns = [
      { title: "생성 시각", desc: true, sort: (r) => stamp(r.created_at),
        render: (r) => <a href={`#/reports/${r.id}`} title={fmtFull(r.created_at)}>{fmtTime(r.created_at)}</a> },
      { title: "모델", mono: true, sort: (r) => r.model, render: (r) => r.model },
      { title: "토큰(입력/출력)", desc: true, sort: (r) => r.prompt_tokens,
        render: (r) => r.prompt_tokens == null ? "-" : `${r.prompt_tokens} / ${r.completion_tokens ?? "-"}` },
    ];
    return <ReportsList rows={reports} columns={columns} adminNotice={adminNote()}
      disabledReason={isAdmin() ? undefined : ADMIN_ONLY} create={async () => {
        const result = await api("/v1/reports", { method: "POST" });
        if (alive()) location.hash = `#/reports/${result.id}`;
      }} errorMessage={(err) => err.status === 409 ? `${err.message} (설정 화면에서 AI 연결을 입력하세요)` : errMsg(err)} />;
  }

  async function reportDetail(id, alive) {
    const report = await api(`/v1/reports/${enc(id)}`);
    const title = "서버 운영·보안 조치 보고서";
    const basisAt = report.facts?.generated_at || report.created_at;
    const method = report.model.includes("AI 미호출") ? "규칙 기반 판정" : "AI 분석 작성";
    const remove = async (event) => {
      if (!confirm("이 리포트를 삭제할까요?")) return;
      const button = event.currentTarget;
      button.disabled = true;
      try {
        await api(`/v1/reports/${enc(id)}`, { method: "DELETE" });
        if (alive()) location.hash = "#/reports";
      } catch (err) {
        alert(errMsg(err));
        button.disabled = !isAdmin();
      }
    };
    const save = () => {
      const content = [
        `# ${title}`, "",
        `- 보고서 번호: #${report.id}`,
        `- 기준 시각: ${fmtFull(basisAt)}`,
        `- 작성 시각: ${fmtFull(report.created_at)}`,
        `- 작성 방식: ${method}`, "", report.markdown,
      ].join("\n");
      const href = URL.createObjectURL(new Blob([content], { type: "text/markdown;charset=utf-8" }));
      const link = document.createElement("a");
      link.href = href;
      link.download = `swinventory-report-${report.id}.md`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(href), 1000);
    };
    return <div className="report-detail-screen" data-title={`${title} #${report.id}`}>
      <div className="toolbar report-toolbar screen-only"><a href="#/reports">← 리포트 목록</a><span className="spacer" />
        <button type="button" onClick={save}>마크다운 저장</button>
        <button type="button" onClick={() => window.print()}>PDF 저장 / 인쇄</button>
        <button className="danger" type="button" onClick={remove} disabled={!isAdmin()}
          title={isAdmin() ? undefined : ADMIN_ONLY}>삭제</button>
      </div>
      <article className="report-document">
        <header className="report-document-header">
          <div className="report-document-brand"><Icon name="reports" /><span>SWInventory · 운영 보고서</span></div>
          <h1>{title}</h1>
          <p>인벤토리에서 확인된 조치 필요 항목과 권고 사항</p>
        </header>
        <dl className="report-metadata">
          <div><dt>보고서 번호</dt><dd>#{report.id}</dd></div>
          <div><dt>기준 시각</dt><dd><time dateTime={basisAt}>{fmtFull(basisAt)}</time></dd></div>
          <div><dt>작성 시각</dt><dd><time dateTime={report.created_at}>{fmtFull(report.created_at)}</time></dd></div>
          <div><dt>작성 방식</dt><dd>{method}</dd></div>
        </dl>
        <div className="report-document-body"><ReportMarkdown text={report.markdown} /></div>
        <footer className="report-document-footer">본 문서는 기준 시각의 수집 인벤토리를 바탕으로 작성되었습니다.</footer>
      </article>
      <details className="report-evidence screen-only"><summary>근거 집계 — 전체 스냅샷과 AI 에 전달한 조치 항목</summary>
        <pre className="json">{JSON.stringify(report.facts, null, 2)}</pre></details>
    </div>;
  }

  async function reportFacts() {
    const facts = await api("/v1/reports/facts");
    return <div data-title="근거 집계">
      <div className="toolbar"><a href="#/reports">← 리포트 목록</a></div>
      <h1>근거 집계(현재)</h1><div className="muted">조치 후보를 판별하기 위한 전체 인벤토리 집계입니다. AI 리포트에는 여기서 선별한 조치 항목과 근거만 전달됩니다.</div>
      <pre className="json" tabIndex={0}>{JSON.stringify(facts, null, 2)}</pre>
    </div>;
  }

  // ---------- 계정·권한·API 토큰 ----------
  const roleLabel = (r) => ({ read: "조회", request: "담당자", admin: "관리자", ingest: "수집 전용" })[r] || r;
  const showDialog = (dialog) => workspace.update({ dialog });
  const closeDialog = () => showDialog(null);

  async function viewMyAccount() {
    const me = await api("/v1/auth/me");
    return <PersonalAccount account={me} errorMessage={errMsg} changePassword={async (data) => {
      await api("/v1/auth/password", { method: "POST", body: JSON.stringify(data) });
      logout("비밀번호를 변경했습니다. 새 비밀번호로 로그인하세요.");
    }} />;
  }

  async function viewUsers(_, q, alive) {
    if (!isAdmin()) return <div><h1>사용자 관리</h1><div className="panel">{ADMIN_ONLY}</div></div>;
    const loadRows = () => api("/v1/users");
    const users = await loadRows();
    const columns = (refresh, notice) => [
      { title: "ID", icon: "accounts", sort: (user) => user.username, render: (user) => user.username },
      { title: "권한", sort: (user) => roleLabel(user.role), render: (user) => roleLabel(user.role) },
      { title: "상태", sort: (user) => Number(user.active),
        render: (user) => <span className={`badge ${user.active ? "ok" : "neutral"}`}>{user.active ? "활성" : "비활성"}</span> },
      { title: "작업", render: (user) => <span className="row-actions">
        <button type="button" onClick={(event) => editUser(user, event.currentTarget, refresh, notice)}>권한·계정 변경</button>
        {user.role === "request" && isAdminSession() && <button type="button"
          onClick={(event) => manageScope(user, event.currentTarget, refresh, notice)}>서버 할당</button>}
      </span> },
    ];
    function editUser(user, opener, refresh, notice) {
      const key = user ? `user:${user.id}` : "new-user";
      const initial = formDrafts.get(key) || (user ? { role: user.role, active: user.active } : { username: "", role: "read" });
      showDialog(<UserDialog user={user} initial={initial} opener={opener} roleLabel={roleLabel} errorMessage={errMsg}
        remember={(draft) => formDrafts.set(key, draft)}
        onClose={() => { formDrafts.delete(key); closeDialog(); }}
        submit={async (payload) => {
          const result = await api(user ? `/v1/users/${enc(user.id)}` : "/v1/users", {
            method: user ? "PATCH" : "POST", body: JSON.stringify(payload),
          });
          formDrafts.delete(key);
          await refresh();
          if (alive()) {
            const saved = user ? `${user.username} 계정을 변경했습니다.` : `${result.username} 사용자를 생성했습니다.`;
            notice(result.role === "request" && user?.role !== "request"
              ? `${saved} ‘서버 할당’에서 담당 서버를 지정하세요.` : saved);
          }
        }} />);
    }
    async function manageScope(user, opener, refresh, notice) {
      try {
        const path = `/v1/software-request-scopes/${enc(user.id)}`;
        const [hosts, current, history] = await Promise.all([api("/v1/hosts"), api(path), api(`${path}/history`)]);
        if (!alive() || !opener.isConnected) return;
        showDialog(<ScopeDialog user={user} hosts={hosts} initialIds={current.host_ids} history={history} time={timeEl}
          opener={opener} onClose={closeDialog} errorMessage={errMsg} submit={async (host_ids) => {
            await api(path, { method: "PUT", body: JSON.stringify({ host_ids }) });
            await refresh();
            if (alive()) notice(`${user.username} 서버 할당을 저장했습니다.`);
          }} />);
      } catch (failure) { if (alive()) notice(errMsg(failure)); }
    }
    return <AccountGrid frame={{ title: "사용자 관리", icon: "users", actions: (refresh, notice) =>
      <button className="primary" type="button" onClick={(event) => editUser(null, event.currentTarget, refresh, notice)}>사용자 추가</button> }}
      initialRows={users} initialQuery={q.get("q") || ""} loadRows={loadRows} columns={columns}
      search={{ label: "사용자 검색", placeholder: "ID 검색" }}
      matches={(user, term) => user.username.toLowerCase().includes(term)} sync={({ q: term }) => replaceQuery("#/users", { q: term })}
      emptyMessage="일치하는 사용자가 없습니다." />;
  }

  async function viewTokens(_, q, alive) {
    if (!isAdmin()) return <div><h1>API 토큰</h1><div className="panel">{ADMIN_ONLY}</div></div>;
    const loadRows = () => api("/v1/tokens");
    const [users, tokens] = await Promise.all([api("/v1/users"), loadRows()]);
    const ownerName = (row) => row.role === "ingest" ? row.host_id || "공용 수집"
      : users.find((user) => user.id === row.user_id)?.username || "—";
    const columns = (refresh, notice) => [
      { title: "이름", sort: (row) => row.name, render: (row) => row.name },
      { title: "사용자·호스트", icon: "accounts", sort: ownerName, render: ownerName },
      { title: "권한", sort: (row) => roleLabel(row.role), render: (row) => roleLabel(row.role) },
      { title: "만료", icon: "events", sort: (row) => row.expires_at, render: (row) => timeEl(new Date(row.expires_at * 1000).toISOString()) },
      { title: "상태", sort: (row) => row.status, render: (row) => <span className={`badge ${row.status === "유효" ? "ok" : "neutral"}`}>{row.status}</span> },
      { title: "작업", render: (row) => <span className="row-actions"><button type="button" disabled={row.status !== "유효"}
        onClick={(event) => showDialog(<RevokeTokenDialog token={row} owner={ownerName(row)} roleLabel={roleLabel}
          opener={event.currentTarget} onClose={closeDialog} errorMessage={errMsg} submit={async () => {
            await api(`/v1/tokens/${enc(row.id)}`, { method: "DELETE" });
            await refresh();
            if (alive()) notice(`${row.name} 토큰을 회수했습니다.`);
          }} />)}>회수</button></span> },
    ];
    function issue(opener, refresh, notice) {
      const key = "new-token";
      const initial = formDrafts.get(key) || { name: "", role: "read", owner: "", hours: "24", custom: 24 };
      showDialog(<IssueTokenDialog users={users} initial={initial} opener={opener} roleLabel={roleLabel} time={fmtTime}
        errorMessage={errMsg} remember={(draft) => formDrafts.set(key, draft)}
        onClose={() => { formDrafts.delete(key); closeDialog(); }}
        submit={async (payload) => {
          const result = await api("/v1/tokens", { method: "POST", body: JSON.stringify(payload) });
          formDrafts.delete(key);
          await refresh();
          if (alive()) notice(`${payload.name} 토큰을 발급했습니다.`);
          return result;
        }} />);
    }
    const statusOptions = ["전체", "유효", "회수됨", "만료", "계정 변경으로 무효"].map((value) => [value, value]);
    return <AccountGrid frame={{ title: "API 토큰", icon: "tokens", actions: (refresh, notice) =>
      <button className="primary" type="button" onClick={(event) => issue(event.currentTarget, refresh, notice)}>API 토큰 발급</button> }}
      initialRows={tokens} initialQuery={q.get("q") || ""} initialStatus={q.get("status") || "전체"}
      loadRows={loadRows} columns={columns} search={{ label: "토큰 검색", placeholder: "이름·사용자·호스트 검색" }}
      statusOptions={statusOptions} matches={(row, term, status) => (status === "전체" || row.status === status)
        && `${row.name} ${ownerName(row)}`.toLowerCase().includes(term)}
      sync={({ q: term, status }) => replaceQuery("#/tokens", { q: term, status: status === "전체" ? "" : status })}
      emptyMessage="조건에 맞는 API 토큰이 없습니다." />;
  }

  // ---------- 설정 ----------
  async function viewSettings(rest) {
    const section = rest[0] === "feeds" ? "feeds" : rest[0] === "ai" && isAdmin() ? "ai" : "general";
    const schedulePath = "/v1/settings/vulnerability-sync";
    const loadSchedule = () => api(schedulePath);
    const [policy, ai, initialFeed, schedule] = await Promise.all([
      section === "general" ? api("/v1/settings/kernel-policy") : null,
      section === "ai" ? api("/v1/settings/ai") : null,
      section === "feeds" ? loadFeedStatus().then((feeds) => ({ feeds }), (failure) => ({ error: errMsg(failure) })) : null,
      section === "feeds" ? loadSchedule().then((value) => ({ value }), (failure) => ({ error: errMsg(failure) })) : null,
    ]);
    return <Settings section={section} rules={policy?.rules} ai={ai} disabledReason={isAdmin() ? undefined : ADMIN_ONLY} errorMessage={errMsg}
      feedSettings={{ initial: initialFeed, load: loadFeedStatus, sync: isAdminSession() ? syncVulnerabilityFeeds : null, time: timeEl,
        schedule: { initial: schedule, load: loadSchedule, save: isAdminSession()
          ? (data) => api(schedulePath, { method: "PUT", body: JSON.stringify(data) }) : null } }}
      savePolicy={async (rules) => {
        const saved = await api("/v1/settings/kernel-policy", { method: "PUT", body: JSON.stringify({ rules }) });
        const overview = await api("/v1/overview");
        return { rules: saved.rules, noncompliant: overview.noncompliant_count };
      }}
      saveAi={(data) => api("/v1/settings/ai", { method: "PUT", body: JSON.stringify(data) })}
      testAi={() => api("/v1/settings/ai/test", { method: "POST" })} />;
  }

  const viewSoftware = createSoftwareView({ api, download, errMsg, assetCols, expandedServers, ServerFilter, assignedOnly });
  const { openHostRequest, registerPreapproval, viewBusinessSoftware, viewSoftwareRequests } = createApprovalRoutes({
    api, getIdentity: () => ({ role, authKind, callerUserId }), isAdminSession, canSubmitSoftware,
    fmtTime, timeEl, showDialog, closeDialog, errMsg,
  });
  const { viewHosts, softwareAccess } = createHostRoutes({
    api, download, errMsg, isAdmin, isAdminSession, canSubmitSoftware, getRole, assignedOnly, ADMIN_ONLY,
    withReturn, inventorySort, TagFilter, tagList, normTags, STATUS_ORDER, STATUS, statusBadge, EXPOSURE,
    assetCols, badge, tagsView, stamp, agoEl, timeEl, ago, fmtFull, fmtTime, adminNote, assetPanel,
    hardwarePanel, containerPanel, eventColumns, openHostRequest, registerPreapproval, render,
  });
  const { viewAssets } = createAssetRoutes({
    api, download, errMsg, isAdmin, isAdminSession, getRole, ADMIN_ONLY, showDialog, render, drafts,
    assetLink, assetOwnerCell, assetOwnerDetails, assetOwnerValue, kindLabel, kindBadge, link, badge,
    ASSET_STATUS, MATCH_LABELS, flagBadges, inventorySort, adminNote, softwareAccess, timeEl,
    openHostRequest, registerPreapproval, exposureBadge, eventBadge, empty,
  });
  const { viewVulnerabilities, syncVulnerabilityFeeds, loadFeedStatus } = createVulnerabilityRoutes({
    api, download, errMsg, isAdminSession, assetOwnerCell, timeEl, assetLink, assignedOnly,
  });
  const VIEWS = { accounts: viewMyAccount, users: viewUsers, tokens: viewTokens, overview: viewOverview, kernels: viewKernels, software: viewSoftware, hosts: viewHosts, assets: viewAssets, containers: viewContainers, events: viewEvents, reports: viewReports, settings: viewSettings, network: viewNetwork, enroll: viewEnroll, "business-apps": viewBusinessSoftware, "sw-requests": viewSoftwareRequests, cves: viewVulnerabilities };

  workspace.update({ onLogout: async () => {
    if (drafts.current?.isDirty() && !confirm("저장하지 않은 자산 변경 내용이 있습니다. 로그아웃할까요?")) return;
    try {
      await api("/v1/auth/logout", { method: "POST" });
      logout();
    } catch (err) { if (err.status !== 401) alert(`로그아웃 실패: ${err.message}. 다시 시도하세요.`); }
  } });
  window.addEventListener("hashchange", render);
  render();
}
