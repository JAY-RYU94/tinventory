import { Distribution, Overview, KernelDistribution } from "./overview";
import { ApprovalRequestDialog } from "./approval-request-dialog";
import { ApprovalQueue, RequestHostPicker } from "./approval-queue";
import { createElement, createRef, useId, useState } from "react";
import { InventoryList } from "./inventory-list";
import { SoftwareInventory } from "./software-inventory";
import { GridFrame, GridSelect, GridToggle, SortableGrid } from "./ui-table";
import { AccountGrid, PersonalAccount } from "./account-settings";
import { IssueTokenDialog, RevokeTokenDialog, ScopeDialog, UserDialog } from "./account-dialogs";
import { HostSoftware, requestableSoftware } from "./host-software";
import { CollectionGrid } from "./collection-grid";
import { ReportMarkdown, ReportsList } from "./reports";
import { Settings } from "./settings";
import { Enrollment } from "./enrollment";
import { ClassificationDialog, ClassificationHistory, HostRequestChoices, PreapprovalDialog } from "./business-dialogs";
import { AssetEditor } from "./asset-editor";
import { AssetCsvImportDialog } from "./asset-csv-import";
import { IpRangesManager } from "./ip-ranges";
import { hostOptions } from "./host-groups";
import { FeedDetails, FeedSyncButton, VulnerabilityDetail, VulnerabilityExpansion, vulnerabilityColumns, vulnerabilityOptions } from "./vulnerabilities";
import { BatchDetail, RequestDetail, batchSecuritySummary, batchStatusSummary } from "./approval-detail";
import { Icon, screenNames as SCREEN } from "./workspace";

export function startApp(workspace) {
  const $app = workspace.main;
  const TOKEN_KEY = "swinv.token";
  let token = sessionStorage.getItem(TOKEN_KEY) || "";
  let role = ""; // /v1/whoami 결과: admin | request | read
  let authKind = ""; // 승인 워크플로는 요청·관리자 개인 세션에 한한다
  let callerUserId = null;
  let generation = 0; // 느린 응답이 나중 화면을 덮어쓰지 않게 한다
  const expandedServers = new Set();
  let groupPath = "";
  const inventorySort = { value: "" };
  const formDrafts = new Map(); // 비밀번호·발급된 JWT 는 넣지 않는다.
  let currentName = "overview"; // 지금 메뉴 이름 — 문서 제목과 표 정렬 기억의 범위
  let assetDraftGuard = null;

  // 권한 부족(403)과 '관리자 전용 컨트롤을 끈 이유'는 이 문구 하나로 통일한다.
  const ADMIN_ONLY = "관리자 권한으로 로그인해야 합니다";
  const NET_DOWN = "서버에 연결할 수 없습니다(잠시 후 다시 시도).";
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
  function currentReturn() {
    const raw = location.hash || "#/overview";
    const i = raw.indexOf("?");
    if (i < 0) return raw;
    const q = new URLSearchParams(raw.slice(i + 1));
    q.delete("return"); // 중첩하면 주소가 계속 길어진다
    const s = q.toString();
    return s ? `${raw.slice(0, i)}?${s}` : raw.slice(0, i);
  }
  const withReturn = (path) => `${path}${path.includes("?") ? "&" : "?"}return=${enc(currentReturn())}`;
  // 자산번호(P-1099 처럼 하이픈이 있는 토큰)는 하이픈에서 끊기면 읽을 수 없다 — 링크 자체만 줄바꿈 금지(.nobreak). 칸을 통째로 nowrap 으로 두면 옆의 불일치 배지까지 한 줄로 묶여 열이 넓어진다.
  const assetLink = (path, text, className = "") => <a href={withReturn(path)} data-ret={path} className={`nobreak ${className}`.trim()}>{text}</a>;
  const returnHash = (q) => { const r = q.get("return"); return r && /^#\//.test(r) ? r : null; };
  $app.addEventListener("click", (e) => {
    const a = e.target.closest && e.target.closest("a[data-ret]");
    if (a) a.setAttribute("href", withReturn(a.dataset.ret));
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
  const softwareRequestAccessHint = "SW 사용 승인을 신청하려면 요청자 또는 관리자 계정으로 접속하세요.";
  const ownsSoftwareRequest = (request) => canSubmitSoftware() && !!callerUserId && request.requester_id === callerUserId;
  const requestHostPredicate = (scope) => {
    const ids = new Set(scope.host_ids);
    return (id) => scope.all_hosts === true || ids.has(id);
  };
  // 조회 전용 토큰이면 관리자 전용 컨트롤을 끈다 — 폼을 채우고 눌러 본 뒤에야 403 을 만나지 않게 이유를 툴팁으로 남긴다.
  const adminNote = () => isAdmin() ? null : <p className="hint admin-note">조회 권한으로 접속했습니다. 변경·삭제·생성은 {ADMIN_ONLY}.</p>;
  const errMsg = (err, prefix) => (err.status === 403 ? ADMIN_ONLY : prefix ? `${prefix}: ${err.message}` : err.message);

  // ---------- API ----------
  class ApiError extends Error {
    constructor(status, message) { super(message); this.status = status; }
  }
  async function request(path, opts = {}) {
    const headers = { Authorization: `Bearer ${token}` };
    if (opts.body) headers["Content-Type"] = "application/json";
    let res;
    try { res = await fetch(path, { ...opts, headers }); } catch (_) { throw new ApiError(0, NET_DOWN); }
    if (res.status === 401) { logout("토큰이 올바르지 않거나 만료되었습니다. 다시 로그인하세요."); throw new ApiError(401, "인증이 필요합니다."); }
    if (!res.ok) {
      let msg = res.statusText;
      try {
        const j = await res.json();
        msg = typeof j.detail === "string" ? j.detail
          : Array.isArray(j.detail) ? j.detail.map((d) => `${(d.loc || []).slice(1).join(".")}: ${d.msg}`).join("; ") : JSON.stringify(j.detail);
      } catch (_) { /* 본문 없음 */ }
      throw new ApiError(res.status, msg);
    }
    return res;
  }
  const api = async (path, opts) => (await request(path, opts)).json();
  async function download(path, filename) {
    const blob = await (await request(path)).blob();
    const href = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = href;
    anchor.download = filename;
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(href), 1000);
  }
  const withFormat = (params) => new URLSearchParams([...params, ["format", "csv"]]);

  // ---------- 라우팅 ----------
  const safeDecode = (s) => { try { return decodeURIComponent(s); } catch (_) { return s; } };
  function parseHash() {
    const raw = location.hash || "#/overview";
    const i = raw.indexOf("?");
    const path = i < 0 ? raw.slice(1) : raw.slice(1, i);
    return { segments: path.split("/").filter(Boolean).map(safeDecode), query: new URLSearchParams(i < 0 ? "" : raw.slice(i + 1)) };
  }
  function hashOf(base, params) {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) if (v) q.set(k, v);
    const s = q.toString();
    return s ? `${base}?${s}` : base;
  }
  function hashOfExact(base, params, keepEmpty = []) {
    const preserve = new Set(keepEmpty);
    const q = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) {
      if (value === null || value === undefined || value === false) continue;
      if (value === "" && !preserve.has(key)) continue;
      q.set(key, String(value));
    }
    const search = q.toString();
    return search ? `${base}?${search}` : base;
  }
  const replaceQueryExact = (base, params, keepEmpty = []) => history.replaceState(null, "", hashOfExact(base, params, keepEmpty));
  const setQuery = (base, params) => { location.hash = hashOf(base, params); };
  // 입력 중 주소만 갱신(hashchange 를 일으키지 않으므로 화면을 다시 그리지 않고 포커스·커서가 유지된다)
  const replaceQuery = (base, params) => history.replaceState(null, "", hashOf(base, params));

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

  const VIEWS = { accounts: viewMyAccount, users: viewUsers, tokens: viewTokens, overview: viewOverview, kernels: viewKernels, software: viewSoftware, hosts: viewHosts, assets: viewAssets, containers: viewContainers, events: viewEvents, reports: viewReports, settings: viewSettings, network: viewNetwork, enroll: viewEnroll, "business-apps": viewBusinessSoftware, "sw-requests": viewSoftwareRequests, cves: viewVulnerabilities };

  const documentTitle = (name, sub) => (sub ? `${sub} · ${SCREEN[name]} · swinventory` : `${SCREEN[name]} · swinventory`);

  async function loadRole() {
    try {
      role = (await api("/v1/whoami")).role;
      const me = await api("/v1/auth/me");
      authKind = me.kind; callerUserId = me.user_id;
    } catch (err) {
      if (err.status === 401) return false; // request() 가 이미 로그인 화면으로 보냈다
      if (err.status === 403) { logout("이 토큰으로는 조회할 수 없습니다(수집 전용)."); return false; }
      throw err; // 네트워크·서버 오류는 아래 render 가 '다시 시도' 안내를 띄운다
    }
    return true;
  }

  // 초점: 화면(경로)을 옮기면 제목(h1)으로 보낸다. 같은 화면에서 주소의 query 만 바뀌어 다시 그릴 때(필터 select·체크박스 등)는
  // 사용자가 만지던 컨트롤에 초점을 돌려준다 — 컨트롤은 매번 새로 만들어지므로 '태그|이름(aria-label 또는 글자)'로 짝을 짓는다.
  // 접근 가능한 이름이 같은 컨트롤이 한 화면에 둘이면 첫 번째로 돌아간다(지금 화면에는 그런 필터 컨트롤이 없다).
  let lastPath = "";
  let pendingFocus = null; // 다시 그리기 직전에 초점이 있던 컨트롤의 키(afterRender 가 쓰고 비운다)
  const FOCUSABLE = "a[href], button, input, select, textarea";
  const controlKey = (el) => `${el.localName}|${(el.getAttribute("aria-label") || el.textContent || "").trim()}`;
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
    if (moved) window.scrollTo(0, 0);
    // 같은 화면이면 만지던 컨트롤로 돌려보내고, 그 컨트롤이 사라졌을 때(필터 칩 해제 등)만 제목으로 — 초점이 문서 처음으로 떨어지지 않게.
    // 초점이 화면 바깥(메뉴 링크 등)에 있었다면 건드리지 않는다.
    if (moved || (mark && !restoreFocus(mark))) focusTitle();
  }

  async function render() {
    if (assetDraftGuard && location.hash !== assetDraftGuard.hash) {
      if (assetDraftGuard.isDirty() && !confirm("저장하지 않은 자산 변경 내용이 있습니다. 이 화면을 떠날까요?")) {
        // location.hash 로 되돌리면 두 번째 hashchange 가 폼을 다시 읽어 초안을 지운다.
        // 현재 항목만 replaceState 로 복구해 입력 중인 DOM 과 초점을 그대로 둔다.
        history.replaceState(history.state, "", assetDraftGuard.hash);
        return;
      }
      assetDraftGuard = null;
    }
    if (!token) return renderLogin();
    const { segments, query } = parseHash();
    const name = VIEWS[segments[0]] ? segments[0] : "overview";
    if (name !== currentName) { inventorySort.value = ""; currentName = name; }
    const path = segments.join("/");
    if (path !== groupPath) { expandedServers.clear(); groupPath = path; }
    document.title = documentTitle(name);
    const mine = ++generation;
    // Preserve the focused control across a route refresh.
    pendingFocus = rememberFocus() || pendingFocus;
    workspace.update({ signedIn: true, route: name, role, authKind, retry: render, view: { loading: true } });
    try {
      if (!role && !(await loadRole())) return;
      if (mine !== generation) return;
      workspace.update({ role, authKind });
      const node = await VIEWS[name](segments.slice(1), query, () => mine === generation);
      if (mine === generation && node) {
        workspace.update({ view: { element: node } });
        document.title = documentTitle(name, node.props?.documentTitle || node.props?.["data-title"]);
        afterRender(segments);
      }
    } catch (err) {
      if (mine !== generation || err.status === 401) return;
      lastPath = ""; // 오류 화면은 어느 화면도 아니다 — 다시 그려지면(원래 보던 화면으로 돌아와도) 새 화면으로 보고 제목으로 초점을 보낸다
      workspace.update({ view: { error: err.message } });
    }
  }

  function logout(message) {
    assetDraftGuard = null;
    generation++; token = ""; role = ""; authKind = ""; callerUserId = null; sessionStorage.removeItem(TOKEN_KEY);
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
      role = identity.role; authKind = identity.kind; callerUserId = identity.user_id;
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
      { title: "호스트", sort: (e) => e.hostname, render: (e) => link(e.hostname, `#/hosts/${enc(e.host_id)}`) },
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
      { title: "호스트", sort: (r) => r.hostname, render: (r) => link(r.hostname, `#/hosts/${enc(r.host_id)}`) },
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

  // ---------- 소프트웨어 ----------
  async function viewSoftware(rest, q) {
    if (rest[0]) return softwareDetail(rest.join("/"), q);
    const hostId = q.get("host") || "";
    const initialQuery = q.get("q") || "";
    const params = new URLSearchParams();
    if (hostId) params.set("host", hostId);
    if (initialQuery.trim()) params.set("q", initialQuery.trim());
    params.set("limit", "10000");
    const [hosts, initialRows] = await Promise.all([api("/v1/hosts"), api(`/v1/software?${params}`)]);
    return createElement(SoftwareInventory, { key: `${hostId}|${initialQuery}`, hosts, initialRows, hostId, initialQuery, api,
      errorMessage: errMsg, replaceQuery, setQuery });
  }

  async function softwareDetail(name, q) {
    const initial = { version: q.get("version") || "", below: (q.get("below") || "").trim(), host: q.get("host") || "" };
    const explicitReturn = returnHash(q);
    const path = `/v1/software/${enc(name)}`;
    const base = `#/software/${enc(name)}`;
    const params = () => new URLSearchParams(Object.entries(initial).filter(([, value]) => value));
    const [detail, hosts] = await Promise.all([api(`${path}?${params()}`), api("/v1/hosts")]);
    const softwareList = explicitReturn || `#/software${initial.host ? `?host=${enc(initial.host)}` : ""}`;
    const versionList = hashOf(base, { host: initial.host, return: softwareList });
    const navigate = (criteria) => setQuery(base, { ...criteria, ...(explicitReturn ? { return: explicitReturn } : {}) });
    if (!initial.version && !initial.below) {
      const versionColumns = [
        { title: "버전", mono: true, sort: (row) => row.version,
          render: (row) => row.version
            ? <a className="record-link" href={hashOf(base, {
              version: row.version, host: initial.host, return: versionList,
            })}>{row.version}</a>
            : <span className="muted">버전 미기록</span> },
        { title: "호스트 수", align: "right", sort: (row) => row.host_count,
          render: (row) => row.host_count.toLocaleString("ko-KR") },
      ];
      return <div className="list-workspace">
        <a className="back-link" href={softwareList}>← 소프트웨어 목록</a>
        <GridFrame as="h1" title={detail.name} icon="software" count={detail.versions.length} countUnit="개">
          <p className="hint">버전별 설치 호스트 수입니다. 버전을 선택하면 해당 버전이 설치된 호스트를 확인할 수 있습니다.</p>
          <form className="grid-inline-form" onSubmit={(event) => {
            event.preventDefault();
            const below = new FormData(event.currentTarget).get("below").trim();
            if (below) setQuery(base, { below, host: initial.host, return: versionList });
          }}>
            <label htmlFor="below-version">이 버전 미만 호스트 보기</label>
            <input type="text" id="below-version" name="below" placeholder="예: 3.0.11" size={14} />
            <button type="submit">조회</button>
          </form>
          <SortableGrid columns={versionColumns} rows={detail.versions}
            options={{ fixed: true, tableClass: "software-version-grid", ariaLabel: `${detail.name} 설치 버전` }}
            emptyMessage="설치 버전 정보가 없습니다." />
        </GridFrame>
      </div>;
    }

    const back = explicitReturn || versionList;
    const columns = [
      { title: "호스트", sort: (r) => r.hostname, render: (r) => <a href={`#/hosts/${enc(r.host_id)}`}>{r.hostname}</a> },
      ...assetCols,
      { title: "버전", mono: true, sort: (r) => r.version, render: (r) => r.version || "-" },
      { title: "아키텍처", sort: (r) => r.arch, render: (r) => r.arch || "-" },
      { title: "출처", sort: (r) => r.source, render: (r) => r.source },
    ];
    const hostCount = new Set(detail.hosts.map((host) => host.host_id)).size;
    const hostViewTitle = initial.version ? `버전 ${initial.version} 설치 호스트` : `${initial.below} 미만 설치 호스트`;
    return <CollectionGrid documentTitle={name} title={detail.name} titleClass="mono" before={<a className="back-link" href={back}>← 이전 화면</a>}
      frame={{ title: <>{hostViewTitle} <span className="list-count">({hostCount})</span></>, icon: "software", count: null }}
      initial={initial} initialResult={{ rows: detail.hosts }} columns={columns} navigate={navigate}
      groups={{ expandedServers, label: "소프트웨어", previewTitle: "버전", preview: (items) => items[0].version || "—", showOwners: true }}
      download={() => download(`${path}?${withFormat(params())}`, `${name}-hosts.csv`)}
      summary={<p className="hint">선택한 버전이 설치된 호스트입니다. 호스트 행을 펼치면 설치 정보를 확인할 수 있습니다.</p>}
      filters={(criteria, go) => <ServerFilter hosts={hosts} value={criteria.host} onChange={(host) => go({ host })} />} />;
  }

  // ---------- 호스트 ----------
  async function viewHosts(rest, q) {
    if (rest[0]) return hostDetail(rest.join("/"), q);
    const st = { status: q.get("status") || "", tag: normTags(q.get("tag")), q: q.get("q") || "" };
    const params = (query = st.q) => {
      const p = new URLSearchParams();
      tagList(st.tag).forEach((t) => p.append("tag", t));
      if (st.status) p.set("status", st.status);
      if (query.trim()) p.set("q", query.trim());
      return p;
    };
    const first = await api(`/v1/hosts?${params()}`);
    const columns = [
      { title: "상태", sort: (x) => STATUS_ORDER[x.status] ?? 9, render: statusBadge },
      { title: "호스트", icon: "hosts", sort: (x) => x.hostname, render: (x) => link(x.hostname, `#/hosts/${enc(x.host_id)}`, "record-link") },
      ...assetCols,
      { title: "도메인", sort: (x) => x.domain, render: (x) => x.domain || "-" },
      { title: "IP", mono: true, sort: (x) => x.ips[0] || null, render: (x) => (x.ips.length ? [x.ips.slice(0, 2).join(", "), x.ips.length > 2 ? ` +${x.ips.length - 2}` : ""] : "-") },
      { title: "OS", cls: "os", sort: (x) => x.os_name, render: (x) => x.os_name || "-" },
      { title: "실행 중 커널", mono: true, sort: (x) => x.running, render: (x) => <>{x.running || "-"} {x.kernel_compliant === false && badge("하한선 미달", "err")}</> },
      { title: "재부팅", desc: true, sort: (x) => Number(!!x.reboot_required), render: (x) => (x.reboot_required ? badge("필요", "warn") : "") },
      { title: "마지막 수집", sort: (x) => stamp(x.last_seen), render: (x) => agoEl(x.last_seen) },
      { title: "태그", render: (x) => tagsView(x.tags) },
    ];
    return createElement(InventoryList, {
      icon: "hosts", title: "호스트", initialQuery: st.q, initialRows: first, columns,
      sortMemory: inventorySort,
      loadRows: (query) => api(`/v1/hosts?${params(query)}`),
      applySearch: (query) => replaceQuery("#/hosts", { ...st, q: query }),
      applyFilters: (patch, query) => setQuery("#/hosts", { ...st, q: query.trim(), ...patch }),
      download: (query) => download(`/v1/hosts?${withFormat(params(query))}`, "hosts.csv"),
      searchLabel: "호스트 검색", placeholder: "호스트·자산번호·OS·IP 검색",
      emptyMessage: "조건에 맞는 호스트가 없습니다.",
      filters: (apply) => <>
        <GridSelect label="상태" ariaLabel="상태 필터" value={st.status} onChange={(status) => apply({ status })}
          options={[["", "모든 상태"], ...Object.entries(STATUS).map(([key, [label]]) => [key, label])]} />
        <TagFilter initial={st.tag} apply={(tag) => apply({ tag })} />
      </>,
    });
  }

  function HostTags({ initial, editable, save }) {
    const [busy, setBusy] = useState(false);
    const [message, setMessage] = useState({});
    async function submit(event) {
      event.preventDefault();
      const text = new FormData(event.currentTarget).get("tags");
      const tags = {};
      for (const line of text.split("\n").map((value) => value.trim()).filter(Boolean)) {
        const separator = line.indexOf("=");
        if (separator < 1) { setMessage({ error: `형식 오류: ${line}` }); return; }
        tags[line.slice(0, separator).trim()] = line.slice(separator + 1).trim();
      }
      setBusy(true);
      try { await save(tags); setMessage({ success: "저장했습니다." }); }
      catch (err) { setMessage({ error: errMsg(err, "저장 실패") }); }
      finally { setBusy(false); }
    }
    return <section>
      <h2>태그 (소유팀·환경 등)</h2>
      <form className="panel" onSubmit={submit}>
        {adminNote()}
        <textarea name="tags" aria-label="태그 (key=value, 한 줄에 하나)"
          placeholder={"key=value (한 줄에 하나)\n예)\nteam=infra\nenv=prod"}
          defaultValue={Object.entries(initial).map(([key, value]) => `${key}=${value}`).join("\n")}
          readOnly={!editable} title={!editable ? ADMIN_ONLY : undefined} />
        <div className="toolbar">
          <button className="primary" type="submit" disabled={!editable || busy} title={!editable ? ADMIN_ONLY : undefined}>저장</button>
          {message.success && <span role="status">{message.success}</span>}
          {message.error && <span className="error" role="alert">{message.error}</span>}
        </div>
      </form>
    </section>;
  }

  async function softwareAccess(hostId, summary) {
    const requester = canSubmitSoftware();
    let allowed = false, scopeMessage = "";
    if (summary && requester) {
      try {
        allowed = requestHostPredicate(await api("/v1/software-request-scopes/me"))(hostId);
        if (!allowed) scopeMessage = "이 호스트는 요청 권한 범위에 없습니다. 관리자에게 호스트 범위를 요청하세요.";
      } catch (err) {
        scopeMessage = `요청 권한 범위를 확인하지 못했습니다: ${errMsg(err)}`;
      }
    }
    return { requester, allowed, scopeMessage };
  }

  async function hostDetail(hostId, q) {
    const saved = q.get("saved") === "1";
    const base = `#/hosts/${enc(hostId)}`;
    if (saved) history.replaceState(null, "", `${location.pathname}${location.search}${base}`);
    const data = await api(`/v1/hosts/${enc(hostId)}`);
    const host = data.host;
    let summary = null, softwareError = "";
    try { summary = (await api(`/v1/hosts/${enc(hostId)}/software-summary`)).items; }
    catch (err) { softwareError = errMsg(err); }
    const { requester, allowed, scopeMessage } = await softwareAccess(hostId, summary);
    const errors = Object.entries(host.last_errors || {});
    const assetNo = data.asset?.asset_no || "";
    const searchRef = createRef();
    const softwareSection = createRef();
    const activeSoftware = q.get("section") === "software";
    const kernel = data.kernel;
    const editable = isAdmin();
    const openSoftware = () => {
      const section = softwareSection.current;
      section.open = true;
      const filters = parseHash().query;
      replaceQuery(base, { section: "software", software_q: filters.get("software_q") || "", software_filter: filters.get("software_filter") || "" });
      section.scrollIntoView({ block: "start" });
      searchRef.current.focus({ preventScroll: true });
    };
    const remove = async (event) => {
      if (!confirm(`'${host.hostname}' 와(과) 모든 이력을 삭제합니다. 계속할까요?\n(같은 서버가 다시 수집되면 새 호스트로 등록됩니다)`)) return;
      const button = event.currentTarget;
      button.disabled = true;
      try {
        await api(`/v1/hosts/${enc(hostId)}`, { method: "DELETE" });
        if (button.isConnected) location.hash = "#/hosts";
      } catch (err) {
        alert(errMsg(err, "삭제 실패"));
        button.disabled = !isAdmin();
      }
    };
    const portColumns = [
      { title: "포트", mono: true, sort: (p) => p.port,
        render: (p) => <a href={`#/network/ports/${p.proto}/${p.port}?host=${enc(hostId)}`}>{p.proto}/{p.port}</a> },
      { title: "서비스", sort: (p) => p.service, render: (p) => p.service || "-" },
      { title: "바인딩", mono: true, sort: (p) => p.bind, render: (p) => p.bind },
      { title: "노출", sort: (p) => p.exposure, render: (p) => {
        const [label, kind] = EXPOSURE[p.exposure] || [p.exposure, ""];
        return <><span className={`badge ${kind}`}>{label}</span>
          {p.notable && <span className="badge err" title={p.notable_reason}>주의</span>}</>;
      } },
    ];
    const interfaces = [
      { title: "이름", mono: true, sort: (item) => item.name, render: (item) => item.name },
      { title: "MAC", mono: true, sort: (item) => item.mac, render: (item) => item.mac || "-" },
      { title: "상태", sort: (item) => item.state, render: (item) => <span className={`badge ${item.state === "up" ? "ok" : ""}`}>
        {item.state === "up" || item.state === "down" ? item.state : "알 수 없음"}</span> },
      { title: "주소", mono: true, render: (item) => item.addresses.length
        ? <>{item.addresses.map((address) => <div key={address}>{address}</div>)}</>
        : <span className="muted">전역 주소 없음</span> },
    ];
    const [label, status] = STATUS[host.status] || [host.status, ""];
    return <div data-title={host.hostname}>
      {saved && <p className="notice" role="status">자산 정보를 저장했습니다.</p>}
      <a href="#/hosts" className="back-link">← 호스트 목록</a>
      <div className="page-heading">
        <h1>{host.hostname} <span className={`badge ${status}`}>{label}</span></h1>
        <div className="row-actions">
          <button type="button" onClick={openSoftware}>{allowed ? "SW 사용 신청" : "SW 허용 현황"}</button>
          <button type="button" className="danger" disabled={!editable} title={!editable ? ADMIN_ONLY : undefined}
            onClick={remove}>호스트 삭제</button>
        </div>
      </div>
      {errors.length > 0 && <div className="notice"><strong>마지막 수집에서 실패한 수집기</strong>
        {errors.map(([name, message]) => <div className="mono" key={name}>{name}: {message}</div>)}
      </div>}
      <div className="grid2 detail-summary">
        <div className="panel"><h2>수집 정보</h2><dl className="kv">
          <dt>host_id</dt><dd className="mono">{host.host_id}</dd>
          <dt>OS</dt><dd>{host.os_name ? `${host.os_name} (${host.os_version})` : "-"}</dd>
          <dt>에이전트</dt><dd>{host.agent_version}</dd>
          <dt>마지막 수집</dt><dd>{host.last_seen ? <time dateTime={host.last_seen} title={fmtFull(host.last_seen)}>{fmtTime(host.last_seen)}</time> : "-"} ({ago(host.last_seen)})</dd>
          <dt>최초 등록</dt><dd>{host.first_seen ? <time dateTime={host.first_seen} title={fmtFull(host.first_seen)}>{fmtTime(host.first_seen)}</time> : "-"}</dd>
        </dl></div>
        <div className="panel"><h2>커널 상태</h2>{kernel ? <dl className="kv">
          <dt>실행 중 커널</dt><dd className="mono">{kernel.running}</dd>
          <dt>설치된 최신</dt><dd className="mono">{kernel.latest_installed}</dd>
          <dt>커널 하한선</dt><dd>{kernel.min_kernel ? <>
            <span className="mono">{kernel.min_kernel}</span> <span className={`badge ${kernel.compliant ? "ok" : "err"}`}>{kernel.compliant ? "준수" : "미달"}</span>
          </> : <span className="muted">미설정</span>}</dd>
          <dt>재부팅</dt><dd><span className={`badge ${kernel.reboot_required ? "warn" : "ok"}`}>{kernel.reboot_required ? "재부팅 필요" : "최신"}</span></dd>
          <dt>설치된 커널</dt><dd className="mono">{data.kernels.map((entry) => <div key={entry.version}>{entry.version}{entry.is_running ? " ← 실행 중" : ""}</div>)}</dd>
        </dl> : <span className="muted">커널 정보 없음</span>}</div>
      </div>
      <h2>장비·자산</h2>
      <div className="grid2">{assetPanel(data)}{hardwarePanel(data.hardware)}</div>
      <details className="inventory-section" data-kind="software" id="host-software" open={activeSoftware} ref={(node) => {
        softwareSection.current = node;
        if (node && activeSoftware) setTimeout(() => { if (node.isConnected) node.scrollIntoView({ block: "start" }); }, 0);
      }}>
        <summary><h2>설치된 소프트웨어 ({summary?.length ?? data.packages.length})</h2></summary>
        <HostSoftware summary={summary} summaryError={softwareError} fallback={data.packages} host={host.hostname} assetNo={assetNo}
          hostId={hostId} role={role} requester={requester} allowed={allowed} scopeMessage={scopeMessage} admin={isAdminSession()}
          initialQuery={q.get("software_q") || ""} initialFilter={q.get("software_filter") || ""} searchRef={searchRef}
          setLocation={(software_q, software_filter) => replaceQuery(base, { section: "software", software_q, software_filter })}
          detailHref={(row) => hashOf(`#/software/${enc(row.name)}`, { host: hostId, version: row.version, return: location.hash })}
          requestLabel={workflowRequestLabel} impactLabel={workflowImpactLabel}
          openRequest={(items, opener, onClear) => openHostRequest(hostId, host.hostname, assetNo, items, opener, onClear)}
          onPreapprove={isAdminSession() ? (row, opener) => registerPreapproval(opener, () => {
            const route = parseHash();
            if (route.segments[0] === "hosts") replaceQuery(base, { ...Object.fromEntries(route.query), section: "software" });
            render();
          }, row) : null} />
      </details>
      <details className="inventory-section" data-kind="containers">
        <summary><h2>컨테이너 ({data.containers.length})</h2></summary>{containerPanel(data)}
      </details>
      <details className="inventory-section" data-kind="network">
        <summary><h2>네트워크 인터페이스 ({data.interfaces.length})</h2></summary>
        <SortableGrid frame={{ title: "인터페이스", icon: "network" }} columns={interfaces} rows={data.interfaces}
          emptyMessage="네트워크 정보가 아직 수집되지 않았습니다(에이전트 0.2 이상 필요)." />
      </details>
      <details className="inventory-section" data-kind="ports">
        <summary><h2>열린 포트 ({data.ports.length})</h2></summary>
        <SortableGrid frame={{ title: "포트", icon: "network" }} columns={portColumns} rows={data.ports}
          emptyMessage="열린 포트가 없거나 아직 수집되지 않았습니다." />
        <p className="hint">노출은 바인딩 주소 기준입니다. 방화벽 규칙은 반영되지 않습니다.</p>
      </details>
      <HostTags initial={data.tags} editable={editable} save={(tags) => api(`/v1/hosts/${enc(hostId)}/tags`, { method: "PUT", body: JSON.stringify(tags) })} />
      <SortableGrid frame={{ title: "변경 이력", icon: "events",
        actions: <a className="button-link" href={`#/events?host=${enc(host.host_id)}`}>이 호스트의 전체 이력 →</a> }}
        columns={eventColumns(false)} rows={data.events} emptyMessage="변경 이력이 없습니다." />
    </div>;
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
    </dl>{!asset.asset_id && <div className="toolbar"><button className="primary asset-register-button" type="button" disabled={!isAdmin()}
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
        render: (row) => link(row.image, `#/containers/images/${enc(row.image.split("@")[0].replace(/:[^:/]*$/, ""))}`) },
      { title: "상태", sort: (row) => (CONTAINER_STATE[row.state] || [row.state])[0], render: (row) => stateBadge(row.state) },
      { title: "런타임", sort: (row) => row.runtime, render: (row) => row.runtime },
    ];
    return <>{k && <div className="panel"><dl className="kv">
      <dt>클러스터</dt><dd>{link(k.cluster_id ? k.cluster_id.slice(0, 8) : "(클러스터 미확인)", `#/containers/clusters/${enc(k.cluster_id || "unknown")}`)}</dd>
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

  // ---------- 자산 ----------
  async function viewAssets(rest, q, alive) {
    if (rest[0] === "new") return assetForm(null, q, alive);
    if (rest[0] && rest[1] === "edit") return assetForm(rest[0], q, alive);
    if (rest[0]) return assetDetail(rest[0], q, alive);
    const st = { kind: q.get("kind") || "", status: q.get("status") || "", q: q.get("q") || "" };
    const saved = q.get("saved") === "1";
    const imported = q.get("imported") === "1";
    if (saved || imported) history.replaceState(null, "", `${location.pathname}${location.search}${hashOf("#/assets", st)}`);
    const params = (query = st.q) => {
      const p = new URLSearchParams();
      if (st.kind) p.set("kind", st.kind);
      if (st.status) p.set("status", st.status);
      if (query.trim()) p.set("q", query.trim());
      return p;
    };
    const [first, sum] = await Promise.all([api(`/v1/assets?${params()}`), api("/v1/assets/summary")]);
    const viewLink = (label, count, status, hint) => <a href={hashOf("#/assets", { status })}
      title={hint} aria-current={st.status === status ? "page" : undefined}>{label}<span>{count}</span></a>;
    const rowAction = (row) => {
      if (row.asset) return <span className="row-actions asset-row-actions">
        {assetLink(`#/assets/${row.asset.id}`, <><Icon name="eye" />보기</>, "asset-row-action")}
        {isAdmin() && assetLink(`#/assets/${row.asset.id}/edit`, <><Icon name="edit" />편집</>, "asset-row-action")}
      </span>;
      return <span className="row-actions asset-row-actions">
        {isAdmin() ? assetLink(`#/assets/new?host=${enc(row.host_id)}`, <><Icon name="plus" />등록</>, "asset-row-action")
          : <span className="asset-row-action is-disabled" title={ADMIN_ONLY} aria-disabled="true"><Icon name="plus" />등록</span>}
      </span>;
    };
    const addBtn = <button className="primary asset-register-button" type="button" disabled={!isAdmin()} title={isAdmin() ? undefined : ADMIN_ONLY}
      onClick={() => { location.hash = `#/assets/new?return=${enc(currentReturn())}`; }}><Icon name="plus" />자산 추가</button>;
    const importBtn = <button type="button" disabled={!isAdmin()} title={isAdmin() ? undefined : ADMIN_ONLY}
      onClick={(event) => showDialog(<AssetCsvImportDialog opener={event.currentTarget} errorMessage={errMsg}
        submit={(payload) => api("/v1/assets/import", { method: "POST", body: JSON.stringify(payload) })}
        onClose={(value) => {
          showDialog(null);
          if (value === "imported") location.hash = hashOf("#/assets", { ...st, imported: "1" });
        }} />)}>CSV 가져오기</button>;
    const columns = [
      { title: "자산번호", icon: "assets", nowrap: true, sort: (r) => (r.asset ? r.asset.asset_no : null), render: (r) => (r.asset ? assetLink(`#/assets/${r.asset.id}`, r.asset.asset_no) : <span className="muted">-</span>) },
      { title: "담당자", icon: "accounts", cls: "asset-owners", sort: (r) => `${r.asset?.primary_owner || ""} ${r.asset?.secondary_owner || ""}`, render: (r) => assetOwnerCell(r.asset) },
      { title: "구분", sort: (r) => kindLabel(r.kind), render: kindBadge },
      { title: "호스트", icon: "hosts", sort: (r) => r.hostname, render: (r) => (r.host_id ? link(r.hostname, `#/hosts/${enc(r.host_id)}`, "record-link") : <span className="muted" title="에이전트가 아직 수집하지 않음">{r.hostname || "-"}</span>) },
      { title: "도메인", sort: (r) => r.domain, render: (r) => r.domain || "-" },
      { title: "IP", icon: "network", mono: true, nowrap: true, sort: (r) => r.ip, render: (r) => r.ip || "-" },
      { title: "시리얼", mono: true, sort: (r) => r.serial, render: (r) => r.serial || "-" },
      { title: "상위 호스트", sort: (row) => row.parent_asset_no, render: (row) => row.parent_asset_no
        ? <>{assetLink(`#/assets/${row.parent_asset_id}`, row.parent_asset_no)} {row.parent_hostname || ""}</>
        : row.vm_count ? badge(`VM ${row.vm_count}대`, "neutral") : "" },
      { title: "상태", sort: (row) => (ASSET_STATUS[row.status] || [row.status])[0], render: (row) => <>
        {badge(...(ASSET_STATUS[row.status] || [row.status]))}
        {row.match_by && <span className="muted" title="연결 근거"> {MATCH_LABELS[row.match_by]}</span>}{flagBadges(row.flags)}
      </> },
      { title: "", srTitle: "작업", nowrap: true, render: rowAction },
    ];
    return createElement(InventoryList, {
      icon: "assets", title: "자산", initialQuery: st.q, initialRows: first, columns,
      sortMemory: inventorySort,
      loadRows: (query) => api(`/v1/assets?${params(query)}`),
      applySearch: (query) => replaceQuery("#/assets", { ...st, q: query }),
      applyFilters: (patch, query) => setQuery("#/assets", { ...st, q: query.trim(), ...patch }),
      download: (query) => download(`/v1/assets?${withFormat(params(query))}`, "assets.csv"),
      searchLabel: "자산 검색", placeholder: "자산번호·호스트·IP·시리얼·도메인·담당자 검색",
      emptyMessage: "조건에 맞는 자산이 없습니다.",
      before: imported ? <p className="notice" role="status">CSV 자산 정보를 반영했습니다.</p>
        : saved ? <p className="notice" role="status">자산 정보를 저장했습니다.</p> : null,
      actions: <>{importBtn}{addBtn}</>,
      filters: (apply) => <>
        <GridSelect label="구분" ariaLabel="구분 필터" value={st.kind} onChange={(kind) => apply({ kind })}
          options={[["", "전체"], ["physical", "물리"], ["virtual", "VM"], ["container", "컨테이너"], ["unknown", "알 수 없음"]]} />
        <GridSelect label="상태" ariaLabel="상태 필터" value={st.status} onChange={(status) => apply({ status })}
          options={[["", "전체"], ["registered", "등록 자산"], ["linked", "연결됨"], ["uncollected", "미수집"], ["unregistered", "자산 미등록"], ["mismatch", "불일치"]]} />
      </>,
      renderContext: (query) => ({
        navigation: <nav className="asset-views" aria-label="자산 범위">
          {viewLink("전체", sum.assets + sum.unregistered, "", "전체 자산과 미등록 호스트")}
          {viewLink("등록 자산", sum.assets, "registered", "자산 대장")}
          {viewLink("연결됨", sum.linked, "linked", "수집 호스트와 연결")}
          {viewLink("미수집", sum.uncollected, "uncollected", "대장에만 있고 에이전트 수집이 없음")}
          {viewLink("자산 미등록", sum.unregistered, "unregistered", "수집됐지만 대장에 없음")}
          <a className="asset-kind-count" href="#/assets" title="대장 값, 미등록은 감지 값">물리 {sum.physical} / VM {sum.virtual}</a>
        </nav>,
        notice: (sum.kind_mismatch || sum.serial_mismatch || sum.ip_mismatch) ? <div className="notice">
          대장 값과 수집된 값이 다른 자산: 구분 {sum.kind_mismatch}건 · 시리얼 {sum.serial_mismatch}건 · IP {sum.ip_mismatch}건{" "}
          <a href={hashOf("#/assets", { ...st, q: query.trim(), status: "mismatch" })}>현재 조건의 불일치 보기</a>
        </div> : null,
      }),
      after: <>{adminNote()}<p className="hint">
        수집 호스트와의 연결은 시리얼 → 호스트명 → IP 순으로 자동 계산합니다(모호하면 연결하지 않음). 자동 연결이 안 되는 장비는 편집 화면에서 호스트를 직접 지정하세요.
      </p></>,
    });
  }

  async function assetDetail(id, q, alive) {
    const detail = await api(`/v1/assets/${enc(id)}`);
    let hostDetail = null, hostError = null;
    if (detail.host_id) {
      try { hostDetail = await api(`/v1/hosts/${enc(detail.host_id)}`); }
      catch (err) { hostError = err; }
    }
    const tabKey = q.get("tab") || "overview";
    const softwareState = {
      q: q.get("software_q") || "", category: q.get("software_category") || "",
      approval: q.get("software_approval") || "", impact: q.get("software_impact") || "",
    };
    const cveState = { q: q.get("asset_cve_q") || "", impact: q.get("asset_cve_impact") || "", page: Math.max(1, Number(q.get("page") || 1)) };
    let softwareSummary = null, softwareSummaryError = null;
    let access = {};
    if (tabKey === "software" && detail.host_id && !hostError) {
      try { softwareSummary = await api(`/v1/hosts/${enc(detail.host_id)}/software-summary`); }
      catch (err) { softwareSummaryError = err; }
      if (softwareSummary) access = await softwareAccess(detail.host_id, softwareSummary.items);
    }
    const back = returnHash(q) || "#/assets";
    const base = `#/assets/${enc(id)}`;
    const saved = q.get("saved") === "1";
    if (saved) history.replaceState(null, "", `${location.pathname}${location.search}${hashOfExact(base, {
      ...Object.fromEntries(q.entries()), return: back, tab: tabKey,
    })}`);
    const tabHref = (key) => hashOf(base, {
      return: back, tab: key, software_q: softwareState.q, software_category: softwareState.category,
      software_approval: softwareState.approval, software_impact: softwareState.impact,
      asset_cve_q: cveState.q, asset_cve_impact: cveState.impact, page: cveState.page === 1 ? "" : cveState.page,
    });
    const editLink = isAdmin() && <a className="button-link" href={hashOf(`${base}/edit`, { return: back, success: location.hash })}>자산 정보 편집</a>;
    const asset = detail.asset;
    const retry = () => setQuery(base, { return: back, tab: tabKey, retry: Date.now() });
    let content;
    if (tabKey === "overview") {
      const errors = Object.entries(hostDetail?.host.last_errors || {});
      content = <section className="panel">
        <dl className="kv">
          <dt>자산번호</dt><dd>{asset.asset_no}</dd><dt>종류</dt><dd>{kindLabel(asset.kind)}</dd>
          <dt>시리얼</dt><dd>{asset.serial || "-"}</dd>
          <dt>호스트명 / 도메인</dt><dd>{asset.hostname || "-"} · {asset.domain || "-"}</dd>
          <dt>대장 관리 IP</dt><dd className="mono">{asset.ip || "-"}</dd>
          {assetOwnerDetails(asset)}
          <dt>비고</dt><dd>{asset.note || "-"}</dd>
          <dt>상태 / 연결 근거</dt><dd>{badge(...(ASSET_STATUS[detail.status] || [detail.status]))}{detail.match_by ? ` · ${MATCH_LABELS[detail.match_by]}` : ""}</dd>
          <dt>수집 호스트</dt><dd>{detail.host_id ? link(detail.hostname, `#/hosts/${enc(detail.host_id)}`) : <span className="muted">호스트 미수집</span>}</dd>
          <dt>상위 물리 자산</dt><dd>{detail.parent_asset_no
            ? <>{assetLink(`#/assets/${detail.parent_asset_id}`, detail.parent_asset_no)} · {detail.parent_hostname || ""}</> : "없음"}</dd>
          <dt>VM 자산</dt><dd>{detail.vms.length ? detail.vms.map((vm) => <div key={vm.id}>
            {assetLink(`#/assets/${vm.id}`, `${vm.asset_no} · ${vm.hostname || "호스트 미수집"}`)}
          </div>) : "없음"}</dd>
          <dt>마지막 수집</dt><dd>{hostDetail ? timeEl(hostDetail.host.last_seen) : "-"}</dd>
        </dl>
        {hostError ? <><div className="error" role="alert">호스트 세부 정보를 불러오지 못했습니다. 대장 정보는 표시했으며 호스트 조회 오류: {hostError.message}</div>
          <button type="button" onClick={retry}>호스트 정보 다시 시도</button>
        </> : errors.length > 0 && <div className="notice"><strong>마지막 수집의 항목 오류</strong>
          {errors.map(([source, error]) => <div key={source}>{source}: {error}</div>)}</div>}
      </section>;
    } else if (!detail.host_id) {
      content = <div className="notice">수집 호스트가 연결되지 않아 설치 소프트웨어·취약점·네트워크·수집 이력을 조회할 수 없습니다. 자산 대장 정보는 계속 확인할 수 있습니다.</div>;
    } else if (hostError) {
      content = <div className="error" role="alert">연결된 호스트 {detail.hostname} 정보를 불러오지 못했습니다: {hostError.message}{" "}
        <button type="button" onClick={retry}>다시 시도</button></div>;
    } else if (tabKey === "software") {
      const rows = softwareSummary?.items || [];
      const hostId = detail.host_id;
      const searchRef = createRef();
      const softwareParams = (term, facets) => ({ return: back, tab: "software", software_q: term,
        software_category: facets.category, software_approval: facets.approval, software_impact: facets.impact,
        asset_cve_q: cveState.q, asset_cve_impact: cveState.impact });
      const sourceRows = (hostDetail.source_freshness || []).filter((row) => row.source.startsWith("software."));
      const freshness = [
        { title: "수집기", render: (row) => row.source },
        { title: "상태", render: (row) => <span className={`badge ${row.state === "ok" ? "ok" : "err"}`}>{row.state === "ok" ? "성공" : "실패"}</span> },
        { title: "마지막 성공", render: (row) => timeEl(row.last_success_at) },
        { title: "마지막 시도 / 오류", render: (row) => <>{timeEl(row.last_attempt_at)}
          {row.last_error && <span className="error-text"> · {row.last_error}</span>}</> },
      ];
      content = softwareSummaryError ? <div className="error" role="alert">설치 소프트웨어 요약을 불러오지 못했습니다: {errMsg(softwareSummaryError)}</div>
        : <>
          <HostSoftware summary={rows} hostId={hostId} role={role} {...access} admin={isAdminSession()}
            initialQuery={softwareState.q} initialFilter="" searchRef={searchRef}
            setLocation={(term, _filter, facets) => {
              Object.assign(softwareState, facets, { q: term });
              cveState.page = 1;
              replaceQuery(base, softwareParams(term, facets));
            }}
            assetView={{ initial: { ...softwareState }, href: (term, facets) => hashOf(base, softwareParams(term, facets)),
              impacts: [["", "모든 영향 판정"], ...Object.entries(IMPACT_STATUS).map(([key, [label]]) => [key, label])] }}
            detailHref={(row) => hashOf(`#/software/${enc(row.name)}`, { host: hostId, version: row.version, return: location.hash })}
            requestLabel={workflowRequestLabel} impactLabel={workflowImpactLabel}
            openRequest={(items, opener, onClear) => openHostRequest(hostId, hostDetail.host.hostname || detail.hostname, detail.asset.asset_no, items, opener, onClear)}
            onPreapprove={isAdminSession() ? (row, opener) => registerPreapproval(opener, render, row) : null} />
          <p className="table-note">업무용 앱과 분류 확인 필요 항목은 사용 승인을 신청할 수 있습니다. 분류 확인 필요 항목은 관리자가 업무용 앱으로 분류한 뒤 승인할 수 있습니다. 모든 설치 항목은 보안 조회에 포함됩니다.</p>
          <details className="asset-collection-details"><summary>소프트웨어 수집기 상태</summary>
            <SortableGrid frame={{ title: "수집기 상태", icon: "software" }} columns={freshness} rows={sourceRows}
              emptyMessage="소프트웨어 수집기별 성공 시각이 아직 없습니다. 다음 정상 수집 후 표시됩니다." />
          </details>
        </>;
    } else if (tabKey === "cves") {
      const searchRef = createRef();
      const stateHash = ({ q: term, impact, page }) => ({
        return: back, tab: "cves", software_q: softwareState.q, software_category: softwareState.category,
        software_approval: softwareState.approval, software_impact: softwareState.impact,
        asset_cve_q: term, asset_cve_impact: impact, page: page === 1 ? "" : page,
      });
      const load = async ({ q: term, impact, page }) => {
        const params = new URLSearchParams({ host: detail.host_id, page: String(page), page_size: "50" });
        if (term.trim()) params.set("q", term.trim());
        if (impact) params.set("impact", impact);
        const result = await api(`/v1/vulnerabilities?${params}`);
        return { rows: result.items, total: result.total };
      };
      const detailHref = (row, status) => hashOf(`#/cves/${enc(row.cve_id)}`, { return: location.hash, host: detail.host_id, impact: status || "" });
      try {
        content = <CollectionGrid frame={{ title: "호스트 취약점", icon: "cves", as: "h2", count: null }}
          initial={cveState} initialResult={await load(cveState)} load={load} pageSize={50} options={vulnerabilityOptions}
          columns={vulnerabilityColumns(detailHref, compactKstTime)}
          search={{ label: "자산 CVE 검색", placeholder: "CVE ID·설명·제품 검색", inputRef: searchRef }}
          replace={(criteria) => { Object.assign(cveState, criteria); replaceQuery(base, stateHash(criteria)); }}
          navigate={(criteria) => setQuery(base, stateHash(criteria))} emptyMessage="CVE가 없습니다."
          filters={(criteria, _go, apply, result, resetSearch) => <>
            <GridSelect label="영향 판정" ariaLabel="자산 CVE 영향 판정 필터" value={criteria.impact}
              options={[["", "모든 영향 판정"], ...Object.entries(IMPACT_STATUS).map(([key, [label]]) => [key, label])]}
              onChange={(impact) => apply({ impact, page: 1 })} />
            <button type="button" className="link table-filter-reset" onClick={() => { resetSearch({ impact: "" }); searchRef.current.focus(); }}>초기화</button>
            <span className="table-toolbar-result" role="status">전체 {result.total}건</span>
          </>}
          after={<p className="table-note">판정별 호스트 수는 설치 제품 매핑 기준입니다. 여러 제품이 설치된 호스트는 상태 간 중복될 수 있습니다.</p>} />;
      } catch (err) {
        content = <div className="error" role="alert">취약점 조회 실패: {err.message}</div>;
      }
    } else if (tabKey === "network") {
      const interfaces = [
        { title: "인터페이스", mono: true, sort: (row) => row.name, render: (row) => row.name },
        { title: "MAC", mono: true, sort: (row) => row.mac, render: (row) => row.mac || "-" },
        { title: "상태", sort: (row) => row.state, render: (row) => row.state },
        { title: "주소", mono: true, render: (row) => row.addresses.join(", ") || "전역 주소 없음" },
      ];
      const ports = [
        { title: "프로토콜 / 포트", sort: (row) => row.port, render: (row) => `${row.proto}/${row.port}` },
        { title: "바인딩", mono: true, sort: (row) => row.bind, render: (row) => row.bind },
        { title: "노출", sort: (row) => row.exposure, render: (row) => exposureBadge(row.exposure) },
      ];
      content = <div className="grid-stack">
        <SortableGrid frame={{ title: "네트워크 인터페이스", icon: "network",
          actions: <a className="button-link" href={`#/hosts/${enc(detail.host_id)}`}>호스트 상세에서 모든 네트워크 정보 보기 →</a> }}
          columns={interfaces} rows={hostDetail.interfaces} emptyMessage="수집된 네트워크 인터페이스가 없습니다." />
        <SortableGrid frame={{ title: "열린 포트", icon: "network" }} columns={ports} rows={hostDetail.ports}
          emptyMessage="수집된 열린 포트가 없습니다." />
      </div>;
    } else if (tabKey === "history") {
      try {
        const page = Math.max(1, Number(q.get("page") || 1));
        const result = await api(`/v1/events?host=${enc(detail.host_id)}&page=${page}&page_size=100`);
        const columns = [
          { title: "시각", sort: (row) => row.occurred_at, render: (row) => timeEl(row.occurred_at) },
          { title: "변경", render: (row) => eventBadge(row.event_type) }, { title: "대상", render: (row) => row.subject_key },
          { title: "이전 / 이후", render: (row) => `${row.old_value || "-"} → ${row.new_value || "-"}` },
        ];
        content = <CollectionGrid frame={{ title: "호스트 변경 이력", icon: "events", as: "h2", countUnit: "건" }}
          initial={{ page }} initialResult={{ rows: result.items, total: result.total }} pageSize={100} columns={columns}
          navigate={(criteria) => setQuery(base, { return: back, tab: tabKey, ...criteria })}
          emptyMessage="이 호스트의 변경 이력이 없습니다." />;
      } catch (err) { content = <div className="error" role="alert">이력 조회 실패: {err.message}</div>; }
    } else content = empty("알 수 없는 자산 상세 탭입니다.");
    const osName = hostDetail?.host?.os_name ? `${hostDetail.host.os_name}${hostDetail.host.os_version ? ` ${hostDetail.host.os_version}` : ""}` : "OS 미기록";
    const tabs = [["overview", "기본 정보"], ["software", "설치 소프트웨어"], ["cves", "취약점"],
      ["network", "네트워크"], ["history", "변경 이력"]];
    const title = `자산 ${asset.asset_no}`;
    return <div data-title={title}>
      {saved && <p className="notice" role="status">자산 정보를 저장했습니다.</p>}
      <div className="page-heading"><div><h1>{title}</h1><p className="muted">
        {asset.hostname || detail.hostname || "호스트 미연결"} · {kindLabel(asset.kind)}
      </p></div><div className="page-actions"><a href={back}>← 이전 화면</a>{editLink}</div></div>
      <div className="asset-context-strip" aria-label="자산 요약 정보">
        <span><b>호스트</b>{detail.hostname || asset.hostname || "호스트 미연결"}</span>
        <span><b>관리 IP</b>{asset.ip || "미기록"}</span>
        <span><b>OS</b>{osName}</span>
        <span><b>담당자</b>정 {assetOwnerValue(asset.primary_owner) || "미지정"} · 부 {assetOwnerValue(asset.secondary_owner) || "미지정"}</span>
        <span><b>연결</b>{ASSET_STATUS[detail.status]?.[0] || detail.status}</span>
        <span><b>마지막 수집</b>{hostDetail ? compactKstTime(hostDetail.host.last_seen) : <span className="muted">미수집</span>}</span>
      </div>
      <nav className="view-tabs" aria-label="자산 상세 보기">
        {tabs.map(([key, label]) => <a href={tabHref(key)} key={key} className={tabKey === key ? "active" : undefined}
          aria-current={tabKey === key ? "page" : undefined} onClick={(event) => {
            event.preventDefault();
            location.hash = tabHref(key);
          }}>{label}</a>)}
      </nav>
      {content}
    </div>;
  }

  async function assetForm(id, q, alive) {
    const explicitBack = returnHash(q);
    const back = explicitBack || "#/assets";
    const path = id ? `/v1/assets/${enc(id)}` : "/v1/assets";
    const getHost = (hostId) => api(`/v1/hosts/${enc(hostId)}`);
    const [physical, hosts, row, selectedHost] = await Promise.all([
      api("/v1/assets?kind=physical"), api("/v1/hosts"), id ? api(path) : null,
      !id && q.get("host") ? getHost(q.get("host")) : null,
    ]);
    const hardware = selectedHost?.hardware;
    const kindUnclear = !!selectedHost && !["physical", "virtual"].includes(hardware?.kind);
    const asset = row?.asset || (selectedHost ? {
      kind: kindUnclear ? "" : hardware.kind, serial: hardware?.serial || "",
      hostname: selectedHost.host.hostname, domain: hardware?.domain || "", host_id: selectedHost.host.host_id,
      ip: selectedHost.interfaces.flatMap((item) => item.addresses).map((address) => address.split("/")[0]).find((address) => !address.includes(":")) || "",
    } : {});
    let collected = null, collectionError = null;
    if (row?.host_id) {
      try { collected = await getHost(row.host_id); }
      catch (failure) { collectionError = failure; }
    }
    const detected = collected?.hardware;
    const title = id ? `자산 ${asset.asset_no}` : "자산 추가";
    return <AssetEditor asset={asset} title={title} back={back} backLabel={explicitBack ? "← 돌아가기" : "← 자산 목록"}
      kindUnclear={kindUnclear} hosts={hosts} physical={physical.filter((item) => item.asset && String(item.asset.id) !== String(id))}
      collected={collected} kindLabel={kindLabel} disabledReason={isAdmin() ? undefined : ADMIN_ONLY} errorMessage={errMsg}
      registerDraft={(isDirty) => {
        const guard = { hash: location.hash, isDirty };
        assetDraftGuard = guard;
        return () => { if (assetDraftGuard === guard) assetDraftGuard = null; };
      }}
      getLatest={id ? () => api(path) : null}
      save={async (data, revision) => {
        await api(path, { method: id ? "PUT" : "POST", body: JSON.stringify({ ...data, ...(id ? { expected_revision: revision } : {}) }) });
        if (!alive()) return;
        assetDraftGuard = null;
        const requested = q.get("success");
        const target = requested && /^#\//.test(requested) ? requested : back;
        const [targetPath, query] = target.split("?");
        const params = new URLSearchParams(query);
        params.set("saved", "1");
        location.hash = `${targetPath}?${params}`;
      }}
      remove={id ? async () => {
        await api(path, { method: "DELETE" });
        if (!alive()) return;
        assetDraftGuard = null;
        location.hash = back;
      } : null}
      summary={row && <div className="panel"><dl className="kv">
        <dt>상태</dt><dd>{badge(...(ASSET_STATUS[row.status] || [row.status]))}{flagBadges(row.flags)}</dd>
        <dt>수집 호스트</dt><dd>{row.host_id ? <>
          <a href={`#/hosts/${enc(row.host_id)}`}>{row.hostname}</a> · 연결 근거: {MATCH_LABELS[row.match_by]}
        </> : <span className="muted">아직 연결된 수집 호스트가 없습니다</span>}</dd>
        {detected && <><dt>수집된 장비</dt><dd>
          {kindLabel(detected.kind)}{detected.virt ? ` (${detected.virt})` : ""} · {detected.vendor} {detected.model} · 시리얼 {detected.serial || "읽지 못함"}
        </dd></>}
        {collectionError && <div className="error full" role="alert">연결된 호스트의 비교 정보를 불러오지 못했습니다: {collectionError.message}. 자산 대장 입력과 저장은 계속할 수 있습니다.</div>}
        {row.vms?.length > 0 && <><dt>올라간 VM</dt><dd>{row.vms.map((vm) => <div key={vm.id}>
          <a href={`#/assets/${vm.id}`}>{vm.asset_no}</a> {vm.hostname || ""}
        </div>)}</dd></>}
      </dl></div>} />;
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
      ["실행 중 컨테이너", summary.running_container_count, "서버 위 도커 포함", "#/containers/list?active=1"],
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
        render: (n) => <a href={`#/hosts/${enc(n.host_id)}`}>{n.hostname}</a> }, ...assetCols,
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
      { title: "호스트", sort: (r) => r.hostname, render: (r) => link(r.hostname, `#/hosts/${enc(r.host_id)}`) }, ...assetCols,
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
    const [initialResult, hosts, ipRanges] = await Promise.all([load(initial), api("/v1/hosts"), api("/v1/network/ip-ranges")]);
    const toggleRef = createRef();
    const columns = [
      { title: "IP", mono: true, sort: (r) => r.cidr, render: (r) => r.cidr },
      { title: "지역", sort: (r) => r.region, render: (r) => r.region
        ? <span title={`${r.region_cidr} 대역`}>{r.region}</span> : <span className="muted">미지정</span> },
      { title: "호스트", sort: (r) => r.hostname, render: (r) => <a href={`#/hosts/${enc(r.host_id)}`}>{r.hostname}</a> },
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
    const actions = ({ refresh, notify }) => isAdmin() && <IpRangesManager initialRules={ipRanges.rules} api={api} refresh={refresh} notify={notify} />;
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
      { title: "호스트", sort: (r) => r.hostname, render: (r) => link(r.hostname, `#/hosts/${enc(r.host_id)}`) },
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
    const getHosts = () => api("/v1/hosts");
    const hosts = await getHosts().catch(() => null);
    const known = hosts ? new Set(hosts.map((host) => host.host_id)) : null;
    const columns = [
      { title: "호스트", sort: (host) => host.hostname, render: (host) => <a href={`#/hosts/${enc(host.host_id)}`}>{host.hostname}</a> },
      { title: "OS", cls: "os", sort: (host) => host.os_name, render: (host) => host.os_name || "-" },
      { title: "IP", mono: true, render: (host) => host.ips.slice(0, 2).join(", ") || "-" },
      { title: "등록 시각", sort: (host) => stamp(host.first_seen), render: (host) => timeEl(host.first_seen) },
    ];
    return <Enrollment initialHosts={known} baseUrl={location.origin} getHosts={getHosts} columns={columns}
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
  const roleLabel = (r) => ({ read: "조회", request: "요청자", admin: "관리자", ingest: "수집 전용" })[r] || r;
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
          onClick={(event) => manageScope(user, event.currentTarget, refresh, notice)}>요청 호스트 범위</button>}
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
          if (alive()) notice(user ? `${user.username} 계정을 변경했습니다.` : `${result.username} 사용자를 생성했습니다.`);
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
            if (alive()) notice(`${user.username} 요청 가능 호스트 범위를 저장했습니다.`);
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

  // ---------- 업무용 앱 분류·사용 승인 ----------
  const PRODUCT_CATEGORIES = {
    business_app: "업무용 앱", os_package: "OS 패키지",
    development_dependency: "개발 라이브러리·의존성", needs_review: "분류 확인 필요",
  };
  const REQUEST_STATUS = {
    submitted: ["접수", "neutral"], reviewing: ["검토 중", "warn"],
    needs_changes: ["보완 요청", "warn"], approved: ["승인", "ok"],
    rejected: ["반려", "err"], withdrawn: ["철회", ""],
  };
  const IMPACT_STATUS = {
    confirmed: ["영향 확인", "err"], needs_review: ["확인 필요", "warn"],
    no_observed_match: ["확정 일치 없음", "neutral"], not_assessed: ["미평가", ""],
    not_affected: ["영향 없음 판정", "ok"],
  };
  const productLabel = (v) => PRODUCT_CATEGORIES[v] || v || "분류 확인 필요";
  const workflowRequestLabel = (value) => REQUEST_STATUS[value]?.[0] || (value ? String(value) : "요청 없음");
  const workflowImpactLabel = (value) => value === "affected" ? "영향 확인·확인 필요"
    : IMPACT_STATUS[value]?.[0] || (value ? String(value) : "판정 정보 없음");
  const compactKstTime = (iso) => {
    if (!iso) return <span className="muted">미지정</span>;
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return <time dateTime={iso} title={String(iso)}>{String(iso)}</time>;
    const parts = new Map(new Intl.DateTimeFormat("en-CA", {
      timeZone: "Asia/Seoul", year: "numeric", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", hourCycle: "h23",
    }).formatToParts(date).map((part) => [part.type, part.value]));
    const full = `${parts.get("year")}-${parts.get("month")}-${parts.get("day")} ${parts.get("hour")}:${parts.get("minute")} KST`;
    return <time dateTime={iso} title={full}>{parts.get("month")}-{parts.get("day")} {parts.get("hour")}:{parts.get("minute")}</time>;
  };
  function openHostRequest(hostId, hostname, assetNo, items, opener, onClear) {
    const queueLink = hashOf("#/sw-requests", { host: hostId, scope: "all" });
    const close = () => workspace.update({ dialog: null });
    workspace.update({ dialog: <ApprovalRequestDialog items={items} opener={opener} hostName={hostname || hostId} assetNo={assetNo}
      impactLabel={workflowImpactLabel} onClose={close} queueLink={queueLink}
      receiptLink={(item) => hashOf(`#/sw-requests/batches/${item.id}`, { return: queueLink })}
      submit={async (payload) => {
        if (!opener.isConnected || items.some((row) => !requestableSoftware(row))) {
          throw new Error("설치 상태가 바뀌었습니다. 호스트의 소프트웨어 목록을 새로고침한 뒤 다시 선택하세요.");
        }
        try {
          return await api("/v1/software-request-batches", { method: "POST", body: JSON.stringify({ host_id: hostId, ...payload }) });
        } catch (err) {
          const message = err.status === 409 ? `${err.message} 설치·승인·진행 요청 상태를 새로 확인하세요.`
            : err.status === 403 ? err.message : errMsg(err);
          throw new Error(message);
        }
      }}
      onAccepted={(result) => {
        if (result.batches) onClear();
        else {
          const [path, search] = currentReturn().split("?");
          const params = new URLSearchParams(search);
          if (path.startsWith("#/hosts/")) params.set("section", "software");
          const query = params.toString();
          const back = query ? `${path}?${query}` : path;
          close();
          location.hash = hashOf(`#/sw-requests/batches/${enc(result.id)}`, { return: back });
        }
      }} /> });
  }
  function registerPreapproval(opener, onSaved, item = {}) {
    showDialog(<PreapprovalDialog item={item} opener={opener} errorMessage={errMsg}
      onClose={(value) => { closeDialog(); if (value === "saved" && opener.isConnected) onSaved(); }}
      submit={(payload) => api("/v1/software-preapprovals", { method: "POST", body: JSON.stringify(payload) })} />);
  }

  async function viewPreapprovals(q) {
    const base = "#/business-apps/allowlist";
    const initial = { q: q.get("q") || "", page: Math.max(1, Number(q.get("page")) || 1) };
    const pageSize = 50;
    const load = async (criteria) => {
      const result = await api(`/v1/software-preapprovals?${new URLSearchParams(criteria)}`);
      const lastPage = Math.max(1, Math.ceil(result.total / pageSize));
      if (!result.items.length && criteria.page > lastPage) return load({ ...criteria, page: lastPage });
      return { rows: result.items, total: result.total, page: criteria.page };
    };
    const initialResult = await load(initial);
    if (initialResult.page !== initial.page) replaceQuery(base, { ...initial, page: initialResult.page });
    const columns = (refresh, _criteria, notify) => [
      { title: "패키지명", icon: "software", sort: (row) => row.name, render: (row) => <strong>{row.name}</strong> },
      { title: "버전", mono: true, sort: (row) => row.version, render: (row) => row.version },
      { title: "출처", sort: (row) => row.source, render: (row) => row.source },
      { title: "아키텍처", sort: (row) => row.arch, render: (row) => row.arch || "미기록" },
      { title: "등록자", icon: "accounts", sort: (row) => row.registered_by_name, render: (row) => row.registered_by_name },
      { title: "등록일", icon: "events", sort: (row) => row.registered_at, render: (row) => timeEl(row.registered_at) },
      ...(isAdminSession() ? [{ title: "작업", render: (row) => <span className="row-actions">
        <button type="button" onClick={async (event) => {
          if (!confirm(`${row.name} ${row.version}의 중앙 허용을 해제할까요? 별도 호스트 승인이 있는 설치 항목은 계속 허용됩니다.`)) return;
          const button = event.currentTarget;
          button.disabled = true;
          notify("");
          try {
            await api(`/v1/software-preapprovals/${row.id}`, { method: "DELETE" });
            notify("중앙 허용을 해제했습니다.");
            refresh();
          } catch (err) {
            notify(errMsg(err), "alert");
            button.disabled = false;
          }
        }}>허용 해제</button>
      </span> }] : []),
    ];
    const actions = ({ resetSearch, notify }) => isAdminSession() && <button type="button" className="primary" onClick={(event) =>
      registerPreapproval(event.currentTarget, () => {
        notify("중앙 허용 목록에 등록했습니다.");
        resetSearch();
      })}>사전 허용 등록</button>;
    return <CollectionGrid frame={{ title: "중앙 허용 목록", icon: "business-apps", actions, countUnit: "건" }}
      documentTitle="중앙 허용 목록" before={<a className="back-link" href="#/business-apps">← 업무용 앱</a>}
      initial={initial} initialResult={initialResult} pageSize={pageSize} columns={columns}
      load={load} replace={(criteria) => replaceQuery(base, criteria)} navigate={(criteria) => setQuery(base, criteria)}
      search={{ label: "중앙 허용 목록 검색", placeholder: "패키지명·버전·출처 검색", maxLength: 200 }}
      emptyMessage="조건에 맞는 중앙 사전 허용 항목이 없습니다."
      after={<>
        <p className="hint">등록한 버전이 설치되면 해당 호스트의 허용 목록에 자동으로 표시됩니다.</p>
        {role === "admin" && !isAdminSession() && <p className="hint">등록·해제는 관리자 개인 계정으로 로그인한 뒤 할 수 있습니다.</p>}
      </>} />;
  }

  async function viewBusinessSoftware(rest, q, alive) {
    if (rest[0] === "allowlist") return viewPreapprovals(q);
    const initial = { q: q.get("q") || "", category: q.get("category") || "", page: Math.max(1, Number(q.get("page") || 1)) };
    const base = "#/business-apps";
    const pageSize = 50;
    const load = async ({ page, q: term, category }) => {
      const params = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
      if (term.trim()) params.set("q", term.trim());
      if (category) params.set("category", category);
      const result = await api(`/v1/software-products?${params}`);
      return { rows: result.items, total: result.total };
    };
    const columns = (refresh, _criteria, notice) => [
      { title: "제품", icon: "software", sort: (p) => p.product_name || p.name, render: (p) => <>
        <a className="record-link" href={`#/software/${enc(p.name)}`}>{p.product_name || p.name}</a>
        {p.product_name && p.product_name !== p.name && <span className="muted"> · {p.name}</span>}
      </> },
      { title: "출처 / 아키텍처", render: (p) => `${p.source} · ${p.arch || "-"}` },
      { title: "분류", sort: (p) => productLabel(p.category), render: (p) => <span className={`badge ${p.category === "business_app" ? "ok" :
        p.category === "needs_review" ? "warn" : "neutral"}`}>{productLabel(p.category)}</span> },
      { title: "설치 / 호스트 / 버전", desc: true, sort: (p) => p.install_count,
        render: (p) => `${p.install_count}설치 · ${p.host_count}대 · ${p.version_count}개 버전` },
      { title: "게시자 / 근거", render: (p) => <span title={p.classification_evidence || "분류 이력이 없습니다."}>
        {p.publisher || "게시자 미기록"} · {p.classification_evidence || "분류 근거 없음"}
      </span> },
      { title: "작업", render: (p) => <span className="row-actions">
        {isAdminSession() && <>
          <button type="button" onClick={(event) => editClassification(p, event.currentTarget, refresh, notice)}>분류 편집</button>
          <button type="button" onClick={(event) => classificationHistory(p, event.currentTarget, notice)}>분류 이력</button>
        </>}
        {canSubmitSoftware() && ["business_app", "needs_review"].includes(p.category) && <button className="primary" type="button"
          onClick={(event) => requestProduct(p, event.currentTarget)}>사용 승인 요청</button>}
        {p.category === "needs_review" && <span className="muted">승인 전 분류 확인 필요</span>}
        {["os_package", "development_dependency"].includes(p.category) && <span className="muted">승인 요청 대상 아님</span>}
      </span> },
    ];
    const productHistory = (product) => api(`/v1/software-classification-history?${new URLSearchParams({
      source: product.source, name: product.name, arch: product.arch,
    })}`);
    async function editClassification(product, opener, refresh, notice) {
      try {
        const [latest] = await productHistory(product);
        if (!alive() || !opener.isConnected) return;
        showDialog(<ClassificationDialog product={product} categories={PRODUCT_CATEGORIES} opener={opener}
          lastChange={latest ? `${latest.changed_by_name} · ${fmtTime(latest.changed_at)}` : ""}
          onClose={closeDialog} errorMessage={errMsg} submit={async (payload) => {
            await api("/v1/software-products/classification", { method: "PUT", body: JSON.stringify(payload) });
            if (alive()) {
              refresh();
              notice(`${product.name} 분류를 저장했습니다.`);
            }
          }} />);
      } catch (failure) { if (alive()) notice(errMsg(failure), "alert"); }
    }
    async function classificationHistory(product, opener, notice) {
      try {
        const rows = await productHistory(product);
        if (!alive() || !opener.isConnected) return;
        showDialog(<ClassificationHistory product={product} rows={rows} productLabel={productLabel} time={timeEl}
          opener={opener} onClose={closeDialog} />);
      } catch (failure) { if (alive()) notice(errMsg(failure), "alert"); }
    }
    async function requestProduct(product, opener) {
      if (!canSubmitSoftware()) return;
      try {
        const [detail, hostRows, scope] = await Promise.all([
          api(`/v1/software/${enc(product.name)}`), api("/v1/hosts"), api("/v1/software-request-scopes/me"),
        ]);
        const permitted = requestHostPredicate(scope);
        const installs = detail.hosts.filter((item) => item.source === product.source && item.arch === product.arch
          && permitted(item.host_id) && String(item.version || "").trim());
        const hostsById = new Map(hostRows.map((host) => [host.host_id, host]));
        const grouped = new Map();
        installs.forEach((item) => {
          if (!grouped.has(item.host_id)) grouped.set(item.host_id, new Set());
          grouped.get(item.host_id).add(item.version);
        });
        const choices = [...grouped].map(([hostId, versions]) => {
          const host = hostsById.get(hostId) || { host_id: hostId, hostname: hostId, asset_no: "" };
          const href = hashOf(`#/hosts/${enc(hostId)}`, { section: "software", software_q: product.name });
          return { host, href, versions: [...versions].sort(collator.compare) };
        });
        if (!alive() || !opener.isConnected) return;
        if (!choices.length) {
          alert("요청 범위에 이 제품이 설치된 호스트가 없습니다. 관리자가 호스트 범위를 지정했는지 확인하세요.");
          return;
        }
        showDialog(<HostRequestChoices product={product} choices={choices} opener={opener} onClose={closeDialog} />);
      } catch (err) { if (alive()) alert(`요청 대상 호스트를 불러오지 못했습니다: ${errMsg(err)}`); }
    }
    const canSubmit = canSubmitSoftware();
    return <CollectionGrid frame={{ title: "업무용 앱", icon: "business-apps", countUnit: "건",
      actions: <>
        <a className="button-link" href="#/business-apps/allowlist">중앙 허용 목록</a>
        {canSubmit && <a className="button-link primary" href="#/sw-requests/new">호스트에서 신청</a>}
      </> }}
      before={!canSubmit && <p className="notice">{softwareRequestAccessHint}</p>}
      initial={initial} initialResult={await load(initial)} columns={columns} pageSize={pageSize}
      load={load} replace={(criteria) => replaceQuery(base, criteria)} navigate={(criteria) => setQuery(base, criteria)}
      search={{ label: "업무용 앱 검색", placeholder: "패키지 이름 검색" }}
      filters={(criteria, go) => <GridSelect label="분류" ariaLabel="업무용 앱 분류" value={criteria.category}
        options={[["", "모든 분류"], ...Object.entries(PRODUCT_CATEGORIES)]} onChange={(category) => go({ category, page: 1 })} />}
      emptyMessage="검색 결과가 없습니다."
      after={<p className="hint">OS 패키지와 개발 의존성은 인벤토리 조회와 CVE 분석에 포함됩니다.</p>} />;
  }

  async function viewSoftwareRequests(rest, q, alive) {
    if (rest[0] === "new") {
      if (canSubmitSoftware()) return viewRequestHosts();
      return <div className="list-workspace">
        <a className="back-link" href="#/business-apps">← 업무용 앱</a>
        <div className="page-heading"><h1>호스트에서 신청</h1></div>
        <p className="notice">{softwareRequestAccessHint}</p>
      </div>;
    }
    if (role !== "admin" && role !== "request") return <div><h1>SW 사용 승인</h1><div className="panel">이 계정에는 승인 요청 권한이 없습니다.</div></div>;
    if (role === "request" && authKind !== "session") return <div><h1>SW 사용 승인</h1><div className="panel">승인 요청을 제출하거나 상태를 확인하려면 개인 계정으로 로그인하세요.</div></div>;
    if (rest[0] === "batches") return rest[1] ? softwareRequestBatchDetail(rest[1], q, alive) : viewSoftwareRequestBatches(q, alive);
    if (rest[0]) return softwareRequestDetail(Number(rest[0]), q, alive);
    return viewSoftwareRequestBatches(q, alive);
  }

  async function viewRequestHosts() {
    const [hosts, scope] = await Promise.all([api("/v1/hosts"), api("/v1/software-request-scopes/me")]);
    const permitted = requestHostPredicate(scope);
    const scopedHosts = hosts.filter((host) => permitted(host.host_id));
    const emptyHostMessage = scope.all_hosts ? "등록된 호스트가 없습니다." : "신청 권한이 지정된 호스트가 없습니다. 관리자에게 호스트 범위를 요청하세요.";
    return createElement(RequestHostPicker, { hosts: scopedHosts, emptyMessage: emptyHostMessage,
      href: (host) => hashOf(`#/hosts/${enc(host.host_id)}`, { section: "software", software_filter: "requestable" }),
    });
  }

  function viewSoftwareRequestBatches(q) {
    const allowedScopes = role === "admin"
      ? ["pending", "all", ...(isAdminSession() ? ["assigned"] : []), "overdue"]
      : ["all", "pending"];
    const defaultScope = role === "admin" ? "pending" : "all";
    const chosenScope = q.get("scope") || defaultScope;
    const status = q.get("status") || "";
    const scope = allowedScopes.includes(chosenScope) ? chosenScope : defaultScope;
    const initialFilters = {
      q: q.get("q") || "", host: q.get("host") || "", status, security: q.get("security_impact") || "",
      scope: scope === "pending" && status ? "all" : scope, sort: q.get("sort") || "",
      direction: q.get("direction") || "asc", page: Math.max(1, Number(q.get("page") || 1)),
    };
    return createElement(ApprovalQueue, {
      initialFilters, allowedScopes, canSubmit: canSubmitSoftware(), accessHint: !canSubmitSoftware() && softwareRequestAccessHint,
      api, errorMessage: errMsg, hashOf, replaceQuery,
      requestStatuses: REQUEST_STATUS, impacts: IMPACT_STATUS,
      href: (row) => `#/sw-requests/batches/${enc(row.id)}?return=${enc(currentReturn())}`,
      statusSummary: (batch) => batchStatusSummary(batch, workflowRequestLabel), securitySummary: batchSecuritySummary, compactTime: compactKstTime,
    });
  }

  const activeAdmins = async () => (await api("/v1/users")).filter((user) => user.active && user.role === "admin");

  async function softwareRequestBatchDetail(batchId, q, alive) {
    if (!/^[1-9][0-9]*$/.test(String(batchId))) throw new ApiError(404, "승인 요청을 찾을 수 없습니다.");
    const path = `/v1/software-request-batches/${enc(batchId)}`;
    const batchHash = location.hash || `#/sw-requests/batches/${enc(batchId)}`;
    const back = returnHash(q) || "#/sw-requests";
    const admin = isAdminSession();
    const [batch, admins] = await Promise.all([api(path), admin ? activeAdmins().catch(() => []) : []]);
    return <BatchDetail initial={batch} admins={admins} back={back} callerUserId={callerUserId} canDecide={admin} canRequest={ownsSoftwareRequest(batch)}
      requestLabel={workflowRequestLabel} impactLabel={workflowImpactLabel} compactTime={compactKstTime}
      childHref={(item) => `#/sw-requests/${enc(item.id)}?return=${enc(batchHash)}`}
      cveHref={(item, cve, current) => hashOfExact(`#/cves/${enc(cve.cve_id)}`, {
        return: batchHash, host: current.host_id,
        product_source: item.source ?? "", product_name: item.name ?? "", product_arch: item.arch ?? "", product_version: item.version ?? "",
        impact: cve.impact_status || "",
      }, ["product_arch", "product_version"])}
      submit={async (action, items, payload) => {
        try {
          const updated = await api(`${path}/actions`, { method: "POST", body: JSON.stringify({
            action, items: items.map((item) => ({ request_id: item.id, expected_revision: item.revision })), ...payload,
          }) });
          return alive() ? updated : batch;
        } catch (failure) {
          throw new Error(failure.status === 409 ? `${failure.message} 최신 상태를 다시 불러와 확인하세요.`
            : failure.status === 403 ? failure.message : errMsg(failure));
        }
      }} />;
  }

  async function softwareRequestDetail(requestId, q, alive) {
    if (!Number.isSafeInteger(requestId) || requestId < 1) throw new ApiError(404, "요청을 찾을 수 없습니다.");
    const path = `/v1/software-requests/${requestId}`;
    const back = returnHash(q) || "#/sw-requests";
    const admin = isAdminSession();
    const [item, admins] = await Promise.all([api(path), admin ? activeAdmins() : []]);
    return <RequestDetail initial={item} back={back} admins={admins} callerUserId={callerUserId} canDecide={admin} canRequest={ownsSoftwareRequest(item)}
      requestLabel={workflowRequestLabel} time={timeEl}
      submit={async (action, current, payload) => {
        try {
          if (current.batch_id) {
            await api(`/v1/software-request-batches/${enc(current.batch_id)}/actions`, {
              method: "POST", body: JSON.stringify({ action, items: [{ request_id: current.id, expected_revision: current.revision }], ...payload }),
            });
            if (alive()) location.hash = back;
            return null;
          }
          return await api(`${path}/actions`, { method: "POST", body: JSON.stringify({ action, expected_revision: current.revision, ...payload }) });
        } catch (failure) {
          throw new Error(failure.status === 409 ? `${failure.message} 최신 요청을 다시 불러와 확인하세요.` : errMsg(failure));
        }
      }} />;
  }

  // ---------- CVE / KEV ----------
  const loadFeedStatus = () => api("/v1/vulnerability-feeds");
  const syncVulnerabilityFeeds = () => api("/v1/vulnerabilities/sync", { method: "POST" });

  async function viewVulnerabilities(rest, q, alive) {
    if (rest[0]) return vulnerabilityDetail(rest[0], q, alive);
    const exact = ["product_source", "product_name", "product_arch", "product_version"];
    const initial = {
      q: q.get("q") || "", kev: q.get("kev") === "true", impact: q.has("impact") ? q.get("impact") : "affected", host: q.get("host") || "",
      ...Object.fromEntries(exact.map((key) => [key, q.get(key)])), page: Math.max(1, Number(q.get("page") || 1)),
    };
    const base = "#/cves";
    const queryState = (criteria) => ({ ...criteria, kev: criteria.kev ? "true" : "", page: criteria.page === 1 ? "" : criteria.page });
    const load = async (criteria) => {
      const params = new URLSearchParams({ page: String(criteria.page), page_size: "50" });
      const state = queryState(criteria);
      for (const key of ["q", "kev", "impact", "host"]) if (state[key]) params.set(key, state[key]);
      for (const key of exact) if (criteria[key] !== null) params.set(key, criteria[key]);
      const result = await api(`/v1/vulnerabilities?${params}`);
      return { rows: result.items, total: result.total, feeds: result.feeds || [] };
    };
    const hostScope = async () => {
      if (!initial.host) return "";
      try {
        const detail = await api(`/v1/hosts/${enc(initial.host)}`);
        return [detail.host?.hostname || initial.host, detail.asset?.asset_no ? `자산 ${detail.asset.asset_no}` : ""].filter(Boolean).join(" · ");
      } catch (_) { return initial.host; }
    };
    const [initialResult, hostLabel] = await Promise.all([load(initial), hostScope()]);
    const actions = ({ refresh, notify }) => isAdminSession() &&
      <FeedSyncButton sync={syncVulnerabilityFeeds} refresh={refresh} notify={notify} errorMessage={errMsg} />;
    const detailHref = (row, status) => hashOfExact(`#/cves/${enc(row.cve_id)}`, {
      return: location.hash, impact: status || "", host: initial.host,
      ...Object.fromEntries(exact.map((key) => [key, initial[key]])),
    }, exact);
    const options = { ...vulnerabilityOptions, rowKey: (row) => row.cve_id,
      renderExpanded: (row) => <VulnerabilityExpansion cveId={row.cve_id}
        api={api} errorMessage={errMsg}
        impactLabel={workflowImpactLabel} owners={assetOwnerCell} time={timeEl}
        assetLink={(installation) => assetLink(`#/assets/${installation.asset_id}`, installation.asset_no)}
        detailHref={detailHref(row)} /> };
    return <CollectionGrid frame={{ title: "취약점 영향 조회", icon: "cves", actions, count: null }}
      initial={initial} initialResult={initialResult} load={load} pageSize={50} options={options}
      replace={(criteria) => replaceQueryExact(base, queryState(criteria), exact)}
      navigate={(criteria) => { location.hash = hashOfExact(base, queryState(criteria), exact); }}
      search={{ label: "CVE·제품 검색", placeholder: "CVE ID·설명·소프트웨어 이름" }} emptyMessage="검색 결과가 없습니다."
      columns={(_refresh, criteria) => vulnerabilityColumns((row, status) => hashOfExact(`#/cves/${enc(row.cve_id)}`, {
        return: location.hash, impact: status || "", host: criteria.host, ...Object.fromEntries(exact.map((key) => [key, criteria[key]])),
      }, exact), compactKstTime, true)}
      before={(criteria, apply) => <>
        <p className="hint">CVE 행을 펼친 뒤 소프트웨어와 버전을 차례로 펼치면 영향 호스트와 담당자를 볼 수 있습니다. 제품명 검색도 지원합니다.</p>
        {criteria.host && <span className="table-filter-context" title={`호스트 ID: ${criteria.host}`}>호스트: {hostLabel}
          <button type="button" className="link" aria-label="호스트 필터 해제" onClick={() => apply({ host: "", page: 1 })}>해제</button>
        </span>}
        {criteria.product_name !== null && <span className="table-filter-context">
          제품: {criteria.product_name} {criteria.product_version || ""} · {criteria.product_source || ""} · {criteria.product_arch || ""}
          <button type="button" className="link" aria-label="제품 영향 범위 해제" onClick={() =>
            apply({ ...Object.fromEntries(exact.map((key) => [key, null])), page: 1 })}>해제</button>
        </span>}
      </>}
      filters={(criteria, _go, apply, result) => <>
        <GridSelect label="영향 판정" ariaLabel="CVE 영향 판정" value={criteria.impact}
          options={[["affected", "영향 확인·확인 필요"], ["", "모든 영향 상태"], ...Object.entries(IMPACT_STATUS).map(([key, [label]]) => [key, label])]}
          onChange={(impact) => apply({ impact, page: 1 })} />
        <GridToggle label="CISA KEV만" ariaLabel="CISA KEV만 보기" checked={criteria.kev} onChange={(kev) => apply({ kev, page: 1 })} />
        <span className="table-toolbar-result" role="status">전체 {result.total}건</span>
      </>}
      after={(result) => <>
        <p className="table-note">판정별 수는 설치 제품 매핑 기준입니다. 여러 제품이 설치된 호스트는 서로 다른 상태에 중복 집계될 수 있습니다.</p>
        <FeedDetails feeds={result.feeds} time={timeEl} />
      </>} />;
  }

  async function vulnerabilityDetail(cveId, q) {
    const path = `/v1/vulnerabilities/${enc(cveId)}`;
    return <VulnerabilityDetail cveId={cveId} initial={await api(path)} back={returnHash(q) || "#/cves"} scope={q} admin={isAdminSession()}
      time={timeEl} impactLabel={workflowImpactLabel} owners={assetOwnerCell}
      assetLink={(row) => assetLink(`#/assets/${row.asset_id}`, row.asset_no)}
      searchProducts={async (query) => {
        return (await api(`/v1/vulnerability-products?${new URLSearchParams({ q: query || "", limit: "100" })}`)).items;
      }}
      saveMatch={async (payload) => {
        await api("/v1/vulnerabilities/matches", { method: "PUT", body: JSON.stringify({ cve_id: cveId, ...payload }) });
        return api(path);
      }}
      errorMessage={(failure) => failure.status === 409 ? `${failure.message} 최신 판정을 다시 불러오세요.` : errMsg(failure)} />;
  }

  // ---------- 설정 ----------
  async function viewSettings() {
    const [policy, ai, initialFeed] = await Promise.all([
      api("/v1/settings/kernel-policy"), isAdmin() ? api("/v1/settings/ai") : null,
      loadFeedStatus().then((feeds) => ({ feeds }), (failure) => ({ error: errMsg(failure) })),
    ]);
    return <Settings rules={policy.rules} ai={ai} disabledReason={isAdmin() ? undefined : ADMIN_ONLY} errorMessage={errMsg}
      feedSettings={{ initial: initialFeed, load: loadFeedStatus, sync: isAdminSession() ? syncVulnerabilityFeeds : null, time: timeEl }}
      savePolicy={async (rules) => {
        const saved = await api("/v1/settings/kernel-policy", { method: "PUT", body: JSON.stringify({ rules }) });
        const overview = await api("/v1/overview");
        return { rules: saved.rules, noncompliant: overview.noncompliant_count };
      }}
      saveAi={(data) => api("/v1/settings/ai", { method: "PUT", body: JSON.stringify(data) })}
      testAi={() => api("/v1/settings/ai/test", { method: "POST" })} />;
  }

  workspace.update({ onLogout: async () => {
    if (assetDraftGuard?.isDirty() && !confirm("저장하지 않은 자산 변경 내용이 있습니다. 로그아웃할까요?")) return;
    try {
      await api("/v1/auth/logout", { method: "POST" });
      logout();
    } catch (err) { if (err.status !== 401) alert(`로그아웃 실패: ${err.message}. 다시 시도하세요.`); }
  } });
  window.addEventListener("hashchange", render);
  render();
}
