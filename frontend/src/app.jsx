import { viewMyAccount, viewUsers } from "./account-routes";
import { viewAudit } from "./audit-routes";
import { ApiError } from "./api-client";
import { viewSoftwareRequests } from "./approval-routes";
import { viewAssets } from "./asset-routes";
import { viewBusinessSoftware } from "./business-app-routes";
import { viewContainers } from "./container-routes";
import { viewEnroll } from "./enrollment-routes";
import { viewEvents } from "./event-routes";
import { viewHosts } from "./host-routes";
import { viewKernels } from "./kernel-routes";
import { parseHash } from "./navigation";
import { viewNetwork } from "./network-routes";
import { viewOverview } from "./overview-routes";
import { viewReports } from "./report-routes";
import { claimDrafts, expandedServers, forgetDrafts, inventorySort, leaveScreens, unsavedAsset } from "./screen-state";
import { api, canOpenScreen, endSession, loadIdentity, onSessionEnd, session } from "./session";
import { viewSettings } from "./settings-routes";
import { Login, unfinishedSignIn } from "./sign-in";
import { viewSoftware } from "./software-routes";
import { viewTokens } from "./token-routes";
import { viewVulnerabilities } from "./vulnerability-routes";
import { SCREEN_BROKEN, screenNames, updateWorkspace } from "./workspace";

// 주소의 첫 마디로 고르는 화면. 화면 함수는 (나머지 마디, 주소의 조건, 아직 이 화면인지 묻는 함수)를 받아 그릴 요소를 돌려준다.
// 그 요소의 documentTitle 또는 data-title 이 문서 제목 앞에 붙는다.
const VIEWS = {
  overview: viewOverview, hosts: viewHosts, assets: viewAssets, software: viewSoftware, kernels: viewKernels,
  containers: viewContainers, network: viewNetwork, "business-apps": viewBusinessSoftware, "sw-requests": viewSoftwareRequests,
  cves: viewVulnerabilities, events: viewEvents, reports: viewReports, enroll: viewEnroll, users: viewUsers, tokens: viewTokens,
  audit: viewAudit, settings: viewSettings, accounts: viewMyAccount,
};

let generation = 0; // 느린 응답이 나중 화면을 덮어쓰지 않게 한다
let currentName = "overview"; // 지금 메뉴 이름 — 문서 제목과 표 정렬 기억의 범위
let groupPath = "";
let loginViewId = 0;
let door = ""; // 지금 보이는, 주소와 상관없는 화면. 로그인은 "login", 먼저 끝낼 일은 그 이름(session.pending)이다
const doorNow = () => (session.token ? session.pending : "login");

const documentTitle = (name, sub) => (sub ? `${sub} · ${screenNames[name]} · swinventory` : `${screenNames[name]} · swinventory`);

// 초점: 화면(경로)을 옮기면 제목(h1)으로 보낸다. 같은 화면에서 주소의 query 만 바뀌어 다시 그릴 때(필터 select·체크박스 등)는
// 새로 그려진 컨트롤은 고정 키 또는 접근 가능한 이름으로 찾아 초점을 되돌린다.
// 접근 가능한 이름이 같은 컨트롤이 한 화면에 둘이면 첫 번째로 돌아간다(지금 화면에는 그런 필터 컨트롤이 없다).
let lastPath = "";
let pendingFocus = null; // 다시 그리기 직전에 초점이 있던 컨트롤의 키(afterRender 가 쓰고 비운다)
const screen = () => document.getElementById("app");
const FOCUSABLE = "a[href], button, input, select, textarea";
const controlKey = (el) => `${el.localName}|${(el.dataset.focusKey || el.getAttribute("aria-label") || el.labels?.[0]?.textContent || el.textContent || "").trim()}`;
const findControl = (key) => [...screen().querySelectorAll(FOCUSABLE)].find((el) => controlKey(el) === key);
const rememberFocus = () => { const el = document.activeElement; return el && screen().contains(el) && el.matches(FOCUSABLE) ? controlKey(el) : null; };
function restoreFocus(key) {
  const el = findControl(key);
  if (el) el.focus(); // 화면 밖이면 브라우저가 필요한 만큼만 스크롤한다. 꺼진(disabled) 컨트롤은 초점을 받지 못한다
  return !!el && document.activeElement === el;
}
function focusTitle() {
  const title = screen().querySelector("h1");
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
  if (unsavedAsset.current && location.hash !== unsavedAsset.current.hash) {
    if (unsavedAsset.current.isDirty() && !confirm("저장하지 않은 자산 변경 내용이 있습니다. 이 화면을 떠날까요?")) {
      // location.hash 로 되돌리면 두 번째 hashchange 가 폼을 다시 읽어 초안을 지운다.
      // 현재 항목만 replaceState 로 복구해 입력 중인 DOM 과 초점을 그대로 둔다.
      history.replaceState(history.state, "", unsavedAsset.current.hash);
      return;
    }
    unsavedAsset.current = null;
  }
  if (!session.token) return renderLogin();
  const { segments, query } = parseHash();
  // VIEWS["constructor"] 도 함수라, 값이 있는지만 보면 주소에 적힌 내장 이름을 화면으로 부르게 된다.
  const name = Object.hasOwn(VIEWS, segments[0]) ? segments[0] : "overview";
  if (name !== currentName) { inventorySort.value = ""; currentName = name; }
  const path = segments.join("/");
  if (path !== groupPath) { expandedServers.clear(); groupPath = path; }
  document.title = documentTitle(name);
  const mine = ++generation;
  pendingFocus = rememberFocus() || pendingFocus;
  const kept = session.pending && leaveScreens(); // 화면을 바꾸기 전에 남겨야 한다. 바꾸면 양식이 사라진다
  updateWorkspace({ signedIn: !session.pending, route: name, role: session.role, authKind: session.authKind, retry: render, view: { loading: true } });
  try {
    if (!session.role && !(await loadIdentity())) return;
    if (mine !== generation) return;
    claimDrafts(session.userId);
    if (session.pending) return renderUnfinished(kept);
    updateWorkspace({ role: session.role, authKind: session.authKind });
    if (!canOpenScreen(path)) {
      if (name === "overview") { location.replace("#/hosts"); return; }
      throw new ApiError(403, "요청자 계정으로 볼 수 없는 화면입니다. 메뉴에서 다른 화면을 여세요.");
    }
    const node = await VIEWS[name](segments.slice(1), query, () => mine === generation);
    if (mine === generation && node) {
      updateWorkspace({ view: { element: node } });
      document.title = documentTitle(name, node.props?.documentTitle || node.props?.["data-title"]);
      afterRender(segments);
    }
  } catch (err) {
    if (mine !== generation || err.status === 401) return;
    lastPath = ""; // 오류 화면은 어느 화면도 아니다 — 다시 그려지면(원래 보던 화면으로 돌아와도) 새 화면으로 보고 제목으로 초점을 보낸다
    if (!(err instanceof ApiError)) console.error(err);
    updateWorkspace({ view: { error: err instanceof ApiError ? `불러오지 못했습니다: ${err.message}` : SCREEN_BROKEN } });
  }
}

function renderSignedOut(title, element) {
  door = doorNow();
  lastPath = "";
  document.title = `${title} · swinventory`;
  updateWorkspace({ signedIn: false, role: "", authKind: "", view: { element } });
}
const renderLogin = (message) => renderSignedOut("로그인", <Login key={++loginViewId} message={message} />);
function renderUnfinished(keptAsset) {
  const { title, element } = unfinishedSignIn(session.pending, keptAsset, logout);
  renderSignedOut(title, element);
  focusTitle();
}

// 서버에 닿지 않아 로그아웃을 확인하지 못했을 때, 로그인 종류마다 남은 것과 끝내는 방법
const LOGOUT_UNCONFIRMED = {
  session: "이 탭에서는 로그아웃했지만 서버의 로그인도 끝났는지는 확인하지 못했습니다. 끝나지 않았으면 만료될 때까지 남습니다. "
    + "바로 끝내려면 서버에 다시 연결됐을 때 로그인해 내 계정의 '로그인한 곳'에서 끝내세요.",
  api: "이 탭에서는 로그아웃했지만 토큰이 회수됐는지는 확인하지 못했습니다. 더 쓰지 않을 토큰이면 관리자가 API 토큰 화면에서 확인하고 회수해야 합니다.",
};
const TOKEN_KEPT = "이 탭에서는 로그아웃했습니다. 접속에 쓴 토큰은 회수하지 않았습니다. 더 쓰지 않을 토큰이면 관리자에게 회수를 요청하세요.";
const LEAVE_WITH_TOKEN = "발급받은 API 토큰으로 접속했습니다. 로그아웃하면 이 토큰이 회수되어 다시 쓸 수 없고, 같은 토큰을 쓰는 다른 프로그램도 바로 끊깁니다. "
  + "토큰을 남기려면 취소한 뒤 이 탭을 닫으세요. 로그아웃할까요?";
async function logout() {
  if (unsavedAsset.current?.isDirty() && !confirm("저장하지 않은 자산 변경 내용이 있습니다. 로그아웃할까요?")) return;
  const { authKind } = session; // 새로 고친 직후처럼 아직 읽지 못했으면 비어 있다. 그때는 회수할지 묻지 못했으므로 토큰은 남긴다
  if (authKind === "api" && !confirm(LEAVE_WITH_TOKEN)) return;
  session.leaving = true;
  let notice;
  try {
    const { kept } = await api(`/v1/auth/logout${authKind === "api" ? "?revoke=true" : ""}`, { method: "POST", signal: AbortSignal.timeout(5000) });
    if (kept && !authKind) notice = TOKEN_KEPT;
  } catch (err) {
    // 401 은 이미 끝난 로그인이고, 공용 토큰(legacy)은 로그아웃해도 서버에서 끝나는 것이 없다.
    if (err.status !== 401 && authKind !== "legacy") notice = LOGOUT_UNCONFIRMED[authKind === "api" ? "api" : "session"];
  }
  forgetDrafts();
  endSession(notice);
}

export function startApp() {
  onSessionEnd((message) => {
    generation++;
    groupPath = "";
    const kept = leaveScreens();
    renderLogin(kept ? `${message} 입력하던 자산 정보는 이 탭에 남아 있습니다. 같은 계정으로 로그인하면 이어서 편집할 수 있습니다.` : message);
  });
  updateWorkspace({ onLogout: logout });
  window.addEventListener("hashchange", ({ isTrusted }) => {
    // 뒤로 가기로 주소만 바뀌었거나, 로그아웃한 뒤에 온 답이 화면을 다시 읽으려 한다. 다시 그리면 입력하던 것과 한 번만 보이는 복구 코드가 사라진다.
    if (door && door === doorNow() && (isTrusted || !session.token)) return;
    render();
  });
  window.addEventListener("beforeunload", (event) => { if (unsavedAsset.current?.isDirty()) event.preventDefault(); });
  render();
}
