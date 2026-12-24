import { ApiError, createApiClient, NET_DOWN } from "./api-client";
import { reloadScreen } from "./navigation";

const TOKEN_KEY = "swinv.token";
const signedOut = { token: "", role: "", authKind: "", userId: null };

// role(admin·request·read)·authKind·userId 는 서버에 물어 채우기 전까지 비어 있다.
export const session = { ...signedOut, token: sessionStorage.getItem(TOKEN_KEY) || "" };

// 권한 부족(403)과 '관리자 전용 컨트롤을 끈 이유'는 이 문구 하나로 통일한다.
export const ADMIN_ONLY = "관리자 권한으로 로그인해야 합니다";
export const errMsg = (err, prefix) => (err.status === 403 ? ADMIN_ONLY : prefix ? `${prefix}: ${err.message}` : err.message);

export const isAdmin = () => session.role === "admin";
export const adminOnlyReason = () => (isAdmin() ? undefined : ADMIN_ONLY); // 꺼진 컨트롤의 title 로 쓴다
// 누가 했는지 남겨야 하는 업무(승인·사전 허용·피드 동기화)는 공용 토큰이 아니라 개인 로그인으로만 한다.
export const isAdminSession = () => isAdmin() && session.authKind === "session";
export const canSubmitSoftware = () => isAdmin() || (session.role === "request" && session.authKind === "session");

let showLogin = () => {};
export const onSessionEnd = (handler) => { showLogin = handler; };
export function endSession(message) {
  Object.assign(session, signedOut);
  sessionStorage.removeItem(TOKEN_KEY);
  showLogin(message);
}

export const { api, download } = createApiClient({ getToken: () => session.token, onUnauthorized: endSession });

// 지금 토큰의 역할과 로그인 종류를 읽는다. 쓸 수 없는 토큰이면 로그인 화면으로 보내고 false 를 돌려준다.
export async function loadIdentity() {
  const { token } = session;
  try {
    const [{ role }, me] = await Promise.all([api("/v1/whoami"), api("/v1/auth/me")]);
    if (session.token !== token) return false; // 기다리는 동안 로그아웃했거나 다른 계정으로 로그인했다
    // 한꺼번에 넣는다. 역할만 먼저 넣으면 그 사이에 옮긴 화면이 개인 로그인인 줄 모른다.
    Object.assign(session, { role, authKind: me.kind, userId: me.user_id });
  } catch (err) {
    if (err.status === 401) return false; // api 가 이미 세션을 끝냈다
    if (err.status === 403) { endSession("이 토큰으로는 조회할 수 없습니다(수집 전용)."); return false; }
    throw err;
  }
  return true;
}

function startSession(identity) {
  Object.assign(session, signedOut, identity);
  sessionStorage.setItem(TOKEN_KEY, session.token);
  if (location.hash) reloadScreen(); else location.hash = "#/overview";
}

// 로그인 확인은 api() 를 쓰지 않는다(401 일 때 로그인 화면을 한 번 더 그리지 않게).
async function identify(token) {
  // 헤더 값에는 ASCII 만 넣을 수 있다 — 한글 등이 섞이면 fetch 가 TypeError 를 던져 '서버 연결 실패'로 오해하게 된다. 서버에 보내기 전에 잘못된 토큰으로 판정한다.
  if (!/^[\x20-\x7e]+$/.test(token)) throw new ApiError(401, "invalid token");
  const read = async (path) => {
    const res = await fetch(path, { headers: { Authorization: `Bearer ${token}` } });
    if (!res.ok) throw new ApiError(res.status, res.statusText);
    return res.json();
  };
  const { role } = await read("/v1/whoami");
  const me = await read("/v1/auth/me");
  return { token, role, authKind: me.kind, userId: me.user_id };
}

export async function signInWithToken(token) {
  try {
    startSession(await identify(token));
  } catch (err) {
    Object.assign(session, signedOut);
    throw new Error(err.status === 401 ? "토큰이 올바르지 않습니다."
      : err.status === 403 ? "이 토큰으로는 조회할 수 없습니다(수집 전용)." : NET_DOWN);
  }
}

export async function signInWithAccount(username, password) {
  const res = await fetch("/v1/auth/login", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }) }).catch(() => { throw new Error(NET_DOWN); });
  const result = await res.json().catch(() => { throw new Error(NET_DOWN); });
  if (!res.ok) throw new Error(typeof result.detail === "string" ? result.detail : "로그인에 실패했습니다.");
  startSession({ token: result.access_token });
}
