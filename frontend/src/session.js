import { ApiError, createApiClient, send } from "./api-client";
import { locate, menuFor } from "./menu";
import { reloadScreen } from "./navigation";

const TOKEN_KEY = "swinv.token";
// pending 은 로그인했지만 먼저 끝내야 하는 일의 이름이다. 끝낼 때까지 서버는 그 일의 요청만 받는다.
const PENDING = ["password_change_required", "mfa_setup_required"];
// leaving 은 로그아웃을 누르고 답을 기다리는 동안 참이다.
const signedOut = { token: "", role: "", authKind: "", userId: null, username: "", assigned: false, pending: null, leaving: false };

// role(admin·request·read)·authKind·userId·username 은 서버에 물어 채우기 전까지 비어 있다.
// assigned 는 할당된 서버만 볼 수 있는 로그인이다(담당자 본인, 담당자에게 발급한 조회 토큰).
export const session = { ...signedOut, token: sessionStorage.getItem(TOKEN_KEY) || "" };

// 권한 부족(403)과 '관리자 전용 컨트롤을 끈 이유'는 이 문구 하나로 통일한다. code 가 붙은 403 은 권한이 아닌 다른 이유라 서버의 문구를 보인다.
export const ADMIN_ONLY = "관리자 권한으로 로그인해야 합니다";
export const errMsg = (err, prefix) => (err.status === 403 && !err.code ? ADMIN_ONLY : prefix ? `${prefix}: ${err.message}` : err.message);

export const isAdmin = () => session.role === "admin";
export const adminOnlyReason = () => (isAdmin() ? undefined : ADMIN_ONLY); // 꺼진 컨트롤의 title 로 쓴다
// 누가 했는지 남겨야 하는 업무(승인·사전 허용·피드 동기화)는 공용 토큰이 아니라 개인 로그인으로만 한다.
export const isAdminSession = () => isAdmin() && session.authKind === "session";
// 발급한 API 토큰으로는 계정을 바꾸거나 새 권한을 만들지 못한다. 꺼진 컨트롤에 이 이유를 적는다.
export const loginOnlyReason = () => session.authKind === "api" ? "API 토큰으로는 할 수 없습니다. ID·비밀번호로 로그인하세요." : undefined;
export const canSubmitSoftware = () => isAdmin() || (session.role === "request" && session.authKind === "session");
// 담당자에게는 메뉴에 있는 화면만 연다. 서버가 할당된 서버로 거르는 화면이다. 화면을 여는 곳과 링크를 그리는 곳이 함께 묻는다.
export const canOpenScreen = (path) => !session.assigned || path.split("/")[0] === "accounts"
  || Boolean(locate(menuFor({ ...session, submits: canSubmitSoftware() }), path).section);

let showLogin = () => {};
export const onSessionEnd = (handler) => { showLogin = handler; };
export function endSession(message) {
  Object.assign(session, signedOut);
  sessionStorage.removeItem(TOKEN_KEY);
  showLogin(message);
}

// token 으로 보낸 요청의 거절을 세션에 반영하고, 화면에 보일 오류를 돌려준다.
function onRefused(error, token) {
  const { status, code } = error;
  // 로그아웃한 뒤에 나갔거나, 기다리는 동안 로그아웃·다시 로그인했으면 지금 로그인의 일이 아니다.
  // 로그아웃이 처리되는 동안에도 나가 있던 요청은 거절된다. 그때 로그인 화면은 로그아웃이 연다.
  if (token && token === session.token && !session.leaving) {
    if (status === 401) {
      endSession("토큰이 올바르지 않거나 만료되었습니다. 다시 로그인하세요."
        + (token === unsureChange ? " 비밀번호는 이미 바뀌었을 수 있습니다. 새 비밀번호부터 써 보세요." : ""));
    } else if (PENDING.includes(code) && session.pending !== code) {
      session.pending = code;
      reloadScreen();
    }
  }
  return status === 401 ? new ApiError(401, "인증이 필요합니다.") : error;
}

// 비밀번호를 바꾸면 쓰던 토큰이 끝나, 그때 나가 있던 다른 요청은 거절된다.
let renewal = {}; // { token: 바꾸기 전의 토큰, next: 새 토큰을 줄 약속. 바꾸지 못했으면 undefined 를 준다 }
let unsureChange = ""; // 비밀번호를 바꾸다 답을 잃은 토큰. 바뀌었으면 다음 요청이 거절되는데, 그때는 양식의 안내가 없다
// 거절된 요청이 쓴 token 이 새것으로 바뀌었는가. 바꾸는 중이면 끝나기를 기다린다.
const renewed = async (token) => token === renewal.token && !session.leaving && await renewal.next === session.token;

export const { api, download } = createApiClient({ getToken: () => session.token, renewed, onRefused });

const identityOf = (me) => ({ authKind: me.kind, userId: me.user_id, username: me.username, assigned: me.assigned_only, pending: me.pending });

// 지금 토큰의 주인과 먼저 끝낼 일을 읽는다. 쓸 수 없는 토큰이면 로그인 화면으로 보내고 false 를 돌려준다.
export async function loadIdentity() {
  const { token } = session;
  try {
    const [{ role }, me] = await Promise.all([api("/v1/whoami"), api("/v1/auth/me")]);
    if (session.token !== token) return false; // 기다리는 동안 로그아웃했거나 다른 계정으로 로그인했다
    // 한꺼번에 넣는다. 역할만 먼저 넣으면 그 사이에 옮긴 화면이 개인 로그인인 줄 모른다.
    Object.assign(session, { role, ...identityOf(me) });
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
  const { role } = await send("/v1/whoami", { token });
  return { token, role, ...identityOf(await send("/v1/auth/me", { token })) };
}

export async function signInWithToken(token) {
  try {
    startSession(await identify(token));
  } catch (err) {
    if (err.status === 401) throw new ApiError(401, "토큰이 올바르지 않습니다.");
    if (err.status === 403) throw new ApiError(403, "이 토큰으로는 조회할 수 없습니다(수집 전용).");
    throw err;
  }
}

// credentials: { username, password, code }. 다중 인증을 켠 사람이 code 없이 보내면 code 가 'mfa_required' 인 ApiError 를 던진다.
export async function signInWithAccount(credentials) {
  const login = await send("/v1/auth/login", { method: "POST", body: JSON.stringify(credentials) });
  startSession({ token: login.access_token, pending: login.pending });
}

// 비밀번호를 바꾸면 쓰던 로그인도 끝나고, 이어서 쓸 새 로그인이 온다.
export function changePassword(passwords) {
  const { token } = session;
  const next = replaceLogin(token, passwords);
  renewal = { token, next: next.catch(() => undefined) };
  return next;
}
async function replaceLogin(token, passwords) {
  // api() 로 보내면 거절됐을 때 자기 자신이 끝나기를 기다린다
  const login = await send("/v1/auth/password", { token, method: "POST", body: JSON.stringify(passwords) }).catch((error) => {
    // 바뀌었는데 답만 잃었으면 쓰던 로그인은 이미 끝났다. 알리지 않으면 실패한 줄 알고 전의 비밀번호로 로그인하다 잠긴다.
    if (error.unanswered) {
      unsureChange = token;
      error.message += " 비밀번호는 이미 바뀌었을 수 있습니다. 로그인 화면이 나오면 새 비밀번호를 쓰세요.";
    }
    throw onRefused(error, token);
  });
  if (session.leaving || session.token !== token) { // 기다리는 동안 로그아웃했다. 새 로그인을 이 탭에도 서버에도 남기지 않는다
    await send("/v1/auth/logout", { token: login.access_token, method: "POST" });
    throw new ApiError(401, "로그아웃했습니다. 비밀번호는 바뀌었으니 새 비밀번호로 로그인하세요.");
  }
  Object.assign(session, { token: login.access_token, pending: login.pending });
  sessionStorage.setItem(TOKEN_KEY, session.token);
  return session.token;
}

// 먼저 끝낼 일이 생기거나 없어졌을 수 있을 때 서버에 다시 묻고, 그에 맞는 화면을 그린다.
export async function resumeSession() {
  if (await loadIdentity()) reloadScreen();
}
