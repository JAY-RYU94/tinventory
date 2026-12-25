import { saveFile } from "./save-file";
import { fmtTime } from "./time";

export const NET_DOWN = "서버에 연결할 수 없습니다(잠시 후 다시 시도).";

// code 는 서버가 문구 대신 구분하라고 붙인 이름이다. 대부분의 거절에는 없다.
export class ApiError extends Error {
  constructor(status, message, code = "") { super(message); this.status = status; this.code = code; }
}

async function refusal(res) {
  const { detail, code } = await res.json().catch(() => null) || {};
  const message = typeof detail === "string" ? detail
    : Array.isArray(detail) ? detail.map((d) => `${(d.loc || []).slice(1).join(".")}: ${d.msg}`).join("; ")
      : res.status >= 500 ? NET_DOWN // 우리 서버의 오류에는 늘 문구가 있다. 없으면 앞단의 프록시가 서버에 닿지 못해 대신 답한 것이다
        : `요청을 처리하지 못했습니다(HTTP ${res.status}).`;
  const wait = res.status === 429 && Number(res.headers.get("Retry-After"));
  // 문구의 '15분 뒤'는 화면에 떠 있는 동안 틀려지므로 시각을 함께 적는다.
  return new ApiError(res.status, wait ? `${message} (${fmtTime(Date.now() + wait * 1000).slice(-5)}부터)` : message, code);
}

// 요청 하나를 보내고 본문을 읽는다. 거절되거나 끊기면 화면에 보일 문구를 담은 ApiError 를 던진다.
export async function send(path, { token, as = "json", ...opts } = {}) {
  // 브라우저는 주소의 '..' 마디를 접는다. 이름에 든 '..' 을 그대로 보내면 다른 API 를 부른다.
  if (/\/\.\.?(?=[/?]|$)/.test(path)) throw new ApiError(400, "이름에 '.' 또는 '..' 마디가 있어 열 수 없습니다. 주소나 이름을 확인하세요.");
  const headers = { ...(token && { Authorization: `Bearer ${token}` }), ...(opts.body && { "Content-Type": "application/json" }) };
  let res;
  try {
    res = await fetch(path, { ...opts, headers });
    if (res.ok) return await res[as]();
  } catch { throw new ApiError(0, NET_DOWN); }
  throw await refusal(res);
}

export function createApiClient({ getToken, onRefused }) {
  async function api(path, opts) {
    const token = getToken();
    try { return await send(path, { ...opts, token }); }
    catch (error) {
      if (token === getToken()) onRefused(error); // 답을 기다리는 동안 로그아웃했거나 다시 로그인했으면 지금 로그인의 일이 아니다
      throw error.status === 401 ? new ApiError(401, "인증이 필요합니다.") : error;
    }
  }
  const download = async (path, filename) => saveFile(await api(path, { as: "blob" }), filename);
  return { api, download };
}
