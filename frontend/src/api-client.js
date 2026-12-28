import { saveFile } from "./save-file";
import { fmtClock } from "./time";

const NET_DOWN = "서버에 연결할 수 없습니다(잠시 후 다시 시도).";
// 서버가 까닭을 알고 처리하지 않은 5xx 의 code. 여기에 없는 5xx 는 저장한 뒤에 났거나 앞단의 프록시가 대신 답한 것일 수도 있다.
const NOT_PROCESSED = new Set(["busy", "mfa_unavailable", "ai_settings"]);

// code 는 서버가 문구 대신 구분하라고 붙인 이름이다. 대부분의 거절에는 없다.
export class ApiError extends Error {
  constructor(status, message, code = "") { super(message); this.status = status; this.code = code; }
  // 서버가 처리하고 답만 잃었을 수도 있는가. 이때 실패했다고 단정하면 틀린다.
  get unanswered() { return this.status === 0 || (this.status >= 500 && !NOT_PROCESSED.has(this.code)); }
}

// 형식 오류 하나. 서버가 문구를 정하지 않은 것은 영어로 오고, 정한 것에도 앞에 영어가 붙어 온다.
function fieldError({ loc, msg }) {
  const text = /[가-힣]/.test(msg) ? msg.replace("Value error, ", "") : "값의 형식이나 범위가 맞지 않습니다. 확인하고 다시 시도하세요.";
  return [loc.slice(1).join("."), text].filter(Boolean).join(": ");
}

async function refusal(res) {
  const { detail, code } = await res.json().catch(() => null) || {};
  const message = typeof detail === "string" ? detail
    : Array.isArray(detail) ? detail.map(fieldError).join("; ")
      : res.status >= 500 ? NET_DOWN // 우리 서버의 오류에는 늘 문구가 있다. 없으면 앞단의 프록시가 서버에 닿지 못해 대신 답한 것이다
        : `요청을 처리하지 못했습니다(HTTP ${res.status}).`;
  const wait = res.status === 429 && Number(res.headers.get("Retry-After"));
  // 문구의 '15분 뒤'는 화면에 떠 있는 동안 틀려지므로 시각을 함께 적는다.
  return new ApiError(res.status, wait ? `${message} (${fmtClock(Date.now() + wait * 1000)}부터)` : message, code);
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

export function createApiClient({ getToken, renewed, onRefused }) {
  async function api(path, opts) {
    const token = getToken();
    try { return await send(path, { ...opts, token }); }
    catch (error) {
      if (error.status === 401 && await renewed(token)) return api(path, opts); // 거절된 요청은 처리되지 않았으므로 다시 보내도 된다
      throw onRefused(error, token);
    }
  }
  const download = async (path, filename) => saveFile(await api(path, { as: "blob" }), filename);
  return { api, download };
}
