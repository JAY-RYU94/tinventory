export const NET_DOWN = "서버에 연결할 수 없습니다(잠시 후 다시 시도).";

export class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

export function createApiClient({ getToken, onUnauthorized }) {
  async function request(path, opts = {}) {
    const headers = { ...opts.headers, Authorization: `Bearer ${getToken()}` };
    if (opts.body) headers["Content-Type"] = "application/json";
    let res;
    try { res = await fetch(path, { ...opts, headers }); } catch (_) { throw new ApiError(0, NET_DOWN); }
    if (res.status === 401) { onUnauthorized("토큰이 올바르지 않거나 만료되었습니다. 다시 로그인하세요."); throw new ApiError(401, "인증이 필요합니다."); }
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
  return { api, download };
}
