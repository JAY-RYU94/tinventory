export const enc = encodeURIComponent;
export function currentReturn() {
  const raw = location.hash || "#/overview";
  const i = raw.indexOf("?");
  if (i < 0) return raw;
  const q = new URLSearchParams(raw.slice(i + 1));
  q.delete("return"); // 중첩하면 주소가 계속 길어진다
  const s = q.toString();
  return s ? `${raw.slice(0, i)}?${s}` : raw.slice(0, i);
}
export const returnHash = (q) => { const r = q.get("return"); return r && /^#\//.test(r) ? r : null; };
const safeDecode = (s) => { try { return decodeURIComponent(s); } catch { return s; } };
export function parseHash() {
  const raw = location.hash || "#/overview";
  const i = raw.indexOf("?");
  const path = i < 0 ? raw.slice(1) : raw.slice(1, i);
  return { segments: path.split("/").filter(Boolean).map(safeDecode), query: new URLSearchParams(i < 0 ? "" : raw.slice(i + 1)) };
}
export function hashOf(base, params) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v) q.set(k, v);
  const s = q.toString();
  return s ? `${base}?${s}` : base;
}
export function hashOfExact(base, params, keepEmpty = []) {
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
export const replaceQueryExact = (base, params, keepEmpty = []) => history.replaceState(null, "", hashOfExact(base, params, keepEmpty));
export const setQuery = (base, params) => { location.hash = hashOf(base, params); };
// 입력 중 주소만 갱신(hashchange 를 일으키지 않으므로 화면을 다시 그리지 않고 포커스·커서가 유지된다)
export const replaceQuery = (base, params) => history.replaceState(null, "", hashOf(base, params));
export const withFormat = (params) => new URLSearchParams([...params, ["format", "csv"]]);
// 자산 화면으로 가는 링크는 '지금 보던 화면'을 return 으로 싣는다 — 저장·삭제 뒤 같은 자리로 돌아오기 위해서다.
export const withReturn = (path) => `${path}${path.includes("?") ? "&" : "?"}return=${enc(currentReturn())}`;
// 주소를 바꾸지 않고 지금 화면을 처음부터 다시 읽는다. app 이 주소 변경 이벤트에서 화면을 그린다.
export const reloadScreen = () => window.dispatchEvent(new HashChangeEvent("hashchange"));
