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
// 주소에 실려 온 '다음에 갈 화면'. 이 앱의 화면 주소(#/…)가 아니면 버린다.
export const returnHash = (q, name = "return") => { const r = q.get(name); return r && /^#\//.test(r) ? r : null; };
const safeDecode = (s) => { try { return decodeURIComponent(s); } catch { return s; } };
export function parseHash() {
  const raw = location.hash || "#/overview";
  const i = raw.indexOf("?");
  const path = i < 0 ? raw.slice(1) : raw.slice(1, i);
  return { segments: path.split("/").filter(Boolean).map(safeDecode), query: new URLSearchParams(i < 0 ? "" : raw.slice(i + 1)) };
}
// 주소의 쪽 번호. 숫자가 아니거나 서버가 받는 범위를 벗어나면 첫 쪽을 연다.
export function pageNumber(query, name = "page") {
  const page = Number(query.get(name) || 1);
  return Number.isInteger(page) && page >= 1 && page <= 2147483647 ? page : 1;
}
// 빈 조건은 주소에서 뺀다. 빈 문자열이 '조건 없음'과 다른 이름(예: 아키텍처가 없는 제품)만 keepEmpty 로 남긴다.
export function hashOf(base, params, keepEmpty = []) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v || (v === "" && keepEmpty.includes(k))) q.set(k, v);
  const s = q.toString();
  return s ? `${base}?${s}` : base;
}
export const setQuery = (base, params, keepEmpty) => { location.hash = hashOf(base, params, keepEmpty); };
// 입력 중 주소만 갱신(hashchange 를 일으키지 않으므로 화면을 다시 그리지 않고 포커스·커서가 유지된다)
export const replaceQuery = (base, params = {}, keepEmpty) => history.replaceState(null, "", hashOf(base, params, keepEmpty));
// 고르는 필터의 값. 주소에 선택지에 없는 값이 적혀 있으면 첫 선택지로 연다.
export const optionFrom = (query, name, options) => options.some(([value]) => value === query.get(name)) ? query.get(name) : options[0][0];
// API 에 보내는 조건. 빈 조건은 뺀다.
export const queryOf = (params) => new URLSearchParams(Object.entries(params).filter(([, value]) => value));
export const withFormat = (params) => new URLSearchParams([...params, ["format", "csv"]]);
// 자산 화면으로 가는 링크는 '지금 보던 화면'을 return 으로 싣는다 — 저장·삭제 뒤 같은 자리로 돌아오기 위해서다.
export const withReturn = (path) => `${path}${path.includes("?") ? "&" : "?"}return=${enc(currentReturn())}`;
// 주소를 바꾸지 않고 지금 화면을 처음부터 다시 읽는다. app 이 주소 변경 이벤트에서 화면을 그린다.
export const reloadScreen = () => window.dispatchEvent(new HashChangeEvent("hashchange"));
