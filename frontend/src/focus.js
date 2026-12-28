import { currentReturn } from "./navigation";
import { returnTo } from "./screen-state";

// 화면을 다시 그린 뒤 초점과 자리를 되찾는다. 다시 그려진 컨트롤은 고정 키나 접근 가능한 이름으로 찾는다.
// 접근 가능한 이름이 같은 컨트롤이 한 화면에 둘이면 첫 번째로 돌아간다(지금 화면에는 그런 필터 컨트롤이 없다).
const screen = () => document.getElementById("app");
const FOCUSABLE = "a[href], button, input, select, textarea";
const keyOf = (el) => `${el.localName}|${(el.dataset.focusKey || el.getAttribute("aria-label") || el.labels?.[0]?.textContent || el.textContent || "").trim()}`;

export function rememberFocus() {
  const el = document.activeElement;
  return el && screen().contains(el) && el.matches(FOCUSABLE) ? keyOf(el) : null;
}
const sameKey = (key) => [...screen().querySelectorAll(FOCUSABLE)].filter((candidate) => keyOf(candidate) === key);
// order 는 키가 같은 것 가운데 몇 번째인지다. 그사이 줄었으면 마지막 것으로 간다.
export function restoreFocus(key, order = 0) {
  const found = sameKey(key);
  const el = found[Math.min(order, found.length - 1)];
  if (el) el.focus(); // 화면 밖이면 브라우저가 필요한 만큼만 스크롤한다. 꺼진(disabled) 컨트롤은 초점을 받지 못한다
  return !!el && document.activeElement === el;
}
export function focusTitle() {
  const title = screen().querySelector("h1");
  if (title) { title.setAttribute("tabindex", "-1"); title.focus({ preventScroll: true }); }
}

// 목록에서 상세(path)를 열 때 보던 자리와 '더 보기'로 그때까지 그린 행의 수를 적어 둔다. 변경 이력처럼 같은 서버의 행이 여럿인 목록도 있다.
export function markPlace(link, path) {
  const focus = keyOf(link);
  Object.assign(returnTo, { address: currentReturn(), detail: path.slice(2).split("?")[0], focus, order: sameKey(focus).indexOf(link), scrollY: window.scrollY,
    rows: link.closest("tbody")?.rows.length || 0 });
}
// 그 목록을 다시 그릴 때 처음부터 그려 둘 행의 수. 보던 행이 없으면 그 자리로 돌아갈 수 없다.
export const rowsToResume = () => (returnTo.address === currentReturn() ? returnTo.rows : 0);
// 그 상세에서 목록으로 돌아왔으면 보던 자리로 옮기고 true 를 준다. 다른 곳으로 갔으면 잊는다.
export function resumePlace(path) {
  const { address, detail, focus, order, scrollY } = returnTo;
  if (!address || path === detail) return false;
  returnTo.address = "";
  if (address !== currentReturn()) return false;
  window.scrollTo(0, scrollY);
  return restoreFocus(focus, order);
}
