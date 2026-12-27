// 화면을 다시 그리거나 다른 화면에 다녀와도 남는 상태. 새로고침하거나 로그아웃하면 사라진다. 로그인이 만료되면 쓰던 내용만 남는다.
export const expandedServers = new Set(); // 호스트별 묶음에서 펼친 서버
export const inventorySort = { value: "" }; // 호스트·자산·커널 표의 정렬
export const formDrafts = new Map(); // 비밀번호·발급된 JWT 는 넣지 않는다.
export const unsavedAsset = { current: null }; // 편집 중인 자산 양식 { hash: 양식의 주소, isDirty(): 바뀐 값이 있는지, draft(): 이어서 편집하는 데 필요한 값 }
// 상세를 연 목록의 주소와 자리 { address, detail: 연 상세의 경로, focus: 누른 링크의 키, order: 그 키로 몇 번째인지, scrollY, rows: 그린 행의 수 }. focus.js 가 적고 되돌린다.
export const returnTo = { address: "" };
let draftOwner;

// 로그인이 끝나 양식이 사라지기 전에 부른다. 저장하지 않은 자산을 초안으로 남겼으면 true.
export function leaveScreens() {
  expandedServers.clear();
  inventorySort.value = "";
  returnTo.address = "";
  const form = unsavedAsset.current;
  unsavedAsset.current = null;
  if (!form?.isDirty()) return false;
  formDrafts.set(form.hash, form.draft());
  return true;
}
export function forgetDrafts() {
  unsavedAsset.current = null;
  formDrafts.clear();
}
// 초안은 쓴 사람에게만 보인다. 로그인한 사람을 알게 되면 부른다.
export function claimDrafts(owner) {
  if (owner !== draftOwner) formDrafts.clear();
  draftOwner = owner;
}
