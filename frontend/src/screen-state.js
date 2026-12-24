// 화면을 다시 그리거나 다른 화면에 다녀와도 남는 상태. 새로고침하거나 로그아웃하면 사라진다.
export const expandedServers = new Set(); // 호스트별 묶음에서 펼친 서버
export const inventorySort = { value: "" }; // 호스트·자산·커널 표의 정렬
export const formDrafts = new Map(); // 비밀번호·발급된 JWT 는 넣지 않는다.
export const unsavedAsset = { current: null }; // 편집 중인 자산 양식 { hash: 양식의 주소, isDirty: 바뀐 값이 있는지 }

export function forgetScreenState() {
  unsavedAsset.current = null;
  formDrafts.clear();
  expandedServers.clear();
  inventorySort.value = "";
}
