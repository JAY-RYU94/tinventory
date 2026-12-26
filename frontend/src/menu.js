// 화면의 이름과 메뉴의 구성. 왼쪽 메뉴, 본문 위의 탭, 메뉴 검색, 현재 위치, 문서 제목, 담당자가 열 수 있는 화면이 모두 여기서 나온다.
const NAMES = {
  overview: "개요", events: "변경 이력", reports: "AI 리포트", hosts: "호스트", assets: "자산", kernels: "커널", enroll: "서버 등록",
  software: "소프트웨어", "business-apps": "업무용 앱", "business-apps/allowlist": "중앙 허용 목록",
  "business-apps/unapproved": "승인 없이 사용", "business-apps/expiring": "곧 끝나는 승인",
  containers: "컨테이너", network: "네트워크", cves: "취약점", "sw-requests": "SW 사용 승인",
  settings: "설정", "settings/feeds": "취약점 동기화", "settings/ai": "AI 연결",
  users: "사용자 관리", tokens: "API 토큰", audit: "감사 기록", accounts: "내 계정",
};
// 담당자에게는 할당된 서버의 것만 보인다.
const OWN_NAMES = { overview: "내 현황", hosts: "내 서버", "sw-requests": "SW 사용 신청" };
export const screenName = (path, assigned) => (assigned && OWN_NAMES[path]) || NAMES[path];

// id 는 누르면 여는 화면이다. tabs: 본문 위의 탭([화면, 탭에 적을 이름]), related: 탭은 없지만 이 메뉴에 딸린 화면,
// details: 목록은 열지 못하고 상세만 여는 화면.
const entry = (id, { label = NAMES[id], tabs = [], related = [], details = [] } = {}) =>
  ({ id, label, tabs: tabs.map(([path, title = NAMES[path]]) => [path, title]), related, details });
const own = (id, options) => entry(id, { label: screenName(id, true), ...options });

const ownMenu = (submits) => [
  [own("overview"), own("hosts", { related: ["events"], details: ["software"] })],
  [own("cves"), ...(submits ? [own("sw-requests", { related: ["business-apps/expiring"] })] : [])],
];
const fullMenu = (admin) => [
  [entry("overview", { tabs: [["overview", "현황"], ["events"], ["reports"]] })],
  [entry("hosts", { label: "호스트·자산", tabs: [["hosts"], ["assets", "자산대장"], ["kernels"]], related: ["enroll"] }),
    entry("software", { tabs: [["software", "설치 현황"], ["business-apps"], ["business-apps/allowlist"]],
      related: ["business-apps/unapproved", "business-apps/expiring"] }),
    entry("containers"), entry("network")],
  [entry("cves"), ...(admin ? [entry("sw-requests")] : [])],
  [entry("settings", { tabs: [["settings", "일반"], ["settings/feeds"], ...(admin ? [["settings/ai"], ["users"], ["tokens"], ["audit"]] : [])] })],
];
// 묶음(사이에 선을 긋는다)의 배열. 역할을 모르면 비어 있다. submits: SW 사용을 신청할 수 있는 로그인인지
export const menuFor = ({ role, assigned, submits }) => (!role ? [] : assigned ? ownMenu(submits) : fullMenu(role === "admin"));

// 주소의 경로가 어느 메뉴의 무슨 화면인가. 이름이 없는 하위 주소(hosts/…)는 앞마디의 화면에 딸린다. 메뉴에 없는 화면이면 section 이 비어 있다.
export function locate(menu, path, assigned) {
  const [route, ...detail] = path.split("/");
  const screen = Object.hasOwn(NAMES, `${route}/${detail[0]}`) ? `${route}/${detail[0]}` : route;
  const section = menu.flat().find(({ id, tabs, related, details }) =>
    id === screen || tabs.some(([tab]) => tab === screen) || related.includes(screen) || (detail.length > 0 && details.includes(route)));
  return { screen, section, name: section?.tabs.find(([tab]) => tab === screen)?.[1] || screenName(screen, assigned) };
}

// 메뉴 검색이 찾는 화면. group 은 이름 옆에 적는, 그 화면이 딸린 메뉴다.
export const searchable = (menu) => [
  ...menu.flat().flatMap(({ id, label, tabs, related }) => [
    { id, label, group: tabs[0] && tabs[0][1] !== NAMES[id] ? tabs[0][1] : "" },
    ...tabs.slice(1).map(([path, title]) => ({ id: path, label: title, group: label })),
    ...related.map((path) => ({ id: path, label: NAMES[path], group: label })),
  ]),
  { id: "accounts", label: NAMES.accounts, group: "" },
];
