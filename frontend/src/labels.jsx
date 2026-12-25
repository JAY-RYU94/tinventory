export const EVENT_LABELS = {
  package_installed: ["설치", "ok"], package_removed: ["삭제", "err"],
  package_version_changed: ["버전 변경", "warn"], kernel_changed: ["커널 변경", "warn"],
  os_changed: ["OS 변경", "warn"], ip_added: ["IP 추가", "ok"], ip_removed: ["IP 제거", "err"],
  mac_changed: ["MAC 변경", "warn"], port_opened: ["포트 열림", "warn"], port_closed: ["포트 닫힘", ""],
  container_image_added: ["이미지 추가", "ok"], container_image_removed: ["이미지 제거", ""], container_image_changed: ["이미지 변경", "warn"],
  hostname_changed: ["호스트명 변경", "warn"], identity_conflict: ["식별자 중복 의심", "err"],
  collector_disabled: ["수집 꺼짐", ""], events_omitted: ["이력 생략", "warn"],
};
const EXPOSURE = { any: ["모든 인터페이스", "warn"], specific: ["특정 주소", "neutral"], loopback: ["로컬 전용", "ok"] };
export const STATUS = { ok: ["정상", "ok"], error: ["수집 오류", "warn"], stale: ["수집 끊김", "err"] };
export const STATUS_ORDER = { stale: 0, error: 1, ok: 2 }; // 정렬할 때 문제 있는 쪽이 먼저 오게
const COLLECTOR_STATE = { ok: ["성공", "ok"], failed: ["실패", "err"], disabled: ["꺼짐·해당 없음", ""] };
export const CONTAINER_STATE = { running: ["실행 중", "ok"], exited: ["종료", ""], created: ["생성됨", ""], paused: ["일시정지", "warn"], unknown: ["알 수 없음", ""] };
export const KIND = { physical: ["물리", "neutral"], virtual: ["VM", "neutral"], container: ["컨테이너", ""], unknown: ["알 수 없음", ""] };
export const ASSET_STATUS = { linked: ["연결됨", "ok"], uncollected: ["미수집", "err"], unregistered: ["자산 미등록", "warn"] };
// 자산 대장의 항목. 이름과 차례는 내보내는 CSV 의 열과 같다.
export const ASSET_FIELDS = {
  asset_no: "자산번호", kind: "구분", serial: "시리얼", hostname: "호스트명", domain: "도메인", ip: "IP", parent_asset_no: "상위 자산",
  host_id: "수집 호스트", note: "비고", primary_owner: "담당자(정)", secondary_owner: "담당자(부)",
};
const FLAG_LABELS = { kind_mismatch: "구분", serial_mismatch: "시리얼", hostname_mismatch: "호스트명", ip_mismatch: "IP" };
export const MATCH_LABELS = { explicit: "수동 지정", serial: "시리얼", hostname: "호스트명", ip: "IP" };
export const PRODUCT_CATEGORIES = {
  business_app: "업무용 앱", os_package: "OS 패키지",
  development_dependency: "개발 라이브러리·의존성", needs_review: "분류 확인 필요",
};
export const REQUEST_STATUS = {
  submitted: ["접수", "neutral"], reviewing: ["검토 중", "warn"],
  needs_changes: ["보완 요청", "warn"], approved: ["승인", "ok"],
  rejected: ["반려", "err"], withdrawn: ["철회", ""],
};
// 신청을 처리하는 단추와 그 이력이 함께 쓴다.
export const REQUEST_ACTION = {
  submit: ["신청"], assign: ["담당 배정"], request_changes: ["보완 요청"], approve: ["승인"], reject: ["반려"], withdraw: ["요청 철회"],
  resubmit: ["보완 후 재제출"], revoke_approval: ["승인 취소"], host_deleted: ["호스트 삭제로 종료"], split: ["호스트별로 나눔"],
};
export const APPROVAL_STATUS = {
  active: ["승인됨", "ok"], not_active: ["미승인", "warn"], not_required: ["대상 제외", ""], classification_required: ["분류 확인 필요", "warn"],
};
const APPROVAL_PERIOD = { active: ["유효", "ok"], scheduled: ["시작 전(갱신)", "neutral"], expired: ["만료", ""], revoked: ["취소됨", ""] };
// 급한 순서다. 한 서버나 제품에 여럿이 걸리면 앞의 것으로 본다.
export const IMPACT_STATUS = {
  confirmed: ["영향 확인", "err"], needs_review: ["확인 필요", "warn"], pending: ["재판정 대기", "warn"],
  no_observed_match: ["확정 일치 없음", "neutral"], not_affected: ["영향 없음 판정", "ok"], not_assessed: ["미평가", ""],
};
const SEVERITY = {
  CRITICAL: ["치명", "err"], HIGH: ["높음", "warn"], MEDIUM: ["보통", "neutral"], LOW: ["낮음", "neutral"], NONE: ["없음", ""],
  UNSCORED: ["심각도 없음", ""],
};
const JUDGED_BY = { osv: ["자동 판정 · OSV", ""], nvd_cpe: ["자동 판정 · NVD CPE", ""], manual: ["관리자 판정", "neutral"] };
// 서버가 이 글자 그대로 준다(accounts/tokens.py:TokenStatus).
export const TOKEN_STATUS = {
  "유효": ["유효", "ok"], "회수됨": ["회수됨", ""], "만료": ["만료", "warn"], "계정 변경으로 무효": ["계정 변경으로 무효", "warn"], "키 변경으로 무효": ["키 변경으로 무효", "err"],
};
export const TOKEN_ALERT = { expiring: ["7일 안에 만료"], expired: ["만료 뒤 회수하지 않음"], key_changed: ["키 변경으로 무효"] };

// 표에 없는 값은 모른다고 적는다.
const entryOf = (labels, value) => (Object.hasOwn(labels, value) ? labels[value] : [value ? `알 수 없음(${value})` : "알 수 없음", ""]);
export const labelOptions = (labels) => Object.entries(labels).map(([value, [label]]) => [value, label]);
export const badge = (text, kind) => <span className={`badge ${kind || ""}`}>{text}</span>;
export const kindLabel = (kind) => entryOf(KIND, kind)[0];
export const kindBadge = (r) => {
  const [t, k] = entryOf(KIND, r.kind);
  const source = r.kind_source === "asset" ? "자산 대장 값" : "에이전트 감지 값";
  return <span className={`badge ${k}`} title={`${r.virt ? r.virt + " · " : ""}${source}`}>{t}</span>;
};
// 배지마다 '불일치'를 붙이면 둘만 되어도 자산번호 칸의 한 줄을 넘어 호스트 표의 행이 세 줄이 된다. 앞의 공백은 자산번호·상태와 띄우고, 좁으면 거기서 줄을 바꾸게 한다.
export const flagBadges = (flags) => flags?.length > 0 && <>{" "}<span className="flag-badges" title="자산 대장 값과 수집된 값이 다릅니다">
  {flags.map((flag) => <span key={flag} className="badge warn">{FLAG_LABELS[flag] || flag}</span>)} 불일치</span></>;
export const statusBadge = (host) => badge(...entryOf(STATUS, host.status));
export const collectorState = (state) => badge(...entryOf(COLLECTOR_STATE, state));
export const eventLabel = (type) => entryOf(EVENT_LABELS, type)[0];
export const eventBadge = (type) => badge(...entryOf(EVENT_LABELS, type));
export const assetStatusLabel = (status) => entryOf(ASSET_STATUS, status)[0];
export const assetStatusBadge = (status) => badge(...entryOf(ASSET_STATUS, status));
export const exposureBadge = (exposure) => badge(...entryOf(EXPOSURE, exposure));
export const exposureCell = (port) => <>{exposureBadge(port.exposure)}{port.notable && <span className="badge err" title={port.notable_reason}>주의</span>}</>;
export const containerStateLabel = (state) => entryOf(CONTAINER_STATE, state)[0];
export const containerStateBadge = (state) => badge(...entryOf(CONTAINER_STATE, state));
const PROBLEM = { failed: ["실패"], interrupted: ["도중에 끊김"], overdue: ["밀림"], stale: ["오래됨"] };
export const problemLabel = (problem) => entryOf(PROBLEM, problem)[0]; // 서버의 작업과 취약점 자료의 문제
const ROLE = { read: ["조회"], request: ["요청자"], admin: ["관리자"], ingest: ["수집 전용"] };
export const roleLabel = (role) => entryOf(ROLE, role)[0];
export const tokenStatusBadge = (status) => badge(...entryOf(TOKEN_STATUS, status));
export const productLabel = (v) => PRODUCT_CATEGORIES[v] || v || "분류 확인 필요";
export const requestLabel = (value) => value ? entryOf(REQUEST_STATUS, value)[0] : "요청 없음";
export const requestActionLabel = (action) => entryOf(REQUEST_ACTION, action)[0];
export const approvalLabel = (value) => entryOf(APPROVAL_STATUS, value)[0];
export const approvalPeriodBadge = (state) => badge(...entryOf(APPROVAL_PERIOD, state));
export const impactOrder = (status) => Object.keys(IMPACT_STATUS).indexOf(status);
// link 를 주면 배지가 링크가 된다: { href, title, … }
export const impactBadge = (status, link) => {
  const [label, tone] = entryOf(IMPACT_STATUS, status);
  return link ? <a className={`badge ${tone}`} {...link}>{label}</a> : badge(label, tone);
};
export const judgedByBadge = (source) => badge(...entryOf(JUDGED_BY, source));
// 공지에는 점수 없이 등급만, NVD 의 오래된 자료에는 등급 없이 점수만 있기도 하다.
export const severityBadge = ({ cvss_score: score, cvss_severity: severity }) => {
  const [label, tone] = score && !severity ? ["CVSS", "neutral"] : entryOf(SEVERITY, severity || "UNSCORED");
  return badge([label, score].filter(Boolean).join(" "), tone);
};
export const impactLabel = (value) => value === "affected" ? "영향 확인·확인 필요·재판정 대기"
  : value ? entryOf(IMPACT_STATUS, value)[0] : "판정 정보 없음";
