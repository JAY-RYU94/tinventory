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

// 감사 기록. 서버가 남기는 동작·대상·항목이 모두 있는지 tests/server/test_audit.py 가 확인한다.
export const AUDIT_ACTION = {
  "user.create": ["사용자 추가"], "user.update": ["사용자 변경"], "user.password_change": ["비밀번호 변경"], "user.sessions_end": ["로그인 끝내기"],
  "user.mfa_enable": ["다중 인증 켜기"], "user.mfa_disable": ["다중 인증 끄기"], "user.mfa_reset": ["다중 인증 초기화"], "user.mfa_recovery_code": ["복구 코드로 로그인"],
  "request_scope.update": ["서버 할당 변경"],
  "token.create": ["API 토큰 발급"], "token.revoke": ["API 토큰 회수"], "enrollment.token_view": ["설정의 등록 토큰 보기"],
  "host.tags": ["호스트 태그 변경"], "host.delete": ["호스트 삭제"],
  "asset.create": ["자산 등록"], "asset.update": ["자산 변경"], "asset.delete": ["자산 삭제"], "cluster.rename": ["클러스터 이름 변경"],
  "settings.kernel_policy": ["커널 하한선 변경"], "settings.ai": ["AI 연결 변경"], "settings.ip_ranges": ["IP 대역 변경"], "secrets.rotate": ["암호화 키 교체"],
  "report.create": ["AI 리포트 생성"], "report.delete": ["AI 리포트 삭제"],
  "software.classify": ["소프트웨어 분류 변경"], "software.version_policy": ["버전 정책 변경"], "preapproval.create": ["중앙 허용 등록"], "preapproval.revoke": ["중앙 허용 해제"],
  "request.create": ["사용 승인 신청"], "request.assign": ["승인 담당 배정"], "request.request_changes": ["보완 요청"], "request.resubmit": ["보완 후 재제출"],
  "request.approve": ["사용 승인"], "request.reject": ["사용 반려"], "request.withdraw": ["요청 철회"], "request.revoke_approval": ["사용 승인 취소"],
  "vulnerability.sync": ["취약점 자료 동기화"], "vulnerability.match": ["취약점 판정 변경"], "vulnerability.match.revert": ["취약점 판정 되돌리기"],
};
export const AUDIT_TARGET = {
  user: ["사용자"], token: ["API 토큰"], host: ["호스트"], asset: ["자산"], cluster: ["클러스터"], setting: ["설정"], report: ["AI 리포트"],
  software: ["소프트웨어"], preapproval: ["중앙 허용"], software_request_batch: ["승인 신청"], software_request: ["신청한 소프트웨어"],
  vulnerability: ["취약점 판정"], vulnerability_feed: ["취약점 자료"],
};
// 한 기록의 항목은 여기 적은 차례로 보인다. 무엇이 바뀌었는지 먼저 알려 주는 것이 앞이다.
export const AUDIT_FIELD = {
  name: ["이름"], version: ["버전"], username: ["사용자 ID"], role: ["권한"], active: ["계정 활성"], password: ["비밀번호"], ended: ["끝낸 로그인"], recovery_codes_left: ["남은 복구 코드"],
  status: ["상태"], reason: ["처리 사유"], assignee: ["담당자"], due_at: ["처리 기한"], approval_from: ["승인 시작"], approval_until: ["승인 끝"], indefinite: ["무기한"], self_approved: ["본인 신청을 승인"],
  affected_versions: ["영향받는 버전"], unaffected_versions: ["영향받지 않는 버전"], conditions: ["조건"],
  category: ["분류"], minimum_versions: ["최소 버전"], blocked_versions: ["제한 버전"], product_name: ["제품명"], publisher: ["게시자"], evidence: ["근거"], match_source: ["판정한 쪽"], items: ["소프트웨어"], purpose: ["요청 사유"],
  asset_no: ["자산번호"], kind: ["구분"], serial: ["시리얼"], hostname: ["호스트명"], domain: ["도메인"], ip: ["IP"], os_name: ["OS"], parent_asset_id: ["상위 자산 ID"],
  host_id: ["호스트 ID"], host_ids: ["호스트 ID"], primary_owner: ["담당자(정)"], secondary_owner: ["담당자(부)"], note: ["비고"], first_seen: ["첫 수집"], last_seen: ["마지막 통신"],
  expires_at: ["만료"], enrolled_with: ["등록에 쓴 토큰"], source: ["출처"], arch: ["아키텍처"],
  rules: ["규칙"], configured: ["연결 저장"], base_url: ["엔드포인트"], model: ["모델"], trust_zone: ["신뢰 영역"], verify_ssl: ["TLS 검증"], ca_file: ["사설 CA 파일"],
  timeout: ["타임아웃(초)"], max_tokens: ["최대 출력 토큰"], api_key: ["API 키"], has_api_key: ["API 키 저장"], api_key_source: ["API 키를 읽는 곳"],
  auth_header: ["사용자 인증 헤더"], extra_headers: ["추가 HTTP 헤더"], header_values: ["값을 새로 넣은 헤더"],
  reencrypted: ["다시 암호화한 값"], unreadable: ["읽지 못한 값"], created_at: ["생성"],
};
const AUDIT_ACTOR = { session: ["로그인"], api: ["API 토큰"], static: ["환경변수 토큰"], system: ["서버 안에서 실행"] };

const VERSION_STATUS = {
  blocked: ["버전 위반 · 제한 버전", "err"], below_minimum: ["버전 위반 · 하한 미달", "err"], unsupported_series: ["버전 위반 · 미허용 계열", "err"],
  unknown: ["버전 확인 필요", "warn"], compliant: ["버전 준수", "ok"],
};
// 정책이 없거나(값이 없다) 비운(unrestricted) 제품이면 undefined 다.
export const versionStatus = (row) => VERSION_STATUS[row.version_status];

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
// 하나씩 '불일치'를 붙이면 둘만 되어도 칸의 한 줄을 넘어 행이 세 줄이 된다. 앞의 공백은 자산번호·상태와 띄우고, 좁으면 거기서 줄을 바꾸게 한다.
export const flagBadges = (flags) => flags?.length > 0 && <>{" "}<span className="badge warn flag-badges" title="자산 대장 값과 수집된 값이 다릅니다">
  {flags.map((flag) => FLAG_LABELS[flag] || flag).join(", ")} 불일치</span></>;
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
export const number = (value) => value.toLocaleString("ko-KR"); // 12,345
const ROLE = { read: ["조회"], request: ["담당자"], admin: ["관리자"], ingest: ["수집 전용"] };
export const roleLabel = (role) => entryOf(ROLE, role)[0];
export const tokenStatusBadge = (status) => badge(...entryOf(TOKEN_STATUS, status));
export const auditActionLabel = (action) => entryOf(AUDIT_ACTION, action)[0];
export const auditTargetLabel = (type) => entryOf(AUDIT_TARGET, type)[0];
export const auditFieldLabel = (field) => entryOf(AUDIT_FIELD, field)[0];
export const auditActorLabel = (kind) => entryOf(AUDIT_ACTOR, kind)[0];
export const judgedByLabel = (source) => entryOf(JUDGED_BY, source)[0];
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
