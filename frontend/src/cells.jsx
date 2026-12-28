import { markPlace } from "./focus";
import { badge, eventBadge, eventLabel, flagBadges, kindBadge, kindLabel, MATCH_LABELS, number } from "./labels";
import { enc, hashOf, withReturn } from "./navigation";
import { canOpenScreen } from "./session";
import { stamp, timeEl } from "./time";

const opens = (hash) => canOpenScreen(hash.slice(2).split("?")[0]);
// 열 수 없는 화면으로 가는 링크는 글자만 적는다. 눌러도 거절만 보인다.
export const link = (text, hash, cls) => (opens(hash) ? <a href={hash} className={cls}>{text}</a> : text);
// 상세로 가는 링크는 '지금 보던 화면'을 return 으로 싣고 누른 자리를 적어 둔다. 상세에서 돌아오면 같은 조건의 같은 자리에서 이어 본다.
// 그린 뒤에 검색어 입력으로 주소가 바뀌었을 수 있으므로 돌아올 주소는 누르는 순간의 화면으로 다시 적는다.
const detailLink = (path, text, cls) => (opens(path) ? <a href={withReturn(path)} className={cls} data-focus-key={path}
  onClick={({ currentTarget }) => { markPlace(currentTarget, path); currentTarget.href = withReturn(path); }}>{text}</a> : <span className={cls}>{text}</span>);
// section 은 상세에서 먼저 열 탭이다. 보던 목록과 같은 내용의 탭을 연다. software_q 는 소프트웨어 탭의 검색어다.
export const hostLink = (row, { section, software_q, cls = "" } = {}) => (row.deleted ? <>{row.hostname || row.host_id} <span className="muted">(삭제됨)</span></>
  : detailLink(hashOf(`#/hosts/${enc(row.host_id)}`, { section, software_q }), row.hostname || row.host_id, `long-name ${cls}`.trim()));
export const hostColumn = (section) => ({ title: "호스트", sort: (row) => row.hostname, render: (row) => hostLink(row, { section }) });
// 이미지 화면은 종료된 컨테이너를 빼고 연다. 종료된 컨테이너가 있는 곳에서 가는 링크는 all 을 실어야 그 컨테이너가 보인다.
export const imageLink = (text, repo, scope) => link(text, hashOf(`#/containers/images/${enc(repo)}`, scope));
// 이름이 같아도 출처가 다르면 다른 소프트웨어다. 출처를 빼면 열린 화면에서 다시 골라야 한다.
export const softwareHref = ({ source, name }, scope) => hashOf(`#/software/${enc(name)}`, { source, ...scope });
// Windows 자체는 소프트웨어 목록에 없다.
export const softwareLink = (text, product, { scope, cls } = {}) => (product.source === "windows_os" ? text : link(text, softwareHref(product, scope), cls));
export const tagsView = (tags) => Object.entries(tags || {}).map(([key, value]) => <span className="tag" key={key}>{key}={value}</span>);

// 자산번호(P-1099 처럼 하이픈이 있는 토큰)는 하이픈에서 끊기면 읽을 수 없다 — 링크 자체만 줄바꿈 금지(.nobreak). 칸을 통째로 nowrap 으로 두면 옆의 불일치 배지까지 한 줄로 묶여 열이 넓어진다.
export const assetLink = (path, text, className = "") => detailLink(path, text, `nobreak ${className}`.trim());

// 칸이 좁으면 점 뒤에서 줄을 바꾼다. 낱말 가운데서 끊긴 서버 이름은 다른 이름으로 읽힌다.
export const dottedName = (name) => name.split(".").flatMap((part, index) => (index ? [".", <wbr key={index} />, part] : [part]));

// 호스트를 가진 모든 목록이 같은 두 열을 쓴다. 자산이 없어도 수집된 구분(감지)이 보이고 자산번호만 '미등록'이다.
// 자산번호 칸은 nowrap 이 아니다: 자산번호와 불일치 묶음은 저마다 끊기지 않고, 묶음은 아래 줄로 내려간다(cls: "asset" 은 칸의 최소 너비).
const assetCell = (r) => <>{r.asset_no ? assetLink(`#/assets/${r.asset_id}`, r.asset_no)
  : <span className="muted" title="자산 대장에 없음">미등록</span>}{flagBadges(r.asset_flags)}</>;
export const assetCols = [
  { title: "자산번호", cls: "asset", sort: (r) => r.asset_no || null, render: assetCell },
  { title: "구분", sort: (r) => kindLabel(r.kind), render: kindBadge },
];

export const assetOwnerValue = (value) => String(value || "").trim();
export const assetOwnerDetails = (asset) => <>
  <dt>담당자(정)</dt><dd>{assetOwnerValue(asset?.primary_owner) || <span className="muted">미지정</span>}</dd>
  <dt>담당자(부)</dt><dd>{assetOwnerValue(asset?.secondary_owner) || <span className="muted">미지정</span>}</dd>
</>;
// 표 칸과 접힌 묶음의 요약 줄(<summary>)이 함께 쓴다. 요약 줄에는 div 를 넣지 않는다.
export const ownerLines = (asset) => <span className="asset-owner-cell">
  {[["정", assetOwnerValue(asset.primary_owner)], ["부", assetOwnerValue(asset.secondary_owner)]].map(([label, name]) =>
    <span className="asset-owner-line" key={label}><span className="asset-owner-label">{label}</span>
      <span className={name ? "asset-owner-value" : "asset-owner-value muted"} title={name || "미지정"}>{name || "미지정"}</span></span>)}
</span>;
export const assetOwnerCell = (asset) => assetOwnerValue(asset?.primary_owner) || assetOwnerValue(asset?.secondary_owner)
  ? ownerLines(asset) : <span className="muted">미지정</span>;

// 지정한 서버가 지금 목록에 없어도 지정은 남는다. 이름을 모르면 ID 로 부른다.
export const missingHostName = ({ hostname, host_id: id }) => hostname || id;
// 자산의 상세와 편집이 함께 쓴다. 잇지 않은 까닭을 적어야 관리자가 보고 지정할 수 있다.
export const linkedHost = ({ host_id: id, hostname, match_by: basis, missing_host: missing, same_ip_hosts: sameIp }) => <>
  {id ? <>{hostLink({ host_id: id, hostname })} · 연결 근거: {MATCH_LABELS[basis]}</> : <span className="muted">연결된 수집 호스트가 없습니다</span>}
  {missing && <p className="hint">지정한 서버 {missingHostName(missing)} 이(가) 삭제됐습니다. 다시 수집되면 그대로 이어집니다.</p>}
  {sameIp.length > 0 && <p className="hint">IP 만 같은 서버: {sameIp.map((host, index) => <span key={host.host_id}>{index > 0 && ", "}{hostLink(host)}</span>)}.
    시리얼이나 호스트명이 다르거나 여러 곳에서 함께 쓰는 IP 라서 자동으로 연결하지 않았습니다. 같은 장비가 맞으면 편집 화면의 ‘수집 호스트 지정’에서 고르세요.</p>}
</>;

// 재부팅과 커널 하한선은 필요·준수 말고도 '알 수 없음'이 있다. 빈칸이나 아님으로 두면 확인한 것으로 읽힌다.
export const rebootOrder = (required) => (required === null ? null : Number(required));
export const rebootState = (required) => (required ? badge("필요", "warn")
  : <span className={`nobreak${required === false ? "" : " muted"}`}>{required === false ? "필요 없음" : "확인하지 못함"}</span>);
export const ruleName = (rule) => (rule === "*" ? "* (나머지 모든 OS)" : rule);
export function complianceState(compliant, rule, family) {
  if (compliant !== null) return compliant ? badge("준수", "ok") : badge("미달", "err");
  if (!rule) return <span className="muted nobreak">적용할 기준 없음</span>;
  return <span className="muted"><span className="nobreak">판정할 수 없음</span> <span className="nobreak">({family === "windows" ? "수정 번호를" : "커널 버전을"} 모름)</span></span>;
}

// 에이전트는 64자를 넘는 어댑터 이름을 앞부분과 '~', 구분용 16진수 8자리로 줄여 보낸다.
export const interfaceName = (name, internal) => <>{name}
  {/^.{55}~[0-9A-F]{8}$/.test(name) && <span className="muted nobreak" title="64자를 넘는 이름을 줄였습니다. 끝의 8자리는 같은 이름으로 시작하는 어댑터를 구분하는 값입니다"> (줄인 이름)</span>}
  {internal && <> <span className="badge" title="docker0 처럼 서버 안에서만 쓰는 장치입니다. 이 주소는 IP 충돌로 세지 않습니다">내부용</span></>}</>;
export const interfaceState = (state) => (state === "up" || state === "down" ? badge(state, state === "up" ? "ok" : "")
  : badge("알 수 없음", ""));
// 쿠버네티스 노드에는 주소가 수천 개인 장치가 있다. 다 적지 않고 찾고 나눠 볼 수 있는 IP 목록으로 잇는다.
const interfaceAddresses = (hostId, { name, addresses }) => {
  const shown = addresses.length > 4 ? addresses.slice(0, 3) : addresses;
  const rest = addresses.length - shown.length;
  return <>{shown.map((address) => <div key={address}>{address}</div>)}
    {rest > 0 && link(`외 ${number(rest)}개`, hashOf("#/network", { host: hostId, q: name }))}</>;
};
export const interfaceColumns = (hostId) => [
  { title: "인터페이스", mono: true, sort: (row) => row.name, render: (row) => interfaceName(row.name, row.internal) },
  { title: "MAC", mono: true, sort: (row) => row.mac, render: (row) => row.mac || "-" },
  { title: "상태", sort: (row) => row.state, render: (row) => interfaceState(row.state) },
  { title: "주소", mono: true, render: (row) => (row.addresses.length ? interfaceAddresses(hostId, row) : <span className="muted">전역 주소 없음</span>) },
];

// 대상이 하나뿐인 변경은 서버의 열쇠(running, host_id …) 대신 이름을 적고, 값만으로 뜻을 알 수 없는 변경은 문장으로 적는다.
const EVENT_SUBJECTS = {
  kernel_changed: "실행 중 커널", os_changed: "OS", hostname_changed: "호스트명", identity_conflict: "식별자(host_id)", events_omitted: "변경 이력",
};
const EVENT_CHANGES = {
  identity_conflict: (e) => `${e.old_value}, ${e.new_value} 이름으로 번갈아 보고함`,
  collector_disabled: () => "수집하지 않게 되어 이전 값을 지움",
  events_omitted: (e) => `하루 한도를 넘어 ${number(Number(e.new_value))}건 생략. 현재 상태는 맞음`,
};
// 서버 하나의 화면에서는 withHost 를 끈다. serverSort 는 전체를 서버가 정렬하는 목록에서 쓴다.
export function eventColumns(withHost = true) {
  return [
    { title: "시각", desc: true, serverSort: "occurred_at", sort: (e) => stamp(e.occurred_at), render: (e) => timeEl(e.occurred_at) },
    ...(withHost ? [{ ...hostColumn("events"), serverSort: "hostname" }, ...assetCols] : []),
    { title: "유형", serverSort: "event_type", sort: (e) => eventLabel(e.event_type), render: (e) => eventBadge(e.event_type) },
    { title: "대상", mono: true, cls: "event-subject", serverSort: "subject_key", sort: (e) => e.subject_key, render: (e) => EVENT_SUBJECTS[e.event_type] ?? e.subject_key },
    { title: "변경", mono: true, cls: "event-change", render: (e) => EVENT_CHANGES[e.event_type]?.(e) ?? `${e.old_value ?? "∅"} → ${e.new_value ?? "∅"}` },
  ];
}
