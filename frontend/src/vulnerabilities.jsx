import { useCallback } from "react";
import { assetLink, assetOwnerCell, hostColumn } from "./cells";
import { IMPACT_STATUS, impactBadge, impactLabel, impactOrder, number } from "./labels";
import { Lazy } from "./lazy";
import { FilterChip } from "./list-controls";
import { enc } from "./navigation";
import { api } from "./session";
import { timeEl } from "./time";
import { expandCell, SortableGrid } from "./ui-table";

export const vulnerabilityOptions = {
  fixed: true, pinFirst: true, wrapClass: "vulnerability-grid", tableClass: "vulnerability-table",
  ariaLabel: "CVE 영향 현황", caption: "CVE 영향 현황",
};

const AFFECTED = ["confirmed", "needs_review", "pending"]; // 사람이 할 일이 남은 판정

// 목록과 상세가 함께 쓰는 조회 범위. 주소의 이름 → 설치 행의 필드다. 값이 null 이면 좁히지 않고, 빈 문자열은 '값이 없는 설치'만 뜻한다.
const SCOPE_FIELDS = { host: "host_id", product_source: "source", product_name: "name", product_arch: "arch", product_version: "version" };
export const PRODUCT_SCOPE = ["product_source", "product_name", "product_arch", "product_version"];
export const scopeFrom = (q) => ({ host: q.get("host") || null, ...Object.fromEntries(PRODUCT_SCOPE.map((key) => [key, q.get(key)])) });
// 호스트에 설치된 제품 버전 하나로 좁히는 주소의 조건
export const installationScope = (hostId, { source, name, arch, version }) => ({
  host: hostId, product_source: source, product_name: name, product_arch: arch, product_version: version });
// 설치 행이 조회 범위와 고른 판정(affected, all, 판정 하나)에 드는가
export const inScope = (row, scope, impact) => (impact === "all" || (impact === "affected" ? AFFECTED.includes(row.impact_status) : row.impact_status === impact))
  && Object.entries(SCOPE_FIELDS).every(([key, field]) => scope[key] === null || (row[field] ?? "") === scope[key]);

export function ScopeChips({ scope, hostLabel, impact, clear }) {
  const product = PRODUCT_SCOPE.some((key) => scope[key] !== null) && [
    scope.product_name, scope.product_version === "" ? "버전 미기록" : scope.product_version, scope.product_source, scope.product_arch,
  ].filter(Boolean).join(" · ");
  return [["호스트", scope.host && hostLabel, ["host"]], ["제품", product, PRODUCT_SCOPE], ["영향 판정", impact, ["impact"]]]
    .filter(([, value]) => value)
    .map(([label, value, keys]) => <FilterChip key={label} text={`${label}: ${value}`} label={label}
      onRemove={() => clear(Object.fromEntries(keys.map((key) => [key, null])))} />);
}

// 공지에는 점수 없이 등급만, NVD 의 오래된 자료에는 등급 없이 점수만 있기도 하다.
export const severityText = ({ cvss_severity: severity, cvss_score: score }) =>
  score == null ? severity || "점수 없음" : `${severity || "CVSS"} ${score}`;
export const severityCell = (row) => <>
  {row.malicious && <span className="is-urgent nobreak">악성 패키지</span>}
  {(!row.malicious || row.cvss_score != null || row.cvss_severity) && <> <span
    className={`nobreak${row.cvss_severity === "CRITICAL" ? " is-urgent" : ""}`}>{severityText(row)}</span></>}
</>;

// 판정마다의 호스트 수. 누르면 그 판정의 설치만 열린다. 재판정 대기는 있을 때만 '확인 필요' 아래에 적는다.
const VERDICTS = [["confirmed", "vulnerability-confirmed"], ["needs_review", "vulnerability-review"],
  ["not_affected", "vulnerability-not-affected"], ["no_observed_match", "vulnerability-unmatched"]];
function verdictColumns(detailHref, statuses) {
  const hosts = (row, status) => row[`${status}_host_count`];
  const link = (row, status, text) => <a className={`workflow-impact-link nobreak${status === "confirmed" ? " is-confirmed" : ""}`}
    href={detailHref(row, status)}>{text}</a>;
  const count = (row, status) => (hosts(row, status) ? link(row, status, `${number(hosts(row, status))}대`) : <span className="tabular-nums">0대</span>);
  return VERDICTS.filter(([status]) => statuses.includes(status)).map(([status, cls]) => ({
    title: impactLabel(status), cls, align: "right", serverSort: status, desc: true,
    render: (row) => (status !== "needs_review" || !hosts(row, "pending") ? count(row, status) : <span className="vulnerability-counts">
      {count(row, status)}{link(row, "pending", `${impactLabel("pending")} ${number(hosts(row, "pending"))}대`)}</span>),
  }));
}

// 전체를 서버가 정렬한다. statuses 는 이 사람이 볼 수 있는 판정이다.
export function vulnerabilityColumns(detailHref, { expandable = false, statuses = Object.keys(IMPACT_STATUS) } = {}) {
  return [
    { title: "CVE", cls: "vulnerability-id", serverSort: "cve",
      render: expandable ? expandCell((row) => row.cve_id, "vulnerability-expand-toggle")
        : (row) => <a className="workflow-primary-link" href={detailHref(row)}>{row.cve_id}</a> },
    { title: "심각도", cls: "vulnerability-severity", serverSort: "score", desc: true, render: severityCell },
    { title: "KEV", cls: "vulnerability-kev", serverSort: "kev", desc: true,
      render: (row) => (row.date_added ? <span className="is-urgent" title={`${row.date_added} 추가`}>CISA KEV</span> : "—") },
    ...verdictColumns(detailHref, statuses),
    { title: "취약점 갱신", cls: "vulnerability-sync", serverSort: "modified", desc: true, render: (row) => timeEl(row.modified_at) },
  ];
}

// 고친 커널을 설치해도 다시 시작하지 않으면 예전 커널이 돌고 있다. 커널 패키지에만 적는다.
export const KernelState = ({ row }) => (row.kernel_release ? <div className="muted">{row.is_running_kernel == null ? "실행 커널 미확인"
  : row.is_running_kernel ? "실행 커널과 릴리스 일치" : "다른 커널 실행 중"} · {row.kernel_release}</div> : null);

export const installationAsset = (row) => (row.asset_id ? assetLink(`#/assets/${row.asset_id}`, row.asset_no) : <span className="muted">미등록</span>);

// 같은 값의 설치 행을 묶는다: fields 의 값, 그 행들(rows), 호스트 수(hosts)
export function grouped(rows, fields) {
  const groups = new Map();
  for (const row of rows) {
    const key = JSON.stringify(fields.map((field) => row[field]));
    if (!groups.has(key)) groups.set(key, { ...Object.fromEntries(fields.map((field) => [field, row[field]])), key, rows: [] });
    groups.get(key).rows.push(row);
  }
  return [...groups.values()].map((group) => ({ ...group, hosts: new Set(group.rows.map((row) => row.host_id)).size }));
}
const verdictColumn = { title: "영향 판정", sort: (row) => impactOrder(row.impact_status), render: (row) => impactBadge(row.impact_status) };
const hostCountColumn = { title: "호스트 수", align: "right", sort: (row) => row.hosts, render: (row) => `${number(row.hosts)}대` };

const host = hostColumn("cves");
const installationKey = (row) => JSON.stringify([row.host_id, row.source, row.name, row.arch, row.version]);

function VulnerabilityHosts({ rows }) {
  const columns = [
    { ...host, render: (row) => <>{host.render(row)}<KernelState row={row} /></> },
    { title: "자산번호", icon: "assets", sort: (row) => row.asset_no, render: installationAsset },
    verdictColumn,
    { title: "담당자(정/부)", icon: "accounts", sort: (row) => `${row.primary_owner || ""} ${row.secondary_owner || ""}`, render: assetOwnerCell },
    { title: "마지막 수집", sort: (row) => row.last_snapshot_at, render: (row) => timeEl(row.last_snapshot_at) },
  ];
  return <SortableGrid frame={{ title: "영향 호스트", icon: "hosts", countUnit: "대" }} columns={columns} rows={rows}
    options={{ fixed: true, tableClass: "vulnerability-host-grid", ariaLabel: "영향 확인 또는 검토가 필요한 호스트", rowKey: installationKey }} />;
}

function VulnerabilityVersions({ product }) {
  const columns = [
    { title: "설치 버전", mono: true, rowHeader: true, sort: (row) => row.version, render: expandCell((row) => row.version || "버전 미기록") },
    verdictColumn, hostCountColumn,
  ];
  return <SortableGrid frame={{ title: `${product.name} 설치 버전`, icon: "software" }} columns={columns}
    rows={grouped(product.rows, ["version", "impact_status"])}
    options={{ fixed: true, tableClass: "vulnerability-version-grid", ariaLabel: `${product.name} 영향 설치 버전`, rowKey: (row) => row.key,
      renderExpanded: (row) => <VulnerabilityHosts rows={row.rows} /> }} />;
}

function VulnerabilityProducts({ rows }) {
  const versions = (row) => new Set(row.rows.map((item) => item.version)).size;
  const columns = [
    { title: "소프트웨어", icon: "software", rowHeader: true, sort: (row) => row.name, render: expandCell((row) => row.name) },
    { title: "출처", sort: (row) => row.source, render: (row) => row.source },
    { title: "아키텍처", sort: (row) => row.arch, render: (row) => row.arch || "-" },
    { title: "버전 수", align: "right", sort: versions, render: (row) => number(versions(row)) },
    { ...hostCountColumn, title: "영향 호스트" },
  ];
  return <SortableGrid frame={{ title: "영향 소프트웨어", icon: "software" }} columns={columns} rows={grouped(rows, ["source", "name", "arch"])}
    options={{ fixed: true, tableClass: "vulnerability-product-grid", ariaLabel: "영향 소프트웨어 목록", rowKey: (row) => row.key,
      renderExpanded: (row) => <VulnerabilityVersions product={row} /> }}
    emptyMessage="영향 확인 또는 검토가 필요한 설치 제품이 없습니다." />;
}

const CARDS = 50; // 좁은 화면에 그대로 적는 설치 수. 나머지는 상세에서 본다

// 좁은 화면에서는 세 겹의 표 대신 설치마다 카드 하나를 보인다. 표와 카드 가운데 하나는 CSS 가 숨긴다.
const InstallationCards = ({ rows, href }) => <ul className="drilldown-installations">
  {rows.slice(0, CARDS).map((row) => <li key={installationKey(row)}>
    <div>{host.render(row)}{impactBadge(row.impact_status)}</div>
    <strong>{row.name} · {row.version || "버전 미기록"}</strong>
    <KernelState row={row} />
    <span>{row.os_name || row.source} · {row.arch || "—"}</span>
    <div>{installationAsset(row)}{assetOwnerCell(row)}</div>
  </li>)}
  {!rows.length && <li>현재 조건에 맞는 설치 기록이 없습니다.</li>}
  {rows.length > CARDS && <li><a href={href}>전체 설치 {number(rows.length)}건 보기</a></li>}
</ul>;

export function VulnerabilityExpansion({ row, scope, impact, detailHref }) {
  const load = useCallback(() => api(`/v1/vulnerabilities/${enc(row.cve_id)}`), [row]); // 목록을 새로 받으면 행도 새것이다. 펼친 내용도 함께 다시 받는다
  const href = detailHref(row);
  return <div className="vulnerability-drilldown"><Lazy what="설치 제품과 영향 호스트를" load={load}>{(item) => {
    const rows = item.matches.flatMap((match) => match.observed_installations).filter((found) => inScope(found, scope, impact));
    const hosts = (status) => new Set(rows.filter((found) => found.impact_status === status).map((found) => found.host_id)).size;
    return <>
      <div className="vulnerability-drilldown-heading">
        <p><strong>{number(hosts("confirmed"))}대 영향 확인</strong><span>{number(hosts("needs_review"))}대 확인 필요</span>
          {hosts("pending") > 0 && <span>{number(hosts("pending"))}대 재판정 대기</span>}</p>
        <a className="button-link" href={href}>CVE 전체 상세 보기</a>
      </div>
      <div className="drilldown-products"><VulnerabilityProducts rows={rows} /></div>
      <InstallationCards rows={rows} href={href} />
    </>;
  }}</Lazy></div>;
}
