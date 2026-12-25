import { useEffect, useState } from "react";
import { assetLink, assetOwnerCell, hostColumn } from "./cells";
import { IMPACT_STATUS, impactBadge, impactLabel, impactOrder, severityBadge } from "./labels";
import { FilterChip } from "./list-controls";
import { enc } from "./navigation";
import { api, errMsg } from "./session";
import { timeEl } from "./time";
import { expandCell, SortableGrid } from "./ui-table";

export const vulnerabilityOptions = {
  fixed: true, pinFirst: true, wrapClass: "vulnerability-grid", tableClass: "vulnerability-table",
  ariaLabel: "CVE 영향 현황", caption: "CVE 영향 현황",
};

const AFFECTED = ["confirmed", "needs_review", "pending"]; // 사람이 할 일이 남은 판정
const SETTLED = Object.keys(IMPACT_STATUS).filter((status) => !AFFECTED.includes(status));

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

const severityCell = (row) => <>
  {row.malicious && <span className="is-urgent nobreak">악성 패키지</span>}
  {(!row.malicious || row.cvss_score || row.cvss_severity) && <> {severityBadge(row)}</>}
</>;
const none = <span className="muted">—</span>;

// 판정마다의 호스트 수. 누르면 그 판정의 설치만 열린다.
function verdictColumns(detailHref) {
  const count = (row, status) => row[`${status}_host_count`];
  const link = (row, status, text) => <a className={`workflow-impact-link nobreak${status === "confirmed" ? " is-confirmed" : ""}`}
    href={detailHref(row, status)}>{text}</a>;
  return [
    { title: "조치 대상", cls: "vulnerability-hosts", align: "right", serverSort: "host_count", desc: true,
      render: (row) => (row.host_count ? link(row, "affected", `${row.host_count}대`) : none) },
    ...AFFECTED.map((status) => ({ title: impactLabel(status), cls: `vulnerability-${status}`, align: "right",
      render: (row) => (count(row, status) ? link(row, status, `${count(row, status)}대`) : none) })),
    { title: "그 밖의 판정", cls: "vulnerability-settled", render: (row) => {
      const found = SETTLED.filter((status) => count(row, status));
      return found.length ? <span className="vulnerability-counts">{found.map((status) =>
        <span key={status}>{link(row, status, `${impactLabel(status)} ${count(row, status)}대`)}</span>)}</span> : none;
    } },
  ];
}

// 전체를 서버가 정렬한다. 서버 한 대로 좁힌 목록(oneHost)에서는 호스트 수를 세는 대신 그 호스트의 판정을 보여 준다.
export function vulnerabilityColumns(detailHref, { expandable = false, oneHost = false } = {}) {
  return [
    { title: "CVE", cls: "vulnerability-id", serverSort: "cve_id",
      render: expandable ? expandCell((row) => row.cve_id, "vulnerability-expand-toggle")
        : (row) => <a className="workflow-primary-link" href={detailHref(row)}>{row.cve_id}</a> },
    ...(oneHost ? [{ title: "영향 판정", cls: "vulnerability-verdict", serverSort: "impact_status", desc: true,
      render: (row) => impactBadge(row.impact_status, { href: detailHref(row, row.impact_status) }) }] : []),
    { title: "심각도", cls: "vulnerability-severity", serverSort: "cvss_score", desc: true, render: severityCell },
    { title: "CISA KEV", cls: "vulnerability-kev", serverSort: "date_added", desc: true,
      render: (row) => (row.date_added ? <span className="is-urgent">{row.date_added} 추가</span> : none) },
    ...(oneHost ? [] : verdictColumns(detailHref)),
    { title: "취약점 갱신", cls: "vulnerability-sync", serverSort: "modified_at", desc: true, render: (row) => timeEl(row.modified_at) },
  ];
}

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
const hostCountColumn = { title: "호스트 수", align: "right", sort: (row) => row.hosts, render: (row) => `${row.hosts.toLocaleString("ko-KR")}대` };

function VulnerabilityHosts({ name, rows }) {
  const columns = [
    hostColumn,
    { title: "자산번호", icon: "assets", sort: (row) => row.asset_no, render: installationAsset },
    { title: "담당자(정/부)", icon: "accounts", sort: (row) => `${row.primary_owner || ""} ${row.secondary_owner || ""}`, render: assetOwnerCell },
    { title: "마지막 수집", sort: (row) => row.last_seen, render: (row) => timeEl(row.last_seen) },
  ];
  return <SortableGrid frame={{ title: `${name} 설치 호스트`, icon: "hosts", countUnit: "대" }} columns={columns} rows={rows}
    options={{ fixed: true, tableClass: "vulnerability-host-grid", rowKey: (row) => row.host_id }} />;
}

function VulnerabilityVersions({ product }) {
  const columns = [
    { title: "설치 버전", mono: true, rowHeader: true, sort: (row) => row.version, render: expandCell((row) => row.version || "버전 미기록") },
    verdictColumn, hostCountColumn,
  ];
  return <SortableGrid frame={{ title: `${product.name} 설치 버전`, icon: "software" }} columns={columns}
    rows={grouped(product.rows, ["version", "impact_status"])}
    options={{ fixed: true, rowKey: (row) => row.key,
      renderExpanded: (row) => <VulnerabilityHosts name={`${product.name} ${row.version}`} rows={row.rows} /> }} />;
}

function VulnerabilityProducts({ rows }) {
  const columns = [
    { title: "소프트웨어", icon: "software", rowHeader: true, sort: (row) => row.name, render: expandCell((row) => row.name) },
    { title: "출처", sort: (row) => row.source, render: (row) => row.source },
    { title: "아키텍처", sort: (row) => row.arch, render: (row) => row.arch || "—" },
    { title: "버전 수", align: "right", sort: (row) => new Set(row.rows.map((item) => item.version)).size,
      render: (row) => `${new Set(row.rows.map((item) => item.version)).size.toLocaleString("ko-KR")}개` },
    hostCountColumn,
  ];
  return <SortableGrid frame={{ title: "설치 소프트웨어", icon: "software" }} columns={columns} rows={grouped(rows, ["source", "name", "arch"])}
    options={{ fixed: true, rowKey: (row) => row.key, renderExpanded: (row) => <VulnerabilityVersions product={row} /> }}
    emptyMessage="지금 고른 범위와 판정에 맞는 설치가 없습니다." />;
}

export function VulnerabilityExpansion({ row, scope, impact, detailHref }) {
  const [item, setItem] = useState(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let ignore = false;
    api(`/v1/vulnerabilities/${enc(row.cve_id)}`).then((found) => { if (!ignore) setItem(found); })
      .catch((failure) => { if (!ignore) setError(errMsg(failure)); });
    return () => { ignore = true; };
  }, [row.cve_id]);
  return <div className="vulnerability-drilldown">
    <div className="vulnerability-drilldown-heading">
      <p>{row.description || "설명이 없습니다."}</p>
      <a className="button-link" href={detailHref(row)}>CVE 전체 상세 보기</a>
    </div>
    {error ? <div className="error" role="alert">설치 정보를 불러오지 못했습니다: {error}</div>
      : item ? <VulnerabilityProducts rows={item.matches.flatMap((match) => match.observed_installations).filter((found) => inScope(found, scope, impact))} />
        : <p className="hint" role="status">설치된 소프트웨어와 호스트를 불러오는 중…</p>}
  </div>;
}
