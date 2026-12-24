import { useEffect, useState } from "react";
import { assetLink, assetOwnerCell, hostColumn } from "./cells";
import { EditorDialog, FormField, FormMessage } from "./form-controls";
import { impactLabel } from "./labels";
import { FilterChip } from "./list-controls";
import { enc } from "./navigation";
import { api, errMsg, isAdminSession } from "./session";
import { compactKstTime, timeEl } from "./time";
import { expandCell, SortableGrid } from "./ui-table";
import { feedTone } from "./vulnerability-feeds";

export const PRODUCT_LIMIT = 100; // 판정할 제품을 검색할 때 한 번에 받는 후보 수
export const vulnerabilityOptions = {
  fixed: true, pinFirst: true, wrapClass: "vulnerability-grid", tableClass: "vulnerability-table",
  ariaLabel: "CVE 영향 현황", caption: "CVE 영향 현황",
};

// 목록과 상세가 함께 쓰는 조회 범위. 주소의 이름 → 설치 행의 필드다. 값이 null 이면 좁히지 않고, 빈 문자열은 '값이 없는 설치'만 뜻한다.
const SCOPE_FIELDS = { host: "host_id", product_source: "source", product_name: "name", product_arch: "arch", product_version: "version" };
export const PRODUCT_SCOPE = ["product_source", "product_name", "product_arch", "product_version"];
export const scopeFrom = (q) => ({ host: q.get("host") || null, ...Object.fromEntries(PRODUCT_SCOPE.map((key) => [key, q.get(key)])) });

export function ScopeChips({ scope, hostLabel, impact, clear }) {
  const product = PRODUCT_SCOPE.some((key) => scope[key] !== null) && [
    scope.product_name, scope.product_version === "" ? "버전 미기록" : scope.product_version, scope.product_source, scope.product_arch,
  ].filter(Boolean).join(" · ");
  return [["호스트", scope.host && hostLabel, ["host"]], ["제품", product, PRODUCT_SCOPE], ["영향 판정", impact, ["impact"]]]
    .filter(([, value]) => value)
    .map(([label, value, keys]) => <FilterChip key={label} text={`${label}: ${value}`} label={label}
      onRemove={() => clear(Object.fromEntries(keys.map((key) => [key, null])))} />);
}

// 판정마다 호스트 수를 보여 주는 열: 판정, 열의 CSS 이름, 호스트 수
const impactCounts = [
  ["confirmed", "confirmed", (row) => row.confirmed_host_count],
  ["needs_review", "review", (row) => row.needs_review_host_count],
  ["pending", "pending", (row) => row.pending_host_count],
  ["not_affected", "not-affected", (row) => row.not_affected_host_count],
  ["no_observed_match", "unmatched", (row) => row.no_observed_match_host_count],
];

export function vulnerabilityColumns(detailHref, expandable = false) {
  return [
    { title: "CVE", cls: "vulnerability-id", sort: (row) => row.cve_id,
      render: expandable ? expandCell((row) => row.cve_id, "vulnerability-expand-toggle")
        : (row) => <a className="workflow-primary-link" href={detailHref(row)}>{row.cve_id}</a> },
    { title: "심각도", cls: "vulnerability-severity", sort: (row) => row.cvss_score,
      render: (row) => <span className={row.cvss_severity === "CRITICAL" ? "is-urgent" : undefined}>
        {row.cvss_score == null ? "점수 없음" : `${row.cvss_severity || "CVSS"} ${row.cvss_score}`}</span> },
    { title: "KEV", cls: "vulnerability-kev", sort: (row) => Number(!!row.vendor),
      render: (row) => row.vendor ? <span className="is-urgent">CISA KEV</span> : "—" },
    ...impactCounts.map(([status, name, countOf]) => ({
      title: impactLabel(status), cls: `vulnerability-${name}`, sort: countOf, align: "right",
      render: (row) => {
        const count = countOf(row);
        if (count == null) return <span className="tabular-nums" title="이 판정의 집계값을 제공하지 않습니다.">—</span>;
        return Number(count) > 0 ? <a href={detailHref(row, status)}
          className={status === "confirmed" ? "workflow-impact-link is-confirmed" : "workflow-impact-link"}>{count}대</a>
          : <span className="tabular-nums">{count}대</span>;
      },
    })),
    { title: "취약점 갱신", cls: "vulnerability-sync", sort: (row) => row.modified_at, render: (row) => compactKstTime(row.modified_at) },
  ];
}

const productKey = (product) => [product.source, product.name, product.arch || ""].join("\u001f");
const productText = (product) => `${product.product_name || product.name} · ${product.source} · ${product.arch || "-"}`;
// 판정 기록의 상태 → 설치 행의 영향 판정
const fallbackStatus = { needs_review: "needs_review", affected_confirmed: "confirmed", not_affected: "not_affected" };

// 판정할 제품은 사람이 고른다. 후보는 일부만 오므로 첫 후보를 대신 고르면 엉뚱한 제품에 저장된다.
function ProductPicker({ search, selected, onSelect }) {
  const [query, setQuery] = useState("");
  const [result, setResult] = useState({ rows: [], loading: true });
  useEffect(() => {
    let ignore = false;
    setResult((current) => ({ ...current, loading: true }));
    const timer = setTimeout(() => {
      search(query.trim()).then((rows) => { if (!ignore) setResult({ rows }); })
        .catch((failure) => { if (!ignore) setResult({ rows: [], error: errMsg(failure) }); });
    }, 250);
    return () => { ignore = true; clearTimeout(timer); };
  }, [query, search]);
  const value = selected ? productKey(selected) : "";
  const options = selected && !result.rows.some((row) => productKey(row) === value) ? [selected, ...result.rows] : result.rows;
  const placeholder = result.loading ? "제품을 불러오는 중…" : options.length ? "제품을 선택하세요" : "조건에 맞는 제품이 없습니다.";
  return <>
    <FormField label="제품 검색"><input type="search" placeholder="패키지명 검색" value={query} onChange={(event) => setQuery(event.target.value)} /></FormField>
    <FormField label="설치 제품" error={result.error}
      hint={result.rows.length >= PRODUCT_LIMIT && `처음 ${PRODUCT_LIMIT}개만 표시합니다. 이름을 더 입력해 좁히세요.`}>
      <select required value={value} onChange={(event) => onSelect(options.find((row) => productKey(row) === event.target.value))}>
        <option value="">{placeholder}</option>
        {options.map((row) => <option key={productKey(row)} value={productKey(row)}>{productText(row)}</option>)}
      </select></FormField>
  </>;
}

function MatchEditor({ match, opener, onClose, searchProducts, save }) {
  const [product, setProduct] = useState(match);
  const [state, setState] = useState(match?.status || "needs_review");
  const [versions, setVersions] = useState(() => (match?.affected_versions || []).join(", "));
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState({});
  return <EditorDialog title={match ? "CVE 제품 영향 판정 편집" : "CVE 제품 영향 판정 추가"} opener={opener} busy={busy} onClose={onClose}>
    {(close) => <form className="form" onSubmit={async (event) => {
      event.preventDefault();
      if (busy) return;
      const data = new FormData(event.currentTarget);
      const { source, name, arch = "" } = product;
      const affectedVersions = state === "affected_confirmed"
        ? [...new Set(versions.split(",").map((value) => value.trim()).filter(Boolean))] : [];
      setBusy(true);
      setMessage({});
      try {
        await save({ source, name, arch, status: state, evidence: data.get("evidence").trim(), conditions: data.get("conditions").trim(),
          affected_versions: affectedVersions, expected_revision: match?.revision ?? null });
        close("saved");
      } catch (failure) {
        setMessage({ error: failure.status === 409 ? `${failure.message} 최신 판정을 다시 불러오세요.` : errMsg(failure) });
      } finally { setBusy(false); }
    }}>
      {match ? <FormField label="설치 제품"><output className="read-value">{productText(match)}</output></FormField>
        : <ProductPicker search={searchProducts} selected={product} onSelect={setProduct} />}
      <FormField label="판정"><select value={state} onChange={(event) => setState(event.target.value)}>
        {Object.entries(fallbackStatus).map(([value, impact]) => <option key={value} value={value}>{impactLabel(impact)}</option>)}
      </select></FormField>
      <FormField label="근거"><textarea name="evidence" required minLength={8} maxLength={2000} rows={4}
        placeholder="공식 보안 공지, CVE 적용 조건, 패키지 공급자 확인 등 근거" defaultValue={match?.evidence || ""} /></FormField>
      <FormField label="적용 조건"><textarea name="conditions" maxLength={1000} rows={2}
        placeholder="제품·빌드·환경·완화 조건" defaultValue={match?.conditions || ""} /></FormField>
      {state === "affected_confirmed" && <FormField label="영향 확정 버전" hint="설치 행과 정확히 일치하는 버전만 확정에 사용합니다.">
        <textarea name="versions" rows={3} placeholder="정확한 설치 버전을 쉼표로 입력" value={versions} onChange={(event) => setVersions(event.target.value)} />
      </FormField>}
      <div className="full"><FormMessage message={message} /></div>
      <div className="dialog-actions full">
        <button type="button" disabled={busy} onClick={() => close()}>취소</button>
        <button type="submit" className="primary" disabled={busy}>판정 저장</button>
      </div>
    </form>}
  </EditorDialog>;
}

const impactTones = { confirmed: "err", needs_review: "warn", pending: "warn", not_affected: "ok" };
const AFFECTED = ["confirmed", "needs_review", "pending"];
const impactBadge = (status) => <span className={`badge ${impactTones[status] || "neutral"}`}>{impactLabel(status)}</span>;
const installationAsset = (row) => assetLink(`#/assets/${row.asset_id}`, row.asset_no);

function VulnerabilityHosts({ rows }) {
  const columns = [
    hostColumn,
    { title: "자산번호", icon: "assets", sort: (row) => row.asset_no,
      render: (row) => row.asset_id ? installationAsset(row) : <span className="muted">미등록</span> },
    { title: "영향 판정", sort: (row) => row.impact_status, render: (row) => impactBadge(row.impact_status) },
    { title: "담당자(정/부)", icon: "accounts", sort: (row) => `${row.primary_owner || ""} ${row.secondary_owner || ""}`,
      render: assetOwnerCell },
    { title: "마지막 수집", sort: (row) => row.last_seen, render: (row) => timeEl(row.last_seen) },
  ];
  return <SortableGrid frame={{ title: "영향 호스트", icon: "hosts", count: new Set(rows.map((row) => row.host_id)).size, countUnit: "대" }}
    columns={columns} rows={rows}
    options={{ fixed: true, tableClass: "vulnerability-host-grid", ariaLabel: "영향 확인 또는 검토가 필요한 호스트",
      rowKey: (row) => [row.host_id, row.source, row.name, row.arch, row.version, row.impact_status].join("\u001f") }}
    emptyMessage="영향 호스트가 없습니다." />;
}

function VulnerabilityVersions({ product }) {
  const versionsByKey = new Map();
  for (const row of product.installations) {
    const key = `${row.version || ""}\u001f${row.impact_status}`;
    if (!versionsByKey.has(key)) versionsByKey.set(key, { key, version: row.version || "", impact_status: row.impact_status, hosts: [] });
    versionsByKey.get(key).hosts.push(row);
  }
  const versions = [...versionsByKey.values()];
  const columns = [
    { title: "설치 버전", mono: true, rowHeader: true, sort: (row) => row.version,
      render: expandCell((row) => row.version || "버전 미기록") },
    { title: "영향 판정", sort: (row) => row.impact_status, render: (row) => impactBadge(row.impact_status) },
    { title: "호스트 수", align: "right", sort: (row) => new Set(row.hosts.map((host) => host.host_id)).size,
      render: (row) => `${new Set(row.hosts.map((host) => host.host_id)).size.toLocaleString("ko-KR")}대` },
  ];
  return <SortableGrid frame={{ title: `${product.name} 설치 버전`, icon: "software", count: versions.length, countUnit: "개" }}
    columns={columns} rows={versions}
    options={{ fixed: true, tableClass: "vulnerability-version-grid", ariaLabel: `${product.name} 영향 설치 버전`,
      rowKey: (row) => row.key,
      renderExpanded: (row) => <VulnerabilityHosts rows={row.hosts} /> }}
    emptyMessage="영향 설치 버전이 없습니다." />;
}

function VulnerabilityProducts({ rows }) {
  const productsByKey = new Map();
  for (const row of rows) {
    const key = productKey({ source: row.source, name: row.name, arch: row.arch });
    if (!productsByKey.has(key)) productsByKey.set(key, { key, name: row.name, source: row.source, arch: row.arch, installations: [] });
    productsByKey.get(key).installations.push(row);
  }
  const products = [...productsByKey.values()];
  const columns = [
    { title: "소프트웨어", icon: "software", rowHeader: true, sort: (row) => row.name, render: expandCell((row) => row.name) },
    { title: "출처", sort: (row) => row.source, render: (row) => row.source || "-" },
    { title: "아키텍처", sort: (row) => row.arch, render: (row) => row.arch || "-" },
    { title: "버전 수", align: "right", sort: (row) => new Set(row.installations.map((item) => item.version || "")).size,
      render: (row) => new Set(row.installations.map((item) => item.version || "")).size.toLocaleString("ko-KR") },
    { title: "영향 호스트", align: "right", sort: (row) => new Set(row.installations.map((item) => item.host_id)).size,
      render: (row) => `${new Set(row.installations.map((item) => item.host_id)).size.toLocaleString("ko-KR")}대` },
  ];
  return <SortableGrid frame={{ title: "영향 소프트웨어", icon: "software", count: products.length, countUnit: "개" }}
    columns={columns} rows={products}
    options={{ fixed: true, tableClass: "vulnerability-product-grid", ariaLabel: "영향 소프트웨어 목록",
      rowKey: (row) => row.key,
      renderExpanded: (row) => <VulnerabilityVersions product={row} /> }}
    emptyMessage="영향 확인 또는 검토가 필요한 설치 제품이 없습니다." />;
}

export function VulnerabilityExpansion({ cveId, detailHref }) {
  const [state, setState] = useState({ loading: true, item: null, error: "" });
  useEffect(() => {
    let ignore = false;
    setState({ loading: true, item: null, error: "" });
    api(`/v1/vulnerabilities/${enc(cveId)}`).then((item) => {
      if (!ignore) setState({ loading: false, item, error: "" });
    }).catch((failure) => {
      if (!ignore) setState({ loading: false, item: null, error: errMsg(failure) });
    });
    return () => { ignore = true; };
  }, [cveId]);

  if (state.loading) return <p className="hint" role="status">설치 제품과 영향 호스트를 불러오는 중…</p>;
  if (state.error) return <div className="error" role="alert">영향 정보를 불러오지 못했습니다: {state.error}</div>;
  const rows = (state.item.matches || []).flatMap((match) => (match.observed_installations || match.installations || []).map((row) => ({
    ...row, name: row.name || row.product_name || match.name, product_name: row.product_name || row.name || match.name,
    source: row.source || match.source, arch: row.arch || match.arch,
    impact_status: row.impact_status || fallbackStatus[match.status] || "not_assessed",
  }))).filter((row) => AFFECTED.includes(row.impact_status));
  const confirmedHosts = new Set(rows.filter((row) => row.impact_status === "confirmed").map((row) => row.host_id)).size;
  const reviewHosts = new Set(rows.filter((row) => row.impact_status === "needs_review").map((row) => row.host_id)).size;
  return <div className="vulnerability-drilldown">
    <div className="vulnerability-drilldown-heading">
      <p><strong>{confirmedHosts}대 영향 확인</strong><span>{reviewHosts}대 확인 필요</span></p>
      <a className="button-link" href={detailHref}>CVE 전체 상세 보기</a>
    </div>
    <p className="hint">제품을 펼쳐 영향 버전을 확인하고, 버전을 펼치면 호스트와 정·부 담당자가 표시됩니다.</p>
    <VulnerabilityProducts rows={rows} />
  </div>;
}

export function VulnerabilityDetail({ cveId, initial, back, scope, impact, clearScope, searchProducts, saveMatch }) {
  const [item, setItem] = useState(initial);
  const [editor, setEditor] = useState(null);
  const matches = item.matches || [];
  const references = item.references || [];
  const kev = item.kev;
  const admin = isAdminSession();
  const observed = matches.flatMap((record) => {
    const rows = Array.isArray(record.observed_installations) ? record.observed_installations : record.installations || [];
    return rows.map((row) => ({ ...row, name: row.name || record.name, source: row.source || record.source, arch: row.arch || record.arch,
      impact_status: row.impact_status || fallbackStatus[record.status] || "needs_review", evidence: row.evidence || record.evidence }));
  });
  const narrowed = Boolean(impact) || Object.values(scope).some((value) => value !== null);
  const installations = observed.filter((row) =>
    (!impact || (impact === "affected" ? AFFECTED.includes(row.impact_status) : row.impact_status === impact))
    && Object.entries(SCOPE_FIELDS).every(([key, field]) => scope[key] === null || String(row[field] ?? "") === scope[key]));
  const columns = [
    hostColumn,
    { title: "자산번호", render: (row) => row.asset_no ? installationAsset(row) : "미등록" },
    { title: "영향 판정", sort: (row) => row.impact_status, render: (row) => impactBadge(row.impact_status) },
    { title: "소프트웨어 · 설치 버전", render: (row) => `${row.product_name || row.name || "제품명 미기록"} · ${row.version || "버전 미기록"}` },
    { title: "담당자(정/부)", render: assetOwnerCell },
    { title: "마지막 수집", sort: (row) => row.last_seen, render: (row) => timeEl(row.last_seen) },
    { title: "근거", render: (row) => row.evidence ? <details className="evidence-disclosure"><summary>근거 보기</summary><p>{row.evidence}</p></details>
      : <span className="muted">근거 미기록</span> },
  ];
  const feeds = [
    { title: "출처", render: (row) => row.source },
    { title: "상태", render: (row) => <span className={`badge ${feedTone(row)}`}>{row.state}</span> },
    { title: "마지막 성공", render: (row) => timeEl(row.last_success_at) },
    { title: "마지막 시도", render: (row) => timeEl(row.last_attempt_at) },
    { title: "데이터 버전 / 오류", render: (row) => `${row.data_version || "-"}${row.last_error ? ` · ${row.last_error}` : ""}` },
  ];
  return <div data-title={cveId} className="grid-stack">
    <div className="page-heading"><div><h1>{cveId}</h1>
      <p className="muted">NVD 상태 {item.nvd_status || "-"} · 발행 {timeEl(item.published_at)} · 갱신 {timeEl(item.modified_at)}</p></div>
      <a className="button-link" href={back}>← 취약점 목록</a></div>
    {kev && <section className="kev-banner">
      <div><span className="badge err">CISA KEV</span><strong>{kev.vendor} · {kev.product}</strong></div>
      <p>{kev.vulnerability_name}</p><p>추가일 {kev.date_added} · CISA 조치 기한 {kev.due_date || "없음"} · 랜섬웨어 사용 {kev.ransomware_use || "알 수 없음"}</p>
      <p>{kev.required_action}</p>{kev.notes && <p className="muted">{kev.notes}</p>}
    </section>}
    <div className="request-grid">
      <section className="panel"><h2>취약점 정보</h2><p>{item.description || "설명이 없습니다."}</p>
        <dl className="detail-list">
          <dt>CVSS</dt><dd>{item.cvss_score == null ? "점수 없음" : `${item.cvss_score} · ${item.cvss_severity || ""}`}</dd>
          <dt>취약점 데이터 수정</dt><dd>{timeEl(item.modified_at)}</dd><dt>NVD 수집</dt><dd>{timeEl(item.nvd_fetched_at)}</dd>
        </dl>
        {references.length > 0 ? <details><summary>참고 자료 {references.length}건</summary><ul>
          {references.map((row, index) => <li key={index}><a href={row.url} target="_blank" rel="noopener noreferrer">{row.url}</a>
            {row.source ? ` · ${row.source}` : ""}</li>)}
        </ul></details> : <div className="empty">참고 링크가 없습니다.</div>}
        <details className="raw-json"><summary>NVD CVSS 메트릭과 CPE 적용 조건</summary>
          <pre className="json">{JSON.stringify({ cvss_metrics: item.cvss_metrics, configurations: item.configurations }, null, 2)}</pre></details>
      </section>
      <section className="panel"><h2>제품 영향 판정</h2>
        {matches.length ? matches.map((row) => <article className="match-card" key={productKey(row)}>
          <div className="section-heading"><strong>{row.source === "windows_os" ? `${row.name} · Windows OS` : <a href={`#/software/${enc(row.name)}`}>{row.name} · {row.source} · {row.arch}</a>}</strong>
            <div className="row-actions"><span className="badge neutral">{row.match_source === "osv" ? "OSV 자동 매핑" : row.match_source === "nvd_cpe" ? "Windows NVD CPE 자동 판정" : "수동 판정"}</span>
              {impactBadge(row.impact_status)}</div></div>
          <p>{row.evidence}</p>{row.conditions && <p className="muted">적용 조건: {row.conditions}</p>}
          {row.affected_versions?.length > 0 && <p>영향 확정 버전: {row.affected_versions.join(", ")}</p>}
          {row.needs_review_versions?.length > 0 && <p>확인 필요 버전: {row.needs_review_versions.join(", ")}</p>}
          <p className="muted">근거 갱신 {row.match_source === "osv" ? "OSV 자동 동기화" : row.match_source === "nvd_cpe" ? "NVD CPE 동기화" : row.updated_by} · {timeEl(row.updated_at)} · revision {row.revision}</p>
          {admin && <button type="button" onClick={(event) => setEditor({ match: row, opener: event.currentTarget })}>판정 근거 편집</button>}
        </article>) : <div className="empty">제품 영향 판정이 없습니다. 미평가를 영향 없음으로 간주하지 않습니다.</div>}
        {admin && <button type="button" className="primary" onClick={(event) => setEditor({ match: null, opener: event.currentTarget })}>제품 영향 판정 추가</button>}
      </section>
    </div>
    <section className="panel">
      <SortableGrid frame={{ title: <>설치 호스트 영향 판정 ({installations.length})</>, icon: "hosts", count: null }}
        columns={columns} rows={installations} toolbar={narrowed && <>
          <ScopeChips scope={scope} hostLabel={observed.find((row) => row.host_id === scope.host)?.hostname || scope.host}
            impact={impact && impactLabel(impact)} clear={clearScope} />
          <span className="table-toolbar-result" role="status">설치 {observed.length}건 가운데 {installations.length}건 표시</span>
        </>}
        emptyMessage={observed.length ? "이 범위에 맞는 설치가 없습니다. 범위를 해제하면 모든 설치를 볼 수 있습니다." : "이 CVE와 연결된 관측 설치행이 없습니다."} />
      <p className="table-note">자동 확정은 OSV 배포판 공지와 정확한 설치 버전이 일치한 경우에만 표시합니다. 배포판 결과가 다르거나 버전을 연결하지 못하면 확인 필요로 둡니다.</p>
    </section>
    <SortableGrid frame={{ title: "피드 상태", icon: "cves" }} columns={feeds} rows={item.feed_status || []}
      emptyMessage="피드 수집을 실행하지 않았습니다." />
    {editor && <MatchEditor {...editor} onClose={() => setEditor(null)} searchProducts={searchProducts}
      save={async (payload) => setItem(await saveMatch(payload))} />}
  </div>;
}
