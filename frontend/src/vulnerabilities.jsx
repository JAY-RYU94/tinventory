import { useEffect, useState } from "react";
import { EditorDialog, FormField, FormMessage } from "./form-controls";
import { SortableGrid } from "./ui-table";

const sortFields = ["cve", "score", "kev", "confirmed", "needs_review", "not_affected", "no_observed_match", "modified"];

export const cveSort = (value) => /^[0-7]:(1|-1)$/.test(value) ? value : "";
export const cveSortControl = (criteria, apply) => ({
  value: criteria.sort, onChange: (sort) => apply({ sort, page: 1 }),
});
export function cveParams({ page, sort, host, q, impact, kev }, assigned = false) {
  const params = new URLSearchParams({ page: String(page), page_size: "50" });
  if (host) params.set("host", host);
  if (q?.trim()) params.set("q", q.trim());
  if (impact) params.set("impact", impact);
  if (kev) params.set("kev", "true");
  if (sort) {
    const [index, direction] = sort.split(":");
    params.set("sort", assigned && index === "5" ? "modified" : sortFields[index]);
    params.set("direction", direction === "-1" ? "desc" : "asc");
  }
  return params;
}

export const vulnerabilityOptions = {
  fixed: true, pinFirst: true, wrapClass: "vulnerability-grid", tableClass: "vulnerability-table",
  ariaLabel: "CVE 영향 현황", caption: "CVE 영향 현황",
};

const impacts = [
  ["영향 확인", "confirmed", (row) => row.confirmed_host_count ?? row.host_count],
  ["확인 필요", "review", (row) => row.needs_review_host_count],
  ["영향 없음 판정", "not-affected", (row) => row.not_affected_host_count],
  ["확정 일치 없음", "unmatched", (row) => row.no_observed_match_host_count],
];
const statusKey = { confirmed: "confirmed", review: "needs_review", "not-affected": "not_affected", unmatched: "no_observed_match" };

export function vulnerabilityColumns(detailHref, compactTime, expandable = false, assigned = false) {
  return [
    { title: "CVE", cls: "vulnerability-id", sort: (row) => row.cve_id,
      render: (row, { expanded, toggle }) => expandable
        ? <button type="button" className="row-expand-toggle vulnerability-expand-toggle" aria-expanded={expanded}
          onClick={toggle}>{row.cve_id}</button>
        : <a className="workflow-primary-link" href={detailHref(row)}>{row.cve_id}</a> },
    { title: "심각도", cls: "vulnerability-severity", sort: (row) => row.cvss_score,
      render: (row) => <span className={row.cvss_severity === "CRITICAL" ? "is-urgent" : undefined}>
        {row.cvss_score == null ? "점수 없음" : `${row.cvss_severity || "CVSS"} ${row.cvss_score}`}</span> },
    { title: "KEV", cls: "vulnerability-kev", sort: (row) => Number(!!row.vendor),
      render: (row) => row.vendor ? <span className="is-urgent">CISA KEV</span> : "—" },
    ...(assigned ? impacts.slice(0, 2) : impacts).map(([title, key, countOf]) => ({
      title, cls: `vulnerability-${key}`, sort: countOf, align: "right",
      render: (row) => {
        const count = countOf(row);
        if (count == null) return <span className="tabular-nums" title="이 판정의 집계값을 제공하지 않습니다.">—</span>;
        return Number(count) > 0 ? <a href={detailHref(row, statusKey[key])}
          className={key === "confirmed" ? "workflow-impact-link is-confirmed" : "workflow-impact-link"}>{count}대</a>
          : <span className="tabular-nums">{count}대</span>;
      },
    })),
    { title: "취약점 갱신", cls: "vulnerability-sync", sort: (row) => row.modified_at, render: (row) => compactTime(row.modified_at) },
  ];
}

export const feedNames = { cisa_kev: "CISA KEV", nvd: "NVD", osv: "OSV 자동 매핑", nvd_cpe: "Windows NVD CPE 자동 판정" };

function feedVersion(feed) {
  if (feed.source === "nvd" && feed.data_version) {
    try {
      const cursor = JSON.parse(feed.data_version);
      if (cursor.window_start && cursor.window_end) {
        const progress = cursor.total_results == null ? "" : ` · ${cursor.synced}/${cursor.total_results}건`;
        return `수정일 기준 ${cursor.window_start.slice(0, 10)} ~ ${cursor.window_end.slice(0, 10)} (UTC)${progress}`;
      }
    } catch { /* 예전 버전은 문자열을 그대로 표시한다. */ }
  }
  return `데이터 버전 ${feed.data_version || "-"}`;
}

export function FeedNotice({ feeds }) {
  if (!feeds) return null;
  const incomplete = Object.entries(feedNames).flatMap(([source, name]) => {
    const row = feeds.find((feed) => feed.source === source);
    if (row?.state === "ok") return [];
    const state = row?.state === "failed" ? "실패" : row?.state === "partial" ? "일부 완료" : "미동기화";
    const last = row?.last_success_at ? ` (마지막 성공 ${new Date(row.last_success_at).toLocaleString("ko-KR", { timeZone: "Asia/Seoul" })} KST)` : "";
    return [`${name} ${state}${last}`];
  });
  if (!incomplete.length) return null;
  return <p className="feed-caution" role="status"><strong>판정 자료 확인 필요</strong>
    {feeds.length ? incomplete.join(" · ") : "피드 동기화 전입니다. 표시된 건수는 저장된 판정만 반영합니다."}</p>;
}

export function FeedStatus({ feeds, time }) {
  const states = { ok: "완료", failed: "실패", partial: "일부 완료" };
  return <div className="feed-grid">{feeds.length ? feeds.map((feed) => <div className="feed-status" key={feed.source}>
      <strong>{feedNames[feed.source] || feed.source}</strong>
      <span className={`badge ${feed.state === "ok" ? "ok" : feed.state === "failed" ? "err" : "warn"}`}>
        {states[feed.state] || feed.state}</span>
      <span>항목 {feed.records} · {feedVersion(feed)}</span>
      <span>마지막 성공 {time(feed.last_success_at)} · 시도 {time(feed.last_attempt_at)}</span>
      {feed.last_error && <span className="error-text">{feed.last_error}</span>}
    </div>) : <div className="empty">피드 동기화를 실행하지 않았습니다.</div>}</div>;
}

export function FeedDetails({ feeds, time }) {
  return <details className="feed-details"><summary>KEV·NVD·OSV·Windows 판정 상태</summary>
    <FeedStatus feeds={feeds} time={time} />
  </details>;
}

export function FeedSyncButton({ sync, refresh, notify, errorMessage }) {
  const [busy, setBusy] = useState(false);
  return <button className="primary" type="button" disabled={!sync || busy} onClick={async () => {
    setBusy(true);
    notify("");
    try {
      const { feeds } = await sync();
      await refresh();
      const failed = feeds.filter((feed) => feed.state === "failed");
      if (failed.length) {
        const failedNames = failed.map((feed) => feedNames[feed.source] || feed.source).join(", ");
        notify(`${failedNames} 동기화에 실패했습니다. 마지막 성공 데이터는 유지됩니다.`, "alert");
      } else if (feeds.some((feed) => feed.state === "partial")) {
        notify("일부 NVD 항목을 동기화했습니다. 다음 NVD 페이지를 가져오려면 다시 실행하세요.");
      } else {
        notify(`${feeds.map((feed) => feedNames[feed.source] || feed.source).join(" · ")} 피드를 동기화했습니다.`);
      }
    } catch (failure) { notify(errorMessage(failure), "alert"); }
    finally { setBusy(false); }
  }}>{busy ? "피드 동기화 중…" : "피드 동기화"}</button>;
}

const productKey = (product) => [product.source, product.name, product.arch || ""].join("\u001f");
const fallbackStatus = { affected_confirmed: "confirmed", needs_review: "needs_review", not_affected: "not_affected" };

function MatchEditor({ match, opener, onClose, searchProducts, save, errorMessage }) {
  const [query, setQuery] = useState(match?.name || "");
  const [products, setProducts] = useState(match ? [match] : []);
  const [product, setProduct] = useState(match ? productKey(match) : "");
  const [state, setState] = useState(match?.status || "needs_review");
  const [versions, setVersions] = useState(() => (match?.affected_versions || []).join(", "));
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(!match);
  const [message, setMessage] = useState({});
  useEffect(() => {
    if (match) return;
    let ignore = false;
    setLoading(true);
    const timer = setTimeout(() => {
      searchProducts(query.trim()).then((rows) => {
        if (ignore) return;
        setProducts(rows);
        setProduct((value) => rows.some((row) => productKey(row) === value) ? value : rows.length ? productKey(rows[0]) : "");
        setLoading(false);
        setMessage({});
      }).catch((failure) => {
        if (ignore) return;
        setProducts([]);
        setLoading(false);
        setMessage({ error: errorMessage(failure) });
      });
    }, 250);
    return () => { ignore = true; clearTimeout(timer); };
  }, [match, query, searchProducts, errorMessage]);
  return <EditorDialog title={match ? "CVE 제품 영향 판정 편집" : "CVE 제품 영향 판정 추가"} opener={opener} busy={busy} onClose={onClose}>
    {(close) => <form className="form" onSubmit={async (event) => {
      event.preventDefault();
      if (loading || busy || !product) return;
      const data = new FormData(event.currentTarget);
      const [source, name, arch] = product.split("\u001f");
      const affectedVersions = state === "affected_confirmed"
        ? [...new Set(versions.split(",").map((value) => value.trim()).filter(Boolean))] : [];
      setBusy(true);
      setMessage({});
      try {
        await save({ source, name, arch, status: state, evidence: data.get("evidence").trim(), conditions: data.get("conditions").trim(),
          affected_versions: affectedVersions, expected_revision: match?.revision ?? null });
        close("saved");
      } catch (failure) { setMessage({ error: errorMessage(failure), conflict: failure.status === 409 }); }
      finally { setBusy(false); }
    }}>
      <FormField label="제품 검색"><input type="search" aria-label="영향 제품 검색" disabled={!!match} placeholder="패키지명 검색"
        value={query} onChange={(event) => setQuery(event.target.value)} /></FormField>
      <FormField label="설치 제품"><select required aria-label="영향 제품" disabled={!!match} value={product} onChange={(event) => setProduct(event.target.value)}>
        {!products.length && <option value="">{loading ? "제품을 불러오는 중…" : "조건에 맞는 제품이 없습니다."}</option>}
        {products.map((row) => <option key={productKey(row)} value={productKey(row)}>{row.product_name || row.name} · {row.source} · {row.arch || "-"}</option>)}
      </select></FormField>
      <FormField label="판정"><select value={state} onChange={(event) => setState(event.target.value)}>
        <option value="needs_review">확인 필요</option><option value="affected_confirmed">영향 확인</option>
        <option value="not_affected">영향 없음 판정</option>
      </select></FormField>
      {state !== "affected_confirmed" && <p className="hint full">저장 시점에 이 제품에 설치된 버전에만 적용됩니다. 이후 추가되는 버전에는 적용되지 않습니다.</p>}
      <FormField label="근거"><textarea name="evidence" required minLength={8} maxLength={2000} rows={4}
        placeholder="공식 보안 공지, CVE 적용 조건, 패키지 공급자 확인 등 근거" defaultValue={match?.evidence || ""} /></FormField>
      <FormField label="적용 조건"><textarea name="conditions" maxLength={1000} rows={2}
        placeholder="제품·빌드·환경·완화 조건" defaultValue={match?.conditions || ""} /></FormField>
      {state === "affected_confirmed" && <FormField label="영향 확정 버전" hint="설치 행과 정확히 일치하는 버전만 확정에 사용합니다.">
        <textarea name="versions" rows={3} placeholder="정확한 설치 버전을 쉼표로 입력" value={versions} onChange={(event) => setVersions(event.target.value)} />
      </FormField>}
      <div className="full"><FormMessage message={message} />
        {message.conflict && <button type="button" onClick={() => location.reload()}>입력을 버리고 최신 판정 불러오기</button>}
      </div>
      <div className="dialog-actions full">
        <button type="button" disabled={busy} onClick={() => close()}>취소</button>
        <button type="submit" className="primary" disabled={loading || busy || message.conflict}>판정 저장</button>
      </div>
    </form>}
  </EditorDialog>;
}

function impactBadge(status, impactLabel) {
  const tone = status === "confirmed" ? "err" : status === "needs_review" ? "warn" : "neutral";
  return <span className={`badge ${tone}`}>{impactLabel(status)}</span>;
}

function KernelState({ row }) {
  if (!row.kernel_release) return null;
  const label = row.is_running_kernel == null ? "실행 커널 미확인" :
    row.is_running_kernel ? "실행 커널과 릴리스 일치" : "다른 커널 실행 중";
  return <div className="muted">{label} · {row.kernel_release}</div>;
}

function VulnerabilityHosts({ rows, impactLabel, owners, time, assetLink }) {
  const columns = [
    { title: "호스트", icon: "hosts", sort: (row) => row.hostname,
      render: (row) => <><a href={`#/hosts/${encodeURIComponent(row.host_id)}`}>{row.hostname || row.host_id}</a>
        <KernelState row={row} /></> },
    { title: "자산번호", icon: "assets", sort: (row) => row.asset_no,
      render: (row) => row.asset_id ? assetLink(row) : <span className="muted">미등록</span> },
    { title: "영향 판정", sort: (row) => row.impact_status, render: (row) => impactBadge(row.impact_status, impactLabel) },
    { title: "담당자(정/부)", icon: "accounts", sort: (row) => `${row.primary_owner || ""} ${row.secondary_owner || ""}`,
      render: owners },
    { title: "마지막 수집", sort: (row) => row.last_snapshot_at, render: (row) => time(row.last_snapshot_at || row.last_seen) },
  ];
  return <SortableGrid frame={{ title: "영향 호스트", icon: "hosts", count: new Set(rows.map((row) => row.host_id)).size, countUnit: "대" }}
    columns={columns} rows={rows}
    options={{ fixed: true, tableClass: "vulnerability-host-grid", ariaLabel: "영향 확인 또는 검토가 필요한 호스트",
      rowKey: (row) => [row.host_id, row.source, row.name, row.arch, row.version, row.impact_status].join("\u001f") }}
    emptyMessage="영향 호스트가 없습니다." />;
}

function VulnerabilityVersions({ product, impactLabel, owners, time, assetLink }) {
  const versionsByKey = new Map();
  for (const row of product.installations) {
    const key = `${row.version || ""}\u001f${row.impact_status}`;
    if (!versionsByKey.has(key)) versionsByKey.set(key, { key, version: row.version || "", impact_status: row.impact_status, hosts: [] });
    versionsByKey.get(key).hosts.push(row);
  }
  const versions = [...versionsByKey.values()];
  const columns = [
    { title: "설치 버전", mono: true, rowHeader: true, sort: (row) => row.version,
      render: (row, { expanded, toggle }) => <button type="button" className="row-expand-toggle"
        aria-expanded={expanded} onClick={toggle}>{row.version || "버전 미기록"}</button> },
    { title: "영향 판정", sort: (row) => row.impact_status, render: (row) => impactBadge(row.impact_status, impactLabel) },
    { title: "호스트 수", align: "right", sort: (row) => new Set(row.hosts.map((host) => host.host_id)).size,
      render: (row) => `${new Set(row.hosts.map((host) => host.host_id)).size.toLocaleString("ko-KR")}대` },
  ];
  return <SortableGrid frame={{ title: `${product.name} 설치 버전`, icon: "software", count: versions.length, countUnit: "개" }}
    columns={columns} rows={versions}
    options={{ fixed: true, tableClass: "vulnerability-version-grid", ariaLabel: `${product.name} 영향 설치 버전`,
      rowKey: (row) => row.key,
      renderExpanded: (row) => <VulnerabilityHosts rows={row.hosts} impactLabel={impactLabel} owners={owners}
        time={time} assetLink={assetLink} /> }}
    emptyMessage="영향 설치 버전이 없습니다." />;
}

function VulnerabilityProducts({ rows, impactLabel, owners, time, assetLink }) {
  const productsByKey = new Map();
  for (const row of rows) {
    const key = productKey({ source: row.source, name: row.name, arch: row.arch });
    if (!productsByKey.has(key)) productsByKey.set(key, { key, name: row.name, source: row.source, arch: row.arch, installations: [] });
    productsByKey.get(key).installations.push(row);
  }
  const products = [...productsByKey.values()];
  const columns = [
    { title: "소프트웨어", icon: "software", rowHeader: true, sort: (row) => row.name,
      render: (row, { expanded, toggle }) => <button type="button" className="row-expand-toggle"
        aria-expanded={expanded} onClick={toggle}>{row.name}</button> },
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
      renderExpanded: (row) => <VulnerabilityVersions product={row} impactLabel={impactLabel} owners={owners}
        time={time} assetLink={assetLink} /> }}
    emptyMessage="영향 확인 또는 검토가 필요한 설치 제품이 없습니다." />;
}

const scopeFields = { host: "host_id", product_source: "source", product_name: "name", product_arch: "arch", product_version: "version" };

function scopedInstallations(matches, scope) {
  const impact = scope.get("impact");
  return matches.flatMap((match) => (match.observed_installations || match.installations || []).map((row) => ({
    ...row, name: row.name || row.product_name || match.name, product_name: row.product_name || row.name || match.name,
    source: row.source || match.source, arch: row.arch ?? match.arch,
    impact_status: row.impact_status || fallbackStatus[match.status] || "not_assessed",
    evidence: row.evidence || row.advisories || (["not_assessed", "no_observed_match"].includes(row.impact_status) ? ""
      : row.match_source && row.match_source !== match.match_source ? feedNames[row.match_source] : match.evidence),
  }))).filter((row) => (!impact || (impact === "affected"
      ? ["confirmed", "needs_review"].includes(row.impact_status) : row.impact_status === impact)) &&
    Object.entries(scopeFields).every(([query, key]) => !scope.has(query) || String(row[key] ?? "") === scope.get(query)));
}

export function VulnerabilityExpansion({ cveId, api, errorMessage, impactLabel, owners, time, assetLink, detailHref, scope }) {
  const [state, setState] = useState({ loading: true, item: null, error: "" });
  useEffect(() => {
    let ignore = false;
    setState({ loading: true, item: null, error: "" });
    api(`/v1/vulnerabilities/${encodeURIComponent(cveId)}`).then((item) => {
      if (!ignore) setState({ loading: false, item, error: "" });
    }).catch((failure) => {
      if (!ignore) setState({ loading: false, item: null, error: errorMessage(failure) });
    });
    return () => { ignore = true; };
  }, [cveId, api, errorMessage]);

  if (state.loading) return <p className="hint" role="status">설치 제품과 영향 호스트를 불러오는 중…</p>;
  if (state.error) return <div className="error" role="alert">영향 정보를 불러오지 못했습니다: {state.error}</div>;
  const rows = scopedInstallations(state.item.matches || [], scope);
  const confirmedHosts = new Set(rows.filter((row) => row.impact_status === "confirmed").map((row) => row.host_id)).size;
  const reviewHosts = new Set(rows.filter((row) => row.impact_status === "needs_review").map((row) => row.host_id)).size;
  return <div className="vulnerability-drilldown">
    <div className="vulnerability-drilldown-heading">
      <p><strong>{confirmedHosts}대 영향 확인</strong><span>{reviewHosts}대 확인 필요</span></p>
      <a className="button-link" href={detailHref}>CVE 전체 상세 보기</a>
    </div>
    <div className="drilldown-products">
      <VulnerabilityProducts rows={rows} impactLabel={impactLabel} owners={owners} time={time} assetLink={assetLink} />
    </div>
    <ul className="drilldown-installations">{rows.slice(0, 50).map((row) =>
      <li key={JSON.stringify([row.host_id, row.source, row.name, row.arch, row.version])}>
        <div><a href={`#/hosts/${encodeURIComponent(row.host_id)}`}>{row.hostname || row.host_id}</a>
          {impactBadge(row.impact_status, impactLabel)}</div>
        <strong>{row.name} · {row.version || "버전 미기록"}</strong>
        <KernelState row={row} />
        <span>{row.os_name || row.source} · {row.arch || "—"}</span>
        <div>{row.asset_no && assetLink(row)}{owners(row)}</div>
      </li>)}
      {!rows.length && <li>현재 조건에 맞는 설치 기록이 없습니다.</li>}
      {rows.length > 50 && <li><a href={detailHref}>전체 설치 {rows.length}건 보기</a></li>}
    </ul>
  </div>;
}

export function VulnerabilityDetail({ cveId, initial, back, scope, admin, assigned, time, impactLabel, owners, assetLink,
  searchProducts, saveMatch, errorMessage }) {
  const [item, setItem] = useState(initial);
  const [editor, setEditor] = useState(null);
  const matches = item.matches || [];
  const references = item.references || [];
  const kev = item.kev;
  const stamp = time;
  const installations = scopedInstallations(matches, scope);
  const impact = (key) => <span className={`badge ${key === "confirmed" ? "err" : key === "needs_review" ? "warn" : key === "not_affected" ? "ok" : "neutral"}`}>{impactLabel(key)}</span>;
  const columns = [
    { title: "호스트", sort: (row) => row.hostname, render: (row) => <a href={`#/hosts/${encodeURIComponent(row.host_id)}`}>{row.hostname || row.host_id}</a> },
    { title: "자산번호", render: (row) => row.asset_no ? assetLink(row) : "미등록" },
    { title: "영향 판정", sort: (row) => row.impact_status, render: (row) => impact(row.impact_status) },
    { title: "소프트웨어 · 설치 버전", render: (row) => <>{row.product_name || row.name || "제품명 미기록"} · {row.version || "버전 미기록"}
        <KernelState row={row} /></> },
    { title: "담당자(정/부)", render: owners },
    { title: "마지막 수집", sort: (row) => row.last_snapshot_at, render: (row) => time(row.last_snapshot_at || row.last_seen) },
    { title: "근거", render: (row) => row.evidence ? <details className="evidence-disclosure"><summary>근거 보기</summary><p>{row.evidence}</p>
        <p className="muted">{[row.os_name, row.os_build, row.source_name, row.source_version].filter(Boolean).join(" · ")}</p>
        {row.assessed_at && <p>{feedNames[row.match_source] || "수동 판정"} · {time(row.assessed_at)}</p>}</details>
      : <span className="muted">근거 미기록</span> },
  ];
  const feeds = [
    { title: "출처", render: (row) => row.source },
    { title: "상태", render: (row) => <span className={`badge ${row.state === "ok" ? "ok" : row.state === "failed" ? "err" : "warn"}`}>{row.state}</span> },
    { title: "마지막 성공", render: (row) => time(row.last_success_at) },
    { title: "마지막 시도", render: (row) => time(row.last_attempt_at) },
    { title: "데이터 버전 / 오류", render: (row) => `${feedVersion(row)}${row.last_error ? ` · ${row.last_error}` : ""}` },
  ];
  return <div data-title={cveId} className="grid-stack">
    <div className="page-heading"><div><h1>{cveId}</h1>
      <p className="muted">NVD 상태 {item.nvd_status || "-"} · 발행 {stamp(item.published_at)} · 갱신 {stamp(item.modified_at)}</p></div>
      <a className="button-link" href={back}>← 취약점 목록</a></div>
    {kev && <section className="kev-banner">
      <div><span className="badge err">CISA KEV</span><strong>{kev.vendor} · {kev.product}</strong></div>
      <p>{kev.vulnerability_name}</p><p>추가일 {kev.date_added} · CISA 조치 기한 {kev.due_date || "없음"} · 랜섬웨어 사용 {kev.ransomware_use || "알 수 없음"}</p>
      <p>{kev.required_action}</p>{kev.notes && <p className="muted">{kev.notes}</p>}
    </section>}
    <FeedNotice feeds={item.feed_status} />
    <div className="request-grid">
      <section className="panel"><h2>취약점 정보</h2><p>{item.description || "설명이 없습니다."}</p>
        <dl className="detail-list">
          <dt>CVSS</dt><dd>{item.cvss_score == null ? "점수 없음" : `${item.cvss_score} · ${item.cvss_severity || ""}`}</dd>
          <dt>취약점 데이터 수정</dt><dd>{stamp(item.modified_at)}</dd><dt>NVD 수집</dt><dd>{stamp(item.nvd_fetched_at)}</dd>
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
          <div className="section-heading"><strong>{row.source === "windows_os" ? `${row.name} · Windows OS` : <a href={`#/software/${encodeURIComponent(row.name)}`}>{row.name} · {row.source} · {row.arch}</a>}</strong>
            <div className="row-actions"><span className="badge neutral">{feedNames[row.match_source] || "수동 판정"}</span>
              {impact(fallbackStatus[row.status] || "not_affected")}</div></div>
          {row.evidence && <p>{row.evidence}</p>}{row.conditions && <p className="muted">적용 조건: {row.conditions}</p>}
          {row.affected_versions?.length > 0 && <p>영향 확정 버전: {row.affected_versions.join(", ")}</p>}
          {row.not_affected_versions?.length > 0 && <p>영향 없음 판정 버전 {row.not_affected_versions.join(", ")}</p>}
          {row.needs_review_versions?.length > 0 && <p>확인 필요 버전: {row.needs_review_versions.join(", ")}</p>}
          <p className="muted">근거 갱신 {row.match_source === "osv" ? "OSV 자동 동기화" : row.match_source === "nvd_cpe" ? "NVD CPE 동기화" : row.updated_by || "수동 판정"} · {stamp(row.updated_at)}{row.revision && ` · 수정 ${row.revision}회`}</p>
          {admin && <button type="button" onClick={(event) => setEditor({ match: row, opener: event.currentTarget })}>판정 근거 편집</button>}
        </article>) : <div className="empty">제품 영향 판정이 없습니다. 미평가를 영향 없음으로 간주하지 않습니다.</div>}
        {admin && <button type="button" className="primary" onClick={(event) => setEditor({ match: null, opener: event.currentTarget })}>제품 영향 판정 추가</button>}
      </section>
    </div>
    <section className="panel">
      <SortableGrid frame={{ title: <>설치 호스트 영향 판정 ({installations.length})</>, icon: "hosts", count: null }}
        columns={columns} rows={installations} options={{ tableClass: "installation-impact-table" }} emptyMessage={scope.get("impact") ? "선택한 판정의 설치행이 없습니다." : "이 CVE와 연결된 관측 설치행이 없습니다."} />
      {(scope.has("host") || scope.has("product_name")) && <p className="muted">{[
        scope.has("host") ? `호스트 ${scope.get("host")}` : "",
        scope.has("product_name") ? `제품 ${scope.get("product_name")} ${scope.get("product_version") || "(버전 미기록)"}` : "",
        scope.get("impact") ? impactLabel(scope.get("impact")) : "",
      ].filter(Boolean).join(" · ")}</p>}
      <p className="table-note">자동 확정은 OSV 배포판 공지와 정확한 설치 버전이 일치한 경우에만 표시합니다. 배포판 결과가 다르거나 버전을 연결하지 못하면 확인 필요로 둡니다.</p>
    </section>
    {!assigned && <SortableGrid frame={{ title: "피드 상태", icon: "cves" }} columns={feeds} rows={item.feed_status || []}
      emptyMessage="피드 수집을 실행하지 않았습니다." />}
    {editor && <MatchEditor {...editor} onClose={() => setEditor(null)} searchProducts={searchProducts} errorMessage={errorMessage}
      save={async (payload) => setItem(await saveMatch(payload))} />}
  </div>;
}
