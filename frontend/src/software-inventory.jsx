import { VersionStatus } from "./version-policy";
import { useCallback, useEffect, useState } from "react";
import { CollectionGrid } from "./collection-grid";
import { GridSearch, GridSelect, SortableGrid } from "./ui-table";
import { hashOf, hashOfExact } from "./navigation";
import { hostOptions } from "./host-groups";

const pageSize = 50;
const packageTypes = [["", "전체 유형"], ["application", "설치형 앱"], ["os", "OS 패키지"], ["library", "개발 의존성"]];
const catalogSortKeys = ["name", "versions", "hosts"];
const hostSortKeys = ["hostname", "asset_no", "owners", "arch", "source"];
const sortControl = (criteria, apply) => ({
  value: criteria.sort, onChange: (sort) => apply({ sort, page: 1 }),
});

function pageParams(criteria, keys) {
  const params = new URLSearchParams({ page: criteria.page, page_size: pageSize });
  const [index, direction] = criteria.sort.split(":");
  if (index && keys[Number(index)]) {
    params.set("sort", keys[Number(index)]);
    params.set("direction", direction === "-1" ? "desc" : "asc");
  }
  if (criteria.q.trim()) params.set("q", criteria.q.trim());
  if (criteria.package_type) params.set("package_type", criteria.package_type);
  if (criteria.host) params.set("host", criteria.host);
  return params;
}

export function catalogCriteria(query) {
  const sort = query.get("sort") || "";
  const page = Number(query.get("page") || 1);
  return { q: query.get("q") || "", host: query.get("host") || "",
    package_type: packageTypes.find(([key]) => key === query.get("package_type"))?.[0] || "",
    page: Number.isInteger(page) && page >= 1 && page <= 2147483647 ? page : 1,
    sort: /^[0-2]:(1|-1)$/.test(sort) ? sort : "" };
}

export async function loadSoftwareCatalog(api, criteria) {
  const data = await api(`/v1/software-catalog?${pageParams(criteria, catalogSortKeys)}`);
  return { rows: data.items, total: data.total, page: data.page };
}

function SoftwareHosts({ name, version, hostId, packageType, api, errorMessage }) {
  const initial = { q: "", sort: "", host: hostId, page: 1, package_type: packageType };
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const load = useCallback(async (criteria) => {
    const params = pageParams(criteria, hostSortKeys);
    params.set("name", name);
    params.set("version", version);
    const data = await api(`/v1/software-installations?${params}`);
    return { rows: data.items, total: data.total, count: data.host_count, page: data.page };
  }, [name, version, api]);
  useEffect(() => {
    let ignore = false;
    setResult(null);
    setError("");
    load({ q: "", sort: "", host: hostId, page: 1, package_type: packageType }).then((data) => {
      if (!ignore) setResult(data);
    }).catch((failure) => {
      if (!ignore) setError(errorMessage(failure));
    });
    return () => { ignore = true; };
  }, [load, hostId, packageType, errorMessage]);

  if (error) return <div className="error" role="alert">호스트 목록을 불러오지 못했습니다: {error}</div>;
  if (!result) return <p className="hint" role="status">호스트 목록을 불러오는 중…</p>;

  const columns = [
    { title: "호스트", icon: "hosts", serverSort: true,
      render: (row) => <a className="record-link" href={hashOf(`#/hosts/${encodeURIComponent(row.host_id)}`, {
        section: "software", software_q: name, return: location.hash,
      })}>{row.hostname || row.host_id}</a> },
    { title: "자산번호", icon: "assets", serverSort: true,
      render: (row) => row.asset_id ? <a className="record-link" href={`#/assets/${row.asset_id}`}>{row.asset_no}</a> : <span className="muted">미등록</span> },
    { title: "담당자(정/부)", icon: "accounts", serverSort: true,
      render: (row) => <span className="asset-owner-cell">
        <span className="asset-owner-line"><span className="asset-owner-label">정</span>
          <span className={row.primary_owner ? "asset-owner-value" : "asset-owner-value muted"}>{row.primary_owner || "미지정"}</span></span>
        <span className="asset-owner-line"><span className="asset-owner-label">부</span>
          <span className={row.secondary_owner ? "asset-owner-value" : "asset-owner-value muted"}>{row.secondary_owner || "미지정"}</span></span>
      </span> },
    { title: "아키텍처", serverSort: true, render: (row) => <>{row.arch || "-"}<VersionStatus row={row} /></> },
    { title: "출처", serverSort: true, render: (row) => row.source },
    { title: "취약점", render: (row) => <a href={hashOfExact("#/cves", {
      host: row.host_id, product_source: row.source, product_name: name, product_version: version, product_arch: row.arch || "",
    }, ["product_arch", "product_version"])} aria-label={`${row.hostname} ${name} ${version} 취약점 조회`}>CVE 조회</a> },
  ];
  const title = `${name} ${version || "버전 미기록"} 설치 호스트`;
  return <CollectionGrid frame={{ title, icon: "hosts", countUnit: "대" }}
    columns={columns} initial={initial} initialResult={result} pageSize={pageSize} load={load} sortControl={sortControl}
    sortLabel="설치 호스트 정렬 기준" search={{ label: `${title} 검색`, placeholder: "호스트·자산번호·담당자 검색", maxLength: 200 }}
    options={{ fixed: true, tableClass: "software-host-grid", ariaLabel: `${name} ${version || "버전 미기록"} 설치 호스트`,
      rowKey: (row) => JSON.stringify([row.host_id, row.source, row.arch, row.version]) }}
    emptyMessage="조건에 맞는 설치 호스트가 없습니다." />;
}

function SoftwareVersions({ name, hostId, packageType, api, errorMessage }) {
  const [state, setState] = useState({ loading: true, versions: [], error: "" });
  const [query, setQuery] = useState("");
  useEffect(() => {
    let ignore = false;
    setState({ loading: true, versions: [], error: "" });
    const params = new URLSearchParams({ name });
    if (packageType) params.set("package_type", packageType);
    if (hostId) params.set("host", hostId);
    api(`/v1/software-versions?${params}`).then((versions) => {
      if (!ignore) setState({ loading: false, versions, error: "" });
    }).catch((error) => {
      if (!ignore) setState({ loading: false, versions: [], error: errorMessage(error) });
    });
    return () => { ignore = true; };
  }, [name, hostId, packageType, api, errorMessage]);

  if (state.loading) return <p className="hint" role="status">버전 목록을 불러오는 중…</p>;
  if (state.error) return <div className="error" role="alert">버전 목록을 불러오지 못했습니다: {state.error}</div>;

  const columns = [
    { title: "버전", mono: true, rowHeader: true, sort: (row) => row.version,
      render: (row, { expanded, toggle }) => <button type="button" className="row-expand-toggle"
        aria-expanded={expanded} onClick={toggle}>{row.version || "버전 미기록"}</button> },
    { title: "호스트 수", align: "right", sort: (row) => row.host_count,
      render: (row) => row.host_count.toLocaleString("ko-KR") },
  ];
  const term = query.trim().toLocaleLowerCase();
  const versions = state.versions.filter((row) => !term || String(row.version || "버전 미기록").toLocaleLowerCase().includes(term));
  return <SortableGrid frame={{ title: "설치 버전", icon: "software", count: versions.length, countUnit: "개" }}
    columns={columns} rows={versions}
    toolbar={<GridSearch label={`${name} 설치 버전 검색`} placeholder="설치 버전 검색" value={query} onChange={setQuery} />}
    options={{ fixed: true, tableClass: "software-version-grid", ariaLabel: `${name} 설치 버전`,
      rowKey: (row) => row.version,
      renderExpanded: (row) => <SoftwareHosts name={name} version={row.version || ""} hostId={hostId} packageType={packageType}
        api={api} errorMessage={errorMessage} /> }}
    emptyMessage={term ? "검색한 설치 버전이 없습니다." : "설치 버전 정보가 없습니다."} />;
}

export function SoftwareInventory({ hosts, initialResult, initial, api, errorMessage, replace, navigate }) {
  const load = useCallback((criteria) => loadSoftwareCatalog(api, criteria), [api]);
  const columns = [
    { title: "소프트웨어", cls: "pkg-name", icon: "software", serverSort: true,
      render: (row, { expanded, toggle }) => <button type="button" className="row-expand-toggle"
        aria-expanded={expanded} onClick={toggle}>{row.name}</button> },
    { title: "버전 수", align: "right", serverSort: true,
      render: (row) => row.version_count.toLocaleString("ko-KR") },
    { title: "호스트 수", align: "right", serverSort: true,
      render: (row) => row.host_count.toLocaleString("ko-KR") },
  ];
  return <CollectionGrid frame={{ title: "소프트웨어", icon: "software", countUnit: "개" }}
    columns={columns} initial={initial} initialResult={initialResult} pageSize={pageSize} load={load}
    sortControl={sortControl} sortLabel="소프트웨어 정렬 기준" replace={replace} navigate={navigate}
    search={{ label: "소프트웨어 검색", placeholder: "소프트웨어 이름 검색", maxLength: 200 }}
    filters={(criteria, go) => <>
      <GridSelect label="유형" ariaLabel="소프트웨어 유형" value={criteria.package_type}
        options={packageTypes} onChange={(package_type) => go({ package_type, page: 1 })} />
      <GridSelect label="서버" ariaLabel="서버 필터" value={criteria.host}
      options={hostOptions(hosts, criteria.host)} onChange={(host) => go({ host, page: 1 })} /></>}
    options={{ fixed: true, tableClass: "software-inventory-grid", ariaLabel: "소프트웨어 집계",
      rowKey: (row) => row.name,
      renderExpanded: (row) => <SoftwareVersions name={row.name} hostId={initial.host} packageType={initial.package_type} api={api} errorMessage={errorMessage} /> }}
    emptyMessage="조건에 맞는 소프트웨어가 없습니다." />;
}
