import { useCallback, useEffect, useState } from "react";
import { hostLink, ownerLines } from "./cells";
import { CollectionGrid } from "./collection-grid";
import { ServerFilter } from "./list-controls";
import { api, errMsg } from "./session";
import { GridSearch, SortableGrid } from "./ui-table";

const pageSize = 50;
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
  if (criteria.host) params.set("host", criteria.host);
  return params;
}

export function catalogCriteria(query) {
  const sort = query.get("sort") || "";
  const page = Number(query.get("page") || 1);
  return { q: query.get("q") || "", host: query.get("host") || "",
    page: Number.isInteger(page) && page >= 1 && page <= 2147483647 ? page : 1,
    sort: /^[0-2]:(1|-1)$/.test(sort) ? sort : "" };
}

export async function loadSoftwareCatalog(criteria) {
  const data = await api(`/v1/software-catalog?${pageParams(criteria, catalogSortKeys)}`);
  return { rows: data.items, total: data.total, page: data.page };
}

function SoftwareHosts({ name, version, hostId }) {
  const initial = { q: "", sort: "", host: hostId, page: 1 };
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const load = useCallback(async (criteria) => {
    const params = pageParams(criteria, hostSortKeys);
    params.set("name", name);
    params.set("version", version);
    const data = await api(`/v1/software-installations?${params}`);
    return { rows: data.items, total: data.total, count: data.host_count, page: data.page };
  }, [name, version]);
  useEffect(() => {
    let ignore = false;
    setResult(null);
    setError("");
    load({ q: "", sort: "", host: hostId, page: 1 }).then((data) => {
      if (!ignore) setResult(data);
    }).catch((failure) => {
      if (!ignore) setError(errMsg(failure));
    });
    return () => { ignore = true; };
  }, [load, hostId]);

  if (error) return <div className="error" role="alert">호스트 목록을 불러오지 못했습니다: {error}</div>;
  if (!result) return <p className="hint" role="status">호스트 목록을 불러오는 중…</p>;

  const columns = [
    { title: "호스트", icon: "hosts", serverSort: true, render: (row) => hostLink(row, "record-link") },
    { title: "자산번호", icon: "assets", serverSort: true,
      render: (row) => row.asset_id ? <a className="record-link" href={`#/assets/${row.asset_id}`}>{row.asset_no}</a> : <span className="muted">미등록</span> },
    { title: "담당자(정/부)", icon: "accounts", serverSort: true, render: ownerLines },
    { title: "아키텍처", serverSort: true, render: (row) => row.arch || "-" },
    { title: "출처", serverSort: true, render: (row) => row.source },
  ];
  const title = `${name} ${version || "버전 미기록"} 설치 호스트`;
  return <CollectionGrid frame={{ title, icon: "hosts", countUnit: "대" }}
    columns={columns} initial={initial} initialResult={result} pageSize={pageSize} load={load} sortControl={sortControl}
    sortLabel="설치 호스트 정렬 기준" search={{ label: `${title} 검색`, placeholder: "호스트·자산번호·담당자 검색", maxLength: 200 }}
    options={{ fixed: true, tableClass: "software-host-grid", ariaLabel: `${name} ${version || "버전 미기록"} 설치 호스트`,
      rowKey: (row) => JSON.stringify([row.host_id, row.source, row.arch, row.version]) }}
    emptyMessage="조건에 맞는 설치 호스트가 없습니다." />;
}

function SoftwareVersions({ name, hostId }) {
  const [state, setState] = useState({ loading: true, versions: [], error: "" });
  const [query, setQuery] = useState("");
  useEffect(() => {
    let ignore = false;
    setState({ loading: true, versions: [], error: "" });
    const params = new URLSearchParams({ name });
    if (hostId) params.set("host", hostId);
    api(`/v1/software-versions?${params}`).then((versions) => {
      if (!ignore) setState({ loading: false, versions, error: "" });
    }).catch((error) => {
      if (!ignore) setState({ loading: false, versions: [], error: errMsg(error) });
    });
    return () => { ignore = true; };
  }, [name, hostId]);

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
      renderExpanded: (row) => <SoftwareHosts name={name} version={row.version || ""} hostId={hostId} /> }}
    emptyMessage={term ? "검색한 설치 버전이 없습니다." : "설치 버전 정보가 없습니다."} />;
}

export function SoftwareInventory({ hosts, initialResult, initial, replace, navigate }) {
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
    columns={columns} initial={initial} initialResult={initialResult} pageSize={pageSize} load={loadSoftwareCatalog}
    sortControl={sortControl} sortLabel="소프트웨어 정렬 기준" replace={replace} navigate={navigate}
    search={{ label: "소프트웨어 검색", placeholder: "소프트웨어 이름 검색", maxLength: 200 }}
    filters={(criteria, go) => <ServerFilter hosts={hosts} value={criteria.host} onChange={(host) => go({ host, page: 1 })} />}
    options={{ fixed: true, tableClass: "software-inventory-grid", ariaLabel: "소프트웨어 집계",
      rowKey: (row) => row.name,
      renderExpanded: (row) => <SoftwareVersions name={row.name} hostId={initial.host} /> }}
    emptyMessage="조건에 맞는 소프트웨어가 없습니다." />;
}
