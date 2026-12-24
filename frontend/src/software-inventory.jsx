import { useCallback, useEffect, useState } from "react";
import { hostLink, ownerLines } from "./cells";
import { CollectionGrid } from "./collection-grid";
import { ServerFilter } from "./list-controls";
import { pageNumber } from "./navigation";
import { serverSortControl, sortFrom } from "./server-sort";
import { api, errMsg } from "./session";
import { expandCell, GridSearch, GridSelect, SortableGrid } from "./ui-table";

const pageSize = 50;
const catalogColumns = [
  { title: "소프트웨어", cls: "pkg-name", icon: "software", serverSort: "name", render: expandCell((row) => row.name) },
  { title: "출처", serverSort: "source", render: (row) => row.source },
  { title: "버전 수", align: "right", serverSort: "versions", render: (row) => row.version_count.toLocaleString("ko-KR") },
  { title: "호스트 수", align: "right", serverSort: "hosts", render: (row) => row.host_count.toLocaleString("ko-KR") },
];
const hostColumns = [
  { title: "호스트", icon: "hosts", serverSort: "hostname", render: (row) => hostLink(row, "record-link") },
  { title: "자산번호", icon: "assets", serverSort: "asset_no",
    render: (row) => row.asset_id ? <a className="record-link" href={`#/assets/${row.asset_id}`}>{row.asset_no}</a> : <span className="muted">미등록</span> },
  { title: "담당자(정/부)", icon: "accounts", serverSort: "owners", render: ownerLines },
  { title: "아키텍처", serverSort: "arch", render: (row) => row.arch || "-" },
];

const pageParams = (criteria) => new URLSearchParams(
  Object.entries({ ...criteria, q: criteria.q.trim(), page_size: pageSize }).filter(([, value]) => value));

export const catalogCriteria = (query) => ({
  q: query.get("q") || "", source: query.get("source") || "", host: query.get("host") || "",
  ...sortFrom(query, catalogColumns), page: pageNumber(query),
});

export async function loadSoftwareCatalog(criteria) {
  const data = await api(`/v1/software-catalog?${pageParams(criteria)}`);
  return { rows: data.items, total: data.total, page: data.page, sources: data.sources };
}

function SoftwareHosts({ product: { source, name }, version, hostId }) {
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const load = useCallback(async (criteria) => {
    const params = pageParams({ ...criteria, name, source });
    params.set("version", version); // 버전을 기록하지 않은 설치는 빈 값으로 찾는다
    const data = await api(`/v1/software-installations?${params}`);
    return { rows: data.items, total: data.total, count: data.host_count, page: data.page };
  }, [source, name, version]);
  const [initial] = useState({ q: "", host: hostId, sort: "", direction: "", page: 1 });
  useEffect(() => {
    let ignore = false;
    load(initial).then((data) => {
      if (!ignore) setResult(data);
    }).catch((failure) => {
      if (!ignore) setError(errMsg(failure));
    });
    return () => { ignore = true; };
  }, [load, initial]);

  if (error) return <div className="error" role="alert">호스트 목록을 불러오지 못했습니다: {error}</div>;
  if (!result) return <p className="hint" role="status">호스트 목록을 불러오는 중…</p>;

  const title = `${name} ${version || "버전 미기록"} 설치 호스트`;
  return <CollectionGrid frame={{ title, icon: "hosts", countUnit: "대" }}
    columns={hostColumns} initial={initial} initialResult={result} pageSize={pageSize} load={load}
    sortControl={serverSortControl(hostColumns)} sortLabel="설치 호스트 정렬 기준"
    search={{ label: `${title} 검색`, placeholder: "호스트·자산번호·담당자 검색", maxLength: 200 }}
    options={{ fixed: true, tableClass: "software-host-grid", ariaLabel: title, rowKey: (row) => JSON.stringify([row.host_id, row.arch]) }}
    emptyMessage="조건에 맞는 설치 호스트가 없습니다." />;
}

function SoftwareVersions({ product, hostId }) {
  const { source, name } = product;
  const [state, setState] = useState({ loading: true, versions: [], error: "" });
  const [query, setQuery] = useState("");
  useEffect(() => {
    let ignore = false;
    const params = new URLSearchParams({ name, source });
    if (hostId) params.set("host", hostId);
    api(`/v1/software-versions?${params}`).then((versions) => {
      if (!ignore) setState({ loading: false, versions, error: "" });
    }).catch((error) => {
      if (!ignore) setState({ loading: false, versions: [], error: errMsg(error) });
    });
    return () => { ignore = true; };
  }, [source, name, hostId]);

  if (state.loading) return <p className="hint" role="status">버전 목록을 불러오는 중…</p>;
  if (state.error) return <div className="error" role="alert">버전 목록을 불러오지 못했습니다: {state.error}</div>;

  const columns = [
    { title: "버전", mono: true, rowHeader: true, sort: (row) => row.version,
      render: expandCell((row) => row.version || "버전 미기록") },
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
      renderExpanded: (row) => <SoftwareHosts product={product} version={row.version || ""} hostId={hostId} /> }}
    emptyMessage={term ? "검색한 설치 버전이 없습니다." : "설치 버전 정보가 없습니다."} />;
}

export function SoftwareInventory({ hosts, initialResult, initial, replace, navigate }) {
  return <CollectionGrid frame={{ title: "소프트웨어", icon: "software", countUnit: "개" }}
    columns={catalogColumns} initial={initial} initialResult={initialResult} pageSize={pageSize} load={loadSoftwareCatalog}
    sortControl={serverSortControl(catalogColumns)} sortLabel="소프트웨어 정렬 기준" replace={replace} navigate={navigate}
    search={{ label: "소프트웨어 검색", placeholder: "소프트웨어 이름 검색", maxLength: 200 }}
    filters={(criteria, go, apply, result) => <>
      <GridSelect label="출처" ariaLabel="출처 필터" value={criteria.source}
        options={[["", "모든 출처"], ...Object.entries(result.sources).map(([source, count]) => [source, `${source} (${count.toLocaleString("ko-KR")})`])]}
        onChange={(source) => apply({ source, page: 1 })} />
      <ServerFilter hosts={hosts} value={criteria.host} onChange={(host) => go({ host, page: 1 })} />
    </>}
    options={{ fixed: true, tableClass: "software-inventory-grid", ariaLabel: "소프트웨어 집계",
      rowKey: (row) => JSON.stringify([row.source, row.name]),
      renderExpanded: (row) => <SoftwareVersions product={row} hostId={initial.host} /> }}
    emptyMessage="조건에 맞는 소프트웨어가 없습니다." />;
}
