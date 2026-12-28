import { useCallback, useState } from "react";
import { hostLink, ownerLines } from "./cells";
import { CollectionGrid } from "./collection-grid";
import { number } from "./labels";
import { Lazy } from "./lazy";
import { LazyCollectionGrid } from "./lazy-grid";
import { ServerFilter } from "./list-controls";
import { hashOf, optionFrom, pageNumber, queryOf } from "./navigation";
import { serverSortControl, sortFrom } from "./server-sort";
import { api } from "./session";
import { expandCell, GridSearch, GridSelect, SortableGrid } from "./ui-table";
import { VersionStatus } from "./version-policy";
import { installationScope, PRODUCT_SCOPE } from "./vulnerabilities";

const pageSize = 50;
const packageTypes = [["", "전체 유형"], ["application", "설치형 앱"], ["os", "OS 패키지"], ["library", "개발 의존성"]];
const catalogColumns = [
  // 이름이 같아도 출처가 다르면 다른 소프트웨어라 행이 따로 있다. 그런 이름에만 출처를 함께 적는다.
  { title: "소프트웨어", cls: "pkg-name", icon: "software", serverSort: "name",
    render: expandCell((row) => <>{row.name}{row.source_count > 1 && <span className="muted"> · {row.source}</span>}</>) },
  { title: "버전 수", align: "right", serverSort: "versions", render: (row) => number(row.version_count) },
  { title: "호스트 수", align: "right", serverSort: "hosts", render: (row) => number(row.host_count) },
];
const hostColumns = (name) => [
  { title: "호스트", icon: "hosts", serverSort: "hostname",
    render: (row) => hostLink(row, { section: "software", software_q: name, cls: "record-link" }) },
  { title: "자산번호", icon: "assets", serverSort: "asset_no",
    render: (row) => row.asset_id ? <a className="record-link" href={`#/assets/${row.asset_id}`}>{row.asset_no}</a> : <span className="muted">미등록</span> },
  { title: "담당자(정/부)", icon: "accounts", serverSort: "owners", render: ownerLines },
  { title: "아키텍처", serverSort: "arch", render: (row) => <>{row.arch || "-"}<VersionStatus row={row} /></> },
  { title: "출처", serverSort: "source", render: (row) => row.source },
  { title: "취약점", render: (row) => <a href={hashOf("#/cves", installationScope(row.host_id, { ...row, name }), PRODUCT_SCOPE)}
    aria-label={`${row.hostname} ${name} ${row.version} 취약점 조회`}>CVE 조회</a> },
];

const pageParams = (criteria) => queryOf({ ...criteria, q: criteria.q.trim(), page_size: pageSize });

export const catalogCriteria = (query) => ({
  q: query.get("q") || "", package_type: optionFrom(query, "package_type", packageTypes), host: query.get("host") || "",
  ...sortFrom(query, catalogColumns), page: pageNumber(query),
});

export async function loadSoftwareCatalog(criteria) {
  const data = await api(`/v1/software-catalog?${pageParams(criteria)}`);
  return { rows: data.items, total: data.total, page: data.page };
}

function SoftwareHosts({ product: { source, name }, version, scope }) {
  const load = useCallback(async (criteria) => {
    const params = pageParams({ ...criteria, name, source });
    params.set("version", version); // 버전을 기록하지 않은 설치는 빈 값으로 찾는다
    const data = await api(`/v1/software-installations?${params}`);
    return { rows: data.items, total: data.total, count: data.host_count, page: data.page };
  }, [source, name, version]);
  const [initial] = useState({ q: "", ...scope, sort: "", direction: "", page: 1 });
  const columns = hostColumns(name);
  const title = `${name} ${version || "버전 미기록"} 설치 호스트`;
  return <LazyCollectionGrid what="호스트 목록을" frame={{ title, icon: "hosts", countUnit: "대" }}
    columns={columns} initial={initial} pageSize={pageSize} load={load}
    sortControl={serverSortControl(columns)} sortLabel="설치 호스트 정렬 기준"
    search={{ label: `${title} 검색`, placeholder: "호스트·자산번호·담당자 검색" }}
    options={{ fixed: true, tableClass: "software-host-grid", ariaLabel: title, rowKey: (row) => JSON.stringify([row.host_id, row.arch]) }}
    emptyMessage="조건에 맞는 설치 호스트가 없습니다." />;
}

// scope 는 목록에 건 유형과 서버다. 펼친 버전과 호스트도 같은 조건으로 센다.
function SoftwareVersions({ product, scope }) {
  const { source, name } = product;
  const { host, package_type } = scope;
  const load = useCallback(() => api(`/v1/software-versions?${queryOf({ name, source, host, package_type })}`), [source, name, host, package_type]);
  return <Lazy what="버전 목록을" load={load}>{(versions) => <VersionGrid product={product} scope={scope} installed={versions} />}</Lazy>;
}

function VersionGrid({ product, scope, installed }) {
  const [query, setQuery] = useState("");
  const columns = [
    { title: "버전", mono: true, rowHeader: true, sort: (row) => row.version,
      render: expandCell((row) => row.version || "버전 미기록") },
    { title: "호스트 수", align: "right", sort: (row) => row.host_count,
      render: (row) => number(row.host_count) },
  ];
  const term = query.trim().toLocaleLowerCase();
  const versions = installed.filter((row) => !term || String(row.version || "버전 미기록").toLocaleLowerCase().includes(term));
  return <SortableGrid frame={{ title: "설치 버전", icon: "software", count: versions.length, countUnit: "개" }}
    columns={columns} rows={versions}
    toolbar={<GridSearch label={`${product.name} 설치 버전 검색`} placeholder="설치 버전 검색" value={query} onChange={setQuery} />}
    options={{ fixed: true, tableClass: "software-version-grid", ariaLabel: `${product.name} 설치 버전`,
      rowKey: (row) => row.version,
      renderExpanded: (row) => <SoftwareHosts product={product} version={row.version || ""} scope={scope} /> }}
    emptyMessage={term ? "검색한 설치 버전이 없습니다." : "설치 버전 정보가 없습니다."} />;
}

export function SoftwareInventory({ hosts, initialResult, initial, replace, navigate }) {
  const { host, package_type } = initial;
  return <CollectionGrid frame={{ title: "소프트웨어", icon: "software", countUnit: "개" }}
    columns={catalogColumns} initial={initial} initialResult={initialResult} pageSize={pageSize} load={loadSoftwareCatalog}
    sortControl={serverSortControl(catalogColumns)} sortLabel="소프트웨어 정렬 기준" replace={replace} navigate={navigate}
    search={{ label: "소프트웨어 검색", placeholder: "소프트웨어 이름 검색" }}
    filters={(criteria, go) => <>
      <GridSelect label="유형" ariaLabel="소프트웨어 유형" value={criteria.package_type} options={packageTypes}
        onChange={(value) => go({ package_type: value, page: 1 })} />
      <ServerFilter hosts={hosts} value={criteria.host} onChange={(value) => go({ host: value, page: 1 })} />
    </>}
    options={{ fixed: true, tableClass: "software-inventory-grid", ariaLabel: "소프트웨어 집계",
      rowKey: (row) => JSON.stringify([row.source, row.name]),
      renderExpanded: (row) => <SoftwareVersions product={row} scope={{ host, package_type }} /> }}
    emptyMessage="조건에 맞는 소프트웨어가 없습니다." />;
}
