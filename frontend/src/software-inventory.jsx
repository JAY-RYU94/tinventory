import { useEffect, useState } from "react";
import { GridFrame, GridSearch, GridSelect, SortableGrid } from "./ui-table";
import { hostOptions } from "./host-groups";

export function SoftwareInventory({ hosts, initialRows, initialQuery, hostId, api, errorMessage,
  replaceQuery, setQuery, detailHref }) {
  const [query, setSearch] = useState(initialQuery);
  const [result, setResult] = useState({ rows: initialRows, query: initialQuery.trim(), host: hostId, error: "" });

  useEffect(() => {
    if (query.trim() === result.query && result.host === hostId) return;
    let ignore = false;
    const timer = setTimeout(() => {
      const term = query.trim();
      replaceQuery("#/software", { q: term, host: hostId });
      const params = new URLSearchParams();
      if (term) params.set("q", term);
      if (hostId) params.set("host", hostId);
      api(`/v1/software-versions?${params}`).then((rows) => {
        if (!ignore) setResult({ rows, query: term, host: hostId, error: "" });
      }).catch((error) => {
        if (!ignore) setResult({ rows: [], query: term, host: hostId, error: errorMessage(error) });
      });
    }, 250);
    return () => { ignore = true; clearTimeout(timer); };
  }, [query, hostId, result.query, result.host, api, errorMessage, replaceQuery]);

  const columns = [
    { title: "소프트웨어", cls: "pkg-name", icon: "software", sort: (row) => row.name,
      render: (row) => row.version
        ? <a className="record-link" href={detailHref(row)}>{row.name}</a>
        : <span title="설치 버전을 확인할 수 없어 정확한 버전의 호스트를 찾을 수 없습니다.">{row.name}</span> },
    { title: "버전", cls: "pkg-version", mono: true, sort: (row) => row.version,
      render: (row) => row.version || "버전 미기록" },
    { title: "호스트 수", align: "right", sort: (row) => row.host_count,
      render: (row) => row.host_count.toLocaleString("ko-KR") },
  ];
  const toolbar = <>
    <GridSelect label="서버" ariaLabel="서버 필터" value={hostId} options={hostOptions(hosts, hostId)}
      onChange={(host) => setQuery("#/software", { q: query, host })} />
    <GridSearch label="소프트웨어 검색" placeholder="소프트웨어 이름 검색" value={query} onChange={setSearch} />
  </>;

  return <div className="list-workspace">
    <GridFrame as="h1" title="소프트웨어" icon="software" count={result.rows.length} countUnit="개" toolbar={toolbar}>
      {result.error ? <div className="error" role="alert">{result.error}</div> : <>
        <p className="hint">소프트웨어와 버전별 설치 호스트 수입니다. 소프트웨어 이름을 선택하면 같은 버전이 설치된 호스트를 확인할 수 있습니다.</p>
        <SortableGrid columns={columns} rows={result.rows} sortLabel="소프트웨어 정렬 기준"
          options={{ fixed: true, tableClass: "software-inventory-grid", ariaLabel: "버전별 소프트웨어 집계" }}
          emptyMessage="설치된 소프트웨어가 없습니다." />
      </>}
    </GridFrame>
  </div>;
}
