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
      params.set("limit", "10000");
      api(`/v1/software?${params}`).then((rows) => {
        if (!ignore) setResult({ rows, query: term, host: hostId, error: "" });
      }).catch((error) => {
        if (!ignore) setResult({ rows: [], query: term, host: hostId, error: errorMessage(error) });
      });
    }, 250);
    return () => { ignore = true; clearTimeout(timer); };
  }, [query, hostId, result.query, result.host, api, errorMessage, replaceQuery]);

  const columns = [
    { title: "소프트웨어", cls: "pkg-name", icon: "software", sort: (row) => row.name,
      render: (row) => <a className="record-link" href={detailHref(row)}>{row.name}</a> },
    { title: "버전 수", align: "right", sort: (row) => row.version_count,
      render: (row) => row.version_count.toLocaleString("ko-KR") },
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
        <p className="hint">소프트웨어마다 한 번씩 표시합니다. 이름을 선택하면 설치 버전 목록을 볼 수 있습니다.</p>
        <SortableGrid columns={columns} rows={result.rows} sortLabel="소프트웨어 정렬 기준"
          options={{ fixed: true, tableClass: "software-inventory-grid", ariaLabel: "소프트웨어 집계" }}
          emptyMessage="설치된 소프트웨어가 없습니다." />
      </>}
    </GridFrame>
  </div>;
}
