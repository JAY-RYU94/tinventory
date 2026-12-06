import { useEffect, useState } from "react";
import { GridFrame, GridSearch, GridSelect, HostGroupSort, SortableGrid } from "./ui-table";
import { HostGroups, hostOptions, orderGroups } from "./host-groups";
const packageColumns = [
  { title: "패키지", cls: "pkg-name", icon: "software", sort: (p) => p.name,
    render: (p) => <a className="record-link" href={`#/software/${encodeURIComponent(p.name)}?host=${encodeURIComponent(p.hostId)}`}>{p.name}</a> },
  { title: "버전", cls: "pkg-version", mono: true, sort: (p) => p.version, render: (p) => p.version || "—" },
  { title: "아키텍처", cls: "pkg-arch", sort: (p) => p.arch, render: (p) => p.arch || "—" },
  { title: "출처", cls: "pkg-source", sort: (p) => p.source, render: (p) => p.source || "—" },
];

function PackageList({ host, query, api, errorMessage, active }) {
  const [result, setResult] = useState({ packages: null, error: "" });
  const [source, setSource] = useState("");
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let ignore = false;
    api(`/v1/hosts/${encodeURIComponent(host.host_id)}`)
      .then((details) => {
        if (!ignore) setResult({ packages: details.packages.map((p) => ({ ...p, hostId: host.host_id })), error: "" });
      })
      .catch((error) => {
        if (!ignore) setResult({ packages: null, error: errorMessage(error, "불러오지 못했습니다. 접었다 다시 펼쳐 재시도하세요.") });
      });
    return () => { ignore = true; };
  }, [api, errorMessage, host.host_id, attempt]);
  useEffect(() => {
    if (active && result.error) {
      setResult({ packages: null, error: "" });
      setAttempt((value) => value + 1);
    }
  }, [active]); // A failed request is retried on the next expansion.
  if (result.error) return <div className="error" role="alert">{result.error}</div>;
  if (!result.packages) return <p role="status">불러오는 중…</p>;

  const matches = result.packages.filter((p) => p.name.toLowerCase().includes(query.toLowerCase()));
  const sources = [...new Set(matches.map((p) => p.source).filter(Boolean))].sort();
  const rows = source && sources.includes(source) ? matches.filter((p) => p.source === source) : matches;
  const name = host.hostname || host.host_id;
  const hostLink = <a href={`#/hosts/${encodeURIComponent(host.host_id)}?section=software`}
    title={`서버 ID: ${host.host_id}`}>호스트 상세</a>;
  const sourceFilter = sources.length > 1 && <GridSelect label="출처" ariaLabel="패키지 출처 필터"
    options={[["", "전체"], ...sources.map((value) => [value, value])]}
    value={sources.includes(source) ? source : ""} onChange={setSource} />;
  return <section aria-label={`${name} 패키지 목록`}><SortableGrid
    frame={{ title: "설치 패키지", icon: "software", actions: hostLink, countLabel: "표시된 패키지 수" }}
    columns={packageColumns} rows={rows} toolbar={sourceFilter} sortLabel="패키지 정렬 기준"
    options={{ fixed: true, tableClass: "package-grid", ariaLabel: `${name} 설치 패키지` }}
    emptyMessage="표시할 패키지가 없습니다." /></section>;
}

export function SoftwareInventory({ hosts, initialRows, initialQuery, hostId, api, errorMessage, expandedServers, replaceQuery, setQuery }) {
  const [query, setSearch] = useState(initialQuery);
  const [result, setResult] = useState({ rows: initialRows, query: initialQuery.trim(), error: "" });
  const [sort, setSort] = useState("");
  useEffect(() => {
    if (query === initialQuery && result.query === initialQuery.trim()) return;
    let ignore = false;
    const timer = setTimeout(() => {
      const term = query.trim();
      replaceQuery("#/software", { q: term, host: hostId });
      const params = new URLSearchParams();
      if (term) params.set("q", term);
      if (hostId) params.set("host", hostId);
      api(`/v1/software-hosts?${params}`).then((rows) => {
        if (!ignore) setResult({ rows, query: term, error: "" });
      }).catch((error) => {
        if (!ignore) setResult({ rows: [], query: term, error: errorMessage(error) });
      });
    }, 250);
    return () => { ignore = true; clearTimeout(timer); };
  }, [query, initialQuery, hostId, api, errorMessage, replaceQuery]);

  const entries = result.rows.map((host) => ({ host, count: host.package_count, preview: host.asset_no || "미등록" }));
  const toolbar = <>
    <HostGroupSort value={sort} onChange={setSort} />
    <GridSelect label="서버" ariaLabel="서버 필터" value={hostId} options={hostOptions(hosts, hostId)}
      onChange={(host) => setQuery("#/software", { q: query, host })} />
    <GridSearch label="패키지 이름 검색" placeholder="패키지 이름 검색" value={query} onChange={setSearch} />
  </>;
  return <div className="list-workspace">
    <GridFrame as="h1" title="소프트웨어" icon="software" count={entries.length} countUnit="대" toolbar={toolbar}>
      {result.error ? <div className="error" role="alert">{result.error}</div> :
        <HostGroups entries={orderGroups(entries, sort)} label="패키지 수" previewTitle="자산번호" expandedServers={expandedServers}
          renderGroup={({ host }, open, opened) => opened && <PackageList host={host} active={open}
            query={result.query} api={api} errorMessage={errorMessage} />} />}
    </GridFrame>
  </div>;
}
