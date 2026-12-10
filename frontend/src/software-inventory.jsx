import { useEffect, useState } from "react";
import { GridFrame, GridSearch, GridSelect, SortableGrid } from "./ui-table";
import { hostOptions } from "./host-groups";

function softwareUrl(name, hostId, version) {
  const params = new URLSearchParams();
  if (hostId) params.set("host", hostId);
  if (version) params.set("version", version);
  const query = params.toString();
  return `/v1/software/${encodeURIComponent(name)}${query ? `?${query}` : ""}`;
}

function SoftwareHosts({ name, version, hostId, api, errorMessage }) {
  const [state, setState] = useState({ loading: true, hosts: [], error: "" });
  const [query, setQuery] = useState("");
  useEffect(() => {
    let ignore = false;
    setState({ loading: true, hosts: [], error: "" });
    api(softwareUrl(name, hostId, version)).then((detail) => {
      if (ignore) return;
      const hosts = version ? detail.hosts : detail.hosts.filter((row) => !row.version);
      setState({ loading: false, hosts, error: "" });
    }).catch((error) => {
      if (!ignore) setState({ loading: false, hosts: [], error: errorMessage(error) });
    });
    return () => { ignore = true; };
  }, [name, version, hostId, api, errorMessage]);

  if (state.loading) return <p className="hint" role="status">호스트 목록을 불러오는 중…</p>;
  if (state.error) return <div className="error" role="alert">호스트 목록을 불러오지 못했습니다: {state.error}</div>;

  const columns = [
    { title: "호스트", icon: "hosts", sort: (row) => row.hostname,
      render: (row) => <a className="record-link" href={`#/hosts/${encodeURIComponent(row.host_id)}`}>{row.hostname || row.host_id}</a> },
    { title: "자산번호", icon: "assets", sort: (row) => row.asset_no,
      render: (row) => row.asset_id ? <a className="record-link" href={`#/assets/${row.asset_id}`}>{row.asset_no}</a> : <span className="muted">미등록</span> },
    { title: "담당자(정/부)", icon: "accounts", sort: (row) => `${row.primary_owner || ""} ${row.secondary_owner || ""}`,
      render: (row) => <span className="asset-owner-cell">
        <span className="asset-owner-line"><span className="asset-owner-label">정</span>
          <span className={row.primary_owner ? "asset-owner-value" : "asset-owner-value muted"}>{row.primary_owner || "미지정"}</span></span>
        <span className="asset-owner-line"><span className="asset-owner-label">부</span>
          <span className={row.secondary_owner ? "asset-owner-value" : "asset-owner-value muted"}>{row.secondary_owner || "미지정"}</span></span>
      </span> },
    { title: "아키텍처", sort: (row) => row.arch, render: (row) => row.arch || "-" },
    { title: "출처", sort: (row) => row.source, render: (row) => row.source },
  ];
  const term = query.trim().toLocaleLowerCase();
  const hosts = state.hosts.filter((row) => !term || [row.hostname, row.host_id, row.asset_no, row.primary_owner,
    row.secondary_owner, row.arch, row.source, row.version].some((value) => String(value || "").toLocaleLowerCase().includes(term)));
  const hostCount = new Set(hosts.map((row) => row.host_id)).size;
  return <SortableGrid frame={{ title: `${name} ${version || "버전 미기록"} 설치 호스트`, icon: "hosts", count: hostCount, countUnit: "대" }}
    columns={columns} rows={hosts}
    toolbar={<GridSearch label={`${name} ${version || "버전 미기록"} 설치 호스트 검색`}
      placeholder="호스트·자산번호·담당자 검색" value={query} onChange={setQuery} />}
    options={{ fixed: true, tableClass: "software-host-grid", ariaLabel: `${name} ${version || "버전 미기록"} 설치 호스트`,
      rowKey: (row) => [row.host_id, row.source, row.arch, row.version].join("\u001f") }}
    emptyMessage={term ? "검색한 호스트가 없습니다." : "이 버전이 설치된 호스트가 없습니다."} />;
}

function SoftwareVersions({ name, hostId, api, errorMessage }) {
  const [state, setState] = useState({ loading: true, versions: [], error: "" });
  const [query, setQuery] = useState("");
  useEffect(() => {
    let ignore = false;
    setState({ loading: true, versions: [], error: "" });
    api(softwareUrl(name, hostId)).then((detail) => {
      if (!ignore) setState({ loading: false, versions: detail.versions, error: "" });
    }).catch((error) => {
      if (!ignore) setState({ loading: false, versions: [], error: errorMessage(error) });
    });
    return () => { ignore = true; };
  }, [name, hostId, api, errorMessage]);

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
      rowKey: (row) => row.version || "__version_unrecorded__",
      renderExpanded: (row) => <SoftwareHosts name={name} version={row.version || ""} hostId={hostId}
        api={api} errorMessage={errorMessage} /> }}
    emptyMessage={term ? "검색한 설치 버전이 없습니다." : "설치 버전 정보가 없습니다."} />;
}

export function SoftwareInventory({ hosts, initialRows, initialQuery, hostId, api, errorMessage,
  replaceQuery, setQuery }) {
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
      render: (row, { expanded, toggle }) => <button type="button" className="row-expand-toggle"
        aria-expanded={expanded} onClick={toggle}>{row.name}</button> },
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
        <p className="hint">소프트웨어를 펼쳐 버전을 확인하고, 버전을 펼쳐 설치 호스트를 확인하세요. 버전·호스트 표 안에서 각각 검색할 수 있습니다.</p>
        <SortableGrid columns={columns} rows={result.rows} sortLabel="소프트웨어 정렬 기준"
          options={{ fixed: true, tableClass: "software-inventory-grid", ariaLabel: "소프트웨어 집계",
            rowKey: (row) => row.name,
            renderExpanded: (row) => <SoftwareVersions name={row.name} hostId={hostId} api={api} errorMessage={errorMessage} /> }}
          emptyMessage="설치된 소프트웨어가 없습니다." />
      </>}
    </GridFrame>
  </div>;
}
