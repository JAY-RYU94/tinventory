import { CollectionGrid } from "./collection-grid";
import { hashOf, replaceQuery, returnHash, setQuery, withFormat } from "./navigation";
import { catalogCriteria, loadSoftwareCatalog, SoftwareInventory } from "./software-inventory";
import { GridFrame, SortableGrid } from "./ui-table";

const enc = encodeURIComponent;

export function createSoftwareView({ api, download, errMsg, assetCols, expandedServers, ServerFilter, assignedOnly }) {
  async function viewSoftware(rest, q) {
    if (rest[0]) return softwareDetail(rest.join("/"), q);
    const initial = catalogCriteria(q);
    const [hosts, initialResult] = await Promise.all([api("/v1/hosts"), loadSoftwareCatalog(api, initial)]);
    function urlCriteria(criteria) {
      return { ...criteria, page: criteria.page > 1 ? criteria.page : "" };
    }
    return <SoftwareInventory hosts={hosts} initial={initial} initialResult={initialResult} api={api}
      errorMessage={errMsg} replace={(criteria) => replaceQuery("#/software", urlCriteria(criteria))}
      navigate={(criteria) => setQuery("#/software", urlCriteria(criteria))} />;
  }

  async function softwareDetail(name, q) {
    const initial = { version: q.get("version") || "", below: (q.get("below") || "").trim(), host: q.get("host") || "" };
    const explicitReturn = returnHash(q);
    const path = `/v1/software/${enc(name)}`;
    const base = `#/software/${enc(name)}`;
    const params = () => new URLSearchParams(Object.entries(initial).filter(([, value]) => value));
    const softwareList = explicitReturn || (assignedOnly() ? "#/hosts" : `#/software${initial.host ? `?host=${enc(initial.host)}` : ""}`);
    const versionList = hashOf(base, { host: initial.host, return: softwareList });
    const navigate = (criteria) => setQuery(base, { ...criteria, ...(explicitReturn ? { return: explicitReturn } : {}) });
    if (!initial.version && !initial.below) {
      const versionParams = new URLSearchParams({ name });
      if (initial.host) versionParams.set("host", initial.host);
      const versions = await api(`/v1/software-versions?${versionParams}`);
      const versionColumns = [
        { title: "버전", mono: true, sort: (row) => row.version,
          render: (row) => row.version
            ? <a className="record-link" href={hashOf(base, {
              version: row.version, host: initial.host, return: versionList,
            })}>{row.version}</a>
            : <span className="muted">버전 미기록</span> },
        { title: "호스트 수", align: "right", sort: (row) => row.host_count,
          render: (row) => row.host_count.toLocaleString("ko-KR") },
      ];
      return <div className="list-workspace" data-title={name}>
        <a className="back-link" href={softwareList}>← {assignedOnly() ? "내 서버" : "소프트웨어 목록"}</a>
        <GridFrame as="h1" title={name} icon="software" count={versions.length} countUnit="개">
          <p className="hint">버전별 설치 호스트 수입니다. 버전을 선택하면 해당 버전이 설치된 호스트를 확인할 수 있습니다.</p>
          <form className="grid-inline-form" onSubmit={(event) => {
            event.preventDefault();
            const below = new FormData(event.currentTarget).get("below").trim();
            if (below) setQuery(base, { below, host: initial.host, return: versionList });
          }}>
            <label htmlFor="below-version">이 버전 미만 호스트 보기</label>
            <input type="text" id="below-version" name="below" placeholder="예: 3.0.11" size={14} />
            <button type="submit">조회</button>
          </form>
          <SortableGrid columns={versionColumns} rows={versions}
            options={{ fixed: true, tableClass: "software-version-grid", ariaLabel: `${name} 설치 버전` }}
            emptyMessage="설치 버전 정보가 없습니다." />
        </GridFrame>
      </div>;
    }

    const [detail, hosts] = await Promise.all([api(`${path}?${params()}`), api("/v1/hosts")]);
    const back = explicitReturn || versionList;
    const columns = [
      { title: "호스트", sort: (r) => r.hostname, render: (r) => <a href={`#/hosts/${enc(r.host_id)}`}>{r.hostname}</a> },
      ...assetCols,
      { title: "버전", mono: true, sort: (r) => r.version, render: (r) => r.version || "-" },
      { title: "아키텍처", sort: (r) => r.arch, render: (r) => r.arch || "-" },
      { title: "출처", sort: (r) => r.source, render: (r) => r.source },
    ];
    const hostCount = new Set(detail.hosts.map((host) => host.host_id)).size;
    const hostViewTitle = initial.version ? `버전 ${initial.version} 설치 호스트` : `${initial.below} 미만 설치 호스트`;
    return <CollectionGrid documentTitle={name} title={name} titleClass="mono" before={<a className="back-link" href={back}>← 이전 화면</a>}
      frame={{ title: <>{hostViewTitle} <span className="list-count">({hostCount})</span></>, icon: "software", count: null }}
      initial={initial} initialResult={{ rows: detail.hosts }} columns={columns} navigate={navigate}
      groups={{ expandedServers, label: "소프트웨어", previewTitle: "버전", preview: (items) => items[0].version || "—", showOwners: true }}
      download={() => download(`${path}?${withFormat(params())}`, `${name}-hosts.csv`)}
      summary={<p className="hint">선택한 버전이 설치된 호스트입니다. 호스트 행을 펼치면 설치 정보를 확인할 수 있습니다.</p>}
      filters={(criteria, go) => <ServerFilter hosts={hosts} value={criteria.host} onChange={(host) => go({ host })} />} />;
  }

  return viewSoftware;
}
