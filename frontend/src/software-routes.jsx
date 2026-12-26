import { assetCols, hostColumn, softwareHref } from "./cells";
import { CollectionGrid } from "./collection-grid";
import { number } from "./labels";
import { ServerFilter } from "./list-controls";
import { enc, hashOf, queryOf, replaceQuery, returnHash, setQuery, withFormat } from "./navigation";
import { api, download, session } from "./session";
import { catalogCriteria, loadSoftwareCatalog, SoftwareInventory } from "./software-inventory";
import { GridSelect, SortableGrid } from "./ui-table";
import { Icon } from "./workspace";

export async function viewSoftware(rest, q) {
  if (rest[0]) return softwareDetail(rest.join("/"), q);
  const initial = catalogCriteria(q);
  const [hosts, initialResult] = await Promise.all([api("/v1/hosts"), loadSoftwareCatalog(initial)]);
  function urlCriteria(criteria) {
    return { ...criteria, page: criteria.page > 1 ? criteria.page : "" };
  }
  return <SoftwareInventory hosts={hosts} initial={initial} initialResult={initialResult}
    replace={(criteria) => replaceQuery("#/software", urlCriteria(criteria))}
    navigate={(criteria) => setQuery("#/software", urlCriteria(criteria))} />;
}

// 담당자에게는 소프트웨어 목록이 없다. 서버의 상세에서만 온다.
const backLink = (back) => <a className="back-link" href={back || (session.assigned ? "#/hosts" : "#/software")}>
  {back ? "← 이전 화면" : session.assigned ? "← 내 서버" : "← 소프트웨어 목록"}</a>;
// 버전을 정한 주소는 그 버전이 설치된 호스트를 연다. 정하지 않았으면 빈 문자열이다.
const hostViewTitle = ({ version, below }) => version ? `버전 ${version} 설치 호스트` : below && `${below} 미만 설치 호스트`;

// 이름이 같아도 출처가 다르면 다른 소프트웨어다. 출처 없이 온 주소는 하나뿐이면 그 출처로 열고, 여럿이면 고르게 한다.
async function softwareDetail(name, q) {
  const base = `#/software/${enc(name)}`;
  const back = returnHash(q);
  const asked = { source: q.get("source") || "", version: q.get("version") || "", below: (q.get("below") || "").trim(), host: q.get("host") || "" };
  if (asked.source && hostViewTitle(asked)) return softwareHosts(name, asked, back);
  const load = async ({ source, host }) => {
    const versions = await api(`/v1/software-versions?${queryOf({ name, host })}`);
    const sources = [...new Set(versions.map((row) => row.source))];
    return { sources, rows: versions.filter((row) => !source || row.source === source)
      .map((row) => ({ ...row, host, shared: !source && sources.length > 1 })) };
  };
  if (!hostViewTitle(asked)) {
    const [hosts, initialResult] = await Promise.all([api("/v1/hosts"), load(asked)]);
    return versionList(name, { base, back, hosts, load, initialResult, initial: { source: asked.source, host: asked.host } });
  }
  const { rows, sources } = await load(asked);
  if (sources.length < 2) return softwareHosts(name, { ...asked, source: sources[0] || "" }, back);
  const columns = [
    { title: "출처", render: (source) => <a className="record-link" href={softwareHref({ source, name }, { ...asked, source, return: back })}>{source}</a> },
    { title: "버전 수", align: "right", render: (source) => number(rows.filter((row) => row.source === source).length) },
  ];
  return <div className="list-workspace" data-title={name}>
    {backLink(back)}
    <div className="page-heading"><h1 className="mono"><Icon name="software" />{name}</h1></div>
    <p className="hint">이름이 같은 소프트웨어가 여러 출처에 있습니다. 출처를 고르면 {hostViewTitle(asked)}를 보여 줍니다.</p>
    <SortableGrid frame={{ title: "출처 선택", icon: "software" }} columns={columns} rows={sources} options={{ fixed: true, rowKey: (source) => source }} />
  </div>;
}

function versionList(name, { base, back, ...collection }) {
  const columns = [
    { title: "버전", mono: true, sort: (row) => row.version,
      render: (row) => <>{row.version
        ? <a className="record-link" href={softwareHref({ source: row.source, name }, { version: row.version, host: row.host, return: location.hash })}>{row.version}</a>
        : <span className="muted">버전 미기록</span>}{row.shared && <span className="muted"> · {row.source}</span>}</> },
    { title: "호스트 수", align: "right", sort: (row) => row.host_count,
      render: (row) => number(row.host_count) },
  ];
  return <CollectionGrid {...collection} documentTitle={name} before={backLink(back)}
    summary={<p className="hint">버전별 설치 호스트 수입니다. 버전을 선택하면 해당 버전이 설치된 호스트를 확인할 수 있습니다. 1:3.0.11처럼 epoch이 붙은 버전은 3.0.11만 적어도 비교합니다.</p>}
    frame={{ title: name, icon: "software", countUnit: "개" }} columns={columns}
    replace={(criteria) => replaceQuery(base, { ...criteria, return: back })}
    options={{ fixed: true, tableClass: "software-version-grid", ariaLabel: `${name} 설치 버전`, rowKey: (row) => JSON.stringify([row.source, row.version]) }}
    filters={(criteria, _go, apply, { sources }) => <>
      {(sources.length > 1 || criteria.source) && <GridSelect label="출처" ariaLabel="출처 필터" value={criteria.source}
        options={[["", "모든 출처"], ...sources.map((source) => [source, source])]} onChange={(source) => apply({ source })} />}
      <ServerFilter hosts={collection.hosts} value={criteria.host} onChange={(host) => apply({ host })} />
      {criteria.source || sources.length < 2
        ? <BelowForm open={(below) => setQuery(base, { source: criteria.source || sources[0], below, host: criteria.host, return: location.hash })} />
        : <span className="hint">출처를 고르면 특정 버전 미만이 설치된 호스트를 찾을 수 있습니다.</span>}
    </>}
    emptyMessage={({ source, host }) => source || host ? "조건에 맞는 설치 버전이 없습니다." : "설치 버전 정보가 없습니다."} />;
}

function BelowForm({ open }) {
  return <form className="grid-inline-form" onSubmit={(event) => {
    event.preventDefault();
    const below = new FormData(event.currentTarget).get("below").trim();
    if (below) open(below);
  }}>
    <label htmlFor="below-version">이 버전 미만 호스트 보기</label>
    <input type="text" id="below-version" name="below" required placeholder="예: 3.0.11" size={14} maxLength={256} />
    <button type="submit">조회</button>
  </form>;
}

async function softwareHosts(name, initial, back) {
  const path = `/v1/software/${enc(name)}`;
  const base = `#/software/${enc(name)}`;
  const [detail, hosts] = await Promise.all([api(`${path}?${queryOf(initial)}`), api("/v1/hosts")]);
  const columns = [
    hostColumn("software"), ...assetCols,
    { title: "버전", mono: true, sort: (r) => r.version, render: (r) => r.version || "-" },
    { title: "아키텍처", sort: (r) => r.arch, render: (r) => r.arch || "-" },
    { title: "출처", sort: (r) => r.source, render: (r) => r.source },
  ];
  const hostCount = new Set(detail.hosts.map((host) => host.host_id)).size;
  return <CollectionGrid documentTitle={name} title={name} titleClass="mono"
    before={<a className="back-link" href={back || hashOf(base, { source: initial.source, host: initial.host })}>← 이전 화면</a>}
    frame={{ title: <>{hostViewTitle(initial)} <span className="list-count">({number(hostCount)})</span></>, icon: "software", count: null }}
    initial={initial} initialResult={{ rows: detail.hosts }} columns={columns}
    navigate={(criteria) => setQuery(base, { ...criteria, return: back })}
    groups={{ label: "소프트웨어", previewTitle: "버전", preview: (items) => items[0].version || "—", showOwners: true }}
    download={() => download(`${path}?${withFormat(queryOf(initial))}`, `${name}-hosts.csv`)}
    summary={<p className="hint">{initial.version ? "선택한" : `${initial.source} 출처에서 ${initial.below}보다 낮은`} 버전이 설치된 호스트입니다. 호스트 행을 펼치면 설치 정보를 확인할 수 있습니다.</p>}
    filters={(criteria, go) => <ServerFilter hosts={hosts} value={criteria.host} onChange={(host) => go({ host })} />} />;
}
