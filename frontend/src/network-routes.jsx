import { createRef } from "react";
import { assetCols, link } from "./cells";
import { CollectionGrid } from "./collection-grid";
import { IpRangesManager } from "./ip-ranges";
import { exposureCell } from "./labels";
import { ServerFilter, ViewTabs } from "./list-controls";
import { enc, replaceQuery, setQuery, withFormat } from "./navigation";
import { expandedServers } from "./screen-state";
import { api, download, isAdmin } from "./session";
import { GridSelect, GridToggle } from "./ui-table";

const netTabs = (active) => <ViewTabs label="네트워크 보기" active={active} links={[
  ["ips", "IP·MAC", "#/network"], ["ports", "열린 포트", "#/network/ports"],
]} />;

export async function viewNetwork(rest, q, alive) {
  if (rest[0] === "ports") return rest[2] ? portDetail(rest[1], rest[2], q) : portsView(q, alive);
  return ipsView(q, alive);
}

async function ipsView(q) {
  const base = "#/network";
  const initial = { q: q.get("q") || "", host: q.get("host") || "", conflicts: q.get("conflicts") ? "1" : "" };
  const params = ({ q: term, host, conflicts }) => {
    const result = new URLSearchParams();
    if (term.trim()) result.set("q", term.trim());
    if (host) result.set("host", host);
    if (conflicts) result.set("conflicts", "true");
    return result;
  };
  const load = async (criteria) => ({ rows: await api(`/v1/network/ips?${params(criteria)}`) });
  const [initialResult, hosts] = await Promise.all([load(initial), api("/v1/hosts")]);
  const toggleRef = createRef();
  const columns = [
    { title: "IP", mono: true, sort: (r) => r.cidr, render: (r) => r.cidr },
    { title: "지역", sort: (r) => r.region, render: (r) => r.region
      ? <span title={`${r.region_cidr} 대역`}>{r.region}</span> : <span className="muted">미지정</span> },
    { title: "호스트", sort: (r) => r.hostname, render: (r) => <a href={`#/hosts/${enc(r.host_id)}`}>{r.hostname}</a> },
    ...assetCols,
    { title: "인터페이스", mono: true, sort: (r) => r.interface, render: (r) => r.interface },
    { title: "MAC", mono: true, sort: (r) => r.mac, render: (r) => r.mac || "-" },
    { title: "상태", sort: (r) => r.state, render: (r) => <span className={`badge ${r.state === "up" ? "ok" : ""}`}>
      {r.state === "up" || r.state === "down" ? r.state : "?"}</span> },
    { title: "", srTitle: "충돌", sort: (r) => Number(!!r.duplicate), desc: true,
      render: (r) => r.duplicate && <span className="badge err">IP 충돌</span> },
  ];
  const preview = (items) => {
    const duplicate = items.find((item) => item.duplicate);
    return <>{(duplicate || items[0]).cidr}{duplicate && <span className="badge err">IP 충돌</span>}</>;
  };
  const actions = ({ refresh, notify }) => isAdmin() && <IpRangesManager api={api} refresh={refresh} notify={notify} />;
  return <CollectionGrid title="네트워크" tabs={netTabs("ips")} frame={{ title: "호스트별 IP·MAC", icon: "network", actions }}
    initial={initial} initialResult={initialResult} columns={columns}
    groups={{ expandedServers, label: "네트워크 주소", previewTitle: "IP 주소", preview }}
    load={load} replace={(criteria) => replaceQuery(base, criteria)} navigate={(criteria) => setQuery(base, criteria)}
    download={(criteria) => download(`/v1/network/ips?${withFormat(params(criteria))}`, "ips.csv")}
    search={{ label: "IP·MAC 검색", placeholder: "IP·지역명·MAC·호스트·인터페이스 검색" }}
    filters={(criteria, go, apply) => <>
      <ServerFilter hosts={hosts} value={criteria.host} onChange={(host) => go({ host })} />
      <GridToggle label="충돌만" checked={!!criteria.conflicts} inputRef={toggleRef}
        onChange={(checked) => apply({ conflicts: checked ? "1" : "" })} />
    </>}
    notice={(rows, criteria, apply) => {
      const duplicates = [...new Set(rows.filter((r) => r.duplicate).map((r) => r.ip))];
      if (!duplicates.length) return null;
      return <div className="notice conflict-notice">
        <strong>IP 충돌 {duplicates.length}건</strong>
        <span>여러 호스트가 사용 중인 주소 · {duplicates.slice(0, 5).join(", ")}{duplicates.length > 5 ? " …" : ""}</span>
        {!criteria.conflicts && <button type="button" onClick={() => {
          apply({ conflicts: "1" });
          toggleRef.current?.focus();
        }}>충돌 호스트 보기</button>}
      </div>;
    }} />;
}

function listeningColumns() {
  return [
    { title: "포트", mono: true, sort: (r) => r.port, render: (r) => link(`${r.proto}/${r.port}`, `#/network/ports/${r.proto}/${r.port}?host=${enc(r.host_id)}`) },
    { title: "호스트", sort: (r) => r.hostname, render: (r) => link(r.hostname, `#/hosts/${enc(r.host_id)}`) },
    ...assetCols,
    { title: "서비스", sort: (r) => r.service, render: (r) => r.service || "-" },
    { title: "바인딩", mono: true, sort: (r) => r.bind, render: (r) => r.bind },
    { title: "노출", sort: (r) => r.exposure, render: exposureCell },
  ];
}

async function portsView(q) {
  const base = "#/network/ports";
  const initial = { proto: q.get("proto") || "", exposure: q.get("exposure") || "", notable: q.get("notable") || "", q: q.get("q") || "", host: q.get("host") || "" };
  const params = (criteria) => {
    const result = new URLSearchParams();
    for (const key of ["proto", "exposure", "host"]) if (criteria[key]) result.set(key, criteria[key]);
    if (criteria.notable) result.set("notable", "true");
    if (criteria.q.trim()) result.set("q", criteria.q.trim());
    return result;
  };
  const load = async (criteria) => ({ rows: await api(`/v1/network/listening?${params(criteria)}`) });
  const [initialResult, hosts] = await Promise.all([load(initial), api("/v1/hosts")]);
  const preview = (items) => items.slice(0, 2).map((row) => `${row.service || row.proto}/${row.port}`).join(", ");
  return <CollectionGrid title="네트워크" tabs={netTabs("ports")} frame={{ title: "호스트별 열린 포트", icon: "network" }}
    initial={initial} initialResult={initialResult} columns={listeningColumns()}
    groups={{ expandedServers, label: "열린 포트", previewTitle: "서비스 · 포트", preview }}
    load={load} replace={(criteria) => replaceQuery(base, criteria)} navigate={(criteria) => setQuery(base, criteria)}
    download={(criteria) => download(`/v1/network/listening?${withFormat(params(criteria))}`, "listening-ports.csv")}
    search={{ label: "포트·서비스 검색", placeholder: "포트·서비스 검색 (예: 22, ssh)" }}
    filters={(criteria, go) => <>
      <ServerFilter hosts={hosts} value={criteria.host} onChange={(host) => go({ host })} />
      <GridSelect label="프로토콜" ariaLabel="프로토콜 필터" value={criteria.proto} onChange={(proto) => go({ proto })}
        options={[["", "tcp·udp"], ["tcp", "tcp"], ["udp", "udp"]]} />
      <GridSelect label="노출" ariaLabel="노출 필터" value={criteria.exposure} onChange={(exposure) => go({ exposure })}
        options={[["", "모든 바인딩"], ["exposed", "외부 바인딩(루프백 제외)"], ["any", "모든 인터페이스(0.0.0.0/::)"], ["specific", "특정 주소"], ["loopback", "로컬 전용"]]} />
      <GridToggle label="주의 포트만" checked={!!criteria.notable} onChange={(notable) => go({ notable: notable ? "1" : "" })} />
    </>}
    after={<p className="hint">노출은 바인딩 주소 기준입니다. 방화벽 규칙은 반영되지 않습니다.</p>} />;
}

async function portDetail(proto, port, q) {
  const host = q.get("host") || "";
  const params = new URLSearchParams({ proto, port });
  if (host) params.set("host", host);
  const [rows, hosts] = await Promise.all([api(`/v1/network/listening?${params}`), api("/v1/hosts")]);
  const base = `#/network/ports/${enc(proto)}/${enc(port)}`;
  const key = `${proto}/${port}`;
  const back = `#/network/ports${host ? `?host=${enc(host)}` : ""}`;
  return <CollectionGrid before={<a className="back-link" href={back}>← 포트 목록</a>}
    title={rows[0]?.service ? `${key} · ${rows[0].service}` : key} titleClass="mono" documentTitle={key}
    frame={{ title: "호스트별 열린 포트", icon: "network" }} initial={{ host }} initialResult={{ rows }}
    columns={listeningColumns()} groups={{ label: "열린 포트", expandedServers }}
    navigate={(criteria) => setQuery(base, criteria)}
    download={() => download(`/v1/network/listening?${withFormat(params)}`, `ports-${proto}-${port}.csv`)}
    filters={(criteria, go) => <ServerFilter hosts={hosts} value={criteria.host} onChange={(value) => go({ host: value })} />} />;
}
