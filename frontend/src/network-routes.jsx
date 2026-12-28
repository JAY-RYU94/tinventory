import { createRef } from "react";
import { assetCols, hostColumn, interfaceName, interfaceState, link } from "./cells";
import { CollectionGrid } from "./collection-grid";
import { IpRangesManager } from "./ip-ranges";
import { exposureCell, number } from "./labels";
import { ServerFilter, ViewTabs } from "./list-controls";
import { enc, optionFrom, replaceQuery, setQuery, withFormat } from "./navigation";
import { api, download, isAdmin } from "./session";
import { GridSelect, GridToggle } from "./ui-table";

const netTabs = (active) => <ViewTabs label="네트워크 보기" active={active} links={[
  ["ips", "IP·MAC", "#/network"], ["ports", "열린 포트", "#/network/ports"],
]} />;

export async function viewNetwork(rest, q) {
  if (rest[0] === "ports") return rest[2] ? portDetail(rest[1], rest[2], q) : portsView(q);
  return ipsView(q);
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
      ? <span title={`${r.region_cidr} 대역`}>{r.region}</span> : <span className="muted">{r.internal ? "-" : "미지정"}</span> },
    hostColumn("network"), ...assetCols,
    { title: "인터페이스", mono: true, sort: (r) => r.interface, render: (r) => interfaceName(r.interface, r.internal) },
    { title: "MAC", mono: true, sort: (r) => r.mac, render: (r) => r.mac || "-" },
    { title: "상태", sort: (r) => r.state, render: (r) => interfaceState(r.state) },
    { title: "", srTitle: "충돌", sort: (r) => Number(!!r.duplicate), desc: true,
      render: (r) => r.duplicate && <span className="badge err">IP 충돌</span> },
  ];
  const preview = (items) => {
    const duplicate = items.find((item) => item.duplicate);
    const shown = duplicate || items.find((item) => !item.internal) || items[0];
    return <>{shown.cidr}{duplicate && <span className="badge err">IP 충돌</span>}</>;
  };
  const actions = ({ refresh, notify }) => isAdmin() && <IpRangesManager refresh={refresh} notify={notify} />;
  return <CollectionGrid title="네트워크" tabs={netTabs("ips")} frame={{ title: "호스트별 IP·MAC", icon: "network", actions }}
    initial={initial} initialResult={initialResult} columns={columns}
    groups={{ label: "네트워크 주소", previewTitle: "IP 주소", preview }}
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
        <strong>IP 충돌 {number(duplicates.length)}건</strong>
        <span>여러 호스트가 사용 중인 주소 · {duplicates.slice(0, 5).join(", ")}{duplicates.length > 5 ? " …" : ""}</span>
        {!criteria.conflicts && <button type="button" onClick={() => {
          apply({ conflicts: "1" });
          toggleRef.current?.focus();
        }}>충돌 호스트 보기</button>}
      </div>;
    }}
    after={({ rows }) => rows.some((r) => r.internal) && <p className="hint">
      ‘내부용’은 docker0 처럼 서버 안에서만 쓰는 장치의 주소입니다. 여러 서버가 같은 값을 쓰는 것이 정상이라 IP 충돌로 세지 않습니다.
    </p>} />;
}

function listeningColumns() {
  return [
    { title: "포트", mono: true, sort: (r) => r.port, render: (r) => link(`${r.proto}/${r.port}`, `#/network/ports/${r.proto}/${r.port}?host=${enc(r.host_id)}`) },
    hostColumn("network"), ...assetCols,
    { title: "서비스", sort: (r) => r.service, render: (r) => r.service || "-" },
    { title: "바인딩", mono: true, sort: (r) => r.bind, render: (r) => r.bind },
    { title: "노출", sort: (r) => r.exposure, render: exposureCell },
  ];
}

function portNames(ports) {
  const names = ports.slice(0, 2).map(({ service, proto, port }) => `${service || proto}/${port}`).join(", ");
  return ports.length > 2 ? `${names} 외 ${number(ports.length - 2)}개` : names;
}

const protocols = [["", "tcp·udp"], ["tcp", "tcp"], ["udp", "udp"]];
const exposures = [["", "모든 바인딩"], ["exposed", "외부 바인딩(루프백 제외)"], ["any", "모든 인터페이스(0.0.0.0/::)"], ["specific", "특정 주소"], ["loopback", "로컬 전용"]];

async function portsView(q) {
  const base = "#/network/ports";
  const initial = { proto: optionFrom(q, "proto", protocols), exposure: optionFrom(q, "exposure", exposures), notable: q.get("notable") ? "1" : "",
    q: q.get("q") || "", host: q.get("host") || "" };
  const params = (criteria) => {
    const result = new URLSearchParams();
    for (const key of ["proto", "exposure", "host"]) if (criteria[key]) result.set(key, criteria[key]);
    if (criteria.notable) result.set("notable", "true");
    if (criteria.q.trim()) result.set("q", criteria.q.trim());
    return result;
  };
  // 서버마다의 수만 먼저 받는다. 모든 서버의 포트는 서버 5,000대에서 45MB 다.
  const load = async (criteria) => {
    const rows = await api(`/v1/network/port-hosts?${params(criteria)}`);
    return { rows, count: rows.reduce((sum, row) => sum + row.port_count, 0),
      itemsOf: (host) => api(`/v1/network/listening?${params({ ...criteria, host })}`) };
  };
  const [initialResult, hosts] = await Promise.all([load(initial), api("/v1/hosts")]);
  const preview = ([row]) => <>{row.notable_ports.length > 0 && <><span className="badge err">주의</span> {portNames(row.notable_ports)} · </>}
    {row.exposed_count > 0 ? `외부 바인딩 ${number(row.exposed_count)}개` : "로컬 전용"}</>;
  return <CollectionGrid title="네트워크" tabs={netTabs("ports")} frame={{ title: "호스트별 열린 포트", icon: "network" }}
    initial={initial} initialResult={initialResult} columns={listeningColumns()}
    groups={{ label: "열린 포트", previewTitle: "서비스 · 포트", preview, count: ([row]) => row.port_count }}
    load={load} replace={(criteria) => replaceQuery(base, criteria)} navigate={(criteria) => setQuery(base, criteria)}
    download={(criteria) => download(`/v1/network/listening?${withFormat(params(criteria))}`, "listening-ports.csv")}
    search={{ label: "포트·서비스 검색", placeholder: "포트·서비스 검색 (예: 22, ssh)" }}
    filters={(criteria, go) => <>
      <ServerFilter hosts={hosts} value={criteria.host} onChange={(host) => go({ host })} />
      <GridSelect label="프로토콜" ariaLabel="프로토콜 필터" value={criteria.proto} onChange={(proto) => go({ proto })} options={protocols} />
      <GridSelect label="노출" ariaLabel="노출 필터" value={criteria.exposure} onChange={(exposure) => go({ exposure })} options={exposures} />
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
    columns={listeningColumns()} groups={{ label: "열린 포트" }}
    navigate={(criteria) => setQuery(base, criteria)}
    download={() => download(`/v1/network/listening?${withFormat(params)}`, `ports-${proto}-${port}.csv`)}
    filters={(criteria, go) => <ServerFilter hosts={hosts} value={criteria.host} onChange={(value) => go({ host: value })} />} />;
}
