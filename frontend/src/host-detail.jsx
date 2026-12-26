import { useRef } from "react";
import { softwareAccess } from "./approval-actions";
import { assetLink, assetOwnerDetails, complianceState, eventColumns, imageLink, interfaceColumns, link, rebootState, ruleName, tagsView } from "./cells";
import { CollectionNotices, CollectorTable, hostNotes, OldValues, ReceivedSnapshots } from "./host-collection";
import { HostSoftware } from "./host-software";
import { HostTags } from "./host-tags";
import {
  containerStateBadge, containerStateLabel, exposureCell, flagBadges, impactBadge, impactLabel, kindBadge, MATCH_LABELS, number, statusBadge,
} from "./labels";
import { Unread } from "./lazy";
import { enc, hashOf, queryOf, reloadScreen, replaceQuery } from "./navigation";
import { adminOnlyReason, api, canOpenScreen, canSubmitSoftware, errMsg, isAdmin, session } from "./session";
import { ago, timeEl } from "./time";
import { SortableGrid } from "./ui-table";
import { severityCell } from "./vulnerabilities";
import { UnjudgedNotes } from "./vulnerability-status";
import { Icon, SectionLinks } from "./workspace";

// 탭 하나는 제목과 내용(Body), 그 탭에서만 받는 자료(load)다. collectors 는 그 탭의 값을 모은 수집기의 앞부분이다.
// 그것을 적은 탭은 맨 위에 실패했거나 오래된 수집을 알린다. 탭의 주소로 바로 들어온 사람은 기본 정보 탭을 보지 않는다.
const TABS = {
  base: { title: "기본 정보", Body: BaseTab },
  software: { title: "소프트웨어", collectors: "software.", load: loadSoftware, Body: SoftwareTab },
  cves: { title: "취약점", load: loadVulnerabilities, Body: VulnerabilityTab },
  network: { title: "네트워크", collectors: "network.", Body: NetworkTab },
  kernel: { title: "커널", collectors: "kernel", Body: KernelTab },
  containers: { title: "컨테이너", collectors: "containers", Body: ContainerTab },
  events: { title: "변경 이력", Body: EventTab },
};
export const hostSections = Object.entries(TABS).map(([key, { title }]) => [key, title]);
export const loadSection = (section, hostId) => TABS[section].load?.(hostId);

/** query 는 주소의 조건, address(section, more) 는 그 탭의 주소, back 은 [돌아갈 주소, 이름], loaded 는 loadSection 의 답이다. */
export function HostDetail({ detail, section, query, loaded, address, back, remove }) {
  const search = useRef(null);
  const { host, source_freshness: freshness } = detail;
  const { collectors, Body } = TABS[section];
  const openSoftware = () => {
    if (!search.current) { location.hash = address("software"); return; }
    const list = search.current.closest("details");
    list.open = true;
    list.scrollIntoView({ block: "start" });
    search.current.focus({ preventScroll: true });
  };
  return <div>
    {query.get("saved") === "1" && <p className="notice" role="status">자산 정보를 저장했습니다.</p>}
    <a href={back[0]} className="back-link">← {back[1]}</a>
    <div className="page-heading">
      <h1>{host.hostname} {statusBadge(host)}{hostNotes(host)}</h1>
      <div className="row-actions">
        <button type="button" onClick={openSoftware}>{canSubmitSoftware() ? "SW 사용 신청" : "SW 허용 현황"}</button>
        {!session.assigned && <button type="button" className="danger" disabled={!isAdmin()} title={adminOnlyReason()}
          onClick={remove}>호스트 삭제</button>}
      </div>
    </div>
    <SectionLinks label="서버 상세" links={hostSections.map(([key, title]) => ({ title, href: address(key), active: key === section }))} />
    {collectors && <>
      <CollectionNotices host={host} prefix={collectors} />
      <OldValues host={host} freshness={freshness} prefix={collectors} />
    </>}
    <Body detail={detail} query={query} loaded={loaded} address={address} searchRef={search} />
  </div>;
}

function BaseTab({ detail }) {
  const { host, source_freshness: freshness, tags } = detail;
  const received = useRef(null);
  const showReceived = () => {
    received.current.open = true;
    received.current.scrollIntoView({ block: "start" });
    received.current.querySelector("summary").focus({ preventScroll: true });
  };
  return <>
    <CollectionNotices host={host} showReceived={isAdmin() ? showReceived : null} />
    <div className="grid2 detail-summary">
      <div className="panel"><h2>수집 정보</h2><dl className="kv">
        <dt>host_id</dt><dd className="mono">{host.host_id}</dd>
        <dt>OS</dt><dd>{host.os_name ? `${host.os_name} (${host.os_version})` : "-"}</dd>
        <dt>에이전트</dt><dd>{host.agent_version}</dd>
        <dt>마지막 수집</dt><dd>{timeEl(host.last_snapshot_at)} ({ago(host.last_snapshot_at)})</dd>
        <dt>마지막 통신</dt><dd>{timeEl(host.last_seen)} ({ago(host.last_seen)})</dd>
        <dt>최초 등록</dt><dd>{timeEl(host.first_seen)}</dd>
      </dl></div>
      <HardwarePanel hardware={detail.hardware} />
    </div>
    <OldValues host={host} freshness={freshness} />
    <h2>장비·자산</h2>
    <div className="grid2">
      <AssetPanel detail={detail} />
      {session.assigned
        ? <div className="panel"><h2>태그</h2>{Object.keys(tags).length ? tagsView(tags) : <span className="muted">없음</span>}</div>
        : <HostTags hostId={host.host_id} initial={tags} />}
    </div>
    <details className="asset-collection-details"><summary>수집기 상태 ({freshness.length})</summary>
      <CollectorTable rows={freshness} warnings={host.warnings} />
    </details>
    {isAdmin() && <ReceivedSnapshots hostId={host.host_id} sectionRef={received} />}
  </>;
}

function AssetPanel({ detail: { asset, host } }) {
  return <div className="panel"><dl className="kv">
    <dt>자산번호</dt><dd>{asset.asset_id ? assetLink(`#/assets/${asset.asset_id}`, asset.asset_no) : <span className="muted">자산 대장에 없음</span>}</dd>
    <dt>구분</dt><dd>{kindBadge(asset)} {!asset.asset_id && <span className="muted">에이전트가 감지한 값</span>}</dd>
    {asset.asset_id && <><dt>도메인</dt><dd>{asset.domain || "-"}</dd><dt>시리얼</dt><dd className="mono">{asset.serial || "-"}</dd></>}
    {assetOwnerDetails(asset)}
    {asset.asset_id && <>
      <dt>상위 호스트</dt><dd>{asset.parent_asset_no ? <>{assetLink(`#/assets/${asset.parent_asset_id}`, asset.parent_asset_no)} {asset.parent_hostname || ""}</> : "-"}</dd>
      <dt>연결 근거</dt><dd>{MATCH_LABELS[asset.match_by] || asset.match_by}{flagBadges(asset.flags)}</dd>
    </>}
  </dl>{!asset.asset_id && !session.assigned && <div className="toolbar"><button className="primary asset-register-button" type="button" disabled={!isAdmin()}
    title={adminOnlyReason()} onClick={() => { location.hash = hashOf("#/assets/new", { host: host.host_id, return: location.hash }); }}>
    <Icon name="plus" />자산으로 등록</button></div>}</div>;
}

function HardwarePanel({ hardware }) {
  if (!hardware) return <div className="panel"><span className="muted">장비 정보가 아직 수집되지 않았습니다(에이전트 0.2 이상 필요).</span></div>;
  return <div className="panel"><dl className="kv">
    <dt>구분(감지)</dt><dd>{kindBadge({ kind: hardware.kind, virt: hardware.virt, kind_source: "detected" })} {hardware.virt || ""}</dd>
    <dt>제조사</dt><dd>{hardware.vendor || "-"}</dd><dt>모델</dt><dd>{hardware.model || "-"}</dd>
    <dt>시리얼</dt><dd className="mono">{hardware.serial || <span className="muted" title="Linux 는 root 만 읽을 수 있는 경우가 많습니다">읽지 못함</span>}</dd>
    <dt>FQDN</dt><dd className="mono">{hardware.fqdn || "-"}</dd><dt>도메인</dt><dd>{hardware.domain || "-"}</dd>
  </dl></div>;
}

async function loadSoftware(hostId) {
  let summary = null, summaryError = "";
  try { summary = (await api(`/v1/hosts/${enc(hostId)}/software-summary`)).items; }
  catch (failure) { summaryError = errMsg(failure); }
  return { summary, summaryError, ...await softwareAccess(hostId, summary) };
}

function SoftwareTab({ detail: { host, packages, asset }, query, loaded, address, searchRef }) {
  return <details className="inventory-section" data-kind="software" id="host-software" open>
    <summary><h2>설치된 소프트웨어 ({number(loaded.summary?.length ?? packages.length)})</h2></summary>
    <HostSoftware {...loaded} fallback={packages} hostId={host.host_id} host={host.hostname} assetNo={asset?.asset_no || ""}
      initialQuery={query.get("software_q") || ""} initialFilter={query.get("software_filter") || ""} searchRef={searchRef}
      setLocation={(software_q, software_filter) => replaceQuery(address("software", { software_q, software_filter }))}
      reload={reloadScreen} />
  </details>;
}

async function loadVulnerabilities(hostId) {
  try { return { found: await api(`/v1/vulnerabilities?${queryOf({ host: hostId, impact: "affected", page_size: "50" })}`) }; }
  catch (failure) { return { error: errMsg(failure) }; }
}

function VulnerabilityTab({ detail: { host }, loaded: { found, error } }) {
  if (error) return <Unread what="취약점을" error={error} retry={reloadScreen} />;
  const list = hashOf("#/cves", { host: host.host_id, impact: "affected" });
  // 여기서 연 CVE 에서 돌아오면 이 탭이고, 한 번 더 돌아가면 이 서버를 연 목록이다. 그래서 돌아올 주소에 return 까지 싣는다.
  const columns = [
    { title: "CVE", render: (row) => link(row.cve_id, hashOf(`#/cves/${enc(row.cve_id)}`, { host: host.host_id, return: location.hash }), "record-link nobreak") },
    { title: "판정", render: (row) => impactBadge(row.impact_status) },
    { title: "심각도", render: severityCell },
    { title: "설명", render: (row) => (row.description ? <span className="two-lines" title={row.description}>{row.description}</span> : "—") },
  ];
  return <>
    <SortableGrid frame={{ title: `${impactLabel("affected")} (${number(found.total)})`, icon: "cves", count: null,
      actions: <a className="button-link" href={list}>이 서버의 취약점 전체 보기</a> }}
      columns={columns} rows={found.items} options={{ rowKey: (row) => row.cve_id }}
      emptyMessage="영향이 확인되거나 확인이 필요한 취약점이 없습니다." />
    {found.total > found.items.length && <p className="hint">우선순위가 높은 {number(found.items.length)}건을 표시합니다. <a href={list}>전체 {number(found.total)}건 보기</a></p>}
    <UnjudgedNotes rows={found.unjudged} />
  </>;
}

function NetworkTab({ detail: { host, interfaces, ports } }) {
  const [name, ...rest] = interfaceColumns(host.host_id);
  const portColumns = [
    { title: "포트", mono: true, sort: (row) => row.port,
      render: (row) => link(`${row.proto}/${row.port}`, hashOf(`#/network/ports/${row.proto}/${row.port}`, { host: host.host_id })) },
    { title: "서비스", sort: (row) => row.service, render: (row) => row.service || "-" },
    { title: "바인딩", mono: true, sort: (row) => row.bind, render: (row) => row.bind },
    { title: "노출", sort: (row) => row.exposure, render: exposureCell },
  ];
  return <div className="grid-stack">
    <SortableGrid frame={{ title: "인터페이스", icon: "network" }} columns={[{ ...name, title: "이름" }, ...rest]} rows={interfaces}
      emptyMessage="네트워크 정보가 아직 수집되지 않았습니다(에이전트 0.2 이상 필요)." />
    <SortableGrid frame={{ title: "포트", icon: "network" }} columns={portColumns} rows={ports}
      emptyMessage="열린 포트가 없거나 아직 수집되지 않았습니다." />
    <p className="hint">노출은 바인딩 주소 기준입니다. 방화벽 규칙은 반영되지 않습니다.</p>
  </div>;
}

function KernelTab({ detail: { host, kernel, kernels } }) {
  return <div className="panel"><h2>커널 상태</h2>{kernel ? <dl className="kv">
    <dt>실행 중 커널</dt><dd className="mono">{kernel.running}</dd>
    <dt>설치된 최신</dt><dd className="mono">{kernel.latest_installed}</dd>
    <dt>커널 하한선</dt><dd>{kernel.min_kernel && <><span className="mono">{kernel.min_kernel}</span> <span className="muted">({ruleName(kernel.kernel_rule)} 기준)</span> </>}
      {complianceState(kernel.compliant, kernel.kernel_rule, host.os_family)}</dd>
    <dt>재부팅</dt><dd>{rebootState(kernel.reboot_required)}
      {kernel.reboot_required === null && <div className="hint">실행 중인 커널의 패키지를 찾지 못했거나 재부팅 표시를 읽지 못했습니다.</div>}</dd>
    <dt>설치된 커널</dt><dd className="mono">{kernels.map((entry) => <div key={entry.version}>{entry.version}{entry.is_running ? " ← 실행 중" : ""}</div>)}</dd>
  </dl> : <span className="muted">커널 정보 없음</span>}</div>;
}

const containerColumns = [
  { title: "컨테이너", mono: true, sort: (row) => row.name, render: (row) => row.name },
  { title: "파드", mono: true, sort: (row) => row.pod ? `${row.namespace}/${row.pod}` : null,
    render: (row) => row.pod ? `${row.namespace}/${row.pod}` : "-" },
  { title: "이미지", mono: true, sort: (row) => row.image,
    render: (row) => imageLink(row.image, row.image.split("@")[0].replace(/:[^:/]*$/, ""), { all: row.state === "exited" ? "1" : "" }) },
  { title: "상태", sort: (row) => containerStateLabel(row.state), render: (row) => containerStateBadge(row.state) },
  { title: "런타임", sort: (row) => row.runtime, render: (row) => row.runtime },
];
function clusterName(id) {
  const name = id || "(클러스터 미확인)";
  return canOpenScreen("containers/clusters") ? link(id ? id.slice(0, 8) : name, `#/containers/clusters/${enc(id || "unknown")}`) : name;
}
function ContainerTab({ detail: { containers, k8s } }) {
  return <div className="grid-stack">
    {k8s && <div className="panel"><dl className="kv">
      <dt>클러스터</dt><dd>{clusterName(k8s.cluster_id)}</dd>
      <dt>쿠버네티스</dt><dd className="mono">{k8s.version || "-"}</dd>
      <dt>API 서버</dt><dd className="mono">{k8s.api_server || "-"}</dd>
      <dt>런타임</dt><dd className="mono">{k8s.runtime || "-"}</dd>
    </dl></div>}
    <SortableGrid frame={{ title: "수집된 컨테이너", icon: "containers" }} columns={containerColumns} rows={containers} emptyMessage="컨테이너가 없습니다." />
  </div>;
}

function EventTab({ detail: { host, events } }) {
  return <SortableGrid frame={{ title: "변경 이력", icon: "events",
    actions: <a className="button-link" href={hashOf("#/events", { host: host.host_id })}>이 호스트의 전체 이력 →</a> }}
    columns={eventColumns(false)} rows={events} emptyMessage="변경 이력이 없습니다." />;
}
