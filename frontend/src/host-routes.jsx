import { createElement, createRef, useState } from "react";
import { openHostRequest, registerPreapproval, softwareAccess } from "./approval-actions";
import { assetCols, assetLink, assetOwnerDetails, eventColumns, link, tagsView } from "./cells";
import { AdminNote } from "./form-controls";
import { HostSoftware } from "./host-software";
import { InventoryList } from "./inventory-list";
import {
  badge, CONTAINER_STATE, exposureCell, flagBadges, kindBadge, MATCH_LABELS, stateBadge, STATUS, STATUS_ORDER, statusBadge,
  workflowImpactLabel, workflowRequestLabel,
} from "./labels";
import { normTags, TagFilter, tagList } from "./list-controls";
import { currentReturn, enc, hashOf, parseHash, reloadScreen, replaceQuery, setQuery, withFormat } from "./navigation";
import { inventorySort } from "./screen-state";
import { ADMIN_ONLY, api, download, errMsg, isAdmin, isAdminSession, session } from "./session";
import { ago, agoEl, stamp, timeEl } from "./time";
import { GridSelect, SortableGrid } from "./ui-table";
import { Icon } from "./workspace";

export async function viewHosts(rest, q) {
  if (rest[0]) return hostDetail(rest.join("/"), q);
  const st = { status: q.get("status") || "", tag: normTags(q.get("tag")), q: q.get("q") || "" };
  const params = (query = st.q) => {
    const p = new URLSearchParams();
    tagList(st.tag).forEach((t) => p.append("tag", t));
    if (st.status) p.set("status", st.status);
    if (query.trim()) p.set("q", query.trim());
    return p;
  };
  const first = await api(`/v1/hosts?${params()}`);
  const columns = [
    { title: "상태", sort: (x) => STATUS_ORDER[x.status] ?? 9, render: statusBadge },
    { title: "호스트", icon: "hosts", sort: (x) => x.hostname, render: (x) => link(x.hostname, `#/hosts/${enc(x.host_id)}`, "record-link") },
    ...assetCols,
    { title: "도메인", sort: (x) => x.domain, render: (x) => x.domain || "-" },
    { title: "IP", mono: true, sort: (x) => x.ips[0] || null, render: (x) => (x.ips.length ? [x.ips.slice(0, 2).join(", "), x.ips.length > 2 ? ` +${x.ips.length - 2}` : ""] : "-") },
    { title: "OS", cls: "os", sort: (x) => x.os_name, render: (x) => x.os_name || "-" },
    { title: "실행 중 커널", mono: true, sort: (x) => x.running, render: (x) => <>{x.running || "-"} {x.kernel_compliant === false && badge("하한선 미달", "err")}</> },
    { title: "재부팅", desc: true, sort: (x) => Number(!!x.reboot_required), render: (x) => (x.reboot_required ? badge("필요", "warn") : "") },
    { title: "마지막 수집", sort: (x) => stamp(x.last_seen), render: (x) => agoEl(x.last_seen) },
    { title: "태그", render: (x) => tagsView(x.tags) },
  ];
  return createElement(InventoryList, {
    icon: "hosts", title: "호스트", initialQuery: st.q, initialRows: first, columns,
    sortMemory: inventorySort,
    loadRows: (query) => api(`/v1/hosts?${params(query)}`),
    applySearch: (query) => replaceQuery("#/hosts", { ...st, q: query }),
    applyFilters: (patch, query) => setQuery("#/hosts", { ...st, q: query.trim(), ...patch }),
    download: (query) => download(`/v1/hosts?${withFormat(params(query))}`, "hosts.csv"),
    searchLabel: "호스트 검색", placeholder: "호스트·자산번호·OS·IP 검색",
    emptyMessage: "조건에 맞는 호스트가 없습니다.",
    filters: (apply) => <>
      <GridSelect label="상태" ariaLabel="상태 필터" value={st.status} onChange={(status) => apply({ status })}
        options={[["", "모든 상태"], ...Object.entries(STATUS).map(([key, [label]]) => [key, label])]} />
      <TagFilter initial={st.tag} apply={(tag) => apply({ tag })} />
    </>,
  });
}

async function hostDetail(hostId, q) {
  const saved = q.get("saved") === "1";
  const base = `#/hosts/${enc(hostId)}`;
  if (saved) history.replaceState(null, "", `${location.pathname}${location.search}${base}`);
  const data = await api(`/v1/hosts/${enc(hostId)}`);
  const host = data.host;
  let summary = null, softwareError = "";
  try { summary = (await api(`/v1/hosts/${enc(hostId)}/software-summary`)).items; }
  catch (err) { softwareError = errMsg(err); }
  const { requester, allowed, scopeMessage } = await softwareAccess(hostId, summary);
  const errors = Object.entries(host.last_errors || {});
  const assetNo = data.asset?.asset_no || "";
  const searchRef = createRef();
  const softwareSection = createRef();
  const activeSoftware = q.get("section") === "software";
  const kernel = data.kernel;
  const editable = isAdmin();
  const openSoftware = () => {
    const section = softwareSection.current;
    section.open = true;
    const filters = parseHash().query;
    replaceQuery(base, { section: "software", software_q: filters.get("software_q") || "", software_filter: filters.get("software_filter") || "" });
    section.scrollIntoView({ block: "start" });
    searchRef.current.focus({ preventScroll: true });
  };
  const remove = async (event) => {
    if (!confirm(`'${host.hostname}' 와(과) 모든 이력을 삭제합니다. 계속할까요?\n(같은 서버가 다시 수집되면 새 호스트로 등록됩니다)`)) return;
    const button = event.currentTarget;
    button.disabled = true;
    try {
      await api(`/v1/hosts/${enc(hostId)}`, { method: "DELETE" });
      if (button.isConnected) location.hash = "#/hosts";
    } catch (err) {
      alert(errMsg(err, "삭제 실패"));
      button.disabled = !isAdmin();
    }
  };
  const portColumns = [
    { title: "포트", mono: true, sort: (p) => p.port,
      render: (p) => <a href={`#/network/ports/${p.proto}/${p.port}?host=${enc(hostId)}`}>{p.proto}/{p.port}</a> },
    { title: "서비스", sort: (p) => p.service, render: (p) => p.service || "-" },
    { title: "바인딩", mono: true, sort: (p) => p.bind, render: (p) => p.bind },
    { title: "노출", sort: (p) => p.exposure, render: exposureCell },
  ];
  const interfaces = [
    { title: "이름", mono: true, sort: (item) => item.name, render: (item) => item.name },
    { title: "MAC", mono: true, sort: (item) => item.mac, render: (item) => item.mac || "-" },
    { title: "상태", sort: (item) => item.state, render: (item) => <span className={`badge ${item.state === "up" ? "ok" : ""}`}>
      {item.state === "up" || item.state === "down" ? item.state : "알 수 없음"}</span> },
    { title: "주소", mono: true, render: (item) => item.addresses.length
      ? <>{item.addresses.map((address) => <div key={address}>{address}</div>)}</>
      : <span className="muted">전역 주소 없음</span> },
  ];
  return <div data-title={host.hostname}>
    {saved && <p className="notice" role="status">자산 정보를 저장했습니다.</p>}
    <a href="#/hosts" className="back-link">← 호스트 목록</a>
    <div className="page-heading">
      <h1>{host.hostname} {statusBadge(host)}</h1>
      <div className="row-actions">
        <button type="button" onClick={openSoftware}>{allowed ? "SW 사용 신청" : "SW 허용 현황"}</button>
        <button type="button" className="danger" disabled={!editable} title={!editable ? ADMIN_ONLY : undefined}
          onClick={remove}>호스트 삭제</button>
      </div>
    </div>
    {errors.length > 0 && <div className="notice"><strong>마지막 수집에서 실패한 수집기</strong>
      {errors.map(([name, message]) => <div className="mono" key={name}>{name}: {message}</div>)}
    </div>}
    <div className="grid2 detail-summary">
      <div className="panel"><h2>수집 정보</h2><dl className="kv">
        <dt>host_id</dt><dd className="mono">{host.host_id}</dd>
        <dt>OS</dt><dd>{host.os_name ? `${host.os_name} (${host.os_version})` : "-"}</dd>
        <dt>에이전트</dt><dd>{host.agent_version}</dd>
        <dt>마지막 수집</dt><dd>{timeEl(host.last_seen)} ({ago(host.last_seen)})</dd>
        <dt>최초 등록</dt><dd>{timeEl(host.first_seen)}</dd>
      </dl></div>
      <div className="panel"><h2>커널 상태</h2>{kernel ? <dl className="kv">
        <dt>실행 중 커널</dt><dd className="mono">{kernel.running}</dd>
        <dt>설치된 최신</dt><dd className="mono">{kernel.latest_installed}</dd>
        <dt>커널 하한선</dt><dd>{kernel.min_kernel ? <>
          <span className="mono">{kernel.min_kernel}</span> <span className={`badge ${kernel.compliant ? "ok" : "err"}`}>{kernel.compliant ? "준수" : "미달"}</span>
        </> : <span className="muted">미설정</span>}</dd>
        <dt>재부팅</dt><dd><span className={`badge ${kernel.reboot_required ? "warn" : "ok"}`}>{kernel.reboot_required ? "재부팅 필요" : "최신"}</span></dd>
        <dt>설치된 커널</dt><dd className="mono">{data.kernels.map((entry) => <div key={entry.version}>{entry.version}{entry.is_running ? " ← 실행 중" : ""}</div>)}</dd>
      </dl> : <span className="muted">커널 정보 없음</span>}</div>
    </div>
    <h2>장비·자산</h2>
    <div className="grid2">{assetPanel(data)}{hardwarePanel(data.hardware)}</div>
    <details className="inventory-section" data-kind="software" id="host-software" open={activeSoftware} ref={(node) => {
      softwareSection.current = node;
      if (node && activeSoftware) setTimeout(() => { if (node.isConnected) node.scrollIntoView({ block: "start" }); }, 0);
    }}>
      <summary><h2>설치된 소프트웨어 ({summary?.length ?? data.packages.length})</h2></summary>
      <HostSoftware summary={summary} summaryError={softwareError} fallback={data.packages} host={host.hostname} assetNo={assetNo}
        hostId={hostId} role={session.role} requester={requester} allowed={allowed} scopeMessage={scopeMessage} admin={isAdminSession()}
        initialQuery={q.get("software_q") || ""} initialFilter={q.get("software_filter") || ""} searchRef={searchRef}
        setLocation={(software_q, software_filter) => replaceQuery(base, { section: "software", software_q, software_filter })}
        detailHref={(row) => hashOf(`#/software/${enc(row.name)}`, { host: hostId, version: row.version, return: location.hash })}
        requestLabel={workflowRequestLabel} impactLabel={workflowImpactLabel}
        openRequest={(items, opener, onClear) => openHostRequest(hostId, host.hostname, assetNo, items, opener, onClear)}
        onPreapprove={isAdminSession() ? (row, opener) => registerPreapproval(opener, () => {
          const route = parseHash();
          if (route.segments[0] === "hosts") replaceQuery(base, { ...Object.fromEntries(route.query), section: "software" });
          reloadScreen();
        }, row) : null} />
    </details>
    <details className="inventory-section" data-kind="containers">
      <summary><h2>컨테이너 ({data.containers.length})</h2></summary>{containerPanel(data)}
    </details>
    <details className="inventory-section" data-kind="network">
      <summary><h2>네트워크 인터페이스 ({data.interfaces.length})</h2></summary>
      <SortableGrid frame={{ title: "인터페이스", icon: "network" }} columns={interfaces} rows={data.interfaces}
        emptyMessage="네트워크 정보가 아직 수집되지 않았습니다(에이전트 0.2 이상 필요)." />
    </details>
    <details className="inventory-section" data-kind="ports">
      <summary><h2>열린 포트 ({data.ports.length})</h2></summary>
      <SortableGrid frame={{ title: "포트", icon: "network" }} columns={portColumns} rows={data.ports}
        emptyMessage="열린 포트가 없거나 아직 수집되지 않았습니다." />
      <p className="hint">노출은 바인딩 주소 기준입니다. 방화벽 규칙은 반영되지 않습니다.</p>
    </details>
    <HostTags initial={data.tags} editable={editable} save={(tags) => api(`/v1/hosts/${enc(hostId)}/tags`, { method: "PUT", body: JSON.stringify(tags) })} />
    <SortableGrid frame={{ title: "변경 이력", icon: "events",
      actions: <a className="button-link" href={`#/events?host=${enc(host.host_id)}`}>이 호스트의 전체 이력 →</a> }}
      columns={eventColumns(false)} rows={data.events} emptyMessage="변경 이력이 없습니다." />
  </div>;
}

function HostTags({ initial, editable, save }) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState({});
  async function submit(event) {
    event.preventDefault();
    const text = new FormData(event.currentTarget).get("tags");
    const tags = {};
    for (const line of text.split("\n").map((value) => value.trim()).filter(Boolean)) {
      const separator = line.indexOf("=");
      if (separator < 1) { setMessage({ error: `형식 오류: ${line}` }); return; }
      tags[line.slice(0, separator).trim()] = line.slice(separator + 1).trim();
    }
    setBusy(true);
    try { await save(tags); setMessage({ success: "저장했습니다." }); }
    catch (err) { setMessage({ error: errMsg(err, "저장 실패") }); }
    finally { setBusy(false); }
  }
  return <section>
    <h2>태그 (소유팀·환경 등)</h2>
    <form className="panel" onSubmit={submit}>
      <AdminNote />
      <textarea name="tags" aria-label="태그 (key=value, 한 줄에 하나)"
        placeholder={"key=value (한 줄에 하나)\n예)\nteam=infra\nenv=prod"}
        defaultValue={Object.entries(initial).map(([key, value]) => `${key}=${value}`).join("\n")}
        readOnly={!editable} title={!editable ? ADMIN_ONLY : undefined} />
      <div className="toolbar">
        <button className="primary" type="submit" disabled={!editable || busy} title={!editable ? ADMIN_ONLY : undefined}>저장</button>
        {message.success && <span role="status">{message.success}</span>}
        {message.error && <span className="error" role="alert">{message.error}</span>}
      </div>
    </form>
  </section>;
}

function assetPanel(data) {
  const asset = data.asset;
  return <div className="panel"><dl className="kv">
    <dt>자산번호</dt><dd>{asset.asset_id ? assetLink(`#/assets/${asset.asset_id}`, asset.asset_no) : <span className="muted">자산 대장에 없음</span>}</dd>
    <dt>구분</dt><dd>{kindBadge(asset)} {!asset.asset_id && <span className="muted">에이전트가 감지한 값</span>}</dd>
    {asset.asset_id && <><dt>도메인</dt><dd>{asset.domain || "-"}</dd><dt>시리얼</dt><dd className="mono">{asset.serial || "-"}</dd></>}
    {assetOwnerDetails(asset)}
    {asset.asset_id && <>
      <dt>상위 호스트</dt><dd>{asset.parent_asset_no ? <>{assetLink(`#/assets/${asset.parent_asset_id}`, asset.parent_asset_no)} {asset.parent_hostname || ""}</> : "-"}</dd>
      <dt>연결 근거</dt><dd>{MATCH_LABELS[asset.match_by] || asset.match_by}{flagBadges(asset.flags)}</dd>
    </>}
  </dl>{!asset.asset_id && <div className="toolbar"><button className="primary asset-register-button" type="button" disabled={!isAdmin()}
    title={isAdmin() ? undefined : ADMIN_ONLY} onClick={() => {
      location.hash = `#/assets/new?host=${enc(data.host.host_id)}&return=${enc(currentReturn())}`;
    }}><Icon name="plus" />자산으로 등록</button></div>}</div>;
}

function hardwarePanel(hardware) {
  if (!hardware) return <div className="panel"><span className="muted">장비 정보가 아직 수집되지 않았습니다(에이전트 0.2 이상 필요).</span></div>;
  return <div className="panel"><dl className="kv">
    <dt>구분(감지)</dt><dd>{kindBadge({ kind: hardware.kind, virt: hardware.virt, kind_source: "detected" })} {hardware.virt || ""}</dd>
    <dt>제조사</dt><dd>{hardware.vendor || "-"}</dd><dt>모델</dt><dd>{hardware.model || "-"}</dd>
    <dt>시리얼</dt><dd className="mono">{hardware.serial || <span className="muted" title="Linux 는 root 만 읽을 수 있는 경우가 많습니다">읽지 못함</span>}</dd>
    <dt>FQDN</dt><dd className="mono">{hardware.fqdn || "-"}</dd><dt>도메인</dt><dd>{hardware.domain || "-"}</dd>
  </dl></div>;
}

function containerPanel(data) {
  const k = data.k8s;
  const columns = [
    { title: "컨테이너", mono: true, sort: (row) => row.name, render: (row) => row.name },
    { title: "파드", mono: true, sort: (row) => row.pod ? `${row.namespace}/${row.pod}` : null,
      render: (row) => row.pod ? `${row.namespace}/${row.pod}` : "-" },
    { title: "이미지", mono: true, sort: (row) => row.image,
      render: (row) => link(row.image, `#/containers/images/${enc(row.image.split("@")[0].replace(/:[^:/]*$/, ""))}`) },
    { title: "상태", sort: (row) => (CONTAINER_STATE[row.state] || [row.state])[0], render: (row) => stateBadge(row.state) },
    { title: "런타임", sort: (row) => row.runtime, render: (row) => row.runtime },
  ];
  return <>{k && <div className="panel"><dl className="kv">
    <dt>클러스터</dt><dd>{link(k.cluster_id ? k.cluster_id.slice(0, 8) : "(클러스터 미확인)", `#/containers/clusters/${enc(k.cluster_id || "unknown")}`)}</dd>
    <dt>쿠버네티스</dt><dd className="mono">{k.version || "-"}</dd>
    <dt>API 서버</dt><dd className="mono">{k.api_server || "-"}</dd>
    <dt>런타임</dt><dd className="mono">{k.runtime || "-"}</dd>
  </dl></div>}
    <SortableGrid frame={{ title: "수집된 컨테이너", icon: "containers" }} columns={columns} rows={data.containers} emptyMessage="컨테이너가 없습니다." />
  </>;
}
