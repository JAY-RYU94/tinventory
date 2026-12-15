import { requestHostPredicate, workflowImpactLabel, workflowRequestLabel } from "./approval-routes";
import { hashOf, parseHash, replaceQuery, returnHash, setQuery, withFormat } from "./navigation";
import { createElement, createRef, useState } from "react";
import { SectionLinks } from "./workspace";
import { InventoryList } from "./inventory-list";
import { GridSelect, SortableGrid } from "./ui-table";
import { HostSoftware } from "./host-software";

const enc = encodeURIComponent;

export function createHostRoutes({
  api, download, errMsg, isAdmin, isAdminSession, canSubmitSoftware, getRole, assignedOnly, ADMIN_ONLY,
  withReturn, inventorySort, TagFilter, tagList, normTags, STATUS_ORDER, STATUS, statusBadge, EXPOSURE,
  assetCols, badge, tagsView, stamp, agoEl, timeEl, ago, fmtFull, fmtTime, adminNote, assetPanel,
  hardwarePanel, containerPanel, eventColumns, openHostRequest, registerPreapproval, render,
}) {
  // ---------- 호스트 ----------
  async function viewHosts(rest, q) {
    if (rest[0]) return hostDetail(rest.join("/"), q);
    const st = { reboot: q.get("reboot") === "1" ? "1" : "", status: q.get("status") || "", tag: normTags(q.get("tag")), q: q.get("q") || "" };
    const params = (query = st.q) => {
      const p = new URLSearchParams();
      tagList(st.tag).forEach((t) => p.append("tag", t));
      if (st.reboot) p.set("reboot_required", "true");
      if (st.status) p.set("status", st.status);
      if (query.trim()) p.set("q", query.trim());
      return p;
    };
    const first = await api(`/v1/hosts?${params()}`);
    const columns = [
      { title: "상태", sort: (x) => STATUS_ORDER[x.status] ?? 9, render: statusBadge },
      { title: "호스트", icon: "hosts", sort: (x) => x.hostname, render: (x) => {
        const path = `#/hosts/${enc(x.host_id)}`;
        return <a href={withReturn(path)} data-ret={path} data-focus-key={path} className="record-link">{x.hostname}</a>;
      } },
      ...assetCols,
      { title: "도메인", sort: (x) => x.domain, render: (x) => x.domain || "-" },
      { title: "IP", mono: true, sort: (x) => x.ips[0] || null, render: (x) => (x.ips.length ? [x.ips.slice(0, 2).join(", "), x.ips.length > 2 ? ` +${x.ips.length - 2}` : ""] : "-") },
      { title: "OS", cls: "os", sort: (x) => x.os_name, render: (x) => x.os_name || "-" },
      { title: "실행 중 커널", mono: true, sort: (x) => x.running, render: (x) => <>{x.running || "-"} {x.kernel_compliant === false && badge("하한선 미달", "err")}</> },
      { title: "재부팅", desc: true, sort: (x) => Number(!!x.reboot_required), render: (x) => (x.reboot_required ? badge("필요", "warn") : "") },
      { title: "마지막 수집", sort: (x) => stamp(x.last_snapshot_at), render: (x) => agoEl(x.last_snapshot_at) },
      { title: "태그", render: (x) => tagsView(x.tags) },
    ];
    return createElement(InventoryList, {
      icon: "hosts", title: assignedOnly() ? "내 서버" : "호스트", initialQuery: st.q, initialRows: first, columns,
      actions: !assignedOnly() && <a className="button-link" href="#/enroll">서버 등록</a>,
      sortMemory: inventorySort,
      loadRows: (query) => api(`/v1/hosts?${params(query)}`),
      applySearch: (query) => replaceQuery("#/hosts", { ...st, q: query }),
      applyFilters: (patch, query) => setQuery("#/hosts", { ...st, q: query.trim(), ...patch }),
      download: (query) => download(`/v1/hosts?${withFormat(params(query))}`, "hosts.csv"),
      searchLabel: "호스트 검색", placeholder: "호스트·자산번호·OS·IP 검색",
      emptyMessage: assignedOnly() && !st.status && !st.reboot && !st.tag && !st.q && !first.length
        ? "할당된 서버가 없습니다. 관리자에게 서버 할당을 요청하세요." : "조건에 맞는 호스트가 없습니다.",
      filters: (apply) => <>
        <GridSelect label="상태" ariaLabel="상태 필터" value={st.status} onChange={(status) => apply({ status })}
          options={[["", "모든 상태"], ...Object.entries(STATUS).map(([key, [label]]) => [key, label])]} />
        <GridSelect label="재부팅" ariaLabel="재부팅 필터" value={st.reboot} onChange={(reboot) => apply({ reboot })}
          options={[["", "전체"], ["1", "재부팅 필요"]]} />
        <TagFilter initial={st.tag} apply={(tag) => apply({ tag })} />
      </>,
    });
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
        {adminNote()}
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

  async function softwareAccess(hostId, summary) {
    const requester = canSubmitSoftware();
    let allowed = false, scopeMessage = "";
    if (summary && requester) {
      try {
        allowed = requestHostPredicate(await api("/v1/software-request-scopes/me"))(hostId);
        if (!allowed) scopeMessage = "이 호스트는 요청 권한 범위에 없습니다. 관리자에게 호스트 범위를 요청하세요.";
      } catch (err) {
        scopeMessage = `요청 권한 범위를 확인하지 못했습니다: ${errMsg(err)}`;
      }
    }
    return { requester, allowed, scopeMessage };
  }

  async function hostDetail(hostId, q) {
    const saved = q.get("saved") === "1";
    const base = `#/hosts/${enc(hostId)}`;
    const back = returnHash(q) || "#/hosts";
    const backLabel = !/^#\/hosts(?:\?|$)/.test(back) ? "이전 화면" : assignedOnly() ? "내 서버" : "호스트 목록";
    if (saved) history.replaceState(null, "", `${location.pathname}${location.search}${base}`);
    const data = await api(`/v1/hosts/${enc(hostId)}`).catch((error) => {
      if (assignedOnly() && error.status === 404) throw new Error("할당된 서버를 찾을 수 없습니다.");
      throw error;
    });
    const host = data.host;
    const sections = [["base", "기본 정보"], ["software", "소프트웨어"], ["cves", "취약점"], ["network", "네트워크"],
      ["kernel", "커널"], ["containers", "컨테이너"], ["events", "변경 이력"]];
    const active = sections.find(([key]) => key === q.get("section"))?.[0] || "base";
    const sectionHref = (section) => hashOf(base, { section: section === "base" ? "" : section, return: returnHash(q) });
    const links = sections.map(([key, title]) => ({ title, href: sectionHref(key), active: key === active }));
    const cveList = hashOf("#/cves", { host: hostId, impact: "affected" });
    const impact = active === "cves" ? await api(`/v1/vulnerabilities?host=${enc(hostId)}&impact=affected&page_size=50`) : null;
    let summary = null, softwareError = "";
    if (active === "software") {
      try { summary = (await api(`/v1/hosts/${enc(hostId)}/software-summary`)).items; }
      catch (err) { softwareError = errMsg(err); }
    }
    const { requester, allowed, scopeMessage } = await softwareAccess(hostId, summary);
    const errors = Object.entries(host.last_errors || {});
    const staleSources = (data.source_freshness || []).filter((row) => row.stale);
    const assetNo = data.asset?.asset_no || "";
    const searchRef = createRef();
    const softwareSection = createRef();
    const kernel = data.kernel;
    const editable = isAdmin();
    const openSoftware = () => {
      if (!softwareSection.current) { location.hash = sectionHref("software"); return; }
      const section = softwareSection.current;
      section.open = true;
      const filters = parseHash().query;
      replaceQuery(base, { return: returnHash(q), section: "software", software_q: filters.get("software_q") || "", software_filter: filters.get("software_filter") || "" });
      section.scrollIntoView({ block: "start" });
      searchRef.current.focus({ preventScroll: true });
    };
    const remove = async (event) => {
      if (!confirm(`'${host.hostname}' 와(과) 모든 이력을 삭제합니다. 계속할까요?\n(같은 서버가 다시 수집되면 새 호스트로 등록됩니다)`)) return;
      const button = event.currentTarget;
      button.disabled = true;
      try {
        await api(`/v1/hosts/${enc(hostId)}`, { method: "DELETE" });
        if (button.isConnected) location.hash = back;
      } catch (err) {
        alert(errMsg(err, "삭제 실패"));
        button.disabled = !isAdmin();
      }
    };
    const portColumns = [
      { title: "포트", mono: true, sort: (p) => p.port,
        render: (p) => assignedOnly() ? `${p.proto}/${p.port}` : <a href={`#/network/ports/${p.proto}/${p.port}?host=${enc(hostId)}`}>{p.proto}/{p.port}</a> },
      { title: "서비스", sort: (p) => p.service, render: (p) => p.service || "-" },
      { title: "바인딩", mono: true, sort: (p) => p.bind, render: (p) => p.bind },
      { title: "노출", sort: (p) => p.exposure, render: (p) => {
        const [label, kind] = EXPOSURE[p.exposure] || [p.exposure, ""];
        return <><span className={`badge ${kind}`}>{label}</span>
          {p.notable && <span className="badge err" title={p.notable_reason}>주의</span>}</>;
      } },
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
    const [label, status] = STATUS[host.status] || [host.status, ""];
    return <div data-title={host.hostname}>
      {saved && <p className="notice" role="status">자산 정보를 저장했습니다.</p>}
      <a href={back} className="back-link">← {backLabel}</a>
      <div className="page-heading">
        <h1>{host.hostname} <span className={`badge ${status}`}>{label}</span></h1>
        <div className="row-actions">
          <button type="button" onClick={openSoftware}>{canSubmitSoftware() ? "SW 사용 신청" : "SW 허용 현황"}</button>
          {!assignedOnly() && <button type="button" className="danger" disabled={!editable} title={!editable ? ADMIN_ONLY : undefined}
            onClick={remove}>호스트 삭제</button>}
        </div>
      </div>
      <SectionLinks label="서버 상세" links={links} />
      {active === "base" && <>
      {errors.length > 0 && <div className="notice"><strong>마지막 수집에서 실패한 수집기</strong>
        {errors.map(([name, message]) => <div className="mono" key={name}>{name}: {message}</div>)}
      </div>}
      <div className="grid2 detail-summary">
        <div className="panel"><h2>수집 정보</h2><dl className="kv">
          <dt>host_id</dt><dd className="mono">{host.host_id}</dd>
          <dt>OS</dt><dd>{host.os_name ? `${host.os_name} (${host.os_version})` : "-"}</dd>
          <dt>에이전트</dt><dd>{host.agent_version}</dd>
          <dt>마지막 수집</dt><dd>{timeEl(host.last_snapshot_at)} ({ago(host.last_snapshot_at)})</dd>
          <dt>마지막 통신</dt><dd>{host.last_seen ? <time dateTime={host.last_seen} title={fmtFull(host.last_seen)}>{fmtTime(host.last_seen)}</time> : "-"} ({ago(host.last_seen)})</dd>
          <dt>최초 등록</dt><dd>{host.first_seen ? <time dateTime={host.first_seen} title={fmtFull(host.first_seen)}>{fmtTime(host.first_seen)}</time> : "-"}</dd>
        </dl></div>
        {hardwarePanel(data.hardware)}
      </div>
      {staleSources.length > 0 && <div className="notice"><strong>수집 자료가 오래되었거나 성공 기록이 없습니다.</strong>
        {staleSources.map((row) => <div key={row.source}>{row.source} · 마지막 성공 {timeEl(row.last_success_at)}</div>)}
      </div>}
      <h2>장비·자산</h2>
      <div className="grid2">{assetPanel(data)}
        {assignedOnly() ? <div className="panel"><h2>태그</h2>{tagsView(data.tags)}</div>
          : <HostTags initial={data.tags} editable={editable} save={(tags) => api(`/v1/hosts/${enc(hostId)}/tags`, { method: "PUT", body: JSON.stringify(tags) })} />}
      </div>
      </>}
      {active === "kernel" && (
        <div className="panel"><h2>커널 상태</h2>{kernel ? <dl className="kv">
          <dt>실행 중 커널</dt><dd className="mono">{kernel.running}</dd>
          <dt>설치된 최신</dt><dd className="mono">{kernel.latest_installed}</dd>
          <dt>커널 하한선</dt><dd>{kernel.min_kernel ? <>
            <span className="mono">{kernel.min_kernel}</span> <span className={`badge ${kernel.compliant ? "ok" : "err"}`}>{kernel.compliant ? "준수" : "미달"}</span>
          </> : <span className="muted">미설정</span>}</dd>
          <dt>재부팅</dt><dd><span className={`badge ${kernel.reboot_required ? "warn" : "ok"}`}>{kernel.reboot_required ? "재부팅 필요" : "최신"}</span></dd>
          <dt>설치된 커널</dt><dd className="mono">{data.kernels.map((entry) => <div key={entry.version}>{entry.version}{entry.is_running ? " ← 실행 중" : ""}</div>)}</dd>
        </dl> : <span className="muted">커널 정보 없음</span>}</div>
      )}
      {impact && <SortableGrid frame={{ title: `영향 확인·확인 필요 (${impact.total})`, icon: "cves",
        actions: <a className="button-link" href={cveList}>이 서버의 취약점 전체 보기</a> }}
        columns={[
          { title: "CVE", render: (row) => <a className="record-link" href={hashOf(`#/cves/${enc(row.cve_id)}`, { host: hostId, return: location.hash })}>{row.cve_id}</a> },
          { title: "판정", render: (row) => workflowImpactLabel(row.impact_status) },
          { title: "심각도", render: (row) => row.cvss_severity || "미평가" },
          { title: "설명", render: (row) => row.description || "—" },
        ]} rows={impact.items} emptyMessage="영향이 확인되거나 확인이 필요한 취약점이 없습니다." />}
      {impact?.total > impact?.items.length && <p className="hint">우선순위가 높은 50건을 표시합니다. <a href={cveList}>전체 {impact.total}건 보기</a></p>}
      {active === "software" &&
      <details className="inventory-section" data-kind="software" id="host-software" open ref={softwareSection}>
        <summary><h2>설치된 소프트웨어 ({summary?.length ?? data.packages.length})</h2></summary>
        <HostSoftware summary={summary} summaryError={softwareError} fallback={data.packages} host={host.hostname} assetNo={assetNo}
          hostId={hostId} role={getRole()} requester={requester} allowed={allowed} scopeMessage={scopeMessage} admin={isAdminSession()}
          initialQuery={q.get("software_q") || ""} initialFilter={q.get("software_filter") || ""} searchRef={searchRef}
          setLocation={(software_q, software_filter) => replaceQuery(base, { return: returnHash(q), section: "software", software_q, software_filter })}
          detailHref={(row) => hashOf(`#/software/${enc(row.name)}`, { host: hostId, version: row.version, return: location.hash })}
          requestLabel={workflowRequestLabel} impactLabel={workflowImpactLabel}
          openRequest={(items, opener, onClear) => openHostRequest(hostId, host.hostname, assetNo, items, opener, onClear)}
          onPreapprove={isAdminSession() ? (row, opener) => registerPreapproval(opener, () => {
            const route = parseHash();
            if (route.segments[0] === "hosts") replaceQuery(base, { ...Object.fromEntries(route.query), section: "software" });
            render();
          }, row) : null} />
      </details>}
      {active === "containers" && containerPanel(data)}
      {active === "network" && <>
        <SortableGrid frame={{ title: "인터페이스", icon: "network" }} columns={interfaces} rows={data.interfaces}
          emptyMessage="네트워크 정보가 아직 수집되지 않았습니다(에이전트 0.2 이상 필요)." />
        <SortableGrid frame={{ title: "포트", icon: "network" }} columns={portColumns} rows={data.ports}
          emptyMessage="열린 포트가 없거나 아직 수집되지 않았습니다." />
        <p className="hint">노출은 바인딩 주소 기준입니다. 방화벽 규칙은 반영되지 않습니다.</p>
      </>}
      {active === "events" && <SortableGrid frame={{ title: "변경 이력", icon: "events",
        actions: <a className="button-link" href={`#/events?host=${enc(host.host_id)}`}>이 호스트의 전체 이력 →</a> }}
        columns={eventColumns(false)} rows={data.events} emptyMessage="변경 이력이 없습니다." />}
    </div>;
  }

  return { viewHosts, softwareAccess };
}
