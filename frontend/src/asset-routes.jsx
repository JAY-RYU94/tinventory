import { AssetCsvImportDialog } from "./asset-csv-import";
import { viewAssetDetail } from "./asset-detail-routes";
import { AssetEditor } from "./asset-editor";
import { assetLink, assetOwnerCell, dottedName, hostColumn, hostLink, linkedHost } from "./cells";
import { AdminNote } from "./form-controls";
import { InventoryList } from "./inventory-list";
import {
  ASSET_STATUS, assetStatusBadge, assetStatusLabel, badge, flagBadges, KIND, kindBadge, kindLabel, labelOptions, MATCH_LABELS, number,
} from "./labels";
import { currentReturn, enc, hashOf, optionFrom, parseHash, reloadScreen, replaceQuery, returnHash, setQuery, withFormat } from "./navigation";
import { formDrafts, unsavedAsset } from "./screen-state";
import { ADMIN_ONLY, adminOnlyReason, api, download, isAdmin } from "./session";
import { GridSelect } from "./ui-table";
import { closeDialog, Icon, showDialog } from "./workspace";

const kinds = [["", "전체"], ...labelOptions(KIND)];
const statuses = [["", "전체"], ["registered", "등록 자산"], ...labelOptions(ASSET_STATUS), ["mismatch", "불일치"]];

export async function viewAssets(rest, q, alive) {
  if (rest[0] === "new") return assetForm(null, q, alive);
  if (rest[0] && rest[1] === "edit") return assetForm(rest[0], q, alive);
  if (rest[0]) return viewAssetDetail(rest[0], q);
  const st = { kind: optionFrom(q, "kind", kinds), status: optionFrom(q, "status", statuses), q: q.get("q") || "" };
  const saved = q.get("saved") === "1";
  const imported = q.get("imported") === "1";
  if (saved || imported) replaceQuery("#/assets", st);
  const params = (query = st.q) => {
    const p = new URLSearchParams();
    if (st.kind) p.set("kind", st.kind);
    if (st.status) p.set("status", st.status);
    if (query.trim()) p.set("q", query.trim());
    return p;
  };
  const [first, sum] = await Promise.all([api(`/v1/assets?${params()}`), api("/v1/assets/summary")]);
  const viewLink = (label, count, status, hint) => <a href={hashOf("#/assets", { status })}
    title={hint} aria-current={st.status === status ? "page" : undefined}>{label}<span>{number(count)}</span></a>;
  const rowAction = (row) => {
    if (row.asset) return <span className="row-actions asset-row-actions">
      {assetLink(`#/assets/${row.asset.id}`, <><Icon name="eye" />보기</>, "asset-row-action")}
      {isAdmin() && assetLink(`#/assets/${row.asset.id}/edit`, <><Icon name="edit" />편집</>, "asset-row-action")}
    </span>;
    return <span className="row-actions asset-row-actions">
      {isAdmin() ? assetLink(`#/assets/new?host=${enc(row.host_id)}`, <><Icon name="plus" />등록</>, "asset-row-action")
        : <span className="asset-row-action is-disabled" title={ADMIN_ONLY} aria-disabled="true"><Icon name="plus" />등록</span>}
    </span>;
  };
  const addBtn = <button className="primary asset-register-button" type="button" disabled={!isAdmin()} title={adminOnlyReason()}
    onClick={() => { location.hash = `#/assets/new?return=${enc(currentReturn())}`; }}><Icon name="plus" />자산 추가</button>;
  const importBtn = <button type="button" disabled={!isAdmin()} title={adminOnlyReason()}
    onClick={(event) => showDialog(<AssetCsvImportDialog opener={event.currentTarget}
      onClose={(outcome) => {
        closeDialog();
        if (outcome === "saved") setQuery("#/assets", { ...st, q: parseHash().query.get("q") || "", imported: "1" });
        else if (outcome === "unknown") reloadScreen();
      }} />)}>CSV 가져오기</button>;
  const columns = [
    { title: "자산번호", icon: "assets", nowrap: true, sort: (r) => (r.asset ? r.asset.asset_no : null), render: (r) => (r.asset ? assetLink(`#/assets/${r.asset.id}`, r.asset.asset_no) : <span className="muted">-</span>) },
    { title: "담당자", icon: "accounts", cls: "asset-owners", sort: (r) => `${r.asset?.primary_owner || ""} ${r.asset?.secondary_owner || ""}`, render: (r) => assetOwnerCell(r.asset) },
    { title: "구분", sort: (r) => kindLabel(r.kind), render: kindBadge },
    { ...hostColumn(), render: (r) => (r.host_id ? hostLink(r, { cls: "record-link" }) : <span className="muted long-name" title="에이전트가 아직 수집하지 않음">{r.hostname || "-"}</span>) },
    { title: "도메인", cls: "long-name", sort: (r) => r.domain, render: (r) => r.domain || "-" },
    { title: "IP", icon: "network", mono: true, nowrap: true, sort: (r) => r.ip, render: (r) => r.ip || "-" },
    { title: "시리얼", mono: true, cls: "asset-serial", sort: (r) => r.serial, render: (r) => (r.serial ? <span className="two-lines" title={r.serial}>{r.serial}</span> : "-") },
    { title: "상위 호스트", cls: "asset-parent", sort: (row) => row.parent_asset_no, render: (row) => row.parent_asset_no
      ? <>{assetLink(`#/assets/${row.parent_asset_id}`, row.parent_asset_no)} {dottedName(row.parent_hostname || "")}</>
      : row.vm_count ? badge(`VM ${number(row.vm_count)}대`, "neutral") : "" },
    { title: "상태", sort: (row) => assetStatusLabel(row.status), render: (row) => <>
      {assetStatusBadge(row.status)}
      {row.match_by && <span className="muted" title="연결 근거"> {MATCH_LABELS[row.match_by]}</span>}
      {!row.host_id && (row.missing_host || row.same_ip_hosts.length > 0) &&
        <span className="muted"> {row.missing_host ? "지정한 서버 삭제됨" : "IP 만 같은 서버 있음"}</span>}
      {flagBadges(row.flags)}
    </> },
    { title: "", srTitle: "작업", nowrap: true, render: rowAction },
  ];
  return <InventoryList icon="assets" title="자산" initialQuery={st.q} initialRows={first} columns={columns}
    loadRows={(query) => api(`/v1/assets?${params(query)}`)}
    applySearch={(query) => replaceQuery("#/assets", { ...st, q: query })}
    applyFilters={(patch, query) => setQuery("#/assets", { ...st, q: query.trim(), ...patch })}
    download={(query) => download(`/v1/assets?${withFormat(params(query))}`, "assets.csv")}
    searchLabel="자산 검색" placeholder="자산번호·호스트·IP·시리얼·도메인·담당자 검색"
    emptyMessage="조건에 맞는 자산이 없습니다."
    before={imported ? <p className="notice" role="status">CSV 자산 정보를 반영했습니다.</p>
      : saved ? <p className="notice" role="status">자산 정보를 저장했습니다.</p> : null}
    actions={<>{importBtn}{addBtn}</>}
    filters={(apply) => <>
      <GridSelect label="구분" ariaLabel="구분 필터" value={st.kind} onChange={(kind) => apply({ kind })} options={kinds} />
      <GridSelect label="상태" ariaLabel="상태 필터" value={st.status} onChange={(status) => apply({ status })} options={statuses} />
    </>}
    renderContext={(query) => ({
      navigation: <nav className="asset-views" aria-label="자산 범위">
        {viewLink("전체", sum.assets + sum.unregistered, "", "전체 자산과 미등록 호스트")}
        {viewLink("등록 자산", sum.assets, "registered", "자산 대장")}
        {viewLink("연결됨", sum.linked, "linked", "수집 호스트와 연결")}
        {viewLink("미수집", sum.uncollected, "uncollected", "대장에만 있고 에이전트 수집이 없음")}
        {viewLink("자산 미등록", sum.unregistered, "unregistered", "수집됐지만 대장에 없음")}
        <a className="asset-kind-count" href="#/assets" title="대장 값, 미등록은 감지 값">물리 {number(sum.physical)} / VM {number(sum.virtual)}</a>
      </nav>,
      notice: (sum.kind_mismatch || sum.serial_mismatch || sum.hostname_mismatch || sum.ip_mismatch) ? <div className="notice">
        대장 값과 수집된 값이 다른 자산: 구분 {number(sum.kind_mismatch)}건 · 시리얼 {number(sum.serial_mismatch)}건 · 호스트명 {number(sum.hostname_mismatch)}건 · IP {number(sum.ip_mismatch)}건{" "}
        <a href={hashOf("#/assets", { ...st, q: query.trim(), status: "mismatch" })}>현재 조건의 불일치 보기</a>
      </div> : null,
    })}
    after={<><AdminNote /><p className="hint">
      수집 호스트와의 연결은 시리얼 → 호스트명 → IP 순으로 자동 계산합니다(모호하면 연결하지 않음). IP 만 같고 시리얼이나 호스트명이 다르면 연결하지 않습니다.
      자동 연결이 안 되는 장비는 편집 화면에서 호스트를 직접 지정하세요.
    </p></>} />;
}

async function assetForm(id, q, alive) {
  const explicitBack = returnHash(q);
  const back = explicitBack || "#/assets";
  const path = id ? `/v1/assets/${enc(id)}` : "/v1/assets";
  const getHost = (hostId) => api(`/v1/hosts/${enc(hostId)}`);
  const [physical, hosts, row, selectedHost] = await Promise.all([
    api("/v1/assets?kind=physical"), api("/v1/hosts"), id ? api(path) : null,
    !id && q.get("host") ? getHost(q.get("host")) : null,
  ]);
  const hardware = selectedHost?.hardware;
  const kindUnclear = !!selectedHost && !["physical", "virtual"].includes(hardware?.kind);
  const addresses = selectedHost?.interfaces.filter((item) => !item.internal).flatMap((item) => item.addresses.map((address) => address.split("/")[0]));
  const asset = row?.asset || (selectedHost ? {
    kind: kindUnclear ? "" : hardware.kind, serial: hardware?.serial || "",
    hostname: selectedHost.host.hostname, domain: hardware?.domain || "", host_id: selectedHost.host.host_id,
    ip: addresses.find((address) => !address.includes(":")) || addresses[0] || "",
  } : {});
  let collected = null, collectionError = null;
  if (row?.host_id) {
    try { collected = await getHost(row.host_id); }
    catch (failure) { collectionError = failure; }
  }
  const detected = collected?.hardware;
  const title = id ? `자산 ${asset.asset_no}` : "자산 추가";
  return <AssetEditor asset={asset} row={row} title={title} back={back} backLabel={explicitBack ? "← 돌아가기" : "← 자산 목록"}
    kindUnclear={kindUnclear} hosts={hosts} physical={physical.filter((item) => item.asset && String(item.asset.id) !== String(id))}
    collected={collected}
    kept={formDrafts.get(location.hash)}
    registerDraft={(form) => {
      const guard = { hash: location.hash, ...form };
      unsavedAsset.current = guard;
      formDrafts.delete(guard.hash);
      return () => { if (unsavedAsset.current === guard) unsavedAsset.current = null; };
    }}
    getLatest={id ? () => api(path) : null}
    save={async (data, revision) => {
      await api(path, { method: id ? "PUT" : "POST", body: JSON.stringify({ ...data, ...(id ? { expected_revision: revision } : {}) }) });
      if (!alive()) return;
      unsavedAsset.current = null;
      const [targetPath, query] = (returnHash(q, "success") || back).split("?");
      const params = new URLSearchParams(query);
      params.set("saved", "1");
      location.hash = `${targetPath}?${params}`;
    }}
    remove={id ? async () => {
      await api(path, { method: "DELETE" });
      if (!alive()) return;
      unsavedAsset.current = null;
      location.hash = back;
    } : null}
    summary={row && <div className="panel"><dl className="kv">
      <dt>상태</dt><dd>{assetStatusBadge(row.status)}{flagBadges(row.flags)}</dd>
      <dt>수집 호스트</dt><dd>{linkedHost(row)}</dd>
      {detected && <><dt>수집된 장비</dt><dd>
        {kindLabel(detected.kind)}{detected.virt ? ` (${detected.virt})` : ""} · {detected.vendor} {detected.model} · 시리얼 {detected.serial || "읽지 못함"}
      </dd></>}
      {collectionError && <div className="error full" role="alert">연결된 호스트의 비교 정보를 불러오지 못했습니다: {collectionError.message}. 자산 대장 입력과 저장은 계속할 수 있습니다.</div>}
      {row.vms?.length > 0 && <><dt>올라간 VM</dt><dd>{row.vms.map((vm) => <div key={vm.id}>
        <a href={`#/assets/${vm.id}`}>{vm.asset_no}</a> {vm.hostname || ""}
      </div>)}</dd></>}
    </dl></div>} />;
}
