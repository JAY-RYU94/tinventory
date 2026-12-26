import { useMemo, useState } from "react";
import { EditorDialog, FormField } from "./form-controls";
import { VersionStatus, versionViolation } from "./version-policy";
import { requestableSoftware } from "./host-software";
import { GridSearch, GridToggle, SortableGrid } from "./ui-table";

const nameOf = (row) => row.product_name || row.name;
const hostOf = (row) => row.hostname || row.host_id;
const endpoint = "/v1/software-request-batches";

function mergeVersions(items) {
  const products = new Map();
  for (const row of items) {
    const key = JSON.stringify([row.host_id, row.source, row.name, row.arch]);
    if (!products.has(key)) products.set(key, { ...row, versions: [] });
    products.get(key).versions.push(row);
  }
  return [...products.values()];
}

function groupInstalls(items) {
  const products = new Map();
  for (const row of items) {
    const key = JSON.stringify([row.source, row.name, row.arch]);
    if (!products.has(key)) products.set(key, { ...row, key, installs: [], eligible: [] });
    const group = products.get(key);
    group.installs.push(row);
    if (requestableSoftware(row)) group.eligible.push(row);
  }
  return [...products.values()].map((group) => {
    const versions = group.installs.flatMap((install) => install.versions);
    return { ...group, version: [...new Set(versions.map((row) => row.version))].join(", "),
      violations: group.installs.filter((install) => install.versions.some(versionViolation)).length };
  });
}

function approvalLabel(row) {
  if (row.centrally_allowed) return "중앙 사전 허용";
  if (row.approval_status === "active") return "승인됨";
  if (row.has_pending) return "신청 진행 중";
  return row.category === "needs_review" ? "신청 가능 · 분류 확인 필요" : "신청 가능";
}

function BulkDialog({ selected, opener, onClose, api, errorMessage }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [receipts, setReceipts] = useState(null);
  const hosts = new Map(selected.map((row) => [row.host_id, hostOf(row)]));
  const products = groupInstalls(selected);
  async function submit(event) {
    event.preventDefault();
    if (busy) return;
    const purpose = new FormData(event.currentTarget).get("purpose").trim();
    if (purpose.length < 5) { setError("요청 사유를 5자 이상 입력하세요."); return; }
    setBusy(true);
    setError("");
    try {
      const items = selected.map(({ host_id, source, name, arch }) => ({ host_id, source, name, arch }));
      const result = await api(`${endpoint}/bulk`, { method: "POST", body: JSON.stringify({ purpose, items }) });
      setReceipts(result.batches);
    } catch (failure) {
      setError([403, 409, 422].includes(failure.status)
        ? `${failure.message} 접수된 항목이 없습니다. 목록을 새로고침한 뒤 다시 선택하세요.`
        : `${errorMessage(failure)} 신청 내역을 확인한 후 다시 시도하세요.`);
    } finally { setBusy(false); }
  }
  return <EditorDialog className="batch-request-dialog" opener={opener} busy={busy}
    title={receipts ? "SW 사용 신청 접수 완료" : "SW 사용 신청 확인"}
    onClose={() => { onClose(); if (receipts) location.hash = "#/sw-requests"; }}>
    {(close) => receipts ? <>
      <p role="status">서버 {hosts.size}대의 설치 {selected.length}건을 접수했습니다.</p>
      <ul className="batch-request-summary sw-bulk-summary">{receipts.map((item) => <li key={item.id}>
        <a href={`#/sw-requests/batches/${item.id}`}>{item.batch_no}</a> · {hosts.get(item.host_id)} · {item.item_count}개
      </li>)}</ul>
      <div className="dialog-actions"><a className="button-link primary" href="#/sw-requests">신청 내역 보기</a></div>
    </> : <form className="form" onSubmit={submit}>
      <div className="full">
        <p><strong>서버 {hosts.size}대 · 설치 {selected.length}건</strong>을 서버별로 묶어 신청합니다.</p>
        <p className="hint">사용 승인은 제품의 모든 버전에 적용됩니다. 버전 위반 여부는 별도로 표시합니다.</p>
        <ul className="batch-request-summary sw-bulk-summary">{products.map((group) => <li key={group.key}>
          <strong>{nameOf(group)} {group.version}</strong> · {group.source} {group.arch}
          <div className="muted">{group.installs.map(hostOf).join(", ")}</div>
        </li>)}</ul>
      </div>
      <FormField label="공통 요청 사유">
        <textarea required rows={3} minLength={5} maxLength={2000} name="purpose" disabled={busy}
          placeholder="선택한 소프트웨어를 업무에 사용하는 이유를 입력하세요." />
      </FormField>
      {error && <div className="error full" role="alert">{error}{" "}
        <button type="button" className="link" onClick={() => location.reload()}>목록 새로고침</button>
      </div>}
      <div className="dialog-actions full">
        <button type="button" disabled={busy} onClick={() => close()}>취소</button>
        <button type="submit" className="primary" disabled={busy}>{busy ? "접수 중…" : "승인 요청 제출"}</button>
      </div>
    </form>}
  </EditorDialog>;
}

export function SoftwareRequestPicker({ items, api, errorMessage }) {
  const [query, setQuery] = useState("");
  const [onlyEligible, setOnlyEligible] = useState(false);
  const [selected, setSelected] = useState(new Set());
  const [opener, setOpener] = useState(null);
  const term = query.trim().toLowerCase();
  const installs = useMemo(() => mergeVersions(items), [items]);
  const groups = useMemo(() => groupInstalls(installs.filter((row) =>
    (!onlyEligible || requestableSoftware(row)) && (!term ||
      [row.name, row.product_name, ...row.versions.map((item) => item.version), row.source, row.arch, hostOf(row)]
        .some((text) => text?.toLowerCase().includes(term))))), [installs, term, onlyEligible]);
  const eligible = groups.flatMap((group) => group.eligible);
  const selectedHosts = new Set([...selected].map((row) => row.host_id)).size;
  function change(rows, include) {
    setSelected((prior) => {
      const next = new Set(prior);
      for (const row of rows) if (requestableSoftware(row)) {
        if (include) next.add(row); else next.delete(row);
      }
      return next;
    });
  }
  const columns = [
    { title: "소프트웨어", rowHeader: true, sort: nameOf, render: (group, { expanded, toggle }) => <>
      <button type="button" className="row-expand-toggle" aria-expanded={expanded} onClick={toggle}>{nameOf(group)}</button>
      <span className="sw-picker-compact">{group.version || "버전 미기록"} · 설치 {group.installs.length}대</span>
      {group.violations > 0 && <div><span className="badge err">버전 위반 {group.violations}대</span></div>}
      <span className="batch-item-sub">{group.source} {group.arch}{group.category === "needs_review" && " · 분류 확인 필요"}</span>
    </> },
    { title: "설치 버전", cls: "sw-picker-wide", sort: (group) => group.version, render: (group) => group.version || "미기록" },
    { title: "설치 서버", cls: "sw-picker-wide", align: "right", sort: (group) => group.installs.length, render: (group) => `${group.installs.length}대` },
    { title: "신청 가능", sort: (group) => group.eligible.length, render: (group) => {
      const approved = group.installs.filter((row) => row.approval_status === "active").length;
      const pending = group.installs.filter((row) => row.has_pending && row.approval_status !== "active").length;
      return <>{group.eligible.length > 0 && <strong>{group.eligible.length}대</strong>}
        {approved > 0 && <span className="batch-item-sub">승인됨 {approved}대</span>}
        {pending > 0 && <span className="batch-item-sub">신청 진행 중 {pending}대</span>}
        {!group.version.trim() && <span className="batch-item-sub">버전 미기록</span>}</>;
    } },
    { title: "신청 목록", render: (group) => {
      const count = group.eligible.filter((row) => selected.has(row)).length;
      const full = count === group.eligible.length;
      return group.eligible.length ? <><button type="button" aria-label={`${nameOf(group)} ${group.version} ${full ? "제외" : "추가"}`}
        onClick={() => change(group.eligible, !full)}>{full ? "제외" : count ? "모두 추가" : "추가"}</button>{count > 0 && <span className="batch-item-sub">{count}대 선택</span>}</> : "—";
    } },
  ];
  return <div className="list-workspace sw-picker">
    <a href="#/sw-requests" className="back-link">← SW 사용 신청</a>
    <SortableGrid frame={{ title: "SW 목록에서 신청", as: "h1", icon: "software",
      actions: <a className="button-link" href="#/sw-requests/new">호스트에서 신청</a> }}
      rows={groups} columns={columns} emptyMessage={items.length ? "조건에 맞는 소프트웨어가 없습니다." : "신청 범위에 설치된 업무용 앱이나 분류 확인 대상이 없습니다."}
      toolbar={<>
        <GridSearch label="설치 SW 검색" placeholder="소프트웨어·버전·서버 검색" value={query} onChange={setQuery} />
        <GridToggle label="신청 가능만" checked={onlyEligible} onChange={setOnlyEligible} />
        <button type="button" onClick={() => change(eligible, true)} disabled={!eligible.some((row) => !selected.has(row))}>
          {term ? "검색 결과 전체 추가" : "전체 추가"}
        </button>
      </>}
      options={{ tableClass: "sw-picker-table", ariaLabel: "소프트웨어별 설치 서버와 신청 상태", rowKey: (group) => group.key,
        renderExpanded: (group) => <ul className="sw-picker-hosts">{group.installs.map((row) =>
          <li key={row.host_id}>
            <label><input type="checkbox" checked={selected.has(row)} disabled={!requestableSoftware(row)}
              onChange={(event) => change([row], event.target.checked)} />{hostOf(row)}</label>
            <span>{row.versions.map((item) => <span className="sw-install-version" key={item.version}>
              {item.version || "미기록"}<VersionStatus row={item} />
            </span>)}</span>
            <span className="muted">{approvalLabel(row)}</span>
          </li>)}</ul> }}
      footer={<div className="sw-picker-actions">
        <strong role="status">선택한 서버 {selectedHosts}대 · 설치 {selected.size}건</strong>
        <button type="button" className="link" disabled={!selected.size} onClick={() => setSelected(new Set())}>전체 해제</button>
        <button type="button" className="primary" disabled={!selected.size} onClick={(event) => setOpener(event.currentTarget)}>선택 항목 일괄 신청</button>
      </div>} />
    <p className="table-note">소프트웨어 이름을 펼치면 서버별로 선택할 수 있습니다. 전체 추가는 승인된 설치와 본인의 진행 중인 신청을 제외합니다.</p>
    {opener && <BulkDialog selected={[...selected]} opener={opener} onClose={() => setOpener(null)} api={api} errorMessage={errorMessage} />}
  </div>;
}
