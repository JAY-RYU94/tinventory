import { useState } from "react";
import { flushSync } from "react-dom";
import { openHostRequest, pendingRequest, registerPreapproval, RENEWAL_DAYS, requestableSoftware } from "./approval-actions";
import { softwareLink } from "./cells";
import {
  APPROVAL_STATUS, approvalLabel, IMPACT_STATUS, impactOrder, labelOptions, number, PRODUCT_CATEGORIES, productLabel, requestLabel,
} from "./labels";
import { useLatest } from "./latest";
import { enc } from "./navigation";
import { api, isAdmin, isAdminSession, session } from "./session";
import { fmtTime, remaining, timeEl } from "./time";
import { GridSearch, GridSelect, SortableGrid } from "./ui-table";
import { VersionStatus, versionViolation } from "./version-policy";
import { ProductImpact, UnjudgedNotes } from "./vulnerability-status";

// 신청은 제품에 붙는다. 같은 제품의 두 버전은 고르는 것도 하나다.
const productKey = (row) => JSON.stringify([row.source || "", row.name || "", row.arch || ""]);
const installKey = (row) => JSON.stringify([row.source || "", row.name || "", row.arch || "", row.version || ""]);

const softwareOptions = {
  fixed: true, pinFirst: true, wrapClass: "software-grid", tableClass: "software-table", rowKey: installKey,
  ariaLabel: "설치 소프트웨어 및 승인·취약점 상태", caption: "설치 소프트웨어",
};
const filters = [["", "설치 전체"], ["allowed", "허용 목록"], ["requestable", "신청 대상"], ["violation", "버전 위반"], ["os_package", "OS 패키지"],
  ["development_dependency", "개발 의존성"]];
const dependencyScopes = { runtime: "실행", development: "개발", unknown: "범위 미확인" };

const nameLink = (hostId, row, cls) => softwareLink(row.product_name || row.name, row, { cls, scope: { version: row.version, host: hostId, return: location.hash } });

function softwareColumns(hostId, preapprove) {
  const statusAccess = session.role === "admin" || session.role === "request";
  const canPreapprove = isAdminSession();
  return [
    { title: "소프트웨어", cls: "software-name", sort: (row) => row.product_name || row.name,
      render: (row) => nameLink(hostId, row, "workflow-primary-link") },
    { title: "설치 버전", cls: "software-version", sort: (row) => row.version, render: (row) => <>{row.version || "버전 미기록"}<VersionStatus row={row} /></> },
    { title: "출처", cls: "software-source", render: (row) => <span title={row.source || "출처 미기록"}>
      {row.source || "—"}{row.arch ? ` · ${row.arch}` : ""}
    </span> },
    { title: "의존 범위", cls: "software-scope", sort: (row) => row.dependency_scope || "",
      render: (row) => row.package_type === "library" ? dependencyScopes[row.dependency_scope] || "범위 미확인" : "—" },
    { title: "분류", cls: "software-category",
      render: (row) => row.category_label || productLabel(row.category) },
    { title: "사용 승인", cls: "software-approval", sort: (row) => row.approval_status,
      render: (row) => row.centrally_allowed ? <span className="central-permission">중앙 사전 허용</span> : <>
        {approvalLabel(row.approval_status)}
        {row.renewable && ` · ${remaining(row.approval_until)}`}
        {row.approval_status === "active" && <span className="batch-item-sub">{row.approval_until ? <>{timeEl(row.approval_until)}까지</> : "무기한"}</span>}
        {canPreapprove && <button type="button" className="link inline-permission"
          aria-label={[row.name, row.version, "중앙 사전 허용"].filter(Boolean).join(" ")}
          onClick={(event) => preapprove(event.currentTarget, row)}>사전 허용</button>}
      </> },
    { title: "요청 상태", cls: "software-request-state", sort: (row) => row.request_status,
      render: (row) => {
        if (row.request_status) {
          const href = row.batch_id ? `#/sw-requests/batches/${enc(row.batch_id)}`
            : row.request_id ? `#/sw-requests/${enc(row.request_id)}` : "";
          return href ? <a className="workflow-state-link" href={href}>{requestLabel(row.request_status)}</a>
            : <span className={`workflow-state request-${row.request_status}`}>{requestLabel(row.request_status)}</span>;
        }
        return statusAccess ? <span className="workflow-state">요청 없음</span>
          : <span className="workflow-state" title="요청 이력은 권한 범위에 따라 표시됩니다.">—</span>;
      } },
    { title: "취약점 영향", cls: "software-impact", sort: (row) => impactOrder(row.impact_status),
      render: (row) => <ProductImpact hostId={hostId} row={row} /> },
  ];
}

export function HostSoftware({
  summary: initialSummary, summaryError, fallback, hostId, host, assetNo, requester, allowed, scopeMessage, scopeUnread,
  initialQuery, initialFilter, setLocation, reload, searchRef, assetView,
}) {
  const [summary, setSummary] = useState(initialSummary);
  const [query, setQuery] = useState(initialQuery);
  const [filter, setFilter] = useState(initialFilter);
  const [facets, setFacets] = useState(assetView?.initial || {});
  const [selected, setSelected] = useState(() => new Map());
  const [limitMessage, setLimitMessage] = useState("");
  const matching = (row, value) => {
    if (value === "allowed") return row.approval_status === "active";
    if (value === "violation") return versionViolation(row);
    if (value === "requestable") return requestableSoftware(row);
    return !value || row.category === value;
  };
  const term = query.trim().toLocaleLowerCase("ko-KR");
  const found = (...values) => values.some((value) => String(value || "").toLowerCase().includes(term));
  const filtered = summary ? summary.filter((row) =>
    matching(row, filter) && (!facets.category || row.category === facets.category)
    && (!facets.approval || row.approval_status === facets.approval)
    && (!facets.impact || row.impact_status === facets.impact)
    && found(row.name, row.product_name, row.publisher, row.source, row.arch, row.version, assetView && row.category))
    : fallback.filter((row) => found(row.name, row.source, row.arch, row.version));
  function change(nextQuery, nextFilter, nextFacets = facets) {
    setQuery(nextQuery);
    setFilter(nextFilter);
    setFacets(nextFacets);
    setLocation(nextQuery.trim(), nextFilter, nextFacets);
  }
  function clearSelection() {
    setSelected(new Map());
    setLimitMessage("");
  }
  // 사전 허용과 신청이 바꾸는 것은 이 목록뿐이다. 화면을 다시 그리면 고른 항목과 정렬, 다른 칸에 쓰던 글이 사라진다.
  const show = useLatest(({ items }) => {
    const requestable = new Map(items.filter(requestableSoftware).map((row) => [productKey(row), row]));
    flushSync(() => {
      setSummary(items);
      setSelected((previous) => new Map([...previous.keys()].filter((key) => requestable.has(key)).map((key) => [key, requestable.get(key)])));
    });
  });
  // back: 초점이 돌아갈 곳. 누른 단추와 그 행은 그사이 꺼지거나 사라질 수 있어 마지막에는 표를 적는다.
  // onFail: 등록한 것은 화면을 다시 그려서라도 보인다. 저장하지 못한 창을 닫을 때는 그대로 둔다.
  async function refresh(back, onFail) {
    try { await show(api(`/v1/hosts/${enc(hostId)}/software-summary`)); }
    catch {
      if (back.at(-1).isConnected) onFail();
      return;
    }
    const { activeElement } = document;
    if (activeElement === document.body || activeElement.disabled) {
      back.find((place) => place.isConnected && !place.disabled)?.focus({ preventScroll: true });
    }
  }
  function preapprove(opener, row) {
    // 앞의 답이 늦게 오면 창이 열린 사이에도 단추가 사라진다. 돌아갈 곳은 누를 때 찾아 둔다.
    const back = [opener.closest("tr").querySelector("a"), opener.closest("[role=region]")];
    registerPreapproval(opener, { onSaved: () => refresh(back, reload), reread: () => refresh(back, () => {}) }, row);
  }
  function requestSelected(opener) {
    const back = [opener, opener.closest("section").querySelector("[role=region]")];
    openHostRequest(hostId, host, assetNo, [...selected.values()], opener, { onClear: clearSelection, reread: () => refresh(back, () => {}) });
  }
  function toggle(row, checked) {
    setSelected((previous) => {
      const next = new Map(previous);
      if (checked && requestableSoftware(row) && next.size < 100) next.set(productKey(row), row);
      if (!checked) next.delete(productKey(row));
      return next;
    });
    setLimitMessage("");
  }
  function disabledReason(row) {
    if (row.centrally_allowed) return "중앙 사전 허용 항목으로 신청 없이 사용할 수 있습니다.";
    if (row.category === "os_package") return "OS 패키지는 사용 승인 요청 대상이 아닙니다.";
    if (row.category === "development_dependency") return "개발 라이브러리·의존성은 사용 승인 요청 대상이 아닙니다.";
    if (!["business_app", "needs_review"].includes(row.category)) return "제품 분류를 확인해야 요청할 수 있습니다.";
    if (row.approval_status === "active" && !row.approval_until) return "현재 유효한 승인이 있습니다.";
    if (row.approval_until && !row.renewable) return `${fmtTime(row.approval_until)}까지 승인되어 있습니다. 만료 ${RENEWAL_DAYS}일 전부터 갱신을 신청할 수 있습니다.`;
    if (pendingRequest(row)) return isAdmin() ? "이 호스트에서 해당 제품의 요청을 처리하고 있습니다." : "진행 중인 본인 요청을 상세에서 보완·철회할 수 있습니다.";
    if (selected.size >= 100) return "한 번에 최대 100개까지 요청할 수 있습니다.";
    return "현재 승인 상태를 확인할 수 없습니다.";
  }
  const columns = summary ? softwareColumns(hostId, preapprove) : [
    { title: "패키지", sort: (row) => row.name, render: (row) => nameLink(hostId, row) },
    { title: "버전", mono: true, sort: (row) => row.version, render: (row) => row.version || "-" },
    { title: "아키텍처", sort: (row) => row.arch, render: (row) => row.arch || "-" },
    { title: "출처", sort: (row) => row.source, render: (row) => row.source },
  ];
  if (summary && allowed) columns.unshift({
    title: "선택", cls: "software-select-column", render: (row) => {
      const key = productKey(row);
      const label = `${row.product_name || row.name} ${row.version || "버전 미기록"} 선택`;
      const checked = selected.has(key);
      const eligible = requestableSoftware(row) && (checked || selected.size < 100);
      return <label className="batch-selection-label">
        <input className="batch-selection-checkbox" type="checkbox" data-software-key={key} aria-label={label}
          checked={checked} disabled={!eligible} title={eligible ? undefined : disabledReason(row)}
          onChange={(event) => toggle(row, event.target.checked)} />
        <span className="sr-only">{label}</span>
      </label>;
    },
  });
  const selectionBar = summary && requester ? (shown) => {
    const visible = new Map(shown.map((row) => [productKey(row), row]));
    const hidden = [...selected.keys()].filter((key) => !visible.has(key)).length;
    const candidates = [...visible].filter(([key, row]) => requestableSoftware(row) && !selected.has(key));
    return <div className="batch-selection-toolbar">
      <span className="batch-selection-count" role="status" aria-live="polite">
        선택 {selected.size}개 · 필터로 숨긴 항목 {hidden}개 · 한 번에 최대 100개
      </span>
      <div className="batch-selection-actions">
        <button type="button" data-batch-select-visible="" disabled={!allowed || !candidates.length || selected.size >= 100} onClick={() => {
          if (selected.size + candidates.length > 100) {
            setLimitMessage(`현재 화면의 항목을 모두 선택하면 100개를 넘습니다. 이미 ${selected.size}개를 선택했습니다. 필터를 좁히거나 개별 선택하세요.`);
            return;
          }
          setSelected(new Map([...selected, ...candidates]));
          setLimitMessage("");
        }}>현재 화면에 보이는 항목 선택</button>
        <button type="button" data-batch-clear="" disabled={!allowed || !selected.size} onClick={clearSelection}>선택 해제</button>
        <button type="button" className="primary" data-batch-open-request="" disabled={!allowed || !selected.size}
          onClick={(event) => requestSelected(event.currentTarget)}>선택 항목 승인 요청</button>
      </div>
      <span className="batch-selection-limit" role="alert">{limitMessage}</span>
      <p className="batch-selection-note">여러 앱을 선택해 묶어서 또는 SW별로 신청할 수 있습니다. 중앙 사전 허용 항목은 자동으로 허용 목록에 표시됩니다. 승인은 만료 {RENEWAL_DAYS}일 전부터 갱신을 신청할 수 있습니다.</p>
      {scopeMessage && <p className="batch-selection-scope" role="status">{scopeMessage}
        {scopeUnread && <> <button type="button" onClick={reload}>다시 시도</button></>}</p>}
    </div>;
  } : undefined;
  const assetControls = assetView && <>
    <GridSelect label="사용 승인" ariaLabel="사용 승인 필터" value={facets.approval}
      options={[["", "모든 승인 상태"], ...labelOptions(APPROVAL_STATUS)]} onChange={(value) => change(query, filter, { ...facets, approval: value })} />
    <GridSelect label="취약점 영향" ariaLabel="취약점 영향 필터" value={facets.impact}
      options={[["", "모든 영향 판정"], ...labelOptions(IMPACT_STATUS)]} onChange={(value) => change(query, filter, { ...facets, impact: value })} />
    <button type="button" className="link table-filter-reset" onClick={() => {
      change("", "", { category: "", approval: "", impact: "" });
      searchRef.current.focus();
    }}>초기화</button>
    <span className="table-toolbar-result" role="status" aria-live="polite">{number(filtered.length)}개 표시 · 전체 {number(summary.length)}개</span>
  </>;
  return <>
    {!assetView && <p className="asset-context-strip">호스트: {host}{assetNo ? ` · 자산 ${assetNo}` : " · 자산 미등록"}</p>}
    {assetView && <nav className="view-tabs" aria-label="설치 소프트웨어 분류">
      {[["", "전체"], ...Object.entries(PRODUCT_CATEGORIES)].map(([key, label]) =>
        <a key={key} href={assetView.href(query, { ...facets, category: key })} data-category={key}
          className={key === facets.category ? "active" : undefined} aria-current={key === facets.category ? "page" : undefined}
          onClick={(event) => { event.preventDefault(); change(query, filter, { ...facets, category: key }); }}>
          {label} {number(key ? summary.filter((row) => row.category === key).length : summary.length)}
        </a>)}
    </nav>}
    {!assetView && summary && <div className="software-filter-bar" role="group" aria-label="호스트 소프트웨어 목록">
      {filters.map(([key, label]) => <button type="button" key={key}
        data-filter={key} aria-pressed={filter === key} onClick={() => change(query, key)}>
        {label}<span>{number(summary.filter((row) => matching(row, key)).length)}</span>
      </button>)}
    </div>}
    {summaryError && <div className="error" role="alert">승인·취약점 요약을 불러오지 못했습니다. 기본 설치 목록을 표시합니다: {summaryError}{" "}
      <button type="button" onClick={reload}>다시 시도</button></div>}
    {summary && <UnjudgedNotes rows={summary} />}
    <SortableGrid frame={{ title: "설치 항목", icon: "software" }} columns={columns} rows={filtered}
      beforeRows={selectionBar} options={summary ? softwareOptions : undefined}
      emptyMessage={(summary || fallback).length ? "조건에 맞는 소프트웨어가 없습니다." : "수집된 소프트웨어가 없습니다."}
      toolbar={<><GridSearch label={assetView ? "설치 소프트웨어 검색" : "설치된 소프트웨어 검색"} placeholder="이름·버전·출처 검색" value={query}
        inputRef={searchRef} onChange={(next) => change(next, filter)} />{assetControls}</>} />
  </>;
}
