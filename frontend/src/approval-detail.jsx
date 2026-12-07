import { useState } from "react";
import { ApprovalActionDialog } from "./approval-request-dialog";
import { SortableGrid } from "./ui-table";

const num = (value) => Number.isFinite(Number(value)) ? Number(value) : 0;
const counts = (batch) => batch.status_counts || {};
const impactCounts = (batch) => batch.security_impact_counts || {};

export function batchStatusSummary(batch, requestLabel) {
  const c = counts(batch);
  const total = num(batch.item_count);
  const approved = num(c.approved), rejected = num(c.rejected), withdrawn = num(c.withdrawn);
  const needsChanges = num(c.needs_changes);
  const pending = num(c.submitted) + num(c.reviewing);
  const terminal = num(batch.terminal_count);
  if (total > 0 && terminal === total) {
    return `처리 완료 · 승인 ${approved} / 반려 ${rejected} / 철회 ${withdrawn}`;
  }
  const handled = approved + rejected + withdrawn;
  if (handled > 0) return `일부 처리 · 승인 ${approved} / 반려 ${rejected} · 남은 요청 ${pending + needsChanges}건`;
  if (needsChanges > 0) return `요청자 보완 대기 ${needsChanges}건`;
  if (pending > 0) return `검토 중 ${pending}건`;
  return batch.status === "mixed" ? "요청별 처리 상태 확인" : requestLabel(batch.status);
}

export function batchSecuritySummary(batch) {
  const c = impactCounts(batch);
  const parts = [];
  if (num(c.confirmed)) parts.push(`영향 확인 ${num(c.confirmed)}`);
  if (num(c.needs_review)) parts.push(`확인 필요 ${num(c.needs_review)}`);
  if (num(c.not_assessed)) parts.push(`미평가 ${num(c.not_assessed)}`);
  if (num(c.no_observed_match)) parts.push(`확정 일치 없음 ${num(c.no_observed_match)}`);
  if (num(c.not_affected)) parts.push(`영향 없음 ${num(c.not_affected)}`);
  return parts.length ? parts.join(" · ") : "정보 없음";
}

const labels = {
  assign: "담당 배정", request_changes: "보완 요청", approve: "승인", reject: "반려",
  withdraw: "요청 철회", resubmit: "보완 후 재제출", revoke_approval: "승인 취소",
};
const danger = (action) => action === "reject" || action === "revoke_approval";
const pending = (item) => ["submitted", "reviewing", "needs_changes"].includes(item.status);
const activeReview = (item) => ["submitted", "reviewing"].includes(item.status);
const ownApproval = (item) => Array.isArray(item.approvals)
  ? item.approvals.some((approval) => approval.effective_state === "active") : item.approval_status === "active";

function actionsFor(item, admin, requester, batch) {
  const actions = [];
  if (admin) {
    if (pending(item)) actions.push("assign");
    if (activeReview(item)) actions.push("request_changes");
    if (item.status === "reviewing" && (!batch || item.current_installed === true)) actions.push("approve");
    if (pending(item)) actions.push("reject");
    if (item.status === "approved" && ownApproval(item)) actions.push("revoke_approval");
  }
  if (requester && item.status === "needs_changes") actions.push("resubmit");
  if (requester && pending(item)) actions.push("withdraw");
  return actions;
}

const success = (action, count) => ({
  assign: `요청 ${count}건의 담당자를 지정했습니다.`, request_changes: `요청 ${count}건에 보완을 요청했습니다.`,
  approve: `요청 ${count}건을 승인했습니다.`, reject: `요청 ${count}건을 반려했습니다.`, withdraw: `요청 ${count}건을 철회했습니다.`,
  resubmit: `보완한 요청 ${count}건을 다시 제출했습니다.`, revoke_approval: `요청 ${count}건의 승인을 취소했습니다.`,
})[action];

function backLabel(back) {
  const [path] = back.split("?");
  if (path.startsWith("#/hosts/")) return "호스트 소프트웨어로 돌아가기";
  if (path.startsWith("#/assets/")) return "자산 소프트웨어로 돌아가기";
  if (path.startsWith("#/sw-requests/batches/")) return "묶음 요청 상세";
  return path === "#/sw-requests" ? "승인 요청 목록" : "이전 화면";
}

export function BatchDetail({
  initial, admins, callerUserId, canDecide, canRequest, back, requestLabel, impactLabel, compactTime, cveHref, childHref, submit,
}) {
  const [batch, setBatch] = useState(initial);
  const [selected, setSelected] = useState(() => new Set());
  const [dialog, setDialog] = useState(null);
  const [message, setMessage] = useState("");
  const items = batch.items || [];
  const permitted = (item) => actionsFor(item, canDecide, canRequest, true);
  const canSelect = (item) => permitted(item).length > 0;
  const hasActions = items.some(canSelect);
  const selectedItems = items.filter((item) => selected.has(String(item.id)));
  const eligible = (chosen, action) => chosen.length > 0 && chosen.every((item) => permitted(item).includes(action));
  const host = batch.host || {};
  const hostName = host.hostname || batch.host_id || "호스트";
  function selectItem(item, checked) {
    setSelected((previous) => {
      const result = new Set(previous);
      if (checked) result.add(String(item.id));
      else result.delete(String(item.id));
      return result;
    });
  }
  const clear = () => setSelected(new Set());
  const columns = [
    { title: "선택", cls: "batch-item-select", render: (item) => {
      const reason = item.status === "reviewing" && item.current_installed !== true ? "승인하려면 이 호스트에 해당 버전이 설치되어 있어야 합니다."
        : item.status === "approved" && !ownApproval(item) ? "이 요청 항목에 현재 유효한 승인 기록이 없어 취소할 수 없습니다."
          : "현재 권한이나 요청 상태에서 처리할 작업이 없습니다.";
      return <input type="checkbox" className="batch-item-selection" data-request-id={item.id}
        aria-label={`${item.product_name || item.name} ${item.version || "버전 미기록"} 요청 선택`} disabled={!canSelect(item)}
        title={canSelect(item) ? undefined : reason} checked={selected.has(String(item.id))}
        onChange={(event) => selectItem(item, event.target.checked)} />;
    } },
    { title: "제품", cls: "batch-item-product", sort: (row) => row.product_name || row.name, render: (row) => <>
      {row.product_name || row.name}
      <span className="batch-item-sub">{row.source || "출처 미기록"}{row.arch ? ` · ${row.arch}` : ""}</span>
      <span className="batch-item-sub"><a className="batch-child-link" href={childHref(row)}>{row.request_no || `요청 ${row.id}`}</a></span>
      {row.purpose !== undefined && row.purpose !== batch.purpose && <details className="batch-item-current-request">
        <summary>보완 후 요청 내용</summary><p><strong>수정된 요청 사유</strong><br />{row.purpose || "기록 없음"}</p>
      </details>}
    </> },
    { title: "버전", cls: "batch-item-version", sort: (row) => row.version, render: (row) => row.version || "—" },
    { title: "설치 상태", cls: "batch-item-installed", render: (row) => row.current_installed === true
      ? "현재 설치됨" : <span className="batch-installation-missing">현재 설치되지 않음</span> },
    { title: "요청 상태", cls: "batch-item-status", sort: (row) => row.status, render: (row) => <>
      <span className={`workflow-state request-${row.status} batch-status`}>{requestLabel(row.status)}</span>
      {row.decision_reason && ["needs_changes", "rejected"].includes(row.status) && <details className="batch-item-decision">
        <summary>처리 사유</summary><p>{row.decision_reason}</p>
      </details>}
    </> },
    { title: "현재 승인", cls: "batch-item-approval", render: (row) => row.centrally_allowed ? "중앙 사전 허용"
      : row.approval_status === "active" ? <>승인됨{row.current_approval_until && <> · {compactTime(row.current_approval_until)}</>}</>
        : row.approval_status === "not_active" ? "미승인" : "확인 필요" },
    { title: "보안 영향", cls: "batch-item-impact", render: (row) => {
      const status = row.security_impact?.status || row.security_impact;
      return <span className={`batch-impact${status === "confirmed" ? " is-confirmed" : ""}`}>{impactLabel(status)}</span>;
    } },
    { title: "CVE", cls: "batch-item-cves", render: (row) => row.impact_cves?.length ? <span className="batch-cve-list">
      {row.impact_cves.map((cve) => <span className="batch-cve-item" key={cve.cve_id}>
        {cve.is_kev && <span className="batch-kev">KEV</span>} <a href={cveHref(row, cve, batch)}>{cve.cve_id}</a>
        <span className="batch-cve-impact"> · {impactLabel(cve.impact_status)}</span>
      </span>)}
    </span> : "매핑 없음" },
    { title: "담당 / 기한", cls: "batch-item-assignment", render: (row) => <>
      {row.assignee_name || "미배정"}<span className="batch-item-sub">{compactTime(row.due_at)}</span>
    </> },
    { title: "작업", cls: "batch-item-actions", render: (item) => <div className="batch-item-action-list">
      {permitted(item).map((action) => <button type="button" key={action} className={`batch-item-action${danger(action) ? " danger" : ""}`}
        data-batch-action={action} data-request-id={item.id} aria-label={`${item.product_name || item.name} ${labels[action]}`}
        onClick={(event) => setDialog({ action, items: [item], opener: event.currentTarget })}>{labels[action]}</button>)}
    </div> },
  ];
  const selectionTools = <>
    <div className="batch-detail-selection-tools">
      <span className="batch-selection-count" role="status" aria-live="polite">선택 {selectedItems.length}개</span>
      <button type="button" data-batch-select-all="" disabled={!hasActions}
        onClick={() => setSelected(new Set(items.filter(canSelect).map((item) => String(item.id))))}>현재 처리할 수 있는 요청 모두 선택</button>
      <button type="button" data-batch-clear-selection="" disabled={!selectedItems.length} onClick={clear}>선택 해제</button>
    </div>
    {selectedItems.length > 0 && <div className="batch-bulk-toolbar">
      <span className="batch-selection-count" role="status" aria-live="polite">선택 {selectedItems.length}개</span>
      {Object.keys(labels).filter((action) => ["withdraw", "resubmit"].includes(action) ? canRequest : canDecide).map((action) => {
        const allowed = eligible(selectedItems, action);
        return <button type="button" key={action} className={danger(action) ? "danger" : undefined} data-batch-action={action} data-bulk="true"
          disabled={!allowed} title={allowed ? undefined : "선택한 모든 요청의 현재 상태에서 사용할 수 있는 처리만 일괄 적용할 수 있습니다."}
          onClick={(event) => setDialog({ action, items: selectedItems, opener: event.currentTarget })}>선택한 요청 {labels[action]}</button>;
      })}
      <button type="button" className="link" onClick={clear}>선택 해제</button>
    </div>}
  </>;
  return <div className="workflow-page batch-detail-page">
    <div className="toolbar batch-detail-back"><a href={back}>← {backLabel(back)}</a></div>
    <div className="page-heading"><div><h1>{batch.batch_no || `요청 ${batch.id}`}</h1><p className="muted">
      {hostName}{host.asset_no ? ` · 자산 ${host.asset_no}` : ""}</p></div></div>
    <div className="batch-detail-context">
      <div><strong><a href={`#/hosts/${encodeURIComponent(batch.host_id)}?section=software`}>{hostName}</a></strong>
        <span className="batch-detail-meta">{host.asset_no ? `자산 ${host.asset_no} · ` : ""}{batch.requester_name || "요청자 미상"} · {compactTime(batch.created_at)}</span>
      </div>
      <div className="batch-detail-status"><strong>{batchStatusSummary(batch, requestLabel)}</strong>
        <span className="batch-detail-meta">소프트웨어 {batch.item_count || items.length}개 · {batch.batch_no || `요청 ${batch.id}`}</span>
      </div>
    </div>
    <section className="batch-detail-reasons"><h2>처음 제출한 요청 사유</h2><p>{batch.purpose || "기록 없음"}</p></section>
    <p className="batch-security-summary">요청한 소프트웨어의 보안 영향: {batchSecuritySummary(batch)}</p>
    <SortableGrid frame={{ title: "소프트웨어별 요청 상태", icon: "sw-requests" }} columns={columns} rows={items}
      beforeRows={() => selectionTools} options={{ fixed: true, wrapClass: "batch-item-grid",
        tableClass: hasActions ? "batch-item-table batch-item-table-with-actions" : "batch-item-table",
        ariaLabel: "소프트웨어 승인 요청 항목", caption: "소프트웨어별 요청 상태" }} emptyMessage="요청 항목이 없습니다." />
    <details className="batch-history-details"><summary>각 소프트웨어 요청의 처리 이력</summary>
      <p>요청 번호를 열면 해당 항목의 판정·승인·변경 이력을 확인할 수 있습니다.</p>
    </details>
    {message && <div className="feedback" role="status">{message}<button type="button" aria-label="알림 닫기" onClick={() => setMessage("")}>닫기</button></div>}
    {dialog && <ApprovalActionDialog {...dialog} label={labels[dialog.action]} admins={admins} batch={batch} callerUserId={callerUserId}
      onClose={() => setDialog(null)} submit={async (payload) => {
        const updated = await submit(dialog.action, dialog.items, payload);
        setBatch(updated);
        clear();
        setDialog(null);
        setMessage(success(dialog.action, dialog.items.length));
      }} />}
  </div>;
}

export function RequestDetail({ initial, back, admins, callerUserId, canDecide, canRequest, requestLabel, time, submit }) {
  const [item, setItem] = useState(initial);
  const [dialog, setDialog] = useState(null);
  const label = (action) => action === "assign" && item.assignee_id ? "담당 재배정"
    : action === "revoke_approval" ? "승인 범위 취소" : labels[action];
  const approvalColumns = [
    { title: "호스트", render: (row) => <a href={`#/hosts/${encodeURIComponent(row.host_id)}`}>{row.host_id}</a> },
    { title: "승인 버전", render: (row) => row.version },
    { title: "유효 기간", render: (row) => <>{time(row.valid_from)} – {time(row.valid_until)}</> },
    { title: "상태", render: (row) => <span className={`badge ${row.effective_state === "active" ? "ok" : "neutral"}`}>{row.effective_state}</span> },
    { title: "결정자 / 사유", render: (row) => `${row.decided_by_name} · ${row.reason}` },
  ];
  const historyColumns = [
    { title: "시각", sort: (row) => row.occurred_at, render: (row) => time(row.occurred_at) },
    { title: "변경자", render: (row) => row.actor_name },
    { title: "작업", render: (row) => row.action },
    { title: "상태", render: (row) => `${row.from_status || "-"} → ${row.to_status}` },
    { title: "사유 / 세부 내용", render: (row) => <>{row.reason || "-"}
      <details><summary>세부 내용</summary><pre className="json">{JSON.stringify(row.detail, null, 2)}</pre></details></> },
  ];
  return <div className="grid-stack">
    <div className="page-heading"><div><h1>{item.request_no}</h1>
      <p className="muted">{item.product_name || item.name} · {item.version || "버전 미기록"}</p></div>
      <a className="button-link" href={back}>← {backLabel(back)}</a>
    </div>
    <div className="action-bar">
      <span className={`workflow-state request-${item.status}`}>{requestLabel(item.status)}</span>
      {actionsFor(item, canDecide, canRequest, false).map((action) => <button type="button" key={action}
        className={danger(action) ? "danger" : ["assign", "approve", "resubmit"].includes(action) ? "primary" : undefined}
        onClick={(event) => setDialog({ action, opener: event.currentTarget })}>
        {action === "resubmit" ? "같은 요청 번호로 재제출" : action === "revoke_approval" ? "현재 승인 취소" : label(action)}
      </button>)}
    </div>
    <div className="request-grid">
      <section className="panel"><h2>요청 내용</h2><dl className="detail-list">
        <dt>제품</dt><dd><a href={`#/software/${encodeURIComponent(item.name)}`}>{item.product_name || item.name}</a> · {item.source} · {item.arch}</dd>
        <dt>버전</dt><dd>{item.version}</dd><dt>요청자</dt><dd>{item.requester_name}</dd>
        <dt>대상 호스트</dt><dd>{item.hosts.map((host) => <a key={host.host_id} href={`#/hosts/${encodeURIComponent(host.host_id)}`}>{host.hostname}</a>)}</dd>
        <dt>요청 사유</dt><dd>{item.purpose}</dd>
        <dt>담당 / 처리 기한</dt><dd>{item.assignee_name || "미배정"} · {time(item.due_at)}</dd>
        <dt>승인 유효 기한</dt><dd>{time(item.approval_until)}</dd>
        <dt>최근 판정 사유</dt><dd>{item.decision_reason || "-"}</dd>
        <dt>생성 / 갱신</dt><dd>{time(item.created_at)} · {time(item.updated_at)}</dd>
      </dl></section>
      <SortableGrid frame={{ title: "유효 승인 범위", icon: "sw-requests" }} columns={approvalColumns} rows={item.approvals}
        emptyMessage="승인 기록이 없습니다." />
    </div>
    <SortableGrid frame={{ title: "변경 이력", icon: "events" }} columns={historyColumns} rows={item.history} emptyMessage="요청 이력이 없습니다." />
    {dialog && <ApprovalActionDialog {...dialog} label={label(dialog.action)} admins={admins} batch={item} items={[item]}
      callerUserId={callerUserId} onClose={() => setDialog(null)} submit={async (payload) => {
        const updated = await submit(dialog.action, item, payload);
        if (updated) setItem(updated);
        setDialog(null);
      }} />}
  </div>;
}
