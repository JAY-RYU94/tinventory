import { Fragment, useEffect, useRef, useState } from "react";
import { ApprovalActionDialog } from "./approval-request-dialog";
import { hostLink, softwareLink } from "./cells";
import { PersonalLoginNote, useFeedback } from "./form-controls";
import {
  approvalLabel, approvalPeriodBadge, badge, impactBadge, impactLabel, REQUEST_ACTION, requestActionLabel, requestLabel,
} from "./labels";
import { useLatest } from "./latest";
import { enc, hashOf } from "./navigation";
import { api, errMsg, session } from "./session";
import { deadlineEl, timeEl, utcTime } from "./time";
import { SortableGrid } from "./ui-table";
import { installationScope, PRODUCT_SCOPE } from "./vulnerabilities";
import { FeedNotice } from "./vulnerability-feeds";
import { impactNote, ProductImpact, UnjudgedNotes } from "./vulnerability-status";

// 섞여 있는 상태를 모두 적는다. 하나만 고르면 관리자가 처리할 신청이 다른 상태에 가려진다.
export function batchStatusSummary(batch) {
  const present = Object.entries(batch.status_counts).filter(([, count]) => count);
  const summary = present.map(([status, count]) => `${requestLabel(status)} ${count}건`).join(" · ");
  return batch.terminal_count === batch.item_count ? `처리 완료 · ${summary}` : summary;
}

// 서버가 급한 판정부터 준다. shown 개를 넘는 판정은 묶어 적어, 표의 행이 판정 수만큼 길어지지 않는다.
export function ImpactCounts({ counts, shown = Infinity }) {
  const present = Object.entries(counts).filter(([, count]) => count);
  const rest = present.slice(shown);
  return <span className="badges">
    {present.slice(0, shown).map(([status, count]) => <span className="nobreak" key={status}>{impactBadge(status)} {count}개</span>)}
    {rest.length > 0 && <span className="nobreak muted" title={rest.map(([status, count]) => `${impactLabel(status)} ${count}개`).join(", ")}>
      외 {rest.reduce((sum, [, count]) => sum + count, 0)}개</span>}
  </span>;
}

const danger = (action) => action === "reject" || action === "revoke_approval";
const permitted = (item, action) => item.allowed_actions.includes(action);
const blocker = (item, action) => item.blocked_actions[action];
const blockedReasons = (item) => Object.entries(item.blocked_actions).map(([action, reason]) =>
  <span key={action} className="hint approval-action-reason">{reason}</span>);
// 더 처리할 것이 없는 신청. 승인한 것은 그 승인이 유효한 동안 취소할 수 있다.
const closed = (item) => ["approved", "rejected", "withdrawn"].includes(item.status)
  && !item.approvals.some((approval) => ["active", "scheduled"].includes(approval.effective_state));
const visibleActions = (items) => Object.keys(REQUEST_ACTION).filter((action) =>
  items.some((item) => permitted(item, action) || blocker(item, action)));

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

// 이력 한 줄을 창에서 보낸 모양으로 바꾼다. 담당자는 이름으로, 시각은 초보다 자세히 적혀 있다.
const asSent = ({ reason, detail }, admins) => ({ reason, purpose: detail.purpose,
  assignee_id: admins.find((user) => user.username === detail.assignee)?.id,
  due_at: utcTime(detail.due_at), approval_until: utcTime(detail.approval_until), indefinite: detail.indefinite });

// 묶음(items 가 있다)과 요청 하나가 함께 쓰는 처리: 창에서 받은 것을 path 로 보내고, 답으로 온 새 상태로 그 자리를 다시 그린다.
function useDecisions(initial, path, admins, onDecided) {
  const [subject, setSubject] = useState(initial);
  const [dialog, setDialog] = useState(null);
  const [left, setLeft] = useState(null); // 방금 닫은 창
  const [notify, feedback] = useFeedback();
  const heading = useRef(null);
  // 처리하면 누른 단추가 사라지거나 꺼지기도 한다. 그때는 그 줄의 링크로, 그것도 없으면 제목으로 초점을 옮긴다.
  useEffect(() => {
    if (left && document.activeElement === document.body) {
      [left.opener, left.link, heading.current].some((target) => { target?.focus({ preventScroll: true }); return document.activeElement === target; });
    }
  }, [left]);
  const pick = (from, ids) => (from.items || [from]).filter((item) => ids.includes(item.id));
  const show = useLatest(setSubject);
  const reread = () => show(api(path));
  function leave() {
    setDialog(null);
    setLeft(dialog);
  }

  async function submit(payload) {
    const { action, ids } = dialog;
    const chosen = pick(subject, ids);
    const revisions = subject.items ? { items: chosen.map((item) => ({ request_id: item.id, expected_revision: item.revision })) }
      : { expected_revision: subject.revision };
    try {
      await show(api(`${path}/actions`, { method: "POST", body: JSON.stringify({ action, ...revisions, ...payload }) }));
    } catch (failure) {
      if (failure.status !== 409 && !failure.unanswered) throw failure;
      const latest = pick(await reread().catch(() => { throw failure; }), ids);
      if (latest.every((item, index) => item.revision === chosen[index].revision)) throw failure;
      // 처리됐고 답만 잃었으면 이력에 내 것으로 남아 있다. 내용이 다르면 답을 잃은 뒤 고쳤거나 다른 탭에서 한 처리다
      const mine = latest.map((item, index) => item.history.find((entry) =>
        entry.revision === chosen[index].revision + 1 && entry.action === action && entry.actor_id === session.userId));
      if (!mine.every((entry) => entry && Object.entries(payload).every(([key, value]) => asSent(entry, admins)[key] === value))) {
        throw new Error(`${mine.every(Boolean) ? "앞서 보낸 처리가 이미 저장돼 있어 이번에 적은 내용은 저장하지 않았습니다."
          : "그사이 다른 곳에서 요청을 처리했습니다."} 뒤의 화면에 지금 상태를 불러왔습니다. 확인하고 다시 누르세요.`);
      }
    }
    leave();
    onDecided?.(ids);
    notify(success(action, ids.length));
  }

  return { subject, heading, open: (action, ids) => ({ currentTarget: opener }) =>
    setDialog({ action, ids, opener, link: opener.closest("tr")?.querySelector("a") }), overlay: <>
    {feedback}
    {dialog && <ApprovalActionDialog action={dialog.action} opener={dialog.opener} items={pick(subject, dialog.ids)} purpose={subject.purpose}
      admins={admins} submit={submit} onClose={(failed) => {
        leave();
        // 처리됐는데 답만 잃었으면 뒤에 보이는 것이 서버와 다르다
        if (failed) reread().then(() => setLeft({ ...dialog }), (failure) => notify(`화면을 새로 불러오지 못했습니다. ${errMsg(failure)}`, "alert"));
      }} />}
  </> };
}

// 다른 화면의 판정과 같은 도우미로 그리도록 이름을 맞춘다. 삭제한 호스트는 어느 OS 였는지 모르므로 판정을 보이지 않는다.
const withImpact = ({ security_impact: { status, cve_count, unassessed_reason }, ...item }) => (
  { ...item, impact_status: status, impact_cve_count: cve_count, unassessed_reason });
// 판정은 그 호스트에 지금 설치된 모든 버전을 합친 것이다. 링크도 버전으로 좁히지 않아야 수와 목록이 맞는다.
const everyVersion = (item) => ({ ...item, version: undefined });

// 걸린 취약점을 급한 것부터 shown 개까지. 서버도 앞부분만 보내므로 나머지는 수를 적지 않고 목록으로 잇는다.
function CveLinks({ item, hostId, shown }) {
  const scope = installationScope(hostId, everyVersion(item));
  return <span className="cve-links">
    {item.impact_cves.slice(0, shown).map((cve, index) => <Fragment key={cve.cve_id}>
      {index > 0 && " · "}
      <a href={hashOf(`#/cves/${enc(cve.cve_id)}`, { return: location.hash, impact: cve.impact_status, ...scope }, PRODUCT_SCOPE)}>{cve.cve_id}</a>
      {cve.impact_status !== item.impact_status && `(${impactLabel(cve.impact_status)})`}
      {cve.is_kev && <span className="is-urgent"> KEV</span>}
    </Fragment>)}
    {item.impact_cves.length > shown && <> · <a className="nobreak" href={hashOf("#/cves", { impact: "all", ...scope }, PRODUCT_SCOPE)}>모두 보기</a></>}
  </span>;
}

// 사용 승인과 취약점 판정은 따로 정한다. 판정은 참고할 사람이 펴 볼 수 있게 접어 둔다.
function BatchImpacts({ batch, items, title }) {
  const { host } = batch;
  return <details className="batch-history-details">
    <summary>취약점 정보 보기 (참고)</summary>
    <p>SW 사용 승인과 CVE 판정은 별개입니다. <ImpactCounts counts={batch.security_impact_counts} /></p>
    <FeedNotice feeds={batch.vulnerability_feeds} />
    <UnjudgedNotes rows={items} />
    <ul>{items.map((item) => <li key={item.id}>
      <strong>{title(item)}</strong> <ProductImpact hostId={host.host_id} row={everyVersion(item)} />{" "}
      {item.impact_cves.length ? <CveLinks item={item} hostId={host.host_id} shown={3} /> : <span className="muted">· 매핑 없음</span>}
    </li>)}</ul>
  </details>;
}

const currentApproval = (row) => {
  if (row.centrally_allowed) return "중앙 사전 허용";
  if (row.approval_status !== "active") return approvalLabel(row.approval_status);
  const until = row.current_approval_until;
  return <>{approvalLabel(row.approval_status)}{until ? <span className="batch-item-sub nobreak">{timeEl(until)}까지</span> : " · 무기한"}</>;
};

export function BatchDetail({ initial, path, admins, back }) {
  const [selected, setSelected] = useState([]);
  const { subject: batch, heading, open, overlay } = useDecisions(initial, path, admins,
    (ids) => setSelected((previous) => previous.filter((id) => !ids.includes(id))));
  const { host } = batch;
  const items = batch.items.map(withImpact);
  const selectable = items.filter((item) => item.allowed_actions.length);
  const chosen = selectable.filter((item) => selected.includes(item.id));
  const title = (item) => item.product_name || item.name;
  const columns = [
    { title: "선택", cls: "batch-item-select", render: (item) => <input type="checkbox" className="batch-item-selection" data-request-id={item.id}
      aria-label={`${title(item)} ${item.version || "버전 미기록"} 요청 선택`} disabled={!selectable.includes(item)} checked={chosen.includes(item)}
      title={selectable.includes(item) ? undefined : Object.values(item.blocked_actions)[0] || "현재 권한이나 요청 상태에서 처리할 작업이 없습니다."}
      onChange={(event) => setSelected(event.target.checked ? [...selected, item.id] : selected.filter((id) => id !== item.id))} /> },
    { title: "제품", cls: "batch-item-product", sort: title, render: (row) => <>
      <span className="two-lines" title={title(row)}>{title(row)}</span>
      <span className="batch-item-sub">{row.source || "출처 미기록"}{row.arch ? ` · ${row.arch}` : ""}</span>
      <span className="batch-item-sub"><a className="batch-child-link" href={hashOf(`#/sw-requests/${row.id}`, { return: location.hash })}>{row.request_no}</a></span>
      {row.purpose !== batch.purpose && <details className="batch-item-current-request">
        <summary>보완 후 요청 내용</summary><p><strong>수정된 요청 사유</strong><br />{row.purpose || "기록 없음"}</p>
      </details>}
    </> },
    { title: "신청 시 버전", cls: "batch-item-version", sort: (row) => row.version,
      render: (row) => <span className="two-lines" title={row.version || undefined}>{row.version || "—"}</span> },
    { title: "설치 상태", cls: "batch-item-installed", render: (row) => row.current_installed === true
      ? "현재 설치됨" : <span className="batch-installation-missing">현재 설치되지 않음</span> },
    { title: "요청 상태", cls: "batch-item-status", sort: (row) => row.status, render: (row) => <>
      <span className={`workflow-state request-${row.status} batch-status`}>{requestLabel(row.status)}</span>
      {row.decision_reason && ["needs_changes", "rejected"].includes(row.status) && <details className="batch-item-decision">
        <summary>처리 사유</summary><p>{row.decision_reason}</p>
      </details>}
    </> },
    { title: "현재 승인", cls: "batch-item-approval", render: currentApproval },
    { title: "담당 / 기한", cls: "batch-item-assignment", render: (row) => <>
      {row.assignee_name || "미배정"}<span className="batch-item-sub">{deadlineEl(row.due_at)}</span>
    </> },
    { title: "작업", cls: "batch-item-actions", render: (item) => <div className="batch-item-action-list">
      {visibleActions([item]).map((action) => <button type="button" key={action} className={`batch-item-action${danger(action) ? " danger" : ""}`}
        data-batch-action={action} data-request-id={item.id} aria-label={`${title(item)} ${requestActionLabel(action)}`}
        disabled={!!blocker(item, action)} title={blocker(item, action)} onClick={open(action, [item.id])}>{requestActionLabel(action)}</button>)}
      {blockedReasons(item)}
    </div> },
  ];
  const selectionTools = <>
    <div className="batch-detail-selection-tools">
      <span className="batch-selection-count" role="status" aria-live="polite">선택 {chosen.length}개</span>
      <button type="button" data-batch-select-all="" disabled={!selectable.length}
        onClick={() => setSelected(selectable.map((item) => item.id))}>현재 처리할 수 있는 요청 모두 선택</button>
      <button type="button" data-batch-clear-selection="" disabled={!chosen.length} onClick={() => setSelected([])}>선택 해제</button>
    </div>
    {chosen.length > 0 && <div className="batch-bulk-toolbar">
      <span className="batch-selection-count" role="status" aria-live="polite">선택 {chosen.length}개</span>
      {visibleActions(chosen).map((action) => {
        const allowed = chosen.every((item) => permitted(item, action));
        return <button type="button" key={action} className={danger(action) ? "danger" : undefined} data-batch-action={action} data-bulk="true"
          disabled={!allowed} title={allowed ? undefined : chosen.map((item) => blocker(item, action)).find(Boolean)
            || "선택한 모든 요청의 현재 상태에서 사용할 수 있는 처리만 일괄 적용할 수 있습니다."}
          onClick={open(action, chosen.map((item) => item.id))}>선택한 요청 {requestActionLabel(action)}</button>;
      })}
      <button type="button" className="link" onClick={() => setSelected([])}>선택 해제</button>
    </div>}
  </>;
  return <div className="workflow-page batch-detail-page">
    <div className="toolbar batch-detail-back"><a href={back}>← {backLabel(back)}</a></div>
    <div className="page-heading"><div><h1 ref={heading} tabIndex={-1}>{batch.batch_no}</h1><p className="muted">
      {host.hostname || batch.host_id}{host.asset_no ? ` · 자산 ${host.asset_no}` : ""}</p></div></div>
    <div className="batch-detail-context">
      <div><strong>{hostLink(host, { section: "software" })}</strong>
        <span className="batch-detail-meta">{host.asset_no ? `자산 ${host.asset_no} · ` : ""}{batch.requester_name} · {timeEl(batch.created_at)}</span>
      </div>
      <div className="batch-detail-status"><strong>{batchStatusSummary(batch)}</strong>
        <span className="batch-detail-meta">소프트웨어 {batch.item_count}개 · {batch.batch_no}</span>
      </div>
    </div>
    <section className="batch-detail-reasons"><h2>처음 제출한 요청 사유</h2><p>{batch.purpose || "기록 없음"}</p></section>
    {!items.every(closed) && <PersonalLoginNote work="승인 처리는" />}
    <SortableGrid frame={{ title: "소프트웨어별 요청 상태", icon: "sw-requests" }} columns={columns} rows={items}
      beforeRows={() => selectionTools} options={{ fixed: true, wrapClass: "batch-item-grid", rowKey: (row) => row.id,
        tableClass: visibleActions(items).length ? "batch-item-table batch-item-table-with-actions" : "batch-item-table",
        ariaLabel: "소프트웨어 승인 요청 항목", caption: "소프트웨어별 요청 상태" }} emptyMessage="요청 항목이 없습니다." />
    {!host.deleted && <BatchImpacts batch={batch} items={items} title={title} />}
    <p className="hint">요청 번호를 열면 그 소프트웨어의 승인 기록과 변경 이력을 볼 수 있습니다.</p>
    {overlay}
  </div>;
}

const period = (from, until) => <><span className="nobreak">{timeEl(from)} –</span> {until ? timeEl(until) : "무기한"}</>;

const approvalColumns = (host) => [
  { title: "호스트", cls: "request-host", render: () => hostLink(host, { section: "software" }) },
  { title: "승인 범위", render: () => "모든 버전" },
  { title: "유효 기간", render: (row) => <>{period(row.valid_from, row.valid_until)}
    {row.ended_at && <div className="cell-note">{timeEl(row.ended_at)} 취소 · {row.end_reason}</div>}</> },
  { title: "상태", render: (row) => approvalPeriodBadge(row.effective_state) },
  { title: "결정자 / 사유", cls: "request-note", render: (row) => [row.decided_by_name, row.reason].filter(Boolean).join(" · ") },
];

function HistoryNote({ entry: { reason, detail } }) {
  const { purpose, assignee, due_at: due, approval_from: from, approval_until: until, indefinite } = detail;
  const lines = [
    reason,
    purpose && `요청 사유: ${purpose}`,
    due && <>{assignee && `담당자 ${assignee} · `}처리 기한 {timeEl(due)}</>,
    due === null && "지난 처리 기한을 지웠습니다. 담당자를 배정할 때 다시 정합니다.",
    (until || indefinite) && <>승인 기간 {period(from, until)}</>,
    detail.self_approved && badge("본인 승인", "neutral"),
  ].filter(Boolean);
  return lines.length ? lines.map((line, index) => <div key={index}>{line}</div>) : "-";
}

const historyColumns = [
  { title: "시각", nowrap: true, sort: (row) => row.occurred_at, render: (row) => timeEl(row.occurred_at) },
  { title: "변경자", render: (row) => row.actor_name },
  { title: "작업", nowrap: true, render: (row) => requestActionLabel(row.action) },
  { title: "상태", nowrap: true, render: (row) => [...new Set([row.from_status, row.to_status])].filter(Boolean).map(requestLabel).join(" → ") },
  { title: "내용", cls: "request-note", render: (row) => <HistoryNote entry={row} /> },
];

export function RequestDetail({ initial, path, admins, back }) {
  const { subject, heading, open, overlay } = useDecisions(initial, path, admins);
  const item = withImpact(subject);
  const [host] = item.hosts;
  const [approval] = item.approvals;
  return <div className="grid-stack">
    <div className="page-heading"><div><h1 ref={heading} tabIndex={-1}>{item.request_no}</h1>
      <p className="muted">{item.product_name || item.name} · {item.version || "버전 미기록"}</p></div>
      <a className="button-link" href={back}>← {backLabel(back)}</a>
    </div>
    <div className="action-bar">
      <span className={`workflow-state request-${item.status}`}>{requestLabel(item.status)}</span>
      {visibleActions([item]).map((action) => <button type="button" key={action}
        className={danger(action) ? "danger" : ["assign", "approve", "resubmit"].includes(action) ? "primary" : undefined}
        disabled={!!blocker(item, action)} title={blocker(item, action)} onClick={open(action, [item.id])}>{requestActionLabel(action)}</button>)}
      {blockedReasons(item)}
      {!closed(item) && <PersonalLoginNote work="승인 처리는" />}
    </div>
    <div className="request-grid with-approvals">
      <section className="panel"><h2>요청 내용</h2><dl className="detail-list">
        <dt>제품</dt><dd>{softwareLink(item.product_name || item.name, item)} · {item.source}{item.arch && ` · ${item.arch}`}</dd>
        <dt>신청 시 버전</dt><dd>{item.version || "제품 단위"}</dd><dt>요청자</dt><dd>{item.requester_name}</dd>
        <dt>대상 호스트</dt><dd>{hostLink(host, { section: "software" })}</dd>
        {!host.deleted && <><dt>보안 영향</dt><dd><ProductImpact hostId={host.host_id} row={everyVersion(item)} /> <CveLinks item={item} hostId={host.host_id} shown={3} />
          <div className="cell-note">{impactNote(item)}</div></dd></>}
        <dt>요청 사유</dt><dd>{item.purpose}</dd>
        <dt>담당 / 처리 기한</dt><dd>{item.assignee_name || "미배정"} · {deadlineEl(item.due_at)}</dd>
        <dt>승인 유효 기한</dt><dd>{item.status === "approved" && !item.approval_until ? "무기한" : timeEl(item.approval_until)}{" "}
          {approval && approvalPeriodBadge(approval.effective_state)}</dd>
        <dt>최근 처리 사유</dt><dd>{item.decision_reason || "-"}</dd>
        <dt>생성 / 갱신</dt><dd>{timeEl(item.created_at)} · {timeEl(item.updated_at)}</dd>
      </dl></section>
      <SortableGrid frame={{ title: "유효 승인 범위", icon: "sw-requests" }} columns={approvalColumns(host)} rows={item.approvals}
        emptyMessage="승인 기록이 없습니다." />
    </div>
    <SortableGrid frame={{ title: "변경 이력", icon: "events" }} columns={historyColumns} rows={item.history} emptyMessage="요청 이력이 없습니다." />
    {overlay}
  </div>;
}
