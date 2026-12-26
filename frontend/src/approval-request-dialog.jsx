import { useId, useLayoutEffect, useRef, useState } from "react";

function canDiscardReasons(dialog) {
  const changed = [...dialog.querySelectorAll("textarea")].some((field) => field.value !== field.defaultValue);
  return !changed || window.confirm("작성한 사유를 지우고 닫을까요?");
}

export function ApprovalRequestDialog({
  items, hostName, assetNo, submit, onAccepted, onClose, opener, receiptLink, queueLink,
}) {
  const id = useId();
  const dialog = useRef(null);
  const receipt = useRef(null);
  const [mode, setMode] = useState("grouped");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [receipts, setReceipts] = useState(null);
  useLayoutEffect(() => {
    dialog.current.showModal();
    return () => { if (opener.isConnected) opener.focus(); };
  }, [opener]);
  useLayoutEffect(() => {
    if (receipts) receipt.current?.querySelector("a")?.focus();
  }, [receipts]);

  async function submitForm(event) {
    event.preventDefault();
    if (busy) return;
    const data = new FormData(event.currentTarget);
    setBusy(true);
    setError("");
    try {
      const result = await submit({
        mode,
        purpose: String(data.get("purpose")).trim(),
        items: items.map((row, index) => {
          const purpose = mode === "individual" ? String(data.get(`purpose-${index}`) || "").trim() : "";
          return { source: row.source, name: row.name, arch: row.arch || "", ...(purpose ? { purpose } : {}) };
        }),
      });
      if (!opener.isConnected) return;
      onAccepted(result);
      if (result.batches) setReceipts(result.batches);
    } catch (error) {
      setError(error.message);
    } finally {
      setBusy(false);
    }
  }

  return <dialog ref={dialog} className="editor-dialog batch-request-dialog" aria-labelledby={id}
    onCancel={(event) => { if (busy || !canDiscardReasons(event.currentTarget)) event.preventDefault(); }}
    onClose={() => {
      onClose();
      if (receipts && opener.isConnected) location.hash = queueLink;
    }}>
    <h2 id={id}>{receipts ? `SW별 신청 ${receipts.length}건 접수` : `소프트웨어 승인 요청 · ${items.length}개`}</h2>
    {receipts ? <div ref={receipt}>
      <p>{hostName}에서 신청한 소프트웨어입니다.</p>
      <ul className="batch-request-summary">{receipts.map((item) => <li key={item.id}>
        <a href={receiptLink(item)}>{item.batch_no}</a> · {item.name} {item.version}
      </li>)}</ul>
      <div className="dialog-actions"><a className="button-link" href={queueLink}>이 호스트의 신청 목록 보기</a></div>
    </div> : <form className="form batch-request-form" onSubmit={submitForm}>
      <div className="batch-request-host"><strong>{hostName}</strong> · {assetNo || "자산 미등록"}
        <p className="hint">제품 단위로 신청합니다. 설치 버전이 바뀌어도 사용 승인은 유지됩니다.</p>
      </div>
      <div className="full"><ul className="batch-request-summary">{items.map((row, index) => <li key={index}>
        <strong>{row.product_name || row.name}</strong>
        <span className="muted"> · {row.source}{row.arch && ` · ${row.arch}`}</span>
      </li>)}</ul></div>
      {items.length > 1 && <fieldset className="request-modes full"><legend>신청 방식</legend>
        {[["grouped", "묶어서 신청", "신청 번호 1개"], ["individual", "SW별로 신청", `신청 번호 ${items.length}개`]].map(([value, label, hint]) =>
          <label key={value}><input type="radio" name="request-mode" value={value} checked={value === mode} onChange={() => setMode(value)} />
            <span><strong>{label}</strong><small>{hint}</small></span>
          </label>)}
      </fieldset>}
      <label htmlFor={`${id}-purpose`}>요청 사유</label>
      <div>
        <textarea id={`${id}-purpose`} name="purpose" required minLength={5} maxLength={2000} rows={4}
          autoComplete="off" placeholder="업무에서 선택한 소프트웨어가 필요한 이유를 입력하세요…" />
        {items.length > 1 && <div className="hint">선택한 소프트웨어의 공통 사유입니다.</div>}
      </div>
      <details className="item-reasons full" hidden={mode !== "individual"}>
        <summary>SW별 사유 입력 (선택)</summary>
        {items.map((row, index) => <label key={index}>
          {row.product_name || row.name} · {row.version}
          <textarea rows={2} minLength={5} maxLength={2000} name={`purpose-${index}`}
            aria-label={`${row.product_name || row.name} ${row.version} 개별 사유`} disabled={mode !== "individual"}
            placeholder="비워 두면 공통 요청 사유를 사용합니다." />
        </label>)}
      </details>
      {error && <div className="error full" role="alert">{error}</div>}
      <div className="dialog-actions full">
        <button type="button" disabled={busy} onClick={() => { if (canDiscardReasons(dialog.current)) dialog.current.close(); }}>취소</button>
        <button type="submit" className="primary" data-batch-submit="" disabled={busy}>승인 요청 제출</button>
      </div>
    </form>}
  </dialog>;
}

const reasonLabels = {
  request_changes: "보완 사유", reject: "반려 사유", approve: "승인 사유",
  revoke_approval: "취소 사유", withdraw: "철회 사유",
};

function localDateInput(iso) {
  if (!iso) return "";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

function utcDate(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "" : date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

function commonValue(items, key) {
  const value = items[0]?.[key];
  return value && items.every((item) => item[key] === value) ? value : "";
}

function DeadlineField({ id, label, name, initial, days, hint, busy }) {
  const field = useRef(null);
  function selectDays(count) {
    const date = new Date();
    date.setDate(date.getDate() + count);
    field.current.value = localDateInput(date);
    field.current.focus();
  }
  return <>
    <label htmlFor={id}>{label}</label>
    <div>
      <div className="batch-field-shortcuts" role="group" aria-label={`${label} 빠른 선택`}>
        {days.map((day) => <button type="button" key={day} disabled={busy} onClick={() => selectDays(day)}>{day}일 후</button>)}
      </div>
      <input id={id} ref={field} name={name} type="datetime-local" required aria-describedby={`${id}-hint`}
        defaultValue={new Date(initial).getTime() > Date.now() ? localDateInput(initial) : ""} />
      <div className="hint" id={`${id}-hint`}>{hint}</div>
    </div>
  </>;
}

export function ApprovalActionDialog({ action, label, admins, items, batch, opener, submit, onClose, callerUserId }) {
  const id = useId();
  const dialog = useRef(null);
  const assignee = useRef(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useLayoutEffect(() => {
    dialog.current.showModal();
    return () => { if (opener.isConnected) opener.focus(); };
  }, [opener]);
  const [indefinite, setIndefinite] = useState(false);
  const oneItem = items.length === 1;
  const reason = reasonLabels[action];
  const assignedId = commonValue(items, "assignee_id");
  const canAssignSelf = admins.some((user) => user.id === callerUserId);

  async function onSubmit(event) {
    event.preventDefault();
    if (busy) return;
    const payload = Object.fromEntries([...new FormData(event.currentTarget)].map(([key, value]) => [
      key, key === "due_at" || key === "approval_until" ? utcDate(value) : String(value).trim(),
    ]));
    setBusy(true);
    setError("");
    if (action === "approve" && indefinite) payload.indefinite = true;
    try { await submit(payload); }
    catch (err) { setError(err.message); setBusy(false); }
  }

  return <dialog ref={dialog} className="editor-dialog batch-action-dialog" aria-labelledby={id}
    onCancel={(event) => { if (busy || !canDiscardReasons(event.currentTarget)) event.preventDefault(); }} onClose={onClose}>
    <h2 id={id}>{label}</h2>
    <form className="form batch-action-form" onSubmit={onSubmit}>
      <p className="batch-action-targets">{items.length}개 소프트웨어 요청 · {items.map((item) =>
        `${item.product_name || item.name} ${item.version || ""}`).join(" · ")}</p>
      {action === "assign" && <>
        <label htmlFor={`${id}-assignee`}>담당자</label>
        <div className="batch-assignee-field">
          <select id={`${id}-assignee`} ref={assignee} name="assignee_id" aria-label="담당 관리자" required
            defaultValue={admins.some((user) => user.id === assignedId) ? assignedId : ""}>
            <option value="">담당 관리자 선택</option>
            {admins.map((user) => <option key={user.id} value={user.id}>{user.username}</option>)}
          </select>
          {canAssignSelf && <button type="button" disabled={busy} onClick={() => {
            assignee.current.value = callerUserId;
            assignee.current.focus();
          }}>나에게 배정</button>}
        </div>
        <DeadlineField id={`${id}-due`} label="처리 기한" name="due_at" initial={commonValue(items, "due_at")}
          days={[1, 3, 7]} busy={busy} hint="선택한 기한은 지역 시각으로 표시되며 직접 수정할 수 있습니다." />
      </>}
      {reason && <>
        <label htmlFor={`${id}-reason`}>{reason}</label>
        <div><textarea id={`${id}-reason`} name="reason" required={action !== "withdraw"} maxLength={2000} rows={3}
          placeholder={action !== "approve" ? `${reason}를 구체적으로 입력하세요.` : undefined} /></div>
      </>}
      {action === "approve" && <>
        <label className="full grid-toggle"><input type="checkbox" checked={indefinite} disabled={busy}
          onChange={(event) => setIndefinite(event.target.checked)} />무기한 승인</label>
        {indefinite ? <p className="hint full">관리자가 승인을 취소할 때까지 유효합니다.</p>
          : <DeadlineField id={`${id}-until`} label="승인 유효 기한" name="approval_until"
            initial={commonValue(items, "approval_until")} days={[30, 90]} busy={busy}
            hint="선택한 기한까지 이 호스트에서 사용할 수 있습니다. 날짜와 시각을 직접 수정할 수 있습니다." />}
      </>}
      {action === "resubmit" && <>
        <label htmlFor={`${id}-purpose`}>요청 사유</label>
        <div><textarea id={`${id}-purpose`} name="purpose" required minLength={5} maxLength={2000} rows={3}
          defaultValue={(oneItem ? items[0].purpose : null) || batch.purpose || ""} />
          <div className="hint">{oneItem ? "이 요청의 보완 내용을 확인하고 사유를 수정하세요." : "선택한 요청 모두에 같은 사유가 적용됩니다."}</div>
        </div>
      </>}
      {error && <div className="error full" role="alert">{error}</div>}
      <div className="dialog-actions full">
        <button type="button" disabled={busy} onClick={() => { if (canDiscardReasons(dialog.current)) dialog.current.close(); }}>취소</button>
        <button type="submit" className={["reject", "revoke_approval"].includes(action) ? "danger" : "primary"}
          data-batch-action-submit="" disabled={busy}>{label}</button>
      </div>
    </form>
  </dialog>;
}
