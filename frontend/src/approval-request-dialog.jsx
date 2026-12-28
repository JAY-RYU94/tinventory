import { useId, useLayoutEffect, useRef, useState } from "react";
import { EditorDialog } from "./form-controls";
import { requestActionLabel } from "./labels";
import { session } from "./session";
import { timeEl, utcTime } from "./time";

export const REASON_LENGTH = 5; // 서버가 받는 가장 짧은 사유

export function ApprovalRequestDialog({
  items, hostName, assetNo, submit, onAccepted, onClose, opener, receiptLink, queueLink,
}) {
  const id = useId();
  const receipt = useRef(null);
  const [mode, setMode] = useState("grouped");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [receipts, setReceipts] = useState(null);
  useLayoutEffect(() => {
    if (receipts) receipt.current?.querySelector("a")?.focus();
  }, [receipts]);

  async function submitForm(event) {
    event.preventDefault();
    if (busy) return;
    const data = new FormData(event.currentTarget);
    const reasons = items.map((_row, index) => String(data.get(`purpose-${index}`) || "").trim()); // 묶어서 신청하면 칸이 꺼져 있어 모두 비어 있다
    // 접어 둔 칸의 잘못은 브라우저가 가리키지 못해 제출을 눌러도 아무 일이 없다. 그래서 여기서 알린다.
    const short = items.find((_row, index) => reasons[index] && reasons[index].length < REASON_LENGTH);
    if (short) {
      setError(`${short.product_name || short.name}의 개별 사유는 ${REASON_LENGTH}자 이상 적거나 비워 두세요. 앞뒤 빈칸은 세지 않습니다.`);
      return;
    }
    setBusy(true);
    setError("");
    try {
      const result = await submit({
        mode,
        purpose: String(data.get("purpose")).trim(),
        items: items.map((row, index) => ({
          source: row.source, name: row.name, arch: row.arch || "", ...(reasons[index] && { purpose: reasons[index] }),
        })),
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

  return <EditorDialog title={receipts ? `SW별 신청 ${receipts.length}건 접수` : `소프트웨어 승인 요청 · ${items.length}개`}
    className="batch-request-dialog" opener={opener} busy={busy}
    onClose={() => {
      onClose(error);
      if (receipts && opener.isConnected) location.hash = queueLink;
    }}>
    {(close) => receipts ? <div ref={receipt}>
      <p>{hostName}에서 신청한 소프트웨어입니다.</p>
      <ul className="batch-request-summary">{receipts.map((item) => <li key={item.id}>
        <a href={receiptLink(item)}>{item.batch_no}</a> · {item.name}
      </li>)}</ul>
      <div className="dialog-actions"><a className="button-link" href={queueLink}>이 호스트의 신청 목록 보기</a></div>
    </div> : <form className="form batch-request-form" onSubmit={submitForm}>
      <div className="batch-request-host"><strong>{hostName}</strong> · {assetNo || "자산 미등록"}
        <p className="hint">제품 단위로 신청합니다. 설치 버전이 바뀌어도 사용 승인은 유지됩니다.</p>
      </div>
      <div className="full"><ul className="batch-request-summary">{items.map((row, index) => <li key={index}>
        <strong>{row.product_name || row.name}</strong>
        <span className="muted"> · {row.source}{row.arch && ` · ${row.arch}`}</span>
        {row.approval_until && <span> · 갱신 · 지금 승인은 {timeEl(row.approval_until)}까지</span>}
      </li>)}</ul></div>
      {items.length > 1 && <fieldset className="request-modes full"><legend>신청 방식</legend>
        {[["grouped", "묶어서 신청", "신청 번호 1개"], ["individual", "SW별로 신청", `신청 번호 ${items.length}개`]].map(([value, label, hint]) =>
          <label key={value}><input type="radio" name="request-mode" value={value} checked={value === mode} onChange={() => setMode(value)} />
            <span><strong>{label}</strong><small>{hint}</small></span>
          </label>)}
      </fieldset>}
      <label htmlFor={`${id}-purpose`}>요청 사유</label>
      <div>
        <textarea id={`${id}-purpose`} name="purpose" required minLength={REASON_LENGTH} maxLength={2000} rows={4}
          autoComplete="off" placeholder="업무에서 선택한 소프트웨어가 필요한 이유를 입력하세요…" />
        {items.length > 1 && <div className="hint">선택한 소프트웨어의 공통 사유입니다.</div>}
      </div>
      <details className="item-reasons full" hidden={mode !== "individual"}>
        <summary>SW별 사유 입력 (선택)</summary>
        {items.map((row, index) => <label key={index}>
          {[row.product_name || row.name, row.version].filter(Boolean).join(" · ")}
          <textarea rows={2} maxLength={2000} name={`purpose-${index}`}
            aria-label={[row.product_name || row.name, row.version, "개별 사유"].filter(Boolean).join(" ")} disabled={mode !== "individual"}
            placeholder="비워 두면 공통 요청 사유를 사용합니다." />
        </label>)}
      </details>
      {error && <div className="error full" role="alert">{error}</div>}
      <div className="dialog-actions full">
        <button type="button" disabled={busy} onClick={() => close()}>취소</button>
        <button type="submit" className="primary" data-batch-submit="" disabled={busy}>승인 요청 제출</button>
      </div>
    </form>}
  </EditorDialog>;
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

function commonValue(items, key) {
  const value = items[0]?.[key];
  return value && items.every((item) => item[key] === value) ? value : "";
}

// from 을 주면 지금이 아니라 그 시각부터 센다.
function DeadlineField({ id, label, name, initial, days, hint, from, busy }) {
  const field = useRef(null);
  function selectDays(count) {
    const date = from ? new Date(from) : new Date();
    date.setDate(date.getDate() + count);
    field.current.value = localDateInput(date);
    field.current.focus();
  }
  return <>
    <label htmlFor={id}>{label}</label>
    <div>
      <div className="batch-field-shortcuts" role="group" aria-label={`${label} 빠른 선택`}>
        {days.map((day) => <button type="button" key={day} disabled={busy} onClick={() => selectDays(day)}>{from ? "끝난 뒤 " : ""}{day}일{from ? "" : " 후"}</button>)}
      </div>
      <input id={id} ref={field} name={name} type="datetime-local" required min={localDateInput(from)} aria-describedby={`${id}-hint`}
        defaultValue={new Date(initial).getTime() > Date.now() ? localDateInput(initial) : ""} />
      <div className="hint" id={`${id}-hint`}>{hint}</div>
    </div>
  </>;
}

export function ApprovalActionDialog({ action, admins, items, purpose, opener, submit, onClose }) {
  const id = useId();
  const assignee = useRef(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [indefinite, setIndefinite] = useState(false);
  const oneItem = items.length === 1;
  const label = requestActionLabel(action);
  const reason = reasonLabels[action];
  const assignedId = commonValue(items, "assignee_id");
  const canAssignSelf = admins.some((user) => user.id === session.userId);
  const ends = items.map((item) => item.current_approval_until);
  const current = ends.filter(Boolean).sort().at(-1); // 승인 기한 하나를 함께 쓰므로 가장 늦게 끝나는 지금 승인보다 뒤여야 한다

  async function onSubmit(event) {
    event.preventDefault();
    if (busy) return;
    const payload = Object.fromEntries([...new FormData(event.currentTarget)].map(([key, value]) => [
      key, key === "due_at" || key === "approval_until" ? utcTime(value) : String(value).trim(),
    ]));
    if (action === "approve" && indefinite) payload.indefinite = true; // 기한 칸은 이때 화면에 없어 함께 가지 않는다
    setBusy(true);
    setError("");
    try { await submit(payload); }
    catch (err) { setError(err.message); setBusy(false); }
  }

  return <EditorDialog title={label} className="batch-action-dialog" opener={opener} busy={busy} onClose={() => onClose(error)}>
    {(close) => <form className="form batch-action-form" onSubmit={onSubmit}>
      <p className="batch-action-targets">{items.length}개 소프트웨어 요청 · {items.map((item) =>
        [item.product_name || item.name, item.version].filter(Boolean).join(" ")).join(" · ")}</p>
      {action === "assign" && <>
        <label htmlFor={`${id}-assignee`}>담당자</label>
        <div className="batch-assignee-field">
          <select id={`${id}-assignee`} ref={assignee} name="assignee_id" aria-label="담당 관리자" required
            defaultValue={admins.some((user) => user.id === assignedId) ? assignedId : ""}>
            <option value="">담당 관리자 선택</option>
            {admins.map((user) => <option key={user.id} value={user.id}>{user.username}</option>)}
          </select>
          {canAssignSelf && <button type="button" disabled={busy} onClick={() => {
            assignee.current.value = session.userId;
            assignee.current.focus();
          }}>나에게 배정</button>}
          {!admins.length && <div className="error" role="alert">관리자 목록을 불러오지 못했습니다. 화면을 새로고침한 뒤 다시 시도하세요.</div>}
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
            initial={commonValue(items, "approval_until")} days={[30, 90]} from={current} busy={busy}
            hint={!current ? "선택한 기한까지 이 호스트에서 사용할 수 있습니다. 날짜와 시각을 직접 수정할 수 있습니다."
              : ends.every((end) => end === current) ? <>지금 승인은 {timeEl(current)}에 끝납니다. 갱신은 그때부터 이어집니다.</>
                : <>지금 승인은 늦어도 {timeEl(current)}에 끝나고, 갱신은 저마다 끝나는 때부터 이어집니다. 새로 승인하는 것은 바로 쓸 수 있습니다.</>} />}
      </>}
      {action === "resubmit" && <>
        <label htmlFor={`${id}-purpose`}>요청 사유</label>
        <div><textarea id={`${id}-purpose`} name="purpose" required minLength={REASON_LENGTH} maxLength={2000} rows={3}
          defaultValue={oneItem ? items[0].purpose : purpose} />
          <div className="hint">{oneItem ? "이 요청의 보완 내용을 확인하고 사유를 수정하세요." : "선택한 요청 모두에 같은 사유가 적용됩니다."}</div>
        </div>
      </>}
      {error && <div className="error full" role="alert">{error}</div>}
      <div className="dialog-actions full">
        <button type="button" disabled={busy} onClick={() => close()}>취소</button>
        <button type="submit" className={["reject", "revoke_approval"].includes(action) ? "danger" : "primary"}
          data-batch-action-submit="" disabled={busy}>{label}</button>
      </div>
    </form>}
  </EditorDialog>;
}
