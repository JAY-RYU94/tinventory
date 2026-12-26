import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { requestableSoftware } from "./approval-actions";
import { REASON_LENGTH } from "./approval-request-dialog";
import { EditorDialog, FormField } from "./form-controls";
import { hostOptions } from "./host-groups";
import { number } from "./labels";
import { useLatest } from "./latest";
import { api, errMsg } from "./session";
import { remaining } from "./time";
import { collator, expandCell, GridSearch, GridToggle, SortableGrid } from "./ui-table";
import { VersionStatus, versionViolation } from "./version-policy";

const REQUESTS = "#/sw-requests";
const LIMIT = 5000; // 서버가 한 번에 받는 신청 수

export const loadInstallations = () => api("/v1/software-request-batches/installations");

const nameOf = (row) => row.product_name || row.name;
const nameToggle = expandCell((product) => <span className="two-lines" title={product.name}>{product.name}</span>);
const approved = (row) => row.approval_status === "active";
const hostCount = (installs) => new Set(installs.map((row) => row.host_id)).size;

// 서버 하나의 제품 하나를 한 줄로 모은다. 승인과 신청은 제품에 붙으므로 버전마다 다른 것은 versions 뿐이다.
// key 는 고른 것을 기억하는 열쇠다. 행으로 기억하면 목록을 다시 읽을 때 고른 것이 사라진다.
function installsOf(items) {
  const hostNames = new Map(hostOptions([...new Map(items.map((row) => [row.host_id, row])).values()]));
  const installs = new Map();
  for (const row of items) {
    const { host_id, source, name, arch } = row;
    const key = JSON.stringify([host_id, source, name, arch]);
    if (!installs.has(key)) installs.set(key, { ...row, key, product: JSON.stringify([source, name, arch]), host: hostNames.get(host_id) || host_id, versions: [] });
    installs.get(key).versions.push(row);
  }
  return [...installs.values()].map((row) => ({ ...row, text: [row.name, row.product_name, row.source, row.arch, row.host,
    ...row.versions.map(({ version }) => version)].join("\n").toLowerCase() }));
}

function productsOf(installs) {
  const products = new Map();
  for (const row of installs) {
    if (!products.has(row.product)) products.set(row.product, []);
    products.get(row.product).push(row);
  }
  return [...products].map(([key, rows]) => ({
    key, installs: rows, name: nameOf(rows[0]), origin: [rows[0].source, rows[0].arch].filter(Boolean).join(" "), category: rows[0].category,
    version: [...new Set(rows.flatMap((row) => row.versions.map(({ version }) => version)))].filter(Boolean).sort(collator.compare).join(", "),
    eligible: rows.filter(requestableSoftware), violations: rows.filter((row) => row.versions.some(versionViolation)).length,
  }));
}

function installState(row) {
  if (row.centrally_allowed) return "중앙 사전 허용";
  if (approved(row)) return `승인됨${row.has_pending ? " · 신청 진행 중" : row.renewable ? ` · ${remaining(row.approval_until)}` : ""}`;
  if (row.has_pending) return "신청 진행 중";
  return row.category === "needs_review" ? "신청 가능 · 분류 확인 필요" : "신청 가능";
}

function BulkRequestDialog({ selected, opener, reread, onClose }) {
  const purposeField = useRef(null);
  const receiptList = useRef(null);
  const unanswered = useRef(false); // 앞서 보낸 신청의 답을 받지 못했다. 접수됐을 수도 있다
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null); // 보일 글과, 목록을 다시 읽으면 풀릴 수 있는 일인지
  const [receipts, setReceipts] = useState(null);
  // 열면 사유부터 적는다. 두면 그 위의 목록(길면 글쇠로 밀어 볼 수 있게 초점을 받는다)이 먼저 받는다. 접수한 뒤에는 누른 단추가 사라졌다.
  useLayoutEffect(() => { (receipts ? receiptList.current.querySelector("a") : purposeField.current).focus(); }, [receipts]);

  async function submit(event) {
    event.preventDefault();
    if (busy) return;
    const purpose = new FormData(event.currentTarget).get("purpose").trim();
    if (purpose.length < REASON_LENGTH) {
      setError({ text: `요청 사유를 ${REASON_LENGTH}자 이상 입력하세요.` });
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const items = selected.map(({ host_id, source, name, arch }) => ({ host_id, source, name, arch }));
      const { batches } = await api("/v1/software-request-batches/bulk", { method: "POST", body: JSON.stringify({ purpose, items }) });
      setReceipts(batches);
    } catch (failure) {
      const text = ![403, 409, 422].includes(failure.status) ? `${errMsg(failure)} 신청 내역을 확인한 후 다시 시도하세요.`
        : unanswered.current ? <>{failure.message} 앞서 보낸 신청이 이미 접수됐을 수 있습니다. <a href={REQUESTS}>신청 내역</a>을 확인하세요.</>
          : `${failure.message} 접수된 항목이 없습니다. 목록을 새로고침한 뒤 다시 선택하세요.`;
      setError({ text, outdated: true });
      unanswered.current ||= failure.unanswered;
    } finally { setBusy(false); }
  }

  async function refresh() {
    setBusy(true);
    try {
      await reread();
      setError(null);
      purposeField.current?.focus(); // 누른 단추는 오류와 함께 사라진다
    } catch (failure) {
      setError({ text: errMsg(failure, "목록을 불러오지 못했습니다"), outdated: true });
    } finally { setBusy(false); }
  }

  return <EditorDialog className="batch-request-dialog" opener={opener} busy={busy} title={receipts ? "SW 사용 신청 접수 완료" : "SW 사용 신청 확인"}
    onClose={() => {
      onClose(Boolean(error?.outdated));
      if (receipts && opener.isConnected) location.hash = REQUESTS;
    }}>
    {(close) => receipts ? <div ref={receiptList}>
      <p role="status">서버 {number(hostCount(receipts))}대의 설치 {number(receipts.reduce((sum, { item_count }) => sum + item_count, 0))}건을 접수했습니다.</p>
      <ul className="batch-request-summary sw-bulk-summary">{receipts.map((item) => <li key={item.id}>
        <a href={`${REQUESTS}/batches/${item.id}`}>{item.batch_no}</a> · {selected.find((row) => row.host_id === item.host_id)?.host || item.host_id} · {number(item.item_count)}개
      </li>)}</ul>
      <div className="dialog-actions"><a className="button-link primary" href={REQUESTS}>신청 내역 보기</a></div>
    </div> : <form className="form" onSubmit={submit}>
      <div className="full">
        {selected.length ? <p><strong>서버 {number(hostCount(selected))}대 · 설치 {number(selected.length)}건</strong>을 서버별로 묶어 신청합니다.</p>
          : <p>신청할 항목이 남아 있지 않습니다. 이미 접수됐거나 설치·승인 상태가 바뀌었습니다. <a href={REQUESTS}>신청 내역</a>을 확인하세요.</p>}
        <p className="hint">사용 승인은 제품의 모든 버전에 적용됩니다. 버전 위반 여부는 별도로 표시합니다.</p>
        {selected.length > 0 && <ul className="batch-request-summary sw-bulk-summary" tabIndex={0} aria-label="신청할 소프트웨어">
          {productsOf(selected).map((product) => <li key={product.key}>
            <strong>{[product.name, product.version].filter(Boolean).join(" ")}</strong> · {product.origin}
            <div className="muted">{product.installs.map((row) => (approved(row) ? `${row.host} (갱신)` : row.host)).join(", ")}</div>
          </li>)}
        </ul>}
      </div>
      <FormField label="공통 요청 사유">
        <textarea ref={purposeField} required rows={3} minLength={REASON_LENGTH} maxLength={2000} name="purpose"
          placeholder="선택한 소프트웨어를 업무에 사용하는 이유를 입력하세요." />
      </FormField>
      {error && <div className="error full" role="alert">{error.text}
        {error.outdated && <>{" "}<button type="button" className="link" disabled={busy} onClick={refresh}>목록 새로고침</button></>}
      </div>}
      <div className="dialog-actions full">
        <button type="button" disabled={busy} onClick={() => close()}>취소</button>
        <button type="submit" className="primary" disabled={busy || !selected.length}>{busy ? "접수 중…" : "승인 요청 제출"}</button>
      </div>
    </form>}
  </EditorDialog>;
}

export function SoftwareRequestPicker({ initial, back }) {
  const [items, setItems] = useState(initial.items);
  const [query, setQuery] = useState("");
  const [onlyEligible, setOnlyEligible] = useState(false);
  const [keys, setKeys] = useState(() => new Set());
  const [opener, setOpener] = useState(null);
  const show = useLatest((answer) => flushSync(() => setItems(answer.items)));
  const reread = () => show(loadInstallations());
  const term = query.trim().toLowerCase();
  const installs = useMemo(() => installsOf(items), [items]);
  const products = useMemo(() => productsOf(installs.filter((row) => (!onlyEligible || requestableSoftware(row)) && row.text.includes(term))),
    [installs, term, onlyEligible]);
  const selected = useMemo(() => installs.filter((row) => keys.has(row.key) && requestableSoftware(row)), [installs, keys]);
  const addable = products.flatMap((product) => product.eligible).filter((row) => !approved(row));

  const change = (rows, include) => setKeys((previous) => {
    const next = new Set(previous);
    for (const { key } of rows) if (include) next.add(key); else next.delete(key);
    return next;
  });

  async function leave(outdated) {
    const table = opener.closest("section").querySelector("[role=region]");
    flushSync(() => setOpener(null));
    if (outdated) await reread().catch(() => {}); // 처리되고 답만 잃었으면 뒤의 목록이 서버와 다르다. 다시 읽지 못하면 보던 것을 그대로 둔다
    const { activeElement } = document;
    if (activeElement === document.body || activeElement.disabled) table.focus({ preventScroll: true }); // 고른 것이 없어져 누른 단추가 꺼졌다
  }

  const columns = [
    { title: "소프트웨어", rowHeader: true, sort: (product) => product.name, render: (product, row) => <>
      {nameToggle(product, row)}
      <span className="sw-picker-compact one-line">{product.version || "버전 미기록"} · 설치 {number(product.installs.length)}대</span>
      {product.violations > 0 && <div><span className="badge err">버전 위반 {number(product.violations)}대</span></div>}
      <span className="batch-item-sub">{product.origin}{product.category === "needs_review" && " · 분류 확인 필요"}</span>
    </> },
    { title: "설치 버전", cls: "sw-picker-wide", sort: (product) => product.version,
      render: (product) => <span className="two-lines" title={product.version || undefined}>{product.version || "미기록"}</span> },
    { title: "설치 서버", cls: "sw-picker-wide", align: "right", sort: (product) => product.installs.length, render: (product) => `${number(product.installs.length)}대` },
    { title: "신청 가능", sort: (product) => product.eligible.length, render: ({ installs: rows, eligible, version }) => {
      const active = rows.filter(approved).length;
      const renewable = eligible.filter(approved).length;
      const pending = rows.filter((row) => row.has_pending && !approved(row)).length;
      return <>{eligible.length > 0 && <strong>{number(eligible.length)}대</strong>}
        {active > 0 && <span className="batch-item-sub">승인됨 {number(active)}대{renewable > 0 && ` · 갱신 가능 ${number(renewable)}대`}</span>}
        {pending > 0 && <span className="batch-item-sub">신청 진행 중 {number(pending)}대</span>}
        {!version && <span className="batch-item-sub">버전 미기록</span>}</>;
    } },
    { title: "신청 목록", render: (product) => {
      const count = product.eligible.filter((row) => keys.has(row.key)).length;
      const full = count === product.eligible.length;
      const label = full ? "제외" : count ? "모두 추가" : "추가";
      return product.eligible.length ? <>
        <button type="button" aria-label={[product.name, product.version, label].filter(Boolean).join(" ")} onClick={() => change(product.eligible, !full)}>{label}</button>
        {count > 0 && <span className="batch-item-sub">{number(count)}대 선택</span>}
      </> : "—";
    } },
  ];
  return <div className="list-workspace sw-picker">
    {back}
    <SortableGrid frame={{ title: "SW 목록에서 신청", as: "h1", icon: "software", actions: <a className="button-link" href="#/sw-requests/new">호스트에서 신청</a> }}
      rows={products} columns={columns}
      emptyMessage={items.length ? "조건에 맞는 소프트웨어가 없습니다." : "신청 범위에 설치된 업무용 앱이나 분류 확인 대상이 없습니다."}
      toolbar={<>
        <GridSearch label="설치 SW 검색" placeholder="소프트웨어·버전·서버 검색" value={query} onChange={setQuery} />
        <GridToggle label="신청 가능만" checked={onlyEligible} onChange={setOnlyEligible} />
        <button type="button" onClick={() => change(addable, true)} disabled={addable.every((row) => keys.has(row.key))}>
          {term ? "검색 결과 전체 추가" : "전체 추가"}
        </button>
      </>}
      options={{ tableClass: "sw-picker-table", ariaLabel: "소프트웨어별 설치 서버와 신청 상태", rowKey: (product) => product.key,
        renderExpanded: (product) => <ul className="sw-picker-hosts">{product.installs.map((row) => <li key={row.key}>
          <label><input type="checkbox" checked={keys.has(row.key) && requestableSoftware(row)} disabled={!requestableSoftware(row)}
            onChange={(event) => change([row], event.target.checked)} />{row.host}</label>
          <span>{row.versions.map((item) => <span className="sw-install-version" key={item.version}>
            {item.version || "미기록"}<VersionStatus row={item} />
          </span>)}</span>
          <span className="muted">{installState(row)}</span>
        </li>)}</ul> }}
      footer={<div className="sw-picker-actions">
        <strong role="status">선택한 서버 {number(hostCount(selected))}대 · 설치 {number(selected.length)}건</strong>
        {selected.length > LIMIT && <span className="result-err" role="alert">한 번에 {number(LIMIT)}건까지 신청할 수 있습니다. 검색으로 나누어 신청하세요.</span>}
        <button type="button" className="link" disabled={!selected.length} onClick={() => setKeys(new Set())}>전체 해제</button>
        <button type="button" className="primary" disabled={!selected.length || selected.length > LIMIT}
          onClick={(event) => setOpener(event.currentTarget)}>선택 항목 일괄 신청</button>
      </div>} />
    <p className="table-note">소프트웨어 이름을 펼치면 서버별로 선택할 수 있습니다. 전체 추가는 승인된 설치와 본인의 진행 중인 신청을 제외합니다.</p>
    {opener && <BulkRequestDialog selected={selected} opener={opener} reread={reread} onClose={leave} />}
  </div>;
}
