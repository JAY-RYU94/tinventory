import { useLayoutEffect, useRef, useState } from "react";
import { AdminNote, EditorDialog, FormField, FormMessage } from "./form-controls";
import { kindLabel } from "./labels";
import { adminOnlyReason, errMsg } from "./session";
import { SortableGrid } from "./ui-table";

const labels = {
  asset_no: "자산번호", kind: "구분", serial: "시리얼", hostname: "호스트명", domain: "도메인", ip: "IP",
  parent_asset_id: "상위 자산", host_id: "수집 호스트", primary_owner: "담당자(정)", secondary_owner: "담당자(부)", note: "비고",
};
const keys = Object.keys(labels);
const normalizeSerial = (serial) => String(serial || "").toLowerCase().replace(/[^a-z0-9]/g, "");
const blank = (value) => value === null || value === "";
const match = {
  kind: (value, collected) => value === collected[0],
  serial: (value, collected) => !!normalizeSerial(value) && normalizeSerial(value) === normalizeSerial(collected[0]),
  hostname: (value, collected) => {
    const local = value.toLowerCase();
    const remote = collected[0].toLowerCase();
    return !!local && (local === remote || local.split(".")[0] === remote.split(".")[0]);
  },
  domain: (value, collected) => value.toLowerCase().replace(/\.$/, "") === collected[0].toLowerCase().replace(/\.$/, ""),
  ip: (value, collected) => collected.includes(value),
};

function valuesOf(asset) {
  return Object.fromEntries(keys.map((key) => [
    key, key === "parent_asset_id" || key === "host_id" ? asset[key] || null : String(asset[key] || "").trim(),
  ]));
}

function AssetComparison({ data, current, original, change, disabledReason }) {
  const hardware = data.hardware || {};
  const ips = [...new Set(data.interfaces.flatMap((item) => item.addresses.map((address) => address.split("/")[0])))]
    .sort((left, right) => Number(left.includes(":")) - Number(right.includes(":")));
  const records = [
    { key: "kind", values: ["physical", "virtual"].includes(hardware.kind) ? [hardware.kind] : [], format: kindLabel },
    { key: "serial", values: [hardware.serial].filter(Boolean) },
    { key: "hostname", values: [data.host.hostname].filter(Boolean) },
    { key: "domain", values: [hardware.domain].filter(Boolean) },
    { key: "ip", values: ips },
  ];
  const columns = [
    { title: "항목", rowHeader: true, render: ({ key }) => labels[key] },
    { title: "대장 값", mono: true, render: ({ key, format = String }) => <>
      {current[key] ? format(current[key]) : "-"}{current[key] !== original[key] && <span className="muted"> (저장 전)</span>}
    </> },
    { title: "수집 값", mono: true, render: ({ values, format = String }) => values.length ? values.map(format).join(", ")
      : <span className="muted">읽지 못함</span> },
    { title: "판정", render: ({ key, values }) => {
      if (!values.length) return <span className="badge neutral">수집값 없음</span>;
      if (match[key](current[key], values)) return <span className="badge ok">일치</span>;
      return <span className="badge warn">{current[key] ? "다름" : "대장 비어 있음"}</span>;
    } },
    { title: "작업", render: ({ key, values, format = String }) => values.length ? <span className="row-actions">
      {values.slice(0, 4).map((value) => {
        const equal = current[key] === value;
        return <button type="button" key={value} onClick={() => change(key, value)} disabled={!!disabledReason || equal}
          title={disabledReason || (equal ? "대장 값이 이미 수집값과 같습니다" : undefined)}
          aria-label={`${labels[key]} 수집값 적용${values.length > 1 ? ` (${format(value)})` : ""}`}>
          {values.length > 1 ? `${format(value)} 적용` : "수집값 적용"}</button>;
      })}
    </span> : <span className="muted">-</span> },
  ];
  return <><SortableGrid columns={columns} rows={records} frame={{ title: "대장 값 ↔ 수집 값", icon: "assets" }}
    options={{ wrapClass: "cmp-table", ariaLabel: "자산 대장과 수집값 비교" }} />
    <p className="hint">‘수집값 적용’은 입력란을 채웁니다. 저장하면 대장에 반영됩니다.</p></>;
}

function ConflictEditor({ conflict, opener, onClose, keepLatest, merge }) {
  const [choices, setChoices] = useState({});
  const records = keys.map((key) => {
    const opened = conflict.opened[key], latest = conflict.latest[key], mine = conflict.mine[key];
    const local = mine !== opened, remote = latest !== opened;
    return { key, opened, latest, mine, local, remote, collision: local && remote && mine !== latest };
  });
  const show = (value) => blank(value) ? "-" : String(value);
  const columns = [
    { title: "항목", rowHeader: true, render: ({ key }) => labels[key] },
    { title: "열었을 때", render: ({ opened }) => show(opened) },
    { title: "최신값", render: ({ latest }) => show(latest) },
    { title: "내 입력", render: ({ mine }) => show(mine) },
    { title: "저장할 값", render: ({ key, local, remote, collision }) => collision
      ? <select aria-label={`${labels[key]} 충돌 해결`} data-asset-field={key} value={choices[key] || "latest"}
        onChange={(event) => setChoices({ ...choices, [key]: event.target.value })}>
        <option value="latest">최신값 사용</option><option value="mine">내 입력 유지</option>
      </select> : remote ? "최신값 유지" : local ? "내 입력 유지" : "변경 없음" },
  ];
  return <EditorDialog title="자산이 다른 사용자에 의해 변경됨" opener={opener} onClose={onClose}>
    {(close) => <>
      <p className="notice">서로 다른 항목의 변경은 함께 보존합니다. 같은 항목을 둘 다 바꿨으면 저장할 값을 선택하세요.</p>
      <SortableGrid frame={{ title: "변경값 비교" }} columns={columns} rows={records} options={{ ariaLabel: "자산 변경값 비교" }} />
      <div className="toolbar">
        <button type="button" onClick={() => { keepLatest(); close("latest"); }}>최신값 불러오기</button>
        <button type="button" className="primary" onClick={() => {
          const values = { ...conflict.latest };
          for (const row of records) if (row.local && (!row.remote || choices[row.key] === "mine")) values[row.key] = row.mine;
          close("merged");
          merge(values);
        }}>선택한 값으로 저장</button>
        <button type="button" onClick={() => close("cancel")}>취소</button>
      </div>
    </>}
  </EditorDialog>;
}

export function AssetEditor({
  asset, kept, title, back, backLabel, kindUnclear, hosts, physical, collected, summary, save, getLatest, remove, registerDraft,
}) {
  const disabledReason = adminOnlyReason();
  const opened = useRef(kept?.opened ?? valuesOf(asset)); // 열었을 때의 값
  const revision = useRef(kept ? kept.revision : asset.revision ?? null);
  const [draft, setDraft] = useState(kept?.values ?? opened.current);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState({});
  const [errors, setErrors] = useState({});
  const [conflict, setConflict] = useState(null);
  const form = useRef(null);
  const submitButton = useRef(null);
  const latestDraft = useRef(draft);
  latestDraft.current = draft;

  useLayoutEffect(() => registerDraft({
    isDirty: () => JSON.stringify(valuesOf(latestDraft.current)) !== JSON.stringify(opened.current),
    draft: () => ({ opened: opened.current, revision: revision.current, values: latestDraft.current }),
  }), [registerDraft]);
  function change(key, value) {
    setDraft((previous) => ({ ...previous, [key]: value, ...(key === "kind" && value !== "virtual" ? { parent_asset_id: null } : {}) }));
    if (errors[key]) setErrors((previous) => ({ ...previous, [key]: "" }));
  }
  function focusError(fields) {
    setErrors(fields);
    const first = Object.keys(fields)[0];
    if (first) form.current.elements.namedItem(first)?.focus();
  }
  async function persist(draftValues = draft) {
    if (busy || disabledReason) return;
    const data = valuesOf(draftValues);
    const required = {};
    if (!data.asset_no) required.asset_no = "자산번호를 입력하세요.";
    if (!data.kind) required.kind = "구분(물리/VM)을 선택하세요.";
    if (Object.keys(required).length) { focusError(required); return; }
    setBusy(true);
    setMessage({ pending: "저장 중…" });
    setErrors({});
    try { await save(data, revision.current); }
    catch (failure) {
      setMessage({});
      if (getLatest && failure.status === 409 && /다른 사용자|revision changed/i.test(failure.message)) {
        try {
          const newest = await getLatest();
          setConflict({ opened: { ...opened.current }, latest: valuesOf(newest.asset), mine: data, revision: newest.asset.revision });
        } catch (reloadError) { setMessage({ error: `최신 자산을 불러오지 못했습니다: ${reloadError.message}` }); }
        return;
      }
      const problems = {};
      for (const part of failure.message.split(/;\s*(?=[a-z_]+:\s)/i)) {
        const found = part.match(/^([a-z_]+):\s*(.+)$/i);
        if (found && keys.includes(found[1])) problems[found[1]] = found[2];
      }
      if (Object.keys(problems).length) focusError(problems);
      else setMessage({ error: errMsg(failure) });
    } finally { setBusy(false); }
  }
  async function deleteAsset() {
    if (!confirm(`자산 '${asset.asset_no}' 을(를) 대장에서 삭제합니다. 수집된 호스트와 이력은 그대로 남습니다. 계속할까요?`)) return;
    setBusy(true);
    try { await remove(); }
    catch (failure) { setMessage({ error: errMsg(failure) }); }
    finally { setBusy(false); }
  }
  function rebase(values) {
    revision.current = conflict.revision;
    opened.current = conflict.latest;
    setDraft(values);
    setErrors({});
  }
  const input = (key, label, maxLength, hint, attrs) => <FormField label={label} hint={hint} error={errors[key]}>
    <input name={key} type="text" value={draft[key]} maxLength={maxLength} disabled={!!disabledReason} title={disabledReason}
      onChange={(event) => change(key, event.target.value)} {...attrs} />
  </FormField>;
  return <div data-title={title}>
    <div className="toolbar"><a href={back}>{backLabel}</a></div><h1>{title}</h1>
    <AdminNote />
    {kept && opened.current === kept.opened && <p className="notice" role="status">
      로그인이 끊기기 전에 입력하던 내용을 되살렸습니다. 저장해야 대장에 반영됩니다.</p>}
    {kindUnclear && <div className="notice">이 호스트의 구분을 수집값으로 알 수 없습니다(컨테이너·미확인). 물리/VM 을 직접 선택하세요.</div>}
    {summary}
    {collected && <AssetComparison data={collected} current={valuesOf(draft)} original={opened.current} change={change}
      disabledReason={disabledReason} />}
    <h2>대장 정보</h2>
    <div className="panel">
      <form ref={form} className="form ledger-form" noValidate onSubmit={(event) => { event.preventDefault(); persist(); }}>
        <h3 className="form-section full">장비 식별</h3>
        {input("asset_no", "자산번호 *", 64, "대소문자를 구분하지 않고 유일해야 합니다.", { id: "asset-no", required: true, "aria-required": true })}
        <FormField label="구분 *" hint={kindUnclear ? "수집된 구분을 알 수 없어 물리/VM을 직접 선택해야 합니다." : undefined} error={errors.kind}>
          <select id="asset-kind" name="kind" required aria-required="true" value={draft.kind} disabled={!!disabledReason} title={disabledReason}
            onChange={(event) => change("kind", event.target.value)}>
            <option value="" disabled>선택하세요</option><option value="physical">물리</option><option value="virtual">VM</option>
          </select>
        </FormField>
        {input("serial", "시리얼", 128, "비워 두면 수집된 시리얼을 씁니다. 자리표시자 값(To Be Filled…)은 연결에 쓰지 않습니다.")}
        <h3 className="form-section full">호스트 연결</h3>
        {input("hostname", "호스트명", 255, "수집된 호스트명과 같으면 자동으로 연결됩니다.")}
        {input("domain", "도메인", 255, undefined, { placeholder: "corp.example.com" })}
        {input("ip", "관리 IP", 45, "수집된 IP와 다르면 ‘불일치’로 표시합니다.", { placeholder: "관리 IP" })}
        <FormField label="상위 호스트" hint="VM이 올라간 물리 장비(구분이 VM일 때만)." error={errors.parent_asset_id}>
          <select name="parent_asset_id" value={draft.parent_asset_id ?? ""} disabled={!!disabledReason || draft.kind !== "virtual"} title={disabledReason}
            onChange={(event) => change("parent_asset_id", Number(event.target.value) || null)}>
            <option value="">없음</option>{physical.map((row) => <option key={row.asset.id} value={row.asset.id}>{row.asset.asset_no} · {row.hostname || "-"}</option>)}
          </select>
        </FormField>
        <FormField label="수집 호스트 지정" hint="자동 연결이 안 될 때 직접 지정합니다." error={errors.host_id}>
          <select name="host_id" value={draft.host_id || ""} disabled={!!disabledReason} title={disabledReason}
            onChange={(event) => change("host_id", event.target.value || null)}>
            <option value="">자동 연결(시리얼·호스트명·IP)</option>
            {hosts.map((host) => <option key={host.host_id} value={host.host_id}>{host.hostname} ({host.ips[0] || host.host_id.slice(0, 8)})</option>)}
          </select>
        </FormField>
        <h3 className="form-section full">담당자 및 비고</h3>
        {input("primary_owner", "담당자(정)", 128, "이름이나 식별정보를 입력하세요.", { placeholder: "이름 또는 식별정보" })}
        {input("secondary_owner", "담당자(부)", 128, "이름이나 식별정보를 입력하세요.", { placeholder: "이름 또는 식별정보" })}
        {input("note", "비고", 500)}
        <div className="full toolbar">
          <button ref={submitButton} type="submit" className="primary" disabled={!!disabledReason || busy} title={disabledReason}>저장</button>
          {remove && <button className="danger" type="button" disabled={!!disabledReason || busy} title={disabledReason} onClick={deleteAsset}>삭제</button>}
          <FormMessage message={message} />
        </div>
      </form>
    </div>
    {conflict && <ConflictEditor conflict={conflict} opener={submitButton.current} onClose={() => setConflict(null)}
      keepLatest={() => { rebase(conflict.latest); setMessage({ pending: "최신값을 불러왔습니다. 필요한 변경을 다시 적용하세요." }); }}
      merge={(merged) => { rebase(merged); persist(merged); }} />}
  </div>;
}
