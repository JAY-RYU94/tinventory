import { useState } from "react";
import { EditorDialog, FormField, FormMessage } from "./form-controls";

const prefixes = [
  [8, "첫째 옥텟 · /8"], [16, "둘째 옥텟 · /16"], [24, "셋째 옥텟 · /24"], [32, "주소 전체 · /32"],
];

export function previewIpRange(value) {
  const match = String(value || "").trim().match(/^((?:\d{1,3}\.){3}\d{1,3})\/(8|16|24|32)$/);
  if (!match) return null;
  const octets = match[1].split(".");
  if (octets.some((octet) => Number(octet) > 255 || String(Number(octet)) !== octet)) return null;
  const prefix = Number(match[2]);
  const address = octets.reduce((result, octet) => (result << 8n) | BigInt(octet), 0n);
  const allBits = (1n << 32n) - 1n;
  const hostBits = BigInt(32 - prefix);
  const mask = allBits ^ ((1n << hostBits) - 1n);
  const first = address & mask;
  const last = first | (allBits ^ mask);
  const format = (number) => [24n, 16n, 8n, 0n].map((shift) => Number((number >> shift) & 255n)).join(".");
  const network = format(first);
  return {
    cidr: `${network}/${prefix}`,
    range: `${network} – ${format(last)}`,
    pattern: `${network.split(".").slice(0, prefix / 8).join(".")}${prefix < 32 ? `${prefix ? "." : ""}${Array(4 - prefix / 8).fill("*").join(".")}` : ""}`,
    prefix,
  };
}

function prefixFrom(value) {
  const prefix = Number(String(value).trim().split("/")[1]);
  return prefixes.some(([candidate]) => candidate === prefix) ? String(prefix) : "";
}

export function IpRangesManager({ initialRules, api, refresh, notify }) {
  const [rules, setRules] = useState(initialRules);
  const [opener, setOpener] = useState(null);
  const [draft, setDraft] = useState({ cidr: "", label: "" });
  const [editing, setEditing] = useState(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState({});
  const [error, setError] = useState("");
  const preview = previewIpRange(draft.cidr);

  function startEditing(rule = null) {
    setEditing(rule?.cidr || null);
    setDraft(rule ? { ...rule } : { cidr: "", label: "" });
    setError("");
    setMessage({});
  }

  async function save(nextRules, successText) {
    setBusy(true);
    setError("");
    setMessage({ pending: "저장 중…" });
    try {
      const result = await api("/v1/network/ip-ranges", {
        method: "PUT", body: JSON.stringify({ rules: nextRules }),
      });
      setRules(result.rules);
      setMessage({ success: successText });
      setEditing(null);
      setDraft({ cidr: "", label: "" });
      refresh();
      notify(successText);
    } catch (failure) {
      setMessage({});
      setError(failure.message);
    } finally { setBusy(false); }
  }

  async function submit(event) {
    event.preventDefault();
    if (!preview || !draft.label.trim() || busy) return;
    const next = rules.filter((rule) => rule.cidr !== editing);
    next.push({ cidr: preview.cidr, label: draft.label.trim() });
    await save(next, editing ? "IP 지역 대역을 수정했습니다." : "IP 지역 대역을 등록했습니다.");
  }

  async function remove(rule) {
    if (busy || !confirm(`${rule.cidr} · ${rule.label} 대역을 삭제할까요?`)) return;
    await save(rules.filter((item) => item.cidr !== rule.cidr), "IP 지역 대역을 삭제했습니다.");
  }

  return <>
    <button type="button" onClick={(event) => {
      setOpener(event.currentTarget);
      startEditing();
    }}>IP 대역 설정</button>
    {opener && <EditorDialog title="IP 지역 대역 설정" className="ip-range-dialog" opener={opener}
      onClose={() => { setOpener(null); setError(""); setMessage({}); }} busy={busy}>
      {(close) => <>
        <p className="hint">IPv4 CIDR과 지역명을 연결합니다. 겹치는 대역은 더 구체적인 옥텟 범위를 적용합니다.</p>
        <div className="ip-range-list" aria-label="등록된 IP 대역">
          {!rules.length && <p className="empty">등록된 대역이 없습니다. 대역을 추가하면 IP 목록에 지역명이 표시됩니다.</p>}
          {rules.map((rule) => {
            const itemPreview = previewIpRange(rule.cidr);
            return <div className="ip-range-row" key={rule.cidr}>
              <div><strong>{rule.label}</strong><code>{rule.cidr}</code>
                {itemPreview && <span className="muted">{itemPreview.pattern} · {itemPreview.range}</span>}
              </div>
              <span className="row-actions">
                <button type="button" disabled={busy} onClick={() => startEditing(rule)}>편집</button>
                <button type="button" disabled={busy} onClick={() => remove(rule)}>삭제</button>
              </span>
            </div>;
          })}
        </div>
        <form className="form ip-range-form" onSubmit={submit}>
          <h3 className="full">{editing ? "대역 수정" : "대역 추가"}</h3>
          <FormField label="IPv4 CIDR" hint="예: 10.20.30.0/24">
            <input type="text" autoComplete="off" spellCheck="false" placeholder="10.20.30.0/24" value={draft.cidr}
              onChange={(event) => setDraft((current) => ({ ...current, cidr: event.target.value }))} required />
          </FormField>
          <FormField label="옥텟 기준">
            <select aria-label="옥텟 기준" value={prefixFrom(draft.cidr)} onChange={(event) => {
              const address = draft.cidr.trim().split("/")[0] || "0.0.0.0";
              setDraft((current) => ({ ...current, cidr: `${address}/${event.target.value}` }));
            }}>
              <option value="" disabled>옥텟 범위 선택</option>
              {prefixes.map(([prefix, label]) => <option key={prefix} value={prefix}>{label}</option>)}
            </select>
          </FormField>
          <div className="ip-range-preview full" aria-live="polite">
            <span>적용 IP 범위</span>
            {preview ? <><strong>{preview.range}</strong><code>{preview.pattern}</code><small>{preview.cidr}</small></>
              : <span className="muted">IPv4 CIDR을 입력하면 범위가 표시됩니다.</span>}
          </div>
          <FormField label="지역명">
            <input type="text" maxLength={80} placeholder="예: 서울 연구망" value={draft.label}
              onChange={(event) => setDraft((current) => ({ ...current, label: event.target.value }))} required />
          </FormField>
          {error && <div className="full field-error" role="alert">{error}</div>}
          <div className="full"><FormMessage message={message} /></div>
          <div className="dialog-actions full">
            <button type="button" disabled={busy} onClick={() => startEditing()}>새 대역 작성</button>
            <button type="button" disabled={busy} onClick={() => close()}>닫기</button>
            <button type="submit" className="primary" disabled={busy || !preview || !draft.label.trim()}>
              {busy ? "저장 중…" : editing ? "수정 저장" : "대역 등록"}
            </button>
          </div>
        </form>
      </>}
    </EditorDialog>}
  </>;
}
