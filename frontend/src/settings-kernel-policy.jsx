import { useId, useLayoutEffect, useRef, useState } from "react";
import { FormMessage } from "./form-controls";
import { number } from "./labels";
import { adminOnlyReason, errMsg } from "./session";

const MAX_RULES = 100;
const GROUPS = [
  ["계열", [["debian", "Debian 계열(Ubuntu 등)"], ["rhel", "RHEL 계열(Rocky 등)"], ["windows", "Windows"]]],
  ["배포판", [["ubuntu", "Ubuntu"], ["centos", "CentOS"], ["rocky", "Rocky Linux"], ["almalinux", "AlmaLinux"], ["oracle", "Oracle Linux"],
    ["fedora", "Fedora"], ["amazon", "Amazon Linux"]]],
];
const EXAMPLES = {
  debian: ["12", "6.1.0-21"], rhel: ["9", "5.14.0-427"], windows: ["2022", "10.0.20348.2322"], ubuntu: ["22.04", "5.15.0-100"], amazon: ["2023", "6.1.90"],
};
const VERSION = /^\d+([.r]\d+)*$/;

const compact = (version) => version.toLowerCase().replace(/\s+/g, "");
function toRow(rule, id) {
  const [os, version = ""] = rule.os.split(":");
  return { id, os, version, kernel: rule.min_kernel };
}
const toRule = (row) => ({ os: row.version.trim() ? `${row.os}:${compact(row.version)}` : row.os, min_kernel: row.kernel.trim() });

function wrongVersion(rows) {
  const row = rows.find((each) => each.version.trim() && !VERSION.test(compact(each.version)));
  return row && { id: row.id, field: "version", text: "버전은 9, 22.04, 2012 R2 처럼 숫자로 적으세요. 비우면 모든 버전에 적용합니다." };
}
// 서버는 틀린 규칙을 "N번째 규칙…"이라고 알린다. 그 줄에 붙여 보여 준다.
function refusedRow(rows, message) {
  const row = rows[Number(/^(\d+)번째 규칙/.exec(message)?.[1]) - 1];
  return row && { id: row.id, field: message.includes("최소 커널") ? "kernel" : "os", text: message };
}

// 다른 관리자가 저장한 규칙(theirs)에 여기서 고친 것을 얹는다. 같은 대상을 둘 다 고쳤으면 두 줄이 남아 하나를 골라야 저장된다.
const written = ({ os, min_kernel }) => `${os} ${min_kernel}`;
function merged(base, mine, theirs) {
  const [before, here, there] = [base, mine, theirs].map((rules) => new Set(rules.map(written)));
  return [...theirs.filter((rule) => here.has(written(rule)) || !before.has(written(rule))),
    ...mine.filter((rule) => !before.has(written(rule)) && !there.has(written(rule)))];
}

function RuleRow({ row, place, error, autoFocus, disabled, title, change, remove }) {
  const id = useId();
  const line = useRef(null);
  useLayoutEffect(() => { if (error) line.current.querySelector(`[name=${error.field}]`).focus(); }, [error]);
  const [version, kernel] = EXAMPLES[row.os] || EXAMPLES.rhel;
  const common = (name) => ({ name, disabled, title, "aria-invalid": error?.field === name || undefined,
    "aria-describedby": error?.field === name ? id : undefined });
  return <div className="rule" ref={line}>
    <select {...common("os")} aria-label={`규칙 ${place} OS`} autoFocus={autoFocus} value={row.os}
      onChange={(event) => change({ os: event.target.value, ...(event.target.value === "*" && { version: "" }) })}>
      {GROUPS.map(([label, options]) => <optgroup key={label} label={label}>
        {options.map(([value, text]) => <option key={value} value={value}>{text}</option>)}</optgroup>)}
      <option value="*">나머지 모든 OS</option>
    </select>
    <input {...common("version")} type="text" aria-label={`규칙 ${place} 버전`} maxLength={32} value={row.version}
      disabled={disabled || row.os === "*"} placeholder={row.os === "*" ? "버전 없음" : `모든 버전 (예: ${version})`}
      onChange={(event) => change({ version: event.target.value })} />
    <input {...common("kernel")} type="text" aria-label={`규칙 ${place} 최소 커널`} maxLength={128} value={row.kernel}
      placeholder={`최소 커널 (예: ${kernel})`} onChange={(event) => change({ kernel: event.target.value })} />
    <button type="button" aria-label={`규칙 ${place} 삭제`} disabled={disabled} title={title} onClick={remove}>삭제</button>
    {error && <div className="field-error" id={id} role="alert">{error.text}</div>}
  </div>;
}

function Outcome({ rules, counts }) {
  if (!rules.length) return "저장했습니다. 하한선이 해제됐습니다.";
  if (!counts) return "저장했습니다.";
  return <>저장했습니다. 하한선 <a href="#/kernels?compliant=false">미달 {number(counts.noncompliant)}대</a>
    {counts.unjudged > 0 && <>, <a href="#/kernels?compliant=unknown">판정하지 않은 호스트 {number(counts.unjudged)}대</a></>}</>;
}

export function KernelPolicy({ initial, load, save }) {
  const disabledReason = adminOnlyReason();
  const [saved, setSaved] = useState(initial);
  const [rows, setRows] = useState(() => initial.rules.map(toRow));
  const [problem, setProblem] = useState();
  const [added, setAdded] = useState();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState({});
  const nextId = useRef(rows.length);
  const addButton = useRef(null);
  const disabled = !!disabledReason || busy;
  const full = rows.length >= MAX_RULES;

  function edit(next) {
    setRows(next);
    setProblem(undefined);
    setMessage({});
  }
  function refuse(found) {
    setProblem(found);
    setMessage({ error: "저장하지 않았습니다. 표시한 규칙을 고치세요." });
  }
  function show(policy, rules = policy.rules) {
    setSaved(policy);
    setRows(rules.map((rule) => toRow(rule, nextId.current++)));
  }
  async function catchUp() {
    const latest = await load();
    const rules = merged(saved.rules, rows.map(toRule), latest.rules);
    show(latest, rules);
    // 저장한 뒤 답을 받지 못해 다시 누른 것이면 남은 변경이 없다.
    const done = rules.length === latest.rules.length && rules.every((rule, index) => rule === latest.rules[index]);
    setMessage(done ? { success: "이미 저장돼 있습니다." }
      : { error: "저장하지 않았습니다. 그사이 다른 관리자가 바꾼 하한선에 여기서 고친 규칙을 합쳤습니다. 확인하고 다시 저장하세요." });
  }
  async function submit(event) {
    event.preventDefault();
    const wrong = wrongVersion(rows);
    if (wrong) { refuse(wrong); return; }
    setBusy(true);
    setProblem(undefined);
    setMessage({ pending: "저장 중…" });
    try {
      const result = await save({ rules: rows.map(toRule), expected_revision: saved.revision });
      show(result.saved);
      setMessage({ success: <Outcome rules={result.saved.rules} counts={result.counts} /> });
    } catch (error) {
      const refused = error.status === 422 && refusedRow(rows, error.message);
      if (refused) refuse(refused);
      else if (error.code === "setting_changed") await catchUp().catch((failure) => setMessage({ error: errMsg(failure) }));
      else setMessage({ error: errMsg(error) });
    } finally { setBusy(false); }
  }
  return <div>
    <h2>커널 하한선</h2>
    <form className="panel" onSubmit={submit} noValidate>
      <p className="hint">실행 중인 커널을 OS 와 버전별 하한선과 비교합니다. 규칙이 겹치면 버전까지 적은 것, 배포판, 계열, 나머지 모든 OS 순으로 하나만 적용하며 저장하면 바로 반영됩니다.</p>
      <p className="hint">AWS·Azure·실시간 커널처럼 번호를 따로 매기는 커널은 이름까지 적은 규칙(예: 5.15.0-1050-aws)으로만 판정합니다. Windows 는 수정 번호까지 적으세요(예: 10.0.20348.2322).</p>
      <div className="rules">
        {!rows.length && <div className="muted">하한선이 없습니다. 규칙을 추가하면 하한선보다 낮은 호스트가 ‘미달’로 표시됩니다.</div>}
        {rows.map((row, index) => <RuleRow key={row.id} row={row} place={index + 1} disabled={disabled} title={disabledReason}
          error={problem?.id === row.id ? problem : undefined} autoFocus={added === row.id}
          change={(patch) => edit(rows.map((each) => each.id === row.id ? { ...each, ...patch } : each))}
          remove={() => { edit(rows.filter((each) => each.id !== row.id)); addButton.current.focus(); }} />)}
      </div>
      <div className="toolbar">
        <button type="button" ref={addButton} disabled={disabled || full}
          title={disabledReason || (full ? `규칙은 ${MAX_RULES}개까지 저장할 수 있습니다` : undefined)} onClick={() => {
            const id = nextId.current++;
            const os = ["debian", "rhel", "windows"].find((family) => rows.every((row) => row.os !== family)) || "rhel";
            edit([...rows, { id, os, version: "", kernel: "" }]);
            setAdded(id);
          }}>+ 규칙 추가</button>
        <button type="submit" className="primary" disabled={disabled} title={disabledReason}>저장</button>
        <FormMessage message={message} />
      </div>
    </form>
  </div>;
}
