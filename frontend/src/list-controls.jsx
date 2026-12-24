import { useId, useState } from "react";
import { hostOptions } from "./host-groups";
import { GridSelect } from "./ui-table";

// 적용 중인 필터를 보여 주고 하나씩 끈다.
export function FilterChip({ text, onRemove, label }) {
  return <span className="chip">{text}<button type="button" aria-label={`${label || text} 필터 해제`}
    title="필터 해제" onClick={onRemove}>✕</button></span>;
}

// 태그 필터는 `team:infra` 와 `team=infra` 둘 다 받는다(서버 규약은 key:value).
export const normTags = (s) => (s || "").split(",").map((t) => t.trim()).filter(Boolean).map((t) => (t.includes(":") || !t.includes("=") ? t : t.replace("=", ":"))).join(",");
export const tagList = (s) => (s || "").split(",").filter(Boolean);
export function TagFilter({ initial, apply }) {
  const id = useId();
  const [value, setValue] = useState(initial);
  const [error, setError] = useState("");
  function commit(raw) {
    const tags = normTags(raw);
    const bad = tagList(tags).find((tag) => tag.startsWith(":") || !tag.includes(":"));
    if (bad) { setError(`'${bad}' — key:value 형식으로 입력하세요(예: team:infra).`); return; }
    setError("");
    if (tags !== initial) apply(tags);
  }
  return <>
    <input type="text" aria-label="태그 필터" placeholder="태그 team:infra 또는 team=infra" value={value} size={26}
      aria-invalid={error ? true : undefined} aria-describedby={error ? id : undefined}
      onChange={(event) => { setValue(event.target.value); setError(""); }}
      onBlur={(event) => commit(event.currentTarget.value)}
      onKeyDown={(event) => { if (event.key === "Enter" && !event.nativeEvent.isComposing) commit(event.currentTarget.value); }} />
    {error && <span className="field-error" id={id} role="alert">{error}</span>}
  </>;
}

export function ServerFilter({ hosts, value, onChange }) {
  return <GridSelect label="서버" ariaLabel="서버 필터" value={value}
    options={hostOptions(hosts, value)} onChange={onChange} />;
}

export function ViewTabs({ label, active, links }) {
  return <nav className="view-tabs" aria-label={label}>
    {links.map(([key, text, href]) => <a key={key} href={href} className={key === active ? "tab active" : "tab"}
      aria-current={key === active ? "page" : undefined}>{text}</a>)}
  </nav>;
}
