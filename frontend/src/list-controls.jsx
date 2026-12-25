import { useId, useRef, useState } from "react";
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

// 날짜 칸은 한 자리를 칠 때마다 다른 날짜가 된다(2026 을 치는 동안 0002·0020·0202 년). 키보드로 치는 동안에는 기다렸다가
// Enter 나 칸을 벗어날 때 적용하고, 달력에서 고른 날짜는 바로 적용한다. max 는 연도를 네 자리에서 끝내 다음 자리로 넘어가게 한다.
export function DateFilter({ label, value, onChange }) {
  const id = useId();
  const typing = useRef(false);
  const [error, setError] = useState("");
  function commit(input) {
    const { badInput, rangeUnderflow } = input.validity;
    setError(badInput ? "날짜를 끝까지 입력하세요." : rangeUnderflow ? "2000년부터 조회할 수 있습니다. 연도를 확인하세요." : "");
    if (input.validity.valid && input.value !== value) onChange(input.value);
  }
  return <>
    <label>{label}<input type="date" min="2000-01-01" max="9999-12-31" defaultValue={value}
      aria-invalid={error ? true : undefined} aria-describedby={error ? id : undefined}
      onPointerDown={() => { typing.current = false; }}
      onKeyDown={(event) => {
        if (event.key === "Enter") commit(event.currentTarget);
        else typing.current = true;
      }}
      onChange={(event) => { if (typing.current) setError(""); else commit(event.currentTarget); }}
      onBlur={(event) => commit(event.currentTarget)} /></label>
    {error && <span className="field-error" id={id} role="alert">{error}</span>}
  </>;
}

// 기간으로 거르는 목록이 비었을 때의 말
export const nothingInPeriod = (otherwise) => ({ since, until }) =>
  since && until && until < since ? "종료일이 시작일보다 빠릅니다. 날짜를 확인하세요." : otherwise;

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
