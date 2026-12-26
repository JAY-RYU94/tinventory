import { useEffect, useId, useRef, useState } from "react";
import { number } from "./labels";
import { Icon } from "./workspace";

const SHOWN = 150; // 한 번에 그리는 선택지. 나머지는 검색으로 찾는다
const EDGE = 8; // 펼친 목록과 창의 끝 사이의 거리

// 창 안에 다 들어가게 놓을 자리. 양식의 칸은 칸의 너비를 그대로 쓰고, 아래가 좁으면 위로 편다. 목록 위의 필터는 좁아서 더 넓게 편다.
function placeOf(rect, field, rows, searchable) {
  if (field) {
    const below = window.innerHeight - rect.bottom, above = rect.top;
    const upwards = below < Math.min(384, rows * 36 + (searchable ? 64 : 24)) && above > below;
    return { ...(upwards && { top: "auto", bottom: "calc(100% + 5px)" }), maxHeight: `${Math.max(128, (upwards ? above : below) - 12)}px` };
  }
  const width = Math.min(340, Math.max(0, window.innerWidth - EDGE * 2));
  const left = Math.max(EDGE, Math.min(rect.left, window.innerWidth - width - EDGE));
  return { insetInlineStart: `${left - rect.left}px`, width: `${width}px` };
}

// 검색할 수 있는 선택 목록. options 는 [값, 이름, 고를 수 없음]의 배열이다.
// field 는 양식의 한 칸으로 쓴다는 뜻이다. 이름은 id 로 잇는 <label> 이 붙이고, 나머지 속성은 다른 입력칸과 똑같이 받는다.
export function SelectMenu({ label, ariaLabel = label, options, value, onChange, field = false, searchable = true,
  id: inputId, name: inputName, disabled, title, "aria-invalid": invalid, "aria-required": required, "aria-describedby": describedBy }) {
  const id = useId();
  const root = useRef(null);
  const trigger = useRef(null);
  const searchInput = useRef(null);
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const [place, setPlace] = useState({});
  const selected = options.find(([key]) => String(key) === String(value));
  const shown = selected?.[1] ?? value ?? "선택";
  const term = query.trim().toLocaleLowerCase();
  // 값은 ID 처럼 무작위일 수 있어 앞부분만 견준다
  const found = options.map((option, index) => ({ option, index }))
    .filter(({ option: [key, name] }) => String(name).toLocaleLowerCase().includes(term) || String(key).toLocaleLowerCase().startsWith(term));
  const listed = found.slice(0, SHOWN);
  const enabled = listed.filter(({ option: [, , unavailable] }) => !unavailable);
  const active = enabled[Math.min(activeIndex, Math.max(0, enabled.length - 1))];
  const activeId = open && active ? `${id}-option-${active.index}` : undefined;

  useEffect(() => {
    if (open) (searchInput.current || trigger.current)?.focus({ preventScroll: true });
  }, [open]);
  useEffect(() => {
    if (activeId) document.getElementById(activeId)?.scrollIntoView({ block: "nearest" });
  }, [activeId]);
  useEffect(() => {
    if (!open) return undefined;
    const closeOutside = (event) => {
      if (!root.current?.contains(event.target)) setOpen(false);
    };
    document.addEventListener("pointerdown", closeOutside);
    return () => document.removeEventListener("pointerdown", closeOutside);
  }, [open]);

  function openMenu() {
    setQuery("");
    const selectable = options.filter(([, , unavailable]) => !unavailable);
    const position = selectable.findIndex(([key]) => String(key) === String(value));
    setActiveIndex(position >= 0 && position < SHOWN ? position : 0);
    setPlace(placeOf(root.current.getBoundingClientRect(), field, options.length, searchable));
    setOpen(true);
  }
  function closeMenu(restoreFocus = false) {
    setOpen(false);
    if (restoreFocus) trigger.current?.focus();
  }
  function choose([key, , unavailable]) {
    if (unavailable) return;
    onChange(key);
    closeMenu(true);
  }
  const step = (delta) => setActiveIndex((index) => (Math.min(index, enabled.length - 1) + delta + enabled.length) % enabled.length);
  const keys = {
    Escape: () => closeMenu(true),
    Enter: () => active && choose(active.option), // 고를 것이 없어도 양식을 보내지 않는다
    ArrowDown: () => enabled.length && step(1),
    ArrowUp: () => enabled.length && step(-1),
    Home: () => setActiveIndex(0),
    End: () => setActiveIndex(Math.max(0, enabled.length - 1)),
    ...(!searchable && { " ": () => active && choose(active.option) }),
  };
  function pressed(event) {
    if (event.nativeEvent.isComposing) return;
    if (!open) {
      if (event.key === "ArrowDown" || event.key === "ArrowUp") { event.preventDefault(); openMenu(); }
    } else if (Object.hasOwn(keys, event.key)) {
      event.preventDefault();
      keys[event.key]();
    }
  }

  return <span className={`grid-select${field ? " field-select" : ""}`} ref={root} onBlur={(event) => {
    if (!event.currentTarget.contains(event.relatedTarget)) setOpen(false);
  }}>
    <button ref={trigger} type="button" className="grid-select-trigger" data-focus-key={ariaLabel}
      id={inputId} name={inputName} disabled={disabled} title={title}
      role={field ? "combobox" : undefined} aria-invalid={invalid} aria-required={required} aria-describedby={describedBy}
      aria-label={field ? undefined : `${ariaLabel}: ${shown}`}
      aria-activedescendant={searchable ? undefined : activeId}
      aria-haspopup="listbox" aria-expanded={open} aria-controls={`${id}-options`}
      onKeyDown={pressed} onClick={() => (open ? closeMenu() : openMenu())}>
      <span className="grid-select-value">{shown}</span>
      <span className={`grid-select-chevron${open ? " is-open" : ""}`} aria-hidden="true">⌄</span>
    </button>
    <div className="grid-select-menu" style={place} hidden={!open}>
      {searchable && open && <label className="grid-select-search">
        <Icon name="search" />
        <input ref={searchInput} type="search" role="combobox" aria-label={`${ariaLabel} 검색`}
          aria-autocomplete="list" aria-haspopup="listbox" aria-expanded={open} aria-controls={`${id}-options`}
          aria-activedescendant={activeId}
          autoComplete="off" placeholder={`${label} 검색`} value={query}
          onChange={(event) => { setQuery(event.target.value); setActiveIndex(0); }} onKeyDown={pressed} />
      </label>}
      {/* 초점은 늘 검색칸이나 단추에 있다. 스크롤이 생긴 상자가 초점을 받으면(Tab, 막대 누르기) 글쇠가 듣지 않거나 목록이 닫힌다 */}
      <div className="grid-select-options" role="listbox" id={`${id}-options`} aria-label={`${ariaLabel} 선택지`}
        tabIndex={-1} onMouseDown={(event) => event.preventDefault()}>
        {listed.map(({ option, index }) => {
          const [key, name, unavailable] = option;
          const isSelected = String(key) === String(value);
          return <div id={`${id}-option-${index}`} key={`${String(key)}-${index}`} role="option"
            aria-selected={isSelected} aria-disabled={unavailable || undefined} data-active={active?.index === index || undefined}
            className="grid-select-option" onClick={() => choose(option)}>
            <span>{name}</span>{isSelected && <span className="grid-select-check" aria-hidden="true">✓</span>}
          </div>;
        })}
      </div>
      {!found.length && <p className="grid-select-empty" role="status">검색 결과가 없습니다.</p>}
      {found.length > SHOWN && <p className="grid-select-more" role="status">{number(found.length)}개 중 {SHOWN}개 표시 · 검색어를 더 입력하세요.</p>}
    </div>
  </span>;
}

// 양식의 한 칸으로 쓰는 선택 목록
export const FormSelect = (props) => <SelectMenu field {...props} />;
