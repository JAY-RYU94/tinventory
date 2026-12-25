import { Fragment, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { number } from "./labels";
import { Icon } from "./workspace";

const classes = (...items) => items.filter(Boolean).join(" ");
const columnIcons = new Map([
  ["호스트", "hosts"], ["패키지", "software"], ["소프트웨어", "software"], ["자산번호", "assets"],
  ["담당자", "accounts"], ["요청자", "accounts"], ["요청 번호", "sw-requests"], ["처리 기한", "events"],
  ["CVE", "cves"], ["시각", "events"], ["생성 시각", "events"], ["IP", "network"], ["태그", "settings"],
]);

function HeaderCell({ column, index, active, direction, toggle }) {
  const className = classes("grid-cell grid-column", column.cls, column.align === "right" && "numeric");
  const label = column.title || column.srTitle || "표시";
  const title = column.title || <span className="sr-only">{label}</span>;
  const icon = column.icon || columnIcons.get(column.title);
  if (!column.sort && !column.serverSort) {
    return <th scope="col" className={className}>
      {icon ? <span className="grid-column-label"><Icon name={icon} />{title}</span> : title}
    </th>;
  }
  const descending = direction === "desc";
  return <th scope="col" className={className} aria-sort={active ? (descending ? "descending" : "ascending") : undefined}>
    <button type="button" className="sort" data-col={index} onClick={() => toggle(index)}
      aria-label={`${label} 정렬${active ? (descending ? " 내림차순" : " 오름차순") : ""}`}>
      {icon && <Icon name={icon} />}{title}
      <span className="arrow" aria-hidden="true">{active ? (descending ? "↓" : "↑") : ""}</span>
    </button>
  </th>;
}

// 펼칠 수 있는 표(options.renderExpanded)에서 행을 여닫는 칸의 render
export const expandCell = (label, className) => (row, { expanded, toggle }) => <button type="button"
  className={classes("row-expand-toggle", className)} aria-expanded={expanded} onClick={toggle}>{label(row)}</button>;

function DataTable({ columns, rows, options, sortIndex, direction, toggle }) {
  const [expandedRows, setExpandedRows] = useState(() => new Set());
  const expandable = typeof options.renderExpanded === "function";
  return <table className={classes("data-grid", options.fixed && "grid-fixed", options.pinFirst && "grid-pin-first", options.tableClass)}
    style={{ "--cols": String(columns.length) }}>
    <caption className="sr-only">{options.caption || options.ariaLabel || "표 데이터"}</caption>
    <thead><tr>{columns.map((column, index) =>
      <HeaderCell key={index} column={column} index={index} active={sortIndex === index} direction={direction} toggle={toggle} />
    )}</tr></thead>
    <tbody>{rows.map((row, rowIndex) => {
      const key = options.rowKey?.(row) ?? (row.id == null ? `row-${rowIndex}` : `id-${row.id}`);
      const expanded = expandable && expandedRows.has(key);
      const toggleExpanded = () => setExpandedRows((current) => {
        const next = new Set(current);
        if (next.has(key)) next.delete(key); else next.add(key);
        return next;
      });
      return <Fragment key={key}>
        <tr className={classes(expanded && "has-expanded-row")}>
          {columns.map((column, index) => {
            const Cell = column.rowHeader ? "th" : "td";
            return <Cell key={index} scope={column.rowHeader ? "row" : undefined}
              className={classes("grid-cell grid-value", column.mono && "mono", column.nowrap && "nowrap",
                column.align === "right" && "numeric", column.cls)}>{column.render(row, { expanded, toggle: toggleExpanded })}</Cell>;
          })}
        </tr>
        {expanded && <tr className="expanded-detail-row"><td className="expanded-detail-cell" colSpan={columns.length}>
          <div className="expanded-detail-content">{options.renderExpanded(row)}</div>
        </td></tr>}
      </Fragment>;
    })}</tbody>
  </table>;
}

export const collator = new Intl.Collator("ko", { numeric: true, sensitivity: "base" });
const blank = (value) => value === null || value === undefined || value === "" || (typeof value === "number" && Number.isNaN(value));
const compare = (left, right) => (typeof left === "number" && typeof right === "number"
  ? left - right
  : collator.compare(String(left), String(right)));

export function orderedRows(rows, column, direction) {
  const keyed = rows.map((row, index) => ({ row, index, key: column.sort(row) }));
  const present = keyed.filter((item) => !blank(item.key))
    .sort((left, right) => direction * compare(left.key, right.key) || left.index - right.index);
  return [...present, ...keyed.filter((item) => blank(item.key))].map((item) => item.row);
}

function GridToolbar({ children }) {
  return <div className="grid-filters" role="group" aria-label="표 검색 및 정렬">{children}</div>;
}

// waiting 은 제자리에서 다시 묻고 답을 기다린다는 뜻이다. 답이 오면 누른 단추가 없기도 하다(처리한 행, '다시 시도').
// 초점이 문서의 처음으로 떨어지지 않게 그 자리에 온 것으로 옮긴다.
export function GridFrame({ title, icon, count, countUnit = "개", actions, toolbar, children, waiting = false, as: Heading = "h2" }) {
  const frame = useRef(null);
  const answered = useRef(false);
  useEffect(() => {
    if (waiting) return;
    if (answered.current && document.activeElement === document.body) {
      frame.current.querySelector(".error button, [role=region], .server-group > summary, .server-groups > .empty")?.focus({ preventScroll: true });
    }
    answered.current = true;
  }, [waiting]);
  return <section ref={frame} className="list-dataset dataset-framed" aria-label={typeof title === "string" ? title : undefined}>
    <div className="grid-heading">
      <Heading className="grid-heading-title">{icon && <Icon name={icon} />}{title}</Heading>
      {count != null && <span className="grid-toolbar-count">{number(count)}{countUnit}</span>}
      {actions && <div className="grid-heading-actions">{actions}</div>}
    </div>
    {toolbar && <GridToolbar>{toolbar}</GridToolbar>}
    {children}
  </section>;
}

function GridFilter({ label, active, children }) {
  return <span className={`grid-filter${active ? " is-active" : ""}`}>
    <span className="grid-filter-label">{label}</span>{children}
  </span>;
}

export function GridSelect({ label, ariaLabel = label, options, value, onChange }) {
  const id = useId();
  const root = useRef(null);
  const trigger = useRef(null);
  const searchInput = useRef(null);
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const [menuStyle, setMenuStyle] = useState({});
  const selected = options.find(([key]) => String(key) === String(value));
  const defaultValue = options[0]?.[0];
  const active = String(value ?? "") !== String(defaultValue ?? "");
  const term = query.trim().toLocaleLowerCase();
  const filtered = options.map((option, index) => ({ option, index }))
    .filter(({ option: [key, name] }) => String(name).toLocaleLowerCase().includes(term) || String(key).toLocaleLowerCase().startsWith(term));
  const limited = filtered.slice(0, 150);
  const enabled = limited.filter(({ option: [, , disabled] }) => !disabled);
  const safeActiveIndex = Math.min(activeIndex, Math.max(0, enabled.length - 1));
  const activeOption = enabled[safeActiveIndex];
  const activeId = activeOption && `${id}-option-${activeOption.index}`;

  useEffect(() => {
    if (open) searchInput.current?.focus();
  }, [open]);
  useEffect(() => {
    if (open && activeId) document.getElementById(activeId)?.scrollIntoView({ block: "nearest" });
  }, [open, activeId]);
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
    const selectable = options.filter(([, , disabled]) => !disabled);
    const selectedPosition = selectable.findIndex(([key]) => String(key) === String(value));
    setActiveIndex(selectedPosition >= 0 && selectedPosition < 150 ? selectedPosition : 0);
    const rect = root.current?.getBoundingClientRect();
    if (rect) {
      const width = Math.min(340, Math.max(0, window.innerWidth - 16));
      const left = Math.max(8, Math.min(rect.left, window.innerWidth - width - 8));
      setMenuStyle({ insetInlineStart: `${left - rect.left}px`, width: `${width}px` });
    }
    setOpen(true);
  }
  function closeMenu(restoreFocus = false) {
    setOpen(false);
    if (restoreFocus) trigger.current?.focus();
  }
  function choose(option) {
    if (option[2]) return;
    onChange(option[0]);
    closeMenu(true);
  }
  function moveActive(event) {
    if (!enabled.length) return;
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const delta = event.key === "ArrowDown" ? 1 : -1;
      setActiveIndex((index) => (index + delta + enabled.length) % enabled.length);
    } else if (event.key === "Home") {
      event.preventDefault();
      setActiveIndex(0);
    } else if (event.key === "End") {
      event.preventDefault();
      setActiveIndex(enabled.length - 1);
    } else if (event.key === "Enter" && activeOption && !event.nativeEvent.isComposing) {
      event.preventDefault();
      choose(activeOption.option);
    } else if (event.key === "Escape") {
      event.preventDefault();
      closeMenu(true);
    }
  }

  return <GridFilter label={label} active={active}>
    <span className="grid-select" ref={root} onBlur={(event) => {
      if (!event.currentTarget.contains(event.relatedTarget)) setOpen(false);
    }}>
      <button ref={trigger} type="button" className="grid-select-trigger" data-focus-key={ariaLabel}
        aria-label={`${ariaLabel}: ${selected?.[1] ?? value ?? "선택"}`}
        aria-haspopup="listbox" aria-expanded={open} aria-controls={`${id}-options`}
        onClick={() => open ? closeMenu() : openMenu()}>
        <span className="grid-select-value">{selected?.[1] ?? value ?? "선택"}</span>
        <span className={`grid-select-chevron${open ? " is-open" : ""}`} aria-hidden="true">⌄</span>
      </button>
      <div className="grid-select-menu" style={menuStyle} hidden={!open}>
        <label className="grid-select-search">
          <Icon name="search" />
          <input ref={searchInput} type="search" role="combobox" aria-label={`${ariaLabel} 검색`}
            aria-autocomplete="list" aria-haspopup="listbox" aria-expanded={open} aria-controls={`${id}-options`}
            aria-activedescendant={activeId}
            autoComplete="off" placeholder={`${label} 검색`} value={query}
            onChange={(event) => { setQuery(event.target.value); setActiveIndex(0); }}
            onKeyDown={(event) => {
              if (event.key === "Escape") { event.preventDefault(); closeMenu(true); }
              else moveActive(event);
            }} />
        </label>
        <div className="grid-select-options" role="listbox" id={`${id}-options`} aria-label={`${ariaLabel} 선택지`}>
          {limited.map(({ option: [key, name, disabled], index }) => {
            const isSelected = String(key) === String(value);
            const isActive = enabled[safeActiveIndex]?.index === index;
            return <div id={`${id}-option-${index}`} key={`${String(key)}-${index}`} role="option"
              aria-selected={isSelected} aria-disabled={disabled || undefined} data-active={isActive || undefined}
              className="grid-select-option" onMouseDown={(event) => event.preventDefault()}
              onClick={() => choose([key, name, disabled])}>
              <span>{name}</span>{isSelected && <span className="grid-select-check" aria-hidden="true">✓</span>}
            </div>;
          })}
        </div>
        {!filtered.length && <p className="grid-select-empty" role="status">검색 결과가 없습니다.</p>}
        {filtered.length > 150 && <p className="grid-select-more" role="status">{number(filtered.length)}개 중 150개 표시 · 검색어를 더 입력하세요.</p>}
      </div>
    </span>
  </GridFilter>;
}

export function SortSelect({ columns, value, onChange, label }) {
  const options = [["", "기본 순서"]];
  columns.forEach((column, index) => {
    if (!column.sort && !column.serverSort) return;
    const title = column.title || column.srTitle || "표시";
    options.push([`${index}:1`, `${title} ↑`], [`${index}:-1`, `${title} ↓`]);
  });
  return <GridSelect label="정렬" ariaLabel={label} options={options} value={value} onChange={onChange} />;
}

export function GridToggle({ label, ariaLabel, checked, onChange, inputRef }) {
  return <label className="grid-toggle"><input type="checkbox" ref={inputRef} checked={checked} aria-label={ariaLabel}
    onChange={(event) => onChange(event.target.checked)} />{label}</label>;
}

export function HostGroupSort({ value, onChange }) {
  return <GridSelect label="호스트 정렬" ariaLabel="표 정렬 기준" value={value} onChange={onChange} options={[
    ["", "기본 순서"], ["host-asc", "호스트 ↑"], ["host-desc", "호스트 ↓"],
    ["count-asc", "항목 수 ↑"], ["count-desc", "항목 수 ↓"],
  ]} />;
}

export const SEARCH_LENGTH = 200; // 서버의 목록이 검색어로 받는 길이

export function GridSearch({ label, placeholder, value, onChange, inputRef }) {
  return <label className="grid-search"><Icon name="search" />
    <input type="search" aria-label={label} placeholder={placeholder} value={value} ref={inputRef} maxLength={SEARCH_LENGTH}
      onChange={(event) => onChange(event.target.value)} />
  </label>;
}

const ROWS_AT_ONCE = 200;

// 긴 목록을 나눠 그린다: 지금까지 보일 수와 '더 보기'. 마지막까지 이으면 단추가 사라지므로 초점을 받을 곳을 onEnd(직전까지 보인 수)가 정한다.
export function useShowMore(total, onEnd) {
  const [limit, setLimit] = useState(ROWS_AT_ONCE);
  const shownBefore = useRef(null);
  const remaining = total - limit;
  useLayoutEffect(() => {
    if (shownBefore.current == null) return;
    onEnd(shownBefore.current);
    shownBefore.current = null;
  }); // 단추가 사라진 바로 그 화면에서 한 번 한다
  const more = total > ROWS_AT_ONCE && <div className="more">
    <button type="button" hidden={remaining <= 0} onClick={() => {
      if (remaining <= ROWS_AT_ONCE) shownBefore.current = limit;
      setLimit((current) => current + ROWS_AT_ONCE);
    }}>{Math.min(ROWS_AT_ONCE, Math.max(0, remaining))}개 더 보기</button>
    <span className="muted" role="status">전체 {number(total)}개 중 {number(Math.min(limit, total))}개 표시</span>
  </div>;
  return [limit, more];
}

export function GridBody({ columns, rows, options = {}, sortIndex = -1, direction = "asc", toggle, emptyMessage, footer, beforeRows }) {
  const scroll = useRef(null);
  const [limit, more] = useShowMore(rows.length, () => scroll.current?.focus());
  const visibleRows = rows.slice(0, limit);
  return <>{beforeRows?.(visibleRows)}<div className={classes("table-wrap", options.wrapClass)}>
    <div className={classes("scroll", rows.length > 10 && "tall")} tabIndex={0} role="region"
      aria-label={options.ariaLabel || "표 데이터"} data-react-table="" ref={scroll}>
      <DataTable columns={columns} rows={visibleRows} options={options} sortIndex={sortIndex} direction={direction} toggle={toggle} />
    </div>
    {!rows.length && <div className="empty">{emptyMessage}</div>}
    {more}
    {footer}
  </div></>;
}

export function SortableGrid({ columns, rows, options, emptyMessage = "데이터가 없습니다.", toolbar, frame, footer, pageKey,
  sortMemory, sortLabel = "표 정렬 기준", sortControl, status, beforeRows }) {
  const [localSort, setSort] = useState(sortMemory?.value || "");
  const sort = sortControl?.value ?? localSort;
  const [index, direction] = sort.split(":");
  const sortIndex = index === "" ? -1 : Number(index);
  const update = (value) => {
    if (sortControl) { sortControl.onChange(value); return; }
    if (sortMemory) sortMemory.value = value;
    setSort(value);
  };
  const toggle = (column) => {
    const first = columns[column].desc ? -1 : 1;
    const initial = `${column}:${first}`;
    const reverse = `${column}:${-first}`;
    update(sort === initial ? reverse : sort === reverse ? "" : initial);
  };
  // 서버가 전체를 정렬하는 표에서 화면에 온 것만 정렬할 수 있는 열은 정렬하지 않는다. 화면에서 정렬하는 표는 그 반대다.
  const sortable = columns.map((column) => ({ ...column, [sortControl ? "sort" : "serverSort"]: undefined }));
  const controls = <>
    {sortable.some((column) => column.sort || column.serverSort) &&
      <SortSelect label={sortLabel} value={sort} columns={sortable} onChange={update} />
    }
    {toolbar}
  </>;
  const ordered = sortControl || sortIndex < 0 ? rows : orderedRows(rows, columns[sortIndex], Number(direction));
  const body = status || <GridBody key={pageKey} columns={sortable} rows={ordered} options={options} emptyMessage={emptyMessage}
    sortIndex={sortIndex} direction={direction === "-1" ? "desc" : "asc"} toggle={toggle} footer={footer} beforeRows={beforeRows} />;
  return frame
    ? <GridFrame count={rows.length} {...frame} toolbar={controls}>{body}</GridFrame>
    : <div className="list-dataset"><GridToolbar>{controls}</GridToolbar>{body}</div>;
}
