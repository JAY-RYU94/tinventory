import { Fragment, useId, useLayoutEffect, useRef, useState } from "react";
import { Icon } from "./workspace";

const classes = (...items) => items.filter(Boolean).join(" ");
const columnIcons = new Map([
  ["호스트", "hosts"], ["패키지", "software"], ["소프트웨어", "software"], ["자산번호", "assets"],
  ["담당자", "accounts"], ["요청자", "accounts"], ["요청 번호", "sw-requests"], ["처리 기한", "events"],
  ["CVE", "cves"], ["시각", "events"], ["생성 시각", "events"], ["IP", "network"], ["태그", "settings"],
]);

function HeaderCell({ column, index, active, direction, toggle }) {
  const className = classes("grid-cell grid-column", column.headerClass, column.cls, column.align === "right" && "numeric");
  const label = column.title || column.srTitle || "표시";
  const title = column.title || <span className="sr-only">{label}</span>;
  const icon = column.icon || columnIcons.get(column.title);
  if (!column.sort && !column.serverSort) {
    if (icon) return <th scope="col" className={className}><span className="grid-column-label"><Icon name={icon} />{title}</span></th>;
    if (!column.title) return <th scope="col" className={className}>{title}</th>;
    return <th scope="col" className={className}>{column.title}</th>;
  }
  const descending = direction === "desc";
  return <th scope="col" className={className} aria-sort={active ? (descending ? "descending" : "ascending") : undefined}>
    <button type="button" className="sort" data-col={index} onClick={() => toggle(index)}
      aria-label={`${label} 정렬${active ? (descending ? " 내림차순" : " 오름차순") : ""}`}
      title={column.sortHint}>
      {icon && <Icon name={icon} />}{title}
      <span className="arrow" aria-hidden="true">{active ? (descending ? "↓" : "↑") : ""}</span>
    </button>
  </th>;
}

export function DataTable({ columns, rows, options, sortIndex, direction, toggle }) {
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
        <tr className={classes(options.rowClass?.(row), expanded && "has-expanded-row")}>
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

const collator = new Intl.Collator("ko", { numeric: true, sensitivity: "base" });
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


export function SortSelect({ columns, value, onChange, label, id }) {
  return <select id={id} aria-label={label} value={value} onChange={(event) => onChange(event.target.value)}>
    <option value="">기본 순서</option>
    {columns.map((column, index) => {
      if (!column.sort && !column.serverSort) return null;
      const title = column.title || column.srTitle || "표시";
      return <optgroup key={index} label={title}>
        <option value={`${index}:1`}>{title} ↑</option>
        <option value={`${index}:-1`}>{title} ↓</option>
      </optgroup>;
    })}
  </select>;
}

export function GridToolbar({ children }) {
  return <div className="grid-filters" role="group" aria-label="표 검색 및 정렬">{children}</div>;
}

export function GridFrame({ title, icon, count, countUnit = "개", countLabel, actions, toolbar, children, as: Heading = "h2" }) {
  return <section className="list-dataset dataset-framed" aria-label={typeof title === "string" ? title : undefined}>
    <div className="grid-heading">
      <Heading className="grid-heading-title">{icon && <Icon name={icon} />}{title}</Heading>
      {count != null && <span className="grid-toolbar-count" role={countLabel ? "status" : undefined}
        aria-label={countLabel}>{count.toLocaleString("ko-KR")}{countUnit}</span>}
      {actions && <div className="grid-heading-actions">{actions}</div>}
    </div>
    {toolbar && <GridToolbar>{toolbar}</GridToolbar>}
    {children}
  </section>;
}

export function GridFilter({ id, label, children }) {
  return <span className="grid-filter"><label htmlFor={id}>{label}</label>{children}</span>;
}

export function GridSelect({ label, ariaLabel = label, options, value, onChange }) {
  const id = useId();
  return <GridFilter id={id} label={label}>
    <select id={id} aria-label={ariaLabel} value={value} onChange={(event) => onChange(event.target.value)}>
      {options.map(([key, name, disabled]) => <option key={key} value={key} disabled={disabled}>{name}</option>)}
    </select>
  </GridFilter>;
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

export function GridSearch({ label, placeholder, value, onChange, inputRef, maxLength }) {
  return <label className="grid-search"><Icon name="search" />
    <input type="search" aria-label={label} placeholder={placeholder} value={value} ref={inputRef} maxLength={maxLength}
      onChange={(event) => onChange(event.target.value)} />
  </label>;
}

export function GridBody({ columns, rows, options = {}, sortIndex = -1, direction = "asc", toggle, emptyMessage, pageSize = 200, footer, beforeRows }) {
  const [limit, setLimit] = useState(pageSize);
  const scroll = useRef(null);
  const focusAfterMore = useRef(false);
  const remaining = rows.length - limit;
  useLayoutEffect(() => {
    if (focusAfterMore.current) {
      focusAfterMore.current = false;
      scroll.current?.focus();
    }
  }, [limit]);
  const visibleRows = rows.slice(0, limit);
  return <>{beforeRows?.(visibleRows)}<div className={classes("table-wrap", options.wrapClass)}>
    <div className={classes("scroll", rows.length > 10 && "tall")} tabIndex={0} role="region"
      aria-label={options.ariaLabel || "표 데이터"} data-react-table="" ref={scroll}>
      <DataTable columns={columns} rows={visibleRows} options={options} sortIndex={sortIndex} direction={direction} toggle={toggle} />
    </div>
    {!rows.length && <div className="empty">{emptyMessage}</div>}
    {rows.length > pageSize && <div className="more">
      <button type="button" hidden={remaining <= 0} onClick={() => {
        focusAfterMore.current = remaining <= pageSize;
        setLimit((current) => current + pageSize);
      }}>{Math.min(pageSize, Math.max(0, remaining))}개 더 보기</button>
      <span className="muted" role="status">전체 {rows.length}개 중 {Math.min(limit, rows.length)}개 표시</span>
    </div>}
    {footer}
  </div></>;
}

export function SortableGrid({ columns, rows, options, emptyMessage = "데이터가 없습니다.", toolbar, frame, footer, pageKey,
  sortMemory, sortLabel = "표 정렬 기준", status, beforeRows }) {
  const [sort, setSort] = useState(sortMemory?.value || "");
  const id = useId();
  const [index, direction] = sort.split(":");
  const sortIndex = index === "" ? -1 : Number(index);
  const update = (value) => {
    if (sortMemory) sortMemory.value = value;
    setSort(value);
  };
  const toggle = (column) => {
    const first = columns[column].desc ? -1 : 1;
    const initial = `${column}:${first}`;
    const reverse = `${column}:${-first}`;
    update(sort === initial ? reverse : sort === reverse ? "" : initial);
  };
  const controls = <>
    {columns.some((column) => column.sort) && <GridFilter id={id} label="정렬">
      <SortSelect id={id} label={sortLabel} value={sort} columns={columns} onChange={update} />
    </GridFilter>}
    {toolbar}
  </>;
  const ordered = sortIndex < 0 ? rows : orderedRows(rows, columns[sortIndex], Number(direction));
  const body = status || <GridBody key={pageKey} columns={columns} rows={ordered} options={options} emptyMessage={emptyMessage}
    sortIndex={sortIndex} direction={direction === "-1" ? "desc" : "asc"} toggle={toggle} footer={footer} beforeRows={beforeRows} />;
  return frame
    ? <GridFrame count={rows.length} {...frame} toolbar={controls}>{body}</GridFrame>
    : <div className="list-dataset"><GridToolbar>{controls}</GridToolbar>{body}</div>;
}
