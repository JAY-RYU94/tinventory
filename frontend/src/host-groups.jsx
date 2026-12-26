import { useRef, useState } from "react";
import { ownerLines } from "./cells";
import { number } from "./labels";
import { expandedServers } from "./screen-state";
import { collator, useShowMore } from "./ui-table";
import { Icon } from "./workspace";

export function orderGroups(entries, sort) {
  if (!sort) return entries;
  const [key, direction] = sort.split("-");
  const compare = key === "host"
    ? (left, right) => collator.compare(left.host.hostname || left.host.host_id, right.host.hostname || right.host.host_id)
    : (left, right) => left.count - right.count;
  return [...entries].sort((left, right) => (direction === "desc" ? -1 : 1) * compare(left, right));
}

export function hostOptions(hosts, selected) {
  const counts = new Map();
  for (const host of hosts) counts.set(host.hostname, (counts.get(host.hostname) || 0) + 1);
  const options = [["", "모든 서버"]];
  if (selected && !hosts.some((host) => host.host_id === selected)) {
    options.push([selected, `등록되지 않은 서버 (${selected})`]);
  }
  for (const { hostname, host_id } of hosts) {
    options.push([host_id, counts.get(hostname) > 1 ? `${hostname} (${host_id})` : hostname]);
  }
  return options;
}

// ID 는 무작위 16진수라 한가운데까지 찾으면 db1 같은 이름에 상관없는 서버가 걸린다. 서버의 목록(sql_query.found_in)과 같은 규칙이다.
export function findHosts(hosts, query) {
  const term = query.trim().toLowerCase();
  return hosts.filter(({ host_id, hostname, asset_no, ips }) => host_id.toLowerCase().startsWith(term)
    || [hostname, asset_no, ...(ips || [])].join(" ").toLowerCase().includes(term));
}

export function HostGroups({ entries, label, previewTitle, renderGroup, showOwners = false, emptyMessage = "조건에 맞는 서버 데이터가 없습니다." }) {
  const duplicates = new Map();
  for (const { host } of entries) duplicates.set(host.hostname, (duplicates.get(host.hostname) || 0) + 1);
  const preview = previewTitle != null;
  const list = useRef(null);
  const [limit, more] = useShowMore(entries.length, (shown) => list.current?.querySelectorAll(".server-group > summary")[shown]?.focus());
  return <div className="server-groups" ref={list}>
    <div className={`group-columns${preview ? " with-preview" : ""}${showOwners ? " with-owners" : ""}`} aria-hidden="true">
      <span className="grid-cell grid-column group-host"><Icon name="hosts" />호스트
        {showOwners && preview && <span className="group-compact-preview"> · {previewTitle}</span>}
      </span>
      {showOwners && <span className="grid-cell grid-column group-owners">담당자(정/부)</span>}
      {preview && <span className="grid-cell grid-column group-preview">{previewTitle}</span>}
      <span className="grid-cell grid-column numeric">{label}</span>
    </div>
    {entries.slice(0, limit).map((entry) => <HostGroup key={entry.host.host_id} entry={entry}
      duplicate={duplicates.get(entry.host.hostname) > 1} preview={preview} label={label}
      renderGroup={renderGroup} showOwners={showOwners} />)}
    {more}
    {!entries.length && <div className="empty" tabIndex={-1}>{emptyMessage}</div>}
  </div>;
}

function HostGroup({ entry, duplicate, preview, label, renderGroup, showOwners }) {
  const id = entry.host.host_id;
  const hostname = entry.host.hostname || id;
  const [open, setOpen] = useState(() => expandedServers.has(id));
  const [opened, setOpened] = useState(open);
  function toggle(event) {
    const expanded = event.currentTarget.open;
    setOpen(expanded);
    if (expanded) {
      expandedServers.add(id);
      setOpened(true);
    } else {
      expandedServers.delete(id);
    }
  }
  const summaryClass = [preview && "with-preview", showOwners && "with-owners"].filter(Boolean).join(" ") || undefined;
  return <details className="server-group" data-host-id={id} open={open} onToggle={toggle}>
    <summary className={summaryClass} title={`${hostname} · 서버 ID: ${id}`}>
      <span className="grid-cell grid-value group-host server-name">
        <span className="sr-only">서버: </span><Icon name="hosts" />{hostname}
        {duplicate && <small className="muted"> ({id})</small>}
      </span>
      {showOwners && <span className="grid-cell grid-value group-owners">{ownerLines(entry.host)}</span>}
      {preview && <span className="grid-cell grid-value row-preview">{entry.preview}</span>}
      <span className="grid-cell grid-value numeric server-count"><span className="sr-only">{label} </span>{`${number(entry.count)}개`}</span>
    </summary>
    <div className="server-group-body">{renderGroup(entry, open, opened)}</div>
  </details>;
}
