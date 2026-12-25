import { useState } from "react";
import { findHosts, hostOptions } from "./host-groups";
import { GridSearch, SortableGrid } from "./ui-table";

// 호스트 한 대를 골라야 열 수 있는 화면의 앞 단계
export function HostPicker({ title, searchLabel, hosts, href, emptyMessage }) {
  const [query, setQuery] = useState("");
  const names = new Map(hostOptions(hosts)); // 이름이 같은 호스트에는 ID 가 붙는다
  const columns = [
    { title: "호스트", sort: (host) => host.hostname, render: (host) =>
      <a className="record-link" href={href(host)}>{names.get(host.host_id) || host.host_id}</a> },
    { title: "자산번호", render: (host) => host.asset_no || "미등록" },
    { title: "운영체제", render: (host) => host.os_name || "미기록" },
  ];
  return <SortableGrid frame={{ title, icon: "hosts", as: "h1", countUnit: "대" }}
    columns={columns} rows={findHosts(hosts, query)} emptyMessage={hosts.length ? "검색 조건에 맞는 호스트가 없습니다." : emptyMessage}
    toolbar={<GridSearch label={searchLabel} placeholder="호스트명·자산번호·IP 검색" value={query} onChange={setQuery} />} />;
}
