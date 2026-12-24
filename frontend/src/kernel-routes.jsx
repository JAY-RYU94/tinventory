import { createElement } from "react";
import { assetCols, link, tagsView } from "./cells";
import { InventoryList } from "./inventory-list";
import { badge } from "./labels";
import { normTags, TagFilter, tagList } from "./list-controls";
import { enc, parseHash, replaceQuery, setQuery, withFormat } from "./navigation";
import { KernelDistribution } from "./overview";
import { inventorySort } from "./screen-state";
import { api, download } from "./session";
import { collator, GridSelect, GridToggle } from "./ui-table";

export async function viewKernels(_, q) {
  const st = { reboot: q.get("reboot") || "", running: q.get("running") || "", compliant: q.get("compliant") || "",
    platform: q.get("platform") || "", distribution: q.get("distribution") || "", tag: normTags(q.get("tag")), q: q.get("q") || "" };
  const params = (query = st.q) => {
    const p = new URLSearchParams();
    if (st.reboot) p.set("reboot_required", "true");
    if (st.running) p.set("running", st.running);
    if (st.compliant) p.set("compliant", st.compliant);
    if (st.platform) p.set("platform", st.platform);
    if (st.distribution) p.set("distribution", st.distribution);
    tagList(st.tag).forEach((t) => p.append("tag", t));
    if (query.trim()) p.set("q", query.trim());
    return p;
  };
  const [dist, policy, first] = await Promise.all([api("/v1/kernels"), api("/v1/settings/kernel-policy"), api(`/v1/kernels/hosts?${params()}`)]);
  const hasPolicy = policy.rules.length > 0;
  const distributionNames = [...new Set(first.map((row) => String(row.os_name || "").trim()).filter(Boolean))]
    .sort((left, right) => collator.compare(left, right));
  if (st.distribution && st.distribution !== "__unknown__" && !distributionNames.includes(st.distribution)) {
    distributionNames.unshift(st.distribution);
  }
  const distributionOptions = [["", "모든 배포판·제품"],
    ...distributionNames.map((name) => [name, name]),
    ...(first.some((row) => !String(row.os_name || "").trim()) ? [["__unknown__", "미확인"]] : [])];
  if (st.distribution === "__unknown__" && !distributionOptions.some(([value]) => value === "__unknown__")) {
    distributionOptions.push(["__unknown__", "미확인"]);
  }
  const platformCell = (row) => {
    const platform = row.platform || (row.os_family ? "linux" : "unknown");
    const label = platform === "windows" ? "Windows" : platform === "linux" ? "Linux" : "미확인";
    return <span className={`kernel-platform is-${platform}`}>{label}</span>;
  };
  const distributionCell = (row) => {
    const name = String(row.os_name || "").trim();
    const version = String(row.os_version || "").trim();
    if (!name) return version || <span className="muted">미확인</span>;
    return version && !name.toLocaleLowerCase().includes(version.toLocaleLowerCase()) ? `${name} · ${version}` : name;
  };
  const columns = [
    { title: "호스트", sort: (r) => r.hostname, render: (r) => link(r.hostname, `#/hosts/${enc(r.host_id)}`) },
    ...assetCols,
    { title: "OS 계열", sort: (r) => r.platform, render: platformCell },
    { title: "배포판 / 제품·버전", cls: "kernel-distribution", sort: (r) => `${r.os_name || ""} ${r.os_version || ""}`, render: distributionCell },
    { title: "실행 중 커널", mono: true, sort: (r) => r.running, render: (r) => r.running },
    { title: "설치된 최신 커널", mono: true, sort: (r) => r.latest_installed, render: (r) => r.latest_installed },
    { title: "하한선", mono: true, sort: (r) => r.min_kernel, render: (r) => r.min_kernel || "-" },
    { title: "준수", sort: (r) => (r.compliant === null ? null : Number(r.compliant)), render: (r) => (r.compliant === null ? "" : r.compliant ? badge("준수", "ok") : badge("미달", "err")) },
    { title: "재부팅", desc: true, sort: (r) => Number(!!r.reboot_required), render: (r) => (r.reboot_required ? badge("재부팅 필요", "warn") : badge("최신", "ok")) },
    { title: "태그", render: (r) => tagsView(r.tags) },
  ];
  return createElement(InventoryList, {
    icon: "kernels", title: "커널 버전", sectionTitle: "호스트별 커널", initialQuery: st.q, initialRows: first, columns,
    leading: [createElement("h2", { key: "heading" }, "실행 중 커널 분포"), createElement(KernelDistribution, {
      key: "distribution", entries: dist, selected: st.running,
      change: (version) => setQuery("#/kernels", { ...st, q: parseHash().query.get("q") || "", running: st.running === version ? "" : version }),
    })],
    sortMemory: inventorySort, searchLabel: "호스트 검색", placeholder: "호스트·자산번호 검색",
    emptyMessage: "조건에 맞는 호스트가 없습니다.",
    loadRows: (query) => api(`/v1/kernels/hosts?${params(query)}`),
    applySearch: (query) => replaceQuery("#/kernels", { ...st, q: query }),
    applyFilters: (patch, query) => setQuery("#/kernels", { ...st, q: query.trim(), ...patch }),
    download: (query) => download(`/v1/kernels/hosts?${withFormat(params(query))}`, "kernels-hosts.csv"),
    filters: (apply) => <>
      <GridSelect label="OS 계열" ariaLabel="OS 계열 필터" value={st.platform}
        options={[["", "모든 OS"], ["linux", "Linux"], ["windows", "Windows"], ["unknown", "미확인"]]}
        onChange={(platform) => apply({ platform, distribution: "" })} />
      <GridSelect label="배포판·제품" ariaLabel="배포판 및 제품 필터" value={st.distribution}
        options={distributionOptions} onChange={(distribution) => apply({ distribution })} />
      <GridSelect label="실행 중 커널" value={st.running} onChange={(running) => apply({ running })}
        options={[["", "모든 커널"], ...dist.map((kernel) => [kernel.version, `${kernel.version} (${kernel.host_count})`])]} />
      <GridSelect label="하한선" ariaLabel="하한선 준수 여부" value={st.compliant} onChange={(compliant) => apply({ compliant })}
        options={[["", "전체"], ["false", "하한선 미달만", !hasPolicy], ["true", "하한선 준수만", !hasPolicy]]} />
      <GridToggle label="재부팅 필요만" checked={!!st.reboot} onChange={(value) => apply({ reboot: value ? "1" : "" })} />
      <TagFilter initial={st.tag} apply={(tag) => apply({ tag })} />
      {!hasPolicy && <span className="muted">하한선이 설정되지 않았습니다 — <a href="#/settings">설정에서 지정</a></span>}
    </>,
  });
}
