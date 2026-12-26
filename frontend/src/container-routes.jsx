import { useState } from "react";
import { assetCols, hostColumn, imageLink, link } from "./cells";
import { CollectionGrid } from "./collection-grid";
import { AdminNote } from "./form-controls";
import { badge, CONTAINER_STATE, containerStateBadge, containerStateLabel, labelOptions, number } from "./labels";
import { FilterChip, ServerFilter, ViewTabs } from "./list-controls";
import { enc, hashOf, optionFrom, replaceQuery, setQuery, withFormat } from "./navigation";
import { adminOnlyReason, api, download, errMsg, isAdmin } from "./session";
import { GridSelect, GridToggle, SortableGrid } from "./ui-table";

const imageRef = (repo, tag) => (!tag ? repo : tag.startsWith("sha256:") ? `${repo}@${tag}` : `${repo}:${tag}`);
const containerListHash = (params) => hashOf("#/containers/list", params);
// 이미지 화면의 범위(클러스터, 종료된 컨테이너 포함)를 그대로 지키며 컨테이너 목록을 연다. 목록은 active 가 없으면 종료된 것까지 보여 준다.
const imageContainers = (image, { cluster, all }) => containerListHash({ image, cluster, active: all ? "" : "1" });
const tagBadges = (repo, tags, scope) => tags.map((tag) => <a className="badge neutral" key={tag.tag}
  title={`호스트 ${number(tag.host_count)}대 · 컨테이너 ${number(tag.container_count)}개 — 이 이미지를 쓰는 컨테이너 보기`}
  href={imageContainers(imageRef(repo, tag.tag), scope)}>{tag.tag || "(태그 없음)"} ×{number(tag.host_count)}</a>);
// 컨테이너 수와 그 컨테이너들의 목록으로 가는 링크
const containerCount = (href) => ({ title: "컨테이너", desc: true, sort: (row) => row.container_count,
  render: (row) => row.container_count > 0
    ? <a href={href(row)} aria-label={`컨테이너 ${number(row.container_count)}개 보기`}>{number(row.container_count)}</a> : 0 });
const clusterLabel = (id) => (id === "unknown" ? "미확인" : String(id).slice(0, 8));
const containerTabs = (active) => <ViewTabs label="컨테이너 보기" active={active} links={[
  ["clusters", "클러스터", "#/containers"], ["images", "이미지", "#/containers/images"],
  ["list", "컨테이너", "#/containers/list"],
]} />;

export async function viewContainers(rest, q) {
  if (rest[0] === "images") return rest[1] ? imageDetail(rest.slice(1).join("/"), q) : imagesView(q);
  if (rest[0] === "list") return containersList(q);
  if (rest[0] === "clusters" && rest[1]) return clusterDetail(rest[1]);
  return clustersView();
}

async function clustersView() {
  const [clusters, overview] = await Promise.all([api("/v1/k8s/clusters"), api("/v1/overview")]);
  const summary = overview.containers;
  const stats = [
    ["클러스터", summary.cluster_count, "노드의 CA 인증서로 구분"],
    ["쿠버네티스 노드", summary.node_count, "에이전트가 설치된 노드"],
    ["실행 중 컨테이너", summary.running_container_count, "서버 위 도커 포함", "#/containers/list?state=running"],
    ["이미지", summary.image_count, "종료된 컨테이너의 이미지 제외", "#/containers/images"],
  ];
  const columns = [
    { title: "클러스터", icon: "containers", cls: "long-name", sort: (x) => x.name,
      render: (x) => <a href={`#/containers/clusters/${enc(x.cluster_id || "unknown")}`}>{x.name}</a> },
    { title: "API 서버", mono: true, sort: (x) => x.api_servers[0] || null, render: (x) => x.api_servers.join(", ") || "-" },
    { title: "버전", mono: true, sort: (x) => x.versions[0] || null, render: (x) => <>
      {x.versions.join(", ") || "-"} {x.versions.length > 1 && <span className="badge warn">버전 혼재</span>}
    </> },
    { title: "노드", desc: true, sort: (x) => x.node_count, render: (x) => number(x.node_count) },
    { title: "파드", desc: true, sort: (x) => x.pod_count, render: (x) => number(x.pod_count) },
    { title: "네임스페이스", desc: true, sort: (x) => x.namespace_count, render: (x) => number(x.namespace_count) },
    containerCount((x) => containerListHash({ cluster: x.cluster_id || "unknown", active: "1" })),
    { title: "이미지", desc: true, sort: (x) => x.image_count, render: (x) => number(x.image_count) },
  ];
  return <CollectionGrid title="컨테이너·쿠버네티스" tabs={containerTabs("clusters")}
    frame={{ title: "클러스터", icon: "containers" }} initial={{}} initialResult={{ rows: clusters }} columns={columns}
    summary={<><div className="cards">{stats.map(([label, value, description, href]) => {
      const Card = href ? "a" : "div";
      return <Card key={label} className="card" href={href}><div className="label">{label}</div>
        <div className="value">{number(value)}</div><div className="sub">{description}</div></Card>;
    })}</div>{clusters.some((cluster) => !cluster.cluster_id) && <div className="notice">
      클러스터를 알아내지 못한 노드가 있습니다(클러스터 CA 인증서를 읽지 못함). 노드 설치를 다시 실행하면 식별됩니다.
    </div>}</>}
    emptyMessage="쿠버네티스 노드가 없습니다. 노드에 에이전트를 설치하세요(crictl 이 있으면 컨테이너 헬퍼가 함께 설치됩니다)."
    after={<p className="hint">파드·컨테이너는 에이전트가 설치된 노드의 것만 세고, 종료된 것은 뺍니다. 쿠버네티스 API 는 사용하지 않아 Deployment 같은 워크로드 단위는 알 수 없습니다.</p>} />;
}

function ClusterName({ cluster }) {
  const [name, setName] = useState(cluster.name);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState({});
  async function save(event) {
    event.preventDefault();
    const body = JSON.stringify({ name: new FormData(event.currentTarget).get("name").trim() });
    setSaving(true);
    try {
      setName((await api(`/v1/k8s/clusters/${enc(cluster.cluster_id)}/name`, { method: "PUT", body })).name);
      setMessage({ ok: "저장했습니다." });
    } catch (err) { setMessage({ error: errMsg(err) }); }
    finally { setSaving(false); }
  }
  return <>
    <h1>{name}</h1>
    {cluster.cluster_id && <>
      <AdminNote />
      <form className="toolbar" onSubmit={save}>
        <label htmlFor="cluster-name">이름</label>
        <input id="cluster-name" name="name" type="text" defaultValue={cluster.name} maxLength={64}
          placeholder={name} size={28} disabled={!isAdmin()} title={adminOnlyReason()} />
        <button className="primary" type="submit" disabled={!isAdmin() || saving} title={adminOnlyReason()}>저장</button>
        <span role="status">{message.ok}</span><span className="error" role="alert" hidden={!message.error}>{message.error}</span>
      </form>
    </>}
  </>;
}

async function clusterDetail(id) {
  const d = await api(`/v1/k8s/clusters/${enc(id)}`);
  const target = (namespace) => containerListHash({ cluster: id, namespace, active: "1" });
  const outside = d.container_count - d.namespaces.reduce((sum, n) => sum + n.container_count, 0);
  const nodeColumns = [
    { ...hostColumn("containers"), title: "노드", icon: "hosts" }, ...assetCols,
    { title: "버전", mono: true, sort: (n) => n.version, render: (n) => n.version || "-" },
    { title: "런타임", sort: (n) => n.runtime, render: (n) => n.runtime || "-" },
    { title: "파드", desc: true, sort: (n) => n.pod_count, render: (n) => number(n.pod_count) },
    containerCount((n) => containerListHash({ host: n.host_id, active: "1" })),
  ];
  const namespaceColumns = [
    { title: "네임스페이스", mono: true, sort: (n) => n.namespace, render: (n) => <a href={target(n.namespace)}>{n.namespace}</a> },
    { title: "파드", desc: true, sort: (n) => n.pod_count, render: (n) => number(n.pod_count) },
    containerCount((n) => target(n.namespace)),
  ];
  return <div className="list-workspace grid-stack" data-title={d.name}>
    <a className="back-link" href="#/containers">← 클러스터</a>
    <ClusterName cluster={d} />
    <p className="hint mono">{d.cluster_id ? `CA 해시 ${d.cluster_id}` : "CA 인증서를 읽지 못한 노드들입니다."}</p>
    <SortableGrid columns={nodeColumns} rows={d.nodes} frame={{ title: "노드", icon: "hosts",
      actions: <a className="button-link" href={target()}>컨테이너 {number(d.container_count)}개 보기 →</a> }} />
    <SortableGrid columns={namespaceColumns} rows={d.namespaces} frame={{ title: "네임스페이스", icon: "containers" }}
      emptyMessage="실행 중인 파드가 없습니다." />
    {outside > 0 && <p className="hint">쿠버네티스 밖에서 띄운 컨테이너 {number(outside)}개는 네임스페이스가 없어 이 표에 없습니다.</p>}
    <SortableGrid columns={imageColumns({ cluster: id })} rows={d.images} frame={{ title: "이미지", icon: "containers" }}
      emptyMessage="이미지가 없습니다." />
  </div>;
}

// 이미지 링크와 태그 배지는 지금 목록의 범위(cluster, all)로 이어진다.
function imageColumns(scope) {
  return [
    { title: "이미지", mono: true, sort: (i) => i.repo, render: (i) => imageLink(i.repo, i.repo, scope) },
    { title: "호스트", desc: true, sort: (i) => i.host_count, render: (i) => number(i.host_count) }, containerCount((i) => imageContainers(i.repo, scope)),
    { title: "태그(호스트 수)", sort: (i) => i.tag_count, render: (i) => <>{tagBadges(i.repo, i.tags, scope)}{i.tag_count > 1 && badge("버전 혼재", "warn")}</> },
  ];
}

async function imagesView(q) {
  const base = "#/containers/images";
  const initial = { all: q.get("all") || "", q: q.get("q") || "" };
  const load = async ({ all, q: term }) => {
    const params = new URLSearchParams({ active: all ? "false" : "true" });
    if (term.trim()) params.set("q", term.trim().toLowerCase());
    return { rows: await api(`/v1/images?${params}`) };
  };
  return <CollectionGrid title="컨테이너·쿠버네티스" tabs={containerTabs("images")}
    frame={{ title: "이미지", icon: "containers" }} initial={initial} initialResult={await load(initial)}
    load={load} columns={imageColumns({ all: initial.all })} replace={(criteria) => replaceQuery(base, criteria)} navigate={(criteria) => setQuery(base, criteria)}
    search={{ label: "이미지 검색", placeholder: "이미지 검색 (예: nginx)" }}
    filters={(criteria, go) => <GridToggle label="종료된 컨테이너 포함" checked={!!criteria.all}
      onChange={(all) => go({ all: all ? "1" : "" })} />}
    emptyMessage="조건에 맞는 이미지가 없습니다."
    after={<p className="hint">태그가 호스트마다 다르면 ‘버전 혼재’로 표시합니다. 태그를 선택하면 해당 컨테이너 목록을 볼 수 있습니다.</p>} />;
}

async function imageDetail(repo, q) {
  const base = `#/containers/images/${enc(repo)}`;
  const scope = { cluster: q.get("cluster") || "", all: q.get("all") || "" };
  const { cluster, all } = scope;
  const params = new URLSearchParams({ active: all ? "false" : "true", ...(cluster && { cluster }) });
  let detail;
  try { detail = await api(`/v1/images/${repo.split("/").map(enc).join("/")}?${params}`); }
  catch (err) {
    if (err.status !== 404) throw err;
    detail = { repo, tags: [], containers: [] }; // 이 범위에는 없지만 범위를 넓히면 있을 수 있다
  }
  return <CollectionGrid before={<a className="back-link" href={hashOf("#/containers/images", { all })}>← 이미지</a>}
    title={detail.repo} titleClass="mono" documentTitle={detail.repo}
    frame={{ title: "이 이미지를 쓰는 컨테이너", icon: "containers", actions: detail.containers.length > 0 &&
      <a className="button-link" href={imageContainers(detail.repo, scope)}>목록에서 검색·CSV 내보내기 →</a> }}
    initial={scope} initialResult={{ rows: detail.containers }} columns={containerColumns()}
    groups={{ label: "컨테이너", previewTitle: "이미지", preview: (items) => imagePreview(items[0].image, new Set(items.map((item) => item.image)).size) }}
    navigate={(criteria) => setQuery(base, criteria)}
    filters={(criteria, go) => <>
      <GridToggle label="종료된 컨테이너 포함" checked={!!all} onChange={(checked) => go({ all: checked ? "1" : "" })} />
      {cluster && <FilterChip text={`클러스터: ${clusterLabel(cluster)}`} label="클러스터" onRemove={() => go({ cluster: "" })} />}
    </>}
    emptyMessage={`${cluster ? "이 클러스터에는 " : ""}이 이미지를 쓰는 컨테이너가 없습니다${all ? "" : "(종료된 컨테이너 제외)"}.${
      cluster ? " 클러스터 범위를 해제하면 전체를 볼 수 있습니다." : ""}`}
    summary={detail.tags.length > 0 && <><h2>태그 분포</h2><TagDistribution tags={detail.tags}
      open={(tag) => { location.hash = imageContainers(imageRef(detail.repo, tag), scope); }} /></>} />;
}

function TagDistribution({ tags, open }) {
  const max = Math.max(1, ...tags.map((tag) => tag.host_count));
  return <div className="panel">
    <div className="bars">{tags.map(({ tag, host_count: count }) => {
      const label = tag || "(태그 없음)";
      return <button className="bar" key={label} type="button" title={`${label} · ${number(count)}호스트`} onClick={() => open(tag)}>
        <span className="name" title={label}>{label}</span>
        <span className="track" aria-hidden="true"><span className="fill" style={{ width: `${count / max * 100}%` }} /></span>
        <span className="n">{number(count)}</span>
      </button>;
    })}</div>
  </div>;
}

function containerColumns() {
  return [
    hostColumn("containers"), ...assetCols,
    { title: "클러스터", sort: (r) => (r.cluster_id === null ? null : r.cluster_id || "미확인"), render: (r) => (r.cluster_id === null ? <span className="muted">-</span> : link((r.cluster_id || "미확인").slice(0, 8), `#/containers/clusters/${enc(r.cluster_id || "unknown")}`)) },
    { title: "파드", mono: true, sort: (r) => (r.pod ? `${r.namespace}/${r.pod}` : null), render: (r) => (r.pod ? `${r.namespace}/${r.pod}` : "-") },
    { title: "컨테이너", mono: true, sort: (r) => r.name, render: (r) => r.name }, { title: "이미지", mono: true, sort: (r) => r.image, render: (r) => r.image },
    { title: "상태", sort: (r) => containerStateLabel(r.state), render: (r) => containerStateBadge(r.state) },
  ];
}

const imagePreview = (image, count) => `${image || "—"}${count > 1 ? ` 외 ${number(count - 1)}종` : ""}`;
const runtimes = [["", "모든 런타임"], ["docker", "docker"], ["containerd", "containerd"], ["cri-o", "cri-o"]];
const states = [["", "모든 상태"], ...labelOptions(CONTAINER_STATE)];

async function containersList(q) {
  const base = "#/containers/list";
  const fields = ["cluster", "namespace", "runtime", "state", "active", "host", "image", "q"];
  const initial = { ...Object.fromEntries(fields.map((key) => [key, q.get(key) || ""])),
    runtime: optionFrom(q, "runtime", runtimes), state: optionFrom(q, "state", states), active: q.get("active") ? "1" : "" };
  const params = (criteria) => new URLSearchParams(fields.map((key) => [key, criteria[key].trim()]).filter(([, value]) => value));
  // 서버마다의 수만 먼저 받는다. 모든 서버의 컨테이너는 서버 5,000대에서 70MB 다.
  const load = async (criteria) => {
    const rows = await api(`/v1/container-hosts?${params(criteria)}`);
    return { rows, count: rows.reduce((sum, row) => sum + row.container_count, 0),
      itemsOf: (host) => api(`/v1/containers?${params({ ...criteria, host })}`) };
  };
  const [initialResult, hosts] = await Promise.all([load(initial), api("/v1/hosts")]);
  const scopes = [
    ["cluster", "클러스터", clusterLabel(initial.cluster)], ["namespace", "네임스페이스", initial.namespace],
    ["host", "호스트", hosts.find((host) => host.host_id === initial.host)?.hostname || initial.host.slice(0, 8)],
    ["image", "이미지", initial.image],
  ];
  return <CollectionGrid title="컨테이너·쿠버네티스" tabs={containerTabs("list")}
    frame={{ title: "호스트별 컨테이너", icon: "containers" }} initial={initial} initialResult={initialResult}
    columns={containerColumns()}
    groups={{ label: "컨테이너", previewTitle: "이미지", preview: ([row]) => imagePreview(row.image, row.image_count), count: ([row]) => row.container_count }}
    load={load} replace={(criteria) => replaceQuery(base, criteria)} navigate={(criteria) => setQuery(base, criteria)}
    download={(criteria) => download(`/v1/containers?${withFormat(params(criteria))}`, "containers.csv")}
    search={{ label: "컨테이너 검색", placeholder: "컨테이너·이미지·파드 검색" }}
    filters={(criteria, go) => <>
      <ServerFilter hosts={hosts} value={criteria.host} onChange={(host) => go({ host })} />
      <GridSelect label="런타임" ariaLabel="런타임 필터" value={criteria.runtime} onChange={(runtime) => go({ runtime })} options={runtimes} />
      <GridSelect label="상태" ariaLabel="상태 필터" value={criteria.state} onChange={(state) => go({ state })} options={states} />
      <GridToggle label="종료된 컨테이너 제외" checked={!!criteria.active} onChange={(active) => go({ active: active ? "1" : "" })} />
      {scopes.filter(([key]) => criteria[key]).map(([key, label, value]) => <FilterChip key={key}
        text={`${label}: ${value}`} label={label} onRemove={() => go({ [key]: "" })} />)}
    </>} />;
}
