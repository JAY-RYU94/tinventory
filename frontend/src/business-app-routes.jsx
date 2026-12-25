import { useCallback, useState } from "react";
import {
  editClassification, pendingRequest, registerPreapproval, RENEWAL_DAYS, requestHref, showClassificationHistory, SubmitAccessNote,
} from "./approval-actions";
import { HostRequestChoices } from "./business-dialogs";
import { assetCols, hostLink, ownerLines, softwareHref } from "./cells";
import { CollectionGrid, ExportButton } from "./collection-grid";
import { PersonalLoginNote } from "./form-controls";
import { number, PRODUCT_CATEGORIES, productLabel, requestLabel } from "./labels";
import { LazyCollectionGrid } from "./lazy-grid";
import { ServerFilter, ViewTabs } from "./list-controls";
import { enc, optionFrom, pageNumber, queryOf, replaceQuery, setQuery, withFormat } from "./navigation";
import { serverSortControl, sortFrom } from "./server-sort";
import { api, canSubmitSoftware, download, errMsg, isAdminSession, session } from "./session";
import { remaining, timeEl } from "./time";
import { collator, expandCell, GridSelect } from "./ui-table";
import { closeDialog, showDialog } from "./workspace";

const base = "#/business-apps";
const pageSize = 50;
const productTab = ["products", "제품 목록", base];
const unapprovedTab = ["unapproved", "승인 없이 사용", `${base}/unapproved`];
const expiringTab = ["expiring", "곧 끝나는 승인", `${base}/expiring`];
const allowlistTab = ["allowlist", "중앙 허용 목록", `${base}/allowlist`];

const views = { unapproved: viewUnapproved, expiring: viewExpiring, allowlist: viewPreapprovals };
export const viewBusinessSoftware = ([name], q, alive) => (Object.hasOwn(views, name) ? views[name] : viewProducts)(q, alive);

function BusinessAppList({ tab: [key, , path], frame, ...list }) {
  const requester = session.role === "request"; // 지정된 호스트로 거르는 두 목록만 연다
  const inAddress = (criteria) => ({ ...criteria, page: criteria.page > 1 ? criteria.page : "" });
  return <CollectionGrid title="업무용 앱" pageSize={pageSize} frame={{ icon: "business-apps", ...frame }}
    before={requester && <a className="back-link" href="#/sw-requests">← SW 사용 승인</a>}
    tabs={<ViewTabs label="업무용 앱 보기" active={key}
      links={requester ? [expiringTab, allowlistTab] : [productTab, unapprovedTab, expiringTab, allowlistTab]} />}
    replace={(criteria) => replaceQuery(path, inAddress(criteria))} navigate={(criteria) => setQuery(path, inAddress(criteria))} {...list} />;
}

const loader = (path) => async (criteria) => {
  const { items, total } = await api(`${path}?${queryOf({ ...criteria, page_size: pageSize })}`);
  return { rows: items, total };
};
const exporter = (path, filename) => (criteria) => download(`${path}?${withFormat(queryOf({ ...criteria, page: "" }))}`, filename);

const alias = (row) => row.product_name && row.product_name !== row.name && <span className="muted"> · {row.name}</span>;
const productName = (row) => <>{row.product_name || row.name}{alias(row)}</>;
const origin = (row) => [row.source, row.arch].filter(Boolean).join(" · ");
const versionText = (row) => row.version || "버전 미기록";

const allCategories = [["", "모든 분류"], ...Object.entries(PRODUCT_CATEGORIES)];

async function viewProducts(q, alive) {
  const columns = [
    { title: "제품", cls: "long-name", icon: "software", serverSort: "name", render: (p) => <>
      <a className="record-link" href={softwareHref(p)}>{p.product_name || p.name}</a>{alias(p)}
    </> },
    { title: "출처 / 아키텍처", render: (p) => `${p.source} · ${p.arch || "-"}` },
    { title: "분류", serverSort: "category", render: (p) => <span className={`badge ${p.category === "business_app" ? "ok" :
      p.category === "needs_review" ? "warn" : "neutral"}`}>{productLabel(p.category)}</span> },
    { title: "설치 / 호스트 / 버전", desc: true, serverSort: "installs",
      render: (p) => `${number(p.install_count)}설치 · ${number(p.host_count)}대 · ${number(p.version_count)}개 버전` },
    { title: "게시자 / 근거", render: (p) => <span title={p.classification_evidence || "분류 이력이 없습니다."}>
      {p.publisher || "게시자 미기록"} · {p.classification_evidence || "분류 근거 없음"}
    </span> },
  ];
  const actionColumn = (refresh, notify) => ({ title: "작업", render: (p) => <span className="row-actions">
    {isAdminSession() && <>
      <button type="button" onClick={(event) => editClassification(p, event.currentTarget, refresh, notify)}>분류 편집</button>
      <button type="button" onClick={(event) => showClassificationHistory(p, event.currentTarget, notify)}>분류 이력</button>
    </>}
    {canSubmitSoftware() && ["business_app", "needs_review"].includes(p.category) && <button className="primary" type="button"
      onClick={(event) => requestProduct(p, event.currentTarget)}>사용 승인 요청</button>}
    {p.category === "needs_review" && <span className="muted">승인 전 분류 확인 필요</span>}
    {["os_package", "development_dependency"].includes(p.category) && <span className="muted">승인 요청 대상 아님</span>}
  </span> });
  const load = loader("/v1/software-products");
  const initial = { q: q.get("q") || "", category: optionFrom(q, "category", allCategories), ...sortFrom(q, columns), page: pageNumber(q) };
  async function requestProduct(product, opener) {
    if (!canSubmitSoftware()) return;
    try {
      const [detail, hostRows] = await Promise.all([
        api(`/v1/software/${enc(product.name)}?${new URLSearchParams({ source: product.source })}`), api("/v1/hosts"),
      ]);
      const installs = detail.hosts.filter((item) => item.arch === product.arch && String(item.version || "").trim());
      const hostsById = new Map(hostRows.map((host) => [host.host_id, host]));
      const grouped = new Map();
      installs.forEach((item) => {
        if (!grouped.has(item.host_id)) grouped.set(item.host_id, new Set());
        grouped.get(item.host_id).add(item.version);
      });
      const choices = [...grouped].map(([hostId, versions]) => {
        const host = hostsById.get(hostId) || { host_id: hostId, hostname: hostId, asset_no: "" };
        return { host, href: requestHref(hostId, product.name), versions: [...versions].sort(collator.compare) };
      });
      if (!alive() || !opener.isConnected) return;
      if (!choices.length) {
        alert("버전이 확인된 설치가 없어 신청할 수 없습니다. 승인은 버전마다 합니다.");
        return;
      }
      showDialog(<HostRequestChoices product={product} choices={choices} opener={opener} onClose={closeDialog} />);
    } catch (err) { if (alive()) alert(`요청 대상 호스트를 불러오지 못했습니다: ${errMsg(err)}`); }
  }
  return <BusinessAppList tab={productTab} frame={{ title: "제품 목록", countUnit: "건",
    actions: canSubmitSoftware() && <a className="button-link primary" href="#/sw-requests/new">호스트에서 신청</a> }}
    before={<SubmitAccessNote />}
    initial={initial} initialResult={await load(initial)} load={load} sortControl={serverSortControl(columns)}
    columns={(refresh, notify) => [...columns, actionColumn(refresh, notify)]}
    search={{ label: "업무용 앱 검색", placeholder: "패키지 이름 검색" }}
    filters={(criteria, go) => <GridSelect label="분류" ariaLabel="업무용 앱 분류" value={criteria.category}
      options={allCategories} onChange={(category) => go({ category, page: 1 })} />}
    emptyMessage="조건에 맞는 제품이 없습니다."
    after={<>
      <p className="hint">OS 패키지와 개발 의존성은 인벤토리 조회와 CVE 분석에 포함됩니다.</p>
      <PersonalLoginNote work="제품 분류는" />
    </>} />;
}

const unapprovedPath = "/v1/software-approvals/unapproved";
const requestableCategories = allCategories.filter(([category]) => ["", "business_app", "needs_review"].includes(category));

async function viewUnapproved(q) {
  const columns = [
    { title: "소프트웨어", icon: "software", serverSort: "name", render: expandCell(productName) },
    { title: "버전", mono: true, cls: "version-value", render: versionText },
    { title: "출처", render: origin },
    { title: "게시자", render: (row) => row.publisher || <span className="muted">미기록</span> },
    { title: "분류", render: (row) => productLabel(row.category) },
    { title: "호스트 수", align: "right", desc: true, serverSort: "hosts", render: (row) => number(row.host_count) },
  ];
  const actionColumn = (refresh, notify) => ({ title: "작업", render: (row) => <span className="row-actions">
    {row.version && <button type="button" aria-label={`${row.name} ${row.version} 사전 허용`}
      onClick={(event) => registerPreapproval(event.currentTarget, (registered) => {
        notify(`${registered.name} ${registered.version}을(를) 모든 호스트에 허용했습니다.`);
        refresh();
      }, row)}>사전 허용</button>}
    {row.category === "needs_review" && <button type="button" aria-label={`${row.name} 분류 편집`}
      onClick={(event) => editClassification(row, event.currentTarget, refresh, notify)}>분류 편집</button>}
  </span> });
  const load = loader(unapprovedPath);
  const initial = {
    q: q.get("q") || "", category: optionFrom(q, "category", requestableCategories), host: q.get("host") || "", ...sortFrom(q, columns), page: pageNumber(q),
  };
  const [hosts, initialResult] = await Promise.all([api("/v1/hosts"), load(initial)]);
  return <BusinessAppList documentTitle="승인 없이 쓰는 소프트웨어" tab={unapprovedTab}
    summary={<>
      <p className="hint">승인이나 중앙 허용 없이 설치된 업무용 앱과 아직 분류하지 않은 앱입니다. 행을 펼치면 설치된 호스트가 {
        canSubmitSoftware() ? "나오고, 거기서 승인을 신청할 수 있습니다." : "나옵니다."}</p>
      <PersonalLoginNote work="사전 허용과 분류는" />
    </>}
    frame={{ title: "승인 없이 쓰는 소프트웨어", actions: ({ criteria: { q: term, category, host } }) => <ExportButton label="호스트별 CSV"
      run={() => exporter(`${unapprovedPath}/hosts`, "unapproved-software-hosts.csv")({ q: term, category, host })} /> }}
    initial={initial} initialResult={initialResult} load={load} sortControl={serverSortControl(columns)}
    columns={(refresh, notify) => isAdminSession() ? [...columns, actionColumn(refresh, notify)] : columns}
    download={exporter(unapprovedPath, "unapproved-software.csv")}
    search={{ label: "승인 없이 쓰는 소프트웨어 검색", placeholder: "이름·제품명·게시자 검색" }}
    filters={(criteria, go) => <>
      <GridSelect label="분류" ariaLabel="분류 필터" value={criteria.category} options={requestableCategories}
        onChange={(category) => go({ category, page: 1 })} />
      <ServerFilter hosts={hosts} value={criteria.host} onChange={(host) => go({ host, page: 1 })} />
    </>}
    options={{ ariaLabel: "승인 없이 쓰는 소프트웨어 집계", rowKey: (row) => JSON.stringify([row.source, row.name, row.arch, row.version]),
      renderExpanded: (row) => <UnapprovedHosts software={row} host={initial.host} /> }}
    emptyMessage={({ q: term, category, host }) => term || category || host ? "조건에 맞는 소프트웨어가 없습니다." : "승인 없이 쓰는 소프트웨어가 없습니다."} />;
}

function UnapprovedHosts({ software, host }) {
  const { source, name, arch, version } = software;
  const load = useCallback(async (criteria) => {
    const params = queryOf({ ...criteria, page_size: pageSize });
    for (const [key, value] of Object.entries({ source, name, arch, version })) params.set(key, value); // 빈 아키텍처와 버전도 조건이다
    const { items, total } = await api(`${unapprovedPath}/hosts?${params}`);
    return { rows: items, total };
  }, [source, name, arch, version]);
  const [initial] = useState({ q: "", host, sort: "", direction: "", page: 1 });
  const columns = [
    { title: "호스트", icon: "hosts", serverSort: "hostname", render: (row) => hostLink(row, "record-link") },
    { ...assetCols[0], sort: undefined },
    { title: "담당자(정/부)", icon: "accounts", render: ownerLines },
    ...(canSubmitSoftware() ? [{ title: "작업", render: (row) => version
      ? <a href={requestHref(row.host_id, name)} aria-label={`${row.hostname}에서 ${name} ${version} 승인 신청`}>승인 신청</a>
      : <span className="muted nobreak">버전을 알아야 신청할 수 있습니다</span> }] : []),
  ];
  const title = `${name} ${versionText(software)} 설치 호스트`;
  return <LazyCollectionGrid what="호스트 목록을" frame={{ title, icon: "hosts", countUnit: "대" }} initial={initial} load={load} pageSize={pageSize}
    columns={columns} sortControl={serverSortControl(columns)} sortLabel="설치 호스트 정렬 기준"
    options={{ ariaLabel: title, rowKey: (row) => row.host_id }} emptyMessage="승인 없이 쓰는 호스트가 없습니다." />;
}

const expiringPath = "/v1/software-approvals/expiring";
const periods = [RENEWAL_DAYS, 14, 7].map((days) => [String(days), `${days}일 안`]); // 모두 지금 갱신을 신청할 수 있는 기간이다

async function viewExpiring(q) {
  const columns = [
    { title: "호스트", icon: "hosts", serverSort: "hostname", render: (row) => hostLink(row, "record-link") },
    { title: "소프트웨어", cls: "long-name", icon: "software", serverSort: "name", render: (row) => <>{productName(row)}<span className="batch-item-sub">{origin(row)}</span></> },
    { title: "버전", mono: true, cls: "version-value", render: versionText },
    { title: "승인 만료", icon: "events", serverSort: "until",
      render: (row) => <>{timeEl(row.approval_until)}<span className="batch-item-sub">{remaining(row.approval_until)}</span></> },
    { title: "담당자(정/부)", icon: "accounts", render: ownerLines },
    ...(canSubmitSoftware() ? [{ title: "갱신", render: renewalActions }] : []),
  ];
  const load = loader(expiringPath);
  const initial = { q: q.get("q") || "", days: optionFrom(q, "days", periods), ...sortFrom(q, columns), page: pageNumber(q) };
  return <BusinessAppList documentTitle="곧 끝나는 승인" tab={expiringTab}
    summary={<p className="hint">아직 갱신을 승인하지 않은 승인입니다. 끝나기 전에 갱신을 승인하면 끊기지 않고 이어집니다.</p>}
    frame={{ title: "곧 끝나는 승인", countUnit: "건" }}
    initial={initial} initialResult={await load(initial)} load={load} columns={columns} sortControl={serverSortControl(columns)}
    download={exporter(expiringPath, "expiring-approvals.csv")}
    search={{ label: "곧 끝나는 승인 검색", placeholder: "호스트·소프트웨어 검색" }}
    filters={(criteria, _go, apply) => <GridSelect label="기간" ariaLabel="기간 필터" value={criteria.days} options={periods}
      onChange={(value) => apply({ days: value, page: 1 })} />}
    options={{ ariaLabel: "곧 끝나는 승인 목록", rowKey: (row) => JSON.stringify([row.host_id, row.source, row.name, row.arch, row.version]) }}
    emptyMessage={(criteria) => criteria.q ? "조건에 맞는 승인이 없습니다." : "이 기간에 끝나는 승인이 없습니다."} />;
}

// 신청 상태는 관리자와 그 신청을 낸 사람에게만 온다. approved 는 지금 끝나 가는 승인의 신청이다.
const renewalActions = (row) => <span className="row-actions">
  {row.request_id && row.request_status !== "approved" &&
    <a href={`#/sw-requests/batches/${enc(row.batch_id)}`}>{requestLabel(row.request_status)} · {row.request_no}</a>}
  {!pendingRequest(row) && <a href={requestHref(row.host_id, row.name)} aria-label={`${row.hostname} ${row.name} ${row.version} 갱신 신청`}>갱신 신청</a>}
</span>;

async function viewPreapprovals(q, alive) {
  const [, , path] = allowlistTab;
  const columns = [
    { title: "패키지명", cls: "long-name", icon: "software", serverSort: "name", render: (row) => <strong>{row.name}</strong> },
    { title: "버전", mono: true, cls: "version-value", render: (row) => row.version },
    { title: "출처", serverSort: "source", render: (row) => row.source },
    { title: "아키텍처", serverSort: "arch", render: (row) => row.arch || "미기록" },
    { title: "등록자", icon: "accounts", serverSort: "registered_by", render: (row) => row.registered_by_name },
    { title: "등록일", icon: "events", desc: true, serverSort: "registered_at", render: (row) => timeEl(row.registered_at) },
  ];
  const actionColumn = (refresh, notify) => ({ title: "작업", render: (row) => <span className="row-actions">
    <button type="button" onClick={async (event) => {
      if (!confirm(`${row.name} ${row.version}의 중앙 허용을 해제할까요? 별도 호스트 승인이 있는 설치 항목은 계속 허용됩니다.`)) return;
      const button = event.currentTarget;
      button.disabled = true;
      notify("");
      try {
        await api(`/v1/software-preapprovals/${row.id}`, { method: "DELETE" });
        notify("중앙 허용을 해제했습니다.");
        refresh();
      } catch (err) {
        notify(errMsg(err), "alert");
        button.disabled = false;
      }
    }}>허용 해제</button>
  </span> });
  const initial = { q: q.get("q") || "", ...sortFrom(q, columns), page: pageNumber(q) };
  const loadPage = loader("/v1/software-preapprovals");
  const load = async (criteria) => {
    const found = await loadPage(criteria);
    const lastPage = Math.max(1, Math.ceil(found.total / pageSize));
    if (!found.rows.length && criteria.page > lastPage) return load({ ...criteria, page: lastPage });
    return { ...found, page: criteria.page };
  };
  const initialResult = await load(initial);
  if (alive() && initialResult.page !== initial.page) replaceQuery(path, { ...initial, page: initialResult.page });
  const actions = ({ resetSearch, notify }) => isAdminSession() && <button type="button" className="primary" onClick={(event) =>
    registerPreapproval(event.currentTarget, () => {
      notify("중앙 허용 목록에 등록했습니다.");
      resetSearch();
    })}>사전 허용 등록</button>;
  return <BusinessAppList documentTitle="중앙 허용 목록" tab={allowlistTab} frame={{ title: "중앙 허용 목록", actions, countUnit: "건" }}
    initial={initial} initialResult={initialResult} load={load} sortControl={serverSortControl(columns)}
    columns={(refresh, notify) => isAdminSession() ? [...columns, actionColumn(refresh, notify)] : columns}
    search={{ label: "중앙 허용 목록 검색", placeholder: "패키지명·버전·출처 검색" }}
    emptyMessage={(criteria) => criteria.q ? "조건에 맞는 중앙 사전 허용 항목이 없습니다." : "중앙에서 허용한 소프트웨어가 없습니다."}
    after={<>
      <p className="hint">등록한 버전이 설치되면 해당 호스트의 허용 목록에 자동으로 표시됩니다.</p>
      <PersonalLoginNote work="등록·해제는" />
    </>} />;
}
