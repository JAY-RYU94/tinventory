import { createElement } from "react";
import { ApiError } from "./api-client";
import { registerPreapproval, requestHostPredicate } from "./approval-actions";
import { BatchDetail, RequestDetail, batchSecuritySummary, batchStatusSummary } from "./approval-detail";
import { ApprovalQueue, RequestHostPicker } from "./approval-queue";
import { ClassificationDialog, ClassificationHistory, HostRequestChoices } from "./business-dialogs";
import { CollectionGrid } from "./collection-grid";
import { IMPACT_STATUS, PRODUCT_CATEGORIES, productLabel, REQUEST_STATUS, workflowImpactLabel, workflowRequestLabel } from "./labels";
import { currentReturn, enc, hashOf, hashOfExact, replaceQuery, returnHash, setQuery } from "./navigation";
import { api, canSubmitSoftware, errMsg, isAdminSession, session } from "./session";
import { compactKstTime, fmtTime, timeEl } from "./time";
import { collator, GridSelect } from "./ui-table";
import { closeDialog, showDialog } from "./workspace";

const softwareRequestAccessHint = "SW 사용 승인을 신청하려면 요청자 또는 관리자 계정으로 접속하세요.";

async function viewPreapprovals(q) {
  const base = "#/business-apps/allowlist";
  const initial = { q: q.get("q") || "", page: Math.max(1, Number(q.get("page")) || 1) };
  const pageSize = 50;
  const load = async (criteria) => {
    const result = await api(`/v1/software-preapprovals?${new URLSearchParams(criteria)}`);
    const lastPage = Math.max(1, Math.ceil(result.total / pageSize));
    if (!result.items.length && criteria.page > lastPage) return load({ ...criteria, page: lastPage });
    return { rows: result.items, total: result.total, page: criteria.page };
  };
  const initialResult = await load(initial);
  if (initialResult.page !== initial.page) replaceQuery(base, { ...initial, page: initialResult.page });
  const columns = (refresh, _criteria, notify) => [
    { title: "패키지명", icon: "software", sort: (row) => row.name, render: (row) => <strong>{row.name}</strong> },
    { title: "버전", mono: true, sort: (row) => row.version, render: (row) => row.version },
    { title: "출처", sort: (row) => row.source, render: (row) => row.source },
    { title: "아키텍처", sort: (row) => row.arch, render: (row) => row.arch || "미기록" },
    { title: "등록자", icon: "accounts", sort: (row) => row.registered_by_name, render: (row) => row.registered_by_name },
    { title: "등록일", icon: "events", sort: (row) => row.registered_at, render: (row) => timeEl(row.registered_at) },
    ...(isAdminSession() ? [{ title: "작업", render: (row) => <span className="row-actions">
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
    </span> }] : []),
  ];
  const actions = ({ resetSearch, notify }) => isAdminSession() && <button type="button" className="primary" onClick={(event) =>
    registerPreapproval(event.currentTarget, () => {
      notify("중앙 허용 목록에 등록했습니다.");
      resetSearch();
    })}>사전 허용 등록</button>;
  return <CollectionGrid frame={{ title: "중앙 허용 목록", icon: "business-apps", actions, countUnit: "건" }}
    documentTitle="중앙 허용 목록" before={session.role === "request"
      ? <a className="back-link" href="#/sw-requests">← SW 사용 승인</a> : <a className="back-link" href="#/business-apps">← 업무용 앱</a>}
    initial={initial} initialResult={initialResult} pageSize={pageSize} columns={columns}
    load={load} replace={(criteria) => replaceQuery(base, criteria)} navigate={(criteria) => setQuery(base, criteria)}
    search={{ label: "중앙 허용 목록 검색", placeholder: "패키지명·버전·출처 검색", maxLength: 200 }}
    emptyMessage="조건에 맞는 중앙 사전 허용 항목이 없습니다."
    after={<>
      <p className="hint">등록한 버전이 설치되면 해당 호스트의 허용 목록에 자동으로 표시됩니다.</p>
      {session.role === "admin" && !isAdminSession() && <p className="hint">등록·해제는 관리자 개인 계정으로 로그인한 뒤 할 수 있습니다.</p>}
    </>} />;
}

export async function viewBusinessSoftware(rest, q, alive) {
  if (rest[0] === "allowlist") return viewPreapprovals(q);
  const initial = { q: q.get("q") || "", category: q.get("category") || "", page: Math.max(1, Number(q.get("page") || 1)) };
  const base = "#/business-apps";
  const pageSize = 50;
  const load = async ({ page, q: term, category }) => {
    const params = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
    if (term.trim()) params.set("q", term.trim());
    if (category) params.set("category", category);
    const result = await api(`/v1/software-products?${params}`);
    return { rows: result.items, total: result.total };
  };
  const columns = (refresh, _criteria, notice) => [
    { title: "제품", icon: "software", sort: (p) => p.product_name || p.name, render: (p) => <>
      <a className="record-link" href={`#/software/${enc(p.name)}`}>{p.product_name || p.name}</a>
      {p.product_name && p.product_name !== p.name && <span className="muted"> · {p.name}</span>}
    </> },
    { title: "출처 / 아키텍처", render: (p) => `${p.source} · ${p.arch || "-"}` },
    { title: "분류", sort: (p) => productLabel(p.category), render: (p) => <span className={`badge ${p.category === "business_app" ? "ok" :
      p.category === "needs_review" ? "warn" : "neutral"}`}>{productLabel(p.category)}</span> },
    { title: "설치 / 호스트 / 버전", desc: true, sort: (p) => p.install_count,
      render: (p) => `${p.install_count}설치 · ${p.host_count}대 · ${p.version_count}개 버전` },
    { title: "게시자 / 근거", render: (p) => <span title={p.classification_evidence || "분류 이력이 없습니다."}>
      {p.publisher || "게시자 미기록"} · {p.classification_evidence || "분류 근거 없음"}
    </span> },
    { title: "작업", render: (p) => <span className="row-actions">
      {isAdminSession() && <>
        <button type="button" onClick={(event) => editClassification(p, event.currentTarget, refresh, notice)}>분류 편집</button>
        <button type="button" onClick={(event) => classificationHistory(p, event.currentTarget, notice)}>분류 이력</button>
      </>}
      {canSubmitSoftware() && ["business_app", "needs_review"].includes(p.category) && <button className="primary" type="button"
        onClick={(event) => requestProduct(p, event.currentTarget)}>사용 승인 요청</button>}
      {p.category === "needs_review" && <span className="muted">승인 전 분류 확인 필요</span>}
      {["os_package", "development_dependency"].includes(p.category) && <span className="muted">승인 요청 대상 아님</span>}
    </span> },
  ];
  const productHistory = (product) => api(`/v1/software-classification-history?${new URLSearchParams({
    source: product.source, name: product.name, arch: product.arch,
  })}`);
  async function editClassification(product, opener, refresh, notice) {
    try {
      const [latest] = await productHistory(product);
      if (!alive() || !opener.isConnected) return;
      showDialog(<ClassificationDialog product={product} categories={PRODUCT_CATEGORIES} opener={opener}
        lastChange={latest ? `${latest.changed_by_name} · ${fmtTime(latest.changed_at)}` : ""}
        onClose={closeDialog} errorMessage={errMsg} submit={async (payload) => {
          await api("/v1/software-products/classification", { method: "PUT", body: JSON.stringify(payload) });
          if (alive()) {
            refresh();
            notice(`${product.name} 분류를 저장했습니다.`);
          }
        }} />);
    } catch (failure) { if (alive()) notice(errMsg(failure), "alert"); }
  }
  async function classificationHistory(product, opener, notice) {
    try {
      const rows = await productHistory(product);
      if (!alive() || !opener.isConnected) return;
      showDialog(<ClassificationHistory product={product} rows={rows} productLabel={productLabel} time={timeEl}
        opener={opener} onClose={closeDialog} />);
    } catch (failure) { if (alive()) notice(errMsg(failure), "alert"); }
  }
  async function requestProduct(product, opener) {
    if (!canSubmitSoftware()) return;
    try {
      const [detail, hostRows, scope] = await Promise.all([
        api(`/v1/software/${enc(product.name)}`), api("/v1/hosts"), api("/v1/software-request-scopes/me"),
      ]);
      const permitted = requestHostPredicate(scope);
      const installs = detail.hosts.filter((item) => item.source === product.source && item.arch === product.arch
        && permitted(item.host_id) && String(item.version || "").trim());
      const hostsById = new Map(hostRows.map((host) => [host.host_id, host]));
      const grouped = new Map();
      installs.forEach((item) => {
        if (!grouped.has(item.host_id)) grouped.set(item.host_id, new Set());
        grouped.get(item.host_id).add(item.version);
      });
      const choices = [...grouped].map(([hostId, versions]) => {
        const host = hostsById.get(hostId) || { host_id: hostId, hostname: hostId, asset_no: "" };
        const href = hashOf(`#/hosts/${enc(hostId)}`, { section: "software", software_q: product.name });
        return { host, href, versions: [...versions].sort(collator.compare) };
      });
      if (!alive() || !opener.isConnected) return;
      if (!choices.length) {
        alert("요청 범위에 이 제품이 설치된 호스트가 없습니다. 관리자가 호스트 범위를 지정했는지 확인하세요.");
        return;
      }
      showDialog(<HostRequestChoices product={product} choices={choices} opener={opener} onClose={closeDialog} />);
    } catch (err) { if (alive()) alert(`요청 대상 호스트를 불러오지 못했습니다: ${errMsg(err)}`); }
  }
  const canSubmit = canSubmitSoftware();
  return <CollectionGrid frame={{ title: "업무용 앱", icon: "business-apps", countUnit: "건",
    actions: <>
      <a className="button-link" href="#/business-apps/allowlist">중앙 허용 목록</a>
      {canSubmit && <a className="button-link primary" href="#/sw-requests/new">호스트에서 신청</a>}
    </> }}
    before={!canSubmit && <p className="notice">{softwareRequestAccessHint}</p>}
    initial={initial} initialResult={await load(initial)} columns={columns} pageSize={pageSize}
    load={load} replace={(criteria) => replaceQuery(base, criteria)} navigate={(criteria) => setQuery(base, criteria)}
    search={{ label: "업무용 앱 검색", placeholder: "패키지 이름 검색" }}
    filters={(criteria, go) => <GridSelect label="분류" ariaLabel="업무용 앱 분류" value={criteria.category}
      options={[["", "모든 분류"], ...Object.entries(PRODUCT_CATEGORIES)]} onChange={(category) => go({ category, page: 1 })} />}
    emptyMessage="검색 결과가 없습니다."
    after={<p className="hint">OS 패키지와 개발 의존성은 인벤토리 조회와 CVE 분석에 포함됩니다.</p>} />;
}

export async function viewSoftwareRequests(rest, q, alive) {
  if (rest[0] === "new") {
    if (canSubmitSoftware()) return viewRequestHosts();
    return <div className="list-workspace">
      <a className="back-link" href="#/business-apps">← 업무용 앱</a>
      <div className="page-heading"><h1>호스트에서 신청</h1></div>
      <p className="notice">{softwareRequestAccessHint}</p>
    </div>;
  }
  const { role, authKind } = session;
  if (role !== "admin" && role !== "request") return <div><h1>SW 사용 승인</h1><div className="panel">이 계정에는 승인 요청 권한이 없습니다.</div></div>;
  if (role === "request" && authKind !== "session") return <div><h1>SW 사용 승인</h1><div className="panel">승인 요청을 제출하거나 상태를 확인하려면 개인 계정으로 로그인하세요.</div></div>;
  if (rest[0] === "batches") return rest[1] ? softwareRequestBatchDetail(rest[1], q, alive) : viewSoftwareRequestBatches(q, alive);
  if (rest[0]) return softwareRequestDetail(Number(rest[0]), q, alive);
  return viewSoftwareRequestBatches(q, alive);
}

async function viewRequestHosts() {
  const [hosts, scope] = await Promise.all([api("/v1/hosts"), api("/v1/software-request-scopes/me")]);
  const permitted = requestHostPredicate(scope);
  const scopedHosts = hosts.filter((host) => permitted(host.host_id));
  const emptyHostMessage = scope.all_hosts ? "등록된 호스트가 없습니다." : "신청 권한이 지정된 호스트가 없습니다. 관리자에게 호스트 범위를 요청하세요.";
  return createElement(RequestHostPicker, { hosts: scopedHosts, emptyMessage: emptyHostMessage,
    href: (host) => hashOf(`#/hosts/${enc(host.host_id)}`, { section: "software", software_filter: "requestable" }),
  });
}

function viewSoftwareRequestBatches(q) {
  const { role } = session;
  const allowedScopes = role === "admin"
    ? ["pending", "all", ...(isAdminSession() ? ["assigned"] : []), "overdue"]
    : ["all", "pending"];
  const defaultScope = role === "admin" ? "pending" : "all";
  const chosenScope = q.get("scope") || defaultScope;
  const status = q.get("status") || "";
  const scope = allowedScopes.includes(chosenScope) ? chosenScope : defaultScope;
  const initialFilters = {
    q: q.get("q") || "", host: q.get("host") || "", status, security: q.get("security_impact") || "",
    scope: scope === "pending" && status ? "all" : scope, sort: q.get("sort") || "",
    direction: q.get("direction") || "asc", page: Math.max(1, Number(q.get("page") || 1)),
  };
  return createElement(ApprovalQueue, {
    initialFilters, allowedScopes, canSubmit: canSubmitSoftware(), accessHint: !canSubmitSoftware() && softwareRequestAccessHint,
    api, errorMessage: errMsg, hashOf, replaceQuery,
    requestStatuses: REQUEST_STATUS, impacts: IMPACT_STATUS,
    href: (row) => `#/sw-requests/batches/${enc(row.id)}?return=${enc(currentReturn())}`,
    statusSummary: (batch) => batchStatusSummary(batch, workflowRequestLabel), securitySummary: batchSecuritySummary, compactTime: compactKstTime,
  });
}

const activeAdmins = async () => (await api("/v1/users")).filter((user) => user.active && user.role === "admin");

async function softwareRequestBatchDetail(batchId, q, alive) {
  if (!/^[1-9][0-9]*$/.test(String(batchId))) throw new ApiError(404, "승인 요청을 찾을 수 없습니다.");
  const path = `/v1/software-request-batches/${enc(batchId)}`;
  const batchHash = location.hash || `#/sw-requests/batches/${enc(batchId)}`;
  const back = returnHash(q) || "#/sw-requests";
  const admin = isAdminSession();
  const [batch, admins] = await Promise.all([api(path), admin ? activeAdmins().catch(() => []) : []]);
  return <BatchDetail initial={batch} admins={admins} back={back} callerUserId={session.userId}
    requestLabel={workflowRequestLabel} impactLabel={workflowImpactLabel} compactTime={compactKstTime}
    childHref={(item) => `#/sw-requests/${enc(item.id)}?return=${enc(batchHash)}`}
    cveHref={(item, cve, current) => hashOfExact(`#/cves/${enc(cve.cve_id)}`, {
      return: batchHash, host: current.host_id,
      product_source: item.source ?? "", product_name: item.name ?? "", product_arch: item.arch ?? "", product_version: item.version ?? "",
      impact: cve.impact_status || "",
    }, ["product_arch", "product_version"])}
    submit={async (action, items, payload) => {
      try {
        const updated = await api(`${path}/actions`, { method: "POST", body: JSON.stringify({
          action, items: items.map((item) => ({ request_id: item.id, expected_revision: item.revision })), ...payload,
        }) });
        return alive() ? updated : batch;
      } catch (failure) {
        throw new Error(failure.status === 409 ? `${failure.message} 최신 상태를 다시 불러와 확인하세요.`
          : failure.status === 403 ? failure.message : errMsg(failure));
      }
    }} />;
}

async function softwareRequestDetail(requestId, q, alive) {
  if (!Number.isSafeInteger(requestId) || requestId < 1) throw new ApiError(404, "요청을 찾을 수 없습니다.");
  const path = `/v1/software-requests/${requestId}`;
  const back = returnHash(q) || "#/sw-requests";
  const admin = isAdminSession();
  const [item, admins] = await Promise.all([api(path), admin ? activeAdmins() : []]);
  return <RequestDetail initial={item} back={back} admins={admins} callerUserId={session.userId}
    requestLabel={workflowRequestLabel} time={timeEl}
    submit={async (action, current, payload) => {
      try {
        if (current.batch_id) {
          await api(`/v1/software-request-batches/${enc(current.batch_id)}/actions`, {
            method: "POST", body: JSON.stringify({ action, items: [{ request_id: current.id, expected_revision: current.revision }], ...payload }),
          });
          if (alive()) location.hash = back;
          return null;
        }
        return await api(`${path}/actions`, { method: "POST", body: JSON.stringify({ action, expected_revision: current.revision, ...payload }) });
      } catch (failure) {
        throw new Error(failure.status === 409 ? `${failure.message} 최신 요청을 다시 불러와 확인하세요.` : errMsg(failure));
      }
    }} />;
}
