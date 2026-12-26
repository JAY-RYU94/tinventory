import { PolicySummary, VersionPolicyDialog } from "./version-policy";
import { createElement } from "react";
import { ApiError } from "./api-client";
import { BatchDetail, RequestDetail, batchSecuritySummary, batchStatusSummary } from "./approval-detail";
import { ApprovalQueue, RequestHostPicker, RequestStartLinks } from "./approval-queue";
import { SoftwareRequestPicker } from "./software-request-picker";
import { ApprovalRequestDialog } from "./approval-request-dialog";
import { ClassificationDialog, ClassificationHistory, HostRequestChoices, PreapprovalDialog } from "./business-dialogs";
import { CollectionGrid } from "./collection-grid";
import { requestableSoftware } from "./host-software";
import { currentReturn, hashOf, hashOfExact, replaceQuery, returnHash, setQuery } from "./navigation";
import { GridSelect } from "./ui-table";

const enc = encodeURIComponent;
const collator = new Intl.Collator("ko", { numeric: true, sensitivity: "base" });

const PRODUCT_CATEGORIES = {
  business_app: "업무용 앱", os_package: "OS 패키지",
  development_dependency: "개발 라이브러리·의존성", needs_review: "분류 확인 필요",
};
const REQUEST_STATUS = {
  submitted: ["접수", "neutral"], reviewing: ["검토 중", "warn"],
  needs_changes: ["보완 요청", "warn"], approved: ["승인", "ok"],
  rejected: ["반려", "err"], withdrawn: ["철회", ""],
};
export const IMPACT_STATUS = {
  confirmed: ["영향 확인", "err"], needs_review: ["확인 필요", "warn"],
  no_observed_match: ["확정 일치 없음", "neutral"], not_assessed: ["미평가", ""],
  not_affected: ["영향 없음 판정", "ok"],
};
const productLabel = (v) => PRODUCT_CATEGORIES[v] || v || "분류 확인 필요";
export const workflowRequestLabel = (value) => REQUEST_STATUS[value]?.[0] || (value ? String(value) : "요청 없음");
export const workflowImpactLabel = (value) => value === "affected" ? "영향 확인·확인 필요"
  : IMPACT_STATUS[value]?.[0] || (value ? String(value) : "판정 정보 없음");
export const compactKstTime = (iso) => {
  if (!iso) return <span className="muted">미지정</span>;
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return <time dateTime={iso} title={String(iso)}>{String(iso)}</time>;
  const parts = new Map(new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Seoul", year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", hourCycle: "h23",
  }).formatToParts(date).map((part) => [part.type, part.value]));
  const full = `${parts.get("year")}-${parts.get("month")}-${parts.get("day")} ${parts.get("hour")}:${parts.get("minute")} KST`;
  return <time dateTime={iso} title={full}>{parts.get("month")}-{parts.get("day")} {parts.get("hour")}:{parts.get("minute")}</time>;
};

const softwareRequestAccessHint = "SW 사용 승인을 신청하려면 요청자 또는 관리자 계정으로 접속하세요.";
export const requestHostPredicate = (scope) => {
  const ids = new Set(scope.host_ids);
  return (id) => scope.all_hosts === true || ids.has(id);
};

export function createApprovalRoutes({
  api, getIdentity, isAdminSession, canSubmitSoftware, fmtTime, timeEl, showDialog, closeDialog, errMsg,
}) {
  function openHostRequest(hostId, hostname, assetNo, items, opener, onClear) {
    const queueLink = hashOf("#/sw-requests", { host: hostId, scope: "all" });
    showDialog(<ApprovalRequestDialog items={items} opener={opener} hostName={hostname || hostId} assetNo={assetNo}
      onClose={closeDialog} queueLink={queueLink}
      receiptLink={(item) => hashOf(`#/sw-requests/batches/${item.id}`, { return: queueLink })}
      submit={async (payload) => {
        if (!opener.isConnected || items.some((row) => !requestableSoftware(row))) {
          throw new Error("설치 상태가 바뀌었습니다. 호스트의 소프트웨어 목록을 새로고침한 뒤 다시 선택하세요.");
        }
        try {
          return await api("/v1/software-request-batches", { method: "POST", body: JSON.stringify({ host_id: hostId, ...payload }) });
        } catch (err) {
          const message = err.status === 409 ? `${err.message} 설치·승인·진행 요청 상태를 새로 확인하세요.`
            : err.status === 403 ? err.message : errMsg(err);
          throw new Error(message);
        }
      }}
      onAccepted={(result) => {
        if (result.batches) onClear();
        else {
          const [path, search] = currentReturn().split("?");
          const params = new URLSearchParams(search);
          if (path.startsWith("#/hosts/")) params.set("section", "software");
          const query = params.toString();
          const back = query ? `${path}?${query}` : path;
          closeDialog();
          location.hash = hashOf(`#/sw-requests/batches/${enc(result.id)}`, { return: back });
        }
      }} />);
  }
  function registerPreapproval(opener, onSaved, item = {}, { lockProduct = false } = {}) {
    showDialog(<PreapprovalDialog item={item} lockProduct={lockProduct} opener={opener} errorMessage={errMsg}
      onClose={(value) => { closeDialog(); if (value === "saved" && opener.isConnected) onSaved(); }}
      submit={(payload) => api("/v1/software-preapprovals", { method: "POST", body: JSON.stringify(payload) })} />);
  }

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
      { title: "승인 범위", render: () => "모든 버전" },
      { title: "출처", sort: (row) => row.source, render: (row) => row.source },
      { title: "아키텍처", sort: (row) => row.arch, render: (row) => row.arch || "미기록" },
      { title: "등록자", icon: "accounts", sort: (row) => row.registered_by_name, render: (row) => row.registered_by_name },
      { title: "등록일", icon: "events", sort: (row) => row.registered_at, render: (row) => timeEl(row.registered_at) },
      ...(isAdminSession() ? [{ title: "작업", render: (row) => <span className="row-actions">
        <button type="button" onClick={async (event) => {
          if (!confirm(`${row.name}의 모든 버전에 대한 중앙 허용을 해제할까요? 별도 호스트 승인이 있는 설치 항목은 계속 허용됩니다.`)) return;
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
      documentTitle="중앙 허용 목록" before={<a className="back-link" href="#/business-apps">← 업무용 앱</a>}
      initial={initial} initialResult={initialResult} pageSize={pageSize} columns={columns}
      load={load} replace={(criteria) => replaceQuery(base, criteria)} navigate={(criteria) => setQuery(base, criteria)}
      search={{ label: "중앙 허용 목록 검색", placeholder: "패키지명·출처 검색", maxLength: 200 }}
      emptyMessage="조건에 맞는 중앙 사전 허용 항목이 없습니다."
      after={<>
        <p className="hint">허용한 제품은 모든 버전에 사용 승인이 적용됩니다. 버전 위반은 별도로 표시합니다.</p>
        {getIdentity().role === "admin" && !isAdminSession() && <p className="hint">등록·해제는 관리자 개인 계정으로 로그인한 뒤 할 수 있습니다.</p>}
      </>} />;
  }

  async function viewBusinessSoftware(rest, q, alive) {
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
        render: (p) => <>{p.install_count}설치 · {p.host_count}대 · {p.version_count}개 버전<PolicySummary product={p} /></> },
      { title: "게시자 / 근거", render: (p) => <span title={p.classification_evidence || "분류 이력이 없습니다."}>
        {p.publisher || "게시자 미기록"} · {p.classification_evidence || "분류 근거 없음"}
      </span> },
      { title: "작업", render: (p) => <span className="row-actions">
        {isAdminSession() && <>
          <button type="button" onClick={(event) => editClassification(p, event.currentTarget, refresh, notice)}>분류 편집</button>
          <button type="button" onClick={(event) => classificationHistory(p, event.currentTarget, notice)}>분류 이력</button>
          <button type="button" onClick={(event) => showDialog(<VersionPolicyDialog product={p} opener={event.currentTarget}
            errorMessage={errMsg} onClose={(value) => {
              closeDialog();
              if (value === "saved" && alive()) { refresh(); notice(`${p.name} 버전 정책을 저장했습니다.`); }
            }} submit={(body) => api("/v1/software-products/version-policy", { method: "PUT", body: JSON.stringify(body) })} />)}>
            버전 정책
          </button>
        </>}
        {p.centrally_allowed
          ? <a className="central-permission" href={hashOf("#/business-apps/allowlist", { q: p.name.slice(0, 200) })}
              title="중앙 허용 목록에서 보기">중앙 허용됨</a>
          : <>
            {isAdminSession() && <button type="button" onClick={(event) => registerPreapproval(event.currentTarget, () => {
              refresh();
              notice(`${p.product_name || p.name} 제품을 중앙 허용 목록에 등록했습니다.`);
            }, p, { lockProduct: true })}>중앙 허용 등록</button>}
            {canSubmitSoftware() && ["business_app", "needs_review"].includes(p.category) && <button className="primary" type="button"
              onClick={(event) => requestProduct(p, event.currentTarget)}>사용 승인 요청</button>}
            {p.category === "needs_review" && <span className="muted">승인 전 분류 확인 필요</span>}
            {["os_package", "development_dependency"].includes(p.category) && <span className="muted">승인 요청 대상 아님</span>}
          </>}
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
          && permitted(item.host_id));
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
      actions: canSubmit && <RequestStartLinks /> }}
      before={!canSubmit && <p className="notice">{softwareRequestAccessHint}</p>}
      initial={initial} initialResult={await load(initial)} columns={columns} pageSize={pageSize}
      load={load} replace={(criteria) => replaceQuery(base, criteria)} navigate={(criteria) => setQuery(base, criteria)}
      search={{ label: "업무용 앱 검색", placeholder: "패키지 이름 검색" }}
      filters={(criteria, go) => <GridSelect label="분류" ariaLabel="업무용 앱 분류" value={criteria.category}
        options={[["", "모든 분류"], ...Object.entries(PRODUCT_CATEGORIES)]} onChange={(category) => go({ category, page: 1 })} />}
      emptyMessage="검색 결과가 없습니다."
      after={<p className="hint">OS 패키지와 개발 의존성은 인벤토리 조회와 CVE 분석에 포함됩니다.</p>} />;
  }

  async function viewSoftwareRequests(rest, q, alive) {
    if (rest[0] === "new") {
      if (canSubmitSoftware()) {
        if (q.get("view") !== "software") return viewRequestHosts();
        const { items } = await api("/v1/software-request-batches/installations");
        return <SoftwareRequestPicker items={items} api={api} errorMessage={errMsg} />;
      }
      return <div className="list-workspace">
        <a className="back-link" href="#/business-apps">← 업무용 앱</a>
        <div className="page-heading"><h1>호스트에서 신청</h1></div>
        <p className="notice">{softwareRequestAccessHint}</p>
      </div>;
    }
    const { role, authKind } = getIdentity();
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
    const { role } = getIdentity();
    const allowedScopes = role === "admin"
      ? ["pending", "all", ...(isAdminSession() ? ["assigned"] : []), "overdue"]
      : ["all", "pending"];
    const defaultScope = role === "admin" ? "pending" : "all";
    const chosenScope = q.get("scope") || defaultScope;
    const status = q.get("status") || "";
    const scope = allowedScopes.includes(chosenScope) ? chosenScope : defaultScope;
    const initialFilters = {
      q: q.get("q") || "", host: q.get("host") || "", status, security: role === "admin" ? q.get("security_impact") || "" : "",
      scope: scope === "pending" && status ? "all" : scope, sort: q.get("sort") || "",
      direction: q.get("direction") || "asc", page: Math.max(1, Number(q.get("page") || 1)),
    };
    return createElement(ApprovalQueue, {
      initialFilters, allowedScopes, personal: role === "request", canSubmit: canSubmitSoftware(), accessHint: !canSubmitSoftware() && softwareRequestAccessHint,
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
    return <BatchDetail initial={batch} admins={admins} back={back} callerUserId={getIdentity().callerUserId}
      requestLabel={workflowRequestLabel} impactLabel={workflowImpactLabel} compactTime={compactKstTime}
      childHref={(item) => `#/sw-requests/${enc(item.id)}?return=${enc(batchHash)}`}
      cveHref={(item, cve, current) => hashOfExact(`#/cves/${enc(cve.cve_id)}`, {
        return: batchHash, host: current.host_id,
        product_source: item.source ?? "", product_name: item.name ?? "", product_arch: item.arch ?? "",
        impact: cve.impact_status || "",
      }, ["product_arch"])}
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
    return <RequestDetail initial={item} back={back} admins={admins} callerUserId={getIdentity().callerUserId}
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

  return { openHostRequest, registerPreapproval, viewBusinessSoftware, viewSoftwareRequests };
}
