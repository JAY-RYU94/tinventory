import { ApiError } from "./api-client";
import { requestHostPredicate, SubmitAccessNote } from "./approval-actions";
import { BatchDetail, RequestDetail } from "./approval-detail";
import { ApprovalQueue } from "./approval-queue";
import { HostPicker } from "./host-picker";
import { currentReturn, enc, hashOf, pageNumber, returnHash } from "./navigation";
import { api, canSubmitSoftware, errMsg, isAdminSession, session } from "./session";

export async function viewSoftwareRequests(rest, q, alive) {
  if (rest[0] === "new") {
    if (canSubmitSoftware()) return viewRequestHosts();
    return <div className="list-workspace">
      <a className="back-link" href="#/business-apps">← 업무용 앱</a>
      <div className="page-heading"><h1>호스트에서 신청</h1></div>
      <SubmitAccessNote />
    </div>;
  }
  const { role, authKind } = session;
  if (role !== "admin" && role !== "request") return <div><h1>SW 사용 승인</h1><div className="panel">이 계정에는 승인 요청 권한이 없습니다.</div></div>;
  if (role === "request" && authKind !== "session") return <div><h1>SW 사용 승인</h1><div className="panel">승인 요청을 제출하거나 상태를 확인하려면 개인 계정으로 로그인하세요.</div></div>;
  if (rest[0] === "batches") return rest[1] ? softwareRequestBatchDetail(rest[1], q, alive) : viewSoftwareRequestBatches(q);
  if (rest[0]) return softwareRequestDetail(Number(rest[0]), q, alive);
  return viewSoftwareRequestBatches(q);
}

async function viewRequestHosts() {
  const [hosts, scope] = await Promise.all([api("/v1/hosts"), api("/v1/software-request-scopes/me")]);
  const permitted = requestHostPredicate(scope);
  const scopedHosts = hosts.filter((host) => permitted(host.host_id));
  return <div className="list-workspace">
    <a href="#/sw-requests" className="back-link">← 호스트별 승인 요청</a>
    <HostPicker title="신청할 호스트 선택" searchLabel="신청할 호스트 검색" hosts={scopedHosts}
      emptyMessage={scope.all_hosts ? "등록된 호스트가 없습니다." : "신청 권한이 지정된 호스트가 없습니다. 관리자에게 호스트 범위를 요청하세요."}
      href={(host) => hashOf(`#/hosts/${enc(host.host_id)}`, { section: "software", software_filter: "requestable" })} />
    <p className="hint">사용할 호스트를 열고 신청할 소프트웨어를 선택하세요.</p>
  </div>;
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
    direction: q.get("direction") || "asc", page: pageNumber(q),
  };
  return <ApprovalQueue initialFilters={initialFilters} allowedScopes={allowedScopes}
    href={(row) => `#/sw-requests/batches/${enc(row.id)}?return=${enc(currentReturn())}`} />;
}

const activeAdmins = async () => (await api("/v1/users")).filter((user) => user.active && user.role === "admin");

async function softwareRequestBatchDetail(batchId, q, alive) {
  if (!/^[1-9][0-9]*$/.test(String(batchId))) throw new ApiError(404, "승인 요청을 찾을 수 없습니다.");
  const path = `/v1/software-request-batches/${enc(batchId)}`;
  const batchHash = location.hash || `#/sw-requests/batches/${enc(batchId)}`;
  const back = returnHash(q) || "#/sw-requests";
  const admin = isAdminSession();
  const [batch, admins] = await Promise.all([api(path), admin ? activeAdmins().catch(() => []) : []]);
  return <BatchDetail initial={batch} admins={admins} back={back}
    childHref={(item) => `#/sw-requests/${enc(item.id)}?return=${enc(batchHash)}`}
    cveHref={(item, cve, current) => hashOf(`#/cves/${enc(cve.cve_id)}`, {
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
  return <RequestDetail initial={item} back={back} admins={admins}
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
