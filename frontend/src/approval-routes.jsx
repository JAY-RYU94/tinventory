import { ApiError } from "./api-client";
import { requestHostPredicate, SubmitAccessNote } from "./approval-actions";
import { BatchDetail, RequestDetail } from "./approval-detail";
import { ApprovalQueue, queueColumns, requestStatuses, securityImpacts } from "./approval-queue";
import { HostPicker } from "./host-picker";
import { currentReturn, enc, hashOf, optionFrom, pageNumber, returnHash } from "./navigation";
import { sortFrom } from "./server-sort";
import { api, canSubmitSoftware, isAdminSession, session } from "./session";

export async function viewSoftwareRequests(rest, q) {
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
  if (rest[0] === "batches") return rest[1] ? softwareRequestBatchDetail(rest[1], q) : viewSoftwareRequestBatches(q);
  if (rest[0]) return softwareRequestDetail(rest[0], q);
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
    ? ["pending", "all", "overdue"] : ["all", "pending"];
  const defaultScope = role === "admin" ? "pending" : "all";
  const chosenScope = q.get("scope") || defaultScope;
  const status = optionFrom(q, "status", requestStatuses);
  const scope = allowedScopes.includes(chosenScope) ? chosenScope : defaultScope;
  const href = (row) => `#/sw-requests/batches/${enc(row.id)}?return=${enc(currentReturn())}`;
  const initialFilters = {
    q: q.get("q") || "", host: q.get("host") || "", status, security: optionFrom(q, "security_impact", securityImpacts),
    scope: scope === "pending" && status ? "all" : scope, assigned: isAdminSession() && q.has("assigned"),
    ...sortFrom(q, queueColumns(href)), page: pageNumber(q),
  };
  return <ApprovalQueue initialFilters={initialFilters} allowedScopes={allowedScopes} href={href} />;
}

async function requestDetail(Detail, path, q) {
  // 담당자로 고를 관리자를 읽지 못해도 신청은 볼 수 있어야 한다
  const [initial, users] = await Promise.all([api(path), isAdminSession() ? api("/v1/users").catch(() => []) : []]);
  return <Detail documentTitle={initial.batch_no || initial.request_no} initial={initial} path={path} back={returnHash(q) || "#/sw-requests"}
    admins={users.filter((user) => user.active && user.role === "admin")} />;
}

async function softwareRequestBatchDetail(id, q) {
  if (!/^[1-9][0-9]*$/.test(id)) throw new ApiError(404, "승인 요청을 찾을 수 없습니다.");
  return requestDetail(BatchDetail, `/v1/software-request-batches/${id}`, q);
}

async function softwareRequestDetail(id, q) {
  if (!/^[1-9][0-9]*$/.test(id)) throw new ApiError(404, "요청을 찾을 수 없습니다.");
  return requestDetail(RequestDetail, `/v1/software-requests/${id}`, q);
}
