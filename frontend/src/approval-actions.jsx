import { ApprovalRequestDialog } from "./approval-request-dialog";
import { PreapprovalDialog } from "./business-dialogs";
import { currentReturn, enc, hashOf } from "./navigation";
import { api, canSubmitSoftware, errMsg } from "./session";
import { closeDialog, showDialog } from "./workspace";

export const SubmitAccessNote = () => canSubmitSoftware() ? null
  : <p className="notice">SW 사용 승인을 신청하려면 요청자 또는 관리자 계정으로 접속하세요.</p>;

export const pendingRequest = (row) => ["submitted", "reviewing", "needs_changes"].includes(row.request_status);
export const requestableSoftware = (row) => ["business_app", "needs_review"].includes(row.category)
  && !!String(row.version || "").trim()
  && ((row.category === "business_app" && row.approval_status === "not_active")
    || (row.category === "needs_review" && row.approval_status === "classification_required"))
  && !pendingRequest(row);

export const requestHostPredicate = (scope) => {
  const ids = new Set(scope.host_ids);
  return (id) => scope.all_hosts === true || ids.has(id);
};

export async function softwareAccess(hostId, summary) {
  const requester = canSubmitSoftware();
  let allowed = false, scopeMessage = "";
  if (summary && requester) {
    try {
      allowed = requestHostPredicate(await api("/v1/software-request-scopes/me"))(hostId);
      if (!allowed) scopeMessage = "이 호스트는 요청 권한 범위에 없습니다. 관리자에게 호스트 범위를 요청하세요.";
    } catch (err) {
      scopeMessage = `요청 권한 범위를 확인하지 못했습니다: ${errMsg(err)}`;
    }
  }
  return { requester, allowed, scopeMessage };
}

export function openHostRequest(hostId, hostname, assetNo, items, opener, onClear) {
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

export function registerPreapproval(opener, onSaved, item = {}) {
  showDialog(<PreapprovalDialog item={item} opener={opener}
    onClose={(value) => { closeDialog(); if (value === "saved" && opener.isConnected) onSaved(); }}
    submit={(payload) => api("/v1/software-preapprovals", { method: "POST", body: JSON.stringify(payload) })} />);
}
