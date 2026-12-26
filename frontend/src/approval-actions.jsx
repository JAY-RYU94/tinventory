import { ApprovalRequestDialog } from "./approval-request-dialog";
import { ClassificationDialog, ClassificationHistory, PreapprovalDialog } from "./business-dialogs";
import { currentReturn, enc, hashOf } from "./navigation";
import { api, canSubmitSoftware, errMsg } from "./session";
import { fmtTime } from "./time";
import { VersionPolicyDialog } from "./version-policy";
import { closeDialog, showDialog } from "./workspace";

export const SubmitAccessNote = () => canSubmitSoftware() ? null
  : <p className="notice">SW 사용 승인을 신청하려면 담당자 또는 관리자 계정으로 접속하세요.</p>;

export const RequestStartLinks = () => <>
  <a className="button-link" href="#/sw-requests/new">호스트에서 신청</a>
  <a className="button-link primary" href="#/sw-requests/new?view=software">SW 목록에서 신청</a>
</>;

export const pendingRequest = (row) => ["submitted", "reviewing", "needs_changes"].includes(row.request_status);
export const RENEWAL_DAYS = 30; // 만료 며칠 전부터 갱신을 신청할 수 있는가. 서버의 RENEWAL_WINDOW 와 같다
// 호스트 화면은 요청 상태(request_status)를, 신청할 것을 고르는 화면은 내 신청이 있는지(has_pending)만 받는다.
export const requestableSoftware = (row) => !row.has_pending && !pendingRequest(row)
  && (row.renewable || ["not_active", "classification_required"].includes(row.approval_status));

export const requestHostPredicate = (scope) => {
  const ids = new Set(scope.host_ids);
  return (id) => scope.all_hosts === true || ids.has(id);
};

// 신청은 호스트의 설치 목록에서 한다. 그 소프트웨어만 보이게 연다.
export const requestHref = (hostId, name) => hashOf(`#/hosts/${enc(hostId)}`, { section: "software", software_q: name });

export async function softwareAccess(hostId, summary) {
  const requester = canSubmitSoftware();
  let allowed = false, scopeMessage = "", scopeUnread = false;
  if (summary && requester) {
    try {
      allowed = requestHostPredicate(await api("/v1/software-request-scopes/me"))(hostId);
      if (!allowed) scopeMessage = "이 호스트는 요청 권한 범위에 없습니다. 관리자에게 호스트 범위를 요청하세요.";
    } catch (err) {
      scopeMessage = `요청 권한 범위를 확인하지 못했습니다: ${errMsg(err)}`;
      scopeUnread = true;
    }
  }
  return { requester, allowed, scopeMessage, scopeUnread };
}

export function openHostRequest(hostId, hostname, assetNo, items, opener, { onClear, reread }) {
  const queueLink = hashOf("#/sw-requests", { host: hostId, scope: "all" });
  showDialog(<ApprovalRequestDialog items={items} opener={opener} hostName={hostname || hostId} assetNo={assetNo}
    onClose={(failed) => { closeDialog(); if (failed) reread(); }} queueLink={queueLink}
    receiptLink={(item) => hashOf(`#/sw-requests/batches/${item.id}`, { return: queueLink })}
    submit={async (payload) => {
      if (!opener.isConnected || items.some((row) => !requestableSoftware(row))) {
        throw new Error("설치 상태가 바뀌었습니다. 호스트의 소프트웨어 목록을 새로고침한 뒤 다시 선택하세요.");
      }
      return api("/v1/software-request-batches", { method: "POST", body: JSON.stringify({ host_id: hostId, ...payload }) });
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

export function registerPreapproval(opener, { onSaved, reread }, item = {}, { lockProduct = false } = {}) {
  showDialog(<PreapprovalDialog item={item} lockProduct={lockProduct} opener={opener} reread={reread}
    onClose={(value) => { closeDialog(); if (value === "saved" && opener.isConnected) onSaved(); }}
    submit={(payload) => api("/v1/software-preapprovals", { method: "POST", body: JSON.stringify(payload) })} />);
}

export function editVersionPolicy(product, opener, refresh, notify) {
  showDialog(<VersionPolicyDialog product={product} opener={opener} onClose={closeDialog} reread={refresh} submit={async (payload) => {
    await api("/v1/software-products/version-policy", { method: "PUT", body: JSON.stringify(payload) });
    if (!opener.isConnected) return;
    refresh();
    notify(`${product.name} 버전 정책을 저장했습니다.`);
  }} />);
}

const productQuery = ({ source, name, arch }) => new URLSearchParams({ source, name, arch });
const classificationHistory = (product) => api(`/v1/software-classification-history?${productQuery(product)}`);

// 목록이 오래됐거나 분류를 싣지 않아도 되도록, 저장된 분류를 창을 열 때 읽는다.
export async function editClassification(product, opener, refresh, notify) {
  try {
    const [saved, [latest]] = await Promise.all([
      api(`/v1/software-products/classification?${productQuery(product)}`), classificationHistory(product)]);
    if (!opener.isConnected) return;
    showDialog(<ClassificationDialog product={product} saved={saved} opener={opener} onClose={closeDialog} reread={refresh}
      lastChange={latest ? `${latest.changed_by_name} · ${fmtTime(latest.changed_at)}` : ""}
      submit={async (payload) => {
        await api("/v1/software-products/classification", { method: "PUT", body: JSON.stringify(payload) });
        if (!opener.isConnected) return;
        refresh();
        notify(`${product.name} 분류를 저장했습니다.`);
      }} />);
  } catch (failure) { if (opener.isConnected) notify(errMsg(failure), "alert"); }
}

export async function showClassificationHistory(product, opener, notify) {
  try {
    const rows = await classificationHistory(product);
    if (opener.isConnected) showDialog(<ClassificationHistory product={product} rows={rows} opener={opener} onClose={closeDialog} />);
  } catch (failure) { if (opener.isConnected) notify(errMsg(failure), "alert"); }
}
