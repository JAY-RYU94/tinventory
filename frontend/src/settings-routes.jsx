import { api, errMsg, isAdmin } from "./session";
import { Settings } from "./settings";
import { loadFeeds } from "./vulnerability-feeds";

const POLICY = "/v1/settings/kernel-policy";
const AI = "/v1/settings/ai";
const put = (path, data) => api(path, { method: "PUT", body: JSON.stringify(data) });

async function savePolicy(data) {
  const saved = await put(POLICY, data);
  // 이미 저장했으므로 판정 수를 읽지 못해도 저장 실패로 알리지 않는다
  const overview = await api("/v1/overview").catch(() => null);
  return { saved, counts: overview && { noncompliant: overview.noncompliant_count, unjudged: overview.kernel_unjudged_count } };
}

export async function viewSettings() {
  const [policy, ai, initialFeed] = await Promise.all([
    api(POLICY), isAdmin() ? api(AI) : null,
    loadFeeds().then((sync) => ({ sync }), (failure) => ({ error: errMsg(failure) })),
  ]);
  return <Settings initialFeed={initialFeed}
    policy={{ initial: policy, load: () => api(POLICY), save: savePolicy }}
    ai={ai && { initial: ai, load: () => api(AI), save: (data) => put(AI, data), test: () => api(`${AI}/test`, { method: "POST" }) }} />;
}
