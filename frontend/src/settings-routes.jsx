import { api, errMsg, isAdmin } from "./session";
import { Settings } from "./settings";
import { loadFeeds } from "./vulnerability-feeds";

export async function viewSettings() {
  const [policy, ai, initialFeed] = await Promise.all([
    api("/v1/settings/kernel-policy"), isAdmin() ? api("/v1/settings/ai") : null,
    loadFeeds().then((sync) => ({ sync }), (failure) => ({ error: errMsg(failure) })),
  ]);
  return <Settings rules={policy.rules} ai={ai} initialFeed={initialFeed}
    savePolicy={async (rules) => {
      const saved = await api("/v1/settings/kernel-policy", { method: "PUT", body: JSON.stringify({ rules }) });
      // 이미 저장했으므로 판정 수를 읽지 못해도 저장 실패로 알리지 않는다
      const overview = await api("/v1/overview").catch(() => null);
      return { rules: saved.rules, counts: overview && { noncompliant: overview.noncompliant_count, unjudged: overview.kernel_unjudged_count } };
    }}
    saveAi={(data) => api("/v1/settings/ai", { method: "PUT", body: JSON.stringify(data) })}
    testAi={() => api("/v1/settings/ai/test", { method: "POST" })} />;
}
