import { api, errMsg, isAdmin } from "./session";
import { Settings } from "./settings";
import { loadFeeds } from "./vulnerability-feeds";

export async function viewSettings() {
  const [policy, ai, initialFeed] = await Promise.all([
    api("/v1/settings/kernel-policy"), isAdmin() ? api("/v1/settings/ai") : null,
    loadFeeds().then((feeds) => ({ feeds }), (failure) => ({ error: errMsg(failure) })),
  ]);
  return <Settings rules={policy.rules} ai={ai} initialFeed={initialFeed}
    savePolicy={async (rules) => {
      const saved = await api("/v1/settings/kernel-policy", { method: "PUT", body: JSON.stringify({ rules }) });
      const overview = await api("/v1/overview");
      return { rules: saved.rules, noncompliant: overview.noncompliant_count };
    }}
    saveAi={(data) => api("/v1/settings/ai", { method: "PUT", body: JSON.stringify(data) })}
    testAi={() => api("/v1/settings/ai/test", { method: "POST" })} />;
}
