import { ADMIN_ONLY, api, errMsg, isAdmin, isAdminSession } from "./session";
import { Settings } from "./settings";
import { timeEl } from "./time";
import { loadFeedStatus, syncVulnerabilityFeeds } from "./vulnerability-routes";

export async function viewSettings() {
  const [policy, ai, initialFeed] = await Promise.all([
    api("/v1/settings/kernel-policy"), isAdmin() ? api("/v1/settings/ai") : null,
    loadFeedStatus().then((feeds) => ({ feeds }), (failure) => ({ error: errMsg(failure) })),
  ]);
  return <Settings rules={policy.rules} ai={ai} disabledReason={isAdmin() ? undefined : ADMIN_ONLY} errorMessage={errMsg}
    feedSettings={{ initial: initialFeed, load: loadFeedStatus, sync: isAdminSession() ? syncVulnerabilityFeeds : null, time: timeEl }}
    savePolicy={async (rules) => {
      const saved = await api("/v1/settings/kernel-policy", { method: "PUT", body: JSON.stringify({ rules }) });
      const overview = await api("/v1/overview");
      return { rules: saved.rules, noncompliant: overview.noncompliant_count };
    }}
    saveAi={(data) => api("/v1/settings/ai", { method: "PUT", body: JSON.stringify(data) })}
    testAi={() => api("/v1/settings/ai/test", { method: "POST" })} />;
}
