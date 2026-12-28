import { api, errMsg, isAdmin, isAdminSession } from "./session";
import { AiSettings } from "./settings-ai";
import { FeedSettings } from "./settings-feeds";
import { KernelPolicy } from "./settings-kernel-policy";
import { AdminNote } from "./form-controls";
import { loadFeeds } from "./vulnerability-feeds";

const POLICY = "/v1/settings/kernel-policy";
const AI = "/v1/settings/ai";
const SCHEDULE = "/v1/settings/vulnerability-sync";
const put = (path, data) => api(path, { method: "PUT", body: JSON.stringify(data) });

async function savePolicy(data) {
  const saved = await put(POLICY, data);
  // 이미 저장했으므로 판정 수를 읽지 못해도 저장 실패로 알리지 않는다
  const overview = await api("/v1/overview").catch(() => null);
  return { saved, counts: overview && { noncompliant: overview.noncompliant_count, unjudged: overview.kernel_unjudged_count } };
}

const generalSettings = async () => <KernelPolicy initial={await api(POLICY)} load={() => api(POLICY)} save={savePolicy} />;
// 피드 상태와 일정은 따로 읽는다. 하나를 읽지 못해도 나머지는 보인다.
const attempt = (request) => request.then((value) => ({ value }), (failure) => ({ error: errMsg(failure) }));
async function feedSettings() {
  const [feeds, schedule] = await Promise.all([attempt(loadFeeds()), attempt(api(SCHEDULE))]);
  return <FeedSettings feeds={feeds} schedule={{ initial: schedule, load: () => api(SCHEDULE), save: isAdminSession() && ((data) => put(SCHEDULE, data)) }} />;
}
const aiSettings = async () => <AiSettings initial={await api(AI)} load={() => api(AI)} save={(data) => put(AI, data)}
  test={() => api(`${AI}/test`, { method: "POST" })} />;
// 주소의 둘째 마디로 고르는 설정: [문서 제목, 내용을 읽어 그리는 함수]
const SECTIONS = { feeds: ["취약점 동기화", feedSettings], ai: ["AI 연결", aiSettings] };

export async function viewSettings([name]) {
  if (name === "ai" && !isAdmin()) { location.replace("#/settings"); return null; } // 메뉴에 없는 화면이다. 옛 주소로 들어온 사람은 볼 수 있는 설정으로 보낸다
  const [title, content] = (Object.hasOwn(SECTIONS, name) && SECTIONS[name]) || ["", generalSettings];
  return <div className="settings-page" data-title={title}><div className="page-heading"><h1>설정</h1></div>
    <AdminNote />
    {await content()}
  </div>;
}
