import { AssignedOverview, Overview } from "./overview";
import { RefusedReports } from "./overview-refused";
import { ADMIN_ONLY, api, canSubmitSoftware, isAdmin, session } from "./session";

// 신청 수를 읽지 못해도 서버의 상태는 보여야 한다
const pendingRequests = () => api("/v1/software-request-batches?scope=pending&page_size=1").then(({ total }) => total, () => null);

async function assignedOverview() {
  const [overview, pending] = await Promise.all([api("/v1/overview"), canSubmitSoftware() ? pendingRequests() : undefined]);
  return <AssignedOverview overview={overview} pending={pending} />;
}

export async function viewOverview([name]) {
  if (session.assigned) return assignedOverview();
  if (name !== "refused") return <Overview overview={await api("/v1/overview")} />;
  if (!isAdmin()) return <div data-title="거절한 수집"><h1>거절한 수집</h1><div className="panel">{ADMIN_ONLY}</div></div>;
  return <RefusedReports documentTitle="거절한 수집" report={await api("/v1/ingest/refused")} />;
}
