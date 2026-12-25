import { Overview } from "./overview";
import { RefusedReports } from "./overview-refused";
import { ADMIN_ONLY, api, isAdmin } from "./session";

export async function viewOverview([name]) {
  if (name !== "refused") return <Overview overview={await api("/v1/overview")} />;
  if (!isAdmin()) return <div data-title="거절한 수집"><h1>거절한 수집</h1><div className="panel">{ADMIN_ONLY}</div></div>;
  return <RefusedReports documentTitle="거절한 수집" report={await api("/v1/ingest/refused")} />;
}
