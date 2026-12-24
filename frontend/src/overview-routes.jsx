import { createElement } from "react";
import { eventColumns } from "./cells";
import { Overview } from "./overview";
import { api } from "./session";

export async function viewOverview() {
  const o = await api("/v1/overview");
  const attention = [
    { label: "IP 충돌", count: o.ip_conflict_count, detail: "같은 IP를 사용하는 서버", level: "err", href: "#/network?conflicts=1" },
    { label: "수집 끊김", count: o.stale_count, detail: `${o.stale_after_hours}시간 이상 수집되지 않음`, level: "err", href: "#/hosts?status=stale" },
    { label: "수집 오류", count: o.error_count, detail: "일부 수집 항목 실패", level: "warn", href: "#/hosts?status=error" },
    { label: "주의 포트", count: o.notable_exposed_host_count, detail: "민감 서비스의 외부 바인딩 확인 필요", level: "warn", href: "#/network/ports?notable=1" },
    { label: "커널 하한선 미달", count: o.noncompliant_count, detail: "최소 커널 버전보다 낮음", level: "warn", href: "#/kernels?compliant=false" },
    { label: "재부팅 필요", count: o.reboot_required_count, detail: "설치한 커널이 아직 적용되지 않음", level: "warn", href: "#/kernels?reboot=1" },
    { label: "자산 미등록", count: o.assets.unregistered, detail: "자산 대장에 없는 서버", level: "", href: "#/assets?status=unregistered" },
    { label: "자산 미수집", count: o.assets.uncollected, detail: "대장에 있지만 수집되지 않은 자산", level: "", href: "#/assets?status=uncollected" },
  ].filter((row) => row.count > 0);
  return createElement(Overview, { overview: o, attention, eventColumns: eventColumns() });
}
