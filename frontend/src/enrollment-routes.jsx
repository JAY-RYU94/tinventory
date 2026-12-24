import { Enrollment } from "./enrollment";
import { enc } from "./navigation";
import { ADMIN_ONLY, api, isAdmin } from "./session";
import { stamp, timeEl } from "./time";

export async function viewEnroll() {
  const getHosts = () => api("/v1/hosts");
  const hosts = await getHosts().catch(() => null);
  const known = hosts ? new Set(hosts.map((host) => host.host_id)) : null;
  const columns = [
    { title: "호스트", sort: (host) => host.hostname, render: (host) => <a href={`#/hosts/${enc(host.host_id)}`}>{host.hostname}</a> },
    { title: "OS", cls: "os", sort: (host) => host.os_name, render: (host) => host.os_name || "-" },
    { title: "IP", mono: true, render: (host) => host.ips.slice(0, 2).join(", ") || "-" },
    { title: "등록 시각", sort: (host) => stamp(host.first_seen), render: (host) => timeEl(host.first_seen) },
  ];
  return <Enrollment initialHosts={known} getHosts={getHosts} columns={columns}
    disabledReason={isAdmin() ? undefined : ADMIN_ONLY}
    load={(options) => api(`/v1/enrollment?${new URLSearchParams(options)}`)}
    errorMessage={(err) => err.status === 403 ? `공용 수집 토큰을 조회하려면 ${ADMIN_ONLY}.` : `명령을 만들지 못했습니다: ${err.message}`} />;
}
