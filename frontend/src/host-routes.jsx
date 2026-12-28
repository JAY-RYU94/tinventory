import { ApiError } from "./api-client";
import { assetCols, hostColumn, hostLink, rebootOrder, rebootState, tagsView } from "./cells";
import { hostNoteOptions, hostNotes } from "./host-collection";
import { HostDetail, hostSections, loadSection } from "./host-detail";
import { InventoryList } from "./inventory-list";
import { badge, labelOptions, number, STATUS, STATUS_ORDER, statusBadge } from "./labels";
import { normTags, TagFilter, tagList } from "./list-controls";
import { enc, hashOf, optionFrom, replaceQuery, returnHash, setQuery, withFormat } from "./navigation";
import { api, download, errMsg, isAdmin, session } from "./session";
import { agoEl, stamp } from "./time";
import { GridSelect } from "./ui-table";

const statuses = [["", "모든 상태"], ...labelOptions(STATUS)];
const notes = [["", "전체"], ...hostNoteOptions];
const reboots = [["", "전체"], ["1", "재부팅 필요"]];

export async function viewHosts(rest, q) {
  if (rest[0]) return hostDetail(rest.join("/"), q);
  const st = { status: optionFrom(q, "status", statuses), reboot: optionFrom(q, "reboot", reboots), has: optionFrom(q, "has", notes),
    tag: normTags(q.get("tag")), q: q.get("q") || "" };
  const params = (query = st.q) => {
    const p = new URLSearchParams();
    tagList(st.tag).forEach((t) => p.append("tag", t));
    if (st.status) p.set("status", st.status);
    if (st.reboot) p.set("reboot_required", "true");
    if (st.has) p.set("has", st.has);
    if (query.trim()) p.set("q", query.trim());
    return p;
  };
  const first = await api(`/v1/hosts?${params()}`);
  const columns = [
    { title: "상태", sort: (x) => STATUS_ORDER[x.status] ?? 9, render: (x) => <>{statusBadge(x)}{hostNotes(x)}</> },
    { ...hostColumn(), render: (x) => hostLink(x, { cls: "record-link" }) },
    ...assetCols,
    { title: "도메인", cls: "long-name", sort: (x) => x.domain, render: (x) => x.domain || "-" },
    { title: "IP", mono: true, sort: (x) => x.ips[0] || null, render: (x) => (x.ips.length ? [x.ips.slice(0, 2).join(", "), x.ips.length > 2 ? ` +${number(x.ips.length - 2)}` : ""] : "-") },
    { title: "OS", cls: "os long-name", sort: (x) => x.os_name, render: (x) => x.os_name || "-" },
    { title: "실행 중 커널", mono: true, sort: (x) => x.running, render: (x) => <>{x.running || "-"} {x.kernel_compliant === false && badge("하한선 미달", "err")}</> },
    { title: "재부팅", desc: true, sort: (x) => rebootOrder(x.reboot_required), render: (x) => rebootState(x.reboot_required) },
    { title: "마지막 수집", sort: (x) => stamp(x.last_snapshot_at), render: (x) => agoEl(x.last_snapshot_at) },
    { title: "태그", render: (x) => tagsView(x.tags) },
  ];
  // 할당된 서버가 없는 담당자에게 '조건에 맞는 호스트가 없습니다'라고 하면 무엇을 해야 하는지 알 수 없다
  const unassigned = session.assigned && !first.length && !Object.values(st).some(Boolean);
  return <InventoryList icon="hosts" title={session.assigned ? "내 서버" : "호스트"} initialQuery={st.q} initialRows={first} columns={columns}
    loadRows={(query) => api(`/v1/hosts?${params(query)}`)}
    applySearch={(query) => replaceQuery("#/hosts", { ...st, q: query })}
    applyFilters={(patch, query) => setQuery("#/hosts", { ...st, q: query.trim(), ...patch })}
    download={(query) => download(`/v1/hosts?${withFormat(params(query))}`, "hosts.csv")}
    actions={!session.assigned && <a className="button-link" href="#/enroll">서버 등록</a>}
    searchLabel="호스트 검색" placeholder="호스트·자산번호·OS·IP 검색"
    emptyMessage={unassigned ? "할당된 서버가 없습니다. 관리자에게 서버 할당을 요청하세요." : "조건에 맞는 호스트가 없습니다."}
    filters={(apply) => <>
      <GridSelect label="상태" ariaLabel="상태 필터" value={st.status} onChange={(status) => apply({ status })} options={statuses} />
      <GridSelect label="재부팅" ariaLabel="재부팅 필터" value={st.reboot} onChange={(reboot) => apply({ reboot })} options={reboots} />
      <GridSelect label="확인할 것" value={st.has} onChange={(has) => apply({ has })} options={notes} />
      <TagFilter initial={st.tag} apply={(tag) => apply({ tag })} />
    </>} />;
}

async function hostDetail(hostId, q) {
  const base = `#/hosts/${enc(hostId)}`;
  const section = optionFrom(q, "section", hostSections);
  const from = returnHash(q), list = from || "#/hosts";
  const address = (key, more) => hashOf(base, { section: key === hostSections[0][0] ? "" : key, return: from, ...more });
  const backLabel = !/^#\/hosts(?:\?|$)/.test(list) ? "이전 화면" : session.assigned ? "내 서버" : "호스트 목록";
  if (q.get("saved")) replaceQuery(address(section)); // 새로 고치면 저장했다는 안내가 다시 나오지 않게 한다
  const [detail, loaded] = await Promise.all([api(`/v1/hosts/${enc(hostId)}`), loadSection(section, hostId)]).catch((failure) => {
    throw session.assigned && failure.status === 404 ? new ApiError(404, "할당된 서버를 찾을 수 없습니다.") : failure;
  });
  const { hostname } = detail.host;
  const remove = async ({ currentTarget: button }) => {
    let question = `'${hostname}' 와(과) 모든 이력을 삭제합니다. 계속할까요?\n(같은 서버가 다시 수집되면 새 호스트로 등록됩니다)`;
    let query = "";
    button.disabled = true;
    while (confirm(question)) {
      try {
        await api(`/v1/hosts/${enc(hostId)}${query}`, { method: "DELETE" });
        if (button.isConnected) location.hash = list;
        return;
      } catch (failure) {
        if (failure.code !== "host_has_requests") {
          alert(errMsg(failure, `${hostname} 삭제 실패`));
          break;
        }
        question = `'${hostname}' 에 SW 신청 범위나 신청·승인 이력이 연결되어 있습니다.\n이력은 남습니다. 처리 중인 신청을 닫고 유효한 승인을 끝낸 뒤 삭제할까요?`;
        query = "?close_requests=true";
      }
    }
    button.disabled = !isAdmin();
  };
  return <HostDetail documentTitle={hostname} detail={detail} section={section} query={q} loaded={loaded}
    address={address} back={[list, backLabel]} remove={remove} />;
}
