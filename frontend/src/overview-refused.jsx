import { hostLink } from "./cells";
import { number } from "./labels";
import { hashOf } from "./navigation";
import { stamp, timeEl } from "./time";
import { SortableGrid } from "./ui-table";

const ENROLL = <>그 서버에서 <a href="#/enroll">서버 등록</a>의 명령을 다시 실행하세요.</>;
const CONNECTION = "그 서버와 관리 서버 사이의 네트워크와 프록시 설정을 확인하세요.";
// 이유는 서버가 문장으로 준다. 고치는 방법은 상태 코드마다 같다.
const REMEDIES = {
  400: CONNECTION, 401: ENROLL, 403: ENROLL, 408: CONNECTION,
  413: <>수집하는 항목을 줄이거나 관리 서버의 <code>SWINV_MAX_BODY_BYTES</code> 를 늘리세요.</>,
  422: "그 서버의 에이전트를 새 버전으로 바꾸세요.",
};
const TOO_OFTEN = "예약 작업이 겹쳤거나 수집 간격이 너무 짧은지 확인하세요.";
const BLOCKED = "이 주소에서 틀린 토큰을 보내는 서버를 찾아 다시 등록하세요.";
const remedyOf = ({ status, token_name: token }) => REMEDIES[status] || (status !== 429 ? "관리 서버의 로그를 확인하세요." : token ? TOO_OFTEN : BLOCKED);

const columns = [
  { title: "서버", cls: "refusal-text", icon: "hosts", sort: (row) => row.hostname || row.host_id, render: (row) => row.hostname ? hostLink(row)
    : row.host_id ? <span className="mono">{row.host_id}</span> : <span className="muted">알 수 없음</span> },
  { title: "보낸 주소", mono: true, sort: (row) => row.address, render: (row) => row.address },
  { title: "이유", cls: "refusal-text", sort: (row) => row.reason, render: (row) => <>{row.reason}{row.token_name && <div className="cell-note">
    {row.token_id ? <a href={hashOf("#/tokens", { q: row.token_name })}>{row.token_name}</a> : row.token_name}</div>}</> },
  { title: "할 일", cls: "refusal-text", render: remedyOf },
  { title: "횟수", align: "right", desc: true, sort: (row) => row.count, render: (row) => number(row.count) },
  { title: "처음", nowrap: true, desc: true, sort: (row) => stamp(row.first_at), render: (row) => timeEl(row.first_at) },
  { title: "마지막", nowrap: true, desc: true, sort: (row) => stamp(row.last_at), render: (row) => timeEl(row.last_at) },
];

export function RefusedReports({ report: { total, items } }) {
  return <div className="list-workspace">
    <a href="#/overview" className="back-link">← 개요</a>
    <p className="hint">에이전트가 보냈지만 관리 서버가 받지 않은 수집입니다. 고칠 때까지 그 서버의 정보는 마지막으로 받은 값에 머뭅니다. 더 쓰지 않는 서버면 에이전트를 제거하세요.</p>
    <SortableGrid frame={{ title: "거절한 수집", as: "h1", icon: "hosts", count: total, countUnit: "건" }} columns={columns} rows={items}
      emptyMessage="최근에 거절한 수집이 없습니다."
      footer={total > items.length && <p className="table-note">마지막에 거절한 {items.length}건만 보여 줍니다.</p>} />
    <p className="hint">다시 받아들인 서버와 더 보내지 않는 서버는 목록에서 사라집니다. 어느 서버인지 모르는 것은 보낸 주소마다 하나로 묶습니다.
      관리 서버를 다시 시작하면 목록이 비워지고, 관리 서버를 여러 대 띄웠으면 요청을 받은 서버만 압니다.</p>
  </div>;
}
