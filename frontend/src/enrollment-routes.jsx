import { hostColumn } from "./cells";
import { Enrollment } from "./enrollment";
import { api } from "./session";

const loadCommands = (options) => api(`/v1/enrollment?${new URLSearchParams(options)}`);
const columns = [hostColumn(), { title: "OS", cls: "os", sort: (host) => host.os_name, render: (host) => host.os_name || "-" }];

// 화면을 연 뒤에 처음 수집된 서버가 '방금 등록한 서버'다. 세기 시작한 번호를 방문 기록에 적어 두어, 등록한 서버를 보고 돌아오거나 새로 고쳐도 목록이 남는다.
// 메뉴로 다시 열면 새 기록이라 그때부터 센다. 하루가 지나면 번호를 다시 받는다. 옛 번호는 그 앞의 스냅샷을 정리하면 모든 서버를 새로 등록한 것으로 보이게 한다.
const USABLE_MS = 24 * 60 * 60 * 1000;

export async function viewEnroll(_, __, stillHere) {
  let start = history.state?.enrollment;
  async function newcomers() {
    if (start && Date.now() - start.at > USABLE_MS) start = undefined;
    const answer = await api(`/v1/enrollment/hosts${start ? `?after=${start.cursor}` : ""}`);
    if (!start && stillHere()) {
      start = { cursor: answer.cursor, at: Date.now() };
      history.replaceState({ ...history.state, enrollment: start }, "");
    }
    return answer;
  }
  const found = await newcomers().catch(() => undefined); // 지금 받지 못하면 화면이 나중에 다시 묻는다
  return <Enrollment found={found} newcomers={newcomers} columns={columns} load={loadCommands} />;
}
