import { hostColumn } from "./cells";
import { Enrollment } from "./enrollment";
import { api } from "./session";

const loadCommands = (options) => api(`/v1/enrollment?${new URLSearchParams(options)}`);
const columns = [hostColumn, { title: "OS", cls: "os", sort: (host) => host.os_name, render: (host) => host.os_name || "-" }];

// 화면을 연 뒤에 처음 수집된 서버. 세기 시작한 번호를 방문 기록에 적어 두어, 등록한 서버를 보고 돌아오거나 새로 고쳐도 목록이 남는다.
// 번호는 옮기지 않는다(먼저 찾은 서버가 목록에서 빠진다). 메뉴로 다시 열면 새 기록이라 그때부터 센다.
async function loadNewcomers(stillHere) {
  const since = history.state?.enrolledSince;
  const answer = await api(`/v1/enrollment/hosts${since === undefined ? "" : `?after=${since}`}`);
  if (since === undefined && stillHere()) history.replaceState({ ...history.state, enrolledSince: answer.cursor }, "");
  return answer;
}

export async function viewEnroll(_, __, stillHere) {
  const newcomers = () => loadNewcomers(stillHere);
  const found = await newcomers().catch(() => undefined); // 지금 받지 못하면 화면이 나중에 다시 묻는다
  return <Enrollment found={found} newcomers={newcomers} columns={columns} load={loadCommands} />;
}
