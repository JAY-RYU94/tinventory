import { hostColumn } from "./cells";
import { Enrollment } from "./enrollment";
import { api } from "./session";

const newcomers = (after) => api(`/v1/enrollment/hosts${after === undefined ? "" : `?after=${after}`}`);
const loadCommands = (options) => api(`/v1/enrollment?${new URLSearchParams(options)}`);
const columns = [hostColumn, { title: "OS", cls: "os", sort: (host) => host.os_name, render: (host) => host.os_name || "-" }];

export async function viewEnroll() {
  // 여기서부터 처음 수집된 서버가 '방금 등록한 서버'다. 지금 답을 받지 못하면 화면이 나중에 다시 묻는다.
  const opened = await newcomers().catch(() => null);
  return <Enrollment openedAt={opened?.cursor} newcomers={newcomers} columns={columns} load={loadCommands} />;
}
