import { Fragment, useCallback, useState } from "react";
import { badge, collectorState } from "./labels";
import { Lazy } from "./lazy";
import { enc } from "./navigation";
import { api } from "./session";
import { ago, duration, stamp, timeEl } from "./time";
import { SortableGrid } from "./ui-table";

// 목록과 상세가 함께 쓰는 '확인할 것'. 키는 호스트 행의 필드이자 /v1/hosts?has= 의 값이다.
const NOTES = { warnings: ["일부만 수집", "warn"], clock_skew_seconds: ["시계 오차", "warn"], identity_conflict: ["식별자 중복 의심", "err"] };
export const hostNoteOptions = Object.entries(NOTES).map(([field, [label]]) => [field, label]);
export function hostNotes(host) {
  const found = Object.keys(NOTES).filter((field) => (field === "warnings" ? Object.keys(host.warnings).length : host[field]));
  return found.length > 0 && <> <span className="nobreak">{found.map((field) => <Fragment key={field}>{badge(...NOTES[field])} </Fragment>)}</span></>;
}

// 'software' 는 수집기가 아니라, 출처를 읽을 수 없어 어느 수집기의 것인지 모르는 항목이다.
const collectorName = (name) => (name === "software" ? "소프트웨어(출처를 알 수 없음)" : name);
const byCollector = (entries) => entries.map(([name, text]) => <div key={name}><span className="mono">{collectorName(name)}</span>: {text}</div>);

function Notice({ title, children }) {
  return <div className="notice"><strong>{title}</strong>{children}</div>;
}

// 복제본의 식별자를 새로 만드는 방법. 원본에서 하면 원본이 새 서버로 등록된다.
export function CloneRepairSteps() {
  return <>
    <p>복제본에서만 하세요. 원본에서 하면 원본이 새 서버로 등록됩니다.</p>
    <p>Linux: 아래 명령을 실행하고, 다시 시작한 뒤 서버 등록의 설치 명령을 다시 실행하세요.</p>
    <pre className="cmd">{"sudo rm -f /etc/machine-id /var/lib/dbus/machine-id\nsudo systemd-machine-id-setup\nsudo reboot"}</pre>
    <p>Windows: 이미지를 <code>sysprep /generalize</code> 로 다시 만들거나, 복제본의 레지스트리{" "}
      <code>HKLM\SOFTWARE\Microsoft\Cryptography</code> 에 있는 <code>MachineGuid</code> 를 새 GUID 로 바꾸고 에이전트를 다시 설치하세요.
      이 값으로 라이선스를 확인하는 프로그램이 있으면 먼저 그 프로그램의 안내를 확인하세요.</p>
  </>;
}

const Interrupted = ({ host }) => host.silent
  ? <Notice title="수집이 끊겼습니다.">
    <div>마지막 수집은 {ago(host.last_snapshot_at)}이고, 보이는 값은 그때의 상태입니다. 서버가 켜져 있는지, 에이전트가 실행되고 있는지 확인하세요.</div></Notice>
  : <Notice title="수집 자료가 멈췄습니다.">
    <div>마지막 통신은 {ago(host.last_seen)}이지만 자료는 {ago(host.last_snapshot_at)}의 것입니다. 에이전트의 로그를 확인하세요.</div></Notice>;

// 지금 보이는 값을 그대로 믿으면 안 되는 이유들. prefix 를 주면 그 수집기의 사정만 적고, 서버 전체의 것(식별자, 시계)은 뺀다.
// showReceived 는 받은 기록이 있는 화면만 준다.
export function CollectionNotices({ host, prefix = "", showReceived }) {
  const mine = ([name]) => name.startsWith(prefix);
  const failed = Object.entries(host.last_errors).filter(mine), partial = Object.entries(host.warnings).filter(mine);
  const { clock_skew_seconds: skew, identity_conflict: conflict } = host;
  return <>
    {host.status === "stale" && <Interrupted host={host} />}
    {!prefix && conflict && <Notice title="여러 서버가 같은 식별자로 보고하는 것으로 의심됩니다.">
      <div>보고한 이름: {conflict.hostnames.join(", ")} (처음 {timeEl(conflict.first_detected_at)}, 마지막 {timeEl(conflict.last_detected_at)})</div>
      <div>서로 다른 서버라면 한 서버로 합쳐져 보입니다. 이미지를 복제한 서버라면 식별자를 새로 만들고 다시 등록하세요.</div>
      {showReceived && <button type="button" onClick={showReceived}>받은 기록 보기</button>}
      <details><summary>식별자를 새로 만드는 방법</summary><CloneRepairSteps /></details></Notice>}
    {!prefix && skew !== null && <Notice title={`이 서버의 시계가 ${duration(Math.abs(skew))} ${skew < 0 ? "늦습니다" : "빠릅니다"}.`}>
      <div>시각 동기화(chrony·NTP, Windows 시간 서비스)를 확인하세요. 수집 시각과 변경 이력은 관리 서버의 시계로 기록합니다.</div></Notice>}
    {failed.length > 0 && <Notice title="마지막 수집에서 실패한 항목이 있습니다.">{byCollector(failed)}
      <div>이 항목은 그 전에 모은 값을 보여 줍니다. 한 번도 성공하지 못했으면 비어 있습니다.</div></Notice>}
    {partial.length > 0 && <Notice title="일부만 수집했습니다.">{byCollector(partial)}</Notice>}
  </>;
}

// 수집이 끊긴 서버는 모든 값이 오래됐으므로 하나씩 적지 않는다.
export function OldValues({ host, freshness, prefix = "" }) {
  const old = host.status === "stale" ? [] : freshness.filter((row) => row.source.startsWith(prefix)
    && (row.stale || (row.state === "failed" && !row.last_success_at)));
  return old.length > 0 && <Notice title="수집 자료가 오래되었거나 성공 기록이 없습니다.">
    {old.map((row) => <div key={row.source}>{collectorName(row.source)} · 마지막 성공 {timeEl(row.last_success_at)}</div>)}</Notice>;
}

const collectorOrder = { failed: 0, ok: 2, disabled: 3 };
export function CollectorTable({ rows, warnings }) {
  const reason = (row) => row.last_error || warnings[row.source] || "";
  const columns = [
    { title: "수집기", mono: true, sort: (row) => row.source, render: (row) => row.source },
    { title: "상태", sort: (row) => (row.stale || warnings[row.source] ? 1 : collectorOrder[row.state] ?? 4),
      render: (row) => <>{row.state === "ok" && warnings[row.source] ? badge("일부만 수집", "warn") : collectorState(row.state)}{row.stale && <> {badge("오래됨", "warn")}</>}</> },
    { title: "마지막 성공", sort: (row) => stamp(row.last_success_at), render: (row) => timeEl(row.last_success_at) },
    { title: "마지막 시도", sort: (row) => stamp(row.last_attempt_at), render: (row) => timeEl(row.last_attempt_at) },
    { title: "이유", render: reason },
  ];
  return <SortableGrid frame={{ title: "수집기 상태", icon: "software" }} columns={columns} rows={rows}
    emptyMessage="수집기별 기록이 아직 없습니다. 다음 수집 뒤에 보입니다." />;
}

const received = [
  { title: "받은 시각", desc: true, sort: (row) => stamp(row.received_at), render: (row) => timeEl(row.received_at) },
  { title: "보고한 이름", cls: "long-name", sort: (row) => row.hostname, render: (row) => row.hostname || "-" },
  { title: "보낸 주소", mono: true, sort: (row) => row.address, render: (row) => row.address || "-" },
  { title: "토큰", sort: (row) => row.token_name, render: (row) => row.token_name ?? (row.token_id ? `삭제된 토큰 #${row.token_id}` : "공용 토큰") },
  { title: "보낸 서버의 시계", sort: (row) => stamp(row.collected_at), render: (row) => timeEl(row.collected_at) },
  { title: "결과", render: (row) => { const failed = Object.keys(row.errors);
    return failed.length ? `실패 ${failed.length}개: ${failed.join(", ")}` : `성공 ${row.collected.length}개`; } },
];

// 스냅샷을 누가 어디서 보냈는지. 관리자만 받을 수 있고, 펼칠 때 받는다.
export function ReceivedSnapshots({ hostId, sectionRef }) {
  const [opened, setOpened] = useState(false);
  const load = useCallback(() => api(`/v1/hosts/${enc(hostId)}/snapshots`), [hostId]);
  return <details className="asset-collection-details" ref={sectionRef}
    onToggle={(event) => { if (event.currentTarget.open) setOpened(true); }}>
    <summary>받은 기록</summary>
    {opened && <Lazy what="받은 기록을" load={load}>
      {(rows) => <SortableGrid frame={{ title: "받은 기록", icon: "events" }} columns={received} rows={rows} emptyMessage="보관한 기록이 없습니다." />}
    </Lazy>}
    <p className="table-note">최근 50건까지 보여 줍니다. 보고한 이름·주소·토큰이 번갈아 바뀌면 다른 서버가 같은 식별자로 보낸 것일 수 있습니다.</p>
  </details>;
}
