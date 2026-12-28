import { useEffect, useState } from "react";
import { ActionFormDialog, CopyButton, FormField, useDraft } from "./form-controls";
import { number, roleLabel } from "./labels";
import { queryOf } from "./navigation";
import { api, loginOnlyReason } from "./session";
import { fmtTime } from "./time";

export const CONFIGURED = "env"; // 목록에 없는, 관리 서버의 설정(SWINV_INGEST_TOKENS)에 적은 등록 토큰의 번호
// 호스트를 정하지 않은 수집 토큰은 수집을 보내지 않고, 설치하면서 서버마다 전용 토큰으로 바꾸는 데만 쓴다.
export const isEnrollment = (token) => token.role === "ingest" && !token.host_id;
export const tokenRole = (token) => isEnrollment(token) ? "등록 토큰" : roleLabel(token.role);

const VALID = "유효";
const NAMES = 5;
const enrollLink = <a href="#/enroll">서버 등록</a>;

// 이 등록 토큰으로 등록해 지금 쓰고 있는 서버의 수. 세는 동안은 undefined, 세지 못했으면 null 이다.
function useEnrolled(id) {
  const [count, setCount] = useState();
  useEffect(() => {
    if (!id) return undefined;
    let ignore = false;
    api(`/v1/tokens?${queryOf({ enrolled_with: id, status: VALID, page_size: 1 })}`)
      .then(({ total }) => total, () => null)
      .then((total) => { if (!ignore) setCount(total); });
    return () => { ignore = true; };
  }, [id]);
  return count;
}

const servers = (count) => count == null ? "서버" : `서버 ${number(count)}대`;
const ServersStop = ({ count }) => <li>{servers(count)}는 다른 토큰으로 바꾸지 않았으면 다시 등록할 때까지 수집 결과를 보내지 못합니다. 그동안 모은 것은 그 서버에 남아 있다가 다시 등록하면 전송됩니다.
  다시 등록하려면 등록 토큰으로 {enrollLink}의 설치 명령을 실행하세요.</li>;
// 호스트에 고정하지 않은 토큰의 수집도 받는 관리 서버(scopedRequired 가 아님)에서만 있을 수 있다. 몇 대인지는 알 수 없다.
const SharersStop = () => <li>전용 토큰으로 바꾸지 않고 이 등록 토큰을 그대로 쓰는 서버가 있으면 그 서버는 수집 결과를 보내지 못합니다.</li>;

export function RevokeDialog({ tokens, scopedRequired, submit, ...dialog }) {
  const installer = tokens.length === 1 && isEnrollment(tokens[0]) ? tokens[0] : null;
  const enrolled = useEnrolled(installer?.id);
  const [together, setTogether] = useState(false);
  const live = tokens.filter((token) => token.status === VALID);
  const perHost = live.filter((token) => token.host_id);
  const hosts = new Set(perHost.filter((token) => token.last_used_at).map((token) => token.host_id)).size;
  const stopping = together || hosts > 0;
  return <ActionFormDialog title="토큰 회수" label="회수" danger {...dialog}
    submit={() => submit(together ? { enrolled_with: installer.id } : { ids: tokens.map((token) => token.id) })}>
    <div className="full">
      <ul className="picked-tokens">
        {tokens.slice(0, NAMES).map((token) => <li key={token.id}><strong>{token.name}</strong>{" "}
          <span className="muted">{[tokenRole(token), token.hostname || token.host_id || token.username].filter(Boolean).join(" · ")}</span></li>)}
        {tokens.length > NAMES && <li>외 {number(tokens.length - NAMES)}개</li>}
      </ul>
      {installer && enrolled !== undefined && enrolled !== 0 && <label className="check">
        <input type="checkbox" checked={together} onChange={(event) => setTogether(event.target.checked)} />이 토큰으로 등록한 {servers(enrolled)}의 토큰도 함께 회수</label>}
      <p>회수하면 되돌릴 수 없습니다.</p>
      <ul className="effects">
        {live.some(isEnrollment) && <li>이 등록 토큰으로는 더 이상 서버를 등록할 수 없습니다.{!stopping && " 이미 등록한 서버는 계속 보고합니다."}</li>}
        {stopping && <ServersStop count={together ? enrolled : hosts} />}
        {perHost.some((token) => !token.last_used_at) && <li>한 번도 쓰지 않은 수집 토큰은 아직 서버에 넣지 않았다면 회수해도 영향이 없습니다.</li>}
        {!scopedRequired && live.some(isEnrollment) && <SharersStop />}
        {live.some((token) => token.role !== "ingest") && <li>이 토큰을 쓰는 프로그램은 바로 연결이 끊깁니다.</li>}
        {tokens.some((token) => token.alert === "key_changed") && <li>키가 바뀌어 쓸 수 없는 토큰입니다. 회수하면 이전 키를 되돌려도 다시 쓸 수 없습니다.</li>}
        {!live.length && !stopping && <li>이미 쓸 수 없는 토큰이라 지금 하는 일에는 영향이 없습니다.</li>}
      </ul>
    </div>
  </ActionFormDialog>;
}

export function RevokeEnrolledDialog({ enrolledWith, scopedRequired, submit, ...dialog }) {
  const enrolled = useEnrolled(enrolledWith);
  const configured = enrolledWith === CONFIGURED;
  return <ActionFormDialog title="함께 등록한 서버의 토큰 회수" label="회수" danger {...dialog} submit={() => submit({ enrolled_with: enrolledWith })}>
    <div className="full">
      <p>{configured ? "설정에 적은 등록 토큰" : "이 등록 토큰"}으로 등록한 {servers(enrolled)}의 토큰을 {configured ? "" : "등록 토큰과 함께 "}회수합니다. 회수하면 되돌릴 수 없습니다.</p>
      <ul className="effects">
        {!configured && <li>이 등록 토큰으로는 더 이상 서버를 등록할 수 없습니다.</li>}
        {enrolled !== 0 && <ServersStop count={enrolled} />}
        {!scopedRequired && !configured && <SharersStop />}
        {configured && <li>설정에 적은 토큰은 그대로입니다. 샜다면 SWINV_INGEST_TOKENS 를 새 값으로 바꾸고 관리 서버를 다시 시작하세요.</li>}
      </ul>
    </div>
  </ActionFormDialog>;
}

const MEANING = {
  read: "전체 서버·소프트웨어·네트워크 정보를 조회합니다.",
  assigned: "이 담당자에게 할당된 서버만 조회할 수 있습니다.",
  admin: "설정 변경과 데이터 삭제를 포함한 관리 작업을 합니다. 계정을 바꾸는 일은 이 토큰으로 할 수 없습니다.",
  host: "이 호스트의 수집 정보만 보낼 수 있습니다.",
  enrollment: "여러 서버를 등록하는 데 쓰는 등록 토큰입니다. 설치하면서 서버마다 전용 수집 토큰으로 바뀝니다.",
};
const HOURS = [["24", "1일"], ["168", "7일"], ["720", "30일"], ["custom", "직접 입력"]];
export const NEW_TOKEN = { name: "", role: "read", owner: "", hostId: "", hours: "", custom: "24" };

const Issued = ({ token, role, hostId }) => <div className="full">
  <p><strong>토큰은 지금만 볼 수 있습니다.</strong> 닫기 전에 복사하세요.</p>
  <textarea readOnly rows={5} aria-label="발급한 토큰" value={token} onFocus={(event) => event.target.select()} />
  <CopyButton autoFocus className="primary" text={token} label="토큰 복사" />
  <p className="hint">{role === "ingest" ? <>대상 서버에 이 토큰 한 줄만 든 파일을 만들고 {enrollLink}의 설치 명령을 실행하세요.
    {hostId && " 이 서버가 이미 전용 토큰을 쓰고 있으면 먼저 그것을 회수하세요. 유효한 전용 토큰이 저장된 서버에서는 설치 명령이 새 토큰을 쓰지 않습니다."}</>
    : <>API 요청의 <code>Authorization</code> 머리글에 <code>Bearer 토큰</code> 으로 넣습니다.</>}</p>
</div>;

export function IssueTokenDialog({ users, scopedRequired, initial, remember, submit, ...dialog }) {
  const [draft, change] = useDraft(initial, remember);
  const loginOnly = loginOnlyReason();
  const owners = users.filter((user) => user.active);
  const mayAdminister = (id) => owners.some((user) => user.id === id && user.role === "admin");
  const role = loginOnly ? "ingest" : draft.role;
  const ingest = role === "ingest";
  const hostId = ingest ? draft.hostId.trim() : "";
  const hours = draft.hours || (hostId ? "" : "24"); // 한 호스트에 고정된 토큰만 만료를 두지 않을 수 있다
  const duration = Number(hours === "custom" ? draft.custom : hours);
  const assigned = owners.some((user) => user.id === draft.owner && user.role === "request");
  return <ActionFormDialog title="API 토큰 발급" label="토큰 발급" {...dialog} submit={async () => {
    const { access_token: token } = await submit({ name: draft.name.trim(), role, expires_hours: hours ? duration : null,
      ...(ingest ? hostId && { host_id: hostId } : { user_id: draft.owner }) });
    remember(null);
    return <Issued token={token} role={role} hostId={hostId} />;
  }}>
    <FormField label="토큰 이름" hint="무엇에 쓰는지 알아볼 수 있게 적으세요."><input type="text" required maxLength={100} value={draft.name}
      onChange={(event) => change({ name: event.target.value })} /></FormField>
    <FormField label="발급 권한" hint={loginOnly && `조회·관리자 토큰을 발급하는 일은 ${loginOnly}`}><select value={role} onChange={(event) => change({ role: event.target.value })}>
      {["read", "ingest", "admin"].map((value) => <option key={value} value={value}
        disabled={value !== "ingest" && !!loginOnly || value === "admin" && !mayAdminister(draft.owner)}>{roleLabel(value)}</option>)}
    </select></FormField>
    {ingest ? <FormField label="호스트 ID" hint="비우면 여러 서버를 등록하는 등록 토큰이 됩니다. 한 서버에만 쓸 토큰이면 호스트 상세의 ID 를 적으세요. 새 서버는 Linux 의 machine-id, Windows 의 MachineGuid 입니다.">
      <input type="text" maxLength={128} autoComplete="off" autoCapitalize="none" spellCheck={false} value={draft.hostId} onChange={(event) => change({ hostId: event.target.value })} />
    </FormField> : <FormField label="토큰 사용자" hint="이 사용자의 권한 안에서 쓰입니다. 이 사용자가 비밀번호를 바꾸거나 권한이 바뀌거나 계정이 비활성이 되면 토큰도 끊깁니다.">
      <select required value={draft.owner} onChange={(event) => change({ owner: event.target.value, role: role === "admin" && !mayAdminister(event.target.value) ? "read" : role })}>
        <option value="">사용자 선택</option>{owners.map((user) => <option key={user.id} value={user.id}>{user.username}</option>)}
      </select></FormField>}
    <p className="hint full">{MEANING[ingest ? (hostId ? "host" : "enrollment") : assigned ? "assigned" : role]}{ingest && !hostId && scopedRequired
      && " 이 토큰으로는 수집 정보를 보낼 수 없습니다."}</p>
    <FormField label="만료 기간" hint={!hours ? "회수할 때까지 쓸 수 있습니다." : duration >= 1 && duration <= 720 ? `${fmtTime(Date.now() + duration * 3600000)} 에 만료됩니다.` : "유효 시간은 1~720시간입니다."}>
      <select value={hours} onChange={(event) => change({ hours: event.target.value })}>
        {[...(hostId ? [["", "만료 없음"]] : []), ...HOURS].map(([value, label]) => <option key={value} value={value}>{label}</option>)}
      </select></FormField>
    {hours === "custom" && <FormField label="유효 시간(시간)"><input type="number" min={1} max={720} required
      value={draft.custom} onChange={(event) => change({ custom: event.target.value })} /></FormField>}
  </ActionFormDialog>;
}
