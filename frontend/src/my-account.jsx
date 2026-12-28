import { useEffect, useRef, useState } from "react";
import { MfaOffForm, MfaSetup, PasswordForm, whenStale } from "./account-security";
import { useFeedback } from "./form-controls";
import { badge, roleLabel } from "./labels";
import { enc } from "./navigation";
import { api, changePassword, errMsg, resumeSession, session } from "./session";
import { agoEl, epochEl, timeEl } from "./time";
import { SortableGrid } from "./ui-table";

const FEW_CODES = 3;
const unknown = <span className="muted">알 수 없음</span>;

export async function loadMyAccount() {
  const me = await api("/v1/auth/me");
  return { ...me, logins: me.kind === "session" && !me.pending ? await api("/v1/auth/sessions") : [] };
}

function Mfa({ username, state, refresh }) {
  const [turning, setTurning] = useState(""); // 누를 때 정한 "on"·"off". 켜고 나서도 복구 코드를 적어 둘 때까지 켜는 화면이 남아야 한다
  const opener = useRef(null);
  const wasOpen = useRef(false);
  const close = () => setTurning("");
  useEffect(() => {
    if (wasOpen.current && !turning) opener.current?.focus();
    wasOpen.current = !!turning;
  }, [turning]);
  const finish = async (notice) => { await refresh(notice); close(); };
  if (turning === "off") return <MfaOffForm className="form" onCancel={close} turnOff={whenStale(async (answers) => {
    await api("/v1/auth/mfa/disable", { method: "POST", body: JSON.stringify(answers) });
    await finish("다중 인증을 껐습니다.");
  }, finish)} />;
  if (turning === "on") return <MfaSetup className="form" autoFocus username={username} onCancel={close}
    onDone={(notice) => finish(typeof notice === "string" ? notice : "다중 인증을 켰습니다.")} />;
  const left = state.recovery_codes_left;
  return <>
    {state.enabled ? <>
      <p>켜져 있습니다. 로그인할 때 비밀번호와 함께 인증 앱의 코드를 입력합니다.</p>
      <p>남은 복구 코드 <strong>{left}개</strong>{left <= FEW_CODES
        && <span className="error-text"> · 다중 인증을 껐다가 다시 켜서 새 복구 코드를 받으세요.</span>}</p>
      <p className="hint">{state.required ? "이 서버에서는 다중 인증이 필요합니다. 끄면 인증 앱을 다시 등록해야 계속 쓸 수 있으니, 휴대전화를 바꾸거나 복구 코드를 새로 받을 때만 끄세요."
        : "휴대전화를 바꾸거나 복구 코드를 새로 받으려면 껐다가 다시 켜세요."}</p>
    </> : <>
      <p>꺼져 있습니다. 켜면 비밀번호를 아는 사람도 내 휴대전화의 인증 앱 없이는 로그인할 수 없습니다.</p>
      <p className="hint">켜면 이 탭을 뺀 다른 로그인은 모두 끝납니다.</p>
    </>}
    <button type="button" ref={opener} onClick={() => setTurning(state.enabled ? "off" : "on")}>{state.enabled ? "다중 인증 끄기" : "다중 인증 켜기"}</button>
  </>;
}

const placeOf = ({ browser, address }) => (browser || "알 수 없는 프로그램") + (address && `(${address})`);

function Logins({ rows, refresh }) {
  const [busy, setBusy] = useState(false);
  async function end(path, notice) {
    setBusy(true);
    try { await refresh(notice(await api(`/v1/auth/sessions${path}`, { method: "DELETE" }))); }
    catch (failure) {
      if (failure.status === 404) await refresh("이미 끝난 로그인입니다. 목록을 새로 불러왔습니다.");
      else await refresh(errMsg(failure), "alert");
    } finally { setBusy(false); }
  }
  return <SortableGrid rows={rows} emptyMessage="로그인한 곳이 없습니다."
    frame={{ title: "로그인한 곳", icon: "accounts", actions: <button type="button" disabled={busy || rows.every((row) => row.current)}
      onClick={() => end("", ({ ended }) => `다른 로그인 ${ended}개를 끝냈습니다.`)}>다른 로그인 모두 끝내기</button> }}
    columns={[
      { title: "기기", rowHeader: true, sort: (row) => row.browser, render: (row) => <>{row.browser || unknown}{row.current && <> {badge("지금 쓰는 로그인")}</>}</> },
      { title: "접속 주소", mono: true, sort: (row) => row.address, render: (row) => row.address || unknown },
      { title: "로그인", icon: "events", sort: (row) => row.created_at, render: (row) => timeEl(row.created_at) },
      { title: "마지막 사용", sort: (row) => row.last_used_at, render: (row) => row.last_used_at ? agoEl(row.last_used_at) : unknown },
      { title: "만료", sort: (row) => row.expires_at, render: (row) => epochEl(row.expires_at) },
      { title: "작업", render: (row) => !row.current && <button type="button" disabled={busy}
        aria-label={`${placeOf(row)} 로그인 끝내기`}
        onClick={() => end(`/${enc(row.id)}`, () => `${placeOf(row)} 로그인을 끝냈습니다.`)}>끝내기</button> },
    ]} />;
}

const TOKEN_LOGINS = {
  api: "발급받은 API 토큰으로 접속했습니다. 로그아웃하면 이 토큰이 회수되어, 같은 토큰을 쓰는 다른 프로그램도 접속할 수 없게 됩니다.",
  legacy: "서버에 설정된 공용 토큰으로 접속했습니다. 승인·사전 허용·취약점 판정처럼 누가 했는지 남겨야 하는 일은 할 수 없습니다.",
};

export function MyAccount({ initial, alive }) {
  const [account, setAccount] = useState(initial);
  const [notify, feedback] = useFeedback();
  async function refresh(notice, role) {
    if (!alive()) return; // 답을 기다리지 않고 로그아웃한 뒤 다른 사람이 로그인했을 수도 있다
    notify(notice, role);
    try {
      const next = await loadMyAccount();
      if (next.pending) await resumeSession(); // 다중 인증이 필요한 서버에서 껐으면 다시 켜는 화면으로 간다
      else setAccount(next);
    } catch (failure) { if (role !== "alert") notify(`${notice} 화면은 새로 불러오지 못했습니다. ${errMsg(failure)}`, "alert"); }
  }
  const heading = <div className="page-heading"><div><h1>내 계정</h1>
    <p className="muted">{[account.username, roleLabel(session.role)].filter(Boolean).join(" · ")}</p></div></div>;
  if (account.kind !== "session") return <div>{heading}<div className="panel">
    <p>{TOKEN_LOGINS[account.kind]}</p>
    <p>비밀번호와 다중 인증, 로그인한 곳은 ID·비밀번호로 로그인하면 볼 수 있습니다.</p>
  </div></div>;
  return <div className="my-account">
    {heading}
    <section className="panel" aria-labelledby="my-password"><h2 id="my-password">내 비밀번호 변경</h2>
      <p className="hint">바꾸면 다른 곳의 로그인과 이 계정으로 발급한 API 토큰을 더는 쓸 수 없습니다. 이 탭에서는 이어서 쓸 수 있습니다.</p>
      <PasswordForm className="form" change={async (passwords) => {
        await changePassword(passwords);
        await refresh("비밀번호를 바꿨습니다. 다른 곳의 로그인은 모두 끝났습니다.");
      }} />
    </section>
    <section className="panel" aria-labelledby="my-mfa"><h2 id="my-mfa">다중 인증</h2>
      <Mfa username={account.username} state={account.mfa} refresh={refresh} />
    </section>
    <Logins rows={account.logins} refresh={refresh} />
    {feedback}
  </div>;
}
