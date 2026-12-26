import { useId, useState } from "react";
import { badge } from "./labels";
import { usePolling } from "./polling";
import { errMsg } from "./session";
import { fmtInZone } from "./time";
import { titleOf } from "./vulnerability-feeds";

const ZONES = ["Asia/Seoul", "UTC", "Asia/Tokyo", "Asia/Singapore", "Europe/London", "America/New_York", "America/Los_Angeles"];
const STATES = {
  idle: ["첫 실행 대기", "neutral"], running: ["실행 중", "warn"], retry_wait: ["재시도 대기", "warn"], failed: ["실패", "err"], ok: ["완료", "ok"],
};
const settingsOf = ({ enabled, time, timezone, retries }) => ({ enabled, time, timezone: timezone.trim(), retries });

function Summary({ saved }) {
  const running = saved.state === "running";
  const retrying = saved.enabled && saved.state === "retry_wait";
  const at = (iso, none) => iso ? fmtInZone(iso, saved.timezone) : none;
  return <div className="schedule-summary">
    <div className="schedule-state">
      {badge(...(!saved.enabled && !running ? ["꺼짐", "neutral"] : STATES[saved.state] || ["알 수 없음", "warn"]))}
      {retrying && <span>{saved.retries_used + 1} / {saved.retries}회</span>}
      {saved.enabled && ["failed", "retry_wait"].includes(saved.state) && <span>{saved.failed_sources.map((source) => titleOf({ source })).join(", ")}</span>}
    </div>
    <dl>
      <div><dt>{retrying ? "다음 재시도" : "다음 실행"}</dt><dd>{running ? "완료 후 갱신" : at(saved.next_run_at, "—")}</dd></div>
      <div><dt>마지막 자동 성공</dt><dd>{at(saved.last_success_at, "기록 없음")}</dd></div>
    </dl>
    <span className="muted">{saved.timezone} 기준</span>
  </div>;
}

const FixedByServer = ({ hours }) => <p className="hint">서버의 환경변수 <code>SWINV_FEED_SYNC_HOURS</code> 가 {hours
  ? `${hours}시간마다 동기화하도록 정합니다.` : "자동 동기화를 끕니다."} 여기서 정하려면 그 값을 지우고 서버를 다시 시작하세요.</p>;

// initial 은 { value } 나 { error } 다. save 가 없으면 보기만 한다. onRun 은 예약 실행이 시작하거나 끝난 것을 알았을 때 부른다.
export function FeedSchedule({ initial, load, save, onRun }) {
  const zones = useId();
  const [saved, setSaved] = useState(initial.value); // 서버의 지금 일정과 실행 상태
  const [edit, setEdit] = useState(null); // 고치는 중이면 { from: 고치기 시작할 때의 일정, values: 고친 칸 }
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState(initial.error);
  const [message, setMessage] = useState({});
  const values = { ...(edit?.from || saved), ...edit?.values };
  const fixed = saved?.fixed_hours != null;
  const editable = save && !fixed;
  const disabled = !editable || busy;

  usePolling(async () => {
    try {
      const latest = await load();
      setSaved(latest);
      setFailure("");
      if (latest.state === "running" || latest.state !== saved?.state || latest.last_attempt_at !== saved?.last_attempt_at) onRun();
    } catch (error) { setFailure(errMsg(error)); }
  }, busy ? null : failure ? 30000 : saved?.state === "running" ? 10000 : 60000);

  function change(patch) {
    setEdit({ from: edit?.from || saved, values: { ...edit?.values, ...patch } });
    setMessage({});
  }
  function keep(latest) {
    setSaved(latest);
    setEdit(null);
    setFailure("");
  }
  // 그사이 다른 관리자가 바꾼 일정에 여기서 고친 칸만 다시 얹는다.
  async function catchUp() {
    const latest = await load();
    const mine = settingsOf({ ...latest, ...edit.values });
    if (Object.entries(mine).every(([key, value]) => latest[key] === value)) { // 저장한 뒤 답만 잃었다
      keep(latest);
      setMessage({ success: "이미 저장돼 있습니다." });
      return;
    }
    setSaved(latest);
    setEdit({ from: latest, values: edit.values });
    setMessage({ error: "저장하지 않았습니다. 그사이 다른 관리자가 바꾼 일정에 여기서 고친 것을 합쳤습니다. 확인하고 다시 저장하세요." });
  }
  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setMessage({});
    try {
      keep(await save({ ...settingsOf(values), expected_revision: values.revision }));
      setMessage({ success: "일정을 저장했습니다." });
    } catch (error) {
      if (error.code === "setting_changed") await catchUp().catch((again) => setMessage({ error: errMsg(again) }));
      else setMessage({ error: error.status === 422 ? "실행 시각과 시간대를 확인하세요. 예시 시간대는 Asia/Seoul입니다." : errMsg(error) });
    } finally { setBusy(false); }
  }

  return <form className="feed-schedule" aria-label="자동 동기화 일정" onSubmit={submit}>
    {failure && <div className="error" role="alert">동기화 일정을 불러오지 못했습니다. {failure}</div>}
    {saved && <>
      <div className="schedule-fields">
        <label className="schedule-toggle"><input type="checkbox" checked={values.enabled} disabled={disabled}
          onChange={(event) => change({ enabled: event.target.checked })} />매일 자동 동기화</label>
        <label>실행 시각<input type="time" required value={values.time} disabled={disabled} onChange={(event) => change({ time: event.target.value })} /></label>
        <label>시간대<input type="text" list={zones} required maxLength={96} spellCheck={false} value={values.timezone} disabled={disabled}
          onChange={(event) => change({ timezone: event.target.value })} /></label>
        <datalist id={zones}>{ZONES.map((zone) => <option key={zone} value={zone} />)}</datalist>
        <label>실패 시 재시도<select value={values.retries} disabled={disabled} onChange={(event) => change({ retries: Number(event.target.value) })}>
          {[0, 1, 2, 3, 4, 5].map((count) => <option key={count} value={count}>{count ? `10분 간격 · ${count}회` : "재시도 안 함"}</option>)}
        </select></label>
        {editable && <button type="submit" disabled={busy || !edit}>{busy ? "저장 중…" : "일정 저장"}</button>}
      </div>
      <span className="result-ok" role="status">{message.success}</span>
      {message.error && <div className="result-err" role="alert">{message.error}</div>}
      {fixed ? <FixedByServer hours={saved.fixed_hours} /> : <Summary saved={saved} />}
    </>}
  </form>;
}
