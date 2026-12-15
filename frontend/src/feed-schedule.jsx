import { useEffect, useId, useState } from "react";
import { feedNames } from "./vulnerabilities";

const zones = ["Asia/Seoul", "UTC", "Asia/Tokyo", "Asia/Singapore", "Europe/London", "America/New_York", "America/Los_Angeles"];
const states = {
  idle: ["neutral", "첫 실행 대기"], running: ["warn", "실행 중"], retry_wait: ["warn", "재시도 대기"],
  failed: ["err", "실패"], ok: ["ok", "완료"],
};

function scheduleTime(value, zone) {
  if (!value) return "—";
  const date = new Date(value);
  try {
    return new Intl.DateTimeFormat("ko-KR", { timeZone: zone, year: "numeric", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).format(date);
  } catch {
    return date.toISOString().slice(0, 16).replace("T", " ") + " UTC";
  }
}

function ScheduleSummary({ saved }) {
  const [tone, label] = saved.enabled || saved.state === "running" ? states[saved.state] : ["neutral", "꺼짐"];
  const retry = saved.enabled && saved.state === "retry_wait";
  const next = saved.state === "running" ? "완료 후 갱신" : scheduleTime(saved.next_run_at, saved.timezone);
  return <div className="schedule-summary">
    <div className="schedule-state"><span className={`badge ${tone}`}>{label}</span>
      {retry && <span>{saved.retries_used + 1} / {saved.retries}회</span>}
      {saved.enabled && ["failed", "retry_wait"].includes(saved.state) &&
        <span>{saved.failed_sources.map((key) => feedNames[key] || key).join(", ")}</span>}
    </div>
    <dl>
      <div><dt>{retry ? "다음 재시도" : "다음 실행"}</dt><dd>{next}</dd></div>
      <div><dt>마지막 자동 성공</dt><dd>{saved.last_success_at ? scheduleTime(saved.last_success_at, saved.timezone) : "기록 없음"}</dd></div>
    </dl>
    <span className="muted">{saved.timezone} 기준</span>
  </div>;
}

export function FeedSchedule({ initial, load, save, refreshFeeds, errorMessage }) {
  const zoneList = useId();
  const [saved, setSaved] = useState(initial.value);
  const [draft, setDraft] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(initial.error);
  const [message, setMessage] = useState({});
  const values = draft || saved;

  useEffect(() => {
    if (busy) return;
    let ignore = false;
    let timeout;
    async function refresh() {
      try {
        const latest = await load();
        if (ignore) return;
        setSaved(latest);
        setError("");
        if (latest.state === "running" || latest.state !== saved?.state ||
            latest.last_attempt_at !== saved?.last_attempt_at) refreshFeeds();
      } catch (failure) {
        if (!ignore) {
          setError(errorMessage(failure));
          timeout = setTimeout(refresh, 30000);
        }
      }
    }
    timeout = setTimeout(refresh, saved?.state === "running" ? 10000 : 60000);
    return () => { ignore = true; clearTimeout(timeout); };
  }, [saved, busy, load, refreshFeeds, errorMessage]);

  function change(patch) {
    setDraft({ ...values, ...patch });
    setMessage({});
  }

  async function submit(event) {
    event.preventDefault();
    if (!save || !draft || busy) return;
    setBusy(true);
    setMessage({});
    try {
      const { enabled, time, timezone, retries, revision } = draft;
      const result = await save({ enabled, time, timezone: timezone.trim(), retries, expected_revision: revision });
      setSaved(result);
      setDraft(null);
      setError("");
      setMessage({ success: "일정을 저장했습니다." });
    } catch (failure) {
      setMessage({ error: failure.status === 422 ? "실행 시각과 시간대를 확인하세요. 예시 시간대는 Asia/Seoul입니다." : errorMessage(failure) });
    } finally { setBusy(false); }
  }

  return <form className="feed-schedule" aria-label="자동 동기화 일정" onSubmit={submit}>
    {error && <div className="error" role="alert">동기화 일정을 불러오지 못했습니다. {error}</div>}
    {saved && <>
      <div className="schedule-fields">
        <label className="schedule-toggle"><input type="checkbox" checked={values.enabled} disabled={!save || busy}
          onChange={(event) => change({ enabled: event.target.checked })} />매일 자동 동기화</label>
        <label>실행 시각<input type="time" required value={values.time} disabled={!save || busy}
          onChange={(event) => change({ time: event.target.value })} /></label>
        <label>시간대<input type="text" list={zoneList} required maxLength={96} spellCheck={false}
          value={values.timezone} disabled={!save || busy} onChange={(event) => change({ timezone: event.target.value })} /></label>
        <datalist id={zoneList}>{zones.map((zone) => <option key={zone} value={zone} />)}</datalist>
        <label>실패 시 재시도<select value={values.retries} disabled={!save || busy}
          onChange={(event) => change({ retries: Number(event.target.value) })}>
          {[0, 1, 2, 3, 4, 5].map((n) => <option value={n} key={n}>{n ? `10분 간격 · ${n}회` : "재시도 안 함"}</option>)}
        </select></label>
        {save && <button type="submit" disabled={busy || !draft}>{busy ? "저장 중…" : "일정 저장"}</button>}
      </div>
      <span className="result-ok" aria-live="polite">{message.success}</span>
      {message.error && <div className="result-err" role="alert">{message.error}</div>}
      <ScheduleSummary saved={saved} />
    </>}
  </form>;
}
