import { useEffect, useRef, useState } from "react";
import { FormMessage } from "./form-controls";
import { SortableGrid } from "./ui-table";

const sizeLabel = (size) => size > 1048576 ? `${(size / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(size / 1024))} KB`;
const platforms = [
  ["linux", "Linux", "Debian/Ubuntu·RHEL 계열. Python 3.9 이상과 설치 시 sudo 권한이 필요합니다. 에이전트는 전용 비특권 계정으로 실행되며 IP·MAC 수집에는 iproute2(ip)가 필요합니다."],
  ["windows", "Windows Server", "관리자 PowerShell 5.1 이상이 필요합니다. 에이전트는 LOCAL SERVICE 예약 작업으로 60분마다 실행됩니다. .NET 설치 없이 실행할 수 있습니다."],
];

function AgentCard({ title, hint, agent, command }) {
  const commandRef = useRef(null);
  const clearTimer = useRef(null);
  const [copy, setCopy] = useState({});
  useEffect(() => () => clearTimeout(clearTimer.current), []);
  async function copyCommand() {
    try {
      await navigator.clipboard.writeText(command);
      setCopy({ label: "복사됨", status: "명령을 클립보드에 복사했습니다." });
    } catch (_) {
      const range = document.createRange();
      range.selectNodeContents(commandRef.current);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      setCopy({ label: "선택됨 — Ctrl+C", status: "복사하지 못해 명령을 선택해 두었습니다. Ctrl+C 로 복사하세요." });
    }
    clearTimeout(clearTimer.current);
    clearTimer.current = setTimeout(() => setCopy({}), 2500);
  }
  return <section className="panel">
    <h2>{title} <span className={`badge ${agent.available ? "ok" : "err"}`}>{agent.available ? "배포 가능" : "서버에 없음"}</span></h2>
    <p className="hint">{hint}</p>
    {agent.available && <dl className="kv">
      <dt>파일</dt><dd className="mono">{agent.file} ({sizeLabel(agent.size)})</dd>
      <dt>sha256</dt><dd className="mono" title={agent.sha256}>{agent.sha256}</dd>
    </dl>}
    {command ? <>
      <pre className="cmd" ref={commandRef}>{command}</pre>
      <div className="toolbar"><button className="primary" type="button" onClick={copyCommand}>{copy.label || "복사"}</button>
        <span className="muted" role="status">{copy.status}</span></div>
    </> : <div className="empty">이 서버에는 배포용 파일이 없습니다.</div>}
  </section>;
}

function RegistrationMonitor({ initialHosts, getHosts, columns }) {
  const known = useRef(initialHosts);
  const [fresh, setFresh] = useState(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let failures = 0;
    let stopped = false;
    let pending = false;
    async function poll() {
      if (pending) return;
      pending = true;
      try {
        const rows = await getHosts();
        if (stopped) return;
        if (known.current === null) known.current = new Set(rows.map((row) => row.host_id));
        failures = 0;
        setError("");
        setFresh(rows.filter((row) => !known.current.has(row.host_id)));
      } catch (failure) {
        failures++;
        if (stopped) return;
        setFresh((previous) => previous || []);
        if (failures >= 3) setError(`등록 대기 확인이 ${failures}회 연속 실패했습니다: ${failure.message} 서버 연결을 확인하세요(계속 다시 시도합니다).`);
      } finally { pending = false; }
    }
    poll();
    const interval = setInterval(poll, 5000);
    return () => { stopped = true; clearInterval(interval); };
  }, [getHosts]);
  if (!fresh) return null;
  return <section>
    {error && <div className="error" role="alert">{error}</div>}
    {fresh.length ? <SortableGrid frame={{ title: "방금 등록된 서버", icon: "hosts", countUnit: "대" }} columns={columns} rows={fresh} /> :
      <><h2><span className="pulse" />등록 대기 중… (5초마다 확인)</h2>
        <div className="muted">대상 서버에서 위 명령을 실행하면 첫 수집이 끝나는 즉시 여기에 나타납니다.</div></>}
  </section>;
}

export function Enrollment({ initialHosts, baseUrl, load, getHosts, columns, disabledReason, errorMessage }) {
  const [base, setBase] = useState(baseUrl);
  const [options, setOptions] = useState({ base_url: baseUrl, ca: false, include_token: false });
  const [data, setData] = useState(null);
  const [message, setMessage] = useState({ pending: "불러오는 중…" });
  useEffect(() => {
    let ignore = false;
    setMessage({ pending: "불러오는 중…" });
    load(options).then((result) => {
      if (ignore) return;
      setData(result);
      setMessage({});
    }).catch((failure) => {
      if (ignore) return;
      setData(null);
      setMessage({ error: errorMessage(failure) });
    });
    return () => { ignore = true; };
  }, [errorMessage, load, options]);

  const available = data && (data.agents.linux.available || data.agents.windows.available);
  function change(patch) {
    setOptions((previous) => {
      const next = { ...previous, base_url: base.trim(), ...patch };
      return Object.keys(next).every((key) => next[key] === previous[key]) ? previous : next;
    });
  }
  return <div>
    <h1>서버 등록</h1>
    <p className="muted">대상 서버에서 설치 명령을 실행하면 에이전트가 설치되고 첫 수집 후 등록됩니다.</p>
    <form className="toolbar" onSubmit={(event) => { event.preventDefault(); change({}); }}>
      <label htmlFor="enroll-base">서버 주소</label>
      <input id="enroll-base" type="text" value={base} size={40} title="대상 서버가 접근할 수 있는 이 서버의 주소"
        onChange={(event) => setBase(event.target.value)} onBlur={() => change({})} />
      <label><input type="checkbox" checked={options.ca} onChange={(event) => change({ ca: event.target.checked })} />사설 CA 사용</label>
      <label><input type="checkbox" checked={options.include_token} disabled={!!disabledReason} title={disabledReason}
        onChange={(event) => change({ include_token: event.target.checked })} />토큰 포함(관리자)</label>
    </form>
    {disabledReason && <p className="hint">'토큰 포함'은 {disabledReason}.</p>}
    <FormMessage message={message} />
    {data && !available && <div className="error" role="alert">이 서버에는 배포용 에이전트 파일이 하나도 없어 서버를 등록할 수 없습니다. 서버 관리자가 에이전트 디렉터리(SWINV_AGENT_DIR)를 확인해야 합니다.</div>}
    {data?.notes.length > 0 && <div className="notice">{data.notes.map((note) => <div key={note}>{note}</div>)}</div>}
    {data && options.include_token && !message.pending &&
      (data.token_included ? <div className="notice">이 명령에는 수집 전용 토큰이 포함됩니다. 터미널 기록이나 화면 공유에 남지 않도록 주의하세요.</div> :
        <div className="notice">서버에 설정된 수집 토큰이 없어 자리표시자(&lt;수집 토큰&gt;)로 남겼습니다.</div>)}
    {available && <><div className="enroll-grid">
      {platforms.map(([key, title, hint]) => <AgentCard key={key} title={title} hint={hint} agent={data.agents[key]}
        command={options.include_token === data.token_included || !data.token_included ? data.commands[key] : ""} />)}
    </div><RegistrationMonitor initialHosts={initialHosts} getHosts={getHosts} columns={columns} /></>}
  </div>;
}
