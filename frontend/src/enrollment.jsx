import { useEffect, useId, useRef, useState } from "react";
import { CopyButton, FormMessage } from "./form-controls";
import { CloneRepairSteps } from "./host-collection";
import { number } from "./labels";
import { usePolling } from "./polling";
import { adminOnlyReason, errMsg, isAdmin } from "./session";
import { SortableGrid } from "./ui-table";

const sizeLabel = (size) => size > 1048576 ? `${(size / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(size / 1024))} KB`;
const platforms = [
  ["linux", "Linux", "Debian/Ubuntu·RHEL 계열. Python 3.9 이상과 설치 시 sudo 권한이 필요합니다. 에이전트는 전용 비특권 계정으로 실행되며 IP·MAC 수집에는 iproute2(ip)가 필요합니다."],
  ["windows", "Windows Server", "관리자 PowerShell 5.1 이상이 필요합니다. 에이전트는 LOCAL SERVICE 예약 작업으로 60분마다 실행됩니다. .NET 설치 없이 실행할 수 있습니다."],
];

// 서버가 만든 명령에서 사람이 실제 경로로 바꿔야 하는 자리.
const PLACEHOLDER = /(\/path\/to\/[\w.-]+|C:\\path\\to\\[\w.-]+)/;
const placeholderFile = (path) => path.endsWith("ca.pem") ? "사설 CA 인증서 파일입니다. 명령을 실행하는 계정이 읽을 수 있어야 합니다."
  : "등록 토큰을 저장한 파일입니다.";

function Command({ text, commandRef }) {
  const parts = text.split(PLACEHOLDER); // 홀수 번째가 바꿀 경로다
  const placeholders = parts.filter((_, index) => index % 2);
  return <>
    <pre className="cmd" ref={commandRef}>{parts.map((part, index) => index % 2 ? <mark key={index}>{part}</mark> : part)}</pre>
    {placeholders.length > 0 && <div className="hint placeholders">실행하기 전에 명령 뒤쪽에 표시한 경로를 실제 경로로 바꾸세요.
      <ul>{placeholders.map((path) => <li key={path}><code>{path}</code> {placeholderFile(path)}</li>)}</ul>
    </div>}
  </>;
}

function AgentCard({ title, hint, agent, command, waiting }) {
  const commandRef = useRef(null);
  return <section className="panel">
    <h2>{title} <span className={`badge ${agent.available ? "ok" : "err"}`}>{agent.available ? "배포 가능" : "서버에 없음"}</span></h2>
    <p className="hint">{hint}</p>
    {agent.available && <dl className="kv">
      <dt>파일</dt><dd className="mono">{agent.file} ({sizeLabel(agent.size)})</dd>
      <dt>sha256</dt><dd className="mono" title={agent.sha256}>{agent.sha256}</dd>
      <dt>설치 스크립트 SHA-256</dt><dd className="mono" title={agent.installer_sha256}>{agent.installer_sha256}</dd>
    </dl>}
    {command ? <>
      <Command text={command} commandRef={commandRef} />
      <div className="toolbar"><CopyButton className="primary" key={command} text={command} label="복사" source={commandRef} disabled={waiting} /></div>
    </> : <div className="empty">이 서버에는 배포용 파일이 없습니다.</div>}
  </section>;
}

function Guide() {
  const heading = useId();
  return <section className="panel enroll-guide" aria-labelledby={heading}>
    <h2 id={heading}>등록 순서</h2>
    <ol>
      <li>{isAdmin() ? <><a href="#/tokens">API 토큰</a>에서 호스트를 지정하지 않은 수집 토큰(등록 토큰)을 발급합니다. 토큰 하나로 여러 서버를 등록할 수 있습니다.</>
        : "관리자에게 등록 토큰을 요청합니다. 토큰 하나로 여러 서버를 등록할 수 있습니다."}</li>
      <li>대상 서버에 토큰 한 줄만 든 파일을 만듭니다. 관리자(Linux 는 root)만 읽을 수 있게 하고, 설치가 끝나면 지웁니다.</li>
      <li>아래 명령을 복사해 표시한 경로를 실제 경로로 바꾼 뒤 대상 서버에서 실행합니다.</li>
    </ol>
    <p>설치하면서 등록 토큰을 그 서버만 쓸 수 있는 수집 토큰으로 바꿔 저장합니다. 바꾼 토큰은 만료되지 않고 회수할 때까지 쓰며, 등록 토큰은 대상 서버에 남기지 않습니다.</p>
    <details>
      <summary>이미 등록한 서버에 다시 설치하려면</summary>
      <ul>
        <li><strong>에이전트를 새 버전으로 바꿀 때</strong> 아래 명령을 새로 복사해 <code>--token-file /path/to/ingest-token</code>(Windows 는{" "}
          <code>{"-TokenFile 'C:\\path\\to\\ingest-token'"}</code>)을 빼고 실행합니다. 저장된 수집 토큰을 그대로 쓰므로 등록 토큰이 필요 없습니다.</li>
        <li><strong>“이미 등록된 서버입니다”로 끝날 때</strong> 서버에 저장된 토큰을 잃은 경우입니다(예: 설정까지 지우고 다시 설치).
          관리자가 API 토큰 화면에서 이 서버의 수집 토큰을 회수한 뒤 다시 실행합니다. 회수하면 다시 등록할 때까지 이 서버의 수집이 멈춥니다.</li>
        <li><strong>복제한 VM 일 때</strong> 토큰을 회수하지 마세요. 원본과 식별자가 같아서 원본의 수집이 멈춥니다. 복제한 서버의 식별자를 먼저 새로 만듭니다.
          <CloneRepairSteps /></li>
      </ul>
      <p>전에 수집한 적이 있는 서버는 ‘방금 등록한 서버’에 나타나지 않습니다. 호스트 화면에서 마지막 수집 시각을 확인하세요.</p>
    </details>
  </section>;
}

const POLL_MS = 5000;

function RegistrationMonitor({ initial = { total: 0, hosts: [] }, newcomers, columns }) {
  const failures = useRef(0);
  const [found, setFound] = useState(initial);
  const [error, setError] = useState("");
  usePolling(async () => {
    try {
      setFound(await newcomers());
      failures.current = 0;
      setError("");
    } catch (failure) {
      failures.current++;
      if (failures.current >= 3) setError(errMsg(failure));
    }
  }, POLL_MS);
  const { total, hosts } = found;
  return <>
    <p className="sr-only" role="status">{total > 0 && `서버 ${number(total)}대가 등록됐습니다.`}</p>
    {error && <div className="error" role="alert">등록된 서버를 확인하지 못했습니다. {error} {POLL_MS / 1000}초마다 다시 확인합니다.</div>}
    {total ? <SortableGrid frame={{ title: "방금 등록한 서버", icon: "hosts", count: total, countUnit: "대" }} columns={columns} rows={hosts}
      footer={total > hosts.length && <p className="table-note">최근 {hosts.length}대만 보여 줍니다. 나머지는 호스트 화면에서 확인하세요.</p>} />
      : <section><h2><span className="pulse" />등록 대기 중…</h2>
        <p className="muted">{POLL_MS / 1000}초마다 확인합니다. 대상 서버에서 명령을 실행하면 첫 수집이 끝나는 대로 여기에 나타납니다.
          명령이 끝났는데도 나타나지 않으면 대상 서버에서 <code>systemctl status swinventory.service</code>(Windows 는 <code>C:\ProgramData\swinventory\logs\agent.log</code>)를 확인하세요.</p>
      </section>}
  </>;
}

const loadError = (failure) => failure.status === 422
  ? "서버 주소를 https://inventory.example.com 처럼 https 로 시작하는 주소로 고치세요. 공백·ID·비밀번호·쿼리는 넣을 수 없습니다. 처음에 채워지는 주소는 서버 설정 SWINV_PUBLIC_URL 로 정합니다."
  : errMsg(failure, "명령을 만들지 못했습니다");

export function Enrollment({ found, load, newcomers, columns }) {
  const disabledReason = adminOnlyReason();
  const [base, setBase] = useState(null);
  const [options, setOptions] = useState({ base_url: "", ca: false, include_token: false });
  const [answer, setAnswer] = useState({ data: null }); // 답과 그 답을 물은 조건
  useEffect(() => {
    let ignore = false;
    const settle = (result) => { if (!ignore) setAnswer({ ...result, options }); };
    load(options).then((data) => settle({ data }), (failure) => settle({ data: null, error: loadError(failure) }));
    return () => { ignore = true; };
  }, [load, options]);
  const { data, error } = answer;
  const asking = answer.options !== options; // 앞의 조건으로 받은 답은 지금 고른 것의 답이 아니다

  const available = data && (data.agents.linux.available || data.agents.windows.available);
  // again: 고른 것이 그대로여도 다시 묻는다.
  function change(patch, again = false) {
    setOptions((previous) => {
      const next = { ...previous, base_url: base?.trim() ?? previous.base_url, ...patch };
      return !again && Object.keys(next).every((key) => next[key] === previous[key]) ? previous : next;
    });
    if (!base?.trim()) setBase(null); // 비우면 서버가 정한 주소를 쓴다. 칸에도 그 주소를 다시 보인다
  }
  return <div>
    <h1>서버 등록</h1>
    <p className="muted">대상 서버에서 설치 명령을 실행하면 에이전트가 설치되고, 첫 수집이 끝나면 서버가 등록됩니다.</p>
    <form className="toolbar" onSubmit={(event) => { event.preventDefault(); change({}, true); }}>
      <label htmlFor="enroll-base">서버 주소</label>
      <input id="enroll-base" type="text" value={base ?? data?.base_url ?? ""} size={40} placeholder="https://inventory.example.com"
        title="대상 서버가 접근할 수 있는 이 서버의 주소"
        onChange={(event) => setBase(event.target.value)} onBlur={() => change({})} />
      <label><input type="checkbox" checked={options.ca} onChange={(event) => change({ ca: event.target.checked })} />사설 CA 사용</label>
      <label><input type="checkbox" checked={options.include_token} disabled={!!disabledReason} title={disabledReason}
        onChange={(event) => change({ include_token: event.target.checked })} />등록 토큰 조회(관리자)</label>
      <FormMessage message={asking ? { pending: "불러오는 중…" } : { error }} />
      {!asking && error && <button type="submit">다시 시도</button>}
    </form>
    {data && !available && <div className="error" role="alert">이 서버에는 배포용 에이전트 파일이 하나도 없어 서버를 등록할 수 없습니다. 서버 관리자가 에이전트 디렉터리(SWINV_AGENT_DIR)를 확인해야 합니다.</div>}
    {data?.notes.length > 0 && <div className="notice">{data.notes.map((note) => <div key={note}>{note}</div>)}</div>}
    {data && options.include_token && !asking && (data.ingest_token ? <>
      <div className="toolbar">
        <CopyButton text={data.ingest_token} label="등록 토큰 복사" failed="복사하지 못했습니다. API 토큰 화면에서 새 등록 토큰을 발급하세요." />
      </div>
      <p className="hint">서버 설정(SWINV_INGEST_TOKENS)에 적힌 토큰입니다. 조회한 사람과 시각이 감사 기록에 남습니다.</p>
    </> : <div className="notice">서버 설정(SWINV_INGEST_TOKENS)에 등록 토큰이 없습니다. <a href="#/tokens">API 토큰</a>에서 발급하세요.</div>)}
    {available && <><Guide /><div className="enroll-grid">
      {platforms.map(([key, title, hint]) => <AgentCard key={key} title={title} hint={hint} agent={data.agents[key]}
        command={data.commands[key]} waiting={asking} />)}
    </div><RegistrationMonitor initial={found} newcomers={newcomers} columns={columns} /></>}
  </div>;
}
