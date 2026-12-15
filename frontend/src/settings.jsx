import { useId, useLayoutEffect, useRef, useState } from "react";
import { FormField, FormMessage } from "./form-controls";
import { FeedSchedule } from "./feed-schedule";
import { FeedStatus, FeedSyncButton } from "./vulnerabilities";

const families = { "*": "* 전체(기본)", debian: "Debian / Ubuntu", rhel: "RHEL 계열", windows: "Windows" };

function KernelPolicy({ initial, save, disabledReason, errorMessage }) {
  const [rules, setRules] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState({});
  const disabled = !!disabledReason || busy;
  function update(index, patch) {
    setRules((previous) => previous.map((rule, position) => position === index ? { ...rule, ...patch } : rule));
  }
  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setMessage({ pending: "저장 중…" });
    try {
      const result = await save(rules.map((rule) => ({ os_family: rule.os_family, min_kernel: rule.min_kernel.trim() })));
      setRules(result.rules);
      setMessage({ success: result.rules.length ? `저장했습니다. 현재 하한선 미달 호스트: ${result.noncompliant}대`
        : "저장했습니다. 하한선이 해제됐습니다." });
    } catch (error) { setMessage({ error: errorMessage(error) }); }
    finally { setBusy(false); }
  }
  return <div>
    <h2>커널 하한선</h2>
    <form className="panel" onSubmit={submit}>
      <p className="hint">실행 중 커널을 OS 계열별 하한선과 비교합니다. 계열 규칙이 전체 규칙보다 우선하며 저장 즉시 반영됩니다.</p>
      <div className="rules">
        {!rules.length && <div className="muted">하한선이 없습니다. 규칙을 추가하면 하한선보다 낮은 호스트가 ‘미달’로 표시됩니다.</div>}
        {rules.map((rule, index) => <div className="rule" key={index}>
          <select aria-label={`규칙 ${index + 1} OS 계열`} value={rule.os_family} disabled={disabled} title={disabledReason}
            onChange={(event) => update(index, { os_family: event.target.value })}>
            {Object.entries(families).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
          </select>
          <input type="text" aria-label={`규칙 ${index + 1} 최소 커널`} placeholder="최소 커널 (예: 5.15.0-100)"
            value={rule.min_kernel} disabled={disabled} title={disabledReason}
            onChange={(event) => update(index, { min_kernel: event.target.value })} />
          <button type="button" aria-label={`규칙 ${index + 1} 삭제`} disabled={disabled} title={disabledReason}
            onClick={() => setRules((previous) => previous.filter((_, position) => position !== index))}>삭제</button>
        </div>)}
      </div>
      <div className="toolbar">
        <button type="button" disabled={disabled} title={disabledReason} onClick={() => {
          const family = ["debian", "rhel", "windows", "*"].find((key) => rules.every((rule) => rule.os_family !== key));
          setRules([...rules, { os_family: family || "*", min_kernel: "" }]);
        }}>+ 규칙 추가</button>
        <button type="submit" className="primary" disabled={disabled} title={disabledReason}>저장</button>
        <FormMessage message={message} />
      </div>
    </form>
  </div>;
}

const headerName = /^[!#$%&'*+\-.^_\x60|~0-9A-Za-z]+$/;
const reserved = new Set(["accept", "connection", "content-length", "content-type", "expect", "host", "keep-alive",
  "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"]);
const normalized = (name) => name.trim().toLowerCase();

function originOf(value) {
  try { return new URL(value.trim()).origin; } catch (_) { return ""; }
}

function headerError(rows) {
  const seen = new Set();
  for (const row of rows) {
    const name = row.name.trim();
    const key = normalized(name);
    let text = "";
    if (!name) text = "헤더 이름을 입력하세요.";
    else if (name !== row.name) text = "헤더 이름 앞뒤에 공백을 넣을 수 없습니다.";
    else if (name.length > 128 || !headerName.test(name)) text = "공백 없이 영문·숫자와 HTTP 헤더에 허용된 기호를 입력하세요.";
    else if (reserved.has(key)) text = "요청 전송에 예약된 헤더 이름은 사용할 수 없습니다.";
    else if (seen.has(key)) text = "헤더 이름은 대소문자를 구분하지 않고 중복할 수 없습니다.";
    if (text) return { row: row.id, field: "name", text, message: "헤더 이름을 확인하세요." };
    seen.add(key);
    if (row.saved && key !== normalized(row.original) && !row.value) {
      return { row: row.id, field: "value", text: "저장된 비밀값은 다른 헤더 이름으로 이동할 수 없습니다. 새 이름에 사용할 값을 입력하세요.",
        message: "헤더 이름을 바꾼 행에는 새 값을 입력해야 합니다." };
    }
  }
  return null;
}

function initialHeaders(headers) {
  return (headers || []).map((item, id) => ({ id, name: item.name, original: item.name, value: "", saved: item.has_value === true }));
}

function HeaderRow({ row, index, error, busy, update, remove }) {
  const id = useId();
  const name = useRef(null);
  const secret = useRef(null);
  useLayoutEffect(() => {
    if (error?.field === "name") name.current.focus();
    if (error?.field === "value") secret.current.focus();
  }, [error]);
  return <div className="ai-header-row">
    <div className="ai-header-fields">
      <div className="ai-header-field">
        <label htmlFor={`${id}-name`}>헤더 이름</label>
        <input ref={name} id={`${id}-name`} name={`header-name-${row.id}`} type="text" autoComplete="off" spellCheck={false}
          maxLength={128} value={row.name} placeholder="예: X-Organization-Key" disabled={busy}
          aria-invalid={error?.field === "name" || undefined} aria-describedby={`${id}-name-hint ${id}-name-error`}
          onChange={(event) => update({ name: event.target.value })} />
        <div className="field-error" id={`${id}-name-error`} role="alert">{error?.field === "name" && error.text}</div>
        <span className="hint" id={`${id}-name-hint`}>공백 없이 헤더 이름을 입력하세요.</span>
      </div>
      <div className="ai-header-field">
        <label htmlFor={`${id}-value`}>헤더 값</label>
        <input ref={secret} id={`${id}-value`} type="password" autoComplete="new-password" spellCheck={false}
          maxLength={4096} value={row.value} disabled={busy}
          placeholder={row.saved ? "저장된 값 유지 — 교체할 때만 입력" : "헤더 값"}
          aria-invalid={error?.field === "value" || undefined} aria-describedby={`${id}-value-hint ${id}-value-error`}
          onChange={(event) => update({ value: event.target.value })} />
        <div className="field-error" id={`${id}-value-error`} role="alert">{error?.field === "value" && error.text}</div>
        <span className="hint" id={`${id}-value-hint`}>{row.saved ? "비워두면 같은 이름의 저장값을 유지합니다." : "빈 값도 저장할 수 있습니다."}</span>
      </div>
    </div>
    <div className="ai-header-actions">
      <span className="ai-header-state">{row.saved ? "저장됨 · 값은 다시 표시되지 않습니다" : "값 미설정"}</span>
      <button className="danger" type="button" disabled={busy} aria-label={`${row.name.trim() || `추가 헤더 ${index + 1}`} 삭제`} onClick={remove}>삭제</button>
    </div>
  </div>;
}

function AiSettings({ config, save, test, errorMessage }) {
  const [base, setBase] = useState(config.base_url || "");
  const [savedBase, setSavedBase] = useState(base);
  const [hasKey, setHasKey] = useState(config.has_api_key);
  const [secret, setSecret] = useState("");
  const [clearKey, setClearKey] = useState(false);
  const [headers, setHeaders] = useState(() => initialHeaders(config.extra_headers));
  const [auth, setAuth] = useState(config.auth_header || "");
  const [busy, setBusy] = useState(false);
  const [testing, setTesting] = useState(false);
  const [invalid, setInvalid] = useState(null);
  const [message, setMessage] = useState({});
  const nextId = useRef(headers.length);
  const formRef = useRef(null);
  const focusHeader = useRef(null);
  const names = new Map();
  for (const row of headers) {
    const key = normalized(row.name);
    if (key && !names.has(key)) names.set(key, row.name.trim());
  }
  const selected = names.get(normalized(auth)) || "";
  const originChanged = savedBase && base.trim() && originOf(savedBase) !== originOf(base)
    && headers.some((row) => row.saved && !row.value);
  useLayoutEffect(() => {
    if (focusHeader.current === null) return;
    formRef.current.elements.namedItem(`header-name-${focusHeader.current}`)?.focus();
    focusHeader.current = null;
  }, [headers]);
  function updateHeaders(rows) {
    setHeaders(rows);
    if (auth && !rows.some((row) => normalized(row.name) === normalized(auth))) setAuth("");
    setInvalid(null);
    setMessage({});
  }

  async function submit(event) {
    event.preventDefault();
    if (busy) return;
    const problem = headerError(headers);
    if (problem) {
      setInvalid(problem);
      setMessage({ error: problem.message });
      return;
    }
    const values = new FormData(event.currentTarget);
    const payload = {
      base_url: base.trim(), model: values.get("model").trim(), trust_zone: values.get("zone"),
      api_key: secret || null, clear_api_key: clearKey,
      verify_ssl: values.get("verify") === "off" ? false : null, ca_file: values.get("ca").trim() || null,
      timeout: Number(values.get("timeout")), max_tokens: Number(values.get("max_tokens")), auth_header: selected || null,
      extra_headers: headers.map((row) => ({ name: row.name.trim(), value: row.value || (row.saved ? null : "") })),
    };
    setBusy(true);
    setInvalid(null);
    setMessage({ pending: "저장 중…" });
    try {
      const saved = await save(payload);
      setSecret("");
      setClearKey(false);
      setHasKey(saved.has_api_key);
      setSavedBase(saved.base_url || payload.base_url);
      if (Array.isArray(saved.extra_headers)) {
        setHeaders(initialHeaders(saved.extra_headers));
        nextId.current = saved.extra_headers.length;
        setAuth(saved.auth_header || "");
      }
      setMessage({ success: "저장했습니다. 비밀 입력란은 비웠습니다. 연결 테스트는 저장된 설정을 사용합니다." });
    } catch (failure) { setMessage({ error: errorMessage(failure) }); }
    finally { setBusy(false); }
  }

  async function testConnection() {
    setTesting(true);
    setMessage({ pending: "테스트 중…" });
    try {
      const result = await test();
      setMessage(result.ok ? { success: `연결 성공 — 모델 ${result.model}, ${result.latency_ms}ms` } : { error: `연결 실패: ${result.error}` });
    } catch (failure) { setMessage({ error: errorMessage(failure) }); }
    finally { setTesting(false); }
  }

  return <div><h2>AI 연결 (OpenAI 호환 API)</h2><form className="panel" onSubmit={submit} ref={formRef} noValidate>
    <p className="hint">API 키를 교체할 때만 입력하세요. 저장된 값은 암호화됩니다.</p>
    <div className="form">
      <h3 className="form-section full">모델 및 엔드포인트</h3>
      <FormField label="엔드포인트(base_url)"><input type="text" value={base} placeholder="https://llm.corp.example/v1"
        onChange={(event) => setBase(event.target.value)} /></FormField>
      <FormField label="모델"><input type="text" name="model" defaultValue={config.model || ""} placeholder="모델명 (예: gpt-oss)" /></FormField>
      <FormField label="신뢰 영역"><select name="zone" defaultValue={config.trust_zone || "internal"}>
        <option value="internal">internal — 사내 게이트웨이</option><option value="external">external — 외부 서비스(https 필수)</option>
      </select></FormField>
      <h3 className="form-section full">인증 및 TLS</h3>
      <FormField label="API 키"><input type="password" autoComplete="off" value={secret}
        placeholder={hasKey ? `저장됨(${config.api_key_source === "env" ? "환경변수 OPENAI_API_KEY" : "설정"}) — 바꾸려면 입력`
          : "API 키 (사내 게이트웨이는 비워도 됨)"} onChange={(event) => setSecret(event.target.value)} /></FormField>
      <FormField label="저장된 키 삭제" hint="체크하고 저장하면 저장된 API 키를 지웁니다."><input type="checkbox" checked={clearKey}
        onChange={(event) => setClearKey(event.target.checked)} /></FormField>
      <FormField label="TLS 검증"><select name="verify" defaultValue={config.verify_ssl === false ? "off" : "default"}>
        <option value="default">검증함(기본)</option><option value="off">검증 안 함 — 자가서명 사내 게이트웨이 전용</option>
      </select></FormField>
      <FormField label="사설 CA 파일"><input name="ca" type="text" defaultValue={config.ca_file || ""} placeholder="사설 CA 번들 경로" /></FormField>
      <h3 className="form-section full">요청 한도</h3>
      <FormField label="타임아웃(초)"><input name="timeout" type="number" defaultValue={config.timeout ?? 120} min={1} max={600} /></FormField>
      <FormField label="최대 출력 토큰"><input name="max_tokens" type="number" defaultValue={config.max_tokens ?? 4000} min={256} max={16000} /></FormField>
      <section className="ai-extra-headers full" aria-labelledby="ai-extra-headers-title">
        <div className="ai-extra-heading">
          <div><h3 id="ai-extra-headers-title">추가 HTTP 헤더</h3>
            <p className="hint">프록시·사내 게이트웨이용 헤더를 최대 32개까지 설정합니다. 값은 암호화 저장되며 다시 표시되지 않습니다.</p></div>
          <button type="button" disabled={busy} onClick={() => {
            if (headers.length >= 32) { setMessage({ error: "추가 HTTP 헤더는 최대 32개까지 설정할 수 있습니다." }); return; }
            const id = nextId.current++;
            focusHeader.current = id;
            updateHeaders([...headers, { id, name: "", original: "", value: "", saved: false }]);
          }}>+ 헤더 추가</button>
        </div>
        <div className="ai-header-list" aria-label="추가 HTTP 헤더 목록">
          {headers.map((row, index) => <HeaderRow key={row.id} row={row} index={index} busy={busy}
            error={invalid?.row === row.id ? invalid : undefined}
            update={(patch) => updateHeaders(headers.map((item) => item.id === row.id ? { ...item, ...patch } : item))}
            remove={() => updateHeaders(headers.filter((item) => item.id !== row.id))} />)}
        </div>
        <div className="ai-auth-row"><label htmlFor="ai-auth-header">사용자 인증 헤더</label>
          <select id="ai-auth-header" value={selected} disabled={busy} onChange={(event) => { setAuth(event.target.value); setMessage({}); }}>
            <option value="">사용 안 함</option>{[...names.entries()].map(([key, label]) => <option key={key} value={label}>{label}</option>)}
          </select>
        </div>
        <p className="hint">외부 엔드포인트는 API 키 또는 선택한 인증 헤더 값이 필요합니다. 추가 Authorization 헤더는 API 키와 함께 사용할 수 없습니다.</p>
        <p className="notice ai-origin-notice" role="status" hidden={!originChanged}>엔드포인트의 scheme·호스트·포트가 바뀌었습니다. 저장된 헤더 비밀값은 새 주소로 옮기지 않으므로, 유지할 각 행에 새 값을 입력하거나 해당 행을 삭제하세요.</p>
      </section>
    </div>
    <p className="hint">외부 엔드포인트는 HTTPS와 TLS 검증이 필요합니다. 엔드포인트 URL에 자격증명을 넣을 수 없습니다.</p>
    <p className="hint">연결 테스트는 현재 저장된 설정만 사용합니다. 변경사항은 먼저 저장하세요.</p>
    <div className="toolbar">
      <button className="primary" type="submit" disabled={busy || testing}>저장</button>
      <button type="button" disabled={busy || testing} onClick={testConnection}>연결 테스트</button>
      <FormMessage message={message} />
    </div>
  </form></div>;
}

function VulnerabilityFeedSettings({ initial, load, sync, time, schedule, errorMessage }) {
  const [feeds, setFeeds] = useState(initial.feeds);
  const [loadError, setLoadError] = useState(initial.error);
  const [message, setMessage] = useState({});
  const heading = useId();
  async function refresh() {
    try {
      setFeeds(await load());
      setLoadError("");
    } catch (failure) { setLoadError(errorMessage(failure)); }
  }
  return <div role="region" aria-labelledby={heading}>
    <h2 id={heading}>취약점 피드</h2>
    <div className="panel">
      <p className="hint">Linux 커널·OS 패키지, 프로젝트 라이브러리, Windows 빌드와 설치 프로그램을 자동으로 대조합니다. OSV 조회 시 대상 패키지의 생태계·이름·버전을 외부로 전송합니다.</p>
      <FeedSchedule {...schedule} refreshFeeds={refresh} errorMessage={errorMessage} />
      <div className="form-actions">
        <FeedSyncButton sync={sync} refresh={refresh} errorMessage={errorMessage}
          notify={(text, role) => setMessage(role === "alert" ? { error: text } : { success: text })} />
        <FormMessage message={message} />
      </div>
      {!sync && <p className="hint">개인 관리자 계정으로 로그인하면 동기화할 수 있습니다.</p>}
      {loadError ? <p className="error" role="alert">피드 상태를 불러오지 못했습니다. {loadError}</p>
        : <FeedStatus feeds={feeds} time={time} />}
    </div>
  </div>;
}

export function Settings({ section, rules, ai, savePolicy, saveAi, testAi, feedSettings, disabledReason, errorMessage }) {
  return <div className="settings-page"><div className="page-heading"><h1>설정</h1></div>
    {disabledReason && <p className="hint admin-note">조회 권한으로 접속했습니다. 변경·삭제·생성은 {disabledReason}.</p>}
    {section === "general" && <KernelPolicy initial={rules} save={savePolicy} disabledReason={disabledReason} errorMessage={errorMessage} />}
    {section === "feeds" && <VulnerabilityFeedSettings {...feedSettings} errorMessage={errorMessage} />}
    {ai && <AiSettings config={ai} save={saveAi} test={testAi} errorMessage={errorMessage} />}
  </div>;
}
