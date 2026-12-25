import { useId, useRef, useState } from "react";
import { FormField, FormMessage } from "./form-controls";
import { errMsg } from "./session";

const MAX_TIMEOUT = 600;
const [MIN_TOKENS, MAX_TOKENS] = [256, 128_000];
const MAX_HEADERS = 32;
const HEADER_NAME = /^[!#$%&'*+\-.^_\x60|~0-9A-Za-z]+$/;
const UNSENDABLE = /[^\t\x20-\x7e\x80-\xff]/;
const RESERVED = new Set(["accept", "connection", "content-length", "content-type", "expect", "host", "keep-alive",
  "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"]);
const KEY_IN_USE = { settings: "저장된 키 사용 중 — 바꿀 때만 입력", env: "환경변수의 키 사용 중 — 다른 키를 쓰려면 입력" };
const normalized = (name) => name.trim().toLowerCase();

const toValues = (config) => ({
  base_url: config.base_url || "", model: config.model || "", trust_zone: config.trust_zone || "internal",
  api_key: "", clear_api_key: false, verify: config.verify_ssl === false ? "off" : "default", ca_file: config.ca_file || "",
  timeout: String(config.timeout ?? 120), max_tokens: String(config.max_tokens ?? 4000), auth_header: config.auth_header || "",
});
const toRows = (config) => (config.extra_headers || []).map(({ name, has_value }, id) => ({ id, name, original: name, value: "", saved: has_value }));

// 이 화면의 형식 오류는 비밀값이 섞일 수 있어 서버가 까닭을 알려 주지 않는다. 그래서 보내기 전에 칸을 짚어 준다.
function wrongValue({ model, api_key, timeout, max_tokens }) {
  if (!model.trim()) return { name: "model", text: "모델 이름을 입력하세요." };
  if (api_key.trim().length > 500) return { name: "api_key", text: "API 키는 500자까지 넣을 수 있습니다. 발급받은 값인지 확인하세요." };
  if (!(Number(timeout) > 0 && Number(timeout) <= MAX_TIMEOUT)) return { name: "timeout", text: `1에서 ${MAX_TIMEOUT} 사이의 초를 입력하세요.` };
  const tokens = Number(max_tokens);
  if (!Number.isInteger(tokens) || tokens < MIN_TOKENS || tokens > MAX_TOKENS) {
    return { name: "max_tokens", text: `${MIN_TOKENS}에서 ${MAX_TOKENS.toLocaleString("en-US")} 사이의 정수를 입력하세요.` };
  }
  return null;
}

function wrongHeader(rows) {
  const seen = new Set();
  for (const row of rows) {
    const name = row.name.trim();
    const key = normalized(name);
    let text = "";
    if (!name) text = "헤더 이름을 입력하세요.";
    else if (name !== row.name) text = "헤더 이름 앞뒤에 공백을 넣을 수 없습니다.";
    else if (!HEADER_NAME.test(name)) text = "공백 없이 영문·숫자와 HTTP 헤더에 허용된 기호를 입력하세요.";
    else if (RESERVED.has(key)) text = "요청 전송에 예약된 헤더 이름은 사용할 수 없습니다.";
    else if (seen.has(key)) text = "헤더 이름은 대소문자를 구분하지 않고 중복할 수 없습니다.";
    if (text) return { name: `header-name-${row.id}`, text };
    seen.add(key);
    if (UNSENDABLE.test(row.value)) text = "한글처럼 보낼 수 없는 글자가 있습니다. 영문·숫자·기호로 입력하세요.";
    else if (row.value.length > 4096) text = "헤더 값은 4,096자까지 넣을 수 있습니다.";
    else if (row.saved && key !== normalized(row.original) && !row.value) {
      text = "저장된 비밀값은 다른 헤더 이름으로 이동할 수 없습니다. 새 이름에 사용할 값을 입력하세요.";
    }
    if (text) return { name: `header-value-${row.id}`, text };
  }
  return null;
}

function originOf(address) {
  try { return new URL(address.trim()).origin; } catch { return ""; }
}
// 서버는 저장된 비밀값을 다른 서버로 옮기지 않는다. 저장하기 전에 무엇을 다시 넣어야 하는지 알린다.
function leftBehind(saved, values, rows) {
  const next = originOf(values.base_url);
  if (!saved.base_url || !next || next === originOf(saved.base_url)) return [];
  const key = saved.api_key_source === "settings" && !values.api_key.trim() && !values.clear_api_key;
  return [...(key ? ["API 키"] : []), ...rows.filter((row) => row.saved && !row.value).map((row) => row.original)];
}

function HeaderField({ label, hint, error, ...input }) {
  const id = useId();
  return <div className="ai-header-field">
    <label htmlFor={id}>{label}</label>
    <input {...input} id={id} spellCheck={false} aria-invalid={!!error || undefined} aria-describedby={`${id}-hint ${id}-error`} />
    <div className="field-error" id={`${id}-error`} role="alert">{error}</div>
    <span className="hint" id={`${id}-hint`}>{hint}</span>
  </div>;
}

function HeaderRow({ row, index, invalid, busy, autoFocus, update, remove }) {
  const errorAt = (name) => (invalid?.name === name ? invalid.text : undefined);
  const [name, value] = [`header-name-${row.id}`, `header-value-${row.id}`];
  return <div className="ai-header-row">
    <div className="ai-header-fields">
      <HeaderField label="헤더 이름" hint="공백 없이 헤더 이름을 입력하세요." error={errorAt(name)} name={name} type="text" autoComplete="off"
        maxLength={128} placeholder="예: X-Organization-Key" autoFocus={autoFocus} disabled={busy} value={row.name}
        onChange={(event) => update({ name: event.target.value })} />
      <HeaderField label="헤더 값" hint={row.saved ? "비워두면 같은 이름의 저장값을 유지합니다." : "빈 값도 저장할 수 있습니다."} error={errorAt(value)}
        name={value} type="password" autoComplete="new-password" placeholder={row.saved ? "저장된 값 유지 — 교체할 때만 입력" : "헤더 값"}
        disabled={busy} value={row.value} onChange={(event) => update({ value: event.target.value })} />
    </div>
    <div className="ai-header-actions">
      <span className="ai-header-state">{row.saved ? "저장됨 · 값은 다시 표시되지 않습니다" : "값 미설정"}</span>
      <button className="danger" type="button" disabled={busy} aria-label={`${row.name.trim() || `추가 헤더 ${index + 1}`} 삭제`} onClick={remove}>삭제</button>
    </div>
  </div>;
}

const TestResult = ({ model, latency_ms, warning }) => <>연결 성공 — 모델 {model}, {(latency_ms / 1000).toFixed(1)}초
  {warning && <span className="notice ai-test-warning">{warning}</span>}</>;

export function AiSettings({ initial, load, save, test }) {
  const [saved, setSaved] = useState(initial);
  const [values, setValues] = useState(() => toValues(initial));
  const [rows, setRows] = useState(() => toRows(initial));
  const [added, setAdded] = useState();
  const [invalid, setInvalid] = useState(null);
  const [busy, setBusy] = useState(false);
  const [testing, setTesting] = useState(false);
  const [outdated, setOutdated] = useState(false);
  const [message, setMessage] = useState({});
  const nextId = useRef(rows.length);

  const names = new Map();
  for (const row of rows) if (row.name.trim() && !names.has(normalized(row.name))) names.set(normalized(row.name), row.name.trim());
  const authHeader = names.get(normalized(values.auth_header)) || "";
  const retype = leftBehind(saved, values, rows);

  function show(config) {
    const next = toRows(config);
    setSaved(config);
    setValues(toValues(config));
    setRows(next);
    nextId.current = next.length;
    setOutdated(false);
  }
  // 서버가 거절한 까닭과 기다리는 일은 고치는 동안에도 남겨 둔다
  function touched() {
    setMessage(({ error, pending }) => (invalid ? {} : { error, pending }));
    setInvalid(null);
  }
  function edit(patch) { setValues({ ...values, ...patch }); touched(); }
  function editRows(next) { setRows(next); touched(); }
  const errorAt = (name) => (invalid?.name === name ? invalid.text : undefined);
  const bind = (name) => ({ name, value: values[name], disabled: busy, onChange: (event) => edit({ [name]: event.target.value }) });

  async function submit(event) {
    event.preventDefault();
    if (busy) return;
    const wrong = wrongValue(values) || wrongHeader(rows);
    if (wrong) {
      setInvalid(wrong);
      setMessage({ error: "저장하지 않았습니다. 표시한 칸을 고치세요." });
      event.currentTarget.elements.namedItem(wrong.name).focus();
      return;
    }
    setBusy(true);
    setMessage({ pending: "저장 중…" });
    try {
      const { verify, ...rest } = values;
      const result = await save({
        ...rest, expected_revision: saved.revision, verify_ssl: verify === "off" ? false : null, timeout: Number(values.timeout), max_tokens: Number(values.max_tokens),
        auth_header: authHeader || null,
        extra_headers: rows.map((row) => ({ name: row.name, value: row.value || (row.saved ? null : "") })),
      });
      show(result);
      setMessage({ success: "저장했습니다. 비밀 입력란은 비웠습니다. 연결 테스트는 저장된 설정을 사용합니다." });
    } catch (failure) {
      setMessage({ error: errMsg(failure) });
      setOutdated(failure.code === "setting_changed");
    } finally { setBusy(false); }
  }

  // 주소와 비밀값이 섞이면 엉뚱한 곳으로 키가 나가므로, 다른 관리자가 저장한 것에 여기 적은 것을 합치지 않는다
  async function reload({ currentTarget: { form } }) {
    try {
      show(await load());
      setInvalid(null);
      setMessage({ success: "저장된 설정을 불러왔습니다. 고칠 것을 다시 적으세요." });
      form.elements.base_url.focus();
    } catch (failure) { setMessage({ error: errMsg(failure) }); }
  }

  async function testConnection() {
    setTesting(true);
    setMessage({ pending: "예시 리포트를 만들어 보는 중입니다. 수십 초 걸릴 수 있습니다." });
    try {
      const result = await test();
      setMessage(result.ok ? { success: <TestResult {...result} /> } : { error: `연결 실패: ${result.error}` });
    } catch (failure) { setMessage({ error: errMsg(failure) }); }
    finally { setTesting(false); }
  }

  return <div><h2>AI 연결 (OpenAI 호환 API)</h2><form className="panel" onSubmit={submit} noValidate>
    <p className="hint">API 키를 교체할 때만 입력하세요. 저장된 값은 암호화됩니다.</p>
    <div className="form">
      <h3 className="form-section full">모델 및 엔드포인트</h3>
      <FormField label="엔드포인트(base_url)" hint="/chat/completions 앞까지만 입력하세요. 예: https://llm.corp.example/v1">
        <input type="text" {...bind("base_url")} /></FormField>
      <div className="full" role="status">{retype.length > 0 && <p className="notice ai-origin-notice">주소의 scheme·호스트·포트가 바뀌었습니다. 저장된 비밀값은 새 주소로 보내지 않으므로, 저장하기 전에 새로 입력하거나 지우세요: {retype.join(", ")}</p>}</div>
      <FormField label="모델" error={errorAt("model")}><input type="text" maxLength={128} placeholder="모델명 (예: gpt-oss)" {...bind("model")} /></FormField>
      <FormField label="신뢰 영역"><select {...bind("trust_zone")}>
        <option value="internal">internal — 사내 게이트웨이</option><option value="external">external — 외부 서비스(https 필수)</option>
      </select></FormField>
      <h3 className="form-section full">인증 및 TLS</h3>
      <FormField label="API 키" error={errorAt("api_key")} hint="비워 두면 api.openai.com 에서만 서버의 환경변수 OPENAI_API_KEY 를 씁니다.">
        <input type="password" autoComplete="off" placeholder={KEY_IN_USE[saved.api_key_source] || "API 키 (사내 게이트웨이는 비워도 됨)"} {...bind("api_key")} /></FormField>
      {saved.api_key_source === "settings" && <FormField label="저장된 키 삭제" hint="체크하고 저장하면 저장된 API 키를 지웁니다.">
        <input type="checkbox" checked={values.clear_api_key} disabled={busy} onChange={(event) => edit({ clear_api_key: event.target.checked })} /></FormField>}
      <FormField label="TLS 검증"><select {...bind("verify")}>
        <option value="default">검증함(기본)</option><option value="off">검증 안 함 — 자가서명 사내 게이트웨이 전용</option>
      </select></FormField>
      <FormField label="사설 CA 파일"><input type="text" maxLength={500} placeholder="사설 CA 번들 경로" {...bind("ca_file")} /></FormField>
      <h3 className="form-section full">요청 한도</h3>
      <FormField label="타임아웃(초)" error={errorAt("timeout")}
        hint="답을 다 받을 때까지 기다리는 시간입니다. 앞에 프록시가 있으면 프록시의 대기 시간도 이보다 길어야 합니다.">
        <input type="number" min={1} max={MAX_TIMEOUT} {...bind("timeout")} /></FormField>
      <FormField label="최대 출력 토큰" error={errorAt("max_tokens")} hint="추론하는 모델은 생각한 토큰도 출력으로 셉니다. 답이 잘리면 늘리세요.">
        <input type="number" min={MIN_TOKENS} max={MAX_TOKENS} {...bind("max_tokens")} /></FormField>
      <section className="ai-extra-headers full" aria-labelledby="ai-extra-headers-title">
        <div className="ai-extra-heading">
          <div><h3 id="ai-extra-headers-title">추가 HTTP 헤더</h3>
            <p className="hint">프록시·사내 게이트웨이용 헤더를 최대 {MAX_HEADERS}개까지 설정합니다. 값은 암호화 저장되며 다시 표시되지 않습니다.</p></div>
          <button type="button" disabled={busy || rows.length >= MAX_HEADERS} title={rows.length >= MAX_HEADERS ? `추가 HTTP 헤더는 ${MAX_HEADERS}개까지 설정할 수 있습니다` : undefined}
            onClick={() => {
              const id = nextId.current++;
              editRows([...rows, { id, name: "", original: "", value: "", saved: false }]);
              setAdded(id);
            }}>+ 헤더 추가</button>
        </div>
        <div className="ai-header-list" aria-label="추가 HTTP 헤더 목록">
          {rows.map((row, index) => <HeaderRow key={row.id} row={row} index={index} busy={busy} invalid={invalid} autoFocus={added === row.id}
            update={(patch) => editRows(rows.map((each) => each.id === row.id ? { ...each, ...patch } : each))}
            remove={() => editRows(rows.filter((each) => each.id !== row.id))} />)}
        </div>
        <div className="ai-auth-row"><label htmlFor="ai-auth-header">사용자 인증 헤더</label>
          <select id="ai-auth-header" value={authHeader} disabled={busy} onChange={(event) => edit({ auth_header: event.target.value })}>
            <option value="">사용 안 함</option>{[...names].map(([key, label]) => <option key={key} value={label}>{label}</option>)}
          </select>
        </div>
        <p className="hint">외부 엔드포인트는 API 키 또는 선택한 인증 헤더 값이 필요합니다. 추가 Authorization 헤더는 API 키와 함께 사용할 수 없습니다.</p>
      </section>
    </div>
    <p className="hint">외부 엔드포인트는 HTTPS와 TLS 검증이 필요합니다. 엔드포인트 URL에 자격증명을 넣을 수 없습니다.</p>
    <p className="hint">연결 테스트는 현재 저장된 설정만 사용합니다. 변경사항은 먼저 저장하세요.</p>
    <div className="toolbar">
      <button className="primary" type="submit" disabled={busy || testing}>저장</button>
      <button type="button" disabled={busy || testing} onClick={testConnection}>연결 테스트</button>
      {outdated && <button type="button" disabled={busy || testing} onClick={reload}>저장된 설정 불러오기</button>}
      <FormMessage message={message} />
    </div>
  </form></div>;
}
