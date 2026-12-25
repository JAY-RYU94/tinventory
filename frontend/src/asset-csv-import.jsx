import { useRef, useState } from "react";
import { EditorDialog, FormField } from "./form-controls";
import { ASSET_FIELDS, badge, kindLabel, number } from "./labels";
import { saveFile } from "./save-file";
import { api, errMsg } from "./session";
import { SortableGrid } from "./ui-table";

const MAX_CSV_BYTES = 5 * 1024 * 1024;
const FIELDS = Object.keys(ASSET_FIELDS);
const READ = new Set([...FIELDS, "revision"]);
const REFERENCE = /^(status|match_by|flags|collected_.*|)$/; // 내보낸 파일에 참고하라고 함께 넣은 열과 이름 없는 열
const ALIASES = new Map([
  ...FIELDS.map((field) => [ASSET_FIELDS[field].toLowerCase(), field]),
  ["관리 ip", "ip"], ["상위 자산번호", "parent_asset_no"], ["상위 호스트", "parent_asset_no"], ["수집 호스트 id", "host_id"],
]);
const KINDS = new Map([["물리", "physical"], ["물리 장비", "physical"], ["vm", "virtual"], ["가상", "virtual"], ["가상 장비", "virtual"]]);

// 엑셀의 'CSV UTF-8' 은 UTF-8, 한국어 엑셀의 기본 CSV 는 CP949(웹 표준 이름은 euc-kr)다. 파일에는 표시가 없어 UTF-8 로 엄격하게 읽어 보고 정한다.
function decodeCsv(bytes) {
  for (const encoding of ["utf-8", "euc-kr"]) {
    try {
      const text = new TextDecoder(encoding, { fatal: true }).decode(bytes);
      if (!text.includes("\0")) return { text, guessed: encoding === "euc-kr" };
    } catch { /* 이 인코딩의 파일이 아니다 */ }
  }
  throw new Error("파일의 글자를 읽을 수 없습니다. 엑셀에서 'CSV UTF-8(쉼표로 분리)' 형식으로 저장한 뒤 다시 선택하세요.");
}

const isBlank = (cell) => cell.trim() === "";

// 엑셀의 행 번호와 맞게 빈 줄도 센다. 여러 줄인 칸은 한 행이다.
function parseRecords(text) {
  const records = [];
  let record = [], cell = "", quoted = false;
  const endRecord = () => { record.push(cell); records.push(record); record = []; cell = ""; };
  for (let index = 0; index < text.length; index++) {
    const char = text[index];
    if (quoted) {
      if (char === '"' && text[index + 1] === '"') { cell += '"'; index++; }
      else if (char === '"') quoted = false;
      else cell += char;
    } else if (char === '"' && cell === "") quoted = true;
    else if (char === ",") { record.push(cell); cell = ""; }
    else if (char === "\r" || char === "\n") {
      endRecord();
      if (char === "\r" && text[index + 1] === "\n") index++;
    } else cell += char;
  }
  if (quoted) throw new Error("CSV에 닫히지 않은 큰따옴표가 있습니다. 엑셀에서 다시 저장하거나 따옴표를 확인해 주세요.");
  endRecord();
  return records.map((cells, index) => ({ line: index + 1, cells })).filter(({ cells }) => !cells.every(isBlank));
}

function parseAssetCsv(text) {
  const [header, ...records] = parseRecords(text);
  const columns = (header?.cells ?? []).map((cell) => {
    const name = cell.trim().toLowerCase().replace(/\s+/g, " ");
    return ALIASES.get(name) || name;
  });
  if (!columns.includes("asset_no")) {
    throw new Error("CSV 첫 줄에 asset_no(자산번호) 열이 없습니다. 'CSV 서식 다운로드'로 받은 파일의 열 이름을 그대로 쓰세요.");
  }
  const repeated = columns.find((column, index) => READ.has(column) && columns.indexOf(column) !== index);
  if (repeated) throw new Error(`CSV에 '${repeated}' 열이 두 번 있습니다. 하나만 남겨 주세요.`);
  const filled = records.map(({ line, cells }) => {
    if (!cells.slice(columns.length).every(isBlank)) throw new Error(`CSV ${line}행의 칸이 열 이름보다 많습니다. 쉼표가 든 값은 큰따옴표로 묶어 주세요.`);
    const row = { _line: line };
    columns.forEach((column, index) => { if (READ.has(column)) row[column] = cells[index] ?? ""; });
    if (row.kind) row.kind = KINDS.get(row.kind.trim().toLowerCase()) || row.kind;
    return row;
  });
  const rows = filled.filter((row) => !FIELDS.every((field) => isBlank(row[field] ?? "")));
  return { rows, skipped: filled.length - rows.length, unread: columns.filter((column) => !READ.has(column) && !REFERENCE.test(column)) };
}

async function readCsv(file) {
  if (file.size > MAX_CSV_BYTES) throw new Error("CSV 파일이 5 MiB 보다 큽니다. 행을 나눠 여러 번 올려 주세요.");
  const { text, guessed } = decodeCsv(await file.arrayBuffer());
  return { name: file.name, guessed, ...parseAssetCsv(text) };
}

const downloadTemplate = () =>
  saveFile(new Blob([`\uFEFF${FIELDS.join(",")}\r\n`], { type: "text/csv;charset=utf-8" }), "assets-template.csv");

const shown = (field, value) => value === "" ? "(빈 값)" : field === "kind" ? kindLabel(value) : value;
const ACTIONS = { inserted: badge("추가", "ok"), updated: badge("수정", "warn") };
const columns = [
  { title: "CSV 행", sort: (row) => row.line, render: (row) => row.line },
  { title: "자산번호", mono: true, sort: (row) => row.asset_no, render: (row) => row.asset_no },
  { title: "처리", sort: (row) => row.action, render: (row) => ACTIONS[row.action] },
  { title: "변경 내용", cls: "asset-changes", render: ({ action, changes }) => Object.entries(changes)
    .filter(([field]) => action === "updated" || field !== "asset_no")
    .map(([field, { before, after }]) => <span className="asset-change" key={field}>
      <span className="muted">{ASSET_FIELDS[field]}</span>
      {action === "updated" && <><span>{shown(field, before)}</span><span>→</span></>}<span>{shown(field, after)}</span>
    </span>) },
];

function Changes({ title, outcome }) {
  return <SortableGrid frame={{ title, count: outcome.total }} columns={columns} rows={outcome.rows}
    options={{ ariaLabel: title, rowKey: (row) => row.line }} emptyMessage="바뀌는 자산이 없습니다." />;
}

const importRows = (mode, { rows }, options) =>
  api("/v1/assets/import", { method: "POST", body: JSON.stringify({ mode, rows, ...options }) });
const refusalOf = (failure) => failure.status === 413 ? "파일이 커서 서버가 받지 못했습니다. 행을 나눠 여러 번 올려 주세요." : errMsg(failure);
const isUnanswered = (failure) => failure.status === 0 || failure.status >= 500;

// onClose 에는 저장한 결과를 넘긴다: "saved", 답을 듣지 못했으면 "unknown", 저장하지 않았으면 빈 값
export function AssetCsvImportDialog({ opener, onClose }) {
  const [mode, setMode] = useState("upsert");
  const [file, setFile] = useState(null); // 다 읽은 파일
  const [check, setCheck] = useState({}); // 저장하면 무엇이 바뀌는지 물어본 결과: pending, plan 또는 error
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const reading = useRef(null);
  const turn = useRef(0);
  const unanswered = useRef(false);

  // 파일이나 방식을 바꿀 때마다 다시 묻는다. 그 뒤에 온 앞의 답은 버린다.
  async function inspect(method) {
    const mine = ++turn.current;
    setCheck({ pending: true });
    let next;
    try {
      const read = await reading.current;
      if (mine === turn.current) setFile(read);
      next = { plan: await importRows(method, read, { dry_run: true }) };
    } catch (failure) { next = { error: refusalOf(failure), again: isUnanswered(failure) }; }
    if (mine === turn.current) setCheck(next);
  }

  function choose(chosen) {
    if (!chosen) return;
    reading.current = readCsv(chosen);
    setFile(null);
    inspect(mode);
  }

  async function save() {
    setBusy(true);
    try { setResult(await importRows(mode, file)); }
    catch (failure) {
      const again = isUnanswered(failure);
      if (again) unanswered.current = true;
      setCheck({ again, error: refusalOf(failure) + (again ? " 저장됐는지 알 수 없습니다. '다시 확인'을 눌러 남은 변경이 있는지 보세요." : "") });
    } finally { setBusy(false); }
  }

  const tally = ({ inserted, updated, unchanged, skipped }) => [["추가", inserted], ["수정", updated], ["그대로", unchanged],
    ["건너뜀", skipped + file.skipped]].map(([name, count]) => `${name} ${number(count)}개`).join(" · ");

  return <EditorDialog title="자산 CSV 가져오기" opener={opener} busy={busy} className="asset-import-dialog"
    onClose={() => onClose(result ? "saved" : unanswered.current ? "unknown" : "")}>
    {(close) => <div className="form">
      {result ? <div className="full">
        <p className="notice" role="status">완료: {tally(result)}</p>
        <Changes title="바뀐 자산" outcome={result} />
      </div> : <>
        <p className="full hint">자산번호로 기존 자산을 찾아 고치거나 새 자산을 추가합니다. 내보낸 값과 다른 칸만 저장하며, 파일에 있는 열은 빈 칸도 기존 값을 비웁니다.
          collected_ 로 시작하는 열은 참고용이며 가져오지 않습니다. 한 행이라도 문제가 있으면 아무것도 저장하지 않습니다.</p>
        <FormField label="CSV 파일" hint="자산 대장에서 내보낸 CSV 또는 서식을 사용하세요. 저장하기 전에 무엇이 바뀌는지 먼저 보여 줍니다.">
          {/* 누를 때 비운다. 그대로 두면 고쳐서 다시 고른 같은 파일을 브라우저가 알리지 않는다. */}
          <input type="file" accept=".csv,text/csv" aria-label="자산 CSV 파일" disabled={busy}
            onClick={(event) => { event.currentTarget.value = ""; }} onChange={(event) => choose(event.currentTarget.files[0])} />
        </FormField>
        <FormField label="가져오기 방식">
          <select aria-label="가져오기 방식" value={mode} disabled={busy} onChange={(event) => {
            setMode(event.target.value);
            if (reading.current) inspect(event.target.value);
          }}>
            <option value="upsert">자산번호 기준 수정 또는 추가</option>
            <option value="update">기존 자산만 수정</option>
            <option value="insert">새 자산만 추가</option>
          </select>
        </FormField>
        <div className="full toolbar">
          <button type="button" onClick={downloadTemplate}>CSV 서식 다운로드</button>
        </div>
        <div className="full">
          {file?.guessed && <p className="notice" role="status">한국어 엑셀의 기본 형식(CP949)으로 읽었습니다. 아래에서 한글이 맞는지 확인하세요.
            엑셀에서 &apos;CSV UTF-8(쉼표로 분리)&apos;로 저장하면 글자가 바뀌지 않습니다.</p>}
          {file?.unread.length > 0 && <p className="notice">읽지 않은 열: {file.unread.join(", ")}. 가져올 열이면 서식의 열 이름으로 바꿔 주세요.</p>}
          {check.pending && <p className="muted" role="status">무엇이 바뀌는지 확인하는 중…</p>}
          {check.error && <div className="error" role="alert">{check.error}</div>}
          {check.again && <button type="button" disabled={busy} onClick={() => inspect(mode)}>다시 확인</button>}
          {check.plan && <>
            <p className="notice" role="status">{file.name}: {check.plan.total ? "아직 저장하지 않았습니다." : "대장과 다른 값이 없어 저장할 것이 없습니다."} {tally(check.plan)}</p>
            {check.plan.total > 0 && <Changes title="바뀌는 자산" outcome={check.plan} />}
          </>}
        </div>
      </>}
      <div className="dialog-actions full">
        {result
          ? <button key="close" type="button" className="primary" autoFocus onClick={() => close()}>닫기</button>
          : <><button type="button" disabled={busy} onClick={() => close()}>취소</button>
            <button type="button" className="primary" disabled={busy || !check.plan?.total} onClick={save}>{busy ? "가져오는 중…" : "가져오기"}</button></>}
      </div>
    </div>}
  </EditorDialog>;
}
