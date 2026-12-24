import { useState } from "react";
import { EditorDialog, FormField } from "./form-controls";
import { saveFile } from "./save-file";
import { errMsg } from "./session";
import { SortableGrid } from "./ui-table";

const MAX_CSV_BYTES = 5 * 1024 * 1024;
const MAX_ROWS = 5000;
const aliases = new Map([
  ["자산번호", "asset_no"], ["구분", "kind"], ["시리얼", "serial"], ["호스트명", "hostname"],
  ["도메인", "domain"], ["ip", "ip"], ["관리 ip", "ip"], ["상위 자산", "parent_asset_no"],
  ["상위 자산번호", "parent_asset_no"], ["상위 호스트", "parent_asset_no"], ["수집 호스트", "host_id"],
  ["수집 호스트 id", "host_id"], ["비고", "note"], ["담당자(정)", "primary_owner"],
  ["담당자(부)", "secondary_owner"],
]);
const importFields = new Set([
  "asset_no", "kind", "serial", "hostname", "domain", "ip", "parent_asset_no", "host_id", "note",
  "primary_owner", "secondary_owner", "match_by",
]);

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

function parseRecords(text) {
  const records = [];
  let record = [], cell = "", quoted = false, touched = false;
  for (let index = 0; index < text.length; index++) {
    const char = text[index];
    if (quoted) {
      if (char === '"' && text[index + 1] === '"') { cell += '"'; index++; }
      else if (char === '"') quoted = false;
      else cell += char;
      continue;
    }
    if (char === '"' && cell === "") { quoted = true; touched = true; }
    else if (char === ",") { record.push(cell); cell = ""; touched = true; }
    else if (char === "\r" || char === "\n") {
      record.push(cell); records.push(record); record = []; cell = ""; touched = false;
      if (char === "\r" && text[index + 1] === "\n") index++;
    } else { cell += char; touched = true; }
  }
  if (quoted) throw new Error("CSV에서 닫히지 않은 큰따옴표를 찾았습니다.");
  if (touched || cell || record.length) { record.push(cell); records.push(record); }
  return records.filter((row) => row.some((value) => value.trim() !== ""));
}

function parseAssetCsv(text) {
  const records = parseRecords(text);
  if (records.length < 2) throw new Error("헤더와 자산 데이터가 있는 CSV를 선택하세요.");
  const headers = records[0].map((value) => {
    const header = value.trim();
    const normalized = header.toLowerCase().replace(/\s+/g, " ");
    return aliases.get(normalized) || normalized;
  });
  const missing = [["asset_no", "자산번호"], ["kind", "구분"]].filter(([name]) => !headers.includes(name));
  if (missing.length) {
    const names = missing.map(([name, label]) => `${name}(${label})`).join("·");
    throw new Error(`CSV 첫 줄에 ${names} 열이 없습니다. 'CSV 서식 다운로드'로 받은 파일의 열 이름을 그대로 쓰세요.`);
  }
  const hasMatchBy = headers.includes("match_by");
  const seen = new Set();
  for (const header of headers) {
    if (importFields.has(header) && seen.has(header)) throw new Error(`CSV에 '${header}' 열이 두 번 있습니다.`);
    if (importFields.has(header)) seen.add(header);
  }
  let skipped = 0;
  const rows = [];
  const seenAssets = new Map();
  for (const [index, values] of records.slice(1).entries()) {
    const line = index + 2;
    if (values.length > headers.length) throw new Error(`CSV ${line}행의 열 개수가 헤더와 다릅니다.`);
    const row = { _line: line };
    headers.forEach((header, column) => {
      if (importFields.has(header)) row[header] = values[column] ?? "";
    });
    row.asset_no = String(row.asset_no || "").trim();
    if (!row.asset_no) { skipped++; continue; }
    const kind = String(row.kind || "").trim().toLowerCase();
    row.kind = ({ "물리": "physical", "물리 장비": "physical", "vm": "virtual", "가상": "virtual", "가상 장비": "virtual" })[kind] || kind;
    if (!["physical", "virtual"].includes(row.kind)) throw new Error(`CSV ${line}행: 구분은 physical 또는 virtual이어야 합니다.`);
    const assetKey = row.asset_no.toLocaleLowerCase();
    if (seenAssets.has(assetKey)) throw new Error(`CSV ${seenAssets.get(assetKey)}행과 ${line}행의 자산번호가 중복됩니다: ${row.asset_no}`);
    seenAssets.set(assetKey, line);
    if (hasMatchBy && String(row.match_by || "").trim().toLowerCase() !== "explicit") delete row.host_id;
    delete row.match_by;
    rows.push(row);
  }
  if (!rows.length) throw new Error("가져올 자산번호가 있는 행이 없습니다.");
  if (rows.length > MAX_ROWS) throw new Error(`한 번에 최대 ${MAX_ROWS.toLocaleString("ko-KR")}개 자산까지 가져올 수 있습니다.`);
  return { rows, skipped };
}

function downloadTemplate() {
  const headers = ["asset_no", "kind", "serial", "hostname", "domain", "ip", "parent_asset_no", "host_id", "note", "primary_owner", "secondary_owner"];
  saveFile(new Blob([`\uFEFF${headers.join(",")}\r\n`], { type: "text/csv;charset=utf-8" }), "assets-template.csv");
}

const previewColumns = [
  { title: "CSV 행", sort: (row) => row._line, render: (row) => row._line },
  { title: "자산번호", sort: (row) => row.asset_no, render: (row) => row.asset_no },
  { title: "구분", sort: (row) => row.kind, render: (row) => row.kind || "확인 필요" },
  { title: "호스트명", sort: (row) => row.hostname, render: (row) => row.hostname || "—" },
  { title: "상위 자산", sort: (row) => row.parent_asset_no, render: (row) => row.parent_asset_no || "—" },
  { title: "담당자(정/부)", render: (row) => [row.primary_owner, row.secondary_owner].filter(Boolean).join(" · ") || "미지정" },
];

const resultColumns = [
  { title: "CSV 행", sort: (row) => row.line, render: (row) => row.line },
  { title: "자산번호", sort: (row) => row.asset_no, render: (row) => row.asset_no },
  { title: "결과", sort: (row) => row.action, render: (row) => row.action === "inserted" ? "추가" : "수정" },
];

export function AssetCsvImportDialog({ opener, onClose, submit }) {
  const [mode, setMode] = useState("upsert");
  const [fileName, setFileName] = useState("");
  const [parsed, setParsed] = useState(null);
  const [parseError, setParseError] = useState("");
  const [result, setResult] = useState(null);
  const [submitError, setSubmitError] = useState("");
  const [busy, setBusy] = useState(false);

  async function readFile(file) {
    setParsed(null); setResult(null); setParseError(""); setSubmitError("");
    setFileName(file?.name || "");
    if (!file) return;
    if (file.size > MAX_CSV_BYTES) { setParseError("CSV 파일은 5 MiB 이하로 선택하세요."); return; }
    try {
      const { text, guessed } = decodeCsv(await file.arrayBuffer());
      setParsed({ ...parseAssetCsv(text), guessed });
    } catch (error) { setParseError(error.message); }
  }

  async function apply() {
    if (!parsed || busy) return;
    setBusy(true); setSubmitError("");
    try {
      const imported = await submit({ mode, rows: parsed.rows });
      setResult(imported);
    } catch (error) { setSubmitError(errMsg(error)); }
    finally { setBusy(false); }
  }

  return <EditorDialog title="자산 CSV 가져오기" opener={opener} onClose={onClose} busy={busy} className="asset-import-dialog">
    {(close) => <form className="form" onSubmit={(event) => { event.preventDefault(); apply(); }}>
      {!result && <>
        <p className="full hint">자산번호로 기존 항목을 찾아 갱신하거나 새 자산을 추가합니다. 한 행이라도 검증에 실패하면 전체 변경을 취소합니다. CSV에 포함된 열은 빈 칸도 기존 값을 비웁니다. 내보낸 CSV의 자동 연결 정보는 수동 연결로 바꾸지 않습니다.</p>
        <FormField label="CSV 파일" hint="자산 대장에서 내보낸 CSV 또는 서식을 사용하세요.">
          <input type="file" accept=".csv,text/csv" aria-label="자산 CSV 파일" disabled={busy}
            onChange={(event) => readFile(event.currentTarget.files?.[0])} />
        </FormField>
        <FormField label="가져오기 방식">
          <select aria-label="가져오기 방식" value={mode} disabled={busy} onChange={(event) => setMode(event.target.value)}>
            <option value="upsert">자산번호 기준 수정 또는 추가</option>
            <option value="update">기존 자산만 수정</option>
            <option value="insert">새 자산만 추가</option>
          </select>
        </FormField>
        <div className="full toolbar">
          <button type="button" onClick={downloadTemplate}>CSV 서식 다운로드</button>
          {fileName && <span className="muted">{fileName}</span>}
        </div>
        {parseError && <div className="full error" role="alert">{parseError}</div>}
        {parsed && <div className="full">
          {parsed.guessed && <p className="notice" role="status">한국어 엑셀의 기본 형식(CP949)으로 읽었습니다. 미리보기에서 한글이 맞는지 확인하세요.
            엑셀에서 &apos;CSV UTF-8(쉼표로 분리)&apos;로 저장하면 글자가 바뀌지 않습니다.</p>}
          <p className="hint">가져올 자산 {parsed.rows.length.toLocaleString("ko-KR")}개 · 자산번호가 비어 있어 건너뛸 행 {parsed.skipped.toLocaleString("ko-KR")}개</p>
          <SortableGrid frame={{ title: "가져올 행 미리보기" }} columns={previewColumns} rows={parsed.rows.slice(0, 20)}
            options={{ fixed: true, ariaLabel: "자산 CSV 미리보기" }} emptyMessage="미리 볼 자산이 없습니다." />
          {parsed.rows.length > 20 && <p className="hint">처음 20개 행만 미리 표시합니다. 가져오기는 전체 {parsed.rows.length.toLocaleString("ko-KR")}개 행에 적용됩니다.</p>}
        </div>}
      </>}
      {result && <div className="full">
        <p className="notice" role="status">완료: {result.inserted}개 추가, {result.updated}개 수정</p>
        <SortableGrid frame={{ title: "가져온 자산", count: result.total, countUnit: "개" }} columns={resultColumns}
          rows={result.rows} options={{ fixed: true, ariaLabel: "가져오기 결과" }} emptyMessage="처리한 자산이 없습니다." />
      </div>}
      {submitError && <div className="full error" role="alert">{submitError}</div>}
      <div className="dialog-actions full">
        {result
          ? <button type="button" className="primary" onClick={() => close("imported")}>닫기</button>
          : <><button type="button" disabled={busy} onClick={() => close()}>취소</button>
            <button type="submit" className="primary" disabled={busy || !parsed}>{busy ? "가져오는 중…" : "가져오기"}</button></>}
      </div>
    </form>}
  </EditorDialog>;
}
