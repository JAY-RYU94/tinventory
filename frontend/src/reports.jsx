import { Fragment, useState } from "react";
import { AdminNote } from "./form-controls";
import { adminOnlyReason } from "./session";
import { GridBody, SortableGrid } from "./ui-table";
import { Icon } from "./workspace";

// 정규식은 모두 줄 길이에 비례하는 시간에 끝나야 한다. 모델이 같은 글자를 수만 번 되풀이하면 제곱으로 느려지는 식 하나가 화면을 멈춘다.
function inlineMarkdown(text) {
  return text.split(/(`[^`]+`|\*\*[^*]+\*\*)/).map((part, index) => {
    if (part.startsWith("`") && part.endsWith("`") && part.length > 2) return <code key={index}>{part.slice(1, -1)}</code>;
    if (part.startsWith("**") && part.endsWith("**") && part.length > 4) return <strong key={index}>{part.slice(2, -2)}</strong>;
    return part.replace(/\[([^[\]]*)\]\([^()]*\)/g, "$1");
  });
}

const MAX_TABLE_COLUMNS = 30;

// 열 수는 머리글이 정한다. 남는 칸은 마지막 칸에 이어 붙여 내용을 잃지 않는다.
function splitTableRow(line, width) {
  const cells = line.trim().replace(/^\||\|$/g, "").split("|").map((cell) => cell.trim());
  return cells.length <= width ? cells : [...cells.slice(0, width - 1), cells.slice(width - 1).filter(Boolean).join(" | ")];
}

const listItem = /^\s*([-*+]|\d+\.)\s+(.*)$/s;

export function ReportMarkdown({ text }) {
  const blocks = [];
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  for (let index = 0; index < lines.length;) {
    const line = lines[index++];
    if (!line.trim()) continue;
    if (/^```/.test(line)) {
      const code = [];
      while (index < lines.length && !/^```/.test(lines[index])) code.push(lines[index++]);
      index++;
      blocks.push(<pre><code>{code.join("\n")}</code></pre>);
      continue;
    }
    const heading = /^(#{1,4})\s+(.*)$/s.exec(line);
    if (heading) {
      const Tag = ["h2", "h2", "h3", "h4"][heading[1].length - 1];
      blocks.push(<Tag>{inlineMarkdown(heading[2])}</Tag>);
      continue;
    }
    if (/^\s*([-*_])\1{2,}\s*$/.test(line)) {
      blocks.push(<hr />);
      continue;
    }
    if (/^\s*\|/.test(line) && index < lines.length && /^[\s:|-]+$/.test(lines[index]) && lines[index].includes("-")) {
      const header = splitTableRow(line, MAX_TABLE_COLUMNS);
      const rows = [];
      index++;
      while (index < lines.length && /^\s*\|/.test(lines[index])) rows.push(splitTableRow(lines[index++], header.length));
      const columns = header.map((title, column) => ({
        title: <>{inlineMarkdown(title)}</>,
        render: (row) => <>{inlineMarkdown(row[column] || "")}</>,
      }));
      blocks.push(<div className="list-dataset"><GridBody columns={columns} rows={rows}
        emptyMessage="보고서 표에 데이터가 없습니다." options={{ ariaLabel: "보고서 표" }} /></div>);
      continue;
    }
    const item = listItem.exec(line);
    if (item) {
      const Tag = /\d/.test(item[1]) ? "ol" : "ul";
      const items = [item[2]];
      while (index < lines.length) {
        const next = listItem.exec(lines[index]);
        if (!next) break;
        items.push(next[2]);
        index++;
      }
      blocks.push(<Tag>{items.map((content, key) => <li key={key}>{inlineMarkdown(content)}</li>)}</Tag>);
      continue;
    }
    const paragraph = [line];
    while (index < lines.length && lines[index].trim() && !/^(#{1,4}\s|```|\s*([-*+]|\d+\.)\s|\s*\|)/.test(lines[index])) {
      paragraph.push(lines[index++]);
    }
    blocks.push(<p>{inlineMarkdown(paragraph.join(" "))}</p>);
  }
  return <div className="md">{blocks.map((block, index) => <Fragment key={index}>{block}</Fragment>)}</div>;
}

export function ReportsList({ rows, columns, create, errorMessage }) {
  const disabledReason = adminOnlyReason();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function generate() {
    setBusy(true);
    setError("");
    try { await create(); }
    catch (failure) { setError(errorMessage(failure)); }
    finally { setBusy(false); }
  }
  const actions = <>
    <a className="button-link" href="#/reports/facts">근거 집계(facts) 보기</a>
    <button type="button" className="primary" disabled={busy || !!disabledReason} title={disabledReason} onClick={generate}>AI 리포트 생성</button>
  </>;
  return <div className="list-workspace">
    <div className="page-heading"><h1><Icon name="reports" />AI 종합 분석 리포트</h1></div>
    <div className="notice">리포트 생성 시 조치가 필요한 항목을 먼저 선별하고, 해당 호스트명·설치 버전·CVE/KEV·수집 오류·네트워크 근거만 설정한 AI 엔드포인트로 전송합니다. 조치 항목이 없으면 AI를 호출하지 않습니다. 외부 엔드포인트를 사용하면 설정에서 신뢰 영역을 확인하세요.</div>
    <AdminNote />
    {busy && <p className="muted" role="status">생성 중… 집계를 AI 에 보내 분석하는 데 수십 초에서 수 분이 걸릴 수 있습니다.</p>}
    {error && <div className="error" role="alert">{error}</div>}
    <SortableGrid frame={{ title: "생성 이력", icon: "reports", actions }} columns={columns} rows={rows}
      emptyMessage="생성된 리포트가 없습니다. 위 버튼으로 첫 리포트를 만드세요." />
  </div>;
}
