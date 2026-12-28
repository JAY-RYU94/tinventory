import { Fragment, useState } from "react";
import { AdminNote } from "./form-controls";
import { useLatest } from "./latest";
import { adminOnlyReason, errMsg } from "./session";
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

// 코드 블록을 여닫는 규칙은 서버(ai/service.py)와 같아야 한다. 서버는 AI 가 닫지 않은 블록을 이 규칙으로 닫고 그 뒤에 판정하지 못한 부분을 적는다.
const openingFence = (line) => /^(`{3,}(?=[^`]*$)|~{3,})/.exec(line)?.[1];
const closingFence = (line) => /^ {0,3}(`{3,}|~{3,})[ \t]*$/.exec(line)?.[1];

function listItem(line) {
  const [, blank, number, text] = /^(\s*)(?:[-*+]|(\d{1,9})\.)\s+(.*)$/s.exec(line) || [];
  return text === undefined ? null : { indent: Math.min(blank.length, 20), number, text };   // 끝없이 들여 쓴 글이 와도 스무 겹까지만 겹친다
}

// 더 들여 쓴 항목은 앞 항목에 딸린 목록이다. 번호는 적힌 대로 쓴다: 설명이나 빈 줄을 만날 때마다 새로 세면 본문이 부르는 번호와 달라진다.
function Lists({ items }) {
  const lists = [];
  for (const item of items) {
    const list = lists.at(-1);
    if (list && item.indent > list[0].indent) list.at(-1).under.push(item);
    else if (list && !item.number === !list[0].number) list.push({ ...item, under: [] });
    else lists.push([{ ...item, under: [] }]);
  }
  return lists.map((list, position) => {
    const Tag = list[0].number ? "ol" : "ul";
    return <Tag key={position}>{list.map(({ number, text, under }, key) =>
      <li key={key} value={number}>{inlineMarkdown(text)}{under.length > 0 && <Lists items={under} />}</li>)}</Tag>;
  });
}

export function ReportMarkdown({ text }) {
  const blocks = [];
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  for (let index = 0; index < lines.length;) {
    const line = lines[index++];
    if (!line.trim()) continue;
    const fence = openingFence(line);
    if (fence) {
      const code = [];
      while (index < lines.length && !closingFence(lines[index])?.startsWith(fence)) code.push(lines[index++]);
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
    const items = [listItem(line)];
    if (items[0]) {
      for (let next; index < lines.length && (next = listItem(lines[index])); index++) items.push(next);
      blocks.push(<Lists items={items} />);
      continue;
    }
    const paragraph = [line];
    while (index < lines.length && lines[index].trim() && !/^(#{1,4}\s|\s*([-*+]|\d{1,9}\.)\s|\s*\|)/.test(lines[index]) && !openingFence(lines[index])) {
      paragraph.push(lines[index++]);
    }
    blocks.push(<p>{inlineMarkdown(paragraph.join(" "))}</p>);
  }
  return <div className="md">{blocks.map((block, index) => <Fragment key={index}>{block}</Fragment>)}</div>;
}

export function ReportsList({ initial, load, columns, create }) {
  const disabledReason = adminOnlyReason();
  const [rows, setRows] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState(null);
  const show = useLatest(setRows);
  const refresh = () => show(load()).catch(setFailure);
  async function generate() {
    setBusy(true);
    setFailure(null);
    try { await create(); }
    catch (error) {
      setFailure(error);
      if (error.unanswered) refresh(); // AI 의 답이 오래 걸려 앞의 프록시가 끊어도 서버는 리포트를 마저 만들어 저장한다
    }
    finally { setBusy(false); }
  }
  const actions = <>
    <a className="button-link" href="#/reports/facts">근거 집계(facts) 보기</a>
    <button type="button" className="primary" disabled={busy || !!disabledReason} title={disabledReason} onClick={generate}>AI 리포트 생성</button>
  </>;
  return <div className="list-workspace">
    <div className="page-heading"><h1><Icon name="reports" />AI 종합 분석 리포트</h1></div>
    <div className="notice">서버가 조치할 항목을 먼저 고르고, 그 항목만 설정한 AI 서버로 보냅니다. 호스트 이름·팀·IP 주소, 커널과 소프트웨어의 버전, 취약점,
      열린 포트, 사용 승인, 살펴볼 토큰의 수, 수집과 서버 작업의 오류가 들어갈 수 있으니 외부 AI 서비스를 쓴다면 내보내도 되는 정보인지 확인하세요.
      보낸 내용은 리포트마다 남습니다. 조치할 항목이 없으면 AI 를 부르지 않습니다. 판정하지 못한 부분은 서버가 리포트 끝에 적습니다.</div>
    <AdminNote />
    {busy && <p className="muted" role="status">생성 중… 수십 초에서 몇 분까지 걸릴 수 있습니다.</p>}
    {failure && <div className="error" role="alert">{errMsg(failure)}{failure.code === "ai_settings" && <> <a href="#/settings/ai">AI 설정 열기</a></>}
      {failure.unanswered && " 리포트는 아직 만드는 중이거나 이미 만들어졌을 수 있습니다."}
      {/* 429 의 '다른 리포트'는 바로 앞에서 답을 잃은 것일 수 있다 */}
      {(failure.unanswered || failure.status === 429) && <> 다시 만들기 전에 생성 이력을 확인하세요. <button
        type="button" onClick={refresh}>새로 고침</button></>}
    </div>}
    <SortableGrid frame={{ title: "생성 이력", icon: "reports", actions }} columns={columns} rows={rows}
      emptyMessage={`생성된 리포트가 없습니다.${disabledReason ? "" : " 위 버튼으로 첫 리포트를 만드세요."}`} />
  </div>;
}
