import { number } from "./labels";
import { enc } from "./navigation";
import { ReportMarkdown, ReportsList } from "./reports";
import { saveFile } from "./save-file";
import { adminOnlyReason, api, errMsg, isAdmin } from "./session";
import { fmtFull, fmtTime, stamp } from "./time";
import { Icon } from "./workspace";

export async function viewReports(rest, _query, alive) {
  if (rest[0] === "facts") return reportFacts();
  if (rest[0]) return reportDetail(rest[0], alive);
  const load = () => api("/v1/reports");
  const initial = await load();
  const columns = [
    { title: "생성 시각", desc: true, sort: (r) => stamp(r.created_at),
      render: (r) => <a href={`#/reports/${r.id}`} title={fmtFull(r.created_at)}>{fmtTime(r.created_at)}</a> },
    { title: "모델", mono: true, sort: (r) => r.model, render: (r) => r.model },
    { title: "토큰(입력/출력)", desc: true, sort: (r) => r.prompt_tokens,
      render: (r) => r.prompt_tokens == null ? "-" : `${number(r.prompt_tokens)} / ${r.completion_tokens == null ? "-" : number(r.completion_tokens)}` },
  ];
  return <ReportsList initial={initial} load={load} columns={columns} create={async () => {
    const result = await api("/v1/reports", { method: "POST" });
    if (alive()) location.hash = `#/reports/${result.id}`;
  }} />;
}

const Json = ({ value }) => <pre className="json" tabIndex={0}>{JSON.stringify(value, null, 2)}</pre>;

const Evidence = ({ title, value }) => <details className="report-evidence screen-only"><summary>{title}</summary><Json value={value} /></details>;

async function reportDetail(id, alive) {
  const report = await api(`/v1/reports/${enc(id)}`);
  const title = "서버 운영·보안 조치 보고서";
  const { ai_input: sent, ...facts } = report.facts;
  const basisAt = facts.generated_at || report.created_at;
  const byAi = !report.model.includes("AI 미호출");
  const method = byAi ? "AI 분석 작성" : "규칙 기반 판정";
  const remove = async (event) => {
    if (!confirm("이 리포트를 삭제할까요?")) return;
    const button = event.currentTarget;
    button.disabled = true;
    try {
      await api(`/v1/reports/${enc(id)}`, { method: "DELETE" });
      if (alive()) location.hash = "#/reports";
    } catch (err) {
      alert(errMsg(err, `리포트 #${id} 삭제 실패`)); // 그사이 다른 화면으로 옮겼을 수 있다
      button.disabled = !isAdmin();
    }
  };
  const save = () => {
    const content = [
      `# ${title}`, "",
      `- 보고서 번호: #${report.id}`,
      `- 기준 시각: ${fmtFull(basisAt)}`,
      `- 작성 시각: ${fmtFull(report.created_at)}`,
      `- 작성 방식: ${method}`, "", report.markdown,
    ].join("\n");
    saveFile(new Blob([content], { type: "text/markdown;charset=utf-8" }), `swinventory-report-${report.id}.md`);
  };
  return <div className="report-detail-screen" data-title={`${title} #${report.id}`}>
    <div className="toolbar report-toolbar screen-only"><a href="#/reports">← 리포트 목록</a><span className="spacer" />
      <button type="button" onClick={save}>마크다운 저장</button>
      <button type="button" onClick={() => window.print()}>PDF 저장 / 인쇄</button>
      <button className="danger" type="button" onClick={remove} disabled={!isAdmin()}
        title={adminOnlyReason()}>삭제</button>
    </div>
    <article className="report-document">
      <header className="report-document-header">
        <div className="report-document-brand"><Icon name="reports" /><span>SWInventory · 운영 보고서</span></div>
        <h1>{title}</h1>
        <p>인벤토리에서 확인된 조치 필요 항목과 권고 사항</p>
      </header>
      <dl className="report-metadata">
        <div><dt>보고서 번호</dt><dd>#{report.id}</dd></div>
        <div><dt>기준 시각</dt><dd><time dateTime={basisAt}>{fmtFull(basisAt)}</time></dd></div>
        <div><dt>작성 시각</dt><dd><time dateTime={report.created_at}>{fmtFull(report.created_at)}</time></dd></div>
        <div><dt>작성 방식</dt><dd>{method}</dd></div>
      </dl>
      <div className="report-document-body"><ReportMarkdown text={report.markdown} /></div>
      <footer className="report-document-footer">본 문서는 기준 시각의 수집 인벤토리를 바탕으로 작성되었습니다.</footer>
    </article>
    {byAi && sent && <Evidence title="AI 에 보낸 조치 항목" value={sent} />}
    <Evidence title="근거 집계 전체" value={facts} />
  </div>;
}

async function reportFacts() {
  const facts = await api("/v1/reports/facts");
  return <div data-title="근거 집계">
    <div className="toolbar"><a href="#/reports">← 리포트 목록</a></div>
    <h1>근거 집계(현재)</h1><div className="muted">지금 리포트를 만들면 근거로 쓰는 집계입니다. AI 에는 이 가운데 조치할 항목만 보냅니다.</div>
    <Json value={facts} />
  </div>;
}
