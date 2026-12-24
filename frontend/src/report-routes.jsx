import { AdminNote } from "./form-controls";
import { enc } from "./navigation";
import { ReportMarkdown, ReportsList } from "./reports";
import { ADMIN_ONLY, api, errMsg, isAdmin } from "./session";
import { fmtFull, fmtTime, stamp } from "./time";
import { Icon } from "./workspace";

export async function viewReports(rest, _query, alive) {
  if (rest[0] === "facts") return reportFacts();
  if (rest[0]) return reportDetail(rest[0], alive);
  const reports = await api("/v1/reports");
  const columns = [
    { title: "생성 시각", desc: true, sort: (r) => stamp(r.created_at),
      render: (r) => <a href={`#/reports/${r.id}`} title={fmtFull(r.created_at)}>{fmtTime(r.created_at)}</a> },
    { title: "모델", mono: true, sort: (r) => r.model, render: (r) => r.model },
    { title: "토큰(입력/출력)", desc: true, sort: (r) => r.prompt_tokens,
      render: (r) => r.prompt_tokens == null ? "-" : `${r.prompt_tokens} / ${r.completion_tokens ?? "-"}` },
  ];
  return <ReportsList rows={reports} columns={columns} adminNotice={<AdminNote />}
    disabledReason={isAdmin() ? undefined : ADMIN_ONLY} create={async () => {
      const result = await api("/v1/reports", { method: "POST" });
      if (alive()) location.hash = `#/reports/${result.id}`;
    }} errorMessage={(err) => err.status === 409 ? `${err.message} (설정 화면에서 AI 연결을 입력하세요)` : errMsg(err)} />;
}

async function reportDetail(id, alive) {
  const report = await api(`/v1/reports/${enc(id)}`);
  const title = "서버 운영·보안 조치 보고서";
  const basisAt = report.facts?.generated_at || report.created_at;
  const method = report.model.includes("AI 미호출") ? "규칙 기반 판정" : "AI 분석 작성";
  const remove = async (event) => {
    if (!confirm("이 리포트를 삭제할까요?")) return;
    const button = event.currentTarget;
    button.disabled = true;
    try {
      await api(`/v1/reports/${enc(id)}`, { method: "DELETE" });
      if (alive()) location.hash = "#/reports";
    } catch (err) {
      alert(errMsg(err));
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
    const href = URL.createObjectURL(new Blob([content], { type: "text/markdown;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = href;
    link.download = `swinventory-report-${report.id}.md`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(href), 1000);
  };
  return <div className="report-detail-screen" data-title={`${title} #${report.id}`}>
    <div className="toolbar report-toolbar screen-only"><a href="#/reports">← 리포트 목록</a><span className="spacer" />
      <button type="button" onClick={save}>마크다운 저장</button>
      <button type="button" onClick={() => window.print()}>PDF 저장 / 인쇄</button>
      <button className="danger" type="button" onClick={remove} disabled={!isAdmin()}
        title={isAdmin() ? undefined : ADMIN_ONLY}>삭제</button>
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
    <details className="report-evidence screen-only"><summary>근거 집계 — 전체 스냅샷과 AI 에 전달한 조치 항목</summary>
      <pre className="json">{JSON.stringify(report.facts, null, 2)}</pre></details>
  </div>;
}

async function reportFacts() {
  const facts = await api("/v1/reports/facts");
  return <div data-title="근거 집계">
    <div className="toolbar"><a href="#/reports">← 리포트 목록</a></div>
    <h1>근거 집계(현재)</h1><div className="muted">조치 후보를 판별하기 위한 전체 인벤토리 집계입니다. AI 리포트에는 여기서 선별한 조치 항목과 근거만 전달됩니다.</div>
    <pre className="json" tabIndex={0}>{JSON.stringify(facts, null, 2)}</pre>
  </div>;
}
