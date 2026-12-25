import { useId } from "react";
import { AdminNote } from "./form-controls";
import { adminOnlyReason } from "./session";
import { AiSettings } from "./settings-ai";
import { KernelPolicy } from "./settings-kernel-policy";
import { FeedSync } from "./vulnerability-feeds";

function VulnerabilityFeedSettings({ initial }) {
  const heading = useId();
  return <div role="region" aria-labelledby={heading}>
    <h2 id={heading}>취약점 피드</h2>
    <div className="panel">
      <p className="hint">CISA KEV·NVD·OSV 에서 취약점 자료를 받아 설치된 소프트웨어와 Windows 빌드의 영향을 판정합니다.</p>
      <FeedSync initial={initial} />
    </div>
  </div>;
}

export function Settings({ rules, ai, initialFeed, savePolicy, saveAi, testAi }) {
  return <div className="settings-page"><div className="page-heading"><h1>설정</h1></div>
    <AdminNote />
    <KernelPolicy initial={rules} save={savePolicy} />
    <VulnerabilityFeedSettings initial={initialFeed} />
    {ai ? <AiSettings config={ai} save={saveAi} test={testAi} />
      : <div><h2>AI 연결</h2><div className="notice">AI 연결 설정을 보려면 {adminOnlyReason()}.</div></div>}
  </div>;
}
