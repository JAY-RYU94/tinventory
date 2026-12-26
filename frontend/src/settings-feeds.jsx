import { useId } from "react";
import { FeedSync } from "./vulnerability-feeds";

export function FeedSettings({ initial }) {
  const heading = useId();
  return <div role="region" aria-labelledby={heading}>
    <h2 id={heading}>취약점 피드</h2>
    <div className="panel">
      <p className="hint">CISA KEV·NVD·OSV 에서 취약점 자료를 받아 설치된 소프트웨어와 Windows 빌드의 영향을 판정합니다.</p>
      <FeedSync initial={initial} />
    </div>
  </div>;
}
