import { useId } from "react";
import { FeedSchedule } from "./feed-schedule";
import { FeedSync, useFeedSync } from "./vulnerability-feeds";

export function FeedSettings({ feeds, schedule }) {
  const heading = useId();
  const sync = useFeedSync(feeds.value);
  return <div role="region" aria-labelledby={heading}>
    <h2 id={heading}>취약점 피드</h2>
    <div className="panel">
      <p className="hint">Linux 커널·OS 패키지, 프로젝트 라이브러리, Windows 빌드와 설치 프로그램을 자동으로 대조합니다. OSV 조회 시 대상 패키지의 생태계·이름·버전을 외부로 전송합니다.</p>
      <FeedSchedule {...schedule} onRun={sync.follow} />
      <FeedSync {...sync} error={sync.error || (!sync.sync && feeds.error)} />
    </div>
  </div>;
}
