import { useEffect, useLayoutEffect, useRef } from "react";

// 화면에 있는 동안 task 를 되풀이한다. interval 이 없으면 쉰다. 앞의 요청이 끝난 뒤에 다음을 예약해, 서버가 느려도 요청이 쌓이지 않는다.
export function usePolling(task, interval) {
  const latest = useRef(task);
  useLayoutEffect(() => { latest.current = task; });
  useEffect(() => {
    if (!interval) return undefined;
    let stopped = false;
    let timer;
    async function run() {
      try { await latest.current(); }
      finally { if (!stopped) timer = setTimeout(run, interval); }
    }
    timer = setTimeout(run, interval);
    return () => { stopped = true; clearTimeout(timer); };
  }, [interval]);
}
