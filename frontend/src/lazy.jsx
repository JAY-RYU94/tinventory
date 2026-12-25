import { useEffect, useState } from "react";
import { errMsg } from "./session";

// 펼칠 때 받는 내용. what 은 "버전 목록을"처럼 조사까지 적고, load 는 그릴 때마다 새로 만들지 않는다.
// load 가 바뀌면 새 답이 올 때까지 지금 내용을 그대로 둔다.
export function Lazy({ what, load, children }) {
  const [state, setState] = useState({});
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let ignore = false;
    const settle = (next) => { if (!ignore) setState(next); };
    load().then((result) => settle({ result }), (failure) => settle({ error: errMsg(failure) }));
    return () => { ignore = true; };
  }, [load, attempt]);

  if (state.error) return <div className="error" role="alert">{what} 불러오지 못했습니다: {state.error}{" "}
    <button type="button" onClick={() => { setState({}); setAttempt((count) => count + 1); }}>다시 시도</button></div>;
  if (!state.result) return <p className="hint" role="status">{what} 불러오는 중…</p>;
  return children(state.result);
}
