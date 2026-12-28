import { useRef } from "react";

// 답은 물은 순서대로 오지 않는다. 뒤에 물은 것의 답을 이미 보였으면 늦게 온 앞의 답은 보이지 않는다.
export function useLatest(show) {
  const asked = useRef(0);
  const shown = useRef(0);
  return async (request) => {
    const turn = ++asked.current;
    const answer = await request;
    if (turn > shown.current) {
      shown.current = turn;
      show(answer);
    }
    return answer;
  };
}
