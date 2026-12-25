import { useEffect, useState } from "react";
import { CollectionGrid } from "./collection-grid";
import { errMsg } from "./session";

// 펼친 행의 목록. 화면과 함께 불러 두지 않으므로 첫 결과를 받은 뒤에 그린다. load 와 initial 은 그릴 때마다 새로 만들지 않는다.
export function LazyCollectionGrid({ what, initial, load, ...grid }) {
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let ignore = false;
    load(initial).then((data) => {
      if (!ignore) setResult(data);
    }).catch((failure) => {
      if (!ignore) setError(errMsg(failure));
    });
    return () => { ignore = true; };
  }, [load, initial]);

  if (error) return <div className="error" role="alert">{what} 불러오지 못했습니다: {error}</div>;
  if (!result) return <p className="hint" role="status">{what} 불러오는 중…</p>;
  return <CollectionGrid initial={initial} initialResult={result} load={load} {...grid} />;
}
