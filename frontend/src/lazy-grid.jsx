import { useCallback } from "react";
import { CollectionGrid } from "./collection-grid";
import { Lazy } from "./lazy";

// 펼친 행의 목록. 화면과 함께 불러 두지 않으므로 첫 결과를 받은 뒤에 그린다. load 와 initial 은 그릴 때마다 새로 만들지 않는다.
export function LazyCollectionGrid({ what, initial, load, ...grid }) {
  const first = useCallback(() => load(initial), [load, initial]);
  return <Lazy what={what} load={first}>
    {(result) => <CollectionGrid initial={initial} initialResult={result} load={load} {...grid} />}
  </Lazy>;
}
