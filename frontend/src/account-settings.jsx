import { useState } from "react";
import { useFeedback } from "./form-controls";
import { GridSearch, GridSelect, SortableGrid } from "./ui-table";

export function AccountGrid({ frame, initialRows, initialQuery, initialStatus = "", search, statusOptions, loadRows,
  columns, matches, emptyMessage, sync }) {
  const [rows, setRows] = useState(initialRows);
  const [query, setQuery] = useState(initialQuery);
  const [status, setStatus] = useState(initialStatus);
  const [notice, feedback] = useFeedback();
  const update = (nextQuery, nextStatus) => {
    setQuery(nextQuery);
    setStatus(nextStatus);
    sync({ q: nextQuery.trim(), status: nextStatus });
  };
  const refresh = async () => setRows(await loadRows());
  const visible = rows.filter((row) => matches(row, query.trim().toLowerCase(), status));
  return <div className="list-workspace">
    <SortableGrid frame={{ ...frame, as: "h1", actions: frame.actions(refresh, notice) }} columns={columns(refresh, notice)} rows={visible}
      emptyMessage={emptyMessage} toolbar={<>
        <GridSearch {...search} value={query} onChange={(next) => update(next, status)} />
        {statusOptions && <GridSelect label="상태" ariaLabel="토큰 상태" value={status} options={statusOptions}
          onChange={(next) => update(query, next)} />}
      </>} />
    {feedback}
  </div>;
}
