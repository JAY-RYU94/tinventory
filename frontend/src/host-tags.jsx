import { useRef, useState } from "react";
import { AdminNote } from "./form-controls";
import { enc } from "./navigation";
import { formDrafts } from "./screen-state";
import { adminOnlyReason, api, errMsg, isAdmin } from "./session";

const tagLines = (tags) => Object.entries(tags).map(([name, value]) => `${name}=${value}`).sort();

export function HostTags({ hostId, initial }) {
  const address = `/v1/hosts/${enc(hostId)}`;
  const [kept] = useState(() => formDrafts.get(address)); // 적다가 다른 탭에 다녀왔으면 이어서 적는다
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState(kept ? { success: "저장하지 않은 내용을 이어서 편집합니다." } : {});
  const seen = useRef(kept?.seen ?? initial);
  const written = (tags) => tagLines(tags).join("\n");
  function remember(text) {
    if (text === written(seen.current)) formDrafts.delete(address);
    else formDrafts.set(address, { text, seen: seen.current });
  }
  /** 그사이 다른 관리자가 저장했으면 그 태그를 보여 준다. 보고 나서 다시 누르면 저장한다. */
  async function explain(failure, form, text) {
    if (failure.status !== 409) return errMsg(failure, "저장 실패");
    seen.current = (await api(address)).tags;
    if (form.isConnected) remember(text); // 답이 오기 전에 다른 탭으로 갔으면 이 알림을 보지 못한다. 돌아와 저장할 때 다시 알린다
    return `${failure.message} 지금 저장된 태그: ${tagLines(seen.current).join(", ") || "없음"}. 남길 것을 함께 적고 다시 저장하세요.`;
  }
  async function submit(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const text = new FormData(form).get("tags");
    const tags = new Map();
    for (const line of text.split("\n").map((value) => value.trim()).filter(Boolean)) {
      const separator = line.indexOf("=");
      if (separator < 1) { setMessage({ error: `형식 오류: ${line}` }); return; }
      const name = line.slice(0, separator).trim();
      if (tags.has(name)) { setMessage({ error: `태그 이름을 두 번 적었습니다: ${name}` }); return; }
      tags.set(name, line.slice(separator + 1).trim());
    }
    const wanted = Object.fromEntries(tags);
    const draft = formDrafts.get(address);
    setBusy(true);
    try {
      await api(`${address}/tags`, { method: "PUT", body: JSON.stringify({ tags: wanted, expected_tags: seen.current }) });
      seen.current = wanted;
      if (formDrafts.get(address) === draft) formDrafts.delete(address); // 다른 탭에 다녀와 더 적은 것은 아직 저장되지 않았다
      setMessage({ success: "저장했습니다." });
    } catch (failure) { setMessage({ error: await explain(failure, form, text).catch(() => failure.message) }); }
    finally { setBusy(false); }
  }
  return <section>
    <h2>태그 (소유팀·환경 등)</h2>
    <form className="panel" onSubmit={submit}>
      <AdminNote />
      <textarea name="tags" aria-label="태그 (key=value, 한 줄에 하나)"
        placeholder={"key=value (한 줄에 하나)\n예)\nteam=infra\nenv=prod"}
        defaultValue={kept?.text ?? written(initial)} onChange={(event) => remember(event.target.value)}
        readOnly={!isAdmin() || busy} title={adminOnlyReason()} />
      <div className="toolbar">
        <button className="primary" type="submit" disabled={!isAdmin() || busy} title={adminOnlyReason()}>저장</button>
        {message.success && <span role="status">{message.success}</span>}
        {message.error && <span className="error" role="alert">{message.error}</span>}
      </div>
    </form>
  </section>;
}
