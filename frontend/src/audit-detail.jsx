import { AUDIT_FIELD, auditFieldLabel, impactLabel, kindLabel, productLabel, requestLabel, roleLabel } from "./labels";
import { epochIso, fmtTime } from "./time";
import { expandCell } from "./ui-table";

const LINES = 2, ITEMS = 3, CHARS = 60; // 표 칸에 보이는 양. 나머지는 행을 펼쳐 본다
const NONE = "없음";
const ORDER = Object.keys(AUDIT_FIELD);
const TIMESTAMP = /^\d{4}-\d\d-\d\dT[\d:.]+Z$/;
const PARTS = ["os", "min_kernel", "cidr", "label", "name", "version", "arch", "source"]; // 목록에 든 규칙·제품을 읽는 순서

const named = (names) => (value) => Object.hasOwn(names, value) ? names[value] : text(value);
const FORMAT = {
  role: roleLabel, kind: kindLabel, category: productLabel,
  expires_at: (seconds) => seconds === null ? "만료 없음" : fmtTime(epochIso(seconds)),
  status: (status, target) => (target === "vulnerability" ? impactLabel : requestLabel)(status),
  match_source: named({ manual: "사람", osv: "OSV", nvd_cpe: "NVD" }),
  trust_zone: named({ internal: "사내", external: "외부" }), api_key_source: named({ settings: "이 설정", env: "환경변수" }),
  enrolled_with: named({ env: "설정에 적은 등록 토큰" }),
};

function text(value) {
  if (value == null || value === "") return NONE;
  if (typeof value === "boolean") return value ? "예" : "아니요";
  if (typeof value === "object") return PARTS.map((part) => value[part]).filter(Boolean).join(" ") || JSON.stringify(value);
  return TIMESTAMP.test(value) ? fmtTime(value) : String(value);
}
const short = (value) => value.length > CHARS ? `${value.slice(0, CHARS)}…` : value;

// groups: [앞에 붙일 말, 값들]. cut 은 표 칸(brief)에 다 담지 못했다는 뜻이다
function listed(groups) {
  const brief = groups.map(([word, values]) => word + values.slice(0, ITEMS).map(short).join(", ") + (values.length > ITEMS ? ` 외 ${values.length - ITEMS}개` : ""));
  return { brief: brief.join(" · ") || NONE, full: groups.flatMap(([word, values]) => values.map((value) => word + value)).join("\n") || NONE,
    cut: groups.some(([, values]) => values.length > ITEMS || values.some((value) => value.length > CHARS)) };
}

function described(before, after, format) {
  if (![before, after].some(Array.isArray)) {
    const values = [before, after].filter((value) => value !== undefined).map(format);
    return { brief: values.map(short).join(" → "), full: values.join(" → "), cut: values.some((value) => value.length > CHARS) };
  }
  const [old, now] = [before, after].map((value) => value === undefined ? undefined : [value ?? []].flat().map(text));
  if (!old || !now) return listed([["", old || now]]);
  const groups = [["추가 ", now.filter((item) => !old.includes(item))], ["제외 ", old.filter((item) => !now.includes(item))]].filter(([, values]) => values.length);
  return groups.length ? listed(groups) : { brief: "순서만 바뀜", full: "순서만 바뀜" };
}

const empty = (value) => value == null || value === "" || Array.isArray(value) && !value.length;

function changesOf({ action, target_type: target, detail: { before, after } }) {
  const tags = action === "host.tags"; // 항목이 관리자가 지은 태그 이름이다. 번역하지 않고, 없던 태그는 빈 값으로 본다
  const names = [...new Set([before, after].flatMap((values) => Object.keys(values || {})))];
  const fields = tags ? names : [...ORDER.filter((field) => names.includes(field)), ...names.filter((field) => !ORDER.includes(field) && field !== "revision")];
  return fields.flatMap((field) => {
    const [old, now] = [before, after].map((values) => !values ? undefined : Object.hasOwn(values, field) ? values[field] : tags ? "" : undefined);
    if (!(before && after) && empty(old ?? now) && field !== "expires_at") return []; // 만들거나 지울 때 비어 있던 항목
    const format = !tags && Object.hasOwn(FORMAT, field) ? FORMAT[field] : text;
    return { field, label: tags ? field : auditFieldLabel(field), ...described(old, now, (value) => format(value, target)) };
  });
}

const Lines = ({ changes, part }) => <dl className="audit-changes">
  {changes.map((change) => <div key={change.field}><dt>{change.label}</dt><dd>{change[part]}</dd></div>)}
</dl>;

const unfold = expandCell(() => "모두 보기");
export function changeCell(entry, state) {
  const changes = changesOf(entry);
  return <div className="audit-summary"><Lines changes={changes.slice(0, LINES)} part="brief" />
    {(changes.length > LINES || changes.some((change) => change.cut)) && unfold(entry, state)}</div>;
}
export const allChanges = (entry) => <Lines changes={changesOf(entry)} part="full" />;
