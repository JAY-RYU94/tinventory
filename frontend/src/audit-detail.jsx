import { AUDIT_FIELD, auditFieldLabel, impactLabel, judgedByLabel, kindLabel, productLabel, requestLabel, roleLabel } from "./labels";
import { epochIso, fmtTime } from "./time";
import { expandCell } from "./ui-table";

const LINES = 2, ITEMS = 3; // 표 칸에 보이는 양. 나머지는 행을 펼쳐 본다
const ROOM = 310; // 칸이 가장 좁을 때(components.css 의 .audit-change) 한 줄에서 항목의 이름과 값이 쓰는 너비(px)
const NONE = "없음";
const ORDER = Object.keys(AUDIT_FIELD);
const TIMESTAMP = /^\d{4}-\d\d-\d\dT[\d:.]+Z$/;
const PARTS = ["os", "min_kernel", "cidr", "label", "name", "version", "arch", "source"]; // 목록에 든 규칙·제품을 읽는 순서

const named = (names) => (value) => Object.hasOwn(names, value) ? names[value] : text(value);
const FORMAT = {
  role: roleLabel, kind: kindLabel, category: productLabel,
  expires_at: (seconds) => seconds === null ? "만료 없음" : fmtTime(epochIso(seconds)),
  status: (status, target) => (target === "vulnerability" ? impactLabel : requestLabel)(status),
  match_source: (source) => source ? judgedByLabel(source) : NONE,
  trust_zone: named({ internal: "사내", external: "외부" }), api_key_source: named({ settings: "이 설정", env: "환경변수" }),
  enrolled_with: named({ env: "설정에 적은 등록 토큰" }),
};

function text(value) {
  if (value == null || value === "") return NONE;
  if (typeof value === "boolean") return value ? "예" : "아니요";
  if (typeof value === "object") return PARTS.map((part) => value[part]).filter(Boolean).join(" ") || JSON.stringify(value);
  return TIMESTAMP.test(value) ? fmtTime(value) : String(value);
}

// 값마다 표 칸에 적을 한 줄(line)과 펼친 행에 적을 글자(full)를 만든다. 목록이 길면 한 줄에는 개수(counted)만 적는다.
const single = (value) => ({ line: value, full: value });
const listed = (groups) => ({ // groups: [앞에 붙일 말, 값들]
  line: groups.map(([word, values]) => word + (values.length > ITEMS ? `${values.length}개` : values.join(", "))).join(" · ") || NONE,
  full: groups.flatMap(([word, values]) => values.map((value) => word + value)).join("\n") || NONE,
  counted: groups.some(([, values]) => values.length > ITEMS),
});
const missingFrom = (others, values) => { const seen = new Set(others); return values.filter((value) => !seen.has(value)); };

function described(before, after, format) {
  if (![before, after].some(Array.isArray)) return single([before, after].filter((value) => value !== undefined).map(format).join(" → "));
  const [old, now] = [before, after].map((value) => value === undefined ? undefined : [value ?? []].flat().map(text));
  if (!old || !now) return listed([["", old || now]]);
  const groups = [["추가 ", missingFrom(old, now)], ["제외 ", missingFrom(now, old)]].filter(([, values]) => values.length);
  return groups.length ? listed(groups) : single("순서만 바뀜");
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

// 글꼴은 컴퓨터마다 달라 글자 수로는 한 줄에 들어가는지 알 수 없다. 표에서는 숫자의 폭이 모두 같다(tabular-nums).
const pen = document.createElement("canvas").getContext("2d");
function fits({ label, line, counted }) {
  pen.font = `13px ${window.getComputedStyle(document.body).fontFamily}`;
  return !counted && pen.measureText((label + line).replace(/\d/g, "0")).width <= ROOM;
}

const Lines = ({ changes, part }) => <dl className="audit-changes">
  {changes.map((change) => <div key={change.field}><dt>{change.label}</dt><dd>{change[part]}</dd></div>)}
</dl>;

const unfold = expandCell(() => "모두 보기");
export function changeCell(entry, state) {
  const changes = changesOf(entry), shown = changes.slice(0, LINES);
  return <div className="audit-summary"><Lines changes={shown} part="line" />
    {(changes.length > shown.length || !shown.every(fits)) && unfold(entry, state)}</div>;
}
export const allChanges = (entry) => <Lines changes={changesOf(entry)} part="full" />;
