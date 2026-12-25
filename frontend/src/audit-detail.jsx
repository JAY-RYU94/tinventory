import { AUDIT_FIELD, auditActorLabel, auditFieldLabel, impactLabel, judgedByLabel, kindLabel, number, productLabel, requestLabel, roleLabel } from "./labels";
import { epochIso, fmtTime } from "./time";
import { expandCell } from "./ui-table";

const LINES = 2, ITEMS = 3; // 표 칸에 보이는 양. 나머지는 행을 펼쳐 본다
const ROOM = { actor: 176, target: 260, change: 298 }; // 칸이 가장 좁을 때(components.css 의 .audit-*) 글자가 한 줄에서 쓰는 너비(px)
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

const REST = /^외 (\d+)개$/; // 서버는 200개가 넘는 목록을 자르고 나머지의 수를 끝에 적는다
const count = (values) => values.reduce((sum, value) => sum + Number(REST.exec(value)?.[1] || 1), 0);

// 값마다 표 칸에 적을 한 줄(line)과 펼친 행에 적을 글자(full)를 만든다. 목록이 길면 한 줄에는 개수(counted)만 적는다.
const single = (value) => ({ line: value, full: value });
const listed = (groups) => ({ // groups: [앞에 붙일 말, 값들]
  line: groups.map(([word, values]) => word + (values.length > ITEMS ? `${number(count(values))}개` : values.join(", "))).join(" · ") || NONE,
  full: groups.flatMap(([word, values]) => values.map((value) => word + value)).join("\n") || NONE,
  counted: groups.some(([, values]) => values.length > ITEMS),
});
const missingFrom = (others, values) => { const seen = new Set(others); return values.filter((value) => !seen.has(value) || REST.test(value)); };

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
function overflows(line, room, size = 13) {
  pen.font = `${size}px ${window.getComputedStyle(document.body).fontFamily}`;
  return pen.measureText(line.replace(/\d/g, "0")).width > room;
}

const FIXED = {
  setting: { kernel_policy: "커널 하한선", ai: "AI 연결", ip_ranges: "IP 대역", encryption_key: "암호화 키" }, vulnerability_feed: { all: "모든 자료" },
};
export function targetName({ target_type: type, target_id: id, target_name: name }) {
  const known = name || FIXED[type]?.[id];
  return { line: known || (/^[0-9a-f-]{32,}$/i.test(id) ? id.slice(0, 8) : id), full: known || id }; // 토큰·클러스터·지운 서버의 번호는 길고 뜻이 없어 앞만 적는다
}
export const actorNote = ({ actor_name: name, actor_kind: kind, address }) => [auditActorLabel(kind), address].filter((part) => part && part !== name).join(" · ");

// 누가·어디서·무엇을도 칸에서는 한 줄로 잘린다. 잘린 것은 펼친 행에 다시 적는다.
function cutNames(entry) {
  const { line, full } = targetName(entry);
  return [
    ["사용자", entry.actor_name, overflows(entry.actor_name, ROOM.actor)],
    ["접속 주소", entry.address, overflows(actorNote(entry), ROOM.actor, 12)],
    ["대상", full, line !== full || overflows(line, ROOM.target)],
  ].filter(([, , cut]) => cut).map(([label, value]) => ({ field: label, label, full: value }));
}

const Lines = ({ changes, part }) => <dl className="audit-changes">
  {changes.map((change) => <div key={change.field}><dt>{change.label}</dt><dd>{change[part]}</dd></div>)}
</dl>;

const unfold = expandCell(() => "모두 보기");
export function changeCell(entry, state) {
  const changes = changesOf(entry), shown = changes.slice(0, LINES);
  const cut = changes.length > shown.length || shown.some(({ label, line, counted }) => counted || overflows(label + line, ROOM.change));
  return <div className="audit-summary"><Lines changes={shown} part="line" />
    {(cut || cutNames(entry).length > 0) && unfold(entry, state)}</div>;
}
export const wholeEntry = (entry) => <Lines changes={[...cutNames(entry), ...changesOf(entry)]} part="full" />;
