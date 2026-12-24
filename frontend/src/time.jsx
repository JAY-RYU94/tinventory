// 시각: 목록은 'YYYY-MM-DD HH:mm' 로 줄이고 전체 시각은 툴팁(title)에 둔다.
const pad2 = (n) => String(n).padStart(2, "0");
export function fmtTime(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (isNaN(d)) return String(iso);
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}
export function fmtFull(iso) {
  const d = new Date(iso);
  return isNaN(d) ? String(iso) : d.toLocaleString("ko-KR", { hour12: false });
}
// 서버에 보내는 UTC 시각(초 단위, …Z). 시각으로 읽을 수 없으면 빈 문자열이다.
export function utcTime(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "" : date.toISOString().replace(/\.\d{3}Z$/, "Z");
}
// 날짜 입력(YYYY-MM-DD)은 '브라우저 로컬 자정'이다 — 표의 시각(fmtTime)도 로컬로 보인다. 시간대 없이 보내면 서버가 UTC 로 읽어(한국은 9시간 어긋남)
// 로컬 자정~UTC 자정 사이의 이벤트가 빠진다. 그래서 그 순간을 UTC 시각(Z)으로 바꿔 보낸다. 형식이 틀린 값은 그대로 보내 서버가 422 로 알리게 한다.
export function localMidnightUtc(ymd) {
  const midnight = `${ymd}T00:00:00`; // 오프셋 없는 날짜-시각 문자열은 로컬 시각으로 해석된다(ES 명세)
  return utcTime(midnight) || midnight;
}
export const timeEl = (iso) => iso ? <time dateTime={iso} title={fmtFull(iso)}>{fmtTime(iso)}</time> : "-";
export const stamp = (iso) => { const t = Date.parse(iso); return Number.isNaN(t) ? null : t; };
export function ago(iso) {
  const d = new Date(iso);
  if (isNaN(d)) return "-";
  const s = Math.max(0, (Date.now() - d.getTime()) / 1000);
  if (s < 90) return "방금 전";
  if (s < 5400) return `${Math.round(s / 60)}분 전`;
  if (s < 129600) return `${Math.round(s / 3600)}시간 전`;
  return `${Math.round(s / 86400)}일 전`;
}
export const agoEl = (iso) => iso ? <time dateTime={iso} title={fmtFull(iso)}>{ago(iso)}</time> : "-";
export const compactKstTime = (iso) => {
  if (!iso) return <span className="muted">미지정</span>;
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return <time dateTime={iso} title={String(iso)}>{String(iso)}</time>;
  const parts = new Map(new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Seoul", year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", hourCycle: "h23",
  }).formatToParts(date).map((part) => [part.type, part.value]));
  const full = `${parts.get("year")}-${parts.get("month")}-${parts.get("day")} ${parts.get("hour")}:${parts.get("minute")} KST`;
  return <time dateTime={iso} title={full}>{parts.get("month")}-{parts.get("day")} {parts.get("hour")}:{parts.get("minute")}</time>;
};
