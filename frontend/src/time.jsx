// 시각은 모든 화면이 브라우저의 시간대로 'YYYY-MM-DD HH:mm' 을 보여 준다. 초와 시간대는 툴팁(title)에 둔다.
const pad2 = (n) => String(n).padStart(2, "0");
export function fmtTime(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (isNaN(d)) return String(iso);
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}
// 정한 시간대의 시각. 이 브라우저가 모르는 시간대면 UTC 로 적는다.
export function fmtInZone(iso, timeZone) {
  try {
    return new Intl.DateTimeFormat("ko-KR", { timeZone, year: "numeric", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).format(new Date(iso));
  } catch { return `${new Date(iso).toISOString().slice(0, 16).replace("T", " ")} UTC`; }
}
export const fmtClock = (value) => fmtTime(value).slice(-5); // 곧 지나갈 시각은 날짜 없이 'HH:mm' 만 적는다
export function fmtFull(iso) {
  const d = new Date(iso);
  return isNaN(d) ? String(iso) : d.toLocaleString("ko-KR", { hour12: false, timeZoneName: "short" });
}
// 서버에 보내는 UTC 시각(초 단위, …Z). 시각으로 읽을 수 없으면 빈 문자열이다.
export function utcTime(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "" : date.toISOString().replace(/\.\d{3}Z$/, "Z");
}
// 날짜 입력(YYYY-MM-DD)은 '브라우저 로컬 자정'이다 — 표의 시각(fmtTime)도 로컬로 보인다. 시간대 없이 보내면 서버가 UTC 로 읽어(한국은 9시간 어긋남)
// 로컬 자정~UTC 자정 사이의 이벤트가 빠진다. 그래서 그 순간을 UTC 시각(Z)으로 바꿔 보낸다. 형식이 틀린 값은 그대로 보내 서버가 422 로 알리게 한다.
// days 는 그날부터 며칠 뒤의 자정인지다. 서머타임이 바뀌는 날은 24시간이 아니므로 시간을 더하지 않고 날짜를 옮긴다.
export function localMidnightUtc(ymd, days = 0) {
  const midnight = `${ymd}T00:00:00`; // 오프셋 없는 날짜-시각 문자열은 로컬 시각으로 해석된다(ES 명세)
  const date = new Date(midnight);
  date.setDate(date.getDate() + days);
  return utcTime(date) || midnight;
}
export const timeEl = (iso) => iso ? <time dateTime={iso} title={fmtFull(iso)}>{fmtTime(iso)}</time> : "-";
// 서버가 유닉스 초로 주는 시각
export const epochIso = (seconds) => new Date(seconds * 1000).toISOString();
export const epochEl = (seconds) => timeEl(epochIso(seconds));
export const deadlineEl = (iso) => iso ? timeEl(iso) : <span className="muted">미지정</span>;
export const stamp = (iso) => { const t = Date.parse(iso); return Number.isNaN(t) ? null : t; };
export const duration = (seconds) => (seconds < 5400 ? `${Math.round(seconds / 60)}분`
  : seconds < 129600 ? `${Math.round(seconds / 3600)}시간` : `${Math.round(seconds / 86400)}일`);
export function ago(iso) {
  const d = new Date(iso);
  if (isNaN(d)) return "-";
  const s = Math.max(0, (Date.now() - d.getTime()) / 1000);
  return s < 90 ? "방금 전" : `${duration(s)} 전`;
}
export const agoEl = (iso) => iso ? <time dateTime={iso} title={fmtFull(iso)}>{ago(iso)}</time> : "-";
export function remaining(iso) {
  const days = Math.floor((Date.parse(iso) - Date.now()) / 86400000);
  return days >= 1 ? `${days}일 남음` : days === 0 ? "하루 안에 끝남" : "끝남";
}
