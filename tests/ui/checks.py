"""여러 화면 시험이 함께 쓰는 검사."""
from __future__ import annotations

import re

NAME_CHECK_JS = """() => {
  const bad = [];
  const nameOf = (el) => {
    const aria = (el.getAttribute('aria-label') || '').trim(); if (aria) return aria;
    const by = el.getAttribute('aria-labelledby');
    if (by) { const t = by.split(/\\s+/).map((id) => (document.getElementById(id) || {}).textContent || '').join(' ').trim(); if (t) return t; }
    if (el.labels && el.labels.length) { const t = [...el.labels].map((l) => l.textContent).join(' ').trim(); if (t) return t; }
    return '';
  };
  let inputs = 0;
  for (const el of document.querySelectorAll('input, select, textarea')) {
    if (el.type === 'hidden') continue;
    inputs += 1;
    if (!nameOf(el)) bad.push(el.outerHTML.slice(0, 140));
  }
  let buttons = 0;
  for (const el of document.querySelectorAll('button, a[href]')) {
    buttons += 1;
    if (!((el.getAttribute('aria-label') || el.textContent || '').trim())) bad.push(el.outerHTML.slice(0, 140));
  }
  const levels = [...document.querySelectorAll('#app h1, #app h2, #app h3, #app h4')].map((h) => Number(h.tagName[1]));
  const skips = levels.filter((l, i) => i > 0 && l > levels[i - 1] + 1);
  return { bad, inputs, buttons, skips };
}"""

CONTRAST_JS = """() => {
  const parse = (c) => { const m = c.match(/rgba?\\(([^)]+)\\)/); if (!m) return null; const p = m[1].split(/[ ,\\/]+/).filter(Boolean).map(Number);
    return { r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1 }; };
  const lin = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
  const lum = (c) => 0.2126 * lin(c.r) + 0.7152 * lin(c.g) + 0.0722 * lin(c.b);
  const over = (f, b) => ({ r: f.r * f.a + b.r * (1 - f.a), g: f.g * f.a + b.g * (1 - f.a), b: f.b * f.a + b.b * (1 - f.a), a: 1 });
  const bgOf = (el) => { const stack = [];
    for (let n = el; n; n = n.parentElement) { const c = parse(getComputedStyle(n).backgroundColor); if (c && c.a > 0) { stack.push(c); if (c.a === 1) break; } }
    let base = { r: 255, g: 255, b: 255, a: 1 }; for (const c of stack.reverse()) base = over(c, base); return base; };
  const ratio = (f, b) => { const x = lum(over(f, b)), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
  const seen = { 'badge.ok': 0, 'badge.warn': 0, 'badge.err': 0, badge: 0, notice: 0, th: 0, primary: 0, link: 0, muted: 0, placeholder: 0, error: 0 };
  const bad = [];
  const kindOf = (el) => el.matches('.badge.ok') ? 'badge.ok' : el.matches('.badge.warn') ? 'badge.warn' : el.matches('.badge.err') ? 'badge.err'
    : el.matches('.badge') ? 'badge' : el.closest('.notice') ? 'notice' : el.closest('th') ? 'th' : el.matches('button.primary') ? 'primary'
    : el.closest('.error') ? 'error' : el.matches('a') ? 'link' : el.matches('.muted, .hint') ? 'muted' : null;
  for (const el of document.querySelectorAll('body *')) {
    if (['SCRIPT', 'STYLE', 'OPTION', 'OPTGROUP'].includes(el.tagName)) continue;
    if (el.closest(':disabled') || el.closest('[hidden]')) continue;       // 비활성 컨트롤은 대비 요구에서 제외(WCAG 1.4.3)
    const cs = getComputedStyle(el);
    if (cs.visibility === 'hidden' || cs.display === 'none') continue;
    const direct = [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
    if (!direct) continue;
    const fg = parse(cs.color); if (!fg) continue;
    const bg = bgOf(el); const r = ratio(fg, bg);
    const kind = kindOf(el); if (kind) seen[kind] += 1;
    if (r < 4.5) bad.push({ text: el.textContent.trim().slice(0, 30), cls: el.className, ratio: Math.round(r * 100) / 100, fg: cs.color, bg: `rgb(${bg.r|0},${bg.g|0},${bg.b|0})` });
  }
  for (const el of document.querySelectorAll('input[placeholder], textarea[placeholder]')) {
    if (el.disabled) continue;
    const fg = parse(getComputedStyle(el, '::placeholder').color); if (!fg) continue;
    const r = ratio(fg, bgOf(el)); seen.placeholder += 1;
    if (r < 4.5) bad.push({ text: 'placeholder:' + el.placeholder, ratio: Math.round(r * 100) / 100 });
  }
  return { bad, seen };
}"""

ROW_METRICS_JS = """() => {
  const td = document.querySelector('#app tbody td');
  const cs = getComputedStyle(td);
  const box = document.querySelector('#app .scroll');
  const flagged = [...document.querySelectorAll('#app td.asset')].find((c) => c.querySelectorAll('.badge').length >= 2);
  return {
    lineHeight: parseFloat(cs.lineHeight),
    gutter: parseFloat(cs.paddingTop) + parseFloat(cs.paddingBottom) + parseFloat(cs.borderBottomWidth),     // 행의 세로 여백: 칸 위아래 패딩 + 아래 선
    fits: box.scrollWidth <= box.clientWidth,
    flagged: flagged ? { cell: getComputedStyle(flagged).whiteSpace, link: getComputedStyle(flagged.querySelector('a')).whiteSpace } : null,
    rows: [...document.querySelectorAll('#app tbody tr')].map((tr) => ({ host: tr.children[1].textContent.trim(), height: tr.getBoundingClientRect().height })),
  };
}"""


def rows_over_two_lines(metrics) -> list[tuple[str, float]]:
    line = metrics["lineHeight"]
    assert isinstance(line, (int, float)) and line > 0, line        # 'normal' 이면 NaN 이라 비교가 모두 거짓이 되어 빈 단언이 된다
    limit = metrics["gutter"] + 2.5 * line                          # 인라인 배지·칩 상자가 줄을 조금 키우므로 반 줄의 여유. 세 줄은 넘는다
    return sorted(((r["host"], r["height"]) for r in metrics["rows"] if r["height"] > limit), key=lambda t: -t[1])


def assert_usable(page, *, refused: bool = False) -> None:
    """지금 보이는 화면이 가로로 넘치지 않고, 모든 칸과 단추에 이름이 있고, 글자가 읽히고, 빈 값이 글자로 새지 않고, 콘솔에 오류가 없다.

    refused: 서버의 거절(4xx·5xx)을 일부러 일으킨 시험. 브라우저가 콘솔에 남긴 거절 기록만 뺀다."""
    widths = page.evaluate("() => [document.documentElement.scrollWidth, document.body.scrollWidth, innerWidth]")
    assert max(widths[:2]) <= widths[2], widths
    names = page.evaluate(NAME_CHECK_JS)
    assert names["bad"] == [] and names["skips"] == [], names
    faint = page.evaluate(CONTRAST_JS)["bad"]
    assert faint == [], faint
    leaked = re.findall(r".*\b(?:null|undefined|NaN)\b.*", page.locator("body").inner_text())
    assert leaked == [], leaked
    problems = [line for line in page.problems if not (refused and "Failed to load resource" in line)]
    assert problems == [], problems
