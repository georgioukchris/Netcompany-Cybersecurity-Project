/* Admin Console: Sensitive Data Intelligence (cards, trend and provider charts).
 * Loaded after /assets/app.js ($, esc, formatDate, shortDate, NG) and js/core.js. */
"use strict";

// =================== 5. Sensitive Data Intelligence ===================
document.querySelectorAll("#intelWindow button").forEach(b => b.onclick = () => {
  document.querySelectorAll("#intelWindow button").forEach(x => x.classList.toggle("on", x === b));
  intelHours = Number(b.dataset.hours);
  loadIntelligence();
});
$("intelTableBtn").onclick = () => {
  const show = $("intelTable").hidden;
  $("intelTable").hidden = !show; $("intelCharts").hidden = show;
  $("intelTableBtn").setAttribute("aria-pressed", String(show));
  $("intelTableBtn").textContent = show ? "◔ Γραφήματα" : "▤ Πίνακας";
};
async function loadIntelligence() {
  try {
    intel = await api(`/api/admin/intelligence?hours=${intelHours}`);
    renderIntelligence();
  } catch (err) {
    $("catCards").innerHTML = `<p class="empty">${esc(err.message)}</p>`;
  }
}
function renderIntelligence() {
  const d = intel;
  $("intelThreatNote").textContent = d.threat_signals ? ` · Επιπλέον ${d.threat_signals} σήματα prompt injection.` : "";
  $("catCards").innerHTML = d.categories.map(c => `
    <article class="cat-card c-${c.key}">
      <div class="cat-top"><span class="cat-name"><i></i>${esc(c.label)}</span><span class="cat-share">${c.share.toLocaleString("el-GR")}%</span></div>
      <strong>${c.findings.toLocaleString("el-GR")}</strong><small>ευρήματα · ${c.incidents} συμβάντα</small>
      <div class="share-bar" role="img" aria-label="${esc(c.label)}: ${c.share}% των ευρημάτων"><span data-share="${Number(c.share) || 0}"></span></div>
      <p class="cat-ex">${esc(c.examples)}</p>
      <div class="type-list">${c.types.length ? c.types.slice(0, 4).map(t => `<span>${esc(t.type)} <b>${t.findings}</b></span>`).join("") : '<span class="muted">Κανένα εύρημα</span>'}</div>
    </article>`).join("");
  // Widths through the CSSOM (allowed by the CSP), not inline style attributes.
  $("catCards").querySelectorAll(".share-bar span[data-share]").forEach(s => { s.style.width = `${s.dataset.share}%`; });
  $("trendLegend").innerHTML = CAT_ORDER.map(k => `<span class="c-${k}"><i class="dot"></i>${CATS[k].label}</span>`).join("");
  drawTrend(); drawProviders(); renderIntelTable(); updateHeroStats();
}
// Time buckets aligned to the Unix epoch, exactly like the backend query.
function bucketRange(hours, size) {
  const now = Math.floor(Date.now() / 1000);
  const last = Math.floor(now / size) * size;
  const first = Math.floor((now - hours * 3600) / size) * size;
  const out = [];
  for (let t = first; t <= last; t += size) out.push(t);
  return out;
}
const pad2 = n => String(n).padStart(2, "0");
function bucketLabel(t, size) {
  const d = new Date(t * 1000);
  return size >= 86400 ? `${pad2(d.getDate())}/${pad2(d.getMonth() + 1)}` : `${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}
function bucketTitle(t, size) {
  const a = new Date(t * 1000), b = new Date((t + size) * 1000);
  const day = `${pad2(a.getDate())}/${pad2(a.getMonth() + 1)}/${a.getFullYear()}`;
  return size >= 86400 ? day : `${day} · ${pad2(a.getHours())}:${pad2(a.getMinutes())}–${pad2(b.getHours())}:${pad2(b.getMinutes())}`;
}
// Axis top = 4 × a whole-number step, so every gridline label is an integer.
// Small ranges use any integer step (23 -> 6,12,18,24); larger ones 1/2/2.5/5 × 10^n.
function niceMax(v) {
  const raw = Math.max(1, v) / 4;
  if (raw <= 10) return Math.ceil(raw) * 4;
  const p = 10 ** Math.floor(Math.log10(raw));
  return [1, 2, 2.5, 5, 10].map(m => m * p).find(st => st >= raw) * 4;
}
const tip = $("vizTip");
function showTip(evt, html) {
  tip.innerHTML = html; tip.hidden = false;
  const r = tip.getBoundingClientRect();
  let x = evt.clientX + 14, y = evt.clientY + 14;
  if (x + r.width > innerWidth - 8) x = evt.clientX - r.width - 14;
  if (y + r.height > innerHeight - 8) y = evt.clientY - r.height - 14;
  tip.style.left = `${x}px`; tip.style.top = `${y}px`;
}
function hideTip() { tip.hidden = true; }
function roundedTop(x, y, w, h, r) {
  r = Math.min(r, w / 2, h);
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
}
function roundedRight(x, y, w, h, r) {
  r = Math.min(r, h / 2, w);
  return `M${x},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h - r}Q${x + w},${y + h} ${x + w - r},${y + h}H${x}Z`;
}
// Monotone cubic interpolation (no overshoot below 0 or between points).
function monotonePath(pts, move = true) {
  const n = pts.length;
  if (n < 2) return pts.length ? `${move ? "M" : "L"}${pts[0][0]},${pts[0][1]}` : "";
  const dx = [], m = [], t = [];
  for (let i = 0; i < n - 1; i++) { dx[i] = pts[i + 1][0] - pts[i][0]; m[i] = (pts[i + 1][1] - pts[i][1]) / dx[i]; }
  t[0] = m[0]; t[n - 1] = m[n - 2];
  for (let i = 1; i < n - 1; i++) t[i] = m[i - 1] * m[i] <= 0 ? 0 : 3 * (dx[i - 1] + dx[i]) / ((2 * dx[i] + dx[i - 1]) / m[i - 1] + (dx[i] + 2 * dx[i - 1]) / m[i]);
  let d = `${move ? "M" : "L"}${pts[0][0]},${pts[0][1]}`;
  for (let i = 0; i < n - 1; i++) {
    const h = dx[i] / 3;
    d += `C${pts[i][0] + h},${pts[i][1] + h * t[i]} ${pts[i + 1][0] - h},${pts[i + 1][1] - h * t[i + 1]} ${pts[i + 1][0]},${pts[i + 1][1]}`;
  }
  return d;
}
function drawTrend() {
  const el = $("trendChart");
  const size = intel.bucket_seconds;
  $("trendTitle").textContent = `Ευρήματα ${BUCKET_LABEL[size] || ""}`;
  const byDay = Object.fromEntries((intel.trend || []).map(t => [t.bucket, t]));
  const days = bucketRange(intel.hours, size);
  const val = (d, k) => byDay[d]?.[k] || 0;
  const totals = days.map(d => CAT_ORDER.reduce((n, k) => n + val(d, k), 0));
  const W = Math.max(320, el.clientWidth || 600), H = 230, L = 32, R = 12, T = 12, B = 26;
  const max = niceMax(Math.max(1, ...totals));
  const x = i => L + (days.length === 1 ? (W - L - R) / 2 : i * (W - L - R) / (days.length - 1));
  const y = v => T + (H - T - B) * (1 - v / max);
  // cumulative tops per category, bottom -> top in fixed category order
  const cum = []; let lower = days.map(() => 0);
  CAT_ORDER.forEach(k => { const upper = lower.map((v, i) => v + val(days[i], k)); cum.push({ k, lower, upper }); lower = upper; });
  let svg = `<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" role="img" aria-label="Ευρήματα ανά χρονικό διάστημα και κατηγορία"><defs>` +
    CAT_ORDER.map(k => `<linearGradient id="g-${k}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${CATS[k].color}" stop-opacity=".55"/><stop offset="1" stop-color="${CATS[k].color}" stop-opacity=".12"/></linearGradient>`).join("") + `</defs>`;
  for (let i = 0; i <= 4; i++) {
    const v = max * i / 4, yy = y(v);
    svg += `<line x1="${L}" x2="${W - R}" y1="${yy}" y2="${yy}" class="grid"/><text x="${L - 8}" y="${yy + 3}" class="axis" text-anchor="end">${Math.round(v)}</text>`;
  }
  cum.forEach(({ k, lower, upper }) => {
    if (upper.every((v, i) => v === lower[i])) return;
    const up = upper.map((v, i) => [x(i), y(v)]), lo = lower.map((v, i) => [x(i), y(v)]).reverse();
    svg += `<path d="${monotonePath(up)}${monotonePath(lo, false)}Z" fill="url(#g-${k})"/>`;
    svg += `<path d="${monotonePath(up)}" fill="none" stroke="${CATS[k].color}" stroke-width="2" stroke-linejoin="round"/>`;
  });
  const labelEvery = Math.ceil(days.length / 7);
  days.forEach((d, i) => {
    const edge = i === 0 ? "start" : i === days.length - 1 ? "end" : "middle";
    if (i % labelEvery === 0 && days.length - 1 - i >= labelEvery / 2 || i === days.length - 1)
      svg += `<text x="${x(i)}" y="${H - 7}" class="axis" text-anchor="${edge}">${bucketLabel(d, size)}</text>`;
  });
  svg += `<g class="cross" visibility="hidden"><line class="cross-line" y1="${T}" y2="${H - B}"/>` +
    CAT_ORDER.map(k => `<circle r="4.5" fill="${CATS[k].color}" stroke="#1e2453" stroke-width="2" data-k="${k}"/>`).join("") + `</g>`;
  svg += `<rect class="hit" x="${L}" y="${T}" width="${W - L - R}" height="${H - T - B}"/>`;
  const sum = CAT_ORDER.map(k => `${CATS[k].label}: ${days.reduce((n, d) => n + val(d, k), 0)}`).join(", ");
  svg = svg.replace('aria-label="Ευρήματα ανά χρονικό διάστημα και κατηγορία"',
    `aria-label="Ευρήματα ${esc(BUCKET_LABEL[size] || "")}, ${esc(WINDOW_LABEL[intel.hours] || "")}. Σύνολα: ${esc(sum)}. Αναλυτικά στην προβολή Πίνακας."`);
  el.innerHTML = svg + "</svg>";
  const cross = el.querySelector(".cross"), line = el.querySelector(".cross-line"), hit = el.querySelector(".hit");
  hit.onmousemove = e => {
    const r = hit.getBoundingClientRect(), px = (e.clientX - r.left) * (W - L - R) / r.width;
    const i = Math.max(0, Math.min(days.length - 1, Math.round(px / ((W - L - R) / Math.max(1, days.length - 1)))));
    const d = days[i];
    cross.setAttribute("visibility", "visible");
    line.setAttribute("x1", x(i)); line.setAttribute("x2", x(i));
    cum.forEach(({ k, upper, lower }) => {
      const c = cross.querySelector(`circle[data-k="${k}"]`);
      c.setAttribute("cx", x(i)); c.setAttribute("cy", y(upper[i]));
      c.setAttribute("visibility", upper[i] > lower[i] ? "visible" : "hidden");
    });
    showTip(e, `<b>${bucketTitle(d, size)}</b>` +
      CAT_ORDER.map(k => `<span class="tip-row c-${k}"><i class="dot"></i>${CATS[k].label}<b>${val(d, k)}</b></span>`).join("") +
      `<span class="tip-row total">Σύνολο<b>${totals[i]}</b></span>`);
  };
  hit.onmouseleave = () => { cross.setAttribute("visibility", "hidden"); hideTip(); };
}
function drawProviders() {
  const el = $("providerChart");
  const rows = (intel.providers || []).slice(0, 8);
  if (!rows.length) { el.innerHTML = '<p class="empty">Δεν υπάρχουν ευρήματα σε αυτό το διάστημα.</p>'; return; }
  const W = Math.max(300, el.clientWidth || 400), rowH = 30, L = 92, R = 40, H = rows.length * rowH + 6;
  const max = Math.max(...rows.map(r => r.findings));
  const sx = v => (W - L - R) * v / max;
  let svg = `<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" role="img" aria-label="Ευρήματα ανά AI provider">`;
  rows.forEach((p, i) => {
    const yy = i * rowH + 7, bh = 12;
    let x = L;
    const present = CAT_ORDER.filter(k => p[k] > 0);
    svg += `<text x="${L - 8}" y="${yy + 11}" class="axis strong" text-anchor="end">${esc(p.provider)}</text>`;
    present.forEach((k, j) => {
      const w = Math.max(1, sx(p[k]) - (j < present.length - 1 ? 2 : 0));
      svg += j === present.length - 1 ? `<path d="${roundedRight(x, yy, w, bh, 6)}" fill="${CATS[k].color}" class="seg-mark" data-p="${i}" data-k="${k}"/>`
        : `<rect x="${x}" y="${yy}" width="${w}" height="${bh}" fill="${CATS[k].color}" class="seg-mark" data-p="${i}" data-k="${k}"/>`;
      x += sx(p[k]);
    });
    svg += `<text x="${L + sx(p.findings) + 6}" y="${yy + 11}" class="axis">${p.findings}</text>`;
  });
  svg = svg.replace('aria-label="Ευρήματα ανά AI provider"',
    `aria-label="Ευρήματα ανά AI provider: ${esc(rows.map(r => `${r.provider} ${r.findings}`).join(", "))}"`);
  el.innerHTML = svg + "</svg>";
  el.querySelectorAll(".seg-mark").forEach(m => {
    const p = rows[Number(m.dataset.p)], k = m.dataset.k;
    m.onmousemove = e => showTip(e, `<b>${esc(p.provider)}</b><br><span class="tip-row c-${k}"><i class="dot"></i>${CATS[k].label}<b>${p[k]}</b></span><span class="tip-row total">Σύνολο provider<b>${p.findings}</b></span>`);
    m.onmouseleave = hideTip;
  });
}
function renderIntelTable() {
  const d = intel;
  $("intelTable").innerHTML = `<table><thead><tr><th>ΚΑΤΗΓΟΡΙΑ</th><th>ΕΥΡΗΜΑΤΑ</th><th>ΠΟΣΟΣΤΟ</th><th>ΣΥΜΒΑΝΤΑ</th><th>ΤΥΠΟΙ</th></tr></thead><tbody>` +
    d.categories.map(c => `<tr class="static"><td>${catChip(c.key)}</td><td>${c.findings}</td><td>${c.share}%</td><td>${c.incidents}</td><td>${esc(c.types.map(t => `${t.type} (${t.findings})`).join(", ") || "—")}</td></tr>`).join("") +
    `</tbody></table><table><thead><tr><th>AI PROVIDER</th>${CAT_ORDER.map(k => `<th>${CATS[k].label.toUpperCase()}</th>`).join("")}<th>ΣΥΝΟΛΟ</th></tr></thead><tbody>` +
    (d.providers.length ? d.providers.map(p => `<tr class="static"><td>${esc(p.provider)}</td>${CAT_ORDER.map(k => `<td>${p[k]}</td>`).join("")}<td><b>${p.findings}</b></td></tr>`).join("") : '<tr class="static"><td colspan="7" class="empty">—</td></tr>') +
    `</tbody></table>`;
}
let resizeTimer;
addEventListener("resize", () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(() => { if (intel) { drawTrend(); drawProviders(); } }, 150); });
