/* Admin Console: shared state, constants and page-level helpers.
 * Loaded after /assets/app.js ($, esc, formatDate, shortDate, NG); every other js/ file uses it. */
"use strict";

const api = NG.api;
let incidents = [], shadowTools = [], shadowEvents = [], resolutionCategories = {}, intel = null, intelHours = 24;

// Five data categories. Colours: validated categorical palette for this dark surface
// (#111c2d): lightness band, chroma, CVD and normal-vision separation, 3:1 contrast.
// HTML uses the matching .c-<KEY> classes (/assets/ui.css); `color` is for SVG attributes only.
const CATS = {
  PERSONAL:    { label: "Personal Data",    el: "Προσωπικά",   color: "#3987e5" },
  FINANCIAL:   { label: "Financial Data",   el: "Οικονομικά",  color: "#d95926" },
  CREDENTIALS: { label: "Credentials",      el: "Διαπιστευτήρια", color: "#199e70" },
  BUSINESS:    { label: "Business Data",    el: "Εταιρικά",    color: "#c98500" },
  MEDICAL:     { label: "Medical Data",     el: "Ιατρικά",     color: "#d55181" },
  THREAT:      { label: "Threat signal",    el: "Prompt injection", color: "#7d8ea6" },
};
const WINDOW_LABEL = { 1: "τελευταία ώρα", 24: "24 ώρες", 168: "7 ημέρες" };
const BUCKET_LABEL = { 300: "ανά 5 λεπτά", 3600: "ανά ώρα", 86400: "ανά ημέρα" };
const CAT_ORDER = ["PERSONAL", "FINANCIAL", "CREDENTIALS", "BUSINESS", "MEDICAL"];
const STATUS_EL = { OPEN: "Open", ACKNOWLEDGED: "Acknowledged", INVESTIGATING: "Investigating", RESOLVED: "Resolved", AUTO_CLOSED: "Auto-closed" };
const POLICY_ICON = { BLOCK: "🛑 BLOCK", WARN: "⚠️ WARN", REDACT: "✂️ REDACT", ALLOW: "✅ ALLOW" };
function policyTags(action) {
  if (action === "WARN_REDACT") return `<span class="tag WARN">${POLICY_ICON.WARN}</span> <span class="tag REDACT">${POLICY_ICON.REDACT}</span>`;
  return `<span class="tag ${esc(action)}">${esc(POLICY_ICON[action] || action)}</span>`;
}
const ACTION_EL = { ACKNOWLEDGE: "Ανάληψη", INVESTIGATE: "Διερεύνηση", RESOLVE: "Επίλυση" };

function setConnection(text, ok = false) {
  $("connectionText").textContent = text;
  $("connDot").className = ok ? "ok" : "bad";
}
// The analyst is always the signed-in admin (the server records the same identity).
const analyst = () => NG.session ? (NG.session.name || NG.session.email) : "";
function showAnalyst() {
  const name = analyst();
  $("analystName2").textContent = name || "Analyst";
  $("analystText").textContent = NG.session ? `${NG.session.email} · admin` : "";
  $("analystAvatar").textContent = name ? name.split(/[\s._@-]+/).filter(Boolean).slice(0, 2).map(w => w[0].toUpperCase()).join("") : "?";
}
function updateHeroStats() {
  if (intel) {
    $("statWindow").textContent = WINDOW_LABEL[intel.hours] || `${intel.hours} ώρες`;
    $("statFindings").textContent = intel.total_findings.toLocaleString("el-GR");
    $("statFindingsSub").textContent = intel.total_incidents ? `${Math.round(100 * intel.incidents_with_findings / intel.total_incidents)}% ελέγχων` : "";
  }
  const active = incidents.filter(x => ["OPEN", "ACKNOWLEDGED", "INVESTIGATING"].includes(x.status));
  $("statActive").textContent = active.length;
  const crit = active.filter(x => x.risk === "CRITICAL").length;
  $("statCritical").textContent = crit ? `${crit} critical` : "";
  $("statCritical").classList.toggle("hot", crit > 0);
  if (shadowTools.length) {
    const un = shadowTools.filter(t => t.status === "UNAPPROVED").length;
    $("statUnapproved").textContent = un;
    $("statTools").textContent = `από ${shadowTools.length}`;
  }
}
$("refreshAllBtn").onclick = async () => {
  $("refreshAllBtn").disabled = true;
  await loadDashboard();
  $("refreshAllBtn").disabled = false;
};
// Highlight the tab of the section in view.
const tabLinks = [...document.querySelectorAll(".tab")];
const spy = new IntersectionObserver(entries => entries.forEach(e => {
  if (e.isIntersecting) tabLinks.forEach(t => t.classList.toggle("active", t.getAttribute("href") === `#${e.target.id}`));
}), { rootMargin: "-40% 0px -55% 0px" });
["intelligence", "investigations", "dlp-policy", "shadow-radar", "users"].forEach(id => $(id) && spy.observe($(id)));
function duration(ms) {
  if (!(ms >= 0)) return "—";
  const m = Math.round(ms / 60000);
  if (m < 60) return `${m} λεπ.`;
  const h = m / 60;
  return h < 48 ? `${h.toFixed(1)} ώρ.` : `${(h / 24).toFixed(1)} ημ.`;
}
const catChip = key => key && CATS[key]
  ? `<span class="cat-chip c-${key}"><i class="dot"></i>${esc(CATS[key].label)}</span>` : '<span class="muted">—</span>';

async function loadDashboard() {
  showAnalyst();
  await Promise.allSettled([loadIncidents(), loadIntelligence(), loadShadowRadar(), loadPolicy(), loadUsers(), loadInstalls()]);
  updateHeroStats();
}
