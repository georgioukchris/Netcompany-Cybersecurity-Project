/* Admin Console: shared state, constants and helpers used by every section module. */
import { $, esc, NG, t, has, num, html } from "/assets/app.js";

export const api = NG.api;

/** Data shared between sections (one object, so every module sees the same values). */
export const state = {
  incidents: [], incidentStats: null, resolutionCategories: {},
  shadowTools: [], shadowEvents: [],
  intel: null, intelHours: 24,
};

// Data categories. Colours: validated categorical palette for this dark surface (#111c2d):
// lightness band, chroma, CVD and normal-vision separation, 3:1 contrast.
// HTML uses the matching .c-<KEY> classes (/assets/ui.css); `color` is for SVG attributes only.
export const CATS = {
  PERSONAL: { color: "#3987e5" }, FINANCIAL: { color: "#d95926" }, CREDENTIALS: { color: "#199e70" },
  BUSINESS: { color: "#c98500" }, MEDICAL: { color: "#d55181" }, THREAT: { color: "#7d8ea6" },
};
export const CAT_ORDER = ["PERSONAL", "FINANCIAL", "CREDENTIALS", "BUSINESS", "MEDICAL"];
export const catLabel = key => t(`admin.cat.${key}`);
export const windowLabel = hours => t(`admin.window.${hours}`);
export const bucketLabelText = seconds => t(`admin.bucket.${seconds}`);
const labelOr = (prefix, value) => has(`${prefix}.${value}`) ? t(`${prefix}.${value}`) : String(value ?? "");
export const statusLabel = status => labelOr("admin.status", status);
export const actionLabel = action => labelOr("admin.action", action);

const POLICY_ICON = { BLOCK: "🛑 BLOCK", WARN: "⚠️ WARN", REDACT: "✂️ REDACT", ALLOW: "✅ ALLOW" };
export function policyTags(action) {
  if (action === "WARN_REDACT") return html`<span class="tag WARN">${POLICY_ICON.WARN}</span> <span class="tag REDACT">${POLICY_ICON.REDACT}</span>`;
  return html`<span class="tag ${esc(action)}">${esc(POLICY_ICON[action] || action)}</span>`;
}
export const catChip = key => key && CATS[key]
  ? html`<span class="cat-chip c-${key}"><i class="dot"></i>${esc(catLabel(key))}</span>` : html`<span class="muted">—</span>`;

export function setConnection(text, ok = false) {
  $("connectionText").textContent = text;
  $("connDot").className = ok ? "ok" : "bad";
}

/** The analyst is always the signed-in admin (the server records the same identity). */
export const analyst = () => NG.session ? (NG.session.name || NG.session.email) : "";
export function showAnalyst() {
  const name = analyst();
  $("analystName2").textContent = name || t("admin.analyst");
  $("analystText").textContent = NG.session ? t("admin.analyst_line", { email: NG.session.email }) : "";
  $("analystAvatar").textContent = name ? name.split(/[\s._@-]+/).filter(Boolean).slice(0, 2).map(w => w[0].toUpperCase()).join("") : "?";
}

export function updateHeroStats() {
  const { intel, incidents, shadowTools } = state;
  if (intel) {
    $("statWindow").textContent = windowLabel(intel.hours);
    $("statFindings").textContent = num(intel.total_findings);
    $("statFindingsSub").textContent = intel.total_incidents
      ? t("admin.stats.of_checks", { pct: Math.round(100 * intel.incidents_with_findings / intel.total_incidents) }) : "";
  }
  // Counts over ALL incidents (server stats), not only the page on screen.
  const stats = state.incidentStats;
  const active = stats ? (stats.open || 0) + (stats.acknowledged || 0) + (stats.investigating || 0)
    : incidents.filter(x => ["OPEN", "ACKNOWLEDGED", "INVESTIGATING"].includes(x.status)).length;
  $("statActive").textContent = active;
  const crit = stats ? stats.active_critical || 0
    : incidents.filter(x => ["OPEN", "ACKNOWLEDGED", "INVESTIGATING"].includes(x.status) && x.risk === "CRITICAL").length;
  $("statCritical").textContent = crit ? t("admin.stats.critical", { n: crit }) : "";
  $("statCritical").classList.toggle("hot", crit > 0);
  if (shadowTools.length) {
    $("statUnapproved").textContent = shadowTools.filter(x => x.status === "UNAPPROVED").length;
    $("statTools").textContent = t("admin.stats.of_tools", { n: shadowTools.length });
  }
}

export function duration(ms) {
  if (!(ms >= 0)) return "—";
  const m = Math.round(ms / 60000);
  if (m < 60) return t("admin.duration.minutes", { n: m });
  const h = m / 60;
  return h < 48 ? t("admin.duration.hours", { n: h.toFixed(1) }) : t("admin.duration.days", { n: (h / 24).toFixed(1) });
}
