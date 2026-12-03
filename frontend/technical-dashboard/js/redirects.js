/* Admin Console section: Safe Redirect metrics (unapproved AI service -> company Secure AI Chat). */
import { $, esc, t, num, html, setHtml } from "/assets/app.js";
import { api } from "./core.js";

export function init() {
  $("refreshRedirectBtn").onclick = load;
  $("redirectDays").onchange = load;
}

const rows = (list, nameKey) => list.length
  ? list.map(r => html`<tr class="static"><td><b>${esc(r[nameKey])}</b></td><td>${num(r.created)}</td><td>${num(r.redeemed)}</td></tr>`)
  : html`<tr class="static"><td colspan="3" class="empty">${esc(t("admin.redirect.none"))}</td></tr>`;

export async function load() {
  try {
    const d = await api(`/api/admin/safe-redirect?days=${encodeURIComponent($("redirectDays").value)}`);
    $("redirectVisits").textContent = num(d.unapproved_visits);
    $("redirectCreated").textContent = num(d.created);
    $("redirectRedeemed").textContent = num(d.redeemed);
    $("redirectRate").textContent = d.unapproved_visits ? `${Math.round(100 * d.created / d.unapproved_visits)}%` : "—";
    $("redirectMode").textContent = t(`admin.redirect.mode.${d.mode}`) + t("admin.redirect.mode_hint", { ttl: d.ttl_seconds });
    setHtml($("redirectProviderRows"), rows(d.by_provider, "provider_name"));
    setHtml($("redirectTeamRows"), rows(d.by_team, "team_label"));
  } catch (err) {
    setHtml($("redirectProviderRows"), html`<tr class="static"><td colspan="3" class="empty">${esc(err.message)}</td></tr>`);
  }
}

export default { id: "safe-redirect", init, load };
