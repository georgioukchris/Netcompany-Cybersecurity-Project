/* Admin Console section: AI Shadow Radar (inventory of AI tools and recent visits). */
import { $, esc, NG, t, formatDate, html, setHtml } from "/assets/app.js";
import { api, state, updateHeroStats } from "./core.js";

export function init() {
  $("refreshShadowBtn").onclick = load;
  $("seedShadowBtn").onclick = async () => {
    if (!await NG.confirmDialog(t("admin.shadow.seed_confirm"), { title: t("admin.shadow.seed_title"), ok: t("admin.shadow.seed_ok") })) return;
    try {
      const result = await api("/api/admin/shadow/demo-seed", { method: "POST" });
      NG.toast(t("admin.shadow.seeded", { n: result.inserted }), "ok"); await load();
    } catch (err) { NG.toast(t("admin.shadow.seed_failed", { error: err.message }), "error"); }
  };
}

export async function load() {
  $("refreshShadowBtn").disabled = true; $("refreshShadowBtn").textContent = t("common.loading");
  try {
    const [inventory, events] = await Promise.all([
      api("/api/admin/shadow/inventory"),
      api("/api/admin/shadow/events?limit=100"),
    ]);
    state.shadowTools = Array.isArray(inventory.tools) ? inventory.tools : [];
    state.shadowEvents = Array.isArray(events.events) ? events.events : [];
    render(); updateHeroStats();
  } catch (err) {
    setHtml($("shadowToolRows"), html`<tr><td colspan="6" class="empty">${esc(err.message)}</td></tr>`);
    setHtml($("shadowEventRows"), html`<tr><td colspan="6" class="empty">${esc(err.message)}</td></tr>`);
  } finally {
    $("refreshShadowBtn").disabled = false; $("refreshShadowBtn").textContent = t("common.refresh");
  }
}

function render() {
  const { shadowTools, shadowEvents } = state;
  const unapproved = shadowTools.filter(x => x.status === "UNAPPROVED").length;
  const visits = shadowTools.reduce((n, x) => n + Number(x.events_7d || 0), 0);
  const teams = new Set(shadowTools.flatMap(x => x.teams || [])).size;
  $("shadowToolsMetric").textContent = shadowTools.length;
  $("shadowUnapprovedMetric").textContent = unapproved;
  $("shadowEventsMetric").textContent = visits;
  $("shadowTeamsMetric").textContent = teams;
  $("shadowRowCount").textContent = t("admin.shadow.domains", { n: shadowTools.length });
  setHtml($("shadowToolRows"), shadowTools.length ? shadowTools.map(x => html`<tr>
    <td><b>${esc(x.provider_name)}</b><br><small>${esc(x.category)}</small></td>
    <td>${esc(x.domain)}</td>
    <td><select class="status-select ${esc(x.status)}" data-tool-id="${esc(x.id)}" aria-label="${esc(t("admin.shadow.status_for", { name: x.provider_name }))}">
      ${["APPROVED", "REVIEW", "UNAPPROVED"].map(s => html`<option value="${s}" ${x.status === s ? "selected" : ""}>${s}</option>`)}
    </select></td>
    <td>${Number(x.events_7d || 0)}</td>
    <td>${esc((x.teams || []).join(", ") || "—")}</td>
    <td>${esc(formatDate(x.last_seen))}</td>
  </tr>`) : html`<tr><td colspan="6" class="empty">${esc(t("admin.shadow.no_tools"))}</td></tr>`);
  document.querySelectorAll(".status-select").forEach(select => select.onchange = () => updateStatus(select));
  setHtml($("shadowEventRows"), shadowEvents.length ? shadowEvents.map(e => html`<tr>
    <td>${esc(e.provider_name)}</td><td>${esc(e.domain)}</td><td>${esc(e.team_label)}</td>
    <td><span class="tag ${e.status_at_time === "APPROVED" ? "ALLOW" : e.status_at_time === "UNAPPROVED" ? "BLOCK" : "WARN"}">${esc(e.status_at_time)}</span></td>
    <td>${esc(e.source)}</td><td>${esc(formatDate(e.observed_at))}</td>
  </tr>`) : html`<tr><td colspan="6" class="empty">${esc(t("admin.shadow.no_events"))}</td></tr>`);
}

async function updateStatus(select) {
  select.disabled = true;
  try {
    await api(`/api/admin/shadow/tools/${encodeURIComponent(select.dataset.toolId)}`, { method: "PATCH", json: { status: select.value } });
  } catch (err) {
    NG.toast(t("admin.shadow.save_failed", { error: err.message }), "error");
  } finally {
    await load();
    select.disabled = false;
  }
}

export default { id: "shadow-radar", init, load };
