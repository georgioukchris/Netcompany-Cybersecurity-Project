/* Admin Console: AI Shadow Radar (inventory and events).
 * Loaded after /assets/app.js ($, esc, formatDate, shortDate, NG) and js/core.js. */
"use strict";

// --------------------------- AI Shadow Radar ---------------------------
async function loadShadowRadar() {
  $("refreshShadowBtn").disabled = true; $("refreshShadowBtn").textContent = "Φόρτωση…";
  try {
    const [inventory, events] = await Promise.all([
      api("/api/admin/shadow/inventory"),
      api("/api/admin/shadow/events?limit=100")
    ]);
    shadowTools = Array.isArray(inventory.tools) ? inventory.tools : [];
    shadowEvents = Array.isArray(events.events) ? events.events : [];
    renderShadowRadar(); updateHeroStats();
  } catch (err) {
    $("shadowToolRows").innerHTML = `<tr><td colspan="6" class="empty">${esc(err.message)}</td></tr>`;
    $("shadowEventRows").innerHTML = `<tr><td colspan="6" class="empty">${esc(err.message)}</td></tr>`;
  } finally {
    $("refreshShadowBtn").disabled = false; $("refreshShadowBtn").textContent = "↻ Ανανέωση";
  }
}
function renderShadowRadar() {
  const unapproved = shadowTools.filter(t => t.status === "UNAPPROVED").length;
  const visits = shadowTools.reduce((n, t) => n + Number(t.events_7d || 0), 0);
  const teams = new Set(shadowTools.flatMap(t => t.teams || [])).size;
  $("shadowToolsMetric").textContent = shadowTools.length;
  $("shadowUnapprovedMetric").textContent = unapproved;
  $("shadowEventsMetric").textContent = visits;
  $("shadowTeamsMetric").textContent = teams;
  $("shadowRowCount").textContent = `${shadowTools.length} AI domains`;
  $("shadowToolRows").innerHTML = shadowTools.length ? shadowTools.map(t => `<tr>
    <td><b>${esc(t.provider_name)}</b><br><small>${esc(t.category)}</small></td>
    <td>${esc(t.domain)}</td>
    <td><select class="status-select ${esc(t.status)}" data-tool-id="${esc(t.id)}" aria-label="Policy status for ${esc(t.provider_name)}">
      <option value="APPROVED" ${t.status === "APPROVED" ? "selected" : ""}>APPROVED</option>
      <option value="REVIEW" ${t.status === "REVIEW" ? "selected" : ""}>REVIEW</option>
      <option value="UNAPPROVED" ${t.status === "UNAPPROVED" ? "selected" : ""}>UNAPPROVED</option>
    </select></td>
    <td>${Number(t.events_7d || 0)}</td>
    <td>${esc((t.teams || []).join(", ") || "—")}</td>
    <td>${esc(formatDate(t.last_seen))}</td>
  </tr>`).join("") : '<tr><td colspan="6" class="empty">Δεν υπάρχουν AI tools στο inventory.</td></tr>';
  document.querySelectorAll(".status-select").forEach(select => select.onchange = () => updateShadowStatus(select));
  $("shadowEventRows").innerHTML = shadowEvents.length ? shadowEvents.map(e => `<tr>
    <td>${esc(e.provider_name)}</td><td>${esc(e.domain)}</td><td>${esc(e.team_label)}</td>
    <td><span class="tag ${e.status_at_time === "APPROVED" ? "ALLOW" : e.status_at_time === "UNAPPROVED" ? "BLOCK" : "WARN"}">${esc(e.status_at_time)}</span></td>
    <td>${esc(e.source)}</td><td>${esc(formatDate(e.observed_at))}</td>
  </tr>`).join("") : '<tr><td colspan="6" class="empty">Δεν υπάρχουν ακόμη events. Εγκατέστησε το extension ή φόρτωσε synthetic demo data.</td></tr>';
}
async function updateShadowStatus(select) {
  const toolId = select.dataset.toolId, status = select.value;
  select.disabled = true;
  try {
    await api(`/api/admin/shadow/tools/${encodeURIComponent(toolId)}`, {
      method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ status })
    });
    await loadShadowRadar();
  } catch (err) {
    NG.toast(`Δεν αποθηκεύτηκε η πολιτική: ${err.message}`, "error");
    await loadShadowRadar();
  } finally { select.disabled = false; }
}
$("seedShadowBtn").onclick = async () => {
  if (!await NG.confirmDialog("Θα προστεθούν 48 synthetic demo events, με source «synthetic-demo».", { title: "Demo data", ok: "Προσθήκη" })) return;
  try {
    const result = await api("/api/admin/shadow/demo-seed", { method: "POST" });
    NG.toast(`Προστέθηκαν ${result.inserted} synthetic events.`, "ok"); await loadShadowRadar();
  } catch (err) { NG.toast(`Αποτυχία δημιουργίας demo data: ${err.message}`, "error"); }
};
