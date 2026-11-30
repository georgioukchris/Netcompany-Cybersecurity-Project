/* Admin Console: browser-extension identities (enrolment codes, installs, policy audit).
 * Loaded after /assets/app.js ($, esc, formatDate, shortDate, NG) and js/core.js. */
"use strict";

// =================== Browser extension identities (per-install credentials) ===================
async function loadInstalls() {
  try {
    const [data, audit] = await Promise.all([api("/api/admin/installs"), api("/api/admin/security-audit?limit=40")]);
    const rows = data.installs || [];
    $("installRows").innerHTML = rows.length ? rows.map(i => {
      const revoked = !!i.revoked_at;
      const expired = !revoked && new Date(i.expires_at) < new Date();
      const state = revoked ? `Ανακλήθηκε${i.revoked_reason ? " · " + esc(i.revoked_reason) : ""}` : expired ? "Έληξε" : "Ενεργό";
      return `<tr class="static"><td><code>${esc(i.install_uid)}</code><small class="sub">v${esc(i.extension_version || "—")}</small></td>
        <td>${esc(i.team_label)}</td><td>${esc(i.last_seen_at ? formatDate(i.last_seen_at) : "ποτέ")}</td>
        <td>${esc(formatDate(i.expires_at))}</td><td>${state}</td>
        <td class="right">${revoked ? "" : `<button class="btn btn-sm btn-danger" data-revoke="${esc(i.id)}">Ανάκληση</button>`}</td></tr>`;
    }).join("") : '<tr class="static"><td colspan="6" class="empty">Κανένα εγγεγραμμένο extension.</td></tr>';
    document.querySelectorAll("#installRows button[data-revoke]").forEach(b => b.onclick = async () => {
      if (!await NG.confirmDialog("Τα credentials αυτού του extension θα ανακληθούν και θα χρειαστεί νέα εγγραφή.", { title: "Ανάκληση extension", ok: "Ανάκληση", danger: true })) return;
      b.disabled = true;
      try { await api(`/api/admin/installs/${encodeURIComponent(b.dataset.revoke)}/revoke`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ reason: "revoked by admin" }) }); }
      catch (err) { NG.toast(`Ανάκληση: ${err.message}`, "error"); }
      loadInstalls();
    });
    $("policyAudit").innerHTML = (audit.events || []).length ? audit.events.map(a => `<li><span class="act">${esc(a.action)}</span>
      <span><b>${esc(a.target)}</b>${a.detail ? ` · ${esc(a.detail)}` : ""} <span class="muted">από ${esc(a.actor)}</span></span>
      <time>${esc(formatDate(a.created_at))}</time></li>`).join("") : '<li class="muted">Καμία αλλαγή ακόμα.</li>';
  } catch (err) {
    $("installRows").innerHTML = `<tr class="static"><td colspan="6" class="empty">${esc(err.message)}</td></tr>`;
  }
}
$("refreshInstallsBtn").onclick = loadInstalls;
$("enrollForm").onsubmit = async e => {
  e.preventDefault();
  const team = $("enrollTeam").value.trim();
  const out = $("enrollResult");
  try {
    const d = await api("/api/admin/installs/enroll-code", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ team_label: team }) });
    out.className = "invite-result warn"; out.hidden = false;
    // textContent only: the code is shown once and never stored in the page's storage.
    out.textContent = `Κωδικός εγγραφής για «${d.team_label}» (μίας χρήσης, λήγει ${formatDate(d.expires_at)}): ${d.code}`;
    loadInstalls();
  } catch (err) { out.className = "invite-result bad"; out.hidden = false; out.textContent = err.message; }
};
