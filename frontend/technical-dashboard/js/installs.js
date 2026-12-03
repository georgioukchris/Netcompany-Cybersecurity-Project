/* Admin Console section: browser-extension identities (enrolment codes, installs, policy audit). */
import { $, esc, NG, t, formatDate, html, setHtml } from "/assets/app.js";
import { api } from "./core.js";

export function init() {
  $("refreshInstallsBtn").onclick = load;
  $("enrollForm").onsubmit = async e => {
    e.preventDefault();
    const out = $("enrollResult");
    try {
      const d = await api("/api/admin/installs/enroll-code", { json: { team_label: $("enrollTeam").value.trim() } });
      out.className = "invite-result warn"; out.hidden = false;
      // textContent only: the code is shown once and never stored in the page's storage.
      out.textContent = t("admin.installs.code", { team: d.team_label, expires: formatDate(d.expires_at), code: d.code });
      load();
    } catch (err) { out.className = "invite-result bad"; out.hidden = false; out.textContent = err.message; }
  };
}

export async function load() {
  try {
    const [data, audit] = await Promise.all([api("/api/admin/installs"), api("/api/admin/security-audit?limit=40")]);
    const rows = data.installs || [];
    setHtml($("installRows"), rows.length ? rows.map(i => {
      const revoked = !!i.revoked_at;
      const expired = !revoked && new Date(i.expires_at) < new Date();
      const state = revoked ? t("admin.installs.revoked") + (i.revoked_reason ? ` · ${i.revoked_reason}` : "")
                  : t(expired ? "admin.installs.expired" : "admin.installs.active");
      return html`<tr class="static"><td><code>${esc(i.install_uid)}</code><small class="sub">v${esc(i.extension_version || "—")}</small></td>
        <td>${esc(i.team_label)}</td><td>${esc(i.last_seen_at ? formatDate(i.last_seen_at) : t("admin.installs.never"))}</td>
        <td>${esc(formatDate(i.expires_at))}</td><td>${esc(state)}</td>
        <td class="right">${revoked ? "" : html`<button class="btn btn-sm btn-danger" data-revoke="${esc(i.id)}">${esc(t("admin.installs.revoke"))}</button>`}</td></tr>`;
    }) : html`<tr class="static"><td colspan="6" class="empty">${esc(t("admin.installs.none"))}</td></tr>`);
    document.querySelectorAll("#installRows button[data-revoke]").forEach(b => b.onclick = async () => {
      const ok = await NG.confirmDialog(t("admin.installs.confirm_revoke"),
        { title: t("admin.installs.confirm_revoke_title"), ok: t("admin.installs.revoke"), danger: true });
      if (!ok) return;
      b.disabled = true;
      try { await api(`/api/admin/installs/${encodeURIComponent(b.dataset.revoke)}/revoke`, { json: { reason: "revoked by admin" } }); }
      catch (err) { NG.toast(t("admin.case.action_failed", { action: t("admin.installs.revoke"), error: err.message }), "error"); }
      load();
    });
    setHtml($("policyAudit"), (audit.events || []).length ? audit.events.map(a => html`<li><span class="act">${esc(a.action)}</span>
      <span><b>${esc(a.target)}</b>${a.detail ? html` · ${esc(a.detail)}` : ""} <span class="muted">${esc(t("admin.by", { who: a.actor }))}</span></span>
      <time>${esc(formatDate(a.created_at))}</time></li>`) : html`<li class="muted">${esc(t("admin.installs.no_changes"))}</li>`);
  } catch (err) {
    setHtml($("installRows"), html`<tr class="static"><td colspan="6" class="empty">${esc(err.message)}</td></tr>`);
  }
}

export default { id: "extensions", init, load };
