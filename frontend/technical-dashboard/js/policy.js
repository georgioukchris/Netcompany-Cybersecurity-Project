/* Admin Console: DLP policy matrix (read-only).
 * Loaded after /assets/app.js ($, esc, formatDate, shortDate, NG) and js/core.js. */
"use strict";

async function loadPolicy() {
  try {
    const data = await api("/api/admin/policy");
    $("policyRows").innerHTML = data.rows.map(r => `<tr class="static">
      <td>${esc(r.category)}</td>
      <td><div class="chips">${r.type_labels.map(l => `<span>${esc(l)}</span>`).join("")}</div></td>
      <td class="act">${policyTags(r.action)}</td>
      <td>${esc(r.why)}</td></tr>`).join("");
  } catch (err) { $("policyRows").innerHTML = `<tr class="static"><td colspan="4" class="empty">${esc(err.message)}</td></tr>`; }
}
