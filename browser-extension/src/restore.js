/* NexGuard — Restore view (extension page). Real values are rendered ONLY here, with
 * textContent (never innerHTML), and are never written back into the AI site. */
const api = globalThis.browser || globalThis.chrome;
const $ = id => document.getElementById(id);
const { msg, translatePage } = globalThis.NexGuardI18n;   // ext-i18n.js
translatePage();
$("restoreBtn").onclick = async () => {
  const text = $("input").value;
  if (!text.trim()) return;
  try {
    const res = await api.runtime.sendMessage({ type: "AI_SHIELD_RESTORE", text });
    if (!res || res.error) throw new Error(res?.error || msg("restore_vault_no_answer"));
    $("restored").textContent = res.text;
    $("count").textContent = res.restored ? msg("restore_count", res.restored) : msg("restore_none_found");
  } catch (e) {
    $("restored").textContent = "";
    $("count").textContent = msg("failed_with_reason", e.message);
  }
};
$("copyBtn").onclick = async () => {
  try { await navigator.clipboard.writeText($("restored").textContent); $("count").textContent = msg("restore_copied"); } catch { /* blocked */ }
};
$("clearBtn").onclick = () => { $("input").value = ""; $("restored").textContent = ""; $("count").textContent = ""; };
