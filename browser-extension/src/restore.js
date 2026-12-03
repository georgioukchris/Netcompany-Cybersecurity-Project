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
    if (!res || res.error) throw new Error(res?.error || msg("restore_01"));
    $("restored").textContent = res.text;
    $("count").textContent = res.restored ? msg("restore_02", res.restored) : msg("restore_03");
  } catch (e) {
    $("restored").textContent = "";
    $("count").textContent = msg("restore_04", e.message);
  }
};
$("copyBtn").onclick = async () => {
  try { await navigator.clipboard.writeText($("restored").textContent); $("count").textContent = msg("restore_05"); } catch { /* blocked */ }
};
$("clearBtn").onclick = () => { $("input").value = ""; $("restored").textContent = ""; $("count").textContent = ""; };
