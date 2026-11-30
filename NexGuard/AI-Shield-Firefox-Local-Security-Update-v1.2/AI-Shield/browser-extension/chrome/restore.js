/* AI Shield — Restore view (extension page). Real values are rendered ONLY here, with
 * textContent (never innerHTML), and are never written back into the AI site. */
const api = globalThis.browser || globalThis.chrome;
const $ = id => document.getElementById(id);
$("restoreBtn").onclick = async () => {
  const text = $("input").value;
  if (!text.trim()) return;
  try {
    const res = await api.runtime.sendMessage({ type: "AI_SHIELD_RESTORE", text });
    if (!res || res.error) throw new Error(res?.error || "Το vault δεν απάντησε.");
    $("restored").textContent = res.text;
    $("count").textContent = res.restored ? `${res.restored} τιμές επανήλθαν` : "Δεν βρέθηκαν γνωστά ψευδώνυμα";
  } catch (e) {
    $("restored").textContent = "";
    $("count").textContent = `Αποτυχία: ${e.message}`;
  }
};
$("copyBtn").onclick = async () => {
  try { await navigator.clipboard.writeText($("restored").textContent); $("count").textContent = "Αντιγράφηκε"; } catch { /* blocked */ }
};
$("clearBtn").onclick = () => { $("input").value = ""; $("restored").textContent = ""; $("count").textContent = ""; };
