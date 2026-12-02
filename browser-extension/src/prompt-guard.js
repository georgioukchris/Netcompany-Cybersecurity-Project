/* NexGuard Prompt Guard — mandatory, server-driven (NO SCAN — NO SEND).
 * Every Send/Enter/form submit and every attached file is inspected by the NexGuard
 * backend before it can leave. Sensitive values are replaced with consistent pseudonyms
 * ([PERSON_001], [AFM_001]) before sending. The guard cannot be switched off from the
 * extension settings; if the check cannot run, nothing is sent.
 *
 * PRIVACY: the AI page only ever contains pseudonyms. Real values are NEVER written into
 * the AI site's DOM (its own scripts could read them). They are shown only in the
 * extension's own "Restore" view, which this content script cannot access.
 */
(() => {
  const ext = globalThis.browser || globalThis.chrome;
  if (!ext?.runtime || !ext?.storage) return;

  const host = location.hostname.toLowerCase();
  const provider = host.includes("chatgpt.com") || host === "chat.openai.com" ? "chatgpt"
    : host === "claude.ai" || host.endsWith(".claude.ai") ? "claude"
    : host === "gemini.google.com" ? "gemini"
    : host === "copilot.microsoft.com" ? "copilot"
    : host === "perplexity.ai" || host === "www.perplexity.ai" ? "perplexity"
    : host === "chat.deepseek.com" ? "deepseek"
    : host === "chat.mistral.ai" ? "mistral"
    : "unknown-ai";

  const selectors = [
    '[data-testid="prompt-textarea"]',
    '[data-testid*="chat-input"] [contenteditable="true"]',
    '[data-testid*="chat-input"] textarea',
    'rich-textarea [contenteditable="true"]',
    'rich-textarea textarea',
    '[data-testid*="chat-input"][contenteditable="true"]',   // claude.ai
    '[contenteditable="true"][aria-label*="prompt" i]',      // claude.ai "Write your prompt to Claude"
    'div.ProseMirror[contenteditable="true"]',
    '[contenteditable="true"][role="textbox"]',
    '[contenteditable="plaintext-only"]',                   // editors that accept plain text only
    '[contenteditable=""]',                                 // bare attribute = editable too
    'textarea[placeholder]',
    'textarea'
  ];
  const sendSelectors = [
    'button[data-testid="send-button"]',
    'button[data-testid*="send"]',
    'button.send-button',                                   // Gemini
    'button:has(mat-icon[fonticon="send"])',                // Gemini (Material icon)
    'button:has(mat-icon[data-mat-icon-name="send"])',
    'button[aria-label*="Send" i]',
    'button[aria-label*="Αποστολή" i]',                     // Greek UI
    'button[title*="Send" i]',
    'button[title*="Αποστολή" i]',
    '[role="button"][aria-label*="Send" i]',
    '[role="button"][aria-label*="Αποστολή" i]',
    'button[type="submit"]'
  ];
  function safeQueryAll(root, selector) {
    try { return [...root.querySelectorAll(selector)]; } catch { return []; } // :has() on old engines
  }

  let settings = {};
  let settingsReady = false;
  let settingsLoadFailed = false;
  let busy = false;
  let bypassButton = null;
  let bypassSubmitForm = null;
  let bypassEnterTarget = null;
  let lastToast = null;

  function visible(el) {
    if (!el || !el.isConnected) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== "hidden";
  }
  // Any editable element is a composer, whatever its contenteditable value ("true", "", "plaintext-only"):
  // an editor that matched none of the selectors must still be guarded, never skipped (NO SCAN - NO SEND).
  function editableRoot(el) {
    let root = el;
    while (root && root.parentElement && root.parentElement.isContentEditable) root = root.parentElement;
    return root;
  }
  function isComposer(el) {
    return !!el && el.nodeType === 1 && (el.matches('textarea, input[type="text"], [role="textbox"]') || el.isContentEditable === true);
  }
  function readText(el) {
    return (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement)
      ? el.value : (el.innerText || el.textContent || "");
  }
  function findComposer(button) {
    const form = button && button.closest("form");
    if (form) {
      for (const selector of selectors) {
        const candidate = [...form.querySelectorAll(selector)].find(visible);
        if (candidate && isComposer(candidate)) return candidate;
      }
    }
    const active = document.activeElement;
    if (isComposer(active) && visible(active)) return active.isContentEditable ? editableRoot(active) : active;
    for (const selector of selectors) {
      const matches = [...document.querySelectorAll(selector)].filter(el => visible(el) && isComposer(el));
      if (matches.length) return matches[matches.length - 1];
    }
    return null;
  }
  function findSendButton(composer, clicked) {
    if (clicked && clicked.isConnected && visible(clicked)) return clicked;
    if (!composer) return null;
    // Sites such as Gemini have no <form>: search the composer's nearest
    // containers, innermost first, so the button of THIS composer is chosen.
    const scopes = [];
    const form = composer.closest("form");
    if (form) scopes.push(form);
    let el = composer.parentElement;
    for (let depth = 0; el && depth < 10; depth++, el = el.parentElement) scopes.push(el);
    for (const scope of scopes) {
      for (const selector of sendSelectors) {
        const btn = safeQueryAll(scope, selector).find(b => visible(b) && looksLikeSendButton(b));
        if (btn) return btn;
      }
    }
    return null;
  }
  function looksLikeSendButton(button) {
    if (!button || !button.matches('button,[role="button"]')) return false;
    const label = [button.getAttribute("aria-label"), button.getAttribute("title"),
      button.getAttribute("data-testid"), button.getAttribute("type"),
      button.getAttribute("class")].join(" ").toLowerCase();
    if (/(^|[\s_-])send|submit|αποστολ/.test(label)) return true;
    if (safeQueryAll(button, 'mat-icon[fonticon="send"], mat-icon[data-mat-icon-name="send"]').length) return true;
    const form = button.closest("form");
    return button.getAttribute("type") === "submit" && !!form;
  }
  function toast(message, kind = "info") {
    if (lastToast) lastToast.remove();
    const el = document.createElement("div");
    el.textContent = `NexGuard · ${message}`;
    el.setAttribute("role", "status");
    el.setAttribute("data-ai-shield", "toast");
    Object.assign(el.style, {
      position: "fixed", zIndex: "2147483647", right: "18px", bottom: "18px",
      maxWidth: "min(460px, calc(100vw - 36px))", padding: "12px 16px",
      borderRadius: "10px", color: "#f7fbff", font: "13px/1.45 system-ui,sans-serif",
      boxShadow: "0 8px 32px rgba(0,0,0,.35)",
      background: kind === "danger" ? "#9f3038" : kind === "success" ? "#126b59" : "#243750"
    });
    document.documentElement.appendChild(el);
    lastToast = el;
    setTimeout(() => { if (lastToast === el) lastToast = null; el.remove(); }, 6500);
  }
  /** Returns true if a safe version was offered (accepted or declined), false if none exists. */
  async function offerSafeRewrite(result, composer) {
    const rw = result && result.safe_rewrite;
    if (!rw || typeof rw.text !== "string" || !rw.text.trim() || !composer) return false;
    const removed = (Array.isArray(rw.removed) ? rw.removed : [])
      .map(r => `${r.label || r.type}${r.count > 1 ? ` ×${r.count}` : ""}`).join(", ");
    const preview = rw.text.length > 700 ? `${rw.text.slice(0, 700)}…` : rw.text;
    const after = String(rw.action_after || "").toUpperCase() === "REDACT"
      ? "\n(Όσα προσωπικά στοιχεία μένουν θα σταλούν ως ψευδώνυμα.)"
      : String(rw.action_after || "").toUpperCase() === "WARN" ? "\n(Θα χρειαστεί και επιβεβαίωση για το υπόλοιπο περιεχόμενο.)" : "";
    const use = window.confirm(
      `🛑 NexGuard · BLOCK\n\n${result.reason || "Η πολιτική DLP μπλόκαρε την αποστολή."}` +
      `\n\n💡 Ασφαλής εκδοχή — αφαιρέθηκαν: ${removed || "τα απαγορευμένα στοιχεία"}${after}\n\n${preview}` +
      `\n\nΝα μπει αυτή στο μήνυμα; Θα την ελέγξεις και θα πατήσεις ξανά Αποστολή.`);
    if (!use) {
      toast("🛑 BLOCK · Το μήνυμα ΔΕΝ στάλθηκε. Αφαίρεσε τα απαγορευμένα στοιχεία ή χρησιμοποίησε την ασφαλή εκδοχή.", "danger");
      return true;
    }
    setComposerText(composer, rw.text);
    await settleEditor();
    if (normalize(readText(composer)) !== normalize(rw.text)) {
      toast("Δεν ήταν δυνατή η αντικατάσταση του κειμένου. Το μήνυμα ΔΕΝ στάλθηκε.", "danger");
      return true;
    }
    toast(`💡 Μπήκε η ασφαλής εκδοχή (αφαιρέθηκαν: ${removed}). Έλεγξέ τη και πάτα Αποστολή — θα ελεγχθεί ξανά.`, "success");
    return true;
  }

  /** Safe Redirect: on an AI service the company marked UNAPPROVED, offer to continue in the
   *  company Secure AI Chat. Returns true when this prompt must not go further here. */
  async function offerSafeRedirect(result, prompt) {
    const r = result && result.redirect;
    if (!r || r.provider_status !== "UNAPPROVED") return false;
    const required = r.mode === "require";
    const go = window.confirm(
      `🧭 NexGuard · Ασφαλής εναλλακτική\n\nΤο εργαλείο AI αυτής της σελίδας δεν είναι εγκεκριμένο από την εταιρεία.` +
      `\n\nOK: συνέχεια στο εταιρικό Secure AI Chat. Η ερώτησή σου μεταφέρεται με ασφάλεια και τα ευαίσθητα` +
      ` στοιχεία στέλνονται εκεί ως ψευδώνυμα.\nΆκυρο: ${required ? "το μήνυμα δεν στέλνεται." : "μένεις σε αυτή τη σελίδα."}`);
    if (!go) {
      if (required) toast("🛑 Το εργαλείο δεν είναι εγκεκριμένο. Το μήνυμα ΔΕΝ στάλθηκε.", "danger");
      return required;
    }
    let res;
    try { res = await ext.runtime.sendMessage({ type: "AI_SHIELD_HANDOFF", prompt, providerKey: provider }); }
    catch (error) { res = { error: error.message }; }
    if (!res || res.error) {
      toast(`Η ασφαλής μεταφορά απέτυχε. Το μήνυμα ΔΕΝ στάλθηκε. ${res?.error || ""}`, "danger");
      return true;
    }
    toast("🧭 Άνοιξε το εταιρικό Secure AI Chat με την ερώτησή σου. Εδώ δεν στάλθηκε τίποτα.", "success");
    return true;
  }

  function setComposerText(el, value) {
    el.focus();
    if (el instanceof HTMLTextAreaElement || el instanceof HTMLInputElement) {
      const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
      if (setter) setter.call(el, value); else el.value = value;
    } else {
      // execCommand goes through the editor's own input pipeline (ProseMirror, Lexical,
      // Quill), so its internal state matches what is shown. Fallback: plain text.
      let ok = false;
      try {
        const sel = window.getSelection();
        const range = document.createRange();
        range.selectNodeContents(el);
        sel.removeAllRanges();
        sel.addRange(range);
        ok = document.execCommand("insertText", false, value);
      } catch { ok = false; }
      const norm = t => String(t).replace(/\s+/g, " ").trim();
      if (!ok || norm(readText(el)) !== norm(value)) el.textContent = value;
    }
    el.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertText", data: value }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }
  async function sendAgain(button, composer) {
    // After the text is replaced, frameworks (Angular in Gemini, React in ChatGPT)
    // may re-render or briefly disable the button: wait for a usable one.
    for (let i = 0; i < 20; i++) {
      const btn = button && button.isConnected && visible(button) ? button : findSendButton(composer, null);
      const disabled = btn && (btn.disabled || btn.getAttribute("aria-disabled") === "true");
      if (btn && !disabled) {
        bypassButton = btn;
        // The native submit triggered synchronously by this click is ours: let it through once.
        bypassSubmitForm = btn.closest("form");
        // click() dispatches synchronously. Clear both flags afterwards in every case, so a
        // flag that was not consumed (re-rendered button, inner target) can never let a later
        // real user click through unchecked.
        try { btn.click(); } finally { bypassSubmitForm = null; bypassButton = null; }
        return true;
      }
      await new Promise(r => setTimeout(r, 50));
    }
    const form = composer && composer.closest("form");
    if (form && typeof form.requestSubmit === "function") {
      bypassSubmitForm = form;
      try { form.requestSubmit(); } finally { bypassSubmitForm = null; }
      return true;
    }
    // No button and no form: replay Enter on the (already pseudonymized) composer.
    if (composer && composer.isConnected) {
      bypassEnterTarget = composer;
      composer.focus();
      composer.dispatchEvent(new KeyboardEvent("keydown", {
        key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true, cancelable: true
      }));
      bypassEnterTarget = null;
      return true;
    }
    return false;
  }
  async function scan(prompt, confirmWarning = false, warnIncidentId = null) {
    return ext.runtime.sendMessage({
      type: "AI_SHIELD_SCAN_PROMPT",
      prompt,
      providerKey: provider,
      confirmWarning,
      warnIncidentId
    });
  }
  async function pseudonymizeLocally(prompt, entities, allowedPrefixes) {
    const res = await ext.runtime.sendMessage({ type: "AI_SHIELD_PSEUDONYMIZE", prompt, entities: entities || [], allowedPrefixes });
    if (!res || res.error || typeof res.text !== "string") throw new Error(res?.error || "Το vault ψευδωνύμων δεν απάντησε");
    return res;
  }
  function pauseEvent(event) {
    event.preventDefault();
    event.stopPropagation();
    if (typeof event.stopImmediatePropagation === "function") event.stopImmediatePropagation();
  }

  async function runGuard(event, composer, button) {
    if (busy) { pauseEvent(event); return; }
    pauseEvent(event);
    busy = true;
    try {
      // Wait for settings to load; never let an early page interaction race initialization.
      if (!settingsReady) {
        try {
          const data = await ext.storage.local.get(["settings"]);
          settings = { ...settings, ...(data.settings || {}) };
          settingsReady = true;
        } catch {
          settingsLoadFailed = true;
        }
      }
      if (settingsLoadFailed) {
        // Fail closed: an unchecked prompt is never sent.
        toast("Δεν ήταν δυνατή η ανάγνωση ρυθμίσεων. Το μήνυμα ΔΕΝ στάλθηκε.", "danger");
        return;
      }
      // Prompt Guard is mandatory (server policy): there is no "disabled" path here.

      const prompt = readText(composer).trim();
      if (!prompt) return;
      toast("Έλεγχος prompt τοπικά πριν από την αποστολή…");
      let result;
      try {
        result = await scan(prompt, false);
        if (!result || result.error) throw new Error(result?.error || "No response from local scanner");
      } catch (error) {
        // Fail closed: if the local scanner is unreachable, the prompt is NOT sent.
        toast(`Δεν ήταν δυνατός ο έλεγχος. Το μήνυμα ΔΕΝ στάλθηκε. ${error.message}`, "danger");
        return;
      }

      // Shadow AI: an UNAPPROVED service gets the Safe Redirect offer first.
      if (await offerSafeRedirect(result, prompt)) return;

      // DLP matrix decided by the backend: BLOCK > WARN > REDACT > ALLOW.
      const action = String(result.action || "BLOCK").toUpperCase();

      if (action === "BLOCK") {
        // Smart BLOCK: offer the same prompt without the forbidden values. It is never sent
        // automatically; the user reviews it and presses Send, which runs the full guard again.
        if (await offerSafeRewrite(result, composer)) return;
        toast(`🛑 BLOCK · ${result.reason || "Η πολιτική DLP μπλόκαρε την αποστολή."} Το μήνυμα ΔΕΝ στάλθηκε.`, "danger");
        return;
      }
      if (action === "WARN") {
        const approved = window.confirm(
          `⚠️ NexGuard · Προειδοποίηση DLP\n\n${result.reason || "Το μήνυμα περιέχει ευαίσθητο περιεχόμενο."}` +
          `\n\nΘέλεις να το στείλεις στο AI;`
        );
        if (!approved) {
          toast("Η αποστολή ακυρώθηκε από τον χρήστη.", "danger");
          return;
        }
        // Confirm with the backend as well: the same incident is marked "confirmed by the user".
        result = await scan(prompt, true, Number.isInteger(result.incident_id) ? result.incident_id : null);
        if (!result || result.error || result.forward_allowed !== true || !Array.isArray(result.entities)) {
          toast("Η πολιτική του backend δεν επέτρεψε την αποστολή.", "danger");
          return;
        }
      } else if (action === "REDACT") {
        if (result.forward_allowed !== true || !Array.isArray(result.entities)) {
          toast("Δεν επιστράφηκαν θέσεις ευαίσθητων στοιχείων. Η αποστολή σταμάτησε.", "danger");
          return;
        }
      } else if (action === "ALLOW") {
        if (result.forward_allowed !== true) {
          toast("Η πολιτική του backend δεν επέτρεψε την αποστολή.", "danger");
          return;
        }
      } else {
        toast("Άγνωστη απόφαση πολιτικής. Η αποστολή σταμάτησε.", "danger");
        return;
      }

      // Reversible Privacy Engine: replace scanner hits AND values already in the vault
      // (e.g. "John Smith" mentioned again without a label) with consistent pseudonyms.
      let pseudo;
      try {
        pseudo = await pseudonymizeLocally(prompt, result.entities || [],
          Array.isArray(result.redact_token_types) ? result.redact_token_types : undefined);
      } catch (error) {
        toast(`Η ψευδωνυμοποίηση απέτυχε. Το μήνυμα ΔΕΝ στάλθηκε. ${error.message}`, "danger");
        return;
      }
      if ((result.entities || []).length && !pseudo.changed) {
        toast("Η ψευδωνυμοποίηση δεν άλλαξε το κείμενο. Το μήνυμα ΔΕΝ στάλθηκε.", "danger");
        return;
      }
      if (pseudo.changed) {
        setComposerText(composer, pseudo.text);
        await settleEditor();
        const sent = readText(composer).replace(/\s+/g, " ").trim();
        if (sent !== pseudo.text.replace(/\s+/g, " ").trim()) {
          toast("Ο editor της σελίδας δεν δέχτηκε το ψευδωνυμοποιημένο κείμενο. Το μήνυμα ΔΕΝ στάλθηκε.", "danger");
          return;
        }
        const list = pseudo.replaced.map(r => r.token).slice(0, 6).join(", ");
        const more = pseudo.replaced.length > 6 ? ` +${pseudo.replaced.length - 6}` : "";
        const n = pseudo.replaced.length;
        const head = action === "WARN" ? "⚠️ WARN (επιβεβαιώθηκε) + ✂️ REDACT" : "✂️ REDACT";
        toast(`${head} · ${n} ${n === 1 ? "στοιχείο στάλθηκε ως ψευδώνυμο" : "στοιχεία στάλθηκαν ως ψευδώνυμα"}: ${list}${more}. Η απάντηση θα δείχνει τα ψευδώνυμα· τις πραγματικές τιμές τις βλέπεις μόνο από το εικονίδιο NexGuard → «Επαναφορά».`, "success");
      } else {
        // Text unchanged (ALLOW, or WARN confirmed without pseudonyms): still let the page's
        // own state catch up, and make sure exactly the text that was scanned is what goes out.
        await settleEditor();
        if (normalize(readText(composer)) !== normalize(prompt)) {
          toast("Το κείμενο άλλαξε μετά τον έλεγχο. Το μήνυμα ΔΕΝ στάλθηκε. Πάτησε ξανά Send για νέο έλεγχο.", "danger");
          return;
        }
        if (action === "WARN") toast("⚠️ WARN · Στάλθηκε μετά από επιβεβαίωσή σου.", "success");
        else toast(`✅ ALLOW · ${result.reason || "Δεν εντοπίστηκαν ευαίσθητα δεδομένα."}`, "success");
      }

      if (!(await sendAgain(button, composer))) {
        toast("Ο έλεγχος ολοκληρώθηκε, αλλά δεν βρέθηκε κουμπί αποστολής. Πάτησε ξανά Send.", "danger");
      }
    } catch (error) {
      toast(`Σφάλμα ελέγχου. Η αποστολή σταμάτησε. ${error.message}`, "danger");
    } finally {
      busy = false;
    }
  }

  // React apps (claude.ai, ChatGPT) send from their own state, not from the DOM:
  // give the editor -> app state update time to commit before pressing Send again.
  async function settleEditor() {
    await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
    await new Promise(r => setTimeout(r, 150));
  }
  const normalize = text => String(text || "").replace(/\s+/g, " ").trim();

  // Listeners on WINDOW in the capture phase run before every listener the page registers on document or
  // on its own elements; with run_at=document_start they are also in place before the page's scripts run.
  window.addEventListener("click", event => {
    const button = event.target?.closest?.('button,[role="button"]');
    if (!button) return;
    if (bypassButton === button) { bypassButton = null; return; }
    if (!looksLikeSendButton(button)) return;
    const composer = findComposer(button);
    if (composer) runGuard(event, composer, button);
  }, true);

  window.addEventListener("keydown", event => {
    // Ctrl/⌘+Enter also sends on several AI sites, so it is guarded too (only Shift+Enter = newline).
    if (event.key !== "Enter" || event.shiftKey || event.isComposing) return;
    if (bypassEnterTarget && event.target === bypassEnterTarget) return; // our own replay
    const target = event.target;
    const composer = isComposer(target) ? (target.isContentEditable ? editableRoot(target) : target) : findComposer(null);
    if (!composer || !visible(composer) || !readText(composer).trim()) return;
    const button = findSendButton(composer, null);
    // Fail closed: a chat composer (textarea / contenteditable) is guarded even when
    // its send button cannot be found. Plain <input> fields (search, rename) are not.
    if (!button && composer.matches("input")) return;
    runGuard(event, composer, button);
  }, true);

  // A form submit that did not come from a guarded click/Enter (e.g. a site shortcut) is
  // also held and checked. Our own requestSubmit() after a successful check is let through.
  window.addEventListener("submit", event => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    if (bypassSubmitForm === form) { bypassSubmitForm = null; return; }
    const composer = [...form.querySelectorAll(selectors.join(","))].find(el => isComposer(el) && visible(el));
    if (!composer || !readText(composer).trim()) return;
    runGuard(event, composer, findSendButton(composer, null));
  }, true);

  // ------------------- ALL attachments: same DLP rules as typed prompts -------------------
  // Every file attached via the file picker, drag & drop or paste is held back until the
  // NexGuard backend has detected its REAL type, extracted its text (OCR for images) and
  // applied the policy:
  //   BLOCK  -> the file is not attached (also: unknown/unsupported type, cannot be inspected).
  //   WARN   -> the user must confirm; then the original file is attached.
  //   REDACT -> the file itself is NOT attached (it contains the real values); its text goes
  //             into the message with consistent pseudonyms ([AFM_001]) instead.
  //   ALLOW  -> the original file is attached.
  const MAX_FILE_BYTES = 10 * 1024 * 1024;
  const ourEvents = new WeakSet();   // events we re-dispatch after the check
  let fileBusy = false;

  async function loadSettingsNow() {
    if (settingsReady) return;
    try {
      const data = await ext.storage.local.get(["settings"]);
      settings = { ...settings, ...(data.settings || {}) };
      settingsReady = true;
    } catch {
      settingsLoadFailed = true;
      settingsReady = true;
    }
  }
  // FileReader (callback API) instead of file.arrayBuffer(): in Firefox the File belongs to
  // the page, and awaiting a promise/ArrayBuffer from the page's side throws
  // "Permission denied to access property constructor". A data: URL is a plain string.
  function fileToBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const url = String(reader.result || "");
        const comma = url.indexOf(",");
        if (comma < 0) reject(new Error("Το αρχείο δεν διαβάστηκε."));
        else resolve(url.slice(comma + 1));
      };
      reader.onerror = () => reject(new Error("Το αρχείο δεν διαβάστηκε."));
      reader.readAsDataURL(file);
    });
  }
  function scanFile(contentBase64, filename, confirmWarning = false, warnIncidentId = null, handoff = false) {
    return ext.runtime.sendMessage({ type: "AI_SHIELD_SCAN_FILE", contentBase64, filename, providerKey: provider, confirmWarning, warnIncidentId, handoff });
  }
  /** Safe Redirect for an attached file on an UNAPPROVED AI service: offer to continue in the
   *  company Secure AI Chat with the file's text. null = carry on with the normal file policy;
   *  otherwise the outcome for this file (it is never attached here after a redirect). */
  async function offerFileRedirect(result, b64, filename, name) {
    const r = result && result.redirect;
    if (!r || r.provider_status !== "UNAPPROVED") return null;
    const required = r.mode === "require";
    const go = window.confirm(
      `🧭 NexGuard · Ασφαλής εναλλακτική\n\n📎 ${name}\nΤο εργαλείο AI αυτής της σελίδας δεν είναι εγκεκριμένο από την εταιρεία.` +
      `\n\nOK: συνέχεια στο εταιρικό Secure AI Chat με το κείμενο του αρχείου· εκεί ελέγχεται ξανά πριν σταλεί.` +
      `\nΆκυρο: ${required ? "το αρχείο δεν επισυνάπτεται." : "συνεχίζεις σε αυτή τη σελίδα με τον κανονικό έλεγχο."}`);
    const stop = msg => ({ keep: false, danger: true, msg: `🛑 ${name}: ${msg} Δεν επισυνάφθηκε.` });
    if (!go) return required ? stop("το εργαλείο δεν είναι εγκεκριμένο.") : null;
    let res;
    try { res = await scanFile(b64, filename, false, null, true); }
    catch (error) { res = { error: error.message }; }
    if (!res || res.error) return stop(`η ασφαλής μεταφορά απέτυχε (${res?.error || "καμία απάντηση"}).`);
    if (res.handoff_opened !== true) return stop(res.reason || "η ασφαλής μεταφορά δεν ήταν δυνατή.");
    return { keep: false, msg: `🧭 ${name}: άνοιξε το εταιρικό Secure AI Chat με το κείμενο του αρχείου. Εδώ δεν επισυνάφθηκε τίποτα.` };
  }
  async function inspectFile(file) {
    const name = file.name || "αρχείο";
    const stop = msg => ({ keep: false, danger: true, msg: `🛑 ${name}: ${msg} Δεν επισυνάφθηκε.` });
    if (file.size > MAX_FILE_BYTES) return stop("ξεπερνά τα 10 MB και δεν μπορεί να ελεγχθεί.");
    if (!file.size) return stop("είναι κενό.");
    let b64, result;
    try {
      b64 = await fileToBase64(file);
      result = await scanFile(b64, file.name || null);
      if (!result || result.error) throw new Error(result?.error || "Καμία απάντηση από τον scanner.");
    } catch (error) {
      return stop(`δεν ήταν δυνατός ο έλεγχος (${error.message}).`);
    }
    const redirected = await offerFileRedirect(result, b64, file.name || null, name);
    if (redirected) return redirected;
    const action = String(result.action || "BLOCK").toUpperCase();
    if (action === "BLOCK") return stop(`BLOCK · ${result.reason || "Η πολιτική DLP δεν επιτρέπει αυτό το αρχείο."}`);
    if (action === "WARN") {
      const approved = window.confirm(
        `⚠️ NexGuard · Προειδοποίηση DLP για συνημμένο\n\n📎 ${name}\n${result.reason || "Το αρχείο περιέχει ευαίσθητο περιεχόμενο."}` +
        `\n\nΘέλεις να το στείλεις στο AI;`);
      if (!approved) return { keep: false, danger: true, msg: `${name}: η επισύναψη ακυρώθηκε από εσένα.` };
      try {
        result = await scanFile(b64, file.name || null, true, Number.isInteger(result.incident_id) ? result.incident_id : null);
        if (!result || result.error) throw new Error(result?.error || "Καμία απάντηση.");
      } catch (error) {
        return stop(`η επιβεβαίωση απέτυχε (${error.message}).`);
      }
      if (String(result.action || "").toUpperCase() === "BLOCK") return stop(`BLOCK · ${result.reason || ""}`);
    } else if (action !== "REDACT" && action !== "ALLOW") {
      return stop("άγνωστη απόφαση πολιτικής.");
    }
    if (result.forward_allowed !== true) return stop("η πολιτική δεν επέτρεψε την αποστολή.");
    if (result.upload_original === true) {
      return { keep: true, msg: action === "WARN" ? `⚠️ ${name}: επισυνάπτεται μετά από επιβεβαίωσή σου.`
        : `✅ ${name}: δεν βρέθηκαν ευαίσθητα δεδομένα, επισυνάπτεται.` };
    }
    // Sensitive values inside: the original file never leaves; its text goes in pseudonymized.
    if (typeof result.text !== "string" || !Array.isArray(result.entities) || !result.entities.length) {
      return stop("δεν επιστράφηκαν θέσεις ευαίσθητων στοιχείων.");
    }
    let pseudo;
    try {
      pseudo = await pseudonymizeLocally(result.text, result.entities,
        Array.isArray(result.redact_token_types) ? result.redact_token_types : undefined);
    } catch (error) {
      return stop(`η ψευδωνυμοποίηση απέτυχε (${error.message}).`);
    }
    if (!pseudo.changed) return stop("η ψευδωνυμοποίηση δεν άλλαξε το κείμενο.");
    const list = pseudo.replaced.map(r => r.token).slice(0, 5).join(", ");
    const more = pseudo.replaced.length > 5 ? ` +${pseudo.replaced.length - 5}` : "";
    return {
      keep: false,
      // The file name is NOT included: it may itself contain personal data.
      text: `📎 Συνημμένο αρχείο (κείμενο· τα ευαίσθητα στοιχεία αντικαταστάθηκαν από το NexGuard):\n\n${pseudo.text}`,
      msg: `✂️ ${action === "WARN" ? "WARN + " : ""}REDACT · ${name}: το αρχείο δεν επισυνάφθηκε. Το κείμενό του μπήκε στο μήνυμα με ψευδώνυμα (${list}${more}). Έλεγξέ το και πάτησε Αποστολή.`
    };
  }
  function toFileList(files) {
    const dt = new DataTransfer();
    for (const f of files) dt.items.add(f);
    return dt;
  }
  function insertIntoComposer(texts) {
    if (!texts.length) return true;
    const composer = findComposer(null);
    if (!composer) return false;
    const current = readText(composer).trim();
    setComposerText(composer, (current ? `${current}\n\n` : "") + texts.join("\n\n"));
    return true;
  }
  async function handleAttach(files, replay, reject) {
    fileBusy = true;
    try {
      await loadSettingsNow();
      if (settingsLoadFailed) { reject(); toast("Δεν ήταν δυνατή η ανάγνωση ρυθμίσεων. Το αρχείο ΔΕΝ επισυνάφθηκε.", "danger"); return; }
      toast(`Έλεγχος ${files.length === 1 ? "του αρχείου" : `${files.length} αρχείων`} πριν επισυναφθούν…`);
      const keep = [], texts = [], msgs = [];
      let danger = false;
      for (const file of files) {
        const r = await inspectFile(file);
        if (r.keep) keep.push(file);
        if (r.text) texts.push(r.text);
        msgs.push(r.msg);
        danger = danger || !!r.danger;
      }
      if (keep.length) {
        try { replay(keep); }
        catch (error) { reject(); msgs.push(`Η επισύναψη δεν ολοκληρώθηκε (${error.message}). Επισύναψέ το ξανά.`); danger = true; }
      } else reject();
      if (texts.length) {
        await settleEditor();
        if (!insertIntoComposer(texts)) { msgs.push("Δεν βρέθηκε πεδίο μηνύματος για το κείμενο του αρχείου."); danger = true; }
      }
      toast(msgs.join("  •  "), danger ? "danger" : "success");
    } catch (error) {
      reject();
      toast(`Σφάλμα ελέγχου αρχείου. Δεν επισυνάφθηκε. ${error.message}`, "danger");
    } finally {
      fileBusy = false;
    }
  }
  function holdIfFiles(event, files) {
    if (ourEvents.has(event) || !files.length) return false;
    pauseEvent(event);
    if (fileBusy) { toast("Ολοκληρώνεται ο έλεγχος προηγούμενου αρχείου. Δοκίμασε ξανά σε λίγο.", "danger"); return false; }
    return true;
  }

  // 1) File picker: <input type="file">. Browsers fire "input" then "change"; both are held.
  function onFileInput(event) {
    const input = event.target;
    if (!(input instanceof HTMLInputElement) || input.type !== "file") return;
    const files = [...(input.files || [])];
    if (event.type === "input") {
      if (!ourEvents.has(event) && files.length) pauseEvent(event);
      return;
    }
    if (!holdIfFiles(event, files)) { if (!ourEvents.has(event) && files.length) input.value = ""; return; }
    handleAttach(files, keep => {
      if (keep.length !== files.length) {
        try { input.files = toFileList(keep).files; }
        catch { input.value = ""; toast("Ο browser δεν επέτρεψε να κρατηθούν μόνο τα επιτρεπτά αρχεία: επισύναψέ τα ξανά.", "danger"); return; }
      }
      for (const type of ["input", "change"]) {
        const ev = new Event(type, { bubbles: true });
        ourEvents.add(ev);
        input.dispatchEvent(ev);
      }
    }, () => { input.value = ""; });
  }
  window.addEventListener("input", onFileInput, true);
  window.addEventListener("change", onFileInput, true);

  // 2) Drag & drop onto the chat.
  window.addEventListener("drop", event => {
    const files = [...(event.dataTransfer?.files || [])];
    if (!holdIfFiles(event, files)) return;
    const target = event.target, { clientX, clientY } = event;
    const where = () => (target && target.isConnected ? target : (findComposer(null) || document.body));
    handleAttach(files, keep => {
      const ev = new DragEvent("drop", { bubbles: true, cancelable: true, composed: true, dataTransfer: toFileList(keep), clientX, clientY });
      ourEvents.add(ev);
      where().dispatchEvent(ev);
    }, () => {
      // Let the page close its "drop here" overlay.
      const ev = new DragEvent("dragleave", { bubbles: true, cancelable: true, clientX, clientY });
      ourEvents.add(ev);
      where().dispatchEvent(ev);
    });
  }, true);

  // 3) Pasting a file or image (screenshot) into the chat.
  window.addEventListener("paste", event => {
    const files = [...(event.clipboardData?.files || [])];
    if (!holdIfFiles(event, files)) return;
    const target = event.target;
    handleAttach(files, keep => {
      let ev;
      try { ev = new ClipboardEvent("paste", { bubbles: true, cancelable: true, clipboardData: toFileList(keep) }); }
      catch { toast("Ο browser δεν επιτρέπει επανεπικόλληση: επισύναψε τα υπόλοιπα αρχεία με το κουμπί.", "danger"); return; }
      ourEvents.add(ev);
      (target && target.isConnected ? target : document.activeElement || document.body).dispatchEvent(ev);
    }, () => {});
  }, true);

  // ------------------- AI responses -------------------
  // Intentionally NO de-anonymization in this page: writing real values into the AI site's
  // DOM would expose them to that site's own scripts. The page keeps the pseudonyms; the
  // user opens NexGuard → «Επαναφορά» (an extension page) to see the real values locally.

  ext.storage.local.get(["settings"]).then(data => {
    settings = { ...settings, ...(data.settings || {}) };
    settingsReady = true;
  }).catch(() => {
    settingsLoadFailed = true;
    settingsReady = true;
  });

  if (ext.storage.onChanged) {
    ext.storage.onChanged.addListener((changes, area) => {
      if (area === "local" && changes.settings) settings = { ...settings, ...(changes.settings.newValue || {}) };
    });
  }
})();
