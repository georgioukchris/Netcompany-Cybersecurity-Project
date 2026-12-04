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

  const msg = globalThis.NexGuardI18n?.msg || (key => key);   // ext-i18n.js
  const core = globalThis.NexGuardGuard;          // guard-core.js: the decisions, tested on their own
  if (!core) return;
  const provider = core.providerFor(location.hostname);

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
    if (core.isSendLabel(label)) return true;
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
      ? msg("guard_redact_note_rest_pseudonymised")
      : String(rw.action_after || "").toUpperCase() === "WARN" ? msg("guard_redact_note_needs_confirmation") : "";
    const use = window.confirm(
      `🛑 NexGuard · BLOCK\n\n${result.reason || msg("guard_blocked_by_policy")}` +
      msg("guard_safe_version_offer", removed || msg("guard_safe_version_removed_default"), after, preview) +
      msg("guard_safe_version_question"));
    if (!use) {
      toast(msg("guard_block_not_sent"), "danger");
      return true;
    }
    setComposerText(composer, rw.text);
    await settleEditor();
    if (normalize(readText(composer)) !== normalize(rw.text)) {
      toast(msg("guard_replace_failed"), "danger");
      return true;
    }
    toast(msg("guard_safe_version_inserted", removed), "success");
    return true;
  }

  /** Safe Redirect: on an AI service the company marked UNAPPROVED, offer to continue in the
   *  company Secure AI Chat. Returns true when this prompt must not go further here. */
  async function offerSafeRedirect(result, prompt) {
    const r = result && result.redirect;
    if (!r || r.provider_status !== "UNAPPROVED") return false;
    const required = r.mode === "require";
    const go = window.confirm(
      msg("guard_redirect_title") +
      msg("guard_redirect_ok") +
      msg("guard_redirect_cancel", required ? msg("guard_redirect_cancel_required") : msg("guard_redirect_cancel_optional")));
    if (!go) {
      if (required) toast(msg("guard_tool_not_approved"), "danger");
      return required;
    }
    let res;
    try { res = await ext.runtime.sendMessage({ type: "AI_SHIELD_HANDOFF", prompt, providerKey: provider }); }
    catch (error) { res = { error: error.message }; }
    if (!res || res.error) {
      toast(msg("guard_redirect_failed", res?.error || ""), "danger");
      return true;
    }
    toast(msg("guard_redirect_opened"), "success");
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
    if (!res || res.error || typeof res.text !== "string") throw new Error(res?.error || msg("guard_vault_no_answer"));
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
        toast(msg("guard_settings_unreadable"), "danger");
        return;
      }
      // Prompt Guard is mandatory (server policy): there is no "disabled" path here.

      const prompt = readText(composer).trim();
      if (!prompt) return;
      toast(msg("guard_checking_prompt"));
      let result;
      try {
        result = await scan(prompt, false);
        if (!result || result.error) throw new Error(result?.error || "No response from local scanner");
      } catch (error) {
        // Fail closed: if the local scanner is unreachable, the prompt is NOT sent.
        toast(msg("guard_check_failed", error.message), "danger");
        return;
      }

      // Shadow AI: an UNAPPROVED service gets the Safe Redirect offer first.
      if (await offerSafeRedirect(result, prompt)) return;

      // DLP matrix decided by the backend: BLOCK > WARN > REDACT > ALLOW (guard-core.js gate()).
      let verdict = core.gate(result);
      const action = verdict.action;

      if (verdict.next === "rewrite") {
        // Smart BLOCK: offer the same prompt without the forbidden values. It is never sent
        // automatically; the user reviews it and presses Send, which runs the full guard again.
        if (await offerSafeRewrite(result, composer)) return;
        toast(msg("guard_block_reason", result.reason || msg("guard_blocked_by_policy")), "danger");
        return;
      }
      if (verdict.next === "confirm") {
        const approved = window.confirm(
          msg("guard_warn_title", result.reason || msg("guard_warn_default_reason")) +
          msg("guard_confirm_send_question")
        );
        if (!approved) {
          toast(msg("guard_cancelled_by_user"), "danger");
          return;
        }
        // Confirm with the backend as well: the same incident is marked "confirmed by the user".
        result = await scan(prompt, true, Number.isInteger(result.incident_id) ? result.incident_id : null);
        verdict = core.confirmedGate(result);
      }
      if (verdict.next !== "send") {
        toast({ no_entities: msg("guard_no_positions"),
                unknown_action: msg("guard_unknown_decision") }[verdict.reason]
              || msg("guard_backend_refused"), "danger");
        return;
      }

      // Reversible Privacy Engine: replace scanner hits AND values already in the vault
      // (e.g. "John Smith" mentioned again without a label) with consistent pseudonyms.
      let pseudo;
      try {
        pseudo = await pseudonymizeLocally(prompt, result.entities || [],
          Array.isArray(result.redact_token_types) ? result.redact_token_types : undefined);
      } catch (error) {
        toast(msg("guard_pseudonymise_failed", error.message), "danger");
        return;
      }
      if ((result.entities || []).length && !pseudo.changed) {
        toast(msg("guard_pseudonymise_unchanged"), "danger");
        return;
      }
      if (pseudo.changed) {
        setComposerText(composer, pseudo.text);
        await settleEditor();
        const sent = readText(composer).replace(/\s+/g, " ").trim();
        if (sent !== pseudo.text.replace(/\s+/g, " ").trim()) {
          toast(msg("guard_editor_refused_pseudonyms"), "danger");
          return;
        }
        const list = pseudo.replaced.map(r => r.token).slice(0, 6).join(", ");
        const more = pseudo.replaced.length > 6 ? ` +${pseudo.replaced.length - 6}` : "";
        const n = pseudo.replaced.length;
        const head = action === "WARN" ? msg("guard_redact_head_after_warn") : "✂️ REDACT";
        toast(msg("guard_redact_sent", head, n, n === 1 ? msg("guard_redact_noun_one") : msg("guard_redact_noun_many"), list, more), "success");
      } else {
        // Text unchanged (ALLOW, or WARN confirmed without pseudonyms): still let the page's
        // own state catch up, and make sure exactly the text that was scanned is what goes out.
        await settleEditor();
        if (normalize(readText(composer)) !== normalize(prompt)) {
          toast(msg("guard_text_changed"), "danger");
          return;
        }
        if (action === "WARN") toast(msg("guard_warn_sent"), "success");
        else toast(`✅ ALLOW · ${result.reason || msg("guard_allow")}`, "success");
      }

      if (!(await sendAgain(button, composer))) {
        toast(msg("guard_no_send_button"), "danger");
      }
    } catch (error) {
      toast(msg("guard_check_error", error.message), "danger");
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
  const normalize = core.normalize;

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
        if (comma < 0) reject(new Error(msg("file_not_read")));
        else resolve(url.slice(comma + 1));
      };
      reader.onerror = () => reject(new Error(msg("file_not_read")));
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
      msg("file_redirect_title", name) +
      msg("file_redirect_ok") +
      msg("file_redirect_cancel", required ? msg("file_redirect_cancel_required") : msg("file_redirect_cancel_optional")));
    const stop = reason => ({ keep: false, danger: true, msg: msg("file_refused", name, reason) });
    if (!go) return required ? stop(msg("file_reason_tool_not_approved")) : null;
    let res;
    try { res = await scanFile(b64, filename, false, null, true); }
    catch (error) { res = { error: error.message }; }
    if (!res || res.error) return stop(msg("file_reason_redirect_failed", res?.error || msg("file_reason_no_answer")));
    if (res.handoff_opened !== true) return stop(res.reason || msg("file_reason_redirect_impossible"));
    return { keep: false, msg: msg("file_redirect_opened", name) };
  }
  async function inspectFile(file) {
    const name = file.name || msg("file_default_name");
    const stop = reason => ({ keep: false, danger: true, msg: msg("file_refused", name, reason) });
    if (file.size > MAX_FILE_BYTES) return stop(msg("file_reason_too_large"));
    if (!file.size) return stop(msg("file_reason_empty"));
    let b64, result;
    try {
      b64 = await fileToBase64(file);
      result = await scanFile(b64, file.name || null);
      if (!result || result.error) throw new Error(result?.error || msg("file_scanner_no_answer"));
    } catch (error) {
      return stop(msg("file_reason_check_failed", error.message));
    }
    const redirected = await offerFileRedirect(result, b64, file.name || null, name);
    if (redirected) return redirected;
    const action = String(result.action || "BLOCK").toUpperCase();
    if (action === "BLOCK") return stop(`BLOCK · ${result.reason || msg("file_blocked_by_policy")}`);
    if (action === "WARN") {
      const approved = window.confirm(
        msg("file_warn_title", name, result.reason || msg("file_warn_default_reason")) +
        msg("guard_confirm_send_question"));
      if (!approved) return { keep: false, danger: true, msg: msg("file_cancelled_by_user", name) };
      try {
        result = await scanFile(b64, file.name || null, true, Number.isInteger(result.incident_id) ? result.incident_id : null);
        if (!result || result.error) throw new Error(result?.error || msg("file_no_answer"));
      } catch (error) {
        return stop(msg("file_reason_confirm_failed", error.message));
      }
      if (String(result.action || "").toUpperCase() === "BLOCK") return stop(`BLOCK · ${result.reason || ""}`);
    } else if (action !== "REDACT" && action !== "ALLOW") {
      return stop(msg("file_reason_unknown_decision"));
    }
    if (result.forward_allowed !== true) return stop(msg("file_reason_policy_refused"));
    if (result.upload_original === true) {
      return { keep: true, msg: action === "WARN" ? msg("file_warn_attached", name)
        : msg("file_allow", name) };
    }
    // Sensitive values inside: the original file never leaves; its text goes in pseudonymized.
    if (typeof result.text !== "string" || !Array.isArray(result.entities) || !result.entities.length) {
      return stop(msg("file_reason_no_positions"));
    }
    let pseudo;
    try {
      pseudo = await pseudonymizeLocally(result.text, result.entities,
        Array.isArray(result.redact_token_types) ? result.redact_token_types : undefined);
    } catch (error) {
      return stop(msg("file_reason_pseudonymise_failed", error.message));
    }
    if (!pseudo.changed) return stop(msg("file_reason_pseudonymise_unchanged"));
    const list = pseudo.replaced.map(r => r.token).slice(0, 5).join(", ");
    const more = pseudo.replaced.length > 5 ? ` +${pseudo.replaced.length - 5}` : "";
    return {
      keep: false,
      // The file name is NOT included: it may itself contain personal data.
      text: msg("file_redacted_text_header", pseudo.text),
      msg: msg("file_redact_status", action === "WARN" ? "WARN + " : "", name, list, more)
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
      if (settingsLoadFailed) { reject(); toast(msg("file_settings_unreadable"), "danger"); return; }
      toast(msg("file_checking", files.length === 1 ? msg("file_checking_one") : msg("file_checking_many", files.length)));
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
        catch (error) { reject(); msgs.push(msg("file_attach_incomplete", error.message)); danger = true; }
      } else reject();
      if (texts.length) {
        await settleEditor();
        if (!insertIntoComposer(texts)) { msgs.push(msg("file_no_message_field")); danger = true; }
      }
      toast(msgs.join("  •  "), danger ? "danger" : "success");
    } catch (error) {
      reject();
      toast(msg("file_check_error", error.message), "danger");
    } finally {
      fileBusy = false;
    }
  }
  function holdIfFiles(event, files) {
    if (ourEvents.has(event) || !files.length) return false;
    pauseEvent(event);
    if (fileBusy) { toast(msg("file_previous_check_running"), "danger"); return false; }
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
        catch { input.value = ""; toast(msg("file_cannot_keep_allowed"), "danger"); return; }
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
      catch { toast(msg("file_cannot_repaste"), "danger"); return; }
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
