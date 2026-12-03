/* NexGuard — background worker.
 *  - Per-install identity: enrolled with a one-time code, own revocable credential (no shared token).
 *  - The SERVER policy is the source of truth: Prompt Guard is always on and cannot be disabled here.
 *  - Reversible Privacy Engine vault (pseudonym <-> real value) lives ONLY in this worker's memory /
 *    storage.session (trusted contexts). Real values are never sent to content scripts or AI pages;
 *    they are revealed only to the extension's own pages (Restore view).
 */
const api = globalThis.browser || globalThis.chrome;
// Chrome MV3 service worker loads the shared engine here; Firefox lists it in manifest.background.scripts.
if (!globalThis.AIShieldPseudo && typeof importScripts === "function") importScripts("pseudonym-core.js");
const Pseudo = globalThis.AIShieldPseudo;
const DEFAULT_API = "http://localhost:8000";
const ROTATE_BEFORE_MS = 7 * 24 * 3600 * 1000;
let catalogCache = [];
let catalogFetchedAt = 0;

// ------------------------------------------------------------------ settings & identity
async function managedSettings() {
  // Enterprise policy (chrome.storage.managed / Firefox policies.json) overrides local settings.
  try { return (api.storage.managed && (await api.storage.managed.get(null))) || {}; } catch { return {}; }
}
// A build downloaded from a company NexGuard server carries that server's address
// (nexguard-server.json, written by the server); otherwise the default is the local server.
let packagedServer, packagedKey;
async function readPackaged() {
  if (packagedServer === undefined) {
    try {
      const res = await fetch(api.runtime.getURL("nexguard-server.json"));
      const data = res.ok ? await res.json() : {};
      packagedServer = typeof data.apiBase === "string" && /^https:\/\/[^\s/]+$/.test(data.apiBase) ? data.apiBase : null;
      packagedKey = typeof data.signingKey === "string" && /^[A-Za-z0-9+/]{43}=$/.test(data.signingKey) ? data.signingKey : null;
    } catch { packagedServer = null; packagedKey = null; }
  }
}
async function packagedApiBase() {
  await readPackaged();
  return packagedServer;
}

// ------------------------------------------------------------------ signed verdicts / policy
// The server signs every scan verdict and the policy with Ed25519 (backend/identity/signing.py). The public key is
// pinned at enrolment (or shipped in a company build). With a key, nothing leaves the page unless the
// verdict is valid, bound to THIS text, THIS one-time nonce and THIS install, and not expired: a proxy
// that intercepts TLS can block a request but cannot turn a BLOCK into an ALLOW or replay an old ALLOW.
/** Same bytes as backend/identity/signing.py canonical(): sorted keys, no spaces. */
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}
const b64bytes = b64 => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
async function signingKey() {
  const id = await getIdentity();
  if (id && id.signingKey) return id.signingKey;
  await readPackaged();
  return packagedKey;
}
async function verifySigned(domain, payload, signature, keyB64) {
  try {
    const key = await crypto.subtle.importKey("raw", b64bytes(keyB64), { name: "Ed25519" }, false, ["verify"]);
    const data = new TextEncoder().encode(`${domain}\n${canonical(payload)}`);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, b64bytes(String(signature || "")), data);
  } catch { return false; }        // no Ed25519 support or a malformed value: not verified
}
async function sha256hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, "0")).join("");
}
function newNonce() {
  const bytes = crypto.getRandomValues(new Uint8Array(18));
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_");
}
const VERDICT_REFUSED = "Η απάντηση του server δεν είχε έγκυρη υπογραφή: για ασφάλεια δεν αποστέλλεται τίποτα (fail closed).";
/** The response only if its signed verdict matches; otherwise a BLOCK (fail closed). */
async function checkVerdict(data, scanned, nonce) {
  const key = await signingKey();
  if (!key) return data;                                     // server without signing: as before
  const v = data && data.verdict;
  const id = await getIdentity();
  const p = v && v.payload;
  const ok = !!p && await verifySigned("nexguard-verdict-v1", p, v.signature, key)
    && p.nonce === nonce && p.install === (id && id.installUid) && p.exp * 1000 > Date.now()
    && p.text_sha256 === await sha256hex(scanned)
    && p.action === data.action && p.allowed === (data.forward_allowed === true);
  if (ok) return data;
  return { ...data, action: "BLOCK", risk: "HIGH", reason: VERDICT_REFUSED, forward_allowed: false, upload_original: false,
           entities: [], text: null, safe_prompt: null, verdict_invalid: true };
}
/** A signed policy for this install that is not older than the newest one seen (anti-rollback). */
async function acceptPolicy(policy) {
  const key = await signingKey();
  if (!key) return true;
  const payload = { ...(policy || {}) };
  const signature = payload.signature;
  delete payload.signature;
  delete payload.credential_rotate;            // added outside the signed policy
  const id = await getIdentity();
  const seen = (await api.storage.local.get(["policySeq"])).policySeq || 0;
  return !!policy && await verifySigned("nexguard-policy-v1", payload, signature, key)
    && payload.install === (id && id.installUid) && Number(payload.policy_seq) >= seen;
}
async function storePolicy(policy) {
  if (!await acceptPolicy(policy)) {
    await api.storage.local.set({ policyIntegrity: "invalid" });
    throw new Error("Η πολιτική του server δεν είχε έγκυρη υπογραφή ή ήταν παλαιότερη: κρατήθηκε η προηγούμενη.");
  }
  await api.storage.local.set({ serverPolicy: policy, policySeq: Number(policy.policy_seq) || 0, policyIntegrity: "ok" });
  return policy;
}
async function getSettings() {
  const local = (await api.storage.local.get(["settings"])).settings || {};
  const managed = await managedSettings();
  const base = (await packagedApiBase()) || DEFAULT_API;
  // promptGuardEnabled is NOT a user setting any more: it is always true.
  return { apiBase: base, ...local, ...managed, promptGuardEnabled: true };
}
async function getIdentity() {
  return (await api.storage.local.get(["identity"])).identity || null;
}
async function setIdentity(identity) {
  await api.storage.local.set({ identity });
}
function normalizedBase(value) {
  return String(value || DEFAULT_API).trim().replace(/\/+$/, "");
}

/** Opens the company Secure AI Chat with a one-time handoff link. The link must be exactly
 *  /app/#handoff=<token> on the configured backend: no open redirect. */
async function openHandoff(url) {
  if (typeof url !== "string" || !/^\/app\/#handoff=[A-Za-z0-9_-]{20,64}$/.test(url)) {
    throw new Error("Μη έγκυρη απάντηση ασφαλούς μεταφοράς.");
  }
  const settings = await getSettings();
  await api.tabs.create({ url: `${normalizedBase(settings.apiBase)}${url}` });
}
function extensionVersion() {
  try { return api.runtime.getManifest().version; } catch { return ""; }
}

/** A company server (not localhost) is reachable only with the browser permission the user gave
 *  in the settings (optional_host_permissions) or that the packaged build already includes. */
async function ensureServerPermission(base) {
  if (/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(base)) return;
  let ok = false;
  try { ok = await api.permissions.contains({ origins: [`${new URL(base).origin}/*`] }); } catch { ok = false; }
  if (!ok) throw new Error("Δεν έχει δοθεί άδεια πρόσβασης στον server του NexGuard. Άνοιξε τις ρυθμίσεις του extension και πάτησε Αποθήκευση.");
}

async function apiFetch(path, { method = "GET", body, auth = true, timeout = 30000 } = {}) {
  const settings = await getSettings();
  await ensureServerPermission(normalizedBase(settings.apiBase));
  const headers = { "X-Extension-Version": extensionVersion() };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (auth) {
    const id = await getIdentity();
    if (!id || !id.credential) throw new Error("Το extension δεν είναι εγγεγραμμένο. Άνοιξε τις ρυθμίσεις του NexGuard και βάλε τον κωδικό εγγραφής από τον διαχειριστή.");
    headers.Authorization = `Bearer ${id.credential}`;
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeout);
  try {
    const response = await fetch(`${normalizedBase(settings.apiBase)}${path}`, {
      method, headers, cache: "no-store", signal: ctrl.signal,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    const data = await response.json().catch(() => ({}));
    if (response.status === 401 && auth) {
      // Revoked / expired / reused credential: forget it so the user must enrol again.
      const id = await getIdentity();
      if (id) await setIdentity({ ...id, credential: null, invalidReason: data.detail || "401" });
    }
    if (!response.ok) throw new Error(data.detail || `HTTP ${response.status}`);
    if (auth && data && data.credential_rotate === true) rotateCredential().catch(() => {});
    return data;
  } catch (error) {
    if (error.name === "AbortError") throw new Error("Λήξη χρόνου ελέγχου.");
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

async function enroll(code) {
  const data = await apiFetch("/api/extension/enroll", {
    method: "POST", auth: false, body: { code: String(code || "").trim(), extension_version: extensionVersion() }
  });
  const signing = typeof data.signing_key === "string" && /^[A-Za-z0-9+/]{43}=$/.test(data.signing_key) ? data.signing_key : null;
  await setIdentity({ credential: data.credential, installUid: data.install_uid, team: data.team_label,
                      expiresAt: data.expires_at, enrolledAt: new Date().toISOString(), signingKey: signing });
  await api.storage.local.set({ policySeq: 0 });
  if (data.policy) await storePolicy(data.policy).catch(() => {});
  return { installUid: data.install_uid, team: data.team_label, expiresAt: data.expires_at };
}

let rotating = null;
async function rotateCredential() {
  if (rotating) return rotating;
  rotating = (async () => {
    const id = await getIdentity();
    if (!id || !id.credential) return null;
    const data = await apiFetch("/api/extension/rotate", { method: "POST", body: {} });
    await setIdentity({ ...id, credential: data.credential, expiresAt: data.expires_at });
    return data.expires_at;
  })().finally(() => { rotating = null; });
  return rotating;
}
async function rotateIfDue() {
  const id = await getIdentity();
  if (id && id.credential && id.expiresAt && Date.parse(id.expiresAt) - Date.now() < ROTATE_BEFORE_MS) {
    try { await rotateCredential(); } catch { /* retried on next use */ }
  }
}

async function refreshPolicy() {
  return storePolicy(await apiFetch("/api/extension/policy"));
}

// ------------------------------------------------------------------ Shadow Radar
async function loadCatalog(force = false) {
  if (!force && catalogCache.length && Date.now() - catalogFetchedAt < 10 * 60 * 1000) return catalogCache;
  const data = await apiFetch("/api/shadow/catalog", { auth: false });
  catalogCache = Array.isArray(data.tools) ? data.tools : [];
  catalogFetchedAt = Date.now();
  return catalogCache;
}
function matchDomain(hostname, catalog) {
  const host = String(hostname || "").toLowerCase().replace(/\.$/, "");
  return catalog.find(item => host === item.domain || host.endsWith(`.${item.domain}`));
}
async function inspectTab(tabId, rawUrl) {
  const stored = await api.storage.local.get(["lastDomainByTab"]);
  const lastByTab = stored.lastDomainByTab || {};
  if (!rawUrl || !/^https?:\/\//i.test(rawUrl)) {
    lastByTab[String(tabId)] = "";
    await api.storage.local.set({ lastDomainByTab: lastByTab });
    return;
  }
  let hostname;
  try { hostname = new URL(rawUrl).hostname.toLowerCase(); } catch { return; }
  // Only hostname is used. URL path, query, fragment, title and page contents are discarded.
  let catalog;
  try { catalog = await loadCatalog(); } catch { return; }
  const match = matchDomain(hostname, catalog);
  if (!match) {
    lastByTab[String(tabId)] = "";
    await api.storage.local.set({ lastDomainByTab: lastByTab });
    return;
  }
  if ((lastByTab[String(tabId)] || "") === match.domain) return;
  try {
    await apiFetch("/api/shadow/events", { method: "POST", body: { domain: match.domain } });
    lastByTab[String(tabId)] = match.domain;
    await api.storage.local.set({ lastDomainByTab: lastByTab });
  } catch (error) {
    console.warn("NexGuard discovery event could not be sent.", error.message);
  }
}
api.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab && tab.url) inspectTab(tabId, tab.url);
});
api.tabs.onActivated.addListener(async activeInfo => {
  try {
    const tab = await api.tabs.get(activeInfo.tabId);
    if (tab && tab.url) await inspectTab(activeInfo.tabId, tab.url);
  } catch { /* The tab may have closed before it could be inspected. */ }
});
api.tabs.onRemoved.addListener(async tabId => {
  const stored = await api.storage.local.get(["lastDomainByTab"]);
  const lastByTab = stored.lastDomainByTab || {};
  delete lastByTab[String(tabId)];
  await api.storage.local.set({ lastDomainByTab: lastByTab });
});

// ------------------------------------------------------------------ vault (memory only)
const VAULT_KEY = "aiShieldVault";
const sessionArea = api.storage && api.storage.session ? api.storage.session : null;
// Explicitly keep storage.session away from content scripts (Chrome default, made explicit).
try { if (sessionArea && sessionArea.setAccessLevel) sessionArea.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" }); } catch { /* Firefox: session is extension-only */ }
let vaultMem = null;
let vaultLock = Promise.resolve();

async function loadVault() {
  if (vaultMem) return vaultMem;
  let stored = null;
  if (sessionArea) {
    try { stored = (await sessionArea.get(VAULT_KEY))[VAULT_KEY] || null; } catch { stored = null; }
  }
  vaultMem = stored && stored.byToken ? stored : Pseudo.newVault();
  return vaultMem;
}
async function saveVault() {
  if (sessionArea) {
    try { await sessionArea.set({ [VAULT_KEY]: vaultMem }); } catch { /* memory copy still works */ }
  }
}
function withVault(fn) {
  const run = vaultLock.then(async () => fn(await loadVault()));
  vaultLock = run.catch(() => {});
  return run;
}

// ------------------------------------------------------------------ messaging
function fromThisExtension(sender) {
  return !!sender && sender.id === api.runtime.id;
}
/** Extension pages only (options / restore popup): never a content script in a web page. */
function fromExtensionPage(sender) {
  if (!fromThisExtension(sender) || sender.tab) return false;
  const origin = api.runtime.getURL("");
  return typeof sender.url === "string" && sender.url.startsWith(origin);
}
// Messages that reveal real vault values or manage identity: extension pages only.
const PAGE_ONLY = new Set(["AI_SHIELD_RESTORE", "AI_SHIELD_VAULT_SNAPSHOT", "AI_SHIELD_VAULT_CLEAR",
  "AI_SHIELD_ENROLL", "AI_SHIELD_STATUS", "AI_SHIELD_POLICY_ROWS", "AI_SHIELD_POLICY_PREVIEW", "AI_SHIELD_FORGET_IDENTITY"]);

function respond(promise, sendResponse) {
  promise.then(sendResponse).catch(error => sendResponse({ error: error.message }));
  return true;
}

async function vaultMatchesFor(prompt) {
  // Values already in the vault will be pseudonymized too: tell the backend only TYPES and counts.
  const out = [];
  try {
    const probe = Pseudo.pseudonymize(JSON.parse(JSON.stringify(await loadVault())), String(prompt || ""), []);
    const counts = {};
    for (const r of probe.replaced) {
      const m = /^\[([A-Z_]+)_\d+\]$/.exec(r.token);
      if (m) counts[m[1]] = (counts[m[1]] || 0) + 1;
    }
    for (const [token_type, count] of Object.entries(counts)) out.push({ token_type, count });
  } catch { /* vault unavailable: the scan still runs */ }
  return out;
}

api.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message.type !== "string" || !fromThisExtension(sender)) return false;
  if (PAGE_ONLY.has(message.type) && !fromExtensionPage(sender)) {
    sendResponse({ error: "Not allowed from a web page context." });
    return false;
  }
  switch (message.type) {
    case "AI_SHIELD_PSEUDONYMIZE":
      // Returns pseudonymized TEXT and the list of TOKENS only; never real values.
      return respond(withVault(async vault => {
        const result = Pseudo.pseudonymize(vault, String(message.prompt || ""), message.entities || [],
          Array.isArray(message.allowedPrefixes) ? message.allowedPrefixes : undefined);
        if (result.replaced.length) await saveVault();
        return { text: result.text, changed: result.changed, replaced: result.replaced.map(r => ({ token: r.token, type: r.type })) };
      }), sendResponse);

    case "AI_SHIELD_SCAN_PROMPT":
      return respond((async () => {
        await rotateIfDue();
        const prompt = String(message.prompt || ""), nonce = newNonce();
        const data = await apiFetch("/api/shadow/scan-prompt", {
          method: "POST",
          body: {
            prompt,
            provider_key: String(message.providerKey || "unknown-ai"),
            confirm_warning: message.confirmWarning === true,
            warn_incident_id: Number.isInteger(message.warnIncidentId) ? message.warnIncidentId : null,
            vault_matches: await vaultMatchesFor(message.prompt),
            nonce
          }
        });
        return checkVerdict(data, prompt, nonce);
      })(), sendResponse);

    case "AI_SHIELD_SCAN_FILE":
      // Any attached file: sent ONLY to the NexGuard backend, which detects its real type,
      // extracts the text in an isolated worker and applies the same DLP policy as for prompts.
      // handoff=true (Safe Redirect): the backend keeps only the extracted text for a one-time
      // link, and the company Secure AI Chat is opened here; the link itself is not returned.
      return respond((async () => {
        const handoff = message.handoff === true;
        const content = String(message.contentBase64 || ""), nonce = newNonce();
        const data = await checkVerdict(await apiFetch("/api/shadow/scan-file", {
          method: "POST", timeout: 60000,
          body: {
            content_base64: content,
            filename: typeof message.filename === "string" ? message.filename.slice(0, 255) : null,
            provider_key: String(message.providerKey || "unknown-ai"),
            confirm_warning: message.confirmWarning === true,
            warn_incident_id: Number.isInteger(message.warnIncidentId) ? message.warnIncidentId : null,
            handoff,
            nonce
          }
        }), content, nonce);
        if (!handoff) return data;
        const { handoff_url: url, ...rest } = data || {};
        if (!url) return { ...rest, handoff_opened: false };
        await openHandoff(url);
        return { ...rest, handoff_opened: true };
      })(), sendResponse);

    case "AI_SHIELD_HANDOFF":
      // Safe Redirect: the prompt goes ONLY to the NexGuard backend (kept in its memory for two
      // minutes, single use) and the company Secure AI Chat opens with a one-time link. The link
      // must be exactly /app/#handoff=<token> on the configured backend: no open redirect.
      return respond((async () => {
        const data = await apiFetch("/api/shadow/handoff", {
          method: "POST",
          body: { prompt: String(message.prompt || "").slice(0, 12000), provider_key: String(message.providerKey || "unknown-ai") }
        });
        await openHandoff(data.url);
        return { ok: true };
      })(), sendResponse);

    case "AI_SHIELD_GUARD_STATE":
      // Content scripts learn only whether they may operate (enrolled), never the credential.
      return respond((async () => {
        const id = await getIdentity();
        return { enrolled: !!(id && id.credential), guard: true };
      })(), sendResponse);

    case "AI_SHIELD_RESTORE":
      // Extension page only: real values are shown inside the extension, never in the AI site.
      return respond((async () => {
        const vault = await loadVault();
        const regex = Pseudo.buildTokenRegex(vault.byToken);
        const res = Pseudo.restoreText(vault.byToken, regex, String(message.text || "").slice(0, 100000));
        return { text: res ? res.text : String(message.text || ""), restored: res ? res.ranges.length : 0 };
      })(), sendResponse);

    case "AI_SHIELD_VAULT_SNAPSHOT":
      // Pseudonyms only (for the settings page counter); values are not included.
      return respond(loadVault().then(v => ({ tokens: Object.keys(v.byToken) })), sendResponse);

    case "AI_SHIELD_VAULT_CLEAR":
      return respond(withVault(async () => { vaultMem = Pseudo.newVault(); await saveVault(); return { ok: true }; }), sendResponse);

    case "AI_SHIELD_ENROLL":
      return respond(enroll(message.code), sendResponse);

    case "AI_SHIELD_FORGET_IDENTITY":
      return respond(setIdentity(null).then(() => ({ ok: true })), sendResponse);

    case "AI_SHIELD_STATUS":
      return respond((async () => {
        const id = await getIdentity();
        const settings = await getSettings();
        let backend = false, policy = null, error = null;
        try { await apiFetch("/health", { auth: false, timeout: 5000 }); backend = true; } catch (e) { error = e.message; }
        if (backend && id && id.credential) {
          try { policy = await refreshPolicy(); } catch (e) { error = e.message; }
        }
        return {
          apiBase: normalizedBase(settings.apiBase), managed: Object.keys(await managedSettings()).length > 0,
          backend, enrolled: !!(id && id.credential), team: id && id.team, installUid: id && id.installUid,
          expiresAt: id && id.expiresAt, invalidReason: id && id.invalidReason, policy, error,
          // "signed": verdicts and policy are checked against the pinned key; "unsigned": the server does not sign
          integrity: (await signingKey()) ? ((await api.storage.local.get(["policyIntegrity"])).policyIntegrity === "invalid"
            ? "invalid" : "signed") : "unsigned"
        };
      })(), sendResponse);

    case "AI_SHIELD_POLICY_ROWS":
      return respond(apiFetch("/api/shadow/policy"), sendResponse);

    case "AI_SHIELD_POLICY_PREVIEW":
      return respond(apiFetch("/api/shadow/policy-preview", { method: "POST", body: { prompt: String(message.prompt || "") } }), sendResponse);

    case "AI_SHIELD_SETTINGS_UPDATED":
      catalogFetchedAt = 0;
      api.storage.local.set({ lastDomainByTab: {} }).catch(() => {});
      return false;

    default:
      return false;
  }
});

async function startup() {
  try {
    await api.storage.local.set({ lastDomainByTab: {} });
    await loadCatalog(true);
    const tabs = await api.tabs.query({});
    for (const tab of tabs) if (tab.id !== undefined && tab.url) await inspectTab(tab.id, tab.url);
  } catch { /* Backend may not be running yet; later navigation retries. */ }
  // Zero-touch enrolment through enterprise policy (managed storage key "enrollmentCode").
  try {
    const managed = await managedSettings();
    const id = await getIdentity();
    if (managed.enrollmentCode && !(id && id.credential)) await enroll(managed.enrollmentCode);
  } catch { /* the code may already be used: an admin issues a new one */ }
}
if (api.runtime && api.runtime.onStartup) api.runtime.onStartup.addListener(startup);
if (api.runtime && api.runtime.onInstalled) api.runtime.onInstalled.addListener(startup);
