# NexGuard browser extension (Chrome and Firefox)

The extension is the part of NexGuard that sits inside the AI websites. It holds every prompt and every attached
file until the NexGuard backend has checked it, and sends only what the policy allows. It never calls an AI provider
itself and never needs a provider API key: users stay signed in to the AI sites as usual.

One source tree, `browser-extension/src/`, with a single `manifest.json` that works as-is in Chrome, Edge, Brave
(Manifest V3 service worker, Chrome 137+, since verdicts are checked with WebCrypto Ed25519) and Firefox 129+
(`background.scripts`, `browser_specific_settings`). Each browser ignores the other's keys, so for development
there is no build step:

- Chrome / Edge / Brave: `chrome://extensions` → *Developer mode* → *Load unpacked* → `browser-extension/src`.
- Firefox: `about:debugging#/runtime/this-firefox` → *Load Temporary Add-on…* → `browser-extension/src/manifest.json`.

The in-app download and `make package` use one builder, `backend/extension_build.py`, which
copies `src/` and writes a manifest without the other browser's keys (`FOREIGN_KEYS`), so store packages carry no
warnings. To extend the extension: put new code in `src/`, list it in `manifest.json`; a browser-only key goes
into `FOREIGN_KEYS` for the browser that must not see it. Texts live in `src/_locales/el/messages.json`
(`msg("key")` in scripts, `data-i18n` / `data-i18n-attr` in pages, via `ext-i18n.js`); a new language is one more
`_locales/<lang>/messages.json` with the same keys. A key names the text and where it appears
(`guard_…` prompt, `file_…` attachments, `settings_…` / `settings_page_…`, `restore_…` / `restore_page_…`, `bg_…`)
and carries a `description` for translators; identical texts share one key. The settings and restore pages run under
Trusted Types (`require-trusted-types-for 'script'` in a CSP `<meta>`): they build DOM nodes, never HTML strings. The Prompt Guard's decisions are in `guard-core.js`
(node tests: `browser-extension/tests/guard-core.test.js`).

## Guarded AI services

The list comes from `config/providers.json`; a test fails if the manifest, the content script, the settings page,
the backend or the database disagree with it.

| Service | Sites | Default status |
|---|---|---|
| ChatGPT | chatgpt.com, chat.openai.com | approved |
| Google Gemini | gemini.google.com | approved |
| Claude | claude.ai | under review |
| Microsoft Copilot | copilot.microsoft.com | unapproved |
| Perplexity | perplexity.ai, www.perplexity.ai | unapproved |
| DeepSeek | chat.deepseek.com | unapproved |
| Mistral Le Chat | chat.mistral.ai | unapproved |

ChatGPT, Gemini and Claude have site-specific handling of their editors; the others use the generic guard (best
effort). Admins change each service's status in the Admin Console → *Shadow AI Radar*.

## What happens when the user sends

Prompt Guard is **mandatory**: the server policy turns it on (`GET /api/extension/policy`) and there is no switch.
Send, Enter, Ctrl/⌘+Enter and form submits are held; the text goes to `POST /api/shadow/scan-prompt` and:

| Decision | Result |
|---|---|
| ALLOW | the original prompt is sent |
| REDACT | sensitive values are replaced by pseudonyms (`[AFM_001]`) and that text is sent |
| WARN | the user is asked; after confirming, the confirmation is recorded and the prompt is sent (with pseudonyms where the policy says so) |
| BLOCK | nothing is sent; if a safe version without the forbidden values exists, it is offered for the user to review and send (it is checked again) |

If the backend cannot be reached, the extension is not enrolled, or anything in the check fails, **nothing is sent**
(NO SCAN — NO SEND). Before sending, the guard waits for the site's editor to settle and checks that exactly the
checked text is in the composer; if the text changed, nothing is sent.

The content script is injected at `document_start` and listens on `window` in the capture phase, so it is in place
before the AI site's own scripts run and before any listener the site registers on `document` or its elements.
Every editable element counts as a composer (`contenteditable` = `true`, empty or `plaintext-only`, `textarea`,
`role=textbox`), so an editor that none of the site selectors match is still guarded.

## Attached files

Every file attached by picker, drag & drop or paste (including screenshots) is held and sent only to the NexGuard
backend (`POST /api/shadow/scan-file`, at most 10 MB). The backend detects the real type, extracts the text in an
isolated worker (PDF, Office, CSV/TXT/JSON/XML, images through OCR) and applies the same policy:

- BLOCK: the file is not attached (also for files that cannot be inspected completely).
- WARN: the user confirms, then the original file is attached.
- REDACT: the file is **not** attached; its text goes into the message with pseudonyms, for the user to review and send.
- ALLOW: the original file is attached.

The file name is never put into the message, stored or logged.

## Safe Redirect

On a service marked **UNAPPROVED**, the extension offers to continue in the company Secure AI Chat, for a typed
prompt or for an attached file. If the user accepts:

1. The text (for a file: its extracted text, never the file) goes only to the NexGuard backend, which keeps it in
   memory for two minutes behind a one-time token (`POST /api/shadow/handoff`, or `scan-file` with `handoff: true`).
2. The extension opens `<your NexGuard>/app/#handoff=<token>`. It accepts nothing else from the backend, so the
   link cannot point anywhere else.
3. The signed-in user's Secure AI Chat redeems the token, clears it from the address bar and puts the text in the
   input box. Nothing is sent until the user presses Send, and then it is checked again.

Nothing is sent on the unapproved site. With `UNAPPROVED_AI_MODE=offer` the user may decline and stay (the normal
checks still apply); with `require` declining means nothing is sent there; with `off` there is no offer.

## Pseudonyms and restoring the real values

```
You type:     Prepare an email for client John Smith. His AFM is 123456789.
AI receives:  Prepare an email for client [PERSON_001]. His AFM is [AFM_001].
AI answers:   Dear [PERSON_001], ...
Restore view: Dear John Smith, ...
```

- The backend returns only the positions and types of sensitive values, never the values; the extension builds the
  mapping itself.
- The mapping lives only in the extension's background memory (`storage.session`): never sent to the backend, the AI
  or the AI page, and gone when the browser closes. It can be cleared from the settings page.
- The same value keeps the same pseudonym for the whole browser session, so follow-up prompts stay consistent; a
  value already in the vault is pseudonymised even when a later prompt mentions it without a label.
- **Real values are never written into the AI site's page.** To read an answer with the real values, open the
  NexGuard toolbar icon → *Επαναφορά τιμών* (an extension page the AI site cannot read).

## Settings page

Live status (backend, enrolment, Prompt Guard, vault size), connection test and enrolment, the guarded sites, the
vault (pseudonyms only), a **policy test** that shows what the AI would receive for any text without sending it or
recording an incident (`POST /api/shadow/policy-preview`), and the DLP matrix in force (`GET /api/shadow/policy`).

## Install and enrol

1. Start NexGuard (see the README) and sign in at `http://localhost:8000/app/`.
2. *Browser Extension* → download the build for your browser.
   - Chrome / Edge / Brave: unzip, `chrome://extensions` → *Developer mode* → *Load unpacked* → the folder.
   - Firefox: `about:debugging#/runtime/this-firefox` → *Load Temporary Add-on…* → the zip (or, from a
     checkout, `browser-extension/src/manifest.json`).
3. An admin creates a one-time enrolment code: Admin Console → *Browser extensions* → team → new code (valid 24
   hours, shown once).
4. Extension settings → API URL (`http://localhost:8000`; any other server must use HTTPS) → paste the code →
   **Εγγραφή**. For a company server (`https://…`) the browser asks once for permission to reach that address
   (`optional_host_permissions`); without it the extension sends nothing. A build downloaded from an HTTPS
   NexGuard server already contains that server's address and permission (`nexguard-server.json`), so there is
   nothing to type.
5. Reload the AI tabs that were already open.

Each install receives its own credential (`ngx1.…`), stored only as a hash on the server and bound to the team there,
so a user cannot report as another team. It expires after 30 days and is rotated automatically; re-using a
rotated credential revokes the install. Admins can revoke any install.

## Permanent installation (beyond the demo)

The steps above load the extension in developer mode: Firefox removes a temporary add-on when it closes,
and Chrome warns about developer-mode extensions. For real use the extension must be **signed / published**
and pushed by policy. `make package SERVER=https://nexguard.company.gr` builds `dist/nexguard-<browser>-<version>.zip` (manifest at the
root, the company server already permitted), the file every store and signing tool expects. Signing needs **your organisation's own accounts**; it cannot
be done from this repository.

- **Firefox (signed, unlisted):** upload the zip at addons.mozilla.org → *Submit a New Add-on* → *On your own*
  (or `web-ext sign --channel=unlisted` with your AMO API key). Mozilla signs it without listing it publicly;
  host the `.xpi` internally and force-install it with `policies.json` → `ExtensionSettings`
  (`"installation_mode": "force_installed"`, `"install_url": "https://…/nexguard.xpi"`). The add-on id
  stays `ai-shield-shadow-radar@local.demo` so existing installs keep their storage.
- **Chrome / Edge:** publish the zip in the Chrome Web Store as *Private* (visible only to your Google
  Workspace domain) or *Unlisted*; Edge has the equivalent in Partner Center. Then force-install with the
  `ExtensionInstallForcelist` policy (Group Policy / Intune / Google Admin console). Self-hosted `.crx` files
  are accepted only on managed devices, with an `update_url` that you serve.
- Every release: `make version VERSION=x.y.z`, `make package`, upload, and the browsers update themselves.

**Managed deployment.** Chrome reads `apiBase` and `enrollmentCode` from enterprise policy
(`chrome.storage.managed`, schema `managed_schema.json`); Firefox from `policies.json`. Force-install the extension
so users cannot remove it.

## What is sent and stored

- To the backend: the prompt or file at the moment of sending (processed in memory), and for Shadow AI Radar the
  visited AI domain with the install and team. Never URL paths, page titles, cookies, keystrokes or page content.
- Stored by the backend: provider, team, action, risk, finding types and counts, time. Never prompts, files, file
  names, values or pseudonym mappings.
- Stored by the extension: the backend URL and its own credential (`storage.local`); the pseudonym vault in memory only.

## Limits

This is a control inside the browser, not a network-level DLP boundary. It does not cover other browsers, profiles,
devices, desktop or mobile apps, or direct API clients, and a user who controls the browser can remove it unless it
is force-installed. AI sites change their pages, which can break the site-specific handling (the generic guard still
holds the send). Detection is pattern-based: false positives and misses are possible. If the model rewrites a
pseudonym (for example `Person 1`), the Restore view cannot map it back. See `SECURITY.md` → *Known limitations*.
