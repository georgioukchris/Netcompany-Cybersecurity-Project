/* NexGuard extension texts: _locales/<lang>/messages.json through the browser's i18n API (Chrome and
 * Firefox pick the user's language, falling back to default_locale "el"). A new language = one more
 * _locales/<lang>/messages.json with the same keys (a test checks the keys).
 *   msg("guard_check_failed", reason)  a text, with $P1$… filled from the values (keys name the text and
 *                                      where it is shown; each has a "description" for translators)
 *   translatePage(document)            fills [data-i18n] text and [data-i18n-attr="attr:key;…"] attributes */
(() => {
  const i18n = (globalThis.browser || globalThis.chrome)?.i18n;
  const msg = (key, ...subs) => (i18n && i18n.getMessage(key, subs.map(s => String(s ?? "")))) || key;
  function translatePage(root = document) {
    for (const el of root.querySelectorAll("[data-i18n]")) el.textContent = msg(el.dataset.i18n);
    for (const el of root.querySelectorAll("[data-i18n-attr]")) {
      for (const pair of el.dataset.i18nAttr.split(";")) {
        const [attr, key] = pair.split(":");
        el.setAttribute(attr, msg(key));
      }
    }
  }
  globalThis.NexGuardI18n = Object.freeze({ msg, translatePage });
})();
