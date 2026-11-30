/* NexGuard i18n (served at /assets/i18n.js). Every visible text lives in /assets/i18n/<lang>.json.
 *
 * HTML: <h3 data-i18n="admin.users.2"></h3> gets the catalog text. A text that wraps child
 *   elements uses {0}, {1}… for them, e.g. "Ευρήματα · {0}": the existing child nodes are put
 *   back in place (same nodes, so ids and JS references survive). Attributes:
 *   data-i18n-attr="placeholder:admin.users.7.placeholder;aria-label:…".
 * JS:   t("admin.toast.new_incidents", { n: 3 }) -> "3 νέα περιστατικά" ({name} placeholders).
 * Texts are always set as text, never as HTML, so a catalog entry cannot inject markup.
 *
 * Add a language: copy el.json to <lang>.json, translate the values, and set <html lang="…">
 * (or localStorage "ng.lang"). backend/tests/security/test_i18n.py checks that every key used by
 * the pages exists and that every catalog has the same keys.
 */
const FALLBACK = "el";
const LOCALES = { el: "el-GR", en: "en-GB" };
let catalog = {};
let lang = FALLBACK;

function chosenLanguage() {
  try { return localStorage.getItem("ng.lang") || document.documentElement.lang || FALLBACK; }
  catch { return document.documentElement.lang || FALLBACK; }
}

async function fetchCatalog(code) {
  const res = await fetch(`/assets/i18n/${code}.json`, { credentials: "same-origin" });
  if (!res.ok) throw new Error(`i18n catalog ${code}: HTTP ${res.status}`);
  return res.json();
}

/** Loads the catalog of the chosen language (falls back to Greek), translates the page and shows it. */
export async function initI18n(root = document) {
  lang = chosenLanguage();
  try { catalog = await fetchCatalog(lang); }
  catch (err) {
    if (lang === FALLBACK) { console.error(err); }
    else { lang = FALLBACK; catalog = await fetchCatalog(FALLBACK).catch(e => { console.error(e); return {}; }); }
  }
  document.documentElement.lang = lang;
  translate(root);
  document.documentElement.classList.remove("i18n-pending");
}

/** Catalog text for key, with {name} placeholders filled from params. */
export function t(key, params = {}) {
  let text = catalog[key];
  if (text === undefined) { console.error(`i18n: missing key "${key}"`); return key; }
  return text.replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
}

/** True when the catalog has key (for values that may come from the server, e.g. a new status). */
export const has = key => Object.prototype.hasOwnProperty.call(catalog, key);

/** Plural helper: t(`${key}_one`) when n === 1, otherwise t(`${key}_other`). */
export const tn = (key, n, params = {}) => t(`${key}_${n === 1 ? "one" : "other"}`, { n, ...params });

/** Locale for numbers and dates (el-GR, en-GB, …). */
export const locale = () => LOCALES[lang] || lang;

function fill(el, text) {
  const kids = [...el.children];
  const nodes = text.split(/(\{\d+\})/).filter(Boolean).map(part => {
    const m = /^\{(\d+)\}$/.exec(part);
    return m && kids[Number(m[1])] ? kids[Number(m[1])] : document.createTextNode(part);
  });
  el.replaceChildren(...nodes);
}

/** Translates every [data-i18n] / [data-i18n-attr] element under root. */
export function translate(root = document) {
  root.querySelectorAll("[data-i18n]").forEach(el => fill(el, t(el.dataset.i18n)));
  root.querySelectorAll("[data-i18n-attr]").forEach(el => {
    el.dataset.i18nAttr.split(";").forEach(pair => {
      const [attr, key] = pair.split(":");
      if (attr && key) el.setAttribute(attr, t(key));
    });
  });
}
