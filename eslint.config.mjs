// Lint rules for the browser code (front end = ES modules, extension = classic scripts, tests = Node).
// Plain ESLint core rules only (no plugins to install): run with `npx eslint@10 .` (CI does).
const browser = Object.fromEntries([
  "window", "document", "navigator", "location", "history", "console", "fetch", "Request", "Response", "Headers",
  "URL", "URLSearchParams", "FormData", "Blob", "File", "FileReader", "AbortController", "AbortSignal",
  "setTimeout", "clearTimeout", "setInterval", "clearInterval", "requestAnimationFrame", "queueMicrotask",
  "localStorage", "sessionStorage", "crypto", "TextEncoder", "TextDecoder", "atob", "btoa", "structuredClone",
  "HTMLElement", "Element", "Node", "NodeFilter", "Event", "CustomEvent", "KeyboardEvent", "MouseEvent",
  "MutationObserver", "IntersectionObserver", "ResizeObserver", "DOMParser", "Intl", "matchMedia",
  "getComputedStyle", "alert", "confirm", "prompt", "performance", "DataTransfer", "ClipboardEvent",
  "InputEvent", "HTMLInputElement", "HTMLTextAreaElement", "HTMLFormElement", "Image", "self", "globalThis",
  "CSS", "isSecureContext", "DragEvent", "addEventListener", "removeEventListener", "innerWidth", "innerHeight", "ShadowRoot", "Range", "Selection", "getSelection", "EventTarget",
].map(n => [n, "readonly"]));
const extension = { ...browser, chrome: "readonly", browser: "readonly", importScripts: "readonly" };
const node = Object.fromEntries(["require", "module", "process", "console", "__dirname", "__filename", "Buffer",
  "setTimeout", "clearTimeout", "setImmediate", "URL", "globalThis", "structuredClone", "TextEncoder", "TextDecoder",
  "crypto", "atob", "btoa"]
  .map(n => [n, "readonly"]));

const rules = {
  // correctness (the "recommended" core set)
  "constructor-super": "error", "for-direction": "error", "getter-return": "error", "no-async-promise-executor": "error",
  "no-case-declarations": "error", "no-class-assign": "error", "no-compare-neg-zero": "error", "no-cond-assign": "error",
  "no-const-assign": "error", "no-constant-binary-expression": "error", "no-constant-condition": "error",
  "no-control-regex": "off",          // the scanners match control / zero-width characters on purpose
  "no-debugger": "error", "no-delete-var": "error", "no-dupe-args": "error", "no-dupe-class-members": "error",
  "no-dupe-else-if": "error", "no-dupe-keys": "error", "no-duplicate-case": "error", "no-empty": ["error", { allowEmptyCatch: true }],
  "no-empty-character-class": "error", "no-empty-pattern": "error", "no-ex-assign": "error", "no-fallthrough": "error",
  "no-func-assign": "error", "no-global-assign": "error", "no-import-assign": "error", "no-invalid-regexp": "error",
  "no-irregular-whitespace": "error", "no-loss-of-precision": "error", "no-misleading-character-class": "error",
  "no-new-native-nonconstructor": "error", "no-obj-calls": "error", "no-octal": "error", "no-prototype-builtins": "error",
  "no-redeclare": "error", "no-regex-spaces": "error", "no-self-assign": "error", "no-setter-return": "error",
  "no-shadow-restricted-names": "error", "no-sparse-arrays": "error", "no-this-before-super": "error", "no-undef": "error",
  "no-unexpected-multiline": "error", "no-unreachable": "error", "no-unsafe-finally": "error", "no-unsafe-negation": "error",
  "no-unsafe-optional-chaining": "error", "no-unused-labels": "error", "no-unused-private-class-members": "error",
  "no-unused-vars": ["error", { args: "none", caughtErrors: "none" }], "no-useless-backreference": "error",
  "no-useless-catch": "error", "no-useless-escape": "error", "no-with": "error", "require-yield": "error",
  "use-isnan": "error", "valid-typeof": "error",
  // security: no code from strings
  "no-eval": "error", "no-implied-eval": "error", "no-new-func": "error", "no-script-url": "error",
};

export default [
  { ignores: ["**/node_modules/**", "backend/**", "docs/**", "browser-extension/build/**"] },
  { files: ["frontend/**/*.js"], languageOptions: { ecmaVersion: 2024, sourceType: "module", globals: browser }, rules },
  { files: ["browser-extension/src/**/*.js"],
    languageOptions: { ecmaVersion: 2024, sourceType: "script", globals: extension }, rules },
  { files: ["browser-extension/tests/**/*.js"],
    languageOptions: { ecmaVersion: 2024, sourceType: "commonjs", globals: { ...node, AbortController: "readonly" } }, rules },
  { files: ["*.mjs"], languageOptions: { ecmaVersion: 2024, sourceType: "module", globals: node }, rules },
];
