## What changes

<!-- One or two sentences. Link the issue if there is one. -->

## Checklist

- [ ] `make test` passes (backend pytest + extension node tests)
- [ ] No real secrets, keys or personal data in code, tests or fixtures (synthetic values only)
- [ ] NO SCAN — NO SEND still holds: nothing reaches an AI provider without a scan and a policy decision
- [ ] New endpoint: added to `backend/tests/security/api_surface.json` with the right auth dependency
- [ ] New AI provider: `config/providers.json` updated and `test_provider_registry.py` passes
- [ ] Extension change: made in `browser-extension/src/` (one `manifest.json`; browser-only keys listed in `FOREIGN_KEYS`)
- [ ] `CHANGELOG.md` updated
