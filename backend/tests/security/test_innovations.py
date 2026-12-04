# ruff: noqa: F811  (pytest fixture "db" imported from test_api_endpoints)
"""Honeytokens and Safe Redirect: generation, detection (also through evasions), policy, API
behaviour, privacy (values / prompts never stored or logged) and authorization."""
import json
import logging

import pydantic
import pytest

from security.test_api_endpoints import db, expect_status, req  # noqa: F401  (fixture + helpers)
from dlp import handoffs
from core import state
from security.helpers import expire_state, each
from dlp import honeytokens
from api import deps, routes_honeytokens, routes_redirect, routes_shadow, schemas, services, settings
from dlp.policy import evaluate_policy
from dlp.scanner import scan_prompt
from dlp.validators import afm_ok, iban_ok, luhn_ok

REAL_FIND = honeytokens.find   # the db fixture stubs find(); the honeytoken tests need the real one


# ================================================================== honeytokens: values
def test_generated_value_is_realistic_and_detected_as_its_type():
    """Every decoy passes the real validators and the scanner recognises it.
    Expected: entity of the same type"""
    def check(token_type):
        value = honeytokens.generate(token_type)
        assert any(e["type"] == token_type for e in scan_prompt(f"στοιχεία: {value}")["entities"])
        digits = "".join(c for c in value if c.isdigit())
        if token_type == "AFM":
            assert afm_ok(value)
        if token_type == "IBAN":
            assert iban_ok(value) and value.startswith("GR")
        if token_type == "CREDIT_CARD":
            assert luhn_ok(digits) and len(digits) == 16
    each(honeytokens.TYPES, check)


def test_values_are_unique():
    assert len({honeytokens.generate("AFM") for _ in range(30)}) == 30


def test_hint_does_not_reveal_the_value():
    def check(token_type):
        value = honeytokens.generate(token_type)
        h = honeytokens.hint(token_type, value)
        assert len([c for c in h if c.isalnum()]) <= max(4, len(h.split("@")[-1]) + 2)
        assert honeytokens.CANONICAL[token_type](value) not in h
    each(honeytokens.TYPES, check)


# ================================================================== honeytokens: detection
@pytest.fixture
def planted(monkeypatch):
    """Two active honeytokens; digests computed with a fixed test key (no database)."""
    monkeypatch.setattr(honeytokens, "_key", b"k" * 32)
    values = {"AFM": honeytokens.generate("AFM"), "IBAN": honeytokens.generate("IBAN")}
    active = {honeytokens.digest("AFM", values["AFM"]): 7, honeytokens.digest("IBAN", values["IBAN"]): 8}
    monkeypatch.setattr(honeytokens, "_active", lambda: active)
    return values


def detect(text):
    return honeytokens.find(text, scan_prompt(text)["entities"])


def test_planted_value_is_found(planted):
    assert detect(f"Ο πελάτης έχει ΑΦΜ {planted['AFM']}.") == [7]


@pytest.mark.parametrize("disguise", [
    lambda v: " ".join(v),                       # spaced digits
    lambda v: "-".join([v[:3], v[3:6], v[6:]]),  # dashes
    lambda v: v.replace("0", "\u200b0"),         # zero-width characters
])
def test_planted_value_is_found_through_evasions(planted, disguise):
    """The match uses the scanner's own entity spans, so spacing, dashes and invisible
    characters do not hide a decoy. Expected: honeytoken 7"""
    assert detect(f"ΑΦΜ {disguise(planted['AFM'])}") == [7]


def test_iban_written_differently_is_found(planted):
    compact = planted["IBAN"].replace(" ", "")
    assert detect(f"IBAN {compact.lower()}") == [8]


def test_other_values_are_not_honeytokens(planted):
    """A different valid ΑΦΜ is just an ΑΦΜ (REDACT), not a protected document."""
    other = honeytokens.generate("AFM")
    assert detect(f"ΑΦΜ {other}") == [] and other != planted["AFM"]


def test_digest_depends_on_the_secret_key(monkeypatch):
    monkeypatch.setattr(honeytokens, "_key", b"a" * 32)
    one = honeytokens.digest("AFM", "094014201")
    monkeypatch.setattr(honeytokens, "_key", b"b" * 32)
    assert honeytokens.digest("AFM", "094014201") != one


# ================================================================== honeytokens: policy + API
def test_policy_blocks_protected_document_without_naming_honeytokens():
    policy = evaluate_policy([{"type": "PROTECTED_DOCUMENT", "severity": "critical", "count": 1}])
    assert policy["action"] == "BLOCK" and policy["risk"] == "CRITICAL"
    assert "honeytoken" not in policy["reason"].lower() and "προστατευμένο" in policy["reason"]


def test_extension_prompt_with_honeytoken_is_blocked_and_hit_recorded(db, planted, monkeypatch):
    """Expected: BLOCK, finding PROTECTED_DOCUMENT, no safe rewrite (the document stays protected),
    hit recorded with the incident, nothing of the value in the response."""
    hits = []
    monkeypatch.setattr(honeytokens, "find", REAL_FIND)
    monkeypatch.setattr(honeytokens, "record_hits", lambda ids, inc, prov, src: hits.append((ids, inc, prov, src)))
    client = deps.require_extension(req(headers={"Authorization": db.credential()}))
    body = schemas.ShadowPromptScanRequest(prompt=f"Από το συμβόλαιο: πελάτης ΑΦΜ {planted['AFM']}, ποσό 12.000€",
                                           provider_key="chatgpt")
    out = routes_shadow.shadow_scan_prompt(body, req(), client)
    assert out["action"] == "BLOCK" and out["forward_allowed"] is False and out["safe_rewrite"] is None
    assert "PROTECTED_DOCUMENT" in [f["type"] for f in out["findings"]]
    assert hits == [([7], out["incident_id"], "chatgpt", "team:Finance")]
    assert planted["AFM"] not in json.dumps(out, ensure_ascii=False)


def test_policy_preview_does_not_reveal_honeytokens(db, planted, monkeypatch):
    """Silent probing is impossible: the preview (no incident) never checks honeytokens."""
    monkeypatch.setattr(honeytokens, "find", lambda *a: pytest.fail("preview must not check honeytokens"))
    client = deps.require_extension(req(headers={"Authorization": db.credential()}))
    out = routes_shadow.shadow_policy_preview(routes_shadow.PolicyPreviewRequest(prompt=f"ΑΦΜ {planted['AFM']}"), req(), client)
    assert out["action"] != "BLOCK"


def test_honeytoken_lookup_failure_fails_safe(db, monkeypatch):
    """If the honeytoken store is unreachable the scan still applies every other rule."""
    def broken(*a):
        raise RuntimeError("db down")
    monkeypatch.setattr(honeytokens, "find", broken)
    findings, ids = services.honeytoken_findings("ΑΦΜ 094014201", [])
    assert findings == [] and ids == []


def test_honeytoken_admin_api_returns_value_once_and_requires_admin(db, monkeypatch):
    created = {}

    def fake_create(token_type, label, actor):
        created.update(type=token_type, label=label, actor=actor)
        return {"id": 1, "token_type": token_type, "label": label, "value_hint": "…4201"}, "094014201"
    monkeypatch.setattr(honeytokens, "create", fake_create)
    expect_status(lambda: deps.require_admin(req(cookie="good-session"), None), 403)
    expect_status(lambda: deps.require_admin(req(), None), 401)
    out = routes_honeytokens.create_honeytoken(
        schemas.HoneytokenCreateRequest(token_type="AFM", label="Συμβόλαιο Alpha v3"), req(cookie="admin-session"))
    assert out["value"] == "094014201" and created["actor"] == "admin@corp.gr"


def test_honeytoken_request_validation():
    def check(bad):
        with pytest.raises(pydantic.ValidationError):
            schemas.HoneytokenCreateRequest(**bad)
    each([{"token_type": "SSN", "label": "x doc"}, {"token_type": "AFM", "label": "ab"},
                                     {"token_type": "AFM", "label": "\x00\x01 "}], check)


def test_honeytoken_value_never_reaches_the_logs(db, planted, monkeypatch, caplog):
    monkeypatch.setattr(honeytokens, "find", REAL_FIND)
    monkeypatch.setattr(honeytokens, "record_hits", lambda *a: None)
    caplog.set_level(logging.INFO)
    client = deps.require_extension(req(headers={"Authorization": db.credential()}))
    routes_shadow.shadow_scan_prompt(schemas.ShadowPromptScanRequest(prompt=f"ΑΦΜ {planted['AFM']}", provider_key="claude"), req(), client)
    assert planted["AFM"] not in caplog.text and "honeytoken_hit" in caplog.text


# ================================================================== Safe Redirect
@pytest.fixture
def unapproved(monkeypatch):
    monkeypatch.setattr(handoffs, "provider_status", lambda key: "UNAPPROVED" if key == "deepseek" else "APPROVED")


@pytest.fixture
def memory_handoffs(monkeypatch):
    """handoffs without a database: metadata rows go to a list."""
    rows = []

    class Conn:
        def __enter__(self): return self
        def __exit__(self, *a): return False

        def execute(self, sql, params=()):
            rows.append((sql.split()[0], params))
            return type("R", (), {"fetchone": staticmethod(lambda: {"id": len(rows)})})()
    monkeypatch.setattr(handoffs, "get_connection", lambda: Conn())
    return rows


def scan_on(db, provider, mode, monkeypatch, prompt="Γράψε μια περίληψη για τη συνάντηση."):
    monkeypatch.setattr(routes_shadow, "UNAPPROVED_AI_MODE", mode)
    client = deps.require_extension(req(headers={"Authorization": db.credential()}))
    return routes_shadow.shadow_scan_prompt(schemas.ShadowPromptScanRequest(prompt=prompt, provider_key=provider), req(), client)


def test_offer_mode_offers_redirect_but_keeps_content_policy(db, unapproved, monkeypatch):
    out = scan_on(db, "deepseek", "offer", monkeypatch)
    assert out["redirect"] == {"provider_status": "UNAPPROVED", "mode": "offer"} and out["action"] == "ALLOW"


def test_require_mode_blocks_the_unapproved_service(db, unapproved, monkeypatch):
    """Server-enforced: the extension cannot send to an UNAPPROVED service; the incident says why.
    Expected: BLOCK, UNAPPROVED_AI_TOOL, no safe rewrite, redirect offered"""
    out = scan_on(db, "deepseek", "require", monkeypatch)
    assert out["action"] == "BLOCK" and out["forward_allowed"] is False and out["safe_rewrite"] is None
    assert out["redirect"]["mode"] == "require"
    assert db.incidents[-1]["findings"][0]["type"] == "UNAPPROVED_AI_TOOL"


@pytest.mark.parametrize("mode", ["offer", "require", "off"])
def test_approved_service_is_unaffected(db, unapproved, monkeypatch, mode):
    out = scan_on(db, "chatgpt", mode, monkeypatch)
    assert out["redirect"] is None and out["action"] == "ALLOW"


def test_off_mode_changes_nothing(db, unapproved, monkeypatch):
    out = scan_on(db, "deepseek", "off", monkeypatch)
    assert out["redirect"] is None and out["action"] == "ALLOW"


def test_inventory_failure_offers_nothing_but_scans(db, monkeypatch):
    def broken(key):
        raise RuntimeError("db down")
    monkeypatch.setattr(handoffs, "provider_status", broken)
    out = scan_on(db, "deepseek", "require", monkeypatch)
    assert out["redirect"] is None and out["action"] == "ALLOW"


def test_handoff_roundtrip_is_single_use(db, memory_handoffs, monkeypatch):
    """Extension creates a link; the signed-in user redeems it once; the second time it is gone.
    Expected: prompt returned once, then 404"""
    monkeypatch.setattr(routes_redirect, "UNAPPROVED_AI_MODE", "offer")
    client = deps.require_extension(req(headers={"Authorization": db.credential()}))
    out = routes_redirect.create_handoff(schemas.HandoffCreateRequest(prompt="Ανάλυσε τα έξοδα Q3", provider_key="deepseek"), req(), client)
    assert out["url"].startswith("/app/#handoff=") and "Ανάλυσε" not in out["url"]
    token = out["url"].split("=", 1)[1]
    got = routes_redirect.redeem_handoff(schemas.HandoffRedeemRequest(token=token), req(cookie="good-session"))
    assert got["prompt"] == "Ανάλυσε τα έξοδα Q3" and got["provider_key"] == "deepseek" and got["provider_name"]
    expect_status(lambda: routes_redirect.redeem_handoff(schemas.HandoffRedeemRequest(token=token), req(cookie="good-session")), 404)
    assert [r[0] for r in memory_handoffs] == ["INSERT", "UPDATE", "SELECT"]
    assert all("Ανάλυσε" not in json.dumps(r[1], ensure_ascii=False) for r in memory_handoffs)   # prompt never in the DB


def test_handoff_expires(db, memory_handoffs, monkeypatch):
    token = handoffs.create("x", "deepseek", "Finance", 11)
    expire_state()
    assert handoffs.redeem(token, 1) is None


def test_handoff_store_is_bounded(db, memory_handoffs, monkeypatch):
    state.use(state.MemoryStore(max_items=5))
    for i in range(12):
        handoffs.create(f"p{i}", "deepseek", "Finance", 11)
    assert state.get_store().count(handoffs.HANDOFF_NS) == 5


def test_handoff_needs_identities(db):
    expect_status(lambda: deps.require_extension(req(cookie="good-session")), 401)   # create: extension only
    expect_status(lambda: deps.require_user(req()), 401)                             # redeem: signed-in user
    expect_status(lambda: deps.require_user(req(cookie="good-session", origin="https://evil.example")), 403)


def test_handoff_disabled_when_mode_off(db, memory_handoffs, monkeypatch):
    monkeypatch.setattr(routes_redirect, "UNAPPROVED_AI_MODE", "off")
    client = deps.require_extension(req(headers={"Authorization": db.credential()}))
    expect_status(lambda: routes_redirect.create_handoff(
        schemas.HandoffCreateRequest(prompt="x", provider_key="deepseek"), req(), client), 409)


def test_malformed_tokens_are_rejected():
    def check(token):
        with pytest.raises(pydantic.ValidationError):
            schemas.HandoffRedeemRequest(token=token)
    each(["short", "../../etc/passwd" + "a" * 20, "a" * 65, "abc def" + "x" * 20], check)


def test_provider_status_takes_the_most_restrictive_domain(monkeypatch):
    class Conn:
        def __enter__(self): return self
        def __exit__(self, *a): return False

        def execute(self, sql, params=()):
            rows = [{"provider_key": "perplexity", "status": "APPROVED"}, {"provider_key": "perplexity", "status": "UNAPPROVED"},
                    {"provider_key": "chatgpt", "status": "REVIEW"}]
            return type("R", (), {"fetchall": staticmethod(lambda: rows)})()
    monkeypatch.setattr(handoffs, "get_connection", lambda: Conn())
    handoffs.invalidate_status_cache()
    assert handoffs.provider_status("perplexity") == "UNAPPROVED" and handoffs.provider_status("chatgpt") == "REVIEW"
    handoffs.invalidate_status_cache()


def test_mode_setting_is_validated(monkeypatch):
    import importlib
    monkeypatch.setenv("UNAPPROVED_AI_MODE", "nonsense")
    assert importlib.reload(settings).UNAPPROVED_AI_MODE == "offer"
    monkeypatch.delenv("UNAPPROVED_AI_MODE")
    importlib.reload(settings)


def test_one_policy_matrix_for_every_screen():
    """The User Dashboard, the Admin Console and the extension read the same DLP matrix.
    Expected: identical rows with readable type labels"""
    from api import routes_admin, routes_scan, routes_shadow
    from dlp.policy import POLICY_TABLE
    rows = routes_scan.user_policy()["rows"]
    assert rows == routes_admin.admin_policy()["rows"]
    assert rows == routes_shadow.shadow_policy(client=None)["rows"]
    assert [r["category"] for r in rows] == [r["category"] for r in POLICY_TABLE]
    assert all(len(r["type_labels"]) == len(r["types"]) for r in rows)


# ------------------------------------------------------------------ Safe Redirect: attached files
def scan_file_on(db, provider, mode, monkeypatch, data=b"Agenda: sprint review on Tuesday", handoff=False):
    import base64
    monkeypatch.setattr(routes_shadow, "UNAPPROVED_AI_MODE", mode)
    client = deps.require_extension(req(headers={"Authorization": db.credential()}))
    body = schemas.ShadowFileScanRequest(content_base64=base64.b64encode(data).decode(), filename="notes.txt",
                                         provider_key=provider, handoff=handoff)
    return routes_shadow.shadow_scan_file(body, req(), client)


def test_file_on_unapproved_service_offers_redirect(db, unapproved, monkeypatch):
    """Attaching a file on an UNAPPROVED service gets the same redirect offer as a prompt.
    Expected: redirect offered; offer mode keeps the content decision"""
    out = scan_file_on(db, "deepseek", "offer", monkeypatch)
    assert out["redirect"] == {"provider_status": "UNAPPROVED", "mode": "offer"} and out["action"] == "ALLOW"
    assert scan_file_on(db, "chatgpt", "offer", monkeypatch)["redirect"] is None


def test_file_on_unapproved_service_blocked_in_require_mode(db, unapproved, monkeypatch):
    out = scan_file_on(db, "deepseek", "require", monkeypatch)
    assert out["action"] == "BLOCK" and out["upload_original"] is False and out["redirect"]["mode"] == "require"


def test_file_handoff_moves_the_text_not_the_file(db, unapproved, memory_handoffs, monkeypatch):
    """With handoff=true the extracted text is kept for a one-time link; nothing is attached here,
    and neither the text nor the file name reaches the database.
    Expected: BLOCK here, a /app/#handoff= link, the text redeemed once in the Secure AI Chat"""
    out = scan_file_on(db, "deepseek", "offer", monkeypatch, handoff=True)
    assert out["action"] == "BLOCK" and out["forward_allowed"] is False and out["upload_original"] is False
    assert out["handoff_url"].startswith("/app/#handoff=")
    token = out["handoff_url"].split("=", 1)[1]
    got = routes_redirect.redeem_handoff(schemas.HandoffRedeemRequest(token=token), req(cookie="good-session"))
    assert got["prompt"] == "Agenda: sprint review on Tuesday" and got["provider_key"] == "deepseek"
    stored = json.dumps(memory_handoffs, ensure_ascii=False)
    assert "Agenda" not in stored and "notes.txt" not in stored


def test_file_handoff_refused_when_not_offered_or_too_long(db, unapproved, memory_handoffs, monkeypatch):
    """No handoff for an approved service (409) or for a text longer than the chat box.
    Expected: 409; BLOCK without a link"""
    expect_status(lambda: scan_file_on(db, "chatgpt", "offer", monkeypatch, handoff=True), 409)
    out = scan_file_on(db, "deepseek", "offer", monkeypatch, data=b"word " * (schemas.HANDOFF_MAX_CHARS // 5 + 10),
                       handoff=True)
    assert out["action"] == "BLOCK" and out["handoff_url"] is None and memory_handoffs == []


def test_honeytoken_revoke_is_audited_and_unknown_is_404(db, monkeypatch):
    """Revoking a decoy: the admin who did it is in the security log; an unknown / already revoked
    one answers 404 and logs nothing.
    Expected: row returned + honeytoken_revoked event; 404 for the second call"""
    events = []
    monkeypatch.setattr(routes_honeytokens.security_log, "event", lambda name, **kw: events.append((name, kw)))
    rows = {7: {"id": 7, "token_type": "IBAN", "label": "Σύμβαση Beta", "active": False}}
    monkeypatch.setattr(honeytokens, "revoke", lambda token_id: rows.pop(token_id, None))
    out = routes_honeytokens.revoke_honeytoken(7, req(cookie="admin-session"))
    assert out["honeytoken"]["id"] == 7
    assert events == [("honeytoken_revoked", {"actor": "admin@corp.gr", "honeytoken": 7})]
    expect_status(lambda: routes_honeytokens.revoke_honeytoken(7, req(cookie="admin-session")), 404)
    expect_status(lambda: routes_honeytokens.revoke_honeytoken(7, req(cookie="admin-session", origin="https://evil.example")), 403)
    assert len(events) == 1
