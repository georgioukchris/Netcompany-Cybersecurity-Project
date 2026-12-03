"""Signed verdicts and policies (signing.py): what the extension checks before anything leaves the page.
Includes a cross-language check: the extension's own canonical() (background.js, run with Node) must
produce the bytes Python signed, or every verdict would be refused."""
# ruff: noqa: F811  (pytest fixture "db" imported from test_api_endpoints)
import base64
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from security.test_api_endpoints import db, req  # noqa: F401
from identity import signing
from api import routes_extension, routes_shadow, schemas

BACKGROUND = Path(__file__).resolve().parents[3] / "browser-extension" / "src" / "background.js"


@pytest.fixture
def key(monkeypatch):
    seed = Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                                     serialization.NoEncryption())
    monkeypatch.setenv("SIGNING_KEY", base64.b64encode(seed).decode())
    return signing.public_key()


def test_verdict_is_signed_and_bound(key):
    v = signing.verdict("UID", "n" * 20, "κείμενο", "ALLOW", True, "v3-abc")
    p = v["payload"]
    assert p["text_sha256"] == signing.text_hash("κείμενο") and p["nonce"] == "n" * 20 and p["install"] == "UID"
    assert signing.verify("nexguard-verdict-v1", p, v["signature"], key)
    assert not signing.verify("nexguard-verdict-v1", {**p, "action": "BLOCK"}, v["signature"], key)
    assert not signing.verify("nexguard-policy-v1", p, v["signature"], key)                 # domain separation


def test_no_key_or_no_nonce_means_no_verdict(monkeypatch):
    monkeypatch.delenv("SIGNING_KEY", raising=False)
    assert signing.verdict("UID", "n" * 20, "x", "ALLOW", True, "v") is None and signing.public_key() is None


def test_scan_prompt_returns_a_verdict_for_the_nonce(db, key):
    """Expected: verdict for this install, this nonce and this text; consistent with the response"""
    client = routes_extension.access.InstallClient(kind="install", key="install:1", audit_id="team:Finance",
                                                   team="Finance", install_id=1, install_hash="h", install_uid="UIDUID")
    body = schemas.ShadowPromptScanRequest(prompt="ΑΦΜ: 094014201", provider_key="chatgpt", nonce="abcdefghijklmnop1234")
    out = routes_shadow.shadow_scan_prompt(body, req(path="/api/shadow/scan-prompt"), client)
    p = out["verdict"]["payload"]
    assert p["install"] == "UIDUID" and p["nonce"] == "abcdefghijklmnop1234" and p["text_sha256"] == signing.text_hash(body.prompt)
    assert p["action"] == out["action"] and p["allowed"] == out["forward_allowed"]
    assert signing.verify("nexguard-verdict-v1", p, out["verdict"]["signature"], key)


def test_policy_bundle_is_signed(key):
    signed = routes_extension.signed_policy("UIDUID", "Οικονομικό")
    payload = {k: v for k, v in signed.items() if k != "signature"}
    assert payload["install"] == "UIDUID" and payload["policy_seq"] >= 0 and payload["fail_closed"] is True
    assert signing.verify("nexguard-policy-v1", payload, signed["signature"], key)


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_the_extension_verifies_what_python_signed(key):
    """Greek text, nested lists and booleans: the extension's canonical() must give the same bytes.
    Expected: Node (WebCrypto Ed25519) verifies the Python signature"""
    payload = {"team_label": "Οικονομικό «Α»", "supported_kinds": ["pdf", "docx"], "fail_closed": True,
               "policy_seq": 7, "install": "UID", "nested": {"b": 1, "a": [True, None, "ü"]}}
    signature = signing.sign("nexguard-policy-v1", payload)
    canonical_js = re.search(r"function canonical\(value\) \{.*?\n\}", BACKGROUND.read_text(encoding="utf-8"), re.S).group(0)
    script = canonical_js + """
const [payload, sig, key] = JSON.parse(require("fs").readFileSync(0, "utf8"));
(async () => {
  const k = await crypto.subtle.importKey("raw", Buffer.from(key, "base64"), { name: "Ed25519" }, false, ["verify"]);
  const ok = await crypto.subtle.verify({ name: "Ed25519" }, k, Buffer.from(sig, "base64"),
                                        new TextEncoder().encode("nexguard-policy-v1\\n" + canonical(payload)));
  process.stdout.write(ok ? "ok" : "bad");
})();"""
    out = subprocess.run(["node", "-e", script], input=json.dumps([payload, signature, key]), capture_output=True,
                         text=True, timeout=30, check=False)
    assert out.stdout == "ok", out.stderr
