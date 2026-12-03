"""Scan + policy pipeline shared by every endpoint (NO SCAN - NO SEND)."""
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from fastapi import HTTPException

from observability import alerts
from dlp import honeytokens
from core import limits
from observability import metrics
from dlp import safe_rewrite
from observability import security_log
from api.schemas import SEVERITY_ORDER, TOKEN_TYPE_TO_FINDING, VaultMatch
from core.database import (
    confirm_warning_incident,
    save_incident,
)
from dlp import policy_versions
from dlp.policy import CATEGORY_LABELS, REDACT_RULES, evaluate_policy, rule_for
from dlp.scanner import ScanInputTooLarge, scan_prompt

logger = logging.getLogger("ai_shield")


def record_event(user_id, provider, action, risk, findings, content_type="text", install_id=None, decision=None,
                 policy_version=None):
    try:
        return save_incident(user_id=user_id, tool_name=provider, action=action, risk=risk, findings=findings,
                             content_type=content_type, install_id=install_id, decision=decision,
                             policy_version=policy_version)
    except Exception as exc:  # fail closed: 503, the request is not forwarded
        logger.exception("Could not save incident")
        raise HTTPException(status_code=503,
                            detail="Database unavailable - security event could not be logged") from exc


def merge_vault_findings(findings: list[dict], vault_matches: list["VaultMatch"]) -> list[dict]:
    """Add values the extension will hide because they are already in its vault
    (e.g. an ΑΦΜ sent earlier, now mentioned without a label), so the audit records
    the DLP action for that data instead of ALLOW."""
    merged = {f["type"]: dict(f) for f in findings}
    for match in vault_matches:
        ftype = TOKEN_TYPE_TO_FINDING.get(match.token_type)
        if not ftype:
            continue
        current = merged.get(ftype)
        if current is None:
            merged[ftype] = {"type": ftype, "severity": "medium", "count": match.count, "source": "vault"}
        else:
            current["count"] = max(current["count"], match.count)
    return sorted(merged.values(), key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0), f["type"]))


def redact_entities(entities: list[dict], rules: dict[str, str] | None = None) -> list[dict]:
    """Only values whose DLP rule is REDACT or WARN_REDACT are hidden; ALLOW/WARN-only data
    (names, addresses, health text, contracts) is sent as it is. rules: the policy version in force."""
    return [e for e in entities if rule_for(e["type"], rules) in REDACT_RULES]


def mask_text(text: str, entities: list[dict]) -> str:
    """Irreversible fallback masking for stateless API clients and AI responses."""
    for e in sorted(entities, key=lambda e: -e["start"]):
        text = text[:e["start"]] + f"[REDACTED:{e['type']}]" + text[e["end"]:]
    return text


def guarded_scan(text: str, max_chars: int = limits.MAX_SCAN_REQUEST_CHARS) -> dict:
    """Every scan goes through here: size cap (413), bounded concurrency (503), linear-time scanner."""
    if len(text) > max_chars:
        raise HTTPException(status_code=413, detail=f"Το κείμενο ξεπερνά το όριο των {max_chars} χαρακτήρων.")
    try:
        with limits.text_gate.slot():
            return scan_prompt(text)
    except limits.Busy as exc:
        raise HTTPException(status_code=503, detail="Ο scanner είναι απασχολημένος. Δοκίμασε ξανά σε λίγο.") from exc
    except ScanInputTooLarge as exc:
        raise HTTPException(status_code=413, detail="Το κείμενο είναι υπερβολικά μεγάλο για έλεγχο.") from exc


def honeytoken_findings(text: str, entities: list[dict]) -> tuple[list[dict], list[int]]:
    """PROTECTED_DOCUMENT finding + honeytoken ids when the text carries a decoy value.
    A lookup failure never lets text through unchecked: it is logged and the scan goes on
    with every other rule (the value is still caught by its own type, e.g. AFM -> REDACT)."""
    try:
        ids = honeytokens.find(text, entities)
    except Exception:  # the value is still caught by its own type rule (docstring)
        logger.exception("Honeytoken lookup failed")
        return [], []
    if not ids:
        return [], []
    return [{"type": honeytokens.FINDING_TYPE, "severity": "critical", "count": len(ids)}], ids


# ============================================================== decision pipeline
# A decision runs through three groups of stages (NO SCAN - NO SEND throughout):
#   SIGNALS  find things in the request    (scanner, extension vault, honeytokens, unapproved AI tool)
#   DECIDE   apply the DLP policy           (rules; a picture that would need pseudonyms is blocked)
#   EFFECTS  act on the decision            (safe rewrite, redaction, incident, honeytoken hits, alerts, log)
# A new capability is one stage function added to its list; nothing else changes. Every stage that
# changes the outcome writes a line to the decision receipt (types and rule names only, never values),
# so an analyst can see WHY a request was decided the way it was.

@dataclass
class Decision:
    """Everything one request carries through the pipeline."""
    text: str
    user_id: str
    provider: str
    confirm_warning: bool = False
    vault_matches: list | None = None
    warn_incident_id: int | None = None
    content_type: str = "text"
    max_chars: int = limits.MAX_SCAN_REQUEST_CHARS
    image: bool = False
    offer_rewrite: bool = False
    unapproved_tool: bool = False
    install_id: int | None = None
    team: str | None = None                          # selects the policy (canary / team overrides)
    # filled by the stages
    scan: dict = field(default_factory=dict)
    all_entities: list = field(default_factory=list)
    honeytoken_ids: list = field(default_factory=list)
    policy: dict = field(default_factory=dict)
    rules: dict | None = None                        # the DLP rules of the policy version in force
    policy_version: str = ""
    allowed: bool = False
    safe_text: str = ""
    incident: dict = field(default_factory=dict)      # set by stage_incident (always)
    receipt: list = field(default_factory=list)

    def note(self, stage: str, **facts) -> None:
        """One receipt line: which stage did what (finding types, counts, rule names; no values)."""
        self.receipt.append({"stage": stage, **facts})

    def add_finding(self, stage: str, finding: dict) -> None:
        self.scan["findings"] = [finding, *self.scan["findings"]]
        self.note(stage, added=finding["type"], count=finding.get("count", 1))


Stage = Callable[[Decision], None]


# ---------------------------------------------------------------- signals
def stage_scan(d: Decision) -> None:
    started = time.perf_counter()
    d.scan = guarded_scan(d.text, d.max_chars)
    metrics.observe("nexguard_scan_seconds", "Time to scan one text", time.perf_counter() - started)
    d.all_entities = d.scan["entities"]
    d.note("scanner", types=sorted({f["type"] for f in d.scan["findings"]}))
    if d.scan.get("injection_signals"):
        d.note("injection", signals=d.scan["injection_signals"])


def stage_vault(d: Decision) -> None:
    if d.vault_matches:
        before = {f["type"] for f in d.scan["findings"]}
        d.scan["findings"] = merge_vault_findings(d.scan["findings"], d.vault_matches)
        if added := sorted({f["type"] for f in d.scan["findings"]} - before):
            d.note("vault", added=added)


def stage_honeytokens(d: Decision) -> None:
    extra, d.honeytoken_ids = honeytoken_findings(d.text, d.all_entities)
    for finding in extra:
        d.add_finding("honeytokens", finding)


def stage_unapproved_tool(d: Decision) -> None:
    if d.unapproved_tool:
        d.add_finding("shadow_ai", {"type": "UNAPPROVED_AI_TOOL", "severity": "high", "count": 1})


# ---------------------------------------------------------------- decide
def stage_policy(d: Decision) -> None:
    d.rules, d.policy_version = policy_versions.effective(d.team)
    d.policy = evaluate_policy(d.scan["findings"], d.rules)
    d.note("policy", action=d.policy["action"], policy_version=d.policy_version,
           rules=[f"{r['type']}={r['action']}" for r in d.policy["rules"]])


def stage_image(d: Decision) -> None:
    if d.image and d.policy["redact_types"] and d.policy["action"] != "BLOCK":
        # Values cannot be pseudonymized inside a picture: the image itself must not leave.
        d.policy = {**d.policy, "action": "BLOCK", "risk": "HIGH",
                    "reason": "Η εικόνα περιέχει " + ", ".join(str(CATEGORY_LABELS.get(t, t)) for t in d.policy["redact_types"])
                              + " που δεν μπορούν να αφαιρεθούν από την εικόνα. Δεν επισυνάπτεται."}
        d.note("image", action="BLOCK", because="values in a picture cannot be pseudonymised")
    # BLOCK is never forwarded; WARN only after the user confirmed.
    d.allowed = d.policy["action"] in {"ALLOW", "REDACT"} or (d.policy["action"] == "WARN" and d.confirm_warning)


# ---------------------------------------------------------------- effects
def stage_safe_rewrite(d: Decision) -> None:
    d.scan["safe_rewrite"] = None
    # No "safe version" when the whole text is the problem: a protected document stays protected
    # without its decoy value, and an unapproved service gets the Safe Redirect instead.
    useful = not (d.honeytoken_ids or d.unapproved_tool)
    if d.policy["action"] == "BLOCK" and d.offer_rewrite and useful:
        # Instead of a dead end: the same text without the forbidden values, re-scanned.
        d.scan["safe_rewrite"] = safe_rewrite.build_safe_rewrite(
            d.text, d.all_entities, lambda t: guarded_scan(t, d.max_chars))
        d.note("safe_rewrite", offered=bool(d.scan["safe_rewrite"]))


def stage_redact(d: Decision) -> None:
    d.scan["all_entities"] = d.all_entities
    d.scan["entities"] = redact_entities(d.scan["entities"], d.rules)
    d.safe_text = mask_text(d.text, d.scan["entities"])


def stage_incident(d: Decision) -> None:
    action = d.policy["action"]
    if action == "WARN" and d.confirm_warning and d.warn_incident_id:
        try:
            d.incident = confirm_warning_incident(d.warn_incident_id, d.user_id, d.provider) or {}
        except Exception:  # the decision stands; the confirmation is recorded below
            logger.exception("Could not record WARN confirmation")
    if not d.incident:
        d.incident = record_event(d.user_id, d.provider, action, d.policy["risk"], d.scan["findings"],
                                  d.content_type, d.install_id, decision=d.receipt, policy_version=d.policy_version)
        if action == "WARN" and d.confirm_warning:
            try:
                d.incident = confirm_warning_incident(d.incident["id"], d.user_id, d.provider) or d.incident
            except Exception:  # the incident exists; only its confirmation mark is missing
                logger.exception("Could not record WARN confirmation")


def stage_honeytoken_hits(d: Decision) -> None:
    if not d.honeytoken_ids:
        return
    try:
        honeytokens.record_hits(d.honeytoken_ids, d.incident["id"], d.provider, d.user_id)
    except Exception:  # the hit is still in the security log below
        logger.exception("Could not record honeytoken hit")
    security_log.event("honeytoken_hit", client=d.user_id, provider=d.provider, incident=d.incident["id"],
                       honeytokens=d.honeytoken_ids)


def stage_alerts(d: Decision) -> None:
    if d.honeytoken_ids:
        alerts.notify("honeytoken_hit", key=",".join(map(str, sorted(d.honeytoken_ids))), incident_id=d.incident["id"],
                      provider=d.provider, source=d.user_id, risk=d.policy["risk"], action=d.policy["action"])
    elif d.policy["risk"] == "CRITICAL":
        alerts.notify("critical_incident", incident_id=d.incident["id"], provider=d.provider, source=d.user_id,
                      risk=d.policy["risk"], action=d.policy["action"], finding_types=[f["type"] for f in d.scan["findings"]])


def stage_log(d: Decision) -> None:
    metrics.inc("nexguard_decisions_total", "DLP decisions by action and content type", action=d.policy["action"],
                content_type=d.content_type)
    for f in d.scan["findings"]:
        metrics.inc("nexguard_findings_total", "Findings by data type", f.get("count", 1), type=f["type"])
    security_log.event("scan", client=d.user_id, provider=d.provider, action=d.policy["action"], risk=d.policy["risk"],
                       types=[f["type"] for f in d.scan["findings"]], chars=len(d.text), content_type=d.content_type,
                       incident=d.incident["id"], safe_rewrite=bool(d.scan["safe_rewrite"]))


SIGNALS: list[Stage] = [stage_scan, stage_vault, stage_honeytokens, stage_unapproved_tool]
DECIDE: list[Stage] = [stage_policy, stage_image]
EFFECTS: list[Stage] = [stage_safe_rewrite, stage_redact, stage_incident, stage_honeytoken_hits, stage_alerts, stage_log]


def decide(d: Decision) -> Decision:
    for stage in (*SIGNALS, *DECIDE, *EFFECTS):
        stage(d)
    d.scan["decision"] = d.receipt
    d.scan["policy_version"] = d.policy_version
    return d


def policy_check(text: str, user_id: str, provider: str, confirm_warning: bool,
                 vault_matches: list | None = None, warn_incident_id: int | None = None,
                 content_type: str = "text", max_chars: int = limits.MAX_SCAN_REQUEST_CHARS,
                 image: bool = False, offer_rewrite: bool = False, unapproved_tool: bool = False,
                 install_id: int | None = None, team: str | None = None):
    """Scan, apply the DLP policy and record the incident (the decision pipeline above).
    unapproved_tool: the AI service is UNAPPROVED and the policy requires blocking it (Safe Redirect)."""
    d = decide(Decision(text, user_id, provider, confirm_warning, vault_matches, warn_incident_id, content_type,
                        max_chars, image, offer_rewrite, unapproved_tool, install_id, team))
    return d.scan, d.policy, d.allowed, d.safe_text, d.incident
