"""Scan + policy pipeline shared by every endpoint (NO SCAN - NO SEND)."""
import logging

from fastapi import HTTPException

import alerts
import honeytokens
import limits
import safe_rewrite
import security_log
from api.schemas import SEVERITY_ORDER, TOKEN_TYPE_TO_FINDING, VaultMatch
from database import (
    confirm_warning_incident,
    save_incident,
)
from policy import CATEGORY_LABELS, REDACT_RULES, evaluate_policy, rule_for
from scanner import ScanInputTooLarge, scan_prompt

logger = logging.getLogger("ai_shield")


def record_event(user_id, provider, action, risk, findings, content_type="text", install_id=None):
    try:
        return save_incident(user_id=user_id, tool_name=provider, action=action,
                             risk=risk, findings=findings, content_type=content_type, install_id=install_id)
    except Exception as exc:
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


def redact_entities(entities: list[dict]) -> list[dict]:
    """Only values whose DLP rule is REDACT or WARN_REDACT are hidden; ALLOW/WARN-only data
    (names, addresses, health text, contracts) is sent as it is."""
    return [e for e in entities if rule_for(e["type"]) in REDACT_RULES]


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
    except Exception:
        logger.exception("Honeytoken lookup failed")
        return [], []
    if not ids:
        return [], []
    return [{"type": honeytokens.FINDING_TYPE, "severity": "critical", "count": len(ids)}], ids


def policy_check(text: str, user_id: str, provider: str, confirm_warning: bool,
                 vault_matches: list | None = None, warn_incident_id: int | None = None,
                 content_type: str = "text", max_chars: int = limits.MAX_SCAN_REQUEST_CHARS,
                 image: bool = False, offer_rewrite: bool = False, unapproved_tool: bool = False,
                 install_id: int | None = None):
    """Scan, apply the DLP policy and record the incident.
    unapproved_tool: the AI service is UNAPPROVED and the policy requires blocking it (Safe Redirect)."""
    scan = guarded_scan(text, max_chars)
    all_entities = scan["entities"]
    if vault_matches:
        scan["findings"] = merge_vault_findings(scan["findings"], vault_matches)
    extra, honeytoken_ids = honeytoken_findings(text, all_entities)
    if unapproved_tool:
        extra.append({"type": "UNAPPROVED_AI_TOOL", "severity": "high", "count": 1})
    if extra:
        scan["findings"] = extra + scan["findings"]
    policy = evaluate_policy(scan["findings"])
    if image and policy["redact_types"] and policy["action"] != "BLOCK":
        # Values cannot be pseudonymized inside a picture: the image itself must not leave.
        policy = {**policy, "action": "BLOCK", "risk": "HIGH",
                  "reason": "Η εικόνα περιέχει " + ", ".join(str(CATEGORY_LABELS.get(t, t)) for t in policy["redact_types"])
                            + " που δεν μπορούν να αφαιρεθούν από την εικόνα. Δεν επισυνάπτεται."}
    action = policy["action"]
    # BLOCK is never forwarded; WARN only after the user confirmed.
    allowed = action in {"ALLOW", "REDACT"} or (action == "WARN" and confirm_warning)
    scan["safe_rewrite"] = None
    # No "safe version" when the whole text is the problem: a protected document stays protected
    # without its decoy value, and an unapproved service gets the Safe Redirect instead.
    rewrite_useful = not (honeytoken_ids or unapproved_tool)
    if action == "BLOCK" and offer_rewrite and rewrite_useful:
        # Instead of a dead end: the same text without the forbidden values, re-scanned.
        scan["safe_rewrite"] = safe_rewrite.build_safe_rewrite(text, all_entities, lambda t: guarded_scan(t, max_chars))
    scan["all_entities"] = all_entities
    scan["entities"] = redact_entities(scan["entities"])
    safe_text = mask_text(text, scan["entities"])
    incident = None
    if action == "WARN" and confirm_warning and warn_incident_id:
        try:
            incident = confirm_warning_incident(warn_incident_id, user_id, provider)
        except Exception:
            logger.exception("Could not record WARN confirmation")
    if incident is None:
        incident = record_event(user_id, provider, action, policy["risk"], scan["findings"], content_type, install_id)
        if action == "WARN" and confirm_warning:
            try:
                incident = confirm_warning_incident(incident["id"], user_id, provider) or incident
            except Exception:
                logger.exception("Could not record WARN confirmation")
    if honeytoken_ids:
        try:
            honeytokens.record_hits(honeytoken_ids, incident["id"], provider, user_id)
        except Exception:
            logger.exception("Could not record honeytoken hit")
        security_log.event("honeytoken_hit", client=user_id, provider=provider, incident=incident["id"],
                           honeytokens=honeytoken_ids)
        alerts.notify("honeytoken_hit", key=",".join(map(str, sorted(honeytoken_ids))), incident_id=incident["id"],
                      provider=provider, source=user_id, risk=policy["risk"], action=action)
    elif policy["risk"] == "CRITICAL":
        alerts.notify("critical_incident", incident_id=incident["id"], provider=provider, source=user_id,
                      risk=policy["risk"], action=action, finding_types=[f["type"] for f in scan["findings"]])
    security_log.event("scan", client=user_id, provider=provider, action=action, risk=policy["risk"],
                       types=[f["type"] for f in scan["findings"]], chars=len(text), content_type=content_type,
                       incident=incident["id"], safe_rewrite=bool(scan["safe_rewrite"]))
    return scan, policy, allowed, safe_text, incident
