"""Safe rewrite: instead of a dead-end BLOCK, offer a version of the prompt that still does
the job without the forbidden values.

How it works
  1. Every value whose policy rule is BLOCK (API keys, passwords, private keys, connection
     strings, card numbers / CVV / expiry) is replaced with a neutral, IRREVERSIBLE placeholder
     such as [REMOVED_API_SECRET]. These values are never stored or restored: the AI almost
     never needs the secret itself to help ("why does this request fail?").
  2. The rewritten text is scanned again with the same scanner and policy. It is offered only
     if it is no longer BLOCK. Otherwise there is no offer (NO SCAN - NO SEND).
     "The same policy" = the rules of the policy version in force for this request (`rules`),
     so the offer is exactly what a real send would accept; None = the catalogue defaults.
  3. Values with REDACT / WARN rules (ΑΦΜ, IBAN, names, health ...) are left as they are in the
     offer: when the user sends the safe version it goes through the normal guard again, which
     pseudonymizes them ([AFM_001]) or asks for confirmation.

The offer contains only the user's own text minus the blocked values, and goes back only to
the same user. It is never logged or stored.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable

from policy import CATEGORY_LABELS, evaluate_policy, rule_for

MAX_PASSES = 2


def placeholder(entity_type: str) -> str:
    return f"[REMOVED_{entity_type}]"


def _merge(entities: list[dict]) -> list[dict]:
    """Sort and merge overlapping spans (the first type wins), so replacement is well defined."""
    merged: list[dict] = []
    for e in sorted(entities, key=lambda x: (x["start"], -(x["end"] - x["start"]))):
        if merged and e["start"] < merged[-1]["end"]:
            merged[-1]["end"] = max(merged[-1]["end"], e["end"])
            continue
        merged.append(dict(e))
    return merged


def remove_blocked(text: str, entities: list[dict], rules: dict[str, str] | None = None) -> tuple[str, Counter]:
    blocked = _merge([e for e in entities if rule_for(e["type"], rules) == "BLOCK"])
    removed: Counter = Counter()
    for e in reversed(blocked):
        text = text[:e["start"]] + placeholder(e["type"]) + text[e["end"]:]
        removed[e["type"]] += 1
    return text, removed


def build_safe_rewrite(text: str, entities: list[dict], scan: Callable[[str], dict],
                       rules: dict[str, str] | None = None) -> dict | None:
    """Return {"text", "removed": [{"type", "label", "count"}], "action_after", "reason_after"}
    or None if no safe version exists. `scan` is the same scanner the API uses; `rules` the DLP
    rules of the policy version in force (None: catalogue defaults)."""
    current, total = text, Counter()
    for _ in range(MAX_PASSES):
        current, removed = remove_blocked(current, entities, rules)
        if not removed:
            return None                           # BLOCK came from something that is not a span
        total += removed
        result = scan(current)
        policy = evaluate_policy(result["findings"], rules)
        if policy["action"] != "BLOCK":
            return {
                "text": current,
                "removed": [{"type": t, "label": CATEGORY_LABELS.get(t, t), "count": n}
                            for t, n in sorted(total.items())],
                "action_after": policy["action"],
                "reason_after": policy["reason"],
            }
        entities = result["entities"]             # e.g. a value that was only recognised once its neighbour was removed
    return None
