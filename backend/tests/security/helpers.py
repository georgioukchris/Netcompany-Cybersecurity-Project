"""Synthetic test data only (test card numbers, checksum-valid but fictitious identifiers)."""
from dlp.policy import evaluate_policy
from dlp.scanner import scan_prompt

CARD = "4111111111111111"                 # Visa test PAN
CARD2 = "5555555555554444"                # Mastercard test PAN
AFM = "094014201"                         # checksum-valid, fictitious
IBAN = "GR1601101250000000012300695"      # standard example IBAN
OPENAI = "sk-proj-abcdefghijklmnop1234567890"
GEMINI_AQ = "AQ.Ab0SYNTHETICxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"


def action(text):
    r = scan_prompt(text)
    return evaluate_policy(r["findings"])["action"]


def types_of(text):
    return {f["type"] for f in scan_prompt(text)["findings"]}


def hidden_values_leak(text, values):
    """True if any of `values` would still be visible after redaction."""
    redacted = scan_prompt(text)["redacted_prompt"]
    return any(v in redacted for v in values)


def schema_sql() -> str:
    """The whole schema: every migration in order (database/migrations)."""
    from pathlib import Path
    folder = Path(__file__).resolve().parents[3] / "database" / "migrations"
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(folder.glob("[0-9][0-9][0-9][0-9]_*.sql")))


def expire_state() -> None:
    """Let every entry of the (memory) state store expire now."""
    from core import state
    store = state.get_store()
    for space in store._kv.values():
        for key, (_, value) in list(space.items()):
            space[key] = (0.0, value)


def each(cases, check, label=None) -> None:
    """Table-driven test: run `check` on every case and report ALL failing cases at once (one test, not one
    test per row). A tuple case is unpacked into check's arguments."""
    failed = []
    for case in cases:
        try:
            check(*case) if isinstance(case, tuple) else check(case)
        except AssertionError as exc:
            name = label(case) if label else (case.get("desc") if isinstance(case, dict) and "desc" in case else repr(case)[:120])
            failed.append(f"{name}: {exc}".strip())
    assert not failed, f"{len(failed)} of {len(cases)} cases failed:\n" + "\n".join(failed)
