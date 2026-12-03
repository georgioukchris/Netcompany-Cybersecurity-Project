"""Catalogue of every security event (security_log.event): one line per event with its ECS mapping, so a
SIEM gets the same classification for every NexGuard event (event.category / event.type / event.outcome,
Elastic Common Schema) and a new event cannot appear without a definition (a test scans the code).

ECS: https://www.elastic.co/guide/en/ecs/current/ecs-allowed-values-event-category.html
"""
from __future__ import annotations

from typing import NamedTuple


class Event(NamedTuple):
    category: str       # ECS event.category
    type: str           # ECS event.type
    outcome: str        # ECS event.outcome: success | failure | unknown
    description: str


E = Event
EVENTS: dict[str, Event] = {
    # sign-in / accounts
    "investigation_context_viewed": E("iam", "info", "success",
                                      "Προβολή ιστορικού προσώπου υπό εξουσιοδοτημένη διερεύνηση (ν. 4624/2019)"),
    "login_ok": E("authentication", "start", "success", "Σύνδεση χρήστη"),
    "login_failed": E("authentication", "start", "failure", "Αποτυχημένη σύνδεση"),
    "login_throttled": E("authentication", "denied", "failure", "Σύνδεση μπλοκαρίστηκε (όριο προσπαθειών)"),
    "login_password_ok_mfa_pending": E("authentication", "info", "unknown", "Σωστός κωδικός, αναμονή MFA"),
    "login_mfa_ok": E("authentication", "start", "success", "Επιτυχές δεύτερο βήμα (MFA)"),
    "login_mfa_failed": E("authentication", "start", "failure", "Λάθος κωδικός MFA"),
    "mfa_enabled": E("iam", "change", "success", "Ενεργοποίηση MFA"),
    "mfa_disabled": E("iam", "change", "success", "Απενεργοποίηση MFA"),
    "mfa_reset": E("iam", "change", "success", "Επαναφορά MFA από διαχειριστή"),
    "mfa_secret_unreadable": E("iam", "error", "failure", "Μυστικό MFA που δεν αποκρυπτογραφείται"),
    "password_changed": E("iam", "change", "success", "Αλλαγή κωδικού"),
    "reset_requested": E("iam", "info", "success", "Αίτημα νέου κωδικού"),
    "reset_throttled": E("iam", "denied", "failure", "Αίτημα νέου κωδικού μπλοκαρίστηκε (όριο)"),
    "user_deleted": E("iam", "deletion", "success", "Διαγραφή χρήστη (GDPR)"),
    "user_data_exported": E("iam", "access", "success", "Εξαγωγή δεδομένων χρήστη (GDPR)"),
    # authorisation
    "access_denied": E("authentication", "denied", "failure", "Άρνηση πρόσβασης"),
    "admin_denied": E("iam", "denied", "failure", "Μη διαχειριστής σε σελίδα διαχείρισης"),
    "admin_token_used": E("authentication", "access", "success", "Χρήση ADMIN_API_TOKEN"),
    "admin_token_expired": E("authentication", "denied", "failure", "Ληγμένο ADMIN_API_TOKEN"),
    "admin_token_write_denied": E("authentication", "denied", "failure", "ADMIN_API_TOKEN σε εγγραφή"),
    "rate_limited": E("network", "denied", "failure", "Όριο ρυθμού αιτημάτων"),
    # compliance center
    "compliance_denied": E("iam", "denied", "failure", "Άρνηση ενέργειας στο Κέντρο Συμμόρφωσης (ρόλος)"),
    "compliance_report": E("iam", "access", "success", "Εξαγωγή αναφοράς συμμόρφωσης"),
    # extension installs
    "install_enrolled": E("configuration", "creation", "success", "Εγγραφή extension"),
    "enroll_failed": E("configuration", "creation", "failure", "Αποτυχημένη εγγραφή extension"),
    "install_rotated": E("configuration", "change", "success", "Ανανέωση credentials extension"),
    "install_revoked": E("configuration", "deletion", "success", "Ανάκληση extension"),
    # DLP decisions
    "scan": E("intrusion_detection", "info", "success", "Απόφαση DLP"),
    "file_blocked": E("file", "denied", "success", "Αρχείο μπλοκαρίστηκε (δεν ελέγχεται)"),
    "pseudonymization_failed": E("intrusion_detection", "error", "failure", "Αποτυχία ψευδωνυμοποίησης"),
    "honeytoken_hit": E("intrusion_detection", "indicator", "success", "Διαρροή προστατευμένου εγγράφου (honeytoken)"),
    "honeytoken_created": E("configuration", "creation", "success", "Νέο honeytoken"),
    "honeytoken_revoked": E("configuration", "deletion", "success", "Ανάκληση honeytoken"),
    "handoff_created": E("web", "creation", "success", "Safe Redirect: δημιουργία συνδέσμου"),
    "handoff_redeemed": E("web", "access", "success", "Safe Redirect: χρήση συνδέσμου"),
    "incidents_exported": E("database", "access", "success", "Εξαγωγή incidents (CSV)"),
    # policy
    "policy_canary": E("configuration", "change", "success", "Πολιτική σε canary"),
    "policy_activated": E("configuration", "change", "success", "Ενεργοποίηση πολιτικής"),
    "policy_rollback": E("configuration", "change", "success", "Επαναφορά πολιτικής"),
    # audit ledger / alerts
    "audit_checkpoint": E("configuration", "info", "success", "Σημείο ελέγχου audit ledger"),
    "audit_checkpoint_requested": E("configuration", "info", "success", "Χειροκίνητο σημείο ελέγχου"),
    "audit_ledger_broken": E("intrusion_detection", "indicator", "failure", "Το audit ledger έχει αλλοιωθεί"),
    "alert_test": E("configuration", "info", "success", "Δοκιμαστικό alert"),
    "alert_failed": E("process", "error", "failure", "Αποτυχία αποστολής alert"),
    "outbox_gave_up": E("process", "error", "failure", "Παράδοση εγκαταλείφθηκε μετά τις επαναλήψεις"),
}
del E

UNKNOWN = Event("process", "info", "unknown", "")


def ecs(name: str) -> dict:
    e = EVENTS.get(name, UNKNOWN)
    return {"event.action": name, "event.category": e.category, "event.type": e.type, "event.outcome": e.outcome,
            "event.module": "nexguard"}
