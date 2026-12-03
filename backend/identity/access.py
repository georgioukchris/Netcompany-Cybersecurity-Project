"""Who is calling a scan endpoint, decided in one place (framework-independent, unit-tested).

Accepted identities
  * a signed-in user (session cookie)            -> "user:<email>"
  * an enrolled browser-extension install         -> "install:<uid>"   (team bound server-side)
There is no shared static token any more, and the caller can never choose its own identity.
"""
from __future__ import annotations

from dataclasses import dataclass
from collections.abc import Callable

from identity import credentials as cred


@dataclass(frozen=True)
class Client:
    kind: str                 # "user" | "install"
    key: str                  # rate-limit key
    audit_id: str             # stored in incidents.user_id
    team: str | None = None
    install_id: int | None = None
    install_hash: str | None = None
    rotate: bool = False
    email: str | None = None


@dataclass(frozen=True)
class InstallClient(Client):
    """An enrolled browser-extension install: its install fields are always set."""
    team: str = ""
    install_id: int = 0
    install_hash: str = ""
    install_uid: str = ""


class AccessDenied(Exception):
    def __init__(self, status: int, detail: str, reason: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.reason = reason


def client_from_session(user: dict | None) -> Client | None:
    if not user:
        return None
    return Client(kind="user", key=f"user:{user['id']}", audit_id=str(user["email"])[:100], email=user["email"])


def client_from_credential(authorization: str | None,
                           lookup: Callable[[str], dict | None],
                           on_reuse: Callable[[dict], None]) -> InstallClient:
    parsed = cred.parse_credential(authorization)
    if parsed is None:
        raise AccessDenied(401, "Απαιτούνται έγκυρα credentials του extension (enrolment).", "malformed")
    row = lookup(parsed.uid)
    try:
        state = cred.check_install(row, parsed.secret)
    except cred.CredentialError as exc:
        if exc.code == "reused" and row is not None:
            on_reuse(row)          # a rotated-away secret came back: assume theft, revoke the install
        messages = {
            "invalid": "Μη έγκυρα credentials του extension.",
            "revoked": "Τα credentials αυτού του extension έχουν ανακληθεί. Ζήτησε νέο enrolment code.",
            "expired": "Τα credentials του extension έληξαν. Ζήτησε νέο enrolment code.",
            "reused": "Εντοπίστηκε επαναχρησιμοποίηση παλιού credential: το extension ανακλήθηκε για ασφάλεια.",
        }
        raise AccessDenied(401, messages[exc.code], exc.code) from exc
    if row is None:                       # check_install already refuses this; keeps the type exact
        raise AccessDenied(401, "Μη έγκυρα credentials του extension.", "invalid")
    return InstallClient(kind="install", key=f"install:{row['id']}", audit_id=f"team:{row['team_label']}",
                  team=row["team_label"], install_id=row["id"], install_hash=row["secret_hash"],
                  install_uid=row.get("install_uid") or "", rotate=(state == "rotate"))


def resolve_scan_client(session_user: dict | None, authorization: str | None,
                        lookup: Callable[[str], dict | None], on_reuse: Callable[[dict], None],
                        allow_session: bool = True, allow_install: bool = True) -> Client:
    """Session first (dashboard / Secure Chat), then the extension credential. No identity -> 401."""
    if allow_session:
        client = client_from_session(session_user)
        if client:
            return client
    if allow_install and authorization:
        return client_from_credential(authorization, lookup, on_reuse)
    raise AccessDenied(401, "Απαιτείται σύνδεση ή εγγεγραμμένο extension.", "missing")
