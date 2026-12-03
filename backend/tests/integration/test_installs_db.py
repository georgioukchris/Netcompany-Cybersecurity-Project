"""Browser-extension installs against a real PostgreSQL, through the HTTP API: enrolment code ->
credential, policy, rotation, reuse detection, admin revocation, and what the console may see."""
import pytest

pytest.importorskip("psycopg")
from identity import installs

pytestmark = pytest.mark.usefixtures("real_database")

SECRET_FIELDS = {"secret_hash", "previous_secret_hash"}


def bearer(credential):
    return {"authorization": f"Bearer {credential}"}


def enroll(api, admin, team="Finance"):
    code = admin.post("/api/admin/installs/enroll-code", json={"team_label": team}).json()["code"]
    r = api.post("/api/extension/enroll", json={"code": code, "extension_version": "2.7.0"})
    assert r.status_code == 200, r.text
    return code, r.json()


def test_enrolment_code_is_single_use(api):
    """Expected: the code gives one credential for the team; a second use is refused (400)"""
    admin = api.admin()
    code, enrolled = enroll(api, admin)
    assert enrolled["team_label"] == "Finance" and enrolled["credential"].startswith("ngx1.")
    assert SECRET_FIELDS.isdisjoint(enrolled)
    again = api.post("/api/extension/enroll", json={"code": code, "extension_version": "2.7.0"})
    assert again.status_code == 400


def test_credential_rotation_and_reuse_detection(api, real_database):
    """Rotation gives a new secret; the old one is still accepted for the short in-flight window
    (credentials.ROTATION_GRACE_SECONDS), after it presenting the old one is treated as theft and
    revokes the install.
    Expected: new works; old works inside the window; after it old -> 401, install revoked, new -> 401"""
    _, enrolled = enroll(api, api.admin())
    old = enrolled["credential"]
    assert api.get("/api/extension/policy", headers=bearer(old)).json()["team_label"] == "Finance"
    new = api.post("/api/extension/rotate", headers=bearer(old)).json()["credential"]
    assert new != old and api.get("/api/extension/policy", headers=bearer(new)).status_code == 200
    assert api.get("/api/extension/policy", headers=bearer(old)).status_code == 200            # in flight
    with real_database.get_connection() as conn:
        conn.execute("UPDATE extension_installs SET rotated_at = NOW() - INTERVAL '10 minutes' WHERE install_uid = %s",
                     (enrolled["install_uid"],))
    assert api.get("/api/extension/policy", headers=bearer(old)).status_code == 401
    row = installs.get_install_by_uid(enrolled["install_uid"])
    assert row["revoked_at"] is not None and row["revoked_reason"] == "credential reuse detected"
    assert api.get("/api/extension/policy", headers=bearer(new)).status_code == 401


def test_admin_revocation_and_the_console_view(api):
    """Expected: the console lists the install without secret hashes; after revocation the credential
    is refused, the revoke is idempotent and both actions are in the security audit"""
    admin = api.admin()
    _, enrolled = enroll(api, admin, team="HR")
    listed = {i["install_uid"]: i for i in admin.get("/api/admin/installs").json()["installs"]}
    view = listed[enrolled["install_uid"]]
    assert view["team_label"] == "HR" and SECRET_FIELDS.isdisjoint(view)
    r = admin.post(f"/api/admin/installs/{view['id']}/revoke", json={"reason": "laptop lost"})
    assert r.status_code == 200 and SECRET_FIELDS.isdisjoint(r.json())
    assert api.get("/api/extension/policy", headers=bearer(enrolled["credential"])).status_code == 401
    first = installs.get_install(view["id"])["revoked_at"]
    admin.post(f"/api/admin/installs/{view['id']}/revoke", json={"reason": "again"})
    assert installs.get_install(view["id"])["revoked_at"] == first                      # kept, not moved
    assert installs.get_install(view["id"])["revoked_reason"] == "laptop lost"
    actions = {e["action"] for e in admin.get("/api/admin/security-audit").json()["events"]
               if e["target"] in (enrolled["install_uid"], "HR")}
    assert {"ENROLL_CODE_CREATED", "INSTALL_ENROLLED", "INSTALL_REVOKED"} <= actions
    assert admin.post("/api/admin/installs/999999999/revoke", json={"reason": "none"}).status_code == 404


def test_heartbeat_records_version_and_state(real_database):
    """Expected: touch_install stores the guard state / version; a revoked install cannot rotate"""
    code, _ = installs.create_enrollment_code("IT", "admin@example.com")
    install, _ = installs.enroll(code, "2.6.0")
    installs.touch_install(install["id"], guard_state="on", version="2.7.0")
    row = installs.get_install_by_uid(install["install_uid"])
    assert row["guard_state"] == "on" and row["extension_version"] == "2.7.0"
    installs.revoke(install["id"], "test")
    assert installs.rotate(install["id"], row["secret_hash"]) is None
