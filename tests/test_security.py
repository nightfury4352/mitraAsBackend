import hashlib
import hmac
import json

from conftest import ADMIN_PASSWORD, signed


def test_admin_requires_login(client):
    r = client.get("/admin/settings/whatsapp", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/admin/login"


def test_setup_requires_code_and_strong_password(client, app):
    r = client.post("/admin/setup", data={"setup_code": "WRONG", "username": "admin",
                                          "password": ADMIN_PASSWORD, "confirm": ADMIN_PASSWORD})
    assert "setup code is not correct" in r.text
    r = client.post("/admin/setup", data={"setup_code": app.state.setup_code, "username": "admin",
                                          "password": "weak", "confirm": "weak"})
    assert "Password needs" in r.text
    r = client.post("/admin/setup", data={"setup_code": app.state.setup_code, "username": "admin",
                                          "password": ADMIN_PASSWORD, "confirm": ADMIN_PASSWORD}, follow_redirects=False)
    assert r.status_code == 303
    assert app.state.setup_code is None and not app.state.setup_code_file.exists()
    # setup cannot be repeated
    r = client.get("/admin/setup", follow_redirects=False)
    assert r.headers["location"] == "/admin/login"


def test_login_lockout(client, admin):
    client.cookies.clear()
    for _ in range(5):
        r = client.post("/admin/login", data={"username": "admin", "password": "nope"})
        assert "Wrong user name or password" in r.text
    r = client.post("/admin/login", data={"username": "admin", "password": ADMIN_PASSWORD})
    assert "locked" in r.text


def test_csrf_enforced(client, admin):
    r = client.post("/admin/settings/general", data={"general.org_name": "Hacked"})
    assert r.status_code == 403
    r = client.post("/admin/settings/general", data={"general.org_name": "Mobily Infotech", "csrf_token": admin,
                                                     "general.default_country_code": "966"}, follow_redirects=False)
    assert r.status_code == 303


def test_secrets_never_rendered(client, admin, app):
    client.post("/admin/settings/whatsapp", data={"csrf_token": admin, "whatsapp.mode": "simulate",
                                                  "whatsapp.api_version": "v21.0",
                                                  "whatsapp.access_token": "EAAG-super-secret-token",
                                                  "whatsapp.invite_template": "x", "whatsapp.invite_template_lang": "en",
                                                  "whatsapp.max_media_mb": "10"})
    page = client.get("/admin/settings/whatsapp").text
    assert "EAAG-super-secret-token" not in page
    assert app.state.settings.get("whatsapp.access_token") == "EAAG-super-secret-token"
    raw = app.state.db.one("SELECT value FROM settings WHERE key='whatsapp.access_token'")["value"]
    assert "super-secret" not in raw  # encrypted at rest


def test_security_headers(client):
    r = client.get("/admin/login")
    assert r.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["cache-control"] == "no-store"


def test_api_requires_signature(client, api_key):
    assert client.get("/api/v1/candidates").status_code == 401
    raw, h = signed(api_key, "GET", "/api/v1/candidates", secret="wrong-secret")
    assert client.get("/api/v1/candidates", headers=h).status_code == 401
    raw, h = signed(api_key, "GET", "/api/v1/candidates")
    r = client.get("/api/v1/candidates", headers=h)
    assert r.status_code == 200 and r.json()["success"] is True


def test_api_rejects_replay_and_stale(client, api_key):
    raw, h = signed(api_key, "GET", "/api/v1/candidates", nonce="fixed-nonce-1234567890")
    assert client.get("/api/v1/candidates", headers=h).status_code == 200
    assert client.get("/api/v1/candidates", headers=h).status_code == 401  # replay
    raw, h = signed(api_key, "GET", "/api/v1/candidates", ts=1_600_000_000)
    assert client.get("/api/v1/candidates", headers=h).status_code == 401  # stale


def test_api_body_tamper_detected(client, api_key):
    body = {"externalRef": "CP-1", "phone": "+966500000001"}
    raw, h = signed(api_key, "POST", "/api/v1/candidates", body)
    tampered = json.dumps({"externalRef": "CP-1", "phone": "+966500000999"}).encode()
    assert client.post("/api/v1/candidates", content=tampered, headers=h).status_code == 401


def test_api_scope_and_revocation(client, app):
    key = app.state.api_auth.create_client("read only", ["candidates:read"], "", "test")
    raw, h = signed(key, "POST", "/api/v1/candidates", {"externalRef": "CP-1", "phone": "+966500000001"})
    assert client.post("/api/v1/candidates", content=raw, headers=h).status_code == 403
    app.state.db.execute("UPDATE api_clients SET is_active = 0 WHERE key_id = ?", (key[0],))
    raw, h = signed(key, "GET", "/api/v1/candidates")
    assert client.get("/api/v1/candidates", headers=h).status_code == 401


def test_api_ip_allowlist(client, app):
    key = app.state.api_auth.create_client("ip locked", ["candidates:read"], "10.1.2.3", "test")
    raw, h = signed(key, "GET", "/api/v1/candidates")
    assert client.get("/api/v1/candidates", headers=h).status_code == 403


def test_whatsapp_webhook_signature(client, app):
    app.state.settings.set("whatsapp.app_secret", "meta-app-secret", "test")
    body = b'{"entry":[]}'
    assert client.post("/webhooks/whatsapp", content=body, headers={"X-Hub-Signature-256": "sha256=bad"}).status_code == 401
    sig = "sha256=" + hmac.new(b"meta-app-secret", body, hashlib.sha256).hexdigest()
    assert client.post("/webhooks/whatsapp", content=body, headers={"X-Hub-Signature-256": sig}).status_code == 200


def test_whatsapp_verify_handshake(client, app):
    token = app.state.settings.get("whatsapp.verify_token")
    r = client.get("/webhooks/whatsapp", params={"hub.mode": "subscribe", "hub.verify_token": token, "hub.challenge": "12345"})
    assert r.status_code == 200 and r.text == "12345"
    r = client.get("/webhooks/whatsapp", params={"hub.mode": "subscribe", "hub.verify_token": "x", "hub.challenge": "1"})
    assert r.status_code == 403
