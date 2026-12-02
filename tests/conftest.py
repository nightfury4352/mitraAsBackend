import base64
import hashlib
import hmac
import json
import re
import secrets
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import Config  # noqa: E402
from app.main import create_app  # noqa: E402

ADMIN_PASSWORD = "Str0ng!Passw0rd"


@pytest.fixture()
def app(tmp_path):
    cfg = Config(data_dir=tmp_path, host="127.0.0.1", port=0,
                 master_key=base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
                 cookie_secure=False, trust_proxy=False, max_body_bytes=5 * 1024 * 1024, env="test")
    return create_app(cfg, start_worker=False)


@pytest.fixture()
def client(app):
    with TestClient(app, base_url="http://testserver") as c:
        yield c


def csrf(html: str) -> str:
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


@pytest.fixture()
def admin(client, app):
    """Logged-in admin client; returns the CSRF token."""
    client.post("/admin/setup", data={"setup_code": app.state.setup_code, "username": "admin",
                                      "password": ADMIN_PASSWORD, "confirm": ADMIN_PASSWORD})
    r = client.post("/admin/login", data={"username": "admin", "password": ADMIN_PASSWORD})
    assert r.status_code == 200, r.text
    return csrf(client.get("/admin").text)


@pytest.fixture()
def api_key(app):
    return app.state.api_auth.create_client("TA Portal test", ["candidates:read", "candidates:write"], "", "test")


def signed(key, method: str, path: str, body: dict | None = None, nonce: str | None = None, ts: int | None = None,
           secret: str | None = None):
    key_id, key_secret = key
    raw = json.dumps(body).encode() if body is not None else b""
    ts = str(ts or int(time.time()))
    nonce = nonce or secrets.token_urlsafe(18)
    msg = "\n".join([ts, nonce, method, path, hashlib.sha256(raw).hexdigest()])
    sig = hmac.new((secret or key_secret).encode(), msg.encode(), hashlib.sha256).hexdigest()
    headers = {"X-Mitra-Key-Id": key_id, "X-Mitra-Timestamp": ts, "X-Mitra-Nonce": nonce,
               "X-Mitra-Signature": sig, "Content-Type": "application/json"}
    return raw, headers
