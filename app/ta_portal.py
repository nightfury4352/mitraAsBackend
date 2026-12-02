"""Delivers candidate events to the TA Portal (transactional outbox with retries).

Each event is POSTed as JSON to {ta.base_url}{ta.events_path} and is signed with
HMAC-SHA256 (same scheme the TA Portal uses to call MITRA - see docs/API.md).
Optionally a JWT is obtained by logging in as a TA Portal service user.
"""
from __future__ import annotations

import base64
import json
import logging
import threading
import time
from datetime import timedelta
from typing import Any

import httpx

from .crypto import new_token, sign, string_to_sign
from .db import Database, now_iso, utcnow
from .service import MitraService, ServiceError
from .settings_store import Settings

log = logging.getLogger("mitra.ta_portal")
PERMANENT_FAILURES = {400, 401, 403, 404, 405, 410, 413, 415, 422}


class TaPortalClient:
    def __init__(self, db: Database, settings: Settings, service: MitraService):
        self.db = db
        self.settings = settings
        self.service = service
        self._token: str | None = None
        self._token_expiry = 0.0
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ http
    def _client(self) -> httpx.Client:
        verify: bool | str = self.settings.get("ta.verify_tls")
        ca = self.settings.get("ta.ca_bundle_path")
        if verify and ca:
            verify = ca
        return httpx.Client(base_url=self.settings.get("ta.base_url").rstrip("/"), verify=verify,
                            timeout=self.settings.get("ta.timeout_seconds"), follow_redirects=False)

    def _jwt(self, client: httpx.Client, force: bool = False) -> str:
        with self._lock:
            if self._token and not force and time.time() < self._token_expiry:
                return self._token
            user = self.settings.get("ta.service_username")
            pwd = self.settings.get("ta.service_password")
            if not user or not pwd:
                raise RuntimeError("TA Portal service user is not configured")
            resp = client.post(self.settings.get("ta.login_path"), json={"username": user, "password": pwd})
            if resp.status_code != 200:
                raise RuntimeError(f"TA Portal login failed: HTTP {resp.status_code}")
            body = resp.json()
            data = body.get("data") if isinstance(body.get("data"), dict) else body
            token = data.get("accessToken") or data.get("token") or data.get("access_token")
            if not token:
                raise RuntimeError("TA Portal login response has no access token")
            self._token = token
            self._token_expiry = time.time() + 20 * 3600  # TA access tokens live 24 h
            return token

    def _headers(self, client: httpx.Client, method: str, path: str, body: bytes, force_login: bool = False) -> dict:
        headers = {"Content-Type": "application/json", "User-Agent": "MITRA-Backend/1.0"}
        mode = self.settings.get("ta.auth_mode")
        if "hmac" in mode:
            ts, nonce = str(int(time.time())), new_token(16)
            headers.update({
                "X-Mitra-Key-Id": self.settings.get("ta.hmac_key_id"),
                "X-Mitra-Timestamp": ts,
                "X-Mitra-Nonce": nonce,
                "X-Mitra-Signature": sign(self.settings.get("ta.hmac_secret"), string_to_sign(ts, nonce, method, path, body)),
            })
        if "jwt" in mode:
            headers["Authorization"] = f"Bearer {self._jwt(client, force=force_login)}"
        return headers

    # ------------------------------------------------------------------ events
    def build_event(self, row: dict) -> dict[str, Any]:
        data: dict[str, Any] | None = None
        if row["candidate_id"] is not None:
            try:
                cand = self.service._row(row["candidate_id"])
                data = self.service.view(cand)
                if self.settings.get("ta.embed_documents"):
                    for d in data["documents"]:
                        raw, _, _ = self.service.read_document(cand["public_id"], d["id"])
                        d["contentBase64"] = base64.b64encode(raw).decode("ascii")
            except ServiceError:
                data = None
        return {"eventId": row["event_id"], "eventType": row["event_type"], "occurredAt": row["created_at"],
                "source": "MITRA", "data": data}

    def deliver_due(self, limit: int = 20) -> dict[str, int]:
        stats = {"delivered": 0, "retry": 0, "failed": 0}
        if not self.settings.get("ta.enabled"):
            return stats
        rows = self.db.query("SELECT * FROM outbox WHERE status = 'pending' AND next_attempt_at <= ? "
                             "ORDER BY id LIMIT ?", (now_iso(), limit))
        if not rows:
            return stats
        path = self.settings.get("ta.events_path")
        with self._client() as client:
            for r in rows:
                result = self._deliver_one(client, dict(r), path)
                stats[result] += 1
        return stats

    def _deliver_one(self, client: httpx.Client, row: dict, path: str) -> str:
        body = json.dumps(self.build_event(row), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        attempts = row["attempts"] + 1
        status_code, error = None, None
        try:
            headers = self._headers(client, "POST", path, body)
            headers.update({"Idempotency-Key": row["event_id"], "X-Mitra-Event": row["event_type"]})
            resp = client.post(path, content=body, headers=headers)
            if resp.status_code == 401 and "jwt" in self.settings.get("ta.auth_mode"):
                headers = self._headers(client, "POST", path, body, force_login=True)
                headers.update({"Idempotency-Key": row["event_id"], "X-Mitra-Event": row["event_type"]})
                resp = client.post(path, content=body, headers=headers)
            status_code = resp.status_code
            if 200 <= resp.status_code < 300 or resp.status_code == 409:  # 409 = already received
                self.db.execute("UPDATE outbox SET status='delivered', attempts=?, delivered_at=?, last_http_status=?, "
                                "last_error=NULL WHERE id=?", (attempts, now_iso(), resp.status_code, row["id"]))
                return "delivered"
            error = f"HTTP {resp.status_code}: {resp.text[:200]}"
        except (httpx.HTTPError, RuntimeError, ValueError) as exc:
            error = f"{exc.__class__.__name__}: {str(exc)[:200]}"
        max_attempts = self.settings.get("ta.max_attempts")
        if status_code in PERMANENT_FAILURES or attempts >= max_attempts:
            self.db.execute("UPDATE outbox SET status='failed', attempts=?, last_error=?, last_http_status=? WHERE id=?",
                            (attempts, error, status_code, row["id"]))
            log.error("event %s failed permanently: %s", row["event_id"], error)
            return "failed"
        delay = min(30 * 2 ** (attempts - 1), 6 * 3600)
        nxt = (utcnow() + timedelta(seconds=delay)).isoformat(timespec="seconds")
        self.db.execute("UPDATE outbox SET attempts=?, last_error=?, last_http_status=?, next_attempt_at=? WHERE id=?",
                        (attempts, error, status_code, nxt, row["id"]))
        return "retry"

    def retry(self, outbox_id: int) -> None:
        self.db.execute("UPDATE outbox SET status='pending', next_attempt_at=? WHERE id=? AND status <> 'delivered'",
                        (now_iso(), outbox_id))

    def test_connection(self) -> tuple[bool, str]:
        """Send a signed 'mitra.ping' event so the admin can check URL, TLS and authentication."""
        path = self.settings.get("ta.events_path")
        body = json.dumps({"eventId": f"ping-{new_token(8)}", "eventType": "mitra.ping", "occurredAt": now_iso(),
                           "source": "MITRA", "data": None}).encode("utf-8")
        try:
            with self._client() as client:
                headers = self._headers(client, "POST", path, body)
                headers["X-Mitra-Event"] = "mitra.ping"
                resp = client.post(path, content=body, headers=headers)
        except (httpx.HTTPError, RuntimeError) as exc:
            return False, f"{exc.__class__.__name__}: {str(exc)[:300]}"
        if 200 <= resp.status_code < 300:
            return True, f"TA Portal accepted the test event (HTTP {resp.status_code})."
        return False, f"TA Portal answered HTTP {resp.status_code}: {resp.text[:200]}"
