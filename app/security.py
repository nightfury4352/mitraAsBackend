"""Security building blocks: API request signing, admin sessions, CSRF, rate limiting, headers."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import threading
import time
from collections import deque
from datetime import timedelta
from typing import Callable

from fastapi import HTTPException, Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, Response

from .crypto import Crypto, constant_time_equals, new_token, sign, string_to_sign
from .db import Database, now_iso, parse_iso, utcnow

SCOPES = {
    "candidates:write": "Invite candidates, resend, cancel, erase",
    "candidates:read": "Read candidates, answers and documents",
}


# --------------------------------------------------------------------------- utilities
def client_ip(request: Request, trust_proxy: bool) -> str:
    if trust_proxy:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def ip_allowed(ip: str, allowlist: str) -> bool:
    entries = [e.strip() for e in (allowlist or "").replace("\n", ",").split(",") if e.strip()]
    if not entries:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for entry in entries:
        try:
            if addr in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def validate_allowlist(value: str) -> str:
    entries = [e.strip() for e in (value or "").replace("\n", ",").split(",") if e.strip()]
    for e in entries:
        ipaddress.ip_network(e, strict=False)  # raises ValueError
    return ", ".join(entries)


class RateLimiter:
    """Sliding-window limiter kept in memory (single process)."""

    def __init__(self):
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window_seconds: int) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and now - q[0] > window_seconds:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            if len(self._hits) > 50_000:
                self._hits = {k: v for k, v in self._hits.items() if v}
            return True


def api_error(status: int, message: str) -> HTTPException:
    return HTTPException(status_code=status, detail=message)


# --------------------------------------------------------------------------- API auth
class ApiAuth:
    """Verifies HMAC-signed requests from API clients (the TA Portal).

    Headers: X-Mitra-Key-Id, X-Mitra-Timestamp (unix seconds), X-Mitra-Nonce (unique, 16-128 chars),
    X-Mitra-Signature = hex(HMAC-SHA256(secret, ts \\n nonce \\n METHOD \\n path?query \\n sha256hex(body))).
    """

    def __init__(self, db: Database, crypto: Crypto, settings, limiter: RateLimiter, trust_proxy: bool):
        self.db = db
        self.crypto = crypto
        self.settings = settings
        self.limiter = limiter
        self.trust_proxy = trust_proxy

    def create_client(self, name: str, scopes: list[str], ip_allowlist: str, actor: str) -> tuple[str, str]:
        bad = set(scopes) - set(SCOPES)
        if bad or not scopes:
            raise ValueError("choose at least one valid scope")
        key_id = "mk_" + new_token(12).replace("-", "").replace("_", "")[:16]
        secret = new_token(32)
        self.db.execute("INSERT INTO api_clients(key_id, name, secret_enc, scopes, ip_allowlist, created_at) "
                        "VALUES (?,?,?,?,?,?)", (key_id, name, self.crypto.encrypt(secret), ",".join(sorted(scopes)),
                                                 validate_allowlist(ip_allowlist), now_iso()))
        self.db.audit(actor, "api_client.create", key_id, {"name": name, "scopes": scopes})
        return key_id, secret

    async def authenticate(self, request: Request, scope: str) -> dict:
        ip = client_ip(request, self.trust_proxy)
        if not self.limiter.allow(f"api-ip:{ip}", 300, 60):
            raise api_error(429, "too many requests")
        h = request.headers
        key_id, ts, nonce, signature = (h.get("x-mitra-key-id"), h.get("x-mitra-timestamp"),
                                        h.get("x-mitra-nonce"), h.get("x-mitra-signature"))
        if not all([key_id, ts, nonce, signature]):
            raise api_error(401, "missing authentication headers")
        if not (16 <= len(nonce) <= 128) or len(key_id) > 64 or len(signature) != 64:
            raise api_error(401, "invalid authentication headers")
        try:
            ts_int = int(ts)
        except ValueError:
            raise api_error(401, "invalid timestamp")
        if abs(time.time() - ts_int) > self.settings.get("security.api_clock_skew_seconds"):
            raise api_error(401, "timestamp outside the allowed window - check the server clock")
        client = self.db.one("SELECT * FROM api_clients WHERE key_id = ?", (key_id,))
        # Compute the signature even for unknown keys so timing does not reveal valid key ids.
        secret = self.crypto.decrypt(client["secret_enc"]) if client else "unknown-key-dummy-secret"
        body = await request.body()
        path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        expected = sign(secret, string_to_sign(ts, nonce, request.method, path, body))
        if client is None or not client["is_active"] or not constant_time_equals(expected, signature.lower()):
            self.db.audit(key_id[:64], "api.auth_failed", path, None, ip)
            raise api_error(401, "invalid signature or key")
        if not ip_allowed(ip, client["ip_allowlist"]):
            self.db.audit(key_id, "api.ip_denied", path, None, ip)
            raise api_error(403, "source IP not allowed for this key")
        if scope not in client["scopes"].split(","):
            raise api_error(403, f"key lacks scope {scope}")
        if not self.limiter.allow(f"api-key:{key_id}", 600, 60):
            raise api_error(429, "too many requests for this key")
        try:
            self.db.execute("INSERT INTO api_nonces(key_id, nonce, seen_at) VALUES (?,?,?)", (key_id, nonce, time.time()))
        except Exception:
            raise api_error(401, "replayed request (nonce already used)")
        self.db.execute("UPDATE api_clients SET last_used_at = ? WHERE id = ?", (now_iso(), client["id"]))
        return {"key_id": key_id, "name": client["name"], "ip": ip}


def require_scope(scope: str) -> Callable:
    async def dependency(request: Request) -> dict:
        return await request.app.state.api_auth.authenticate(request, scope)
    return dependency


# --------------------------------------------------------------------------- admin sessions
SESSION_COOKIE = "mitra_admin"
ABSOLUTE_SESSION_HOURS = 12


class AdminSessions:
    def __init__(self, db: Database, settings, cookie_secure: bool):
        self.db = db
        self.settings = settings
        self.cookie_secure = cookie_secure

    @staticmethod
    def _hash(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def create(self, response: Response, user_id: int, ip: str, user_agent: str) -> None:
        token = new_token(32)
        now = utcnow()
        self.db.execute("DELETE FROM admin_sessions WHERE expires_at < ?", (now.isoformat(),))
        self.db.execute(
            "INSERT INTO admin_sessions(id_hash, user_id, csrf_token, ip, user_agent, created_at, last_seen_at, expires_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (self._hash(token), user_id, new_token(24), ip, user_agent[:200], now.isoformat(), now.isoformat(),
             (now + timedelta(hours=ABSOLUTE_SESSION_HOURS)).isoformat()))
        response.set_cookie(SESSION_COOKIE, token, httponly=True, secure=self.cookie_secure, samesite="strict",
                            path="/", max_age=ABSOLUTE_SESSION_HOURS * 3600)

    def load(self, request: Request) -> dict | None:
        token = request.cookies.get(SESSION_COOKIE)
        if not token or len(token) > 100:
            return None
        row = self.db.one(
            "SELECT s.*, u.username, u.is_active FROM admin_sessions s JOIN admin_users u ON u.id = s.user_id "
            "WHERE s.id_hash = ?", (self._hash(token),))
        if row is None or not row["is_active"]:
            return None
        now = utcnow()
        idle = timedelta(minutes=self.settings.get("security.session_minutes"))
        if parse_iso(row["expires_at"]) < now or parse_iso(row["last_seen_at"]) + idle < now:
            self.db.execute("DELETE FROM admin_sessions WHERE id_hash = ?", (row["id_hash"],))
            return None
        self.db.execute("UPDATE admin_sessions SET last_seen_at = ? WHERE id_hash = ?", (now.isoformat(), row["id_hash"]))
        return dict(row)

    def destroy(self, request: Request, response: Response) -> None:
        token = request.cookies.get(SESSION_COOKIE)
        if token:
            self.db.execute("DELETE FROM admin_sessions WHERE id_hash = ?", (self._hash(token),))
        response.delete_cookie(SESSION_COOKIE, path="/")

    def destroy_all_for(self, user_id: int, keep_hash: str | None = None) -> None:
        self.db.execute("DELETE FROM admin_sessions WHERE user_id = ? AND id_hash <> ?", (user_id, keep_hash or ""))


# --------------------------------------------------------------------------- middleware
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
       "form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")


class SecurityMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, max_body_bytes: int, hsts: bool):
        super().__init__(app)
        self.max_body_bytes = max_body_bytes
        self.hsts = hsts

    async def dispatch(self, request: Request, call_next):
        length = request.headers.get("content-length")
        if length is not None:
            try:
                if int(length) > self.max_body_bytes:
                    return JSONResponse({"success": False, "message": "request too large", "data": None}, 413)
            except ValueError:
                return JSONResponse({"success": False, "message": "bad content-length", "data": None}, 400)
        response = await call_next(request)
        h = response.headers
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Referrer-Policy", "no-referrer")
        h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        h.setdefault("Content-Security-Policy", CSP)
        if not request.url.path.startswith("/static/"):
            h.setdefault("Cache-Control", "no-store")
        if self.hsts:
            h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if "server" in h:
            del h["server"]
        return response


def json_dumps(value) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, default=str)
