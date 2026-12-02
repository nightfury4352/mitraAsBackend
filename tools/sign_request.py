"""Call the MITRA API with a correctly signed request (for testing and as a reference client).

Usage:
  python tools/sign_request.py GET  http://127.0.0.1:8090/api/v1/candidates
  python tools/sign_request.py POST http://127.0.0.1:8090/api/v1/candidates '{"externalRef":"CP-1","phone":"+966500000001"}'

Credentials come from the environment: MITRA_KEY_ID and MITRA_KEY_SECRET.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sys
import time
from urllib.parse import urlsplit

import httpx


def signed_headers(key_id: str, secret: str, method: str, url: str, body: bytes) -> dict[str, str]:
    parts = urlsplit(url)
    path = parts.path + (f"?{parts.query}" if parts.query else "")
    ts, nonce = str(int(time.time())), secrets.token_urlsafe(18)
    message = "\n".join([ts, nonce, method.upper(), path, hashlib.sha256(body).hexdigest()])
    signature = hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()
    return {"X-Mitra-Key-Id": key_id, "X-Mitra-Timestamp": ts, "X-Mitra-Nonce": nonce,
            "X-Mitra-Signature": signature, "Content-Type": "application/json"}


def main() -> None:
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    method, url = sys.argv[1].upper(), sys.argv[2]
    body = sys.argv[3].encode() if len(sys.argv) > 3 else b""
    key_id, secret = os.environ.get("MITRA_KEY_ID"), os.environ.get("MITRA_KEY_SECRET")
    if not key_id or not secret:
        sys.exit("Set MITRA_KEY_ID and MITRA_KEY_SECRET first.")
    resp = httpx.request(method, url, content=body, headers=signed_headers(key_id, secret, method, url, body))
    print(resp.status_code)
    print(resp.text)


if __name__ == "__main__":
    main()
