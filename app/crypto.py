"""Cryptographic helpers.

* Field encryption at rest (Fernet / AES-128-CBC + HMAC-SHA256) for secrets and
  candidate PII (phone numbers, answers, message text).
* Password hashing with scrypt (memory-hard, stdlib).
* Keyed hashing for lookups of encrypted values (e.g. phone number -> candidate).
* HMAC request signatures shared with the TA Portal.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class Crypto:
    def __init__(self, master_key: bytes):
        if len(master_key) < 32:
            raise ValueError("Master key must be at least 32 bytes")
        self._master = master_key
        self._fernet = Fernet(base64.urlsafe_b64encode(self._derive(b"mitra-field-encryption")))
        self.session_key = self._derive(b"mitra-admin-session")
        self._lookup_key = self._derive(b"mitra-lookup-hash")

    def _derive(self, info: bytes) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"mitra-backend-v1", info=info).derive(self._master)

    # --- encryption at rest -------------------------------------------------
    def encrypt(self, value: str | None) -> str | None:
        if value is None:
            return None
        return self._fernet.encrypt(value.encode("utf-8")).decode("ascii")

    def decrypt(self, token: str | None) -> str | None:
        if token is None:
            return None
        try:
            return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError):
            return None

    def encrypt_bytes(self, data: bytes) -> bytes:
        return self._fernet.encrypt(data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return self._fernet.decrypt(data)

    def lookup_hash(self, value: str) -> str:
        return hmac.new(self._lookup_key, value.encode("utf-8"), hashlib.sha256).hexdigest()


def load_master_key(env_value: str | None, data_dir: Path) -> bytes:
    """Master key from MITRA_MASTER_KEY, or a generated key file in the data directory."""
    if env_value:
        try:
            key = base64.urlsafe_b64decode(env_value + "=" * (-len(env_value) % 4))
        except ValueError:
            key = b""
        if len(key) < 32:
            raise ValueError("MITRA_MASTER_KEY must be a base64 string of >= 32 bytes (see .env.example)")
        return key
    key_file = data_dir / "master.key"
    if key_file.exists():
        return base64.urlsafe_b64decode(key_file.read_text().strip())
    data_dir.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    key_file.write_text(base64.urlsafe_b64encode(key).decode("ascii"))
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return key


# --- passwords --------------------------------------------------------------
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**15, 8, 1


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P,
                            maxmem=64 * 1024 * 1024, dklen=32)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt_hex, digest_hex = stored.split("$")
        if algo != "scrypt":
            return False
        digest = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt_hex), n=int(n), r=int(r),
                                p=int(p), maxmem=64 * 1024 * 1024, dklen=32)
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def password_problems(password: str) -> list[str]:
    problems = []
    if len(password) < 12:
        problems.append("at least 12 characters")
    if not any(c.islower() for c in password) or not any(c.isupper() for c in password):
        problems.append("upper and lower case letters")
    if not any(c.isdigit() for c in password):
        problems.append("a number")
    if not any(not c.isalnum() for c in password):
        problems.append("a symbol")
    return problems


# --- request signatures -----------------------------------------------------
def body_sha256(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def string_to_sign(timestamp: str, nonce: str, method: str, path_and_query: str, body: bytes) -> str:
    return "\n".join([timestamp, nonce, method.upper(), path_and_query, body_sha256(body)])


def sign(secret: str, message: str) -> str:
    return hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)
