"""Process-level configuration read from environment variables (or a .env file).

Only bootstrap values live here. Everything an admin can change at runtime
(WhatsApp credentials, TA Portal connection, questions ...) is stored in the
database and edited through the admin console.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_dotenv() -> None:
    env_file = BASE_DIR / ".env"
    if not env_file.exists():
        return
    for raw in env_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Config:
    data_dir: Path
    host: str
    port: int
    master_key: str | None
    cookie_secure: bool
    trust_proxy: bool
    max_body_bytes: int
    env: str

    @property
    def db_path(self) -> Path:
        return self.data_dir / "mitra_backend.db"

    @property
    def uploads_dir(self) -> Path:
        return self.data_dir / "uploads"


def load_config() -> Config:
    _load_dotenv()
    data_dir = Path(os.environ.get("MITRA_DATA_DIR", str(BASE_DIR / "data"))).resolve()
    return Config(
        data_dir=data_dir,
        host=os.environ.get("MITRA_HOST", "127.0.0.1"),
        port=int(os.environ.get("MITRA_PORT", "8090")),
        master_key=os.environ.get("MITRA_MASTER_KEY") or None,
        cookie_secure=_bool("MITRA_COOKIE_SECURE", False),
        trust_proxy=_bool("MITRA_TRUST_PROXY", False),
        max_body_bytes=int(os.environ.get("MITRA_MAX_BODY_BYTES", str(20 * 1024 * 1024))),
        env=os.environ.get("MITRA_ENV", "production"),
    )
