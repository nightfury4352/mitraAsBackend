"""Meta WhatsApp Cloud API client (with a simulate mode for testing without Meta)."""
from __future__ import annotations

import hashlib
import hmac
import logging
import uuid
from dataclasses import dataclass

import httpx

from .settings_store import Settings

log = logging.getLogger("mitra.whatsapp")
GRAPH = "https://graph.facebook.com"


class WhatsAppError(Exception):
    pass


@dataclass
class Inbound:
    provider_id: str
    from_phone: str
    kind: str                 # text | document | image | interactive | other
    text: str = ""
    media_id: str | None = None
    mime_type: str | None = None
    file_name: str | None = None
    media_bytes: bytes | None = None   # simulator only


def verify_signature(app_secret: str, body: bytes, header: str | None) -> bool:
    """Validate Meta's X-Hub-Signature-256 header (HMAC-SHA256 of the raw body)."""
    if not app_secret or not header or not header.startswith("sha256="):
        return False
    expected = hmac.new(app_secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header[len("sha256="):])


def parse_webhook(payload: dict) -> tuple[list[Inbound], list[dict]]:
    """Return (incoming messages, delivery status updates) from a webhook payload."""
    messages: list[Inbound] = []
    statuses: list[dict] = []
    for entry in payload.get("entry", []) or []:
        for change in entry.get("changes", []) or []:
            value = change.get("value", {}) or {}
            statuses.extend(value.get("statuses", []) or [])
            for m in value.get("messages", []) or []:
                kind = m.get("type", "other")
                inbound = Inbound(provider_id=str(m.get("id", "")), from_phone=str(m.get("from", "")), kind="other")
                if kind == "text":
                    inbound.kind, inbound.text = "text", (m.get("text") or {}).get("body", "")
                elif kind == "button":
                    inbound.kind, inbound.text = "text", (m.get("button") or {}).get("text", "")
                elif kind == "interactive":
                    inter = m.get("interactive") or {}
                    reply = inter.get("button_reply") or inter.get("list_reply") or {}
                    inbound.kind, inbound.text = "text", reply.get("title", "")
                elif kind in ("document", "image"):
                    media = m.get(kind) or {}
                    inbound.kind = kind
                    inbound.media_id = media.get("id")
                    inbound.mime_type = media.get("mime_type")
                    inbound.file_name = media.get("filename") or f"{kind}.{(media.get('mime_type') or 'bin').split('/')[-1]}"
                    inbound.text = media.get("caption", "") or ""
                if inbound.provider_id and inbound.from_phone:
                    messages.append(inbound)
    return messages, statuses


class WhatsAppClient:
    def __init__(self, settings: Settings):
        self.settings = settings

    @property
    def simulate(self) -> bool:
        return self.settings.get("whatsapp.mode") != "live"

    def _base(self) -> str:
        return f"{GRAPH}/{self.settings.get('whatsapp.api_version')}"

    def _headers(self) -> dict[str, str]:
        token = self.settings.get("whatsapp.access_token")
        if not token:
            raise WhatsAppError("WhatsApp access token is not configured")
        return {"Authorization": f"Bearer {token}"}

    def _post_message(self, body: dict) -> str:
        if self.simulate:
            return f"sim-{uuid.uuid4().hex}"
        phone_id = self.settings.get("whatsapp.phone_number_id")
        if not phone_id:
            raise WhatsAppError("WhatsApp phone number ID is not configured")
        try:
            resp = httpx.post(f"{self._base()}/{phone_id}/messages", json=body, headers=self._headers(), timeout=20)
        except httpx.HTTPError as exc:
            raise WhatsAppError(f"network error: {exc.__class__.__name__}") from exc
        if resp.status_code >= 300:
            try:
                err = resp.json().get("error", {})
                detail = f"{err.get('code')}: {err.get('message')}"
            except ValueError:
                detail = resp.text[:200]
            raise WhatsAppError(f"HTTP {resp.status_code} {detail}")
        return resp.json().get("messages", [{}])[0].get("id", "")

    def send_text(self, to: str, text: str) -> str:
        return self._post_message({"messaging_product": "whatsapp", "recipient_type": "individual", "to": to,
                                   "type": "text", "text": {"preview_url": False, "body": text[:4096]}})

    def send_template(self, to: str, name: str, lang: str, params: list[str]) -> str:
        template: dict = {"name": name, "language": {"code": lang}}
        if params:
            template["components"] = [{"type": "body", "parameters": [{"type": "text", "text": p[:1000]} for p in params]}]
        return self._post_message({"messaging_product": "whatsapp", "to": to, "type": "template", "template": template})

    def download_media(self, media_id: str, max_bytes: int) -> tuple[bytes, str]:
        if self.simulate:
            raise WhatsAppError("media download is not available in simulate mode")
        headers = self._headers()
        try:
            meta = httpx.get(f"{self._base()}/{media_id}", headers=headers, timeout=20)
            meta.raise_for_status()
            info = meta.json()
            if int(info.get("file_size", 0)) > max_bytes:
                raise WhatsAppError("file too large")
            url = info["url"]
            if not url.startswith("https://"):
                raise WhatsAppError("unexpected media URL")
            with httpx.stream("GET", url, headers=headers, timeout=60) as resp:
                resp.raise_for_status()
                chunks, total = [], 0
                for chunk in resp.iter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        raise WhatsAppError("file too large")
                    chunks.append(chunk)
            return b"".join(chunks), info.get("mime_type", "application/octet-stream")
        except httpx.HTTPError as exc:
            raise WhatsAppError(f"media download failed: {exc.__class__.__name__}") from exc

    def check(self) -> tuple[bool, str]:
        """Connectivity test used by the admin console."""
        if self.simulate:
            return True, "Simulate mode - nothing is sent to Meta."
        phone_id = self.settings.get("whatsapp.phone_number_id")
        if not phone_id:
            return False, "Phone number ID is missing."
        try:
            resp = httpx.get(f"{self._base()}/{phone_id}", headers=self._headers(),
                             params={"fields": "display_phone_number,verified_name,quality_rating"}, timeout=15)
        except (httpx.HTTPError, WhatsAppError) as exc:
            return False, str(exc)
        if resp.status_code != 200:
            return False, f"Meta answered HTTP {resp.status_code}"
        data = resp.json()
        return True, f"Connected: {data.get('verified_name')} ({data.get('display_phone_number')}), quality {data.get('quality_rating')}"
