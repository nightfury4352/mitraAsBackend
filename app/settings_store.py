"""Runtime settings edited from the admin console.

Every setting has a definition (type, default, whether it is secret). Secrets are
encrypted at rest and never rendered back into a page; the console only shows
whether a secret is set.
"""
from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from typing import Any

from .crypto import Crypto
from .db import Database, now_iso


@dataclass(frozen=True)
class SettingDef:
    key: str
    label: str
    kind: str = "text"            # text | secret | bool | int | choice | textarea | json
    default: Any = ""
    help: str = ""
    choices: tuple[str, ...] = ()
    min: int | None = None
    max: int | None = None
    generate: bool = False        # secret auto-generated on first start
    group: str = field(default="")


def _defs() -> list[SettingDef]:
    g = "general"
    w = "whatsapp"
    t = "ta"
    c = "conversation"
    s = "security"
    return [
        SettingDef("general.org_name", "Organisation name", default="Mobily Infotech", group=g,
                   help="Used in messages to candidates."),
        SettingDef("general.default_country_code", "Default country code", default="966", group=g,
                   help="Added to phone numbers sent without a country code (digits only, e.g. 966 or 91)."),
        SettingDef("general.public_base_url", "Public HTTPS address of MITRA", default="", group=g,
                   help="e.g. https://mitra.example.com - used to show the WhatsApp webhook URL."),

        SettingDef("whatsapp.mode", "Mode", kind="choice", default="simulate", choices=("simulate", "live"), group=w,
                   help="simulate = nothing is sent to Meta; use the Simulator page to test. live = real WhatsApp."),
        SettingDef("whatsapp.api_version", "Graph API version", default="v21.0", group=w),
        SettingDef("whatsapp.phone_number_id", "Phone number ID", default="", group=w,
                   help="Meta Business > WhatsApp > API setup > Phone number ID."),
        SettingDef("whatsapp.access_token", "Access token", kind="secret", group=w,
                   help="Permanent System User token with whatsapp_business_messaging permission."),
        SettingDef("whatsapp.app_secret", "App secret", kind="secret", group=w,
                   help="Meta App > Settings > Basic > App secret. Used to verify webhook signatures."),
        SettingDef("whatsapp.verify_token", "Webhook verify token", kind="secret", generate=True, group=w,
                   help="Paste this into Meta when registering the webhook."),
        SettingDef("whatsapp.invite_template", "Invitation template name", default="mitra_candidate_invite", group=w,
                   help="Approved WhatsApp template used for the first message (body params: {{1}} name, {{2}} position, {{3}} organisation)."),
        SettingDef("whatsapp.invite_template_lang", "Template language code", default="en", group=w),
        SettingDef("whatsapp.max_media_mb", "Max document size (MB)", kind="int", default=10, min=1, max=100, group=w),

        SettingDef("ta.enabled", "Send data to TA Portal", kind="bool", default=False, group=t,
                   help="When off, events wait in the outbox and the TA Portal can still pull data through the API."),
        SettingDef("ta.base_url", "TA Portal base URL", default="https://localhost:8443", group=t),
        SettingDef("ta.events_path", "Events endpoint path", default="/api/integrations/mitra/events", group=t),
        SettingDef("ta.auth_mode", "Authentication", kind="choice", default="hmac", choices=("hmac", "jwt", "hmac+jwt"),
                   group=t, help="hmac = signed requests with the shared secret; jwt = log in as a TA Portal service user."),
        SettingDef("ta.hmac_key_id", "Signing key id", default="mitra", group=t),
        SettingDef("ta.hmac_secret", "Signing secret", kind="secret", generate=True, group=t,
                   help="Shared with the TA Portal to verify X-Mitra-Signature."),
        SettingDef("ta.login_path", "Login path (jwt mode)", default="/api/auth/login", group=t),
        SettingDef("ta.service_username", "Service user name (jwt mode)", default="", group=t),
        SettingDef("ta.service_password", "Service user password (jwt mode)", kind="secret", group=t),
        SettingDef("ta.verify_tls", "Verify TLS certificate", kind="bool", default=True, group=t,
                   help="Keep ON. For a self-signed TA Portal certificate, set the CA file below instead of turning this off."),
        SettingDef("ta.ca_bundle_path", "CA certificate file (optional)", default="", group=t,
                   help="Path to a PEM file that trusts the TA Portal certificate."),
        SettingDef("ta.timeout_seconds", "Timeout (seconds)", kind="int", default=15, min=2, max=120, group=t),
        SettingDef("ta.max_attempts", "Max delivery attempts", kind="int", default=12, min=1, max=50, group=t),
        SettingDef("ta.embed_documents", "Embed documents (base64) in events", kind="bool", default=False, group=t,
                   help="Off = the TA Portal downloads each file from the signed documents API."),

        SettingDef("conversation.questions", "Questions", kind="json", default=None, group=c),
        SettingDef("conversation.msg_consent", "Consent message", kind="textarea", group=c,
                   default="Hello {name}, this is {org} recruitment about the {position} role. "
                           "We would like to ask a few quick questions here on WhatsApp. Reply YES to continue or STOP to opt out."),
        SettingDef("conversation.msg_start", "Start message", kind="textarea", group=c,
                   default="Thank you! Let's begin. You can reply SKIP for optional questions, BACK to change the previous answer, or STOP at any time."),
        SettingDef("conversation.msg_completed", "Completion message", kind="textarea", group=c,
                   default="Thank you {name}, we have received your details. Our recruitment team will contact you soon."),
        SettingDef("conversation.msg_opted_out", "Opt-out message", kind="textarea", group=c,
                   default="You have been unsubscribed. We will not message you again on WhatsApp."),
        SettingDef("conversation.msg_unknown", "Reply to unknown numbers", kind="textarea", group=c,
                   default="Hello, this number is used by {org} recruitment for invited candidates only."),
        SettingDef("conversation.reminder_hours", "Reminder after (hours)", kind="int", default=20, min=1, max=23, group=c,
                   help="WhatsApp allows free-form messages only within 24 hours of the candidate's last reply."),
        SettingDef("conversation.max_reminders", "Max reminders", kind="int", default=1, min=0, max=5, group=c),
        SettingDef("conversation.expiry_days", "Conversation expires after (days)", kind="int", default=7, min=1, max=60, group=c),
        SettingDef("conversation.max_retries", "Invalid answers before moving on", kind="int", default=3, min=1, max=10, group=c),

        SettingDef("security.session_minutes", "Admin session idle timeout (minutes)", kind="int", default=30, min=5, max=480, group=s),
        SettingDef("security.admin_ip_allowlist", "Admin console IP allowlist", default="", group=s,
                   help="Comma-separated IPs/CIDRs allowed to open the console. Empty = any."),
        SettingDef("security.api_clock_skew_seconds", "API signature time window (seconds)", kind="int", default=300,
                   min=30, max=900, group=s),
        SettingDef("security.retention_days", "Delete candidate data after (days)", kind="int", default=180, min=7,
                   max=3650, group=s, help="Completed / expired / opted-out conversations older than this are purged."),
    ]


DEFINITIONS: dict[str, SettingDef] = {d.key: d for d in _defs()}

QUESTION_TYPES = ("text", "email", "number", "money", "days", "date", "yes_no", "choice", "document")

DEFAULT_QUESTIONS: list[dict[str, Any]] = [
    {"key": "full_name", "type": "text", "required": True, "enabled": True,
     "prompt_en": "Please type your full name as in your passport / ID.",
     "prompt_ar": "يرجى كتابة اسمك الكامل كما في جواز السفر / الهوية."},
    {"key": "email", "type": "email", "required": True, "enabled": True,
     "prompt_en": "What is your email address?",
     "prompt_ar": "ما هو بريدك الإلكتروني؟"},
    {"key": "current_location", "type": "text", "required": True, "enabled": True,
     "prompt_en": "Which city are you currently based in?",
     "prompt_ar": "في أي مدينة تقيم حاليًا؟"},
    {"key": "total_experience_years", "type": "number", "required": True, "enabled": True, "min": 0, "max": 60,
     "prompt_en": "How many years of total work experience do you have? (e.g. 5.5)",
     "prompt_ar": "كم عدد سنوات خبرتك الإجمالية؟ (مثال: 5.5)"},
    {"key": "current_ctc", "type": "money", "required": True, "enabled": True,
     "prompt_en": "What is your current annual salary (CTC)? Please include the currency, e.g. 180000 SAR.",
     "prompt_ar": "ما هو راتبك السنوي الحالي؟ يرجى ذكر العملة، مثال: 180000 SAR."},
    {"key": "expected_ctc", "type": "money", "required": True, "enabled": True,
     "prompt_en": "What is your expected annual salary (CTC)? Please include the currency.",
     "prompt_ar": "ما هو راتبك السنوي المتوقع؟ يرجى ذكر العملة."},
    {"key": "notice_period_days", "type": "days", "required": True, "enabled": True, "min": 0, "max": 365,
     "prompt_en": "What is your notice period? (e.g. 30 days, 2 months, or 0 if immediate)",
     "prompt_ar": "ما هي فترة الإشعار لديك؟ (مثال: 30 يومًا، شهران، أو 0 إذا كنت متاحًا فورًا)"},
    {"key": "earliest_joining_date", "type": "date", "required": False, "enabled": True,
     "prompt_en": "What is the earliest date you could join? (DD-MM-YYYY)",
     "prompt_ar": "ما هو أقرب تاريخ يمكنك الانضمام فيه؟ (يوم-شهر-سنة)"},
    {"key": "open_to_relocation", "type": "yes_no", "required": True, "enabled": True,
     "prompt_en": "Are you open to relocating if the role requires it? (YES / NO)",
     "prompt_ar": "هل أنت مستعد للانتقال إذا تطلب الدور ذلك؟ (نعم / لا)"},
    {"key": "cv", "type": "document", "required": False, "enabled": True,
     "prompt_en": "Please send your latest CV as a PDF or Word document (or reply SKIP).",
     "prompt_ar": "يرجى إرسال سيرتك الذاتية الأحدث بصيغة PDF أو Word (أو أرسل SKIP)."},
]


class Settings:
    def __init__(self, db: Database, crypto: Crypto):
        self.db = db
        self.crypto = crypto

    def bootstrap(self) -> None:
        """Generate secrets that must exist (webhook verify token, TA signing secret)."""
        for d in DEFINITIONS.values():
            if d.generate and not self.is_set(d.key):
                self.set(d.key, secrets.token_urlsafe(32), actor="system")
        if self.get("conversation.questions") is None:
            self.set("conversation.questions", DEFAULT_QUESTIONS, actor="system")

    def _row(self, key: str):
        return self.db.one("SELECT value, is_secret FROM settings WHERE key = ?", (key,))

    def is_set(self, key: str) -> bool:
        row = self._row(key)
        return row is not None and row["value"] not in (None, "")

    def get(self, key: str) -> Any:
        d = DEFINITIONS[key]
        row = self._row(key)
        if row is None or row["value"] is None:
            return d.default
        raw = self.crypto.decrypt(row["value"]) if row["is_secret"] else row["value"]
        if raw is None:
            return d.default
        if d.kind == "bool":
            return raw == "1"
        if d.kind == "int":
            try:
                return int(raw)
            except ValueError:
                return d.default
        if d.kind == "json":
            try:
                return json.loads(raw)
            except ValueError:
                return d.default
        return raw

    def set(self, key: str, value: Any, actor: str) -> None:
        d = DEFINITIONS[key]
        if d.kind == "bool":
            raw = "1" if value else "0"
        elif d.kind == "int":
            ivalue = int(value)
            if d.min is not None and ivalue < d.min or d.max is not None and ivalue > d.max:
                raise ValueError(f"{d.label} must be between {d.min} and {d.max}")
            raw = str(ivalue)
        elif d.kind == "choice":
            if value not in d.choices:
                raise ValueError(f"{d.label}: invalid choice")
            raw = value
        elif d.kind == "json":
            raw = json.dumps(value, ensure_ascii=False)
        else:
            raw = "" if value is None else str(value)
        is_secret = d.kind == "secret"
        stored = self.crypto.encrypt(raw) if is_secret and raw else raw
        self.db.execute(
            "INSERT INTO settings(key, value, is_secret, updated_at, updated_by) VALUES (?,?,?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, is_secret=excluded.is_secret, "
            "updated_at=excluded.updated_at, updated_by=excluded.updated_by",
            (key, stored, int(is_secret), now_iso(), actor))

    def questions(self, enabled_only: bool = True) -> list[dict[str, Any]]:
        qs = self.get("conversation.questions") or DEFAULT_QUESTIONS
        return [q for q in qs if q.get("enabled", True)] if enabled_only else qs

    def by_group(self, group: str) -> list[SettingDef]:
        return [d for d in DEFINITIONS.values() if d.group == group and d.kind != "json"]
