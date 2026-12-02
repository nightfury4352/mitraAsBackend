"""Candidate lifecycle: invitation, WhatsApp conversation, data collection, events for the TA Portal.

Conversation states
    awaiting_consent -> asking -> reviewing -> done
                          ^          |
                          +- editing <+
Candidate status
    invited | invite_failed | in_progress | completed | opted_out | expired | cancelled
"""
from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import threading
import time
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

from .crypto import Crypto
from .db import Database, now_iso, parse_iso, utcnow
from .settings_store import Settings
from .validators import Invalid, check_document, display_value, is_no, is_yes, normalise_phone, normalise_text, parse_answer
from .whatsapp import Inbound, WhatsAppClient, WhatsAppError

log = logging.getLogger("mitra.service")

ACTIVE = ("invited", "invite_failed", "in_progress")
TERMINAL = ("completed", "opted_out", "expired", "cancelled")
STOP_WORDS = {"stop", "unsubscribe", "opt out", "optout", "cancel", "الغاء", "إلغاء", "توقف", "ايقاف", "إيقاف"}
HELP_WORDS = {"help", "?", "مساعدة"}
BACK_WORDS = {"back", "previous", "رجوع", "السابق"}
SKIP_WORDS = {"skip", "later", "n/a", "na", "تخطي", "لاحقا"}


class ServiceError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


class MitraService:
    def __init__(self, db: Database, crypto: Crypto, settings: Settings, wa: WhatsAppClient, uploads_dir: Path):
        self.db = db
        self.crypto = crypto
        self.settings = settings
        self.wa = wa
        self.uploads_dir = uploads_dir
        uploads_dir.mkdir(parents=True, exist_ok=True)
        self._locks: dict[str, threading.Lock] = {}
        self._locks_guard = threading.Lock()
        self._unknown_replied: dict[str, float] = {}

    # ------------------------------------------------------------------ helpers
    def _lock(self, key: str) -> threading.Lock:
        with self._locks_guard:
            return self._locks.setdefault(key, threading.Lock())

    def _fmt(self, template: str, cand: dict | None = None) -> str:
        values = {
            "org": self.settings.get("general.org_name"),
            "name": (cand or {}).get("name") or "there",
            "position": (cand or {}).get("position_title") or (cand or {}).get("position_code") or "open",
        }
        out = template
        for k, v in values.items():
            out = out.replace("{" + k + "}", str(v))
        return out

    def _row(self, candidate_id: int) -> dict:
        row = self.db.one("SELECT * FROM candidates WHERE id = ?", (candidate_id,))
        if row is None:
            raise ServiceError("candidate not found", 404)
        cand = dict(row)
        cand["phone"] = self.crypto.decrypt(cand["phone_enc"])
        cand["name"] = self.crypto.decrypt(cand["name_enc"])
        cand["email"] = self.crypto.decrypt(cand["email_enc"])
        cand["questions"] = json.loads(cand["question_keys"])
        return cand

    def get_by_public_id(self, public_id: str) -> dict:
        row = self.db.one("SELECT id FROM candidates WHERE public_id = ?", (public_id,))
        if row is None:
            raise ServiceError("candidate not found", 404)
        return self._row(row["id"])

    def _update(self, candidate_id: int, **fields: Any) -> None:
        fields["updated_at"] = now_iso()
        cols = ", ".join(f"{k} = ?" for k in fields)
        self.db.execute(f"UPDATE candidates SET {cols} WHERE id = ?", (*fields.values(), candidate_id))

    def _answers(self, candidate_id: int) -> dict[str, Any]:
        out = {}
        for r in self.db.query("SELECT question_key, value_enc FROM answers WHERE candidate_id = ?", (candidate_id,)):
            raw = self.crypto.decrypt(r["value_enc"])
            out[r["question_key"]] = json.loads(raw) if raw is not None else None
        return out

    def _save_answer(self, candidate_id: int, key: str, value: Any, raw: str | None) -> None:
        self.db.execute(
            "INSERT INTO answers(candidate_id, question_key, value_enc, raw_enc, answered_at) VALUES (?,?,?,?,?) "
            "ON CONFLICT(candidate_id, question_key) DO UPDATE SET value_enc=excluded.value_enc, "
            "raw_enc=excluded.raw_enc, answered_at=excluded.answered_at",
            (candidate_id, key, self.crypto.encrypt(json.dumps(value, ensure_ascii=False)),
             self.crypto.encrypt(raw) if raw else None, now_iso()))

    def _log_message(self, candidate_id: int | None, direction: str, kind: str, body: str | None,
                     provider_id: str | None, status: str, error: str | None = None) -> None:
        self.db.execute(
            "INSERT INTO messages(candidate_id, direction, kind, body_enc, provider_id, status, error, created_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (candidate_id, direction, kind, self.crypto.encrypt(body) if body else None, provider_id, status,
             error, now_iso()))

    def enqueue_event(self, event_type: str, candidate_id: int) -> None:
        self.db.execute(
            "INSERT INTO outbox(event_id, event_type, candidate_id, next_attempt_at, created_at) VALUES (?,?,?,?,?)",
            (str(uuid.uuid4()), event_type, candidate_id, now_iso(), now_iso()))

    def _send(self, cand: dict, text: str) -> bool:
        try:
            pid = self.wa.send_text(cand["phone"], text)
            self._log_message(cand["id"], "out", "text", text, pid, "sent")
            self._update(cand["id"], last_outbound_at=now_iso())
            return True
        except WhatsAppError as exc:
            log.warning("send failed for candidate %s: %s", cand["public_id"], exc)
            self._log_message(cand["id"], "out", "text", text, None, "failed", str(exc)[:300])
            return False

    def _send_invite(self, cand: dict) -> tuple[bool, str | None]:
        params = [cand.get("name") or "there", cand.get("position_title") or cand.get("position_code") or "open",
                  self.settings.get("general.org_name")]
        preview = self._fmt(self.settings.get("conversation.msg_consent"), cand)
        try:
            pid = self.wa.send_template(cand["phone"], self.settings.get("whatsapp.invite_template"),
                                        self.settings.get("whatsapp.invite_template_lang"), params)
            self._log_message(cand["id"], "out", "template", preview, pid, "sent")
            self._update(cand["id"], last_outbound_at=now_iso(), invited_at=cand.get("invited_at") or now_iso())
            return True, None
        except WhatsAppError as exc:
            self._log_message(cand["id"], "out", "template", preview, None, "failed", str(exc)[:300])
            return False, str(exc)

    # ------------------------------------------------------------------ public views
    def view(self, cand: dict, include_phone: bool = True) -> dict[str, Any]:
        answers = self._answers(cand["id"])
        qs = cand["questions"]
        docs = self.db.query("SELECT * FROM documents WHERE candidate_id = ? ORDER BY id", (cand["id"],))
        return {
            "id": cand["public_id"],
            "externalRef": cand["external_ref"],
            "profileCode": cand["profile_code"],
            "positionCode": cand["position_code"],
            "positionTitle": cand["position_title"],
            "recruiter": cand["recruiter"],
            "name": cand["name"],
            "email": cand["email"],
            "phone": cand["phone"] if include_phone else None,
            "phoneMasked": f"****{cand['phone_last4']}",
            "language": cand["language"],
            "status": cand["status"],
            "conversationState": cand["state"],
            "invitedAt": cand["invited_at"],
            "consentAt": cand["consent_at"],
            "completedAt": cand["completed_at"],
            "lastInboundAt": cand["last_inbound_at"],
            "updatedAt": cand["updated_at"],
            "progress": {"answered": sum(1 for q in qs if q["key"] in answers), "total": len(qs)},
            "answers": [
                {"key": q["key"], "type": q["type"], "question": q.get("prompt_en"),
                 "value": answers.get(q["key"]),
                 "display": display_value(q, answers[q["key"]]) if q["key"] in answers else None}
                for q in qs
            ],
            "documents": [
                {"id": d["public_id"], "questionKey": d["question_key"], "fileName": d["file_name"],
                 "mimeType": d["mime_type"], "sizeBytes": d["size_bytes"], "sha256": d["sha256"],
                 "receivedAt": d["created_at"],
                 "downloadPath": f"/api/v1/candidates/{cand['public_id']}/documents/{d['public_id']}"}
                for d in docs
            ],
        }

    def list_candidates(self, status: str | None, since: str | None, page: int, size: int) -> dict[str, Any]:
        where, params = [], []
        if status:
            where.append("status = ?")
            params.append(status)
        if since:
            where.append("updated_at >= ?")
            params.append(since)
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        total = self.db.one(f"SELECT COUNT(*) AS n FROM candidates {clause}", tuple(params))["n"]
        rows = self.db.query(f"SELECT id FROM candidates {clause} ORDER BY updated_at DESC, id DESC LIMIT ? OFFSET ?",
                             (*params, size, page * size))
        content = [self.view(self._row(r["id"])) for r in rows]
        pages = (total + size - 1) // size if size else 0
        return {"content": content, "totalElements": total, "totalPages": pages, "page": page, "size": size,
                "first": page == 0, "last": page >= pages - 1}

    # ------------------------------------------------------------------ invitation
    def invite(self, data: dict[str, Any], actor: str) -> tuple[dict, bool]:
        """Create (or return the existing) conversation. Returns (candidate view, created)."""
        try:
            phone = normalise_phone(data["phone"], self.settings.get("general.default_country_code"))
        except Invalid as exc:
            raise ServiceError(str(exc), 400) from exc
        phone_hash = self.crypto.lookup_hash(phone)
        existing = self.db.one("SELECT id, status, phone_hash FROM candidates WHERE external_ref = ?",
                               (data["externalRef"],))
        if self.db.one("SELECT 1 FROM candidates WHERE phone_hash = ? AND status = 'opted_out'", (phone_hash,)):
            raise ServiceError("this phone number opted out of WhatsApp messages", 409)
        if existing and existing["status"] in ACTIVE and existing["phone_hash"] == phone_hash:
            return self.view(self._row(existing["id"])), False
        other = self.db.one("SELECT public_id FROM candidates WHERE phone_hash = ? AND status IN (?,?,?) "
                            "AND external_ref <> ?", (phone_hash, *ACTIVE, data["externalRef"]))
        if other:
            raise ServiceError(f"this phone number already has an active conversation ({other['public_id']})", 409)
        if existing:
            if not data.get("restart"):
                raise ServiceError("a conversation for this externalRef already exists; send restart=true to start again", 409)
            self.db.execute("DELETE FROM candidates WHERE id = ?", (existing["id"],))

        configured = self.settings.questions()
        wanted = data.get("questions")
        if wanted:
            unknown = set(wanted) - {q["key"] for q in configured}
            if unknown:
                raise ServiceError(f"unknown question keys: {', '.join(sorted(unknown))}", 400)
            configured = [q for q in configured if q["key"] in wanted]
        if not configured:
            raise ServiceError("no questions are enabled", 400)

        now = now_iso()
        public_id = "cand_" + uuid.uuid4().hex[:20]
        with self.db.connect() as conn:
            cur = conn.execute(
                "INSERT INTO candidates(public_id, external_ref, phone_hash, phone_enc, phone_last4, name_enc, email_enc, "
                "position_code, position_title, profile_code, recruiter, language, status, state, question_keys, "
                "expires_at, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (public_id, data["externalRef"], phone_hash, self.crypto.encrypt(phone), phone[-4:],
                 self.crypto.encrypt(data.get("name")), self.crypto.encrypt(data.get("email")),
                 data.get("positionCode"), data.get("positionTitle"), data.get("profileCode"), data.get("recruiter"),
                 data.get("language") or "en", "invited", "awaiting_consent",
                 json.dumps(configured, ensure_ascii=False),
                 (utcnow() + timedelta(days=self.settings.get("conversation.expiry_days"))).isoformat(timespec="seconds"),
                 actor, now, now))
            cid = cur.lastrowid
        cand = self._row(cid)
        ok, err = self._send_invite(cand)
        if not ok:
            self._update(cid, status="invite_failed")
            self.enqueue_event("candidate.invite_failed", cid)
        self.db.audit(actor, "candidate.invite", public_id, {"externalRef": data["externalRef"], "sent": ok, "error": err})
        return self.view(self._row(cid)), True

    def resend(self, public_id: str, actor: str) -> dict:
        cand = self.get_by_public_id(public_id)
        if cand["status"] not in ACTIVE:
            raise ServiceError(f"cannot resend: conversation is {cand['status']}", 409)
        if cand["state"] == "awaiting_consent":
            ok, err = self._send_invite(cand)
        else:
            ok, err = self._send(cand, self._question_text(cand, self._current(cand))), None
        if ok and cand["status"] == "invite_failed":
            self._update(cand["id"], status="invited")
        self.db.audit(actor, "candidate.resend", public_id, {"sent": ok, "error": err})
        if not ok:
            raise ServiceError(f"WhatsApp send failed: {err or 'see message log'}", 502)
        return self.view(self._row(cand["id"]))

    def cancel(self, public_id: str, actor: str, reason: str | None) -> dict:
        cand = self.get_by_public_id(public_id)
        if cand["status"] in TERMINAL:
            raise ServiceError(f"conversation is already {cand['status']}", 409)
        self._update(cand["id"], status="cancelled", state="done")
        self.db.audit(actor, "candidate.cancel", public_id, {"reason": reason})
        return self.view(self._row(cand["id"]))

    def erase(self, public_id: str, actor: str) -> None:
        cand = self.get_by_public_id(public_id)
        self._delete_candidate(cand["id"])
        self.db.audit(actor, "candidate.erase", public_id)

    def _delete_candidate(self, candidate_id: int) -> None:
        for d in self.db.query("SELECT storage_path FROM documents WHERE candidate_id = ?", (candidate_id,)):
            try:
                (self.uploads_dir / d["storage_path"]).unlink(missing_ok=True)
            except OSError:
                log.warning("could not delete document file %s", d["storage_path"])
        self.db.execute("DELETE FROM candidates WHERE id = ?", (candidate_id,))

    # ------------------------------------------------------------------ documents
    def store_document(self, cand: dict, question_key: str | None, data: bytes, mime: str, file_name: str) -> dict:
        max_bytes = self.settings.get("whatsapp.max_media_mb") * 1024 * 1024
        trusted_mime = check_document(data, mime, max_bytes)
        public_id = "doc_" + uuid.uuid4().hex[:20]
        safe_name = "".join(c for c in (file_name or "document") if c.isalnum() or c in "._- ")[:120] or "document"
        storage = f"{public_id}.bin"
        (self.uploads_dir / storage).write_bytes(self.crypto.encrypt_bytes(data))
        self.db.execute(
            "INSERT INTO documents(public_id, candidate_id, question_key, file_name, mime_type, size_bytes, sha256, "
            "storage_path, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (public_id, cand["id"], question_key, safe_name, trusted_mime, len(data), hashlib.sha256(data).hexdigest(),
             storage, now_iso()))
        return {"documentId": public_id, "file_name": safe_name, "mimeType": trusted_mime, "sizeBytes": len(data)}

    def read_document(self, cand_public_id: str, doc_public_id: str) -> tuple[bytes, str, str]:
        cand = self.get_by_public_id(cand_public_id)
        d = self.db.one("SELECT * FROM documents WHERE public_id = ? AND candidate_id = ?", (doc_public_id, cand["id"]))
        if d is None:
            raise ServiceError("document not found", 404)
        data = self.crypto.decrypt_bytes((self.uploads_dir / d["storage_path"]).read_bytes())
        return data, d["mime_type"], d["file_name"]

    # ------------------------------------------------------------------ conversation
    def _question_text(self, cand: dict, q: dict | None) -> str:
        if q is None:
            return self._summary(cand)
        qs = cand["questions"]
        idx = next(i for i, x in enumerate(qs) if x["key"] == q["key"]) + 1
        prompt = q.get("prompt_ar") if cand["language"] == "ar" and q.get("prompt_ar") else q.get("prompt_en")
        if q["type"] == "choice" and q.get("choices"):
            prompt += "\n" + "\n".join(f"{i}. {c}" for i, c in enumerate(q["choices"], 1))
        suffix = "" if q.get("required", True) else " (optional - reply SKIP)"
        return f"({idx}/{len(qs)}) {prompt}{suffix}"

    def _current(self, cand: dict) -> dict | None:
        key = cand["current_question"]
        return next((q for q in cand["questions"] if q["key"] == key), None)

    def _next_after(self, cand: dict, key: str | None) -> dict | None:
        """Next question after `key` that has no answer yet (required or not previously skipped)."""
        qs = cand["questions"]
        start = 0 if key is None else next(i for i, q in enumerate(qs) if q["key"] == key) + 1
        return qs[start] if start < len(qs) else None

    def _summary(self, cand: dict) -> str:
        answers = self._answers(cand["id"])
        lines = ["Please check your details:"]
        for i, q in enumerate(cand["questions"], 1):
            label = q["key"].replace("_", " ").capitalize()
            value = display_value(q, answers[q["key"]]) if q["key"] in answers else "-"
            lines.append(f"{i}. {label}: {value}")
        lines.append("\nReply YES to submit, or the number of an item to change it.")
        return "\n".join(lines)

    def _ask(self, cand: dict, q: dict | None, prefix: str | None = None) -> None:
        if q is None:
            self._update(cand["id"], state="reviewing", current_question=None, retries=0)
            text = self._summary(cand)
        else:
            self._update(cand["id"], current_question=q["key"], retries=0)
            text = self._question_text(cand, q)
        self._send(cand, f"{prefix}\n\n{text}" if prefix else text)

    def _complete(self, cand: dict) -> None:
        answers = self._answers(cand["id"])
        fields: dict[str, Any] = {"status": "completed", "state": "done", "completed_at": now_iso(), "current_question": None}
        if answers.get("full_name"):
            fields["name_enc"] = self.crypto.encrypt(answers["full_name"])
        if answers.get("email"):
            fields["email_enc"] = self.crypto.encrypt(answers["email"])
        self._update(cand["id"], **fields)
        cand = self._row(cand["id"])
        self.enqueue_event("candidate.data_collected", cand["id"])
        self._send(cand, self._fmt(self.settings.get("conversation.msg_completed"), cand))
        self.db.audit("whatsapp", "candidate.completed", cand["public_id"])

    def _opt_out(self, cand: dict) -> None:
        self._update(cand["id"], status="opted_out", state="done")
        self.enqueue_event("candidate.opted_out", cand["id"])
        self._send(cand, self._fmt(self.settings.get("conversation.msg_opted_out"), cand))
        self.db.audit("whatsapp", "candidate.opted_out", cand["public_id"])

    def handle_inbound(self, msg: Inbound) -> None:
        try:
            phone = normalise_phone("+" + msg.from_phone.lstrip("+"), "")
        except Invalid:
            log.warning("ignoring message from invalid number")
            return
        phone_hash = self.crypto.lookup_hash(phone)
        with self._lock(phone_hash):
            row = self.db.one("SELECT id FROM candidates WHERE phone_hash = ? ORDER BY "
                              "CASE WHEN status IN ('invited','invite_failed','in_progress') THEN 0 ELSE 1 END, id DESC",
                              (phone_hash,))
            cand = self._row(row["id"]) if row else None
            body = msg.text or (f"[{msg.kind}: {msg.file_name}]" if msg.media_id or msg.media_bytes else "")
            try:
                self._log_message(cand["id"] if cand else None, "in", msg.kind, body, msg.provider_id, "received")
            except sqlite3.IntegrityError:
                return  # duplicate delivery from Meta
            if cand is None:
                self._reply_unknown(phone)
                return
            self._update(cand["id"], last_inbound_at=now_iso())
            cand = self._row(cand["id"])
            self._dispatch(cand, msg)

    def _reply_unknown(self, phone: str) -> None:
        last = self._unknown_replied.get(phone, 0)
        if time.time() - last < 24 * 3600:
            return
        self._unknown_replied[phone] = time.time()
        try:
            self.wa.send_text(phone, self._fmt(self.settings.get("conversation.msg_unknown")))
        except WhatsAppError as exc:
            log.info("unknown-number reply failed: %s", exc)

    def _dispatch(self, cand: dict, msg: Inbound) -> None:
        text = normalise_text(msg.text or "")
        word = text.lower().strip(".! ")
        if cand["status"] in TERMINAL:
            if cand["status"] == "completed" and word not in STOP_WORDS:
                self._send(cand, "Thank you, we already have your details. Our recruitment team will contact you.")
            return
        if word in STOP_WORDS:
            self._opt_out(cand)
            return
        if word in HELP_WORDS:
            self._send(cand, "Reply to each question with your answer. Commands: BACK (previous question), "
                             "SKIP (optional questions), STOP (opt out).")
            return
        state = cand["state"]
        if state == "awaiting_consent":
            if is_yes(text):
                self._update(cand["id"], status="in_progress", state="asking", consent_at=now_iso())
                self.enqueue_event("candidate.consent_given", cand["id"])
                cand = self._row(cand["id"])
                self._ask(cand, self._next_after(cand, None), prefix=self.settings.get("conversation.msg_start"))
            elif is_no(text):
                self._opt_out(cand)
            else:
                self._send(cand, "Please reply YES to continue or STOP to opt out.")
            return
        if state == "reviewing":
            if is_yes(text) or word in {"confirm", "submit", "تأكيد"}:
                self._complete(cand)
            elif word.isdigit() and 1 <= int(word) <= len(cand["questions"]):
                q = cand["questions"][int(word) - 1]
                self._update(cand["id"], state="editing")
                self._ask(self._row(cand["id"]), q)
            else:
                self._send(cand, self._summary(cand))
            return
        if state in ("asking", "editing"):
            self._answer(cand, msg, text, word)

    def _answer(self, cand: dict, msg: Inbound, text: str, word: str) -> None:
        q = self._current(cand)
        if q is None:
            self._ask(cand, self._next_after(cand, None))
            return
        editing = cand["state"] == "editing"
        if word in BACK_WORDS and not editing:
            qs = cand["questions"]
            idx = next(i for i, x in enumerate(qs) if x["key"] == q["key"])
            self._ask(cand, qs[max(idx - 1, 0)])
            return
        if word in SKIP_WORDS:
            if q.get("required", True):
                self._send(cand, "This question is required. " + self._question_text(cand, q))
                return
            self._advance(cand, q, editing)
            return
        try:
            if q["type"] == "document":
                if not (msg.media_id or msg.media_bytes):
                    raise Invalid("Please send the file as a document attachment (PDF or Word), or reply SKIP."
                                  if not q.get("required", True) else
                                  "Please send the file as a document attachment (PDF or Word).")
                data, mime = (msg.media_bytes, msg.mime_type or "") if msg.media_bytes is not None else \
                    self.wa.download_media(msg.media_id, self.settings.get("whatsapp.max_media_mb") * 1024 * 1024)
                value = self.store_document(cand, q["key"], data, msg.mime_type or mime, msg.file_name or "document")
                self._save_answer(cand["id"], q["key"], value, None)
            else:
                value = parse_answer(q, text)
                self._save_answer(cand["id"], q["key"], value, text)
        except (Invalid, WhatsAppError) as exc:
            retries = cand["retries"] + 1
            if retries >= self.settings.get("conversation.max_retries") and not q.get("required", True):
                self._advance(cand, q, editing, prefix="Let's move on - your recruiter can help with that one later.")
                return
            self._update(cand["id"], retries=retries)
            self._send(cand, f"{exc}\n\n{self._question_text(cand, q)}")
            return
        self._advance(cand, q, editing)

    def _advance(self, cand: dict, q: dict, editing: bool, prefix: str | None = None) -> None:
        cand = self._row(cand["id"])
        if editing:
            self._update(cand["id"], state="reviewing")
            self._ask(self._row(cand["id"]), None, prefix=prefix)
        else:
            self._ask(cand, self._next_after(cand, q["key"]), prefix=prefix)

    # ------------------------------------------------------------------ scheduled work
    def tick(self) -> dict[str, int]:
        """Reminders and expiry. Called by the background worker every minute."""
        now = utcnow()
        reminder_after = timedelta(hours=self.settings.get("conversation.reminder_hours"))
        max_rem = self.settings.get("conversation.max_reminders")
        stats = {"reminded": 0, "expired": 0}
        for r in self.db.query("SELECT id FROM candidates WHERE status IN ('invited','invite_failed','in_progress')"):
            cand = self._row(r["id"])
            with self._lock(cand["phone_hash"]):
                cand = self._row(r["id"])
                if cand["status"] not in ACTIVE:
                    continue
                if (parse_iso(cand["expires_at"]) or now) <= now:
                    self._update(cand["id"], status="expired", state="done")
                    self.enqueue_event("candidate.expired", cand["id"])
                    self.db.audit("system", "candidate.expired", cand["public_id"])
                    stats["expired"] += 1
                    continue
                last_out = parse_iso(cand["last_outbound_at"])
                last_in = parse_iso(cand["last_inbound_at"])
                if cand["reminders_sent"] >= max_rem or last_out is None or now - last_out < reminder_after:
                    continue
                if last_in and last_in > last_out:
                    continue  # waiting on us, not on the candidate
                if cand["state"] == "awaiting_consent":
                    ok, _ = self._send_invite(cand)
                elif last_in and now - last_in < timedelta(hours=23, minutes=30):
                    ok = self._send(cand, "Reminder: " + self._question_text(cand, self._current(cand)))
                else:
                    continue  # outside WhatsApp's 24-hour window
                if ok:
                    self._update(cand["id"], reminders_sent=cand["reminders_sent"] + 1)
                    stats["reminded"] += 1
        return stats

    def purge(self) -> int:
        days = self.settings.get("security.retention_days")
        cutoff = (utcnow() - timedelta(days=days)).isoformat(timespec="seconds")
        rows = self.db.query("SELECT id, public_id FROM candidates WHERE status IN (?,?,?,?) AND updated_at < ?",
                             (*TERMINAL, cutoff))
        for r in rows:
            self._delete_candidate(r["id"])
        if rows:
            self.db.audit("system", "retention.purge", None, {"deleted": len(rows), "olderThanDays": days})
        self.db.execute("DELETE FROM audit_log WHERE at < ?", ((utcnow() - timedelta(days=730)).isoformat(),))
        self.db.execute("DELETE FROM api_nonces WHERE seen_at < ?", (time.time() - 3600,))
        return len(rows)
