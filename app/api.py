"""REST API for the TA Portal (HMAC-signed) and the Meta WhatsApp webhook."""
from __future__ import annotations

import json
import logging
import re
from typing import Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import __version__
from .crypto import constant_time_equals
from .security import client_ip, require_scope
from .service import ServiceError
from .whatsapp import parse_webhook, verify_signature

log = logging.getLogger("mitra.api")
router = APIRouter()

REF_RE = re.compile(r"^[A-Za-z0-9._:/\-]{1,64}$")


def ok(data: Any, message: str = "OK", status: int = 200) -> JSONResponse:
    """TA Portal style envelope: {success, message, data}."""
    return JSONResponse({"success": True, "message": message, "data": data}, status_code=status)


class InviteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    externalRef: str = Field(..., description="TA Portal candidate profile id / code (unique)")
    phone: str = Field(..., min_length=6, max_length=24)
    name: str | None = Field(None, max_length=120)
    email: str | None = Field(None, max_length=200)
    positionCode: str | None = Field(None, max_length=64)
    positionTitle: str | None = Field(None, max_length=160)
    profileCode: str | None = Field(None, max_length=64)
    recruiter: str | None = Field(None, max_length=120)
    language: Literal["en", "ar"] = "en"
    questions: list[str] | None = Field(None, max_length=50)
    restart: bool = False

    @field_validator("externalRef", "positionCode", "profileCode")
    @classmethod
    def _ref(cls, v: str | None) -> str | None:
        if v is not None and not REF_RE.match(v):
            raise ValueError("only letters, digits and . _ : / - are allowed (max 64)")
        return v

    @field_validator("phone")
    @classmethod
    def _phone(cls, v: str) -> str:
        if not re.fullmatch(r"\+?[0-9 ()\-]{6,24}", v):
            raise ValueError("invalid phone number")
        return v


class CancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str | None = Field(None, max_length=300)


def _svc(request: Request):
    return request.app.state.service


def _wrap(fn, *args):
    try:
        return fn(*args)
    except ServiceError as exc:
        return JSONResponse({"success": False, "message": str(exc), "data": None}, status_code=exc.status)


# --------------------------------------------------------------------------- health
@router.get("/api/v1/health", tags=["system"])
def health() -> dict:
    return {"status": "UP", "version": __version__}


# --------------------------------------------------------------------------- candidates
@router.post("/api/v1/candidates", tags=["candidates"])
def invite_candidate(body: InviteRequest, request: Request,
                     caller: dict = Depends(require_scope("candidates:write"))):
    """Start a WhatsApp conversation with a candidate. Idempotent on externalRef."""
    try:
        view, created = _svc(request).invite(body.model_dump(), actor=f"api:{caller['key_id']}")
    except ServiceError as exc:
        return JSONResponse({"success": False, "message": str(exc), "data": None}, status_code=exc.status)
    msg = "Candidate invited on WhatsApp" if created else "Conversation already active"
    if view["status"] == "invite_failed":
        msg = "Candidate created but the WhatsApp invitation failed; it can be resent"
    return ok(view, msg, 201 if created else 200)


@router.get("/api/v1/candidates", tags=["candidates"])
def list_candidates(request: Request,
                    status: Literal["invited", "invite_failed", "in_progress", "completed", "opted_out", "expired",
                                    "cancelled"] | None = None,
                    updatedSince: str | None = Query(None, max_length=40,
                                                     pattern=r"^\d{4}-\d{2}-\d{2}(T[0-9:.+\-Z]*)?$"),
                    page: int = Query(0, ge=0, le=100000), size: int = Query(20, ge=1, le=100),
                    caller: dict = Depends(require_scope("candidates:read"))):
    return ok(_svc(request).list_candidates(status, updatedSince, page, size))


@router.get("/api/v1/candidates/by-ref/{external_ref}", tags=["candidates"])
def get_by_ref(external_ref: str, request: Request, caller: dict = Depends(require_scope("candidates:read"))):
    row = request.app.state.db.one("SELECT public_id FROM candidates WHERE external_ref = ?", (external_ref,))
    if row is None:
        return JSONResponse({"success": False, "message": "candidate not found", "data": None}, status_code=404)
    return _wrap(lambda: ok(_svc(request).view(_svc(request).get_by_public_id(row["public_id"]))))


@router.get("/api/v1/candidates/{public_id}", tags=["candidates"])
def get_candidate(public_id: str, request: Request, caller: dict = Depends(require_scope("candidates:read"))):
    return _wrap(lambda: ok(_svc(request).view(_svc(request).get_by_public_id(public_id))))


@router.post("/api/v1/candidates/{public_id}/resend", tags=["candidates"])
def resend(public_id: str, request: Request, caller: dict = Depends(require_scope("candidates:write"))):
    return _wrap(lambda: ok(_svc(request).resend(public_id, f"api:{caller['key_id']}"), "Message resent"))


@router.post("/api/v1/candidates/{public_id}/cancel", tags=["candidates"])
def cancel(public_id: str, request: Request, body: CancelRequest | None = None,
           caller: dict = Depends(require_scope("candidates:write"))):
    reason = body.reason if body else None
    return _wrap(lambda: ok(_svc(request).cancel(public_id, f"api:{caller['key_id']}", reason), "Conversation cancelled"))


@router.delete("/api/v1/candidates/{public_id}", tags=["candidates"])
def erase(public_id: str, request: Request, caller: dict = Depends(require_scope("candidates:write"))):
    """Permanently delete the candidate's data held by MITRA (right to erasure)."""
    def run():
        _svc(request).erase(public_id, f"api:{caller['key_id']}")
        return ok(None, "Candidate data erased")
    return _wrap(run)


@router.get("/api/v1/candidates/{public_id}/documents/{doc_id}", tags=["candidates"])
def download_document(public_id: str, doc_id: str, request: Request,
                      caller: dict = Depends(require_scope("candidates:read"))):
    def run():
        data, mime, name = _svc(request).read_document(public_id, doc_id)
        request.app.state.db.audit(f"api:{caller['key_id']}", "document.download", doc_id, None, caller["ip"])
        safe = re.sub(r"[^A-Za-z0-9._ -]", "_", name)
        return Response(data, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{safe}"'})
    return _wrap(run)


@router.get("/api/v1/questions", tags=["configuration"])
def questions(request: Request, caller: dict = Depends(require_scope("candidates:read"))):
    """The question set MITRA asks (keys are used in answers and in invite 'questions')."""
    return ok([{k: q.get(k) for k in ("key", "type", "required", "prompt_en", "prompt_ar", "choices")}
               for q in request.app.state.settings.questions()])


# --------------------------------------------------------------------------- WhatsApp webhook
@router.get("/webhooks/whatsapp", include_in_schema=False)
def whatsapp_verify(request: Request):
    p = request.query_params
    expected = request.app.state.settings.get("whatsapp.verify_token") or ""
    token = p.get("hub.verify_token") or ""
    if p.get("hub.mode") == "subscribe" and expected and constant_time_equals(token, expected):
        challenge = p.get("hub.challenge", "")
        if re.fullmatch(r"[A-Za-z0-9_\-]{1,128}", challenge):
            return PlainTextResponse(challenge)
    return PlainTextResponse("forbidden", status_code=403)


@router.post("/webhooks/whatsapp", include_in_schema=False)
async def whatsapp_webhook(request: Request, background: BackgroundTasks):
    state = request.app.state
    ip = client_ip(request, state.config.trust_proxy)
    if not state.limiter.allow(f"wa:{ip}", 600, 60):
        return PlainTextResponse("slow down", status_code=429)
    body = await request.body()
    if not verify_signature(state.settings.get("whatsapp.app_secret") or "", body,
                            request.headers.get("x-hub-signature-256")):
        state.db.audit("whatsapp", "webhook.bad_signature", None, None, ip)
        return PlainTextResponse("invalid signature", status_code=401)
    try:
        payload = json.loads(body)
    except ValueError:
        return PlainTextResponse("bad json", status_code=400)
    messages, statuses = parse_webhook(payload)
    for m in messages:
        background.add_task(_process_inbound, state.service, m)
    for s in statuses:
        if s.get("status") == "failed" and s.get("id"):
            errors = s.get("errors") or [{}]
            state.db.execute("UPDATE messages SET status='failed', error=? WHERE provider_id=? AND direction='out'",
                             (str(errors[0].get("title") or errors[0].get("message"))[:300], s["id"]))
        elif s.get("id") and s.get("status") in ("delivered", "read"):
            state.db.execute("UPDATE messages SET status=? WHERE provider_id=? AND direction='out'",
                             (s["status"], s["id"]))
    return PlainTextResponse("ok")


def _process_inbound(service, message) -> None:
    try:
        service.handle_inbound(message)
    except Exception:  # never let one bad message break the worker
        log.exception("failed to process inbound WhatsApp message")
