"""Admin console: login, first-run setup and every MITRA configuration screen."""
from __future__ import annotations

import json
import re
import uuid
from datetime import timedelta
from pathlib import Path

from fastapi import APIRouter, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from . import __version__
from .crypto import constant_time_equals, hash_password, password_problems, verify_password
from .db import now_iso, parse_iso, utcnow
from .security import SCOPES, client_ip, ip_allowed, validate_allowlist
from .service import ServiceError
from .settings_store import DEFINITIONS, QUESTION_TYPES
from .whatsapp import Inbound

router = APIRouter(prefix="/admin", include_in_schema=False)
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
templates.env.globals["version"] = __version__

GROUPS = {
    "general": "General",
    "whatsapp": "WhatsApp",
    "ta": "TA Portal",
    "conversation": "Messages & timing",
    "security": "Security",
}
MAX_FAILED_LOGINS = 5
LOCK_MINUTES = 15


class LoginRequired(Exception):
    pass


class Forbidden(Exception):
    pass


# --------------------------------------------------------------------------- helpers
def _state(request: Request):
    return request.app.state


def _ip(request: Request) -> str:
    return client_ip(request, _state(request).config.trust_proxy)


def _check_ip(request: Request) -> None:
    if not ip_allowed(_ip(request), _state(request).settings.get("security.admin_ip_allowlist")):
        raise Forbidden()


def _session(request: Request) -> dict:
    _check_ip(request)
    sess = _state(request).sessions.load(request)
    if sess is None:
        raise LoginRequired()
    return sess


async def _form(request: Request, sess: dict) -> dict:
    """Parse a POSTed form and enforce CSRF + same-origin."""
    origin = request.headers.get("origin")
    if origin and origin != "null":
        host = request.headers.get("host", "")
        if re.sub(r"^https?://", "", origin) != host:
            raise Forbidden()
    form = await request.form()
    token = str(form.get("csrf_token", ""))
    if not token or not constant_time_equals(token, sess["csrf_token"]):
        raise Forbidden()
    return form


_flashes: dict[str, tuple[str, str]] = {}


def flash(sess: dict, kind: str, message: str) -> None:
    _flashes[sess["id_hash"]] = (kind, message)


def render(request: Request, name: str, sess: dict | None, **ctx) -> HTMLResponse:
    fl = _flashes.pop(sess["id_hash"], None) if sess else None
    ctx.update(request=request, sess=sess, flash=fl, groups=GROUPS,
               simulate=_state(request).settings.get("whatsapp.mode") != "live")
    return templates.TemplateResponse(request, name, ctx)


def back(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _actor(sess: dict) -> str:
    return f"admin:{sess['username']}"


def setup_needed(request: Request) -> bool:
    return _state(request).db.one("SELECT COUNT(*) AS n FROM admin_users")["n"] == 0


# --------------------------------------------------------------------------- setup & login
@router.get("/setup")
def setup_page(request: Request):
    _check_ip(request)
    if not setup_needed(request):
        return back("/admin/login")
    return render(request, "setup.html", None, error=None, setup_file=str(_state(request).setup_code_file))


@router.post("/setup")
async def setup_submit(request: Request):
    _check_ip(request)
    st = _state(request)
    if not setup_needed(request):
        return back("/admin/login")
    if not st.limiter.allow(f"setup:{_ip(request)}", 10, 600):
        return render(request, "setup.html", None, error="Too many attempts. Wait a few minutes.",
                      setup_file=str(st.setup_code_file))
    form = await request.form()
    code, username = str(form.get("setup_code", "")).strip(), str(form.get("username", "")).strip()
    password, confirm = str(form.get("password", "")), str(form.get("confirm", ""))
    error = None
    if not st.setup_code or not constant_time_equals(code, st.setup_code):
        error = "The setup code is not correct. Open the setup code file shown below."
    elif not re.fullmatch(r"[A-Za-z0-9._\-]{3,40}", username):
        error = "User name: 3-40 letters, digits, dot, dash or underscore."
    elif password != confirm:
        error = "The two passwords are different."
    elif problems := password_problems(password):
        error = "Password needs " + ", ".join(problems) + "."
    if error:
        return render(request, "setup.html", None, error=error, setup_file=str(st.setup_code_file))
    now = now_iso()
    st.db.execute("INSERT INTO admin_users(username, password_hash, password_changed_at, created_at) VALUES (?,?,?,?)",
                  (username, hash_password(password), now, now))
    st.db.audit(f"admin:{username}", "admin.setup", username, None, _ip(request))
    st.consume_setup_code()
    return back("/admin/login?created=1")


@router.get("/login")
def login_page(request: Request, created: int = 0):
    _check_ip(request)
    if setup_needed(request):
        return back("/admin/setup")
    if _state(request).sessions.load(request):
        return back("/admin")
    return render(request, "login.html", None, error=None, created=bool(created))


@router.post("/login")
async def login_submit(request: Request):
    _check_ip(request)
    st = _state(request)
    ip = _ip(request)
    form = await request.form()
    username = str(form.get("username", "")).strip()[:40]
    password = str(form.get("password", ""))[:200]
    generic = "Wrong user name or password."
    if not st.limiter.allow(f"login:{ip}", 10, 300):
        return render(request, "login.html", None, error="Too many attempts. Please wait 5 minutes.", created=False)
    user = st.db.one("SELECT * FROM admin_users WHERE username = ?", (username,))
    if user is None:
        verify_password(password, "scrypt$32768$8$1$00$00")  # equalise timing
        st.db.audit(f"admin:{username}", "admin.login_failed", None, "unknown user", ip)
        return render(request, "login.html", None, error=generic, created=False)
    locked = parse_iso(user["locked_until"])
    if locked and locked > utcnow():
        st.db.audit(f"admin:{username}", "admin.login_locked", None, None, ip)
        return render(request, "login.html", None, created=False,
                      error=f"Account locked after {MAX_FAILED_LOGINS} failed attempts. Try again in {LOCK_MINUTES} minutes.")
    if not user["is_active"] or not verify_password(password, user["password_hash"]):
        attempts = user["failed_attempts"] + 1
        lock = (utcnow() + timedelta(minutes=LOCK_MINUTES)).isoformat() if attempts >= MAX_FAILED_LOGINS else None
        st.db.execute("UPDATE admin_users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                      (0 if lock else attempts, lock, user["id"]))
        st.db.audit(f"admin:{username}", "admin.login_failed", None, None, ip)
        return render(request, "login.html", None, error=generic, created=False)
    st.db.execute("UPDATE admin_users SET failed_attempts = 0, locked_until = NULL, last_login_at = ? WHERE id = ?",
                  (now_iso(), user["id"]))
    st.db.audit(f"admin:{username}", "admin.login", None, None, ip)
    resp = back("/admin")
    st.sessions.create(resp, user["id"], ip, request.headers.get("user-agent", ""))
    return resp


@router.post("/logout")
async def logout(request: Request):
    sess = _session(request)
    await _form(request, sess)
    resp = back("/admin/login")
    _state(request).sessions.destroy(request, resp)
    _state(request).db.audit(_actor(sess), "admin.logout", None, None, _ip(request))
    return resp


# --------------------------------------------------------------------------- dashboard
@router.get("")
@router.get("/")
def dashboard(request: Request):
    sess = _session(request)
    st = _state(request)
    counts = {r["status"]: r["n"] for r in st.db.query("SELECT status, COUNT(*) AS n FROM candidates GROUP BY status")}
    outbox = {r["status"]: r["n"] for r in st.db.query("SELECT status, COUNT(*) AS n FROM outbox GROUP BY status")}
    s = st.settings
    checklist = [
        ("Admin account created", True, "/admin/account"),
        ("WhatsApp in live mode", s.get("whatsapp.mode") == "live", "/admin/settings/whatsapp"),
        ("WhatsApp phone number ID and token set",
         bool(s.get("whatsapp.phone_number_id")) and s.is_set("whatsapp.access_token"), "/admin/settings/whatsapp"),
        ("WhatsApp app secret set (webhook signatures)", s.is_set("whatsapp.app_secret"), "/admin/settings/whatsapp"),
        ("TA Portal delivery switched on", bool(s.get("ta.enabled")), "/admin/settings/ta"),
        ("API key created for the TA Portal",
         st.db.one("SELECT COUNT(*) AS n FROM api_clients WHERE is_active = 1")["n"] > 0, "/admin/api-clients"),
        ("HTTPS cookies enabled (MITRA_COOKIE_SECURE=true)", st.config.cookie_secure, None),
    ]
    recent = [st.service.view(st.service._row(r["id"]), include_phone=False)
              for r in st.db.query("SELECT id FROM candidates ORDER BY updated_at DESC LIMIT 8")]
    base = (s.get("general.public_base_url") or str(request.base_url)).rstrip("/")
    return render(request, "dashboard.html", sess, counts=counts, outbox=outbox, checklist=checklist, recent=recent,
                  webhook_url=f"{base}/webhooks/whatsapp", api_base=f"{base}/api/v1")


# --------------------------------------------------------------------------- settings
@router.get("/settings/{group}")
def settings_page(request: Request, group: str):
    sess = _session(request)
    if group not in GROUPS:
        return back("/admin")
    s = _state(request).settings
    fields = []
    for d in s.by_group(group):
        fields.append({"d": d, "value": None if d.kind == "secret" else s.get(d.key), "is_set": s.is_set(d.key)})
    reveal = {}
    if group == "whatsapp":
        reveal["whatsapp.verify_token"] = s.get("whatsapp.verify_token")
    if group == "ta":
        reveal["ta.hmac_secret"] = s.get("ta.hmac_secret")
    base = (s.get("general.public_base_url") or str(request.base_url)).rstrip("/")
    return render(request, "settings.html", sess, group=group, title=GROUPS[group], fields=fields, reveal=reveal,
                  webhook_url=f"{base}/webhooks/whatsapp")


@router.post("/settings/{group}")
async def settings_save(request: Request, group: str):
    sess = _session(request)
    form = await _form(request, sess)
    st = _state(request)
    if group not in GROUPS:
        return back("/admin")
    changed, errors = [], []
    for d in st.settings.by_group(group):
        if d.kind == "secret":
            value = str(form.get(d.key, ""))
            if form.get(f"{d.key}__clear"):
                st.settings.set(d.key, "", _actor(sess))
                changed.append(d.key)
            elif value.strip():
                st.settings.set(d.key, value.strip(), _actor(sess))
                changed.append(d.key)
            continue
        if d.kind == "bool":
            value = form.get(d.key) == "on"
        else:
            value = str(form.get(d.key, "")).strip()
            if d.key == "security.admin_ip_allowlist":
                try:
                    value = validate_allowlist(value)
                except ValueError:
                    errors.append(f"{d.label}: invalid IP or CIDR")
                    continue
                if value and not ip_allowed(_ip(request), value):
                    errors.append(f"{d.label}: your own IP ({_ip(request)}) must be in the list")
                    continue
            if d.key in ("ta.base_url", "general.public_base_url") and value and not re.match(r"^https?://[^\s]+$", value):
                errors.append(f"{d.label}: must start with http:// or https://")
                continue
            if d.key in ("ta.events_path", "ta.login_path") and not value.startswith("/"):
                errors.append(f"{d.label}: must start with /")
                continue
            if d.key == "general.default_country_code" and not re.fullmatch(r"\d{1,4}", value):
                errors.append(f"{d.label}: 1-4 digits")
                continue
        try:
            if st.settings.get(d.key) != (int(value) if d.kind == "int" and str(value).lstrip("-").isdigit() else value):
                st.settings.set(d.key, value, _actor(sess))
                changed.append(d.key)
        except ValueError as exc:
            errors.append(str(exc))
    if changed:
        st.db.audit(_actor(sess), "settings.update", group, {"keys": changed}, _ip(request))
    if errors:
        flash(sess, "error", " | ".join(errors))
    else:
        flash(sess, "ok", f"Saved ({len(changed)} change{'s' if len(changed) != 1 else ''}).")
    return back(f"/admin/settings/{group}")


@router.post("/settings/{group}/regenerate")
async def regenerate_secret(request: Request, group: str):
    sess = _session(request)
    form = await _form(request, sess)
    key = str(form.get("key", ""))
    d = DEFINITIONS.get(key)
    if d is None or not d.generate or d.group != group:
        return back(f"/admin/settings/{group}")
    import secrets as _secrets
    _state(request).settings.set(key, _secrets.token_urlsafe(32), _actor(sess))
    _state(request).db.audit(_actor(sess), "settings.regenerate", key, None, _ip(request))
    flash(sess, "ok", f"New value generated for '{d.label}'. Update the other side too.")
    return back(f"/admin/settings/{group}")


@router.post("/test/{target}")
async def test_connection(request: Request, target: str):
    sess = _session(request)
    await _form(request, sess)
    st = _state(request)
    if target == "whatsapp":
        good, msg = st.wa.check()
        dest = "/admin/settings/whatsapp"
    elif target == "ta":
        good, msg = st.ta.test_connection()
        dest = "/admin/settings/ta"
    else:
        return back("/admin")
    st.db.audit(_actor(sess), f"test.{target}", None, {"ok": good}, _ip(request))
    flash(sess, "ok" if good else "error", msg)
    return back(dest)


# --------------------------------------------------------------------------- questions
@router.get("/questions")
def questions_page(request: Request):
    sess = _session(request)
    qs = _state(request).settings.questions(enabled_only=False)
    return render(request, "questions.html", sess, questions=qs, types=QUESTION_TYPES)


@router.post("/questions")
async def questions_save(request: Request):
    sess = _session(request)
    form = await _form(request, sess)
    rows = []
    keys = form.getlist("key")
    for i, raw_key in enumerate(keys):
        key = str(raw_key).strip().lower()
        if not key:
            continue
        if form.get(f"delete_{i}") == "on":
            continue
        if not re.fullmatch(r"[a-z][a-z0-9_]{1,40}", key):
            flash(sess, "error", f"Invalid key '{key}': use lower-case letters, digits and _.")
            return back("/admin/questions")
        qtype = str(form.get(f"type_{i}", "text"))
        if qtype not in QUESTION_TYPES:
            qtype = "text"
        q = {"key": key, "type": qtype, "required": form.get(f"required_{i}") == "on",
             "enabled": form.get(f"enabled_{i}") == "on",
             "prompt_en": str(form.get(f"prompt_en_{i}", "")).strip()[:1000],
             "prompt_ar": str(form.get(f"prompt_ar_{i}", "")).strip()[:1000]}
        if not q["prompt_en"]:
            flash(sess, "error", f"Question '{key}' needs an English prompt.")
            return back("/admin/questions")
        for bound in ("min", "max"):
            v = str(form.get(f"{bound}_{i}", "")).strip()
            if v:
                try:
                    q[bound] = float(v) if "." in v else int(v)
                except ValueError:
                    pass
        choices = [c.strip() for c in str(form.get(f"choices_{i}", "")).split("|") if c.strip()]
        if qtype == "choice":
            if len(choices) < 2:
                flash(sess, "error", f"Question '{key}' (choice) needs at least two choices separated by |.")
                return back("/admin/questions")
            q["choices"] = choices[:20]
        if qtype == "date":
            q["future_only"] = form.get(f"future_only_{i}") == "on"
        try:
            q["order"] = int(str(form.get(f"order_{i}", i)).strip() or i)
        except ValueError:
            q["order"] = i
        rows.append(q)
    if len({q["key"] for q in rows}) != len(rows):
        flash(sess, "error", "Question keys must be unique.")
        return back("/admin/questions")
    rows.sort(key=lambda q: q.pop("order"))
    if not any(q["enabled"] for q in rows):
        flash(sess, "error", "At least one question must be enabled.")
        return back("/admin/questions")
    _state(request).settings.set("conversation.questions", rows, _actor(sess))
    _state(request).db.audit(_actor(sess), "questions.update", None, {"count": len(rows)}, _ip(request))
    flash(sess, "ok", "Questions saved. New conversations use them; running ones keep their original questions.")
    return back("/admin/questions")


@router.post("/questions/reset")
async def questions_reset(request: Request):
    sess = _session(request)
    await _form(request, sess)
    from .settings_store import DEFAULT_QUESTIONS
    _state(request).settings.set("conversation.questions", DEFAULT_QUESTIONS, _actor(sess))
    _state(request).db.audit(_actor(sess), "questions.reset", None, None, _ip(request))
    flash(sess, "ok", "Questions reset to the defaults.")
    return back("/admin/questions")


# --------------------------------------------------------------------------- API clients
@router.get("/api-clients")
def api_clients_page(request: Request):
    sess = _session(request)
    rows = _state(request).db.query("SELECT * FROM api_clients ORDER BY is_active DESC, id DESC")
    base = (_state(request).settings.get("general.public_base_url") or str(request.base_url)).rstrip("/")
    return render(request, "api_clients.html", sess, clients=rows, scopes=SCOPES, new_secret=None,
                  api_base=f"{base}/api/v1")


@router.post("/api-clients")
async def api_clients_create(request: Request):
    sess = _session(request)
    form = await _form(request, sess)
    name = str(form.get("name", "")).strip()[:80]
    scopes = [str(s) for s in form.getlist("scopes")]
    st = _state(request)
    if not name:
        flash(sess, "error", "Give the key a name, e.g. 'TA Portal production'.")
        return back("/admin/api-clients")
    try:
        key_id, secret = st.api_auth.create_client(name, scopes, str(form.get("ip_allowlist", "")), _actor(sess))
    except ValueError as exc:
        flash(sess, "error", str(exc) if "scope" in str(exc) else "IP allowlist: invalid IP or CIDR.")
        return back("/admin/api-clients")
    rows = st.db.query("SELECT * FROM api_clients ORDER BY is_active DESC, id DESC")
    base = (st.settings.get("general.public_base_url") or str(request.base_url)).rstrip("/")
    return render(request, "api_clients.html", sess, clients=rows, scopes=SCOPES,
                  new_secret={"key_id": key_id, "secret": secret, "name": name}, api_base=f"{base}/api/v1")


@router.post("/api-clients/{client_id}/revoke")
async def api_clients_revoke(request: Request, client_id: int):
    sess = _session(request)
    await _form(request, sess)
    st = _state(request)
    row = st.db.one("SELECT key_id FROM api_clients WHERE id = ?", (client_id,))
    if row:
        st.db.execute("UPDATE api_clients SET is_active = 0, revoked_at = ? WHERE id = ?", (now_iso(), client_id))
        st.db.audit(_actor(sess), "api_client.revoke", row["key_id"], None, _ip(request))
        flash(sess, "ok", f"Key {row['key_id']} revoked. Requests signed with it are now rejected.")
    return back("/admin/api-clients")


# --------------------------------------------------------------------------- candidates
@router.get("/candidates")
def candidates_page(request: Request, status: str = "", page: int = 0):
    sess = _session(request)
    data = _state(request).service.list_candidates(status or None, None, max(page, 0), 25)
    return render(request, "candidates.html", sess, data=data, status=status)


@router.get("/candidates/{public_id}")
def candidate_page(request: Request, public_id: str):
    sess = _session(request)
    st = _state(request)
    try:
        cand = st.service.get_by_public_id(public_id)
    except ServiceError:
        return back("/admin/candidates")
    view = st.service.view(cand)
    msgs = [{"direction": m["direction"], "kind": m["kind"], "status": m["status"], "error": m["error"],
             "at": m["created_at"], "body": st.crypto.decrypt(m["body_enc"]) if m["body_enc"] else ""}
            for m in st.db.query("SELECT * FROM messages WHERE candidate_id = ? ORDER BY id", (cand["id"],))]
    events = st.db.query("SELECT * FROM outbox WHERE candidate_id = ? ORDER BY id", (cand["id"],))
    st.db.audit(_actor(sess), "candidate.view", public_id, None, _ip(request))
    return render(request, "candidate.html", sess, c=view, messages=msgs, events=events)


@router.post("/candidates/{public_id}/{action}")
async def candidate_action(request: Request, public_id: str, action: str):
    sess = _session(request)
    await _form(request, sess)
    svc = _state(request).service
    try:
        if action == "resend":
            svc.resend(public_id, _actor(sess))
            flash(sess, "ok", "Message resent.")
        elif action == "cancel":
            svc.cancel(public_id, _actor(sess), "cancelled from admin console")
            flash(sess, "ok", "Conversation cancelled.")
        elif action == "erase":
            svc.erase(public_id, _actor(sess))
            flash(sess, "ok", "Candidate data erased.")
            return back("/admin/candidates")
    except ServiceError as exc:
        flash(sess, "error", str(exc))
    return back(f"/admin/candidates/{public_id}")


@router.get("/candidates/{public_id}/documents/{doc_id}")
def candidate_document(request: Request, public_id: str, doc_id: str):
    sess = _session(request)
    st = _state(request)
    try:
        data, mime, name = st.service.read_document(public_id, doc_id)
    except ServiceError:
        return back(f"/admin/candidates/{public_id}")
    st.db.audit(_actor(sess), "document.download", doc_id, None, _ip(request))
    safe = re.sub(r"[^A-Za-z0-9._ -]", "_", name)
    return Response(data, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{safe}"'})


# --------------------------------------------------------------------------- simulator
@router.get("/simulator")
def simulator_page(request: Request, cand: str = ""):
    sess = _session(request)
    st = _state(request)
    active = [st.service.view(st.service._row(r["id"]))
              for r in st.db.query("SELECT id FROM candidates ORDER BY updated_at DESC LIMIT 30")]
    selected, msgs = None, []
    if cand:
        try:
            c = st.service.get_by_public_id(cand)
            selected = st.service.view(c)
            msgs = [{"direction": m["direction"], "body": st.crypto.decrypt(m["body_enc"]) if m["body_enc"] else "",
                     "at": m["created_at"], "status": m["status"]}
                    for m in st.db.query("SELECT * FROM messages WHERE candidate_id = ? ORDER BY id", (c["id"],))]
        except ServiceError:
            selected = None
    return render(request, "simulator.html", sess, candidates=active, selected=selected, messages=msgs)


@router.post("/simulator/invite")
async def simulator_invite(request: Request):
    sess = _session(request)
    form = await _form(request, sess)
    st = _state(request)
    data = {"externalRef": str(form.get("externalRef") or f"TEST-{uuid.uuid4().hex[:6].upper()}").strip()[:64],
            "phone": str(form.get("phone", "")).strip(), "name": str(form.get("name", "")).strip()[:120] or None,
            "positionCode": str(form.get("positionCode", "")).strip()[:64] or None,
            "positionTitle": str(form.get("positionTitle", "")).strip()[:160] or None,
            "language": "ar" if form.get("language") == "ar" else "en", "restart": True}
    try:
        view, _ = st.service.invite(data, _actor(sess))
    except ServiceError as exc:
        flash(sess, "error", str(exc))
        return back("/admin/simulator")
    flash(sess, "ok" if view["status"] != "invite_failed" else "error",
          "Invitation sent." if view["status"] != "invite_failed" else "Created, but the WhatsApp invitation failed - see the message log.")
    return back(f"/admin/simulator?cand={view['id']}")


@router.post("/simulator/reply")
async def simulator_reply(request: Request):
    sess = _session(request)
    form = await _form(request, sess)
    st = _state(request)
    if st.settings.get("whatsapp.mode") == "live":
        flash(sess, "error", "The simulator only works in simulate mode.")
        return back("/admin/simulator")
    public_id = str(form.get("cand", ""))
    try:
        cand = st.service.get_by_public_id(public_id)
    except ServiceError:
        return back("/admin/simulator")
    upload = form.get("file")
    inbound = Inbound(provider_id=f"simin-{uuid.uuid4().hex}", from_phone=cand["phone"], kind="text",
                      text=str(form.get("text", ""))[:4000])
    if isinstance(upload, UploadFile) or hasattr(upload, "read"):
        data = await upload.read()
        if data:
            inbound.kind = "document"
            inbound.media_bytes = data
            inbound.mime_type = upload.content_type or "application/octet-stream"
            inbound.file_name = upload.filename or "document"
    st.service.handle_inbound(inbound)
    return back(f"/admin/simulator?cand={public_id}")


# --------------------------------------------------------------------------- outbox & audit
@router.get("/outbox")
def outbox_page(request: Request, status: str = ""):
    sess = _session(request)
    st = _state(request)
    if status:
        rows = st.db.query("SELECT o.*, c.public_id FROM outbox o LEFT JOIN candidates c ON c.id = o.candidate_id "
                           "WHERE o.status = ? ORDER BY o.id DESC LIMIT 200", (status,))
    else:
        rows = st.db.query("SELECT o.*, c.public_id FROM outbox o LEFT JOIN candidates c ON c.id = o.candidate_id "
                           "ORDER BY o.id DESC LIMIT 200")
    return render(request, "outbox.html", sess, rows=rows, status=status, enabled=st.settings.get("ta.enabled"))


@router.post("/outbox/{outbox_id}/retry")
async def outbox_retry(request: Request, outbox_id: int):
    sess = _session(request)
    await _form(request, sess)
    _state(request).ta.retry(outbox_id)
    _state(request).db.audit(_actor(sess), "outbox.retry", str(outbox_id), None, _ip(request))
    flash(sess, "ok", "Event queued for another delivery attempt.")
    return back("/admin/outbox")


@router.get("/outbox/{outbox_id}/preview")
def outbox_preview(request: Request, outbox_id: int):
    sess = _session(request)
    st = _state(request)
    row = st.db.one("SELECT * FROM outbox WHERE id = ?", (outbox_id,))
    if row is None:
        return back("/admin/outbox")
    payload = json.dumps(st.ta.build_event(dict(row)), indent=2, ensure_ascii=False)
    return render(request, "preview.html", sess, row=row, payload=payload)


@router.get("/audit")
def audit_page(request: Request, page: int = 0):
    sess = _session(request)
    rows = _state(request).db.query("SELECT * FROM audit_log ORDER BY id DESC LIMIT 100 OFFSET ?", (max(page, 0) * 100,))
    return render(request, "audit.html", sess, rows=rows, page=max(page, 0))


# --------------------------------------------------------------------------- account & admins
@router.get("/account")
def account_page(request: Request):
    sess = _session(request)
    admins = _state(request).db.query("SELECT id, username, is_active, last_login_at, created_at FROM admin_users ORDER BY id")
    return render(request, "account.html", sess, admins=admins)


@router.post("/account/password")
async def change_password(request: Request):
    sess = _session(request)
    form = await _form(request, sess)
    st = _state(request)
    user = st.db.one("SELECT * FROM admin_users WHERE id = ?", (sess["user_id"],))
    current, new, confirm = str(form.get("current", "")), str(form.get("password", "")), str(form.get("confirm", ""))
    if not verify_password(current, user["password_hash"]):
        flash(sess, "error", "Current password is wrong.")
    elif new != confirm:
        flash(sess, "error", "The two new passwords are different.")
    elif problems := password_problems(new):
        flash(sess, "error", "Password needs " + ", ".join(problems) + ".")
    elif new == current:
        flash(sess, "error", "Choose a password different from the current one.")
    else:
        st.db.execute("UPDATE admin_users SET password_hash = ?, password_changed_at = ? WHERE id = ?",
                      (hash_password(new), now_iso(), user["id"]))
        st.sessions.destroy_all_for(user["id"], keep_hash=sess["id_hash"])
        st.db.audit(_actor(sess), "admin.password_change", None, None, _ip(request))
        flash(sess, "ok", "Password changed. Other sessions were signed out.")
    return back("/admin/account")


@router.post("/account/admins")
async def add_admin(request: Request):
    sess = _session(request)
    form = await _form(request, sess)
    st = _state(request)
    username, password = str(form.get("username", "")).strip(), str(form.get("password", ""))
    if not re.fullmatch(r"[A-Za-z0-9._\-]{3,40}", username):
        flash(sess, "error", "User name: 3-40 letters, digits, dot, dash or underscore.")
    elif st.db.one("SELECT 1 FROM admin_users WHERE username = ?", (username,)):
        flash(sess, "error", "That user name already exists.")
    elif problems := password_problems(password):
        flash(sess, "error", "Password needs " + ", ".join(problems) + ".")
    else:
        now = now_iso()
        st.db.execute("INSERT INTO admin_users(username, password_hash, password_changed_at, created_at) VALUES (?,?,?,?)",
                      (username, hash_password(password), now, now))
        st.db.audit(_actor(sess), "admin.create", username, None, _ip(request))
        flash(sess, "ok", f"Admin '{username}' created.")
    return back("/admin/account")


@router.post("/account/admins/{user_id}/toggle")
async def toggle_admin(request: Request, user_id: int):
    sess = _session(request)
    await _form(request, sess)
    st = _state(request)
    if user_id == sess["user_id"]:
        flash(sess, "error", "You cannot disable your own account.")
        return back("/admin/account")
    row = st.db.one("SELECT username, is_active FROM admin_users WHERE id = ?", (user_id,))
    if row:
        st.db.execute("UPDATE admin_users SET is_active = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?",
                      (0 if row["is_active"] else 1, user_id))
        if row["is_active"]:
            st.sessions.destroy_all_for(user_id)
        st.db.audit(_actor(sess), "admin.disable" if row["is_active"] else "admin.enable", row["username"], None,
                    _ip(request))
        flash(sess, "ok", f"Admin '{row['username']}' {'disabled' if row['is_active'] else 'enabled'}.")
    return back("/admin/account")
