import hashlib
import hmac
import json
import uuid
from datetime import date, timedelta

import httpx

from app.validators import Invalid, parse_answer, parse_days, parse_money
from app.whatsapp import Inbound
from conftest import signed


def reply(app, phone, text="", file=None):
    msg = Inbound(provider_id=f"t-{uuid.uuid4().hex}", from_phone=phone, kind="text", text=text)
    if file:
        msg.kind, msg.media_bytes, msg.mime_type, msg.file_name = "document", file, "application/pdf", "cv.pdf"
    app.state.service.handle_inbound(msg)


def last_out(app, public_id):
    cid = app.state.db.one("SELECT id FROM candidates WHERE public_id = ?", (public_id,))["id"]
    row = app.state.db.one("SELECT body_enc FROM messages WHERE candidate_id = ? AND direction='out' ORDER BY id DESC LIMIT 1", (cid,))
    return app.state.crypto.decrypt(row["body_enc"])


def invite(client, api_key, **extra):
    body = {"externalRef": "CP-2026-0001", "phone": "0500000001", "name": "Ali", "positionCode": "MPC-2026-0014",
            "positionTitle": "Java Developer", **extra}
    raw, h = signed(api_key, "POST", "/api/v1/candidates", body)
    return client.post("/api/v1/candidates", content=raw, headers=h)


def test_full_conversation_and_delivery(client, app, api_key):
    r = invite(client, api_key)
    assert r.status_code == 201, r.text
    cand = r.json()["data"]
    assert cand["phone"] == "966500000001" and cand["status"] == "invited"
    # idempotent
    assert invite(client, api_key).status_code == 200

    phone = "966500000001"
    reply(app, phone, "yes")
    assert "(1/10)" in last_out(app, cand["id"])
    joining = (date.today() + timedelta(days=40)).strftime("%d-%m-%Y")
    for answer in ["Ali Hassan", "not-an-email", "ali@example.com", "Riyadh", "6.5", "180k SAR", "220000 sar",
                   "2 months", joining, "no"]:
        reply(app, phone, answer)
    reply(app, phone, "", file=b"%PDF-1.4 fake cv")
    summary = last_out(app, cand["id"])
    assert "Please check your details" in summary and "180,000 SAR" in summary
    # edit item 7 (notice period) from the summary
    reply(app, phone, "7")
    reply(app, phone, "immediate")
    assert "0 days" in last_out(app, cand["id"])
    reply(app, phone, "YES")

    raw, h = signed(api_key, "GET", f"/api/v1/candidates/{cand['id']}")
    data = client.get(f"/api/v1/candidates/{cand['id']}", headers=h).json()["data"]
    assert data["status"] == "completed" and data["name"] == "Ali Hassan"
    answers = {a["key"]: a["value"] for a in data["answers"]}
    assert answers["current_ctc"] == {"amount": 180000, "currency": "SAR", "period": "annual"}
    assert answers["notice_period_days"] == 0 and answers["open_to_relocation"] is False
    assert len(data["documents"]) == 1

    path = data["documents"][0]["downloadPath"]
    raw, h = signed(api_key, "GET", path)
    doc = client.get(path, headers=h)
    assert doc.status_code == 200 and doc.content == b"%PDF-1.4 fake cv"

    # deliver events to a fake TA Portal and verify the signature there
    received = []
    secret = app.state.settings.get("ta.hmac_secret")

    def ta_handler(request: httpx.Request):
        h = request.headers
        msg = "\n".join([h["x-mitra-timestamp"], h["x-mitra-nonce"], "POST", request.url.path,
                         hashlib.sha256(request.content).hexdigest()])
        assert hmac.compare_digest(hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest(),
                                   h["x-mitra-signature"])
        received.append(json.loads(request.content))
        return httpx.Response(200, json={"success": True})

    app.state.settings.set("ta.enabled", True, "test")
    app.state.ta._client = lambda: httpx.Client(base_url="https://ta.test", transport=httpx.MockTransport(ta_handler))
    stats = app.state.ta.deliver_due()
    assert stats["delivered"] == 2
    types = [e["eventType"] for e in received]
    assert types == ["candidate.consent_given", "candidate.data_collected"]
    assert received[1]["data"]["answers"][0]["value"] == "Ali Hassan"


def test_outbox_retry_on_failure(app, client, api_key):
    invite(client, api_key)
    reply(app, "966500000001", "STOP")
    app.state.settings.set("ta.enabled", True, "test")
    app.state.ta._client = lambda: httpx.Client(base_url="https://ta.test",
                                                transport=httpx.MockTransport(lambda r: httpx.Response(503)))
    assert app.state.ta.deliver_due()["retry"] == 1
    row = app.state.db.one("SELECT * FROM outbox")
    assert row["status"] == "pending" and row["attempts"] == 1 and row["event_type"] == "candidate.opted_out"


def test_opt_out_is_respected(client, app, api_key):
    cand = invite(client, api_key).json()["data"]
    reply(app, "966500000001", "stop")
    raw, h = signed(api_key, "GET", f"/api/v1/candidates/{cand['id']}")
    assert client.get(f"/api/v1/candidates/{cand['id']}", headers=h).json()["data"]["status"] == "opted_out"
    r = invite(client, api_key, externalRef="CP-OTHER")
    assert r.status_code == 409


def test_unknown_number_and_duplicates(app):
    msg = Inbound(provider_id="dup-1", from_phone="15550001111", kind="text", text="hi")
    app.state.service.handle_inbound(msg)
    app.state.service.handle_inbound(msg)  # duplicate delivery ignored
    assert app.state.db.one("SELECT COUNT(*) AS n FROM messages WHERE direction='in'")["n"] == 1


def test_validation_errors(client, api_key):
    raw, h = signed(api_key, "POST", "/api/v1/candidates", {"externalRef": "bad ref!", "phone": "abc"})
    r = client.post("/api/v1/candidates", content=raw, headers=h)
    assert r.status_code == 400 and r.json()["success"] is False


def test_admin_simulator_flow(client, app, admin):
    r = client.post("/admin/simulator/invite", data={"csrf_token": admin, "phone": "+966511111111", "name": "Sara",
                                                     "positionTitle": "QA"}, follow_redirects=False)
    assert r.status_code == 303
    public_id = r.headers["location"].split("cand=")[1]
    client.post("/admin/simulator/reply", data={"csrf_token": admin, "cand": public_id, "text": "yes"})
    page = client.get(f"/admin/simulator?cand={public_id}").text
    assert "(1/10)" in page
    for path in ["/admin", "/admin/candidates", f"/admin/candidates/{public_id}", "/admin/questions",
                 "/admin/api-clients", "/admin/outbox", "/admin/audit", "/admin/account",
                 "/admin/settings/general", "/admin/settings/whatsapp", "/admin/settings/ta",
                 "/admin/settings/conversation", "/admin/settings/security"]:
        assert client.get(path).status_code == 200, path


def test_admin_questions_and_api_key_pages(client, app, admin):
    r = client.post("/admin/api-clients", data={"csrf_token": admin, "name": "TA prod",
                                                "scopes": ["candidates:read", "candidates:write"]})
    assert "Copy the secret now" in r.text
    r = client.post("/admin/questions/reset", data={"csrf_token": admin}, follow_redirects=False)
    assert r.status_code == 303


def test_parsers():
    assert parse_money("180k SAR") == {"amount": 180000, "currency": "SAR", "period": "annual"}
    assert parse_money("12 LPA")["amount"] == 1_200_000 and parse_money("12 LPA")["currency"] == "INR"
    assert parse_money("15,000 riyal per month") == {"amount": 15000, "currency": "SAR", "period": "monthly"}
    assert parse_money("٢٠٠٠٠٠ ريال")["amount"] == 200000
    q = {"min": 0, "max": 365}
    assert parse_days("2 months", q) == 60 and parse_days("immediately", q) == 0 and parse_days("3 weeks", q) == 21
    assert parse_answer({"type": "yes_no"}, "نعم") is True
    try:
        parse_answer({"type": "email"}, "nope")
        raise AssertionError("expected Invalid")
    except Invalid:
        pass
