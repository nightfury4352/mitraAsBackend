# MITRA Backend

MITRA (Mobily Infotech Recruitment Assistant) as a **backend service for the TA Portal**.
The TA Portal asks MITRA to contact a candidate; MITRA chats with the candidate on **WhatsApp**, collects and
validates their details (salary, notice period, joining date, CV …) and **delivers the data back to the TA Portal**.

```
 TA Portal ──signed API──▶ MITRA ──template / chat──▶ WhatsApp (Meta Cloud API) ──▶ Candidate
     ▲                       │  ◀──signed webhook─────────────────────────────────────┘
     └──signed events────────┘   (outbox with retries; TA Portal can also pull)
```

## What it does

| Step | What happens |
|---|---|
| 1. Invite | TA Portal calls `POST /api/v1/candidates` with the profile id, phone and position. MITRA sends the approved WhatsApp invitation template. |
| 2. Consent | The candidate replies YES (or STOP to opt out - opt-outs are permanent and respected for every future invite). |
| 3. Questions | MITRA asks the configured questions one by one, validates each answer (email, amounts with currency, "2 months" → 60 days, dates, yes/no, CV file) and re-asks on bad input. Candidates can type BACK, SKIP (optional questions) or HELP. English and Arabic. |
| 4. Review | MITRA shows a summary; the candidate confirms or picks a number to correct an answer. |
| 5. Deliver | MITRA posts a signed `candidate.data_collected` event to the TA Portal (with retries) and the TA Portal can download documents through the signed API. |
| Timers | Reminders inside WhatsApp's 24-hour window, expiry after N days, automatic data purge after the retention period. |

## Security

* **API authentication** – every `/api/v1` call is HMAC-SHA256 signed (key id + secret per client), with a
  ±5 min timestamp window and single-use nonces (no replay), body-hash binding (no tampering), per-key
  **scopes**, optional **IP allowlist**, rate limiting and instant revocation. See [docs/API.md](docs/API.md).
* **Outbound to the TA Portal** – events are signed the same way (`X-Mitra-Signature`); optionally a JWT
  from a TA Portal service user is added. TLS verification stays on (custom CA file supported for the
  TA Portal's self-signed certificate).
* **WhatsApp webhook** – Meta's `X-Hub-Signature-256` is verified with the app secret; duplicates ignored.
* **Encryption at rest** – secrets (tokens, passwords), phone numbers, names, emails, answers, message text
  and uploaded documents are encrypted (Fernet: AES + HMAC); phone lookups use a keyed hash.
* **Admin console** – first-run setup protected by a one-time code written on the server, scrypt password
  hashing, strong-password policy, lockout after 5 failures, HttpOnly + SameSite=Strict session cookies
  with idle/absolute timeouts, CSRF tokens, optional IP allowlist, strict CSP and security headers.
* **Audit log** of logins, configuration changes, API key use, downloads and data erasure.
* Documents are checked by type **and** magic bytes (PDF, DOC, DOCX, JPG, PNG) and size.

## Quick start (Windows)

```powershell
cd "D:\MyJohn\MITRA AS BACKEDND"
copy .env.example .env      # optional - defaults work locally
.\start.ps1                 # creates .venv on first run, then starts on http://127.0.0.1:8090
```

1. Open <http://127.0.0.1:8090/admin>. On first run you are asked for the **setup code** stored in
   `data\SETUP_CODE.txt`; create the admin account and sign in.
2. Use **Simulator** to try the whole conversation without WhatsApp.
3. **Configuration → API keys**: create a key for the TA Portal (secret is shown once).
4. **Configuration → WhatsApp**: phone number id, permanent token, app secret; register the webhook URL and
   verify token shown on that page in Meta; set mode to *live*.
5. **Configuration → TA Portal**: base URL, events path, signing secret (share it with the TA Portal team),
   switch delivery on, press *Test connection*.
6. Production: put MITRA behind HTTPS (Nginx/IIS or `MITRA_TLS_CERT`), set `MITRA_COOKIE_SECURE=true`,
   set and back up `MITRA_MASTER_KEY`.

## Admin console pages

| Page | Purpose |
|---|---|
| Dashboard | counts, setup checklist, webhook and API URLs |
| Candidates | every conversation, answers, documents, message log, events; resend / cancel / erase |
| Simulator | chat as a candidate in simulate mode |
| Configuration → General / WhatsApp / TA Portal / Messages & timing / Security | all settings, with connection tests |
| Questions | add, reorder, enable/disable questions; English + Arabic prompts; answer types |
| API keys | create, scope, IP-restrict and revoke API keys |
| Outbox | events to the TA Portal - status, errors, retry, payload preview |
| Audit | who did what, when, from where |
| Account | change password, add / disable admins |

## Project layout

```
app/
  main.py          app factory, background worker (outbox, reminders, purge)
  api.py           REST API v1 + WhatsApp webhook
  admin.py         admin console routes
  service.py       candidate lifecycle and conversation engine
  validators.py    answer parsing (EN/AR), document checks
  whatsapp.py      Meta Cloud API client + simulate mode
  ta_portal.py     signed event delivery to the TA Portal
  security.py      HMAC API auth, sessions, CSRF, rate limits, headers
  crypto.py        encryption at rest, password hashing, signatures
  settings_store.py  runtime settings + default questions
  db.py            SQLite schema (WAL)
  templates/ static/
docs/API.md                     API reference for callers
docs/TA_PORTAL_INTEGRATION.md   what the TA Portal team needs to build
tests/                          pytest suite (security + full flow)
tools/sign_request.py           reference client / manual testing
```

## Tests

```powershell
.\.venv\Scripts\python -m pytest -q tests
```
