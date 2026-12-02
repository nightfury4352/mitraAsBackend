# MITRA Backend API v1

Base URL: `https://<mitra-host>/api/v1` · JSON · machine-readable spec: `/api/v1/openapi.json`

Responses use the TA Portal envelope:

```json
{ "success": true, "message": "Candidate invited on WhatsApp", "data": { ... } }
{ "success": false, "message": "this phone number opted out of WhatsApp messages", "data": null }
```

Status codes: `200/201` ok · `400` validation (data = list of `{field, message}`) · `401` bad/missing signature,
stale timestamp or replayed nonce · `403` scope or IP not allowed · `404` not found · `409` wrong state /
conflict · `413` body too large · `429` rate limit · `502` WhatsApp send failed.

## Authentication (all endpoints except `/health`)

Create a key in the admin console (**Configuration → API keys**). Each request carries:

| Header | Value |
|---|---|
| `X-Mitra-Key-Id` | key id, e.g. `mk_3fa9…` |
| `X-Mitra-Timestamp` | Unix time in seconds (must be within ±300 s of MITRA's clock) |
| `X-Mitra-Nonce` | random string, 16–128 chars, **never reused** |
| `X-Mitra-Signature` | lowercase hex HMAC-SHA256 of the string below, keyed with the secret |

String to sign (lines joined with `\n`):

```
<timestamp>
<nonce>
<HTTP METHOD in upper case>
<path including query string, e.g. /api/v1/candidates?status=completed>
<lowercase hex SHA-256 of the raw request body (empty body = SHA-256 of "")>
```

Sign the exact bytes you send. Scopes: `candidates:write` (invite, resend, cancel, erase) and
`candidates:read` (read candidates, documents, questions).

Python reference: [`tools/sign_request.py`](../tools/sign_request.py). Java: see
[TA_PORTAL_INTEGRATION.md](TA_PORTAL_INTEGRATION.md).

## Endpoints

### `POST /candidates` – invite a candidate  *(candidates:write)*

```json
{
  "externalRef": "CP-2026-0042",          // required, unique: TA Portal candidate profile id/code
  "phone": "+966 50 123 4567",            // required, international format preferred
  "name": "Ali Hassan",
  "email": "ali@example.com",
  "positionCode": "MPC-2026-0014",
  "positionTitle": "Java Developer",
  "profileCode": "PRF-2026-0101",
  "recruiter": "sara.ta",
  "language": "en",                        // en | ar
  "questions": ["current_ctc", "expected_ctc", "notice_period_days"],  // optional subset
  "restart": false                         // true = discard a finished conversation for this ref and start again
}
```

* `201` new conversation; `200` the same ref + phone is already active (idempotent - safe to retry).
* `409` phone opted out, phone busy in another active conversation, or ref already finished (use `restart`).
* If WhatsApp rejects the invitation the candidate is created with status `invite_failed` (resend later).

### `GET /candidates?status=&updatedSince=&page=&size=` *(candidates:read)*

Paged list (`size` ≤ 100) in the TA Portal `PageResponse` shape:
`{content, totalElements, totalPages, page, size, first, last}`. `updatedSince` is ISO-8601 UTC,
e.g. `2026-12-01T00:00:00` - use it to poll for changes if push delivery is not set up.

### `GET /candidates/{id}` · `GET /candidates/by-ref/{externalRef}` *(candidates:read)*

Returns the candidate object:

```json
{
  "id": "cand_8c1f…", "externalRef": "CP-2026-0042", "profileCode": "PRF-2026-0101",
  "positionCode": "MPC-2026-0014", "positionTitle": "Java Developer", "recruiter": "sara.ta",
  "name": "Ali Hassan", "email": "ali@example.com", "phone": "966501234567", "phoneMasked": "****4567",
  "language": "en",
  "status": "completed",              // invited | invite_failed | in_progress | completed | opted_out | expired | cancelled
  "conversationState": "done",        // awaiting_consent | asking | reviewing | editing | done
  "invitedAt": "…", "consentAt": "…", "completedAt": "…", "lastInboundAt": "…", "updatedAt": "…",
  "progress": { "answered": 10, "total": 10 },
  "answers": [
    { "key": "current_ctc", "type": "money", "question": "What is your current annual salary…",
      "value": { "amount": 180000, "currency": "SAR", "period": "annual" }, "display": "180,000 SAR (annual)" },
    { "key": "notice_period_days", "type": "days", "value": 60, "display": "60 days" },
    { "key": "earliest_joining_date", "type": "date", "value": "2027-01-15", "display": "15-01-2027" },
    { "key": "open_to_relocation", "type": "yes_no", "value": true, "display": "Yes" },
    { "key": "cv", "type": "document", "value": { "documentId": "doc_…", "file_name": "cv.pdf", … } }
  ],
  "documents": [
    { "id": "doc_…", "questionKey": "cv", "fileName": "cv.pdf", "mimeType": "application/pdf",
      "sizeBytes": 183422, "sha256": "…", "receivedAt": "…",
      "downloadPath": "/api/v1/candidates/cand_8c1f…/documents/doc_…" }
  ]
}
```

Unanswered / skipped questions have `"value": null`.

Value types by question type: `text`/`email`/`choice` → string · `number` → number · `money` →
`{amount, currency|null, period: annual|monthly}` · `days` → integer · `date` → `YYYY-MM-DD` ·
`yes_no` → boolean · `document` → object with `documentId`.

### `GET /candidates/{id}/documents/{docId}` *(candidates:read)*

Binary file with `Content-Disposition: attachment`. Sign the request like any other GET.

### `POST /candidates/{id}/resend` *(candidates:write)*
Resends the invitation (before consent) or the current question.

### `POST /candidates/{id}/cancel` *(candidates:write)*  body: `{"reason": "position closed"}` (optional)

### `DELETE /candidates/{id}` *(candidates:write)*
Permanently erases everything MITRA stores about the candidate (answers, messages, files).

### `GET /questions` *(candidates:read)*
The configured question set (keys, types, prompts).

### `GET /health` *(public)*
`{"status":"UP","version":"1.0.0"}`
