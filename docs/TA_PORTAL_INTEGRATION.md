# TA Portal ↔ MITRA integration guide

For the TA Portal team (Spring Boot 3.5 WebFlux / Java 21 / PostgreSQL). MITRA is an external service; nothing
in MITRA needs a TA Portal code change to run, but to *use* it the TA Portal needs the two pieces below.

## 1. Calling MITRA (TA Portal → MITRA)

Typical trigger: a recruiter accepts a vendor profile (`PROFILE_ACCEPTED`) or presses
"Collect details on WhatsApp" on a candidate profile.

* Store the API key id and secret from MITRA's console in `config/application.yml` / environment
  (e.g. `app.mitra.base-url`, `app.mitra.key-id`, `app.mitra.key-secret`) – never in the database or code.
* Use `externalRef` = candidate profile id (or profile code) so that MITRA events map back 1:1.
* Requests must be signed (see [API.md](API.md)). WebClient example:

```java
public final class MitraSigner {
    private final String keyId; private final byte[] secret;
    public MitraSigner(String keyId, String secret) { this.keyId = keyId; this.secret = secret.getBytes(UTF_8); }

    public HttpHeaders headers(String method, String pathAndQuery, byte[] body) throws Exception {
        String ts = Long.toString(Instant.now().getEpochSecond());
        String nonce = UUID.randomUUID().toString().replace("-", "");
        String bodyHash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(body));
        String toSign = String.join("\n", ts, nonce, method.toUpperCase(), pathAndQuery, bodyHash);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret, "HmacSHA256"));
        HttpHeaders h = new HttpHeaders();
        h.set("X-Mitra-Key-Id", keyId);
        h.set("X-Mitra-Timestamp", ts);
        h.set("X-Mitra-Nonce", nonce);
        h.set("X-Mitra-Signature", HexFormat.of().formatHex(mac.doFinal(toSign.getBytes(UTF_8))));
        h.setContentType(MediaType.APPLICATION_JSON);
        return h;
    }
}

// usage - serialise first, then sign and send exactly those bytes
byte[] body = objectMapper.writeValueAsBytes(Map.of(
        "externalRef", profile.getId().toString(),
        "phone", profile.getPhone(),
        "name", profile.getCandidateName(),
        "positionCode", profile.getPositionCode(),
        "positionTitle", position.getTitle(),
        "language", "en"));
webClient.post().uri(baseUrl + "/api/v1/candidates")
        .headers(h -> h.addAll(signer.headers("POST", "/api/v1/candidates", body)))
        .bodyValue(body)
        .retrieve().bodyToMono(JsonNode.class);
```

If MITRA sits behind a path prefix (e.g. `/mitra/api/v1/...`), sign the path **as MITRA receives it**.

## 2. Receiving events (MITRA → TA Portal)

Add a public (non-JWT) endpoint, default `POST /api/integrations/mitra/events` – the path is configurable in
MITRA. Add it to the Spring Security public paths and protect it with the signature check below instead.
(Alternatively choose auth mode `jwt` / `hmac+jwt` in MITRA and give it a dedicated service user with a
minimal permission; the HMAC check is still recommended.)

Request:

```
POST /api/integrations/mitra/events
Content-Type: application/json
X-Mitra-Key-Id: mitra
X-Mitra-Timestamp: 1796200000
X-Mitra-Nonce: 3q2-…
X-Mitra-Signature: 5d41…            (same scheme as above, keyed with MITRA's "Signing secret")
X-Mitra-Event: candidate.data_collected
Idempotency-Key: 0b8e…              (= eventId)

{ "eventId": "0b8e…", "eventType": "candidate.data_collected", "occurredAt": "2026-12-02T09:15:00+00:00",
  "source": "MITRA", "data": { …candidate object exactly as in API.md… } }
```

Event types:

| eventType | When | Suggested TA Portal action |
|---|---|---|
| `candidate.consent_given` | candidate replied YES | show "WhatsApp: in progress" on the profile |
| `candidate.data_collected` | candidate confirmed all answers | fill current / expected CTC, notice period, joining date, location; attach CV (download via `downloadPath`) |
| `candidate.opted_out` | candidate replied STOP | flag profile "no WhatsApp contact" |
| `candidate.expired` | no completion within the expiry period | notify the owning recruiter |
| `candidate.invite_failed` | Meta rejected the invitation | notify recruiter to check the number |
| `mitra.ping` | admin pressed *Test connection* | return 200 |

Rules for the receiver:

1. Verify the signature in constant time (`MessageDigest.isEqual`) and reject timestamps older than 5 minutes.
2. Store `eventId` (unique index) and ignore repeats – MITRA retries until it gets a 2xx. Answering **409**
   for a duplicate is also treated as delivered.
3. Return **2xx quickly**; do heavy work asynchronously. 5xx / timeouts are retried with exponential backoff
   (30 s → 6 h, up to the configured attempts). 400/401/403/404/422 are not retried.
4. Respect the TA Portal's existing record rules: write the data through the normal service layer, add an
   `audit_logs` entry, and notify the owning recruiter (`COALESCE(assigned_to, created_by)`).

Verifier sketch (WebFlux):

```java
@PostMapping("/api/integrations/mitra/events")
public Mono<ResponseEntity<ApiResponse<Void>>> receive(@RequestHeader HttpHeaders h, @RequestBody byte[] body) {
    long ts = Long.parseLong(h.getFirst("X-Mitra-Timestamp"));
    if (Math.abs(Instant.now().getEpochSecond() - ts) > 300) return Mono.just(ResponseEntity.status(401).build());
    String expected = hmacHex(mitraSecret, String.join("\n", h.getFirst("X-Mitra-Timestamp"),
            h.getFirst("X-Mitra-Nonce"), "POST", "/api/integrations/mitra/events", sha256Hex(body)));
    if (!MessageDigest.isEqual(expected.getBytes(UTF_8), h.getFirst("X-Mitra-Signature").getBytes(UTF_8)))
        return Mono.just(ResponseEntity.status(401).build());
    MitraEvent event = objectMapper.readValue(body, MitraEvent.class);
    return mitraEventService.handleOnce(event)          // unique eventId → idempotent
            .thenReturn(ResponseEntity.ok(ApiResponse.ok("received")));
}
```

## 3. Suggested field mapping

| MITRA answer key | TA Portal (candidate profile / HR-round employment details) |
|---|---|
| `full_name`, `email` | candidate name / email (confirm before overwriting vendor data) |
| `current_location` | current location |
| `total_experience_years` | total experience |
| `current_ctc` `{amount, currency, period}` | current CTC (+ currency master) |
| `expected_ctc` | expected CTC |
| `notice_period_days` | notice period (map to `mst_notice_period` bucket if needed) |
| `earliest_joining_date` | expected joining date |
| `open_to_relocation` | relocation flag / remarks |
| `cv` document | `document_metadata` (CV category) via `downloadPath` |

## 4. Network & TLS

* MITRA must reach `ta.base_url` (default Nginx `:8443`). The TA Portal uses a self-signed certificate today –
  export it as PEM and set **CA certificate file** in MITRA's TA Portal settings rather than disabling TLS checks.
* The TA Portal must reach MITRA's `/api/v1` (internal network is fine). Meta must reach MITRA's
  `/webhooks/whatsapp` over public HTTPS.
* Restrict MITRA's API key to the TA Portal server IP in **API keys → Allowed source IPs**.
