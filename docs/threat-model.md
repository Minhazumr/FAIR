# FAIR Protocol — Threat Model & Known-Issues Register

- **Date:** 2026-12-09
- **Status:** Post-Hardening Posture Note + Gate 0 Baseline Register
- **Scope:** Observed Phase 1 implementation in `backend/src/`, `backend/scoring/`, `recorder/src/`, `docs/fsm.md`, `docs/api-contracts.yaml`, and `docs/schemas/`, cross-referenced against an independent adversarial review.

> [!CAUTION]
> **Current Codebase Posture (Updated 2026-12-09):**
> Non-core hardening fixes **H-01, H-03(a)–(f), H-04, H-05, H-06, H-07, H-08, H-10, H-12, H-13, H-16, H-17, H-18, and H-19** have now been implemented and are covered by `backend/test/adversarial-hardening.test.js` and `recorder/test/adversarial-recorder.test.js`.
> **Still OPEN as open core decisions:** **H-02** (party-held receipt signing / identity model), **H-03 trust root** (client device / location attestation vs. self-asserted GPS), and **H-11** (unilateral terminal resolution / caller-asserted no-show policy). Remaining non-code deliverables (`android/`, `sim/`) and out-of-scope flaws (#1–#6) also remain open.
> *Note: Sections 1 and 2 below preserve the original Gate 0 baseline register unmodified for historical traceability.*

---

## 1. System Architecture & Trust Boundaries

```mermaid
flowchart LR
    Caller["Untrusted Network Caller / Marketplace Client"]
    Devices["Party A & Party B Devices (BLE / QR / GPS)"]
    HTTP["HTTP API (backend/src/app.js, server.js)"]
    Engine["Engine (backend/src/engine/)"]
    Resolver["Resolver FSM (backend/src/resolver/)"]
    Router["Router & Scoring Stub (backend/src/router/, scoring/)"]
    Adapter["Recorder Adapter (backend/src/recorder-adapter/)"]
    Recorder["Recorder Core (recorder/src/)"]
    Storage["Local State & Keys (fair.db, recorder.db, recorder-key.json, .ots, planned recorder-roots.jsonl)"]
    OTS["Public OTS Calendars & Bitcoin Network (recorder/src/ots.js)"]

    Caller -- "TB-1: HTTP/JSON" --> HTTP
    Devices -- "TB-2: GeoPins, QR nonce, BLE/Wi-Fi" --> HTTP
    HTTP --> Engine
    HTTP --> Resolver
    HTTP --> Router
    Engine -- "TB-3: Rule registration vs pinning" --> Resolver
    Resolver -- "TB-4: Event append / verify" --> Adapter
    HTTP -- "TB-4: Direct /recorder/* routes" --> Adapter
    Adapter --> Recorder
    Recorder -- "TB-5: SQLite + Key + Filesystem" --> Storage
    Resolver -- "TB-5: commitments & rules" --> Storage
    Recorder -- "TB-6: /digest POST & proof parse" --> OTS
    Router -- "TB-7: Party history & route queries" --> Resolver
```

### Trust Boundary 1: Untrusted Network Caller <-> HTTP API
- **Observed Code:** `backend/src/server.js`, `backend/src/app.js`
- **Data Crossing Boundary:** All REST requests (`GET /health`, `/api/v1/engine/*`, `/api/v1/resolver/*`, `/api/v1/recorder/*`, `/api/v1/router/*`), JSON payloads up to `MAX_BODY_BYTES` (1 MiB), `evaluated_at` timestamps, `actor_id`/`party_id` claims, and raw error responses.
- **Current State:**
  - `server.js` defaults `HOST` to `'0.0.0.0'` (all interfaces).
  - Zero authentication, zero API keys, zero request signatures, zero rate limiting on any endpoint.
  - `actor_id` / `party_id` authorization in `ResolverService._assertPartyActor` and `_assertPartyOrSystemActor` is plain string equality against caller-supplied strings—any caller can impersonate `party_a_id`, `party_b_id`, or `'system:resolver'`.
  - Catch-all error handler in `app.js` returns raw `err.message` on HTTP 500, leaking internal SQLite/filesystem errors.
- **Planned Non-Core Mitigation (H-01, H-18):** API-key / mTLS gating for marketplace-client and admin/internal roles, `HOST` default `127.0.0.1`, rate limiting, and generic 500 error messages.
- **Residual Risk / Open Core Dependency:** API-key authentication authenticates the **calling marketplace service**, not individual end-user parties. End-party impersonation by a compromised or colluding marketplace server remains possible until per-party request signing (H-02) is adopted.

### Trust Boundary 2: Marketplace Client / Party A & Party B Devices <-> Resolver & BLE/QR Handshake
- **Observed Code:** `backend/src/resolver/index.js`, `backend/src/common/validation.js`, `backend/src/common/geo.js`
- **Data Crossing Boundary:** `anchor_pin` (`lat`, `lon`, `timestamp`, `accuracy_meters`), `verifier_pin`, `ephemeral_qr_nonce`, `ble_handshake_token`, `wifi_ip_match`, `verifier_signature`, `evaluated_at`, `first_party_present`, `first_party_pin`, `second_party_pin`.
- **Current State:**
  - Coordinates are purely self-reported; `validateGeoPin` accepts `accuracy_meters` up to `10000` (never checked by `ResolverService`), pin `timestamp` is never compared to server time, and `anchor_pin` is never checked against `meeting_point_hint`.
  - `ble_handshake_token` is only length-checked (`16..256` chars in `validation.js`) and never read in `resolver/index.js`.
  - `wifi_ip_match` checks subnet equality of two caller-supplied IP strings (`verifyWifiSubnetMatch`), never inspecting `req.socket.remoteAddress`.
  - `verifier_signature` is format-checked (`128` hex chars) in `validation.js` and completely ignored in `resolver/index.js`.
  - `ephemeral_qr_nonce` is leaked in the clear by unauthenticated `GET /api/v1/resolver/commitments/{id}` (`rowToCommitmentRecord`).
  - `FAIR_TEST_CLOCK_OVERRIDE` defaults to `true` (`process.env.FAIR_TEST_CLOCK_OVERRIDE !== 'false'`), allowing callers to backdate/forward-date `evaluated_at`.
  - `android/` prototype does not exist yet.
- **Planned Non-Core Mitigation (H-03(a)–(f), H-04):** Strip `ephemeral_qr_nonce` from `GET` responses; bind `ble_handshake_token` via server challenge / HMAC or signature; verify or remove `verifier_signature`; enforce `accuracy_meters`, hint-radius, and timestamp skew bounds; default `FAIR_TEST_CLOCK_OVERRIDE` to `false`.
- **Residual Risk / Open Core Dependency:** Even with H-03(a)–(f), GPS coordinates remain self-asserted by the client device. Without device/location attestation (e.g., Play Integrity / signed GPS — **H-03 Core**), a rooted device, GPS spoofer, or two colluding parties can fabricate co-location.

### Trust Boundary 3: Engine Rule Governance <-> Commitment Pinning
- **Observed Code:** `backend/src/engine/index.js`, `backend/src/engine/default-rules.js`, `backend/src/common/validation.js`
- **Data Crossing Boundary:** `RuleParameters` (`rule_id`, `vertical`, `rule_version_tag`, `proximity_threshold_meters` up to `5000`, `zone_a_min_meters` up to `100000`, `presence_timer_seconds`, `arrival_window_seconds`) and RFC 8785 `rule_version` SHA-256 hashes.
- **Current State:**
  - `EngineService.resolveAndPinRule()` correctly recomputes and verifies canonical `rule_version` hashes and enforces `expected_rule_version` when supplied.
  - However, `POST /api/v1/engine/rules` is unauthenticated, letting any caller register permissive rules (e.g., `proximity_threshold_meters: 5000`) and pin new commitments to them.
- **Planned Non-Core Mitigation (H-01, H-12):** Gate `POST /api/v1/engine/rules` to an admin/service role and restrict commitments in production to an allowlist of approved rule IDs/tags (or freeze `DEFAULT_PHASE1_RULES`).
- **Residual Risk:** Rule thresholds themselves are not empirically calibrated for Dhaka urban GPS multipath/drift (Out-of-Scope Flaw #6).

### Trust Boundary 4: Resolver <-> Recorder Service Boundary
- **Observed Code:** `backend/src/recorder-adapter/interface.js`, `live-recorder-client.js`, `mock-recorder-client.js`, `backend/src/app.js`, `recorder/src/recorder.js`
- **Data Crossing Boundary:** `RecorderEventCreateRequest`, `ReceiptProofBundle`, `BatchSummary`, batch `mode`/`calendarUrl`, and verification requests.
- **Current State:**
  - `POST /api/v1/recorder/events` is exposed publicly on the HTTP API without checking FSM state, commitment existence, `actor_id: 'system:resolver'` authority, or `occurred_at` authenticity (`validateEventCreateRequest` only checks that `payload.to_state` is a non-empty string).
  - `POST /api/v1/recorder/batches/run` forwards client-supplied `calendarUrl` directly into `otsClient.anchor()` (unauthenticated SSRF).
  - `MockRecorderClient` diverges from `LiveRecorderClient`: generates `evt_00000001` without the `_<8hex>` suffix, fabricates JSON-encoded fake OTS blobs for `live`/`testnet` modes, and `verifyBundle()` does not parse OTS binaries or pin the recorder key.
  - `POST /api/v1/recorder/verify` (`verifyReceiptBundle`) verifies against `bundle.recorder_pub_key` supplied inside the untrusted bundle itself (self-referential trust) and defaults `requireBatched = false`.
- **Planned Non-Core Mitigation (H-01, H-06, H-07, H-10, H-13, H-19):** Gate/internalize `POST /api/v1/recorder/events`, bind recorder appends to valid FSM transitions, server-stamp `occurred_at`, remove `calendarUrl` from request bodies, pin `FAIR_RECORDER_PUB_KEY` in verification, and align `MockRecorderClient`.
- **Residual Risk:** While the Recorder and Resolver run in-process via `LiveRecorderClient` and share no cryptographic separation of duties, compromise of the backend Node.js process gives full access to append arbitrary events using the same process privileges.

### Trust Boundary 5: Recorder Process / Key Material / SQLite Files
- **Observed Code:** `recorder/src/crypto.js`, `recorder/src/store.js`, `recorder/src/recorder.js`, `backend/src/common/db.js`
- **Files Crossing Boundary:**
  - `recorder-key.json` (Ed25519 PKCS#8 private key persisted with `0o600`, or generated in-process / via `keySeed`).
  - `recorder.db` (`events`, `receipts`, `batches`, `batch_events` tables).
  - `fair.db` (`engine_rules`, `commitments` tables).
  - `ots/<batch_id>.ots` binary proof files.
  - *Planned (not yet present in code):* `recorder-roots.jsonl` (secondary append-only batch-root checkpoint file proposed under H-08).
- **Current State:**
  - **Single server key (H-02):** `recorder/src/recorder.js:appendEvent()` signs **both** `party_a_receipt` and `party_b_receipt` with the single server-held `keyPair.privateKey`. `party_a_pub_key` and `party_b_pub_key` are stored in SQLite (`events` and `commitments`) but never used in any `crypto.verify()` call.
  - **SQL-level immutability gaps (H-08 / D-01):** `events`, `receipts`, and `batch_events` have `BEFORE UPDATE` and `BEFORE DELETE` triggers, but `batches` has only `prevent_batches_delete`—missing `prevent_batches_update`.
  - **File-level rewrite & DB replacement (H-09):** Anyone with filesystem access to `recorder-key.json` and `recorder.db` can `DROP TRIGGER`, delete/replace `recorder.db` (restarting `seq = 1` silently), and re-sign an entire fabricated history.
  - **Cross-DB orphan writes (D-04 / H-17):** `createCommitment` calls `recorderClient.appendEvent()` *before* inserting into `fair.db` (`commitments`); `runBatch` writes `<batch_id>.ots` to disk *before* committing the SQLite batch transaction.
- **Planned Non-Core Mitigation (H-08, H-09(a)–(b), H-17):** Add `prevent_batches_update` trigger, startup `verifyEventChain()` + external/secondary root checkpointing (`recorder-roots.jsonl`), reorder DB/file writes.
- **Residual Risk / Open Core Dependencies:** SQLite triggers and local checkpoint files do not defend against an attacker with OS/disk access to the host unless roots are anchored externally (H-05) and the signing key is isolated/HSM-backed (H-09(c)). Furthermore, server-signed receipts cannot prove party consent without H-02.

### Trust Boundary 6: Recorder <-> Public OpenTimestamps Calendars & Bitcoin Network
- **Observed Code:** `recorder/src/ots.js`, `recorder/src/verify.js`
- **Data Crossing Boundary:** 32-byte Merkle root digest submitted via HTTP/HTTPS `POST <calendarUrl>/digest` and returned OTS binary timestamp ops/attestations.
- **Current State:**
  - `FAIR_OTS_MODE` defaults to `'mock_calendar'` (`server.js`, `app.js`, `recorder.js`), which computes a local deterministic `PendingAttestation` pointing to `mock://local-ots-calendar` with zero network calls.
  - Even in `'live'` or `'testnet'` mode, `otsClient.anchor()` only submits `/digest` and stores `status: 'pending'` (`bitcoin_block_height: null`). No OTS upgrade path (`/timestamp` polling to obtain a `BitcoinAttestation`) is implemented, and `verifyOtsArtifact()` treats `mock_calendar` and `pending` proofs as `valid: true`.
  - No test contacts a real public calendar (existing test in `recorder/test/merkle-ots.test.js` uses a local stub HTTP server).
- **Planned Non-Core Mitigation (H-05):** Default non-test environments to `testnet`/`live`, implement calendar upgrade to `BitcoinAttestation` with `bitcoin_block_height`, require `requireBatched=true` and Bitcoin confirmation for "anchored" verification, and add a network-gated testnet integration test.
- **Residual Risk:** Public OTS calendars are unauthenticated best-effort aggregators; until upgraded to a `BitcoinAttestation` and verified against a trusted Bitcoin header/node or explorer, a `pending` calendar promise provides calendar-trust only, not Bitcoin immutability.

### Trust Boundary 7: Inter-App Router Queries <-> Privacy / Enumeration Surface
- **Observed Code:** `backend/src/router/index.js`, `backend/scoring/index.js`, `backend/src/app.js`
- **Data Crossing Boundary:** `GET /api/v1/router/parties/{party_id}/commitments`, `GET /api/v1/router/commitments/{id}/route`, `GET /api/v1/resolver/commitments/{id}`, `GET /api/v1/recorder/events/{event_id}/receipts`, and `ScoringOutput` (`unimplemented_stub`, `null` deltas).
- **Current State:**
  - Although FAIR avoids storing KYC PII, `GET /api/v1/router/parties/{party_id}/commitments` allows any unauthenticated caller to enumerate the complete commitment history, counterparty IDs/pubkeys, GPS `anchor_pin` coordinates, `meeting_point_hint`, and `ephemeral_qr_nonce` for any guessed or observed `party_id`.
  - `GET /api/v1/router/commitments/{id}/route` exposes the full commitment record and all Recorder events to any unauthenticated caller.
- **Planned Non-Core Mitigation (H-01, H-18):** Gate Router and Commitment/Receipt read endpoints behind caller/party authentication and omit sensitive fields (`ephemeral_qr_nonce`).
- **Residual Risk:** Even with marketplace-level API-key auth, any party with access to a `party_id` can correlate pseudonymous behavior across commitments if `party_id` is reused across marketplaces without pairwise/scoped identifiers.

---

## 2. Complete Flaw & Hardening Register

> **Status Key:**
> - **KNOWN OPEN ISSUE (NOT SOLVED):** Remains fundamentally open in both current code and after non-core hardening (requires open **core** decision, external scope, or unbuilt deliverable).
> - **OPEN IN CURRENT CODE — NON-CORE MITIGATION PLANNED:** Currently unimplemented/vulnerable in observed code; a **NON-CORE** hardening fix is specified, with explicit residual risk documented below.

### 2.1 Hardening Items (H-01 through H-19)

| ID | Issue & Observed Code Location | Class | Current Codebase Status | Planned Mitigation & Residual Risk / What Remains Open |
| :--- | :--- | :--- | :--- | :--- |
| **H-01** | **No authentication on any endpoint.** `backend/src/app.js`, `server.js` (`HOST` defaults `0.0.0.0`), `resolver/index.js` (`_assertPartyActor`, `_assertPartyOrSystemActor` use plain string equality). | **NON-CORE** (mechanism) + **CORE** (party identity key model, see H-02) | **OPEN IN CURRENT CODE** (zero auth; live exploit confirmed in review) | **Planned Non-Core Mitigation:** API key / mTLS auth for marketplace-client and admin/internal roles, restrict `POST /recorder/events` & `POST /engine/rules`, default `HOST=127.0.0.1`, rate limiting.<br>**Residual Risk (NOT SOLVED):** Without H-02 per-party request signatures, the server still trusts the marketplace client not to spoof `party_a_id`/`party_b_id`. |
| **H-02** | **Single server key signs both parties' receipts; no party-held receipt signatures.** `recorder/src/recorder.js:appendEvent()`, `recorder/src/crypto.js:verifyPartyReceipt()`. `party_a_pub_key`/`party_b_pub_key` are stored in SQLite (`store.js`, `db.js`) but never passed to `crypto.verify()`. | **CORE** | **KNOWN OPEN ISSUE (NOT SOLVED)** | **What Remains Open:** Both receipts are server attestations, not dual-party consent. Either party can repudiate; server key holder can forge receipts. Requires a core design decision on party identity model, key custody/provisioning, and recovery (interacts with Flaws #4 and #5). |
| **H-03 (Non-Core)** | **Forgeable proximity proof checks.** `backend/src/resolver/index.js:submitProximityProof()`, `rowToCommitmentRecord()`, `backend/src/common/validation.js`. `ephemeral_qr_nonce` leaked on `GET /commitments/{id}`; `ble_handshake_token` only length-checked (`16..256`); `verifier_signature` ignored; `accuracy_meters` up to `10000` unchecked; pin `timestamp` and `meeting_point_hint` proximity unchecked. | **NON-CORE** (items a–f) | **OPEN IN CURRENT CODE** | **Planned Non-Core Mitigation (a–f):** (a) Return `ephemeral_qr_nonce` only in `dropAnchor` response, strip from `GET`; (b) bind `ble_handshake_token` to a server-issued challenge/HMAC/signature over `{commitment_id, qr_nonce, party IDs}`; (c) verify or remove `verifier_signature`; (d) enforce rule `accuracy_meters` ceiling; (e) enforce anchor proximity to `meeting_point_hint`; (f) enforce pin `timestamp` skew.<br>**Residual Risk:** Raises bar against remote network callers, but does not prevent local client/device GPS spoofing. |
| **H-03 (Core)** | **No Play Integrity / device attestation / signed-GPS trust root; GPS coordinates remain self-asserted.** `backend/src/resolver/index.js`, `docs/fsm.md`, `docs/schemas/proximity-proof.schema.json`. | **CORE** | **KNOWN OPEN ISSUE (NOT SOLVED)** | **What Remains Open:** Even with H-03(a)–(f), coordinates, `wifi_ip_match`, and BLE tokens originate from untrusted client devices. Deciding whether to adopt platform attestation (e.g., Play Integrity) or accept self-asserted GPS with social/economic friction is a CORE principle open design decision. |
| **H-04** | **Test-clock override defaults ON.** `backend/src/server.js:32-33` (`FAIR_TEST_CLOCK_OVERRIDE !== 'false'`), `backend/src/app.js:116`, `backend/src/resolver/index.js:80-87`. Callers can supply arbitrary `evaluated_at` to game `expires_at`, `presence_deadline_at`, and Zone A/B windows. | **NON-CORE** | **OPEN IN CURRENT CODE** | **Planned Non-Core Mitigation:** Default `FAIR_TEST_CLOCK_OVERRIDE` to `false`; use authoritative server UTC time unless explicitly enabled at process startup.<br>**Residual Risk:** Server system clock skew/NTP drift if host time is not synchronized. |
| **H-05** | **OTS anchoring is fake by default and unverified in practice.** `recorder/src/ots.js` (`mock_calendar` default, no `/timestamp` upgrade flow), `verify.js` (`requireBatched=false`, accepts `mock_calendar` & `pending` as valid), `mock-recorder-client.js` (fakes `live`/`testnet` with JSON blob). | **NON-CORE** | **OPEN IN CURRENT CODE** | **Planned Non-Core Mitigation:** Default to `testnet`/`live` outside test mode; implement `/timestamp` upgrade to `BitcoinAttestation` (`bitcoin_block_height`); disallow fake live proofs in `MockRecorderClient`; require `requireBatched=true` + Bitcoin attestation for anchored verification; add network-gated real calendar test.<br>**Residual Risk:** Pending window before Bitcoin confirmation relies on calendar honesty; full trustless verification requires checking Bitcoin block headers independently of the OTS calendar. |
| **H-06** | **Receipt verification trusts the bundle's own public key.** `recorder/src/verify.js:checkParty()` and `mock-recorder-client.js:verifyBundle()` verify against `bundle.recorder_pub_key` provided by the caller. | **NON-CORE** | **OPEN IN CURRENT CODE** | **Planned Non-Core Mitigation:** Pin expected `FAIR_RECORDER_PUB_KEY` in server config/verification path and reject mismatched keys; expose pinned key for third-party verifiers.<br>**Residual Risk:** Third-party verifiers must still obtain the pinned `FAIR_RECORDER_PUB_KEY` out-of-band; key rotation needs explicit versioning. |
| **H-07** | **Unauthenticated SSRF via `calendarUrl` override.** `backend/src/app.js` -> `LiveRecorderClient.runBatch` -> `recorder.js` -> `ots.js:anchor()` forwards client `calendarUrl` to `httpCalendarTransport` HTTP POST. | **NON-CORE** | **OPEN IN CURRENT CODE** | **Planned Non-Core Mitigation:** Remove `calendarUrl` from `POST /api/v1/recorder/batches/run` request body; enforce server-side calendar URL allowlist.<br>**Residual Risk:** None for SSRF once removed from input and allowlisted. |
| **H-08** | **`batches` table missing UPDATE trigger; SQLite triggers are SQL-deep only.** `recorder/src/store.js` has `prevent_batches_delete` but no `prevent_batches_update`. DB file deletion/replacement restarts chain at `seq=1` silently. | **NON-CORE** | **OPEN IN CURRENT CODE** | **Planned Non-Core Mitigation:** Add `prevent_batches_update` trigger; run startup `verifyEventChain()` + checkpoint check; append batch roots to a secondary local file (`recorder-roots.jsonl`, not yet implemented).<br>**Residual Risk:** SQLite triggers and local `.jsonl` files remain bypassable by anyone with filesystem write access unless paired with external anchoring (H-05) and root publication (H-09). |
| **H-09 (a–b)** | **Single key holder can rewrite log history undetectably (anchoring & root publication).** `recorder/src/recorder.js`, `recorder-key.json`. | **NON-CORE** | **OPEN IN CURRENT CODE** | **Planned Non-Core Mitigation (a–b):** Real Bitcoin anchoring via OTS (H-05) and out-of-band periodic publication of batch roots.<br>**Residual Risk:** Pre-anchor events (before the next batch runs) can still be rewritten by the key/file holder. |
| **H-09 (c)** | **No key separation / offline or HSM-backed signing key custody.** `recorder-key.json` sits on disk next to `recorder.db` and is loaded directly by the API process. | **CORE / Deployment** | **KNOWN OPEN ISSUE (NOT SOLVED)** | **What Remains Open:** Separating operational server credentials from the receipt-signing key (offline ceremony / HSM / KMS) requires a deployment/operational open design decision. |
| **H-10** | **Direct recorder-event injection bypasses the FSM.** `POST /api/v1/recorder/events` (`app.js`, `recorder/src/validation.js`) accepts arbitrary `event_type`, `to_state`, `actor_id: 'system:resolver'`, and nonexistent `commitment_id`. | **NON-CORE** | **OPEN IN CURRENT CODE** | **Planned Non-Core Mitigation:** Restrict route to internal Resolver/service role (H-01), validate commitment existence and legal FSM `from_state -> to_state`, reject external `system:resolver`.<br>**Residual Risk:** Internal service compromise can still append events if Resolver and Recorder share the same process/DB credentials. |
| **H-11** | **Unilateral terminal resolution & caller-asserted no-shows.** `backend/src/resolver/index.js:resolveCommitment()`, `validation.js:validateResolveRequest()`. `first_party_present` defaults `true`; any party can resolve `PROXIMITY_VERIFIED -> COMPLETED` alone or declare Zone A/B no-show. | **CORE (policy) + NON-CORE (mechanism)** | **KNOWN OPEN ISSUE (NOT SOLVED)** | **What Remains Open:** No FSM terminal-transition code has been altered pending a policy decision. See [h11-terminal-resolution-options.md](docs/h11-terminal-resolution-options.md) for concrete options and trade-offs. |
| **H-12** | **Unauthenticated rule registration undermines rule pinning.** `POST /api/v1/engine/rules` (`app.js`, `engine/index.js`) lets any caller register permissive rules (e.g., 5,000 m proximity). | **NON-CORE** | **OPEN IN CURRENT CODE** | **Planned Non-Core Mitigation:** Gate `POST /api/v1/engine/rules` to admin/service role and restrict commitments to an allowlist of approved rules.<br>**Residual Risk:** Governance process for adding/retiring production rules is undefined. |
| **H-13** | **`occurred_at` backdating makes log timestamps untrustworthy.** `recorder/src/recorder.js:appendEvent()` hashes caller-supplied `occurred_at` verbatim into `event_hash` (`crypto.js:computeEventHash`). | **NON-CORE** | **OPEN IN CURRENT CODE** | **Planned Non-Core Mitigation:** Server-stamp `occurred_at` at append time (or record `occurred_at_server` alongside skew-checked `occurred_at_claimed`).<br>**Residual Risk:** Depends on accuracy/integrity of the server's own clock. |
| **H-14** | **No adversarial test suite.** Existing 36 tests (`recorder/test/*.test.js`, `backend/test/*.test.js`) cover happy paths + in-memory tampering + duplicate `event_id`, not HTTP adversarial attacks. | **NON-CORE** | **OPEN IN CURRENT CODE** | **Planned Non-Core Mitigation:** Add dedicated adversarial HTTP/protocol test suite covering forged coordinates, nonce replay/harvesting, `/recorder/events` injection, wrong-party actions, forged-clock ordering, self-signed bundles, and mock-client `live` refusal.<br>**Residual Risk:** Tests only cover known attack vectors; ongoing security review is required as `android/` and auth land. |
| **H-15** | **Missing deliverables: `android/`, `sim/`, `docs/threat-model.md`.** | **NON-CORE** | **PARTIALLY ADDRESSED (docs only); `android/` & `sim/` KNOWN OPEN ISSUE (NOT SOLVED)** | **Status:** `docs/threat-model.md` is created by this document. **`android/`** (QR + BLE mobile prototype) and **`sim/`** (simulation harness) do **not** exist in the workspace and remain **KNOWN OPEN ISSUE (NOT SOLVED)**. Note: `android/` BLE design must incorporate H-03 token binding. |
| **H-16** | **Two divergent canonical-JSON implementations; cross-language vectors unproven.** `recorder/src/canonical.js` (`canonicalizeJson`) vs `backend/src/common/canonical-json.js` (`canonicalize`); no Kotlin/Android canonicalization. | **NON-CORE** | **OPEN IN CURRENT CODE** | **Planned Non-Core Mitigation:** Unify on a single shared Node implementation or add cross-implementation differential tests with float edge-case golden vectors.<br>**Residual Risk (NOT SOLVED):** Cross-language Kotlin/Android float/Unicode JCS parity remains unverified until `android/` is built. |
| **H-17** | **Orphan writes across `fair.db`, `recorder.db`, and `.ots` files.** `resolver/index.js:createCommitment()` appends to Recorder before inserting into `commitments`; `recorder.js:runBatch()` writes `.ots` before committing batch transaction. | **NON-CORE** | **OPEN IN CURRENT CODE** | **Planned Non-Core Mitigation:** Insert commitment row first (or outbox/compensating cleanup) and write `.ots` file after SQLite batch commit + startup orphan reconciliation.<br>**Residual Risk:** Without distributed atomic commit across separate SQLite files, crash recovery relies on idempotent reconciliation. |
| **H-18** | **Error and information leakage.** `app.js` 500 handler leaks raw `err.message`; `GET` endpoints expose `ephemeral_qr_nonce`, party IDs, full histories, and rule snapshots anonymously. | **NON-CORE** | **OPEN IN CURRENT CODE** | **Planned Non-Core Mitigation:** Generic 500 JSON error + server-side log; strip `ephemeral_qr_nonce` from `GET`; authenticate Router & Commitment reads (H-01).<br>**Residual Risk:** Pseudonymous `party_id` correlation across commitments if identifiers are not scoped per relationship/marketplace. |
| **H-19** | **`MockRecorderClient` diverges from real recorder.** `backend/src/recorder-adapter/mock-recorder-client.js` generates `evt_00000001` (missing `_<8hex>`), fakes `live`/`testnet` OTS with JSON blobs, and skips binary OTS parsing in `verifyBundle()`. | **NON-CORE** | **OPEN IN CURRENT CODE** | **Planned Non-Core Mitigation:** Align event ID format, refuse `live`/`testnet` in mock, and delegate `verifyBundle` to shared `verifyReceiptBundle`.<br>**Residual Risk:** Mock tests still bypass real SQLite triggers (`store.js`) and real network OTS calendars; `LiveRecorderClient` e2e tests remain essential. |

### 2.2 Additional Observed Defects (D-01 through D-09)

| ID | Defect Summary & Code Location | Linkage | Current Codebase Status |
| :--- | :--- | :--- | :--- |
| **D-01** | `batches` table in `recorder/src/store.js` has `prevent_batches_delete` but no `BEFORE UPDATE` trigger; `merkle_root`, `ots_proof_base64`, `ots_status` are mutable via SQL `UPDATE`. | **H-08** | **OPEN IN CURRENT CODE** (non-core mitigation planned; SQL triggers still bypassable by OS file access). |
| **D-02** | `verifyReceiptBundle` (`recorder/src/verify.js:checkParty`) and `MockRecorderClient.verifyBundle` verify signatures against `bundle.recorder_pub_key` supplied inside the bundle itself (self-referential trust). | **H-06** | **OPEN IN CURRENT CODE** (non-core mitigation planned via pinned `FAIR_RECORDER_PUB_KEY`; still server-key attestation without H-02). |
| **D-03** | Unilateral terminal resolution & caller-asserted `first_party_present` (defaults `true`) in `backend/src/resolver/index.js:resolveCommitment` and `validation.js:validateResolveRequest`. | **H-11** | **KNOWN OPEN ISSUE (NOT SOLVED)** (pending a design decision; see `docs/h11-terminal-resolution-options.md`). |
| **D-04** | Orphan writes across `fair.db`, `recorder.db`, and `.ots` files in `createCommitment()` and `runBatch()`. | **H-17** | **OPEN IN CURRENT CODE** (non-core mitigation planned; startup reconciliation needed on crash). |
| **D-05** | Client-supplied `occurred_at` is hashed verbatim in `recorder/src/recorder.js:appendEvent()` / `crypto.js:computeEventHash()`, allowing hash-valid backdated history. | **H-13** | **OPEN IN CURRENT CODE** (non-core mitigation planned via server-stamped `occurred_at`). |
| **D-06** | HTTP 500 catch-all in `backend/src/app.js` returns `err.message` verbatim to callers. | **H-18** | **OPEN IN CURRENT CODE** (non-core mitigation planned via generic error response). |
| **D-07** | Missing deliverables: `android/` and `sim/` do not exist; `docs/threat-model.md` was missing. | **H-15** | **`docs/threat-model.md` created here; `android/` and `sim/` remain KNOWN OPEN ISSUE (NOT SOLVED)**. |
| **D-08** | Separate RFC 8785 implementations in `recorder/src/canonical.js` and `backend/src/common/canonical-json.js` with no cross-check and no Kotlin/Android vectors. | **H-16** | **OPEN IN CURRENT CODE** (Node unification non-core; Kotlin/Android parity **KNOWN OPEN ISSUE (NOT SOLVED)**). |
| **D-09** | `MockRecorderClient` event ID format (`evt_00000001`) diverges from `createRecorder` (`evt_00000001_<8hex>`). | **H-19** | **OPEN IN CURRENT CODE** (non-core mitigation planned). |

### 2.3 Out-of-Scope Known Flaws (#1 through #6)

All six out-of-scope protocol/product flaws remain **KNOWN OPEN ISSUE (NOT SOLVED)** in Phase 1 (verified absent from code; `backend/scoring/index.js` is confirmed to be an empty null-delta stub):

| # | Known Flaw | Status | Notes & Dependencies |
| :--- | :--- | :--- | :--- |
| **#1** | **No item-condition or service-quality oracle** | **KNOWN OPEN ISSUE (NOT SOLVED)** | Physical co-location (`PROXIMITY_VERIFIED`) does not verify textbook/equipment condition or tutoring quality (`docs/fsm.md` §5). |
| **#2** | **Scoring math unimplemented** | **KNOWN OPEN ISSUE (NOT SOLVED)** | `backend/scoring/index.js:evaluateScoringStub()` returns `null` deltas with `status: "unimplemented_stub"`. Zero formulas, decay, or anti-collusion caps exist. |
| **#3** | **No AI / statistical collusion & pattern watcher** | **KNOWN OPEN ISSUE (NOT SOLVED)** | No sybil, wash-trading, or repeated-pair anomaly detection exists in the codebase. |
| **#4** | **No "Login with FAIR" / OAuth identity federation** | **KNOWN OPEN ISSUE (NOT SOLVED)** | Interacts directly with **H-02** (party-held key identity model) and requires an open core decision. |
| **#5** | **No social vouching / key-loss recovery** | **KNOWN OPEN ISSUE (NOT SOLVED)** | No account/key recovery mechanism exists; interacts with **H-02** CORE identity/custody model. |
| **#6** | **Dhaka GPS calibration unvalidated** | **KNOWN OPEN ISSUE (NOT SOLVED)** | Default rule thresholds (`50m` proximity, `1000m` Zone A in `backend/src/engine/default-rules.js`) are configurable but uncalibrated against urban canyon / multipath error in Dhaka field conditions (blocked in part by missing `android/` and `sim/`). |

---

## 3. Product-level problem register

Open product-level problems, recorded so they are decided explicitly
rather than by accident. Items marked NEW have no ruling yet.

| # | Problem | Status |
| :--- | :--- | :--- |
| 1 | Up to 10 SIMs per NID; banned user returns on a new SIM | Design position: return is a reset to unknown (zero score, no record, starter weight only) — "bad to unknown" is itself the punishment, provided unknown ranks below proven. Residual: repeatable. Related: H-02. |
| 2 | Phone lost/stolen/shared; key recovery undecided | Known: out-of-scope flaw #5; divergence D-5 (social recovery, proposal only); H-02. |
| 3 | Fake accounts farming free starter weight | Appendix B parameter 1 (amount undecided) + H-02/H-03 identity. Sybil countermeasure undecided. |
| 4 | One party alone can declare no-show/completion | **H-11, held.** |
| 5 | GPS spoofable; QR proves phone presence, not work | **H-03, held** (gates Android). |
| 6 | Bluetooth: whitepaper excludes, code exposes `ble_challenge` | **D-1, held.** |
| 7 | Work quality unmeasured; garbage work still "completed" | Known: out-of-scope flaw #1 (no quality oracle). Scope ruling still needed: is quality FAIR's job or the app's? |
| 8 | +1 point per completion mints forever; inflation without a sink | Appendix B parameter 3. Mint settled 2026-12-12; burn/sink undecided. |
| 9 | Collusion farming: two parties fake-complete to mint points | Known in part: out-of-scope flaws #2/#3 (no scoring caps, no collusion watcher). Anti-farming rule undecided. |
| 10 | Failure deduction amount undecided | Appendix B parameter 3. |
| 11 | Starter weight amount undecided | Appendix B parameter 1 (principle settled 2026-12-12). |
| 12 | Locking points across many simultaneous commitments beyond capacity | **NEW.** No rule recorded. Appendix B adjacent. |
| 13 | Established users lock big weight easily; poor newcomers cannot take big jobs — wealth advantage returns | **NEW.** Philosophy-level; a later transfer market partly answers, launch phase does not. |
| 14 | One bad period scars the record; no decay/expiry decided | **NEW.** (Scoring stub has no decay — flaw #2.) |
| 15 | Extortion via outcome declaration ("discount or I mark no-show", either direction) | H-11 adjacent; dispute side is #17. |
| 16 | Arbitration layer does not exist yet; contested cases have no court | Known sequencing: the Engine flags, arbitration decides. Interim process undecided. |
| 17 | No dispute process or appeal timeline decided | **NEW.** |
| 18 | Livelihood-affecting records without legal entity / data-protection basis (shadow credit bureau risk) | **NEW.** Flagged in 2026-12-11 competitor research. |
| 19 | Correction of a wrong record: Recorder is append-only, correction rules undecided | **NEW.** |
| 20 | One server, one database: single point of failure/trust vs "decentralized" ambition | Known Phase-1 posture (§1, TB-5). |
| 21 | Server could alter records before hourly anchoring | Known: H-08/D-01 area, §1 TB-5. |
| 22 | Zero budget: no security audit, legal review, or abuse team | Known constraint . |
| 23 | Cold start: score useless until apps read it | Known; shipping with a first marketplace client is the standing answer. |
| 24 | The first client must win its market or FAIR has no first payer | Known first-client risk. |
| 25 | Later transfer market: bought points could signal false trust to buyers who conflate weight with score | Future phase; design ruling: bought points run promises, never raise score. Presentation rule still needed when that phase opens. |

Summary: of 25, the already-gated core (H-11, H-02, H-03, D-1, Appendix B)
covers #2–#6, #8, #10, #11 and part of #15; known posture/research covers
