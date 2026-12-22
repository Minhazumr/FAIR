# FAIR Protocol — Marketplace Integration Layer Contract

- **Spec Version:** `1.0.0`
- **Target Protocol Surface:** [docs/api-contracts.yaml](docs/api-contracts.yaml) (`1.0.0`), [docs/fsm.md](docs/fsm.md) (`1.0.0`)
- **Verified Runtime Baseline:** Node.js v24 backend (`32/32` tests passing) & Recorder core (`30/30` tests passing), zero external dependencies
- **Status:** Draft Contract — **Contains `TBD` sections blocked on open open core decisions (`H-02`, `H-03 Trust Root`, `H-11`)**

---

## 1. Integration Scope & Architectural Boundary

A **service marketplace** is FAIR's first integration target. The marketplace owns user onboarding, booking discovery, scheduling, payment/escrow UI (if any), and local KYC/PII storage. FAIR serves strictly as the **protocol and third-party behavioral trust layer** over the deterministic commitment FSM, versioned rule engine, and immutable Recorder log.

### Hard Constraints & Exclusions (`docs/api-contracts.yaml`)
1. **Zero KYC in FAIR:** The marketplace **MUST NOT** send names, phone numbers, national IDs, emails, or payment details to any FAIR endpoint. Parties are identified only by pseudonymous SIM+device anchor IDs (`party_a_id`, `party_b_id`) and hex-encoded Ed25519 public keys (`party_a_pub_key`, `party_b_pub_key`).
2. **Zero External / Paid Dependencies & Switchable Adapter:** Marketplace integration code **MUST** isolate all HTTP calls to FAIR behind a switchable internal client/adapter interface so authentication, transport, or hosting changes can be swapped without rewriting marketplace booking logic. No proprietary cloud, paid API, or OAuth dependency is assumed.
3. **Explicit Protocol Exclusions (Not Present in FAIR v1.0.0):**
   - **No scoring math:** FAIR returns `scoring_stub` (`status: "unimplemented_stub"`, `activity_points_delta: null`, `fairness_points_delta: null`). The marketplace **MUST NOT** infer or compute FAIR Activity/Fairness Points locally as protocol truth.
   - **No "Login with FAIR" OAuth:** FAIR is not an OAuth/SSO identity provider.
   - **No AI watcher, no social recovery, no item/service quality oracle:** Physical proximity proves co-location only (Known Flaw #1), not item condition or tutoring/service quality.
4. **No Invented Endpoints:** This contract covers **only** the verified `docs/api-contracts.yaml` (`1.0.0`) API surface.

### Marketplace Role vs. Device Role
In the hardened backend (`backend/src/app.js`), FAIR authenticates callers via API key (`X-API-Key` or `Authorization: Bearer <key>`) across three roles: `client`, `service`, and `admin`.
- The **marketplace backend** holds a `client`-role API key to call Engine reads, Resolver transitions, Recorder receipt/batch reads & verification, and Router queries.
- End-user mobile devices **MUST NOT** hold `service` or `admin` keys, and **MUST NOT** call `POST /api/v1/recorder/events`, `POST /api/v1/engine/rules`, or `POST /api/v1/recorder/batches/run`.

---

## 2. End-to-End Service-Booking Commitment Lifecycle

All Phase 1 verticals (`tutor_booking`, `equipment_loan`, `textbook_exchange`) execute the exact same 10-state deterministic FSM defined in [docs/fsm.md](docs/fsm.md). For service bookings (e.g., `tutor_booking` or `equipment_loan`), the marketplace drives the following end-to-end call sequence:

```mermaid
sequenceDiagram
    autonumber
    participant MA as Party A Device (Client/Tutor/Lender)
    participant MP as Marketplace Backend (client role)
    participant FAIR as FAIR Core API (:8080)
    participant MB as Party B Device (Provider/Student/Borrower)

    MP->>FAIR: GET /health & GET /api/v1/engine/rules/{vertical}/{version}
    FAIR-->>MP: RuleConfig + canonical rule_version (sha256:...)

    Note over MP,FAIR: T0: Booking confirmed -> Create & pin commitment
    MP->>FAIR: POST /api/v1/resolver/commitments (expected_rule_version)
    FAIR-->>MP: 201 CREATED + COMMITMENT_CREATED event + dual receipts (unbatched)

    Note over MA,FAIR: T1: First party arrives at meeting point
    MA->>MP: GeoPin (anchor_pin)
    MP->>FAIR: POST /api/v1/resolver/commitments/{id}/anchor
    FAIR-->>MP: 200 ANCHOR_DROPPED + ephemeral_qr_nonce + ble_challenge + receipts
    MP-->>MA: Relay ephemeral_qr_nonce & ble_challenge (session-only)

    Note over MA,MB: Local physical handshake (QR scan + BLE or Wi-Fi subnet)
    MA-->>MB: QR (qr_nonce) + BLE handshake token

    Note over MB,FAIR: T4: Second party verifies co-location
    MB->>MP: verifier_pin + qr_nonce + ble_handshake_token (or wifi_ip_match)
    MP->>FAIR: POST /api/v1/resolver/commitments/{id}/proximity-proof
    FAIR-->>MP: 200 PROXIMITY_VERIFIED + receipts

    Note over MP,FAIR: T9 (or T3/T5/T6/T7/T8): Terminal Resolution [TBD: H-11]
    MP->>FAIR: POST /api/v1/resolver/commitments/{id}/resolve
    FAIR-->>MP: 200 COMPLETED (+ vertical_outcome) + receipts + scoring_stub

    Note over MP,FAIR: Post-batch proof upgrade & verification
    MP->>FAIR: GET /api/v1/recorder/events/{event_id}/receipts
    FAIR-->>MP: ReceiptProofBundle (merkle_proof + ots_anchor populated)
    MP->>FAIR: POST /api/v1/recorder/verify
    FAIR-->>MP: { valid: true, ... }
```

### Step-by-Step Endpoint Sequence

#### Step 0 — Health & Rule Discovery (`rule_version` Pinning Preparation)
1. **`GET /health`** *(public)*: Verify `status === "ok"`, `subsystems.sqlite === "ok"`, `subsystems.recorder === "ok"`, and inspect `subsystems.ots_mode` (`live`, `testnet`, or `mock_calendar`).
2. **`GET /api/v1/engine/rules`** *(optional `?vertical=...`)* or **`GET /api/v1/engine/rules/{vertical}/{version}`** *(public)*: Fetch the approved `RuleConfig` before showing commitment terms to users. Extract `rule_id`, `rule_version_tag`, `rule_version` (`sha256:...` RFC 8785 JCS digest), and numeric thresholds (`proximity_threshold_meters`, `zone_a_min_meters`, `presence_timer_seconds`, `arrival_window_seconds`).
   - *Rule governance note:* `POST /api/v1/engine/rules` requires `admin` or `service` role and is **not** called during normal booking creation. By default, the backend freezes Phase 1 default rules (`freezeDefaultRules: true`) and rejects unallowlisted rules with `403 RULE_NOT_ALLOWLISTED`.

#### Step 1 — Create Commitment with `rule_version` Pinning (`T0`: `-> CREATED`)
- **`POST /api/v1/resolver/commitments`** *(role: `client`)*
  - Marketplace pins `vertical`, `rule_id`, `rule_version_tag`, and `expected_rule_version` (the `sha256:...` hash obtained in Step 0).
  - FAIR validates both parties are distinct, verifies `expected_rule_version` matches the Engine's recomputed RFC 8785 hash, freezes `rule_snapshot` onto the commitment record, computes `expires_at = scheduled_at + rule_snapshot.arrival_window_seconds`, synchronously appends `COMMITMENT_CREATED` to the Recorder, and returns HTTP `201` with `{ commitment, event, receipts, scoring_stub: null }`.

#### Step 2 — State Inspection & Pre-Arrival Cancellation (`T2`: `CREATED -> CANCELLED_PRE_ARRIVAL`)
- **`GET /api/v1/resolver/commitments/{id}`** *(role: `client`)*: Read current `CommitmentRecord` state and frozen `rule_snapshot`. Note that `ephemeral_qr_nonce` is always `null` on `GET` responses (stripped by H-03(a) hardening).
- **`POST /api/v1/resolver/commitments/{id}/cancel`** *(role: `client`)*: If either party cancels before any anchor is dropped and while `server_time <= expires_at`, transitions `CREATED -> CANCELLED_PRE_ARRIVAL`, logs `COMMITMENT_CANCELLED_PRE_ARRIVAL`, and returns `{ commitment, event, receipts, scoring_stub }`.

#### Step 3 — Anchor Drop by First Arrival (`T1`: `CREATED -> ANCHOR_DROPPED`)
- **`POST /api/v1/resolver/commitments/{id}/anchor`** *(role: `client`)*
  - Triggered when the first party (`party_a_id` or `party_b_id`) physically arrives at the meeting point within `expires_at`.
  - FAIR validates pin timestamp skew, `accuracy_meters` ceiling, and distance from `meeting_point_hint` (if configured), sets `first_arrival_party_id`, calculates `presence_deadline_at = evaluated_at + rule_snapshot.presence_timer_seconds`, generates `ephemeral_qr_nonce` and `ble_challenge` (`ble_ch_<64hex>`), logs `ANCHOR_DROPPED`, and returns HTTP `200`.
  - **Critical marketplace routing rule:** Only `POST /anchor` returns the live `commitment.ephemeral_qr_nonce` and `ble_challenge`. The marketplace **MUST** deliver these strictly to the first-arrival party's active session (to display the QR and advertise/exchange the BLE challenge) and **MUST NOT** leak them to the second party via API or notifications; the second party must acquire them locally via physical QR scan / BLE handshake.

#### Step 4 — Proximity Proof by Second Arrival (`T4`: `ANCHOR_DROPPED -> PROXIMITY_VERIFIED`)
- **`POST /api/v1/resolver/commitments/{id}/proximity-proof`** *(role: `client`)*
  - Triggered by the **other** party (`party_id !== first_arrival_party_id`) within `window_end = max(expires_at, presence_deadline_at)`.
  - Supports `proof_method: "ble_qr"` (requires valid `qr_nonce` + `ble_handshake_token`) or `proof_method: "wifi_fallback"` (requires valid `qr_nonce` + matching local subnet in `wifi_ip_match`).
  - FAIR verifies `anchor_pin` matches the committed anchor, checks timestamp skew and `accuracy_meters` on both pins, verifies the challenge/Wi-Fi proof, computes server-side WGS-84 Haversine distance (`R = 6,371,000 m`), enforces `distance <= rule_snapshot.proximity_threshold_meters`, logs `PROXIMITY_VERIFIED`, and returns HTTP `200`.

#### Step 5 — Terminal Resolution (`T9`, `T3`, `T5`, `T6`, `T7`, `T8`)
- **`POST /api/v1/resolver/commitments/{id}/resolve`** *(role: `client` — **see `TBD` notice below**)*
  - **Happy Path (`T9`: `PROXIMITY_VERIFIED -> COMPLETED`):** Called with `resolution_action: "complete"` after proximity is verified. Sets deterministic `vertical_outcome` (`TUTOR_SESSION_COMPLETED`, `EQUIPMENT_LOAN_FULFILLED`, or `TEXTBOOK_EXCHANGED`), logs `COMMITMENT_COMPLETED`, and returns `{ commitment, event, receipts, scoring_stub }`.
  - **Timeout / Abandonment / No-Show Paths:**
    - `T3` (`CREATED -> EXPIRED`): when `t > expires_at`.
    - `T5` (`ANCHOR_DROPPED -> ABANDONED_EARLY`): when `first_arrival_party_id` calls `resolution_action: "abandon_early"` (or supplies `first_party_pin` outside `proximity_threshold_meters`) while `t < presence_deadline_at`.
    - `T6` (`ANCHOR_DROPPED -> PRESENCE_TIMER_EXPIRED`): when `t >= presence_deadline_at` and `first_party_present == false`.
    - `T7` (`ANCHOR_DROPPED -> NO_SHOW_ZONE_A`): when `t >= window_end`, `first_party_present == true`, and `second_party_pin` is `null` or `> rule_snapshot.zone_a_min_meters`.
    - `T8` (`ANCHOR_DROPPED -> NO_SHOW_ZONE_B_SAFETY_TAX`): when `t >= window_end`, `first_party_present == true`, and `rule_snapshot.proximity_threshold_meters < d <= rule_snapshot.zone_a_min_meters`.
  - **`TBD (Open Dependency H-11 & H-02)`:** Exact caller authority (`party_a`/`party_b` vs. `system:resolver`), whether `first_party_present` / `second_party_pin` remain caller-supplied or move to server-observed check-ins, and whether `T9` requires mutual confirmation are **TBD** pending a design decision (see Section 6).

#### Step 6 — Event Logging Model (`POST /api/v1/recorder/events`)
- Every Resolver transition (`T0`–`T9`) **synchronously appends** its event to the Recorder and returns `{ event, receipts }` directly in `CommitmentTransitionResponse`.
- **`POST /api/v1/recorder/events`** *(role: `service` only)* is an internal/service-level endpoint guarded by FSM transition checks, `OCCURRED_AT_OUT_OF_WINDOW` skew enforcement, and `SYSTEM_ACTOR_FORBIDDEN` (`system:resolver` cannot be spoofed over HTTP). **The marketplace `client` MUST NOT call `POST /api/v1/recorder/events` directly**; all booking events must flow through the Resolver endpoints in Steps 1–5.

#### Step 7 — Receipt Retrieval, Batching & OTS Verification
1. **`GET /api/v1/recorder/events/{event_id}/receipts`** *(role: `client`)*: Retrieve the latest `ReceiptProofBundle` for any logged `event_id`. Initially `merkle_proof` and `ots_anchor` are `null`; once the hourly batch job runs, both fields become populated.
2. **`POST /api/v1/recorder/batches/run`** *(role: `admin` or `service` only)*: Operational trigger (supplementing the backend's `FAIR_BATCH_INTERVAL_SECONDS` scheduler, default `3600`s) to Merkle-batch unbatched events and submit the root to OpenTimestamps (`live`, `testnet`, or `mock_calendar`). Not called by end-user devices.
3. **`GET /api/v1/recorder/batches/{batch_id}`** *(role: `client`)*: Poll `BatchSummary` to track `ots_anchor.status` (`pending` vs. `anchored` vs. `mock_anchored`), `merkle_root`, and `bitcoin_block_height`.
4. **`POST /api/v1/recorder/verify`** *(role: `client`)*: Submit a `ReceiptProofBundle` to verify dual-party Ed25519 signatures, Merkle inclusion proof (if batched), and OTS artifact. In the hardened backend, callers can also pass `?require_batched=true` and `?require_anchored=true` to enforce full Bitcoin-anchored verification.

#### Step 8 — Inter-App History & Routing Queries
- **`GET /api/v1/router/parties/{party_id}/commitments`** *(role: `client`, optional `?vertical=&state=`)*: Retrieve a SIM+device ID's commitment history across apps (`ephemeral_qr_nonce` stripped; returns `scoring_status: "unimplemented_stub"`).
- **`GET /api/v1/router/commitments/{id}/route`** *(role: `client`)*: Retrieve the full inter-app routing envelope `{ commitment, events, scoring_stub }` for auditing or cross-app display.

---

## 3. Marketplace-Supplied Data per API Call

### Common Identity, Authentication & Formatting Rules
- **Auth Header:** `X-API-Key: <marketplace_client_key>` or `Authorization: Bearer <marketplace_client_key>` on all protected routes.
- **Party IDs (`party_a_id`, `party_b_id`):** Pseudonymous SIM+device anchor IDs matching `^[a-zA-Z0-9][a-zA-Z0-9:._-]{7,127}$` (`party_a_id !== party_b_id`). No PII/KYC.
- **Party Public Keys (`party_a_pub_key`, `party_b_pub_key`):** 64-character lowercase hex Ed25519 public keys (`^[0-9a-f]{64}$`).
  - **`TBD (Open Dependency H-02)`:** Key provisioning, rotation, and per-request / per-receipt signature verification against `party_a_pub_key` / `party_b_pub_key` are **TBD**. Today the marketplace supplies valid 64-hex Ed25519 keys for persistence in commitments and events, and FAIR does not yet verify party signatures over requests or receipts.
- **Pin Data (`GeoPin`):** `{ lat, lon, timestamp, accuracy_meters }`:
  - `lat` in `[-90, 90]`, `lon` in `[-180, 180]`, `timestamp` in ISO-8601.
  - `accuracy_meters` is validated against `rule_snapshot.vertical_params.max_accuracy_meters` if set, otherwise `rule_snapshot.proximity_threshold_meters` (default `50m`). Pins exceeding the ceiling fail with `422 ACCURACY_CEILING_EXCEEDED`.
  - `timestamp` must fall within `pinTimestampSkewSeconds` (default `300s`) of server evaluation time (`422 PIN_TIMESTAMP_OUT_OF_WINDOW`).
- **Clock Field (`evaluated_at`):** Optional in schemas for simulation/testing, but **ignored in production** where `FAIR_TEST_CLOCK_OVERRIDE` defaults to `false` and FAIR uses authoritative server UTC time.
- **Strict Payload Validation:** FAIR rejects unknown JSON keys (`400 UNKNOWN_FIELD`). In particular, **do not send `verifier_signature`** in `ProximityProof` (removed under H-03(c); any future party-signature field is **TBD under H-02**).

### Per-Call Required & Optional Input Matrix

| Endpoint | Required Marketplace Data | Optional Marketplace Data | Notes / Constraints |
| :--- | :--- | :--- | :--- |
| `GET /health` | *(none)* | *(none)* | Public readiness probe. |
| `GET /api/v1/engine/rules` | *(none)* | Query `vertical` (`textbook_exchange`, `equipment_loan`, `tutor_booking`) | Public read; use to discover approved rules. |
| `GET /api/v1/engine/rules/{vertical}/{version}` | Path `vertical`, `version` (semver tag e.g. `1.0.0` or `sha256:...`) | *(none)* | Use returned `rule_version` for pinning. |
| `POST /api/v1/resolver/commitments` | `party_a_id`, `party_b_id`, `party_a_pub_key`, `party_b_pub_key`, `vertical`, `rule_id`, `rule_version_tag`, `scheduled_at` | `commitment_id` (`^[a-zA-Z0-9][a-zA-Z0-9_-]{7,63}$`), `expected_rule_version` (`sha256:...` — **strongly recommended**), `meeting_point_hint` (`{ lat, lon, label? }`), `metadata` (flat `{ string\|int\|bool\|null }` map, e.g. `booking_ref`, `parent_commitment_id`) | Always supply `expected_rule_version` so rule drift fails closed with `409 RULE_VERSION_MISMATCH`. |
| `GET /api/v1/resolver/commitments/{id}` | Path `id` | *(none)* | Returns sanitized record (`ephemeral_qr_nonce: null`). |
| `POST /api/v1/resolver/commitments/{id}/anchor` | Path `id`, `party_id`, `anchor_pin` (`lat`, `lon`, `timestamp`, `accuracy_meters`) | `evaluated_at` *(ignored unless test clock enabled)* | `party_id` must be `party_a_id` or `party_b_id`. If `meeting_point_hint` is set, `anchor_pin` must be within `vertical_params.meeting_point_radius_meters` (default `zone_a_min_meters`). |
| `POST /api/v1/resolver/commitments/{id}/proximity-proof` | Path `id`, `schema_version` (`"1.0.0"`), `commitment_id` (must equal path `id`), `party_id` (`!= first_arrival_party_id`), `proof_method` (`"ble_qr"` \| `"wifi_fallback"`), `anchor_pin` (exact match to committed anchor), `verifier_pin`, `qr_nonce`, plus `ble_handshake_token` (if `ble_qr`) or `wifi_ip_match` (if `wifi_fallback`: `{ party_a_ip, party_b_ip, subnet_cidr? }`) | `evaluated_at` *(ignored in prod)* | `ble_handshake_token` must satisfy server challenge binding (`ble_ch_<64hex>`); omit `verifier_signature`. |
| `POST /api/v1/resolver/commitments/{id}/resolve` | Path `id`, `actor_id` (**TBD: H-11**) | `resolution_action` (`"complete"` \| `"abandon_early"` \| `"check_timeout"`, default `"check_timeout"`), `first_party_present` (**TBD: H-11**, boolean, default `true`), `first_party_pin` (**TBD: H-11**), `second_party_pin` (**TBD: H-11**), `evaluated_at` | See Section 6 (**H-11**): actor authority and caller-supplied presence/pin fields are **TBD**. |
| `POST /api/v1/resolver/commitments/{id}/cancel` | Path `id`, `party_id` | `reason`, `evaluated_at` | Valid only in `CREATED` at `t <= expires_at`. |
| `GET /api/v1/recorder/events/{event_id}/receipts` | Path `event_id` | *(none)* | Polled after batching to fetch `merkle_proof` and `ots_anchor`. |
| `GET /api/v1/recorder/batches/{batch_id}` | Path `batch_id` | *(none)* | Polled to inspect OTS anchor confirmation status. |
| `POST /api/v1/recorder/verify` | Full `ReceiptProofBundle` JSON body | Query `?require_batched=true&require_anchored=true` | Bundle must match `ReceiptProofBundle` schema (`12` exact fields, no extra keys). |
| `GET /api/v1/router/parties/{party_id}/commitments` | Path `party_id` | Query `vertical`, `state` | Returns history for pseudonymous ID + `scoring_status: "unimplemented_stub"`. |
| `GET /api/v1/router/commitments/{id}/route` | Path `id` | *(none)* | Returns `{ commitment, events, scoring_stub }`. |

---

## 4. What FAIR Returns & Marketplace Storage Contract

### Key Response Envelopes from FAIR
1. **`RuleConfig`** (`GET /engine/rules*`): `schema_version`, `rule_id`, `vertical`, `rule_version_tag`, numeric thresholds, `vertical_params`, `canonicalization: "RFC8785-JCS"`, `rule_version` (`sha256:...`), `created_at`.
2. **`CommitmentTransitionResponse`** (`POST /commitments`, `/anchor`, `/proximity-proof`, `/resolve`, `/cancel`):
   - `commitment`: full `CommitmentRecord` (note: `POST /anchor` additionally includes `commitment.ephemeral_qr_nonce` and top-level `ble_challenge`).
   - `event`: hash-chained `RecorderEvent` (`event_id`, `seq`, `prev_hash`, `event_hash`, `occurred_at`, `payload`).
   - `receipts`: `ReceiptProofBundle` (`event_id`, `seq`, `event_hash`, `issued_at`, `recorder_pub_key`, `party_a_receipt`, `party_b_receipt`, `merkle_proof`, `ots_anchor`).
   - `scoring_stub`: `null` on non-terminal transitions; `ScoringOutput` (`status: "unimplemented_stub"`, `activity_points_delta: null`, `fairness_points_delta: null`) on terminal transitions.
3. **`BatchSummary`** (`GET /recorder/batches/{batch_id}`): `batch_id`, `status` (`"batched"` | `"empty_noop"`), `event_count`, `start_seq`, `end_seq`, `merkle_root`, `ots_anchor` (`mode`, `status`, `calendar_url`, `ots_proof_base64`, `bitcoin_block_height`, `anchored_at`), `created_at`.
4. **`VerifyResponse`** (`POST /recorder/verify`): `{ valid, party_a_signature_valid, party_b_signature_valid, merkle_proof_valid, ots_anchor_valid, errors }`.
5. **`RouteEnvelope`** (`GET /router/commitments/{id}/route`): `{ commitment, events, scoring_stub }`.

### What the Marketplace Must Store Locally
To support dispute auditability, offline-resilient booking UX, and independent receipt verification, the marketplace **MUST** persist:

| Data Category | Required Fields to Store | Retention & Handling Rules |
| :--- | :--- | :--- |
| **Booking ↔ Commitment Mapping** | `marketplace_booking_id`, `commitment_id`, `vertical`, `party_a_id`, `party_b_id`, internal user-ID mapping | Keep PII/user mapping strictly inside the marketplace database; never send PII to FAIR. |
| **Pinned Rule Snapshot** | `rule_id`, `rule_version_tag`, `rule_version` (`sha256:...`), `rule_snapshot`, `scheduled_at`, `expires_at`, `presence_deadline_at` | Treat `rule_snapshot` as immutable for the commitment's lifetime; drive countdown timers and UI radius hints from these exact values. |
| **Ephemeral Handshake Secret** | `ephemeral_qr_nonce`, `ble_challenge` (from `POST /anchor` only) | **Ephemeral / active-session only.** Deliver exclusively to the first-arrival party's device; purge or expire after terminal state. |
| **Event & Dual-Receipt Bundles** | Every `event_id`, `seq`, `event_hash`, `prev_hash`, `occurred_at`, and full `ReceiptProofBundle` (`recorder_pub_key`, `party_a_receipt`, `party_b_receipt`) | Store append-only per booking transition; update `merkle_proof` and `ots_anchor` once batched. |
| **Merkle & OTS Artifacts** | `batch_id`, `merkle_root`, `merkle_proof` (`leaf_hash`, `leaf_index`, `tree_size`, `siblings`), `ots_anchor` (`mode`, `status`, `calendar_url`, `ots_proof_base64`, `bitcoin_block_height`, `anchored_at`) | Store latest upgraded `ots_anchor`; track proof lifecycle (`UNBATCHED -> PENDING_OTS -> ANCHORED`). |
| **Pinned Recorder Public Key** | Out-of-band configured `expected_recorder_pub_key` (64-hex Ed25519) | **MUST** verify `bundle.recorder_pub_key === expected_recorder_pub_key` before trusting any bundle (mitigates self-referential key trust, H-06). |
| **Terminal Outcome** | `state`, `vertical_outcome`, `resolved_at` | Do **not** persist `scoring_stub` deltas as active scores (`null` until scoring is designed). |

---

## 5. Error & Edge-Case Handling

All FAIR errors conform to `ErrorResponse`: `{ "error_code": string, "message": string, "details"?: object }`.

### HTTP Status & Error-Code Handling Matrix

| HTTP Status | Observed `error_code` Values | Meaning | Required Marketplace Action |
| :--- | :--- | :--- | :--- |
| **`400`** | `INVALID_PAYLOAD`, `INVALID_JSON`, `EMPTY_BODY`, `PAYLOAD_TOO_LARGE`, `UNKNOWN_FIELD`, `MISSING_FIELD`, `INVALID_FIELD`, `INVALID_VERTICAL`, `INVALID_STATE`, `INVALID_TIMESTAMP`, `INVALID_SCHEMA_VERSION`, `INVALID_PROOF_METHOD`, `INVALID_EVENT_TYPE`, `INVALID_RULE_THRESHOLDS`, `COMMITMENT_ID_MISMATCH`, `SAME_PARTY_NOT_ALLOWED`, `INVALID_URL_ENCODING` | Malformed request or schema violation | **Do not retry.** Log bug/telemetry, validate local payload construction (including ensuring `verifier_signature` is omitted), and surface a generic booking validation error. |
| **`401`** | `UNAUTHORIZED` | Missing or invalid API key | Fail closed; alert ops to check marketplace `client` API key configuration/rotation. |
| **`403`** | `FORBIDDEN`, `RULE_NOT_ALLOWLISTED`, `SYSTEM_ACTOR_FORBIDDEN` | Role not permitted, actor not party A/B, first arrival calling `/proximity-proof`, or unallowlisted rule | Do not retry. Check caller party role (ensure first arrival does not submit `/proximity-proof`); if `RULE_NOT_ALLOWLISTED`, refresh approved rules from `GET /engine/rules`. |
| **`404`** | `RULE_NOT_FOUND`, `COMMITMENT_NOT_FOUND`, `NOT_FOUND`, `ROUTE_NOT_FOUND` | Missing rule, commitment, event, batch, or route | Verify `commitment_id`/`event_id`/`batch_id`; if `RULE_NOT_FOUND`, re-sync Engine rule catalog before booking creation. |
| **`409`** | `INVALID_STATE_TRANSITION`, `COMMITMENT_ALREADY_EXISTS`, `RULE_VERSION_MISMATCH`, `RULE_VERSION_TAG_MISMATCH`, `RULE_ID_MISMATCH`, `RULE_INTEGRITY_ERROR`, `CONFLICT` | FSM guard failed, concurrent transition, duplicate ID, or pinned rule hash mismatch | **Reconcile state:** Call `GET /resolver/commitments/{id}` to sync latest FSM state.<br>- If `expires_at` / `window_end` passed: transition UX to resolution (`POST /resolve`).<br>- If `RULE_VERSION_MISMATCH`: fetch updated rule, require user re-confirmation of new terms before re-creating.<br>- If `COMMITMENT_ALREADY_EXISTS` on retry: treat as idempotent lookup via `GET /commitments/{id}`. |
| **`422`** | `PROXIMITY_THRESHOLD_EXCEEDED`, `ANCHOR_OUTSIDE_MEETING_RADIUS`, `ACCURACY_CEILING_EXCEEDED`, `PIN_TIMESTAMP_OUT_OF_WINDOW`, `INVALID_QR_NONCE`, `ANCHOR_PIN_MISMATCH`, `INVALID_BLE_HANDSHAKE_TOKEN`, `WIFI_SUBNET_MISMATCH`, `OCCURRED_AT_OUT_OF_WINDOW` | Deterministic geo/proof/time-window check failed; **FSM state did not advance** | **Recoverable in-window:** Commitment remains in `CREATED` (on `/anchor` 422) or `ANCHOR_DROPPED` (on `/proximity-proof` 422).<br>- `ACCURACY_CEILING_EXCEEDED`: ask device to wait for tighter GPS fix.<br>- `PROXIMITY_THRESHOLD_EXCEEDED`: guide second party closer to anchor (`details.distance_meters` vs. `details.proximity_threshold_meters`).<br>- `INVALID_QR_NONCE` / `INVALID_BLE_HANDSHAKE_TOKEN`: prompt fresh QR scan + BLE handshake.<br>- `WIFI_SUBNET_MISMATCH`: fall back to `ble_qr` or join same local Wi-Fi.<br>- `PIN_TIMESTAMP_OUT_OF_WINDOW`: re-capture fresh device GeoPin and retry immediately. |
| **`429`** | `RATE_LIMIT_EXCEEDED` | Rate limiter triggered (`Retry-After` header included) | Respect `Retry-After` seconds and apply jittered exponential backoff; cache `GET /engine/rules` locally. |
| **`500`** | `INTERNAL_SERVER_ERROR` | Unexpected server failure | Retry idempotently only on `GET` or `POST /commitments` (with explicit client-generated `commitment_id`); for transitions, call `GET /commitments/{id}` first to confirm whether the transition committed. |

### Mandatory Lifecycle Edge-Case Playbooks

1. **Unbatched Receipts (`merkle_proof: null`, `ots_anchor: null`)**
   - Every transition response returns synchronous dual-party Ed25519 receipts **before** Merkle batching runs (`FAIR_BATCH_INTERVAL_SECONDS`, default `3600`s).
   - **Marketplace behavior:**
     - Immediately verify the unbatched bundle (`POST /api/v1/recorder/verify` without `require_batched=true`) and check `bundle.recorder_pub_key` against the marketplace's pinned key.
     - Persist the booking's proof status as `UNBATCHED` (receipt issued, not yet Merkle-included or Bitcoin-anchored).
     - Enqueue a background poller on `GET /api/v1/recorder/events/{event_id}/receipts` (scheduled after the batch interval, with backoff) until both `merkle_proof` and `ots_anchor` are non-null.
     - **MUST NOT** treat an unbatched receipt as externally Bitcoin-anchored evidence.

2. **Pending OTS Anchor (`ots_anchor.status === "pending"` vs. `"anchored"` vs. `"mock_anchored"`)**
   - Once batched, `ots_anchor.status` is initially `"pending"` (`bitcoin_block_height: null`) in `live`/`testnet` mode until an OpenTimestamps calendar upgrades the proof to a confirmed Bitcoin block (`status: "anchored"`, non-null integer `bitcoin_block_height`). In `mock_calendar` mode (dev/test only), `status` is `"mock_anchored"`.
   - **Marketplace behavior:**
     - Reject `mode === "mock_calendar"` or `status === "mock_anchored"` in production (`POST /api/v1/recorder/verify?require_batched=true&require_anchored=true` enforces this server-side and returns `valid: false` for `pending` or `mock_anchored`).
     - Treat `status === "pending"` as `PENDING_OTS_CONFIRMATION` (calendar submission recorded, awaiting Bitcoin block confirmation).
     - Poll `GET /api/v1/recorder/batches/{batch_id}` (or `GET /api/v1/recorder/events/{event_id}/receipts`) on a slow interval until `ots_anchor.status === "anchored"` and `bitcoin_block_height` is populated, then update stored proof artifacts and re-run strict verification.

3. **Clock Skew & Window-Boundary Races**
   - In production (`FAIR_TEST_CLOCK_OVERRIDE=false`), FAIR uses server UTC for all FSM guards (`expires_at`, `presence_deadline_at`, `window_end`) and pin skew checks.
   - If a client calls `/anchor`, `/cancel`, or `/proximity-proof` right as a deadline passes and receives `409 INVALID_STATE_TRANSITION`, the marketplace must immediately query `GET /commitments/{id}` and invoke `/resolve` (within the limits of `H-11` below) rather than retrying the expired action.
   - If a caller invokes `/resolve` with `second_party_pin` inside `proximity_threshold_meters`, FAIR rejects with `409 INVALID_STATE_TRANSITION` — the second party must use `/proximity-proof` while `t <= window_end`.

---

## 6. OPEN DEPENDENCIES (TBD — Pending Owner CORE Decisions)

The following protocol-level decisions remain **OPEN** for the project maintainers. **Every integration behavior marked `TBD` below MUST remain behind switchable interfaces in the marketplace, and the marketplace MUST NOT resolve or work around these decisions with ad-hoc assumptions.**

| ID | Open Core Decision | What Is `TBD` in This Contract | What the Marketplace MUST NOT Assume Meantime |
| :--- | :--- | :--- | :--- |
| **H-02** | **Party-Held Receipt Keys & Identity Model** *(interacts with Known Flaws #4 & #5)* | - How end-user Ed25519 keypairs (`party_a_pub_key`, `party_b_pub_key`) are provisioned, rotated, and recovered.<br>- Whether party endpoints (`/anchor`, `/proximity-proof`, `/cancel`, `/resolve`) will require per-party Ed25519 request signatures (`verifier_signature` or signed envelopes).<br>- Whether `party_a_receipt` / `party_b_receipt` will carry party-held signatures or co-signatures instead of only the single Recorder server signature. | - **MUST NOT** assume current receipts prove cryptographic consent or non-repudiation by Party A or Party B (today both receipts are server-signed attestations by `recorder_pub_key`, and `party_*_pub_key` is stored without request-signature verification).<br>- **MUST NOT** assume a compromised `client`-role marketplace key cannot impersonate `party_a_id`/`party_b_id`.<br>- **MUST NOT** build OAuth/"Login with FAIR" or social-vouching key recovery into the integration. |
| **H-03 Trust Root** | **Device / Location Attestation vs. Self-Asserted GPS** | - Whether proximity proofs and GeoPins will require platform device/location attestation (e.g., Play Integrity / signed GNSS) or remain self-asserted with protocol/economic friction. | - **MUST NOT** assume `GeoPin` coordinates, `ble_handshake_token`, or `wifi_ip_match` are immune to rooted devices, GPS spoofing apps, or two colluding parties fabricating co-location.<br>- **MUST NOT** introduce paid or proprietary attestation SDKs into the contract. |
| **H-11** | **Terminal Resolution & Caller-Asserted Presence Policy** *(see [h11-terminal-resolution-options.md](docs/h11-terminal-resolution-options.md))* | - Final `POST /resolver/commitments/{id}/resolve` contract: Option 1 (mutual Ed25519 confirmation + signed check-ins), Option 2 (`system:resolver`-only timeouts + auto/system `T9`), or Option 3 (server-derived self check-ins for `T6`–`T8` + mutual confirmation with timeout fallback on `T9`).<br>- Removal/replacement of `first_party_present` (currently defaults `true`) and cross-party `second_party_pin`. | - **MUST NOT** assume the current unilateral `/resolve` parameters (`first_party_present`, caller-supplied `second_party_pin`, or unilateral `PROXIMITY_VERIFIED -> COMPLETED` by either party or `system:resolver`) are final.<br>- **MUST NOT** treat `NO_SHOW_ZONE_A`, `NO_SHOW_ZONE_B_SAFETY_TAX`, or `PRESENCE_TIMER_EXPIRED` from unilateral `/resolve` calls as non-repudiable ground truth for automated financial penalties/escrow release without marketplace-side safeguards until H-11 is decided. |
| **H-09(c)** | **Deployment Key Custody & Pre-Anchor Window** | - Whether the Recorder signing key will reside in an isolated signer / HSM / KMS rather than local `recorder-key.json`. | - **MUST NOT** assume pre-batch (`UNBATCHED`) events are protected against a host-compromised Recorder key holder before OTS Bitcoin anchoring completes. |
| **Known Flaws #1, #2, #6** | **Out-of-Scope / Uncalibrated Areas** | - **#1:** Item/service condition oracle (none).<br>- **#2:** Scoring math, decay curves, pairwise caps (`scoring_stub` only).<br>- **#6:** Empirical Dhaka GPS multipath calibration for `proximity_threshold_meters` / `zone_a_min_meters`. | - **MUST NOT** treat `COMPLETED` (`TUTOR_SESSION_COMPLETED`, `EQUIPMENT_LOAN_FULFILLED`, `TEXTBOOK_EXCHANGED`) as proof of teaching quality or item condition.<br>- **MUST NOT** build or display FAIR reliability scores.<br>- **MUST NOT** hardcode `50m`/`1000m` in marketplace UI; always read thresholds from `commitment.rule_snapshot`. |
