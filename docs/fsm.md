# FAIR Protocol — Deterministic Commitment Finite State Machine (FSM)

- **Spec Version:** `1.0.0`
- **Scope:** Phase 1 Verticals (`textbook_exchange`, `equipment_loan`, `tutor_booking`)
- **Design Invariant:** Every state transition is **100% deterministic**, evaluated solely from pinned `rule_snapshot` parameters, cryptographic proofs, coordinates, and timestamps. There are **zero** subjective, community-vote, AI, or manual moderation states.

---

## 1. States

The Commitment FSM has **3 non-terminal states** and **7 terminal states**. Terminal states are absorbing (no outgoing transitions).

| State | Kind | Meaning |
| :--- | :--- | :--- |
| `CREATED` | Non-terminal | Commitment created with pinned `rule_version` SHA-256 hash and frozen `rule_snapshot`. Awaiting first arrival or pre-arrival cancellation. |
| `ANCHOR_DROPPED` | Non-terminal | First arrival (`party_a` or `party_b`) has dropped a GPS anchor pin within `expires_at` and started the anti-lazy presence timer (`presence_deadline_at`). |
| `PROXIMITY_VERIFIED` | Non-terminal | Second party has verified physical co-location against the anchor pin within `rule_snapshot.proximity_threshold_meters` via `ble_qr` or `wifi_fallback`. |
| `COMPLETED` | Terminal | Commitment fulfilled. Carries deterministic `vertical_outcome` (`TEXTBOOK_EXCHANGED`, `EQUIPMENT_LOAN_FULFILLED`, or `TUTOR_SESSION_COMPLETED`). |
| `CANCELLED_PRE_ARRIVAL` | Terminal | Cancelled by either party before any anchor was dropped (`CREATED` only) and before `expires_at`. |
| `EXPIRED` | Terminal | Neither party dropped an anchor pin by `expires_at` (`scheduled_at + rule_snapshot.arrival_window_seconds`). |
| `ABANDONED_EARLY` | Terminal | First arrival left the anchor radius (`> proximity_threshold_meters`) or explicitly aborted before `presence_timer_seconds` elapsed. |
| `PRESENCE_TIMER_EXPIRED` | Terminal | Anti-lazy presence window elapsed without valid presence confirmation from the first arrival (e.g., dropped anchor and failed presence check). |
| `NO_SHOW_ZONE_A` | Terminal | First arrival satisfied presence; second party failed to verify proximity and was either absent or at `distance > rule_snapshot.zone_a_min_meters` (default `1000m`). |
| `NO_SHOW_ZONE_B_SAFETY_TAX` | Terminal | First arrival satisfied presence; second party failed to verify proximity but recorded a location in Zone B (`rule_snapshot.proximity_threshold_meters < distance <= rule_snapshot.zone_a_min_meters`, e.g., `50m < d <= 1000m`). |

---

## 2. State Diagram

```mermaid
stateDiagram-v2
    [*] --> CREATED : POST /commitments

    CREATED --> ANCHOR_DROPPED : T1 Drop Anchor\n[actor in {A,B}, t <= expires_at]
    CREATED --> CANCELLED_PRE_ARRIVAL : T2 Cancel Pre-Arrival\n[actor in {A,B}, t <= expires_at]
    CREATED --> EXPIRED : T3 Expire\n[t > expires_at]

    ANCHOR_DROPPED --> PROXIMITY_VERIFIED : T4 Verify Proximity\n[actor != first_arrival, d <= proximity_threshold_meters, t <= window_end]
    ANCHOR_DROPPED --> ABANDONED_EARLY : T5 Abandon Early\n[actor == first_arrival, t < presence_deadline_at]
    ANCHOR_DROPPED --> PRESENCE_TIMER_EXPIRED : T6 Presence Failed\n[first_party_present == false, t >= presence_deadline_at]
    ANCHOR_DROPPED --> NO_SHOW_ZONE_A : T7 Resolve Zone A\n[first_party_present == true, t >= window_end, absent or d > zone_a_min_meters]
    ANCHOR_DROPPED --> NO_SHOW_ZONE_B_SAFETY_TAX : T8 Resolve Zone B\n[first_party_present == true, t >= window_end, proximity_threshold_meters < d <= zone_a_min_meters]

    PROXIMITY_VERIFIED --> COMPLETED : T9 Complete\n[actor in {A,B} or system]

    COMPLETED --> [*]
    CANCELLED_PRE_ARRIVAL --> [*]
    EXPIRED --> [*]
    ABANDONED_EARLY --> [*]
    PRESENCE_TIMER_EXPIRED --> [*]
    NO_SHOW_ZONE_A --> [*]
    NO_SHOW_ZONE_B_SAFETY_TAX --> [*]
```

---

## 3. Deterministic Time & Distance Definitions

Let `R = commitment.rule_snapshot` (frozen at creation time, verified by `commitment.rule_version == "sha256:" + sha256(JCS(R))`):

1. **Expiry Deadline (`expires_at`):**
   $$\text{expires\_at} = \text{scheduled\_at} + R.\text{arrival\_window\_seconds}$$
2. **Presence Deadline (`presence_deadline_at`):** Set when `ANCHOR_DROPPED` occurs at `anchor_dropped_at`:
   $$\text{presence\_deadline\_at} = \text{anchor\_dropped\_at} + R.\text{presence\_timer\_seconds}$$
3. **Verification Window End (`window_end`):**
   $$\text{window\_end} = \max(\text{expires\_at},\ \text{presence\_deadline\_at})$$
   This guarantees the second party always has at least the full `arrival_window_seconds` and the first arrival's active `presence_timer_seconds` window to complete verification.
4. **Geodesic Distance (`d`):** Computed server-side by the Resolver using the WGS-84 Haversine formula (mean Earth radius $6{,}371{,}000\ \text{m}$) between `anchor_pin.{lat, lon}` and the second party's pin (`verifier_pin` or `second_party_pin`). Client-supplied `computed_distance_meters` is informational only and never trusted over server calculation.
5. **Zone Classification Boundaries (all thresholds from `R`, never hardcoded):**
   - **Verified Zone:** $d \le R.\text{proximity\_threshold\_meters}$ (e.g. $d \le 50\ \text{m}$)
   - **Zone B (Near-Miss / Safety Tax):** $R.\text{proximity\_threshold\_meters} < d \le R.\text{zone\_a\_min\_meters}$ (e.g. $50\ \text{m} < d \le 1000\ \text{m}$)
   - **Zone A (Full No-Show):** $d > R.\text{zone\_a\_min\_meters}$ (e.g. $d > 1000\ \text{m}$) or `second_party_pin` is absent (`null`).

---

## 4. State Transition Table

Every valid transition logs **exactly one** append-only Recorder event synchronously at transition time and returns dual-party signed receipts.

| ID | From State | Trigger / Endpoint | Actor | Deterministic Guards | To State | Emitted Recorder Event |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `T0` | *(none)* | `POST /resolver/commitments` | `party_a` or `party_b` | Valid `rule_version` exists in Engine; `rule_version == sha256(JCS(rule_snapshot))`; `party_a_id != party_b_id` | `CREATED` | `COMMITMENT_CREATED` |
| `T1` | `CREATED` | `POST /resolver/commitments/{id}/anchor` | `party_a` or `party_b` | `evaluated_at <= expires_at`; valid WGS-84 `anchor_pin` | `ANCHOR_DROPPED` | `ANCHOR_DROPPED` |
| `T2` | `CREATED` | `POST /resolver/commitments/{id}/cancel` | `party_a` or `party_b` | `evaluated_at <= expires_at` (no anchor dropped yet) | `CANCELLED_PRE_ARRIVAL` | `COMMITMENT_CANCELLED_PRE_ARRIVAL` |
| `T3` | `CREATED` | `POST /resolver/commitments/{id}/resolve` | `party_a`, `party_b`, or `system:resolver` | `evaluated_at > expires_at` | `EXPIRED` | `COMMITMENT_EXPIRED` |
| `T4` | `ANCHOR_DROPPED` | `POST /resolver/commitments/{id}/proximity-proof` | `verifier != first_arrival_party_id` (`party_a` or `party_b`) | `evaluated_at <= window_end`; `qr_nonce == commitment.ephemeral_qr_nonce`; (`proof_method == "ble_qr"` with non-empty `ble_handshake_token` OR `proof_method == "wifi_fallback"` with matching local subnet/IP check); `Haversine(anchor_pin, verifier_pin) <= R.proximity_threshold_meters` | `PROXIMITY_VERIFIED` | `PROXIMITY_VERIFIED` |
| `T5` | `ANCHOR_DROPPED` | `POST /resolver/commitments/{id}/resolve` | `first_arrival_party_id` or `system:resolver` | `resolution_action == "abandon_early"` (or `first_party_pin` supplied with `Haversine(anchor_pin, first_party_pin) > R.proximity_threshold_meters`) AND `evaluated_at < presence_deadline_at` | `ABANDONED_EARLY` | `ABANDONED_EARLY` |
| `T6` | `ANCHOR_DROPPED` | `POST /resolver/commitments/{id}/resolve` | `party_a`, `party_b`, or `system:resolver` | `evaluated_at >= presence_deadline_at` AND `first_party_present == false` | `PRESENCE_TIMER_EXPIRED` | `PRESENCE_TIMER_EXPIRED` |
| `T7` | `ANCHOR_DROPPED` | `POST /resolver/commitments/{id}/resolve` | `party_a`, `party_b`, or `system:resolver` | `evaluated_at >= window_end` AND `first_party_present == true` AND (`second_party_pin == null` OR `Haversine(anchor_pin, second_party_pin) > R.zone_a_min_meters`) | `NO_SHOW_ZONE_A` | `NO_SHOW_ZONE_A` |
| `T8` | `ANCHOR_DROPPED` | `POST /resolver/commitments/{id}/resolve` | `party_a`, `party_b`, or `system:resolver` | `evaluated_at >= window_end` AND `first_party_present == true` AND `second_party_pin != null` AND `R.proximity_threshold_meters < Haversine(anchor_pin, second_party_pin) <= R.zone_a_min_meters` | `NO_SHOW_ZONE_B_SAFETY_TAX` | `NO_SHOW_ZONE_B_SAFETY_TAX` |
| `T9` | `PROXIMITY_VERIFIED` | `POST /resolver/commitments/{id}/resolve` | `party_a`, `party_b`, or `system:resolver` | State is `PROXIMITY_VERIFIED`; sets `vertical_outcome` deterministically from `commitment.vertical` | `COMPLETED` | `COMMITMENT_COMPLETED` |

### Rejection & Idempotency Rules
- **Invalid state transitions** (e.g., `POST /cancel` when in `ANCHOR_DROPPED`, or any write on a terminal state) **MUST** return `409 Conflict` (`INVALID_STATE_TRANSITION`) and **MUST NOT** emit a Recorder event.
- **Distance mismatch on `POST /proximity-proof`:** If `Haversine(anchor_pin, verifier_pin) > R.proximity_threshold_meters`, the Resolver **MUST** reject the proof with `422 Unprocessable Entity` (`PROXIMITY_THRESHOLD_EXCEEDED`), keeping state in `ANCHOR_DROPPED` (until `resolve` classifies Zone A / Zone B after `window_end`).
- **Actor authorization:** Only `party_a_id` or `party_b_id` (or `system:resolver` for scheduled/clock-based resolution) may trigger transitions; `POST /proximity-proof` must be submitted by the party who did **not** drop the anchor (`party_id != first_arrival_party_id`). Violations return `403 Forbidden`.
- **Clock Determinism (`evaluated_at`):** For simulation and automated testing, endpoints may accept an optional ISO-8601 `evaluated_at` timestamp when server test-clock override is enabled; in production mode, the Resolver uses authoritative server UTC time.

---

## 5. Phase 1 Vertical Semantics & Concrete Examples

All three Phase 1 verticals execute the **exact same deterministic FSM** with vertical-specific `rule_snapshot` parameters and `vertical_outcome` codes. Per Known Open Flaw #1, proximity proves physical co-location, not item condition or teaching quality; there is no condition-oracle state.

| Vertical | Default Example Rule Config | `vertical_outcome` on `COMPLETED` | Notes |
| :--- | :--- | :--- | :--- |
| `textbook_exchange` | `proximity_threshold_meters=50`, `zone_a_min_meters=1000`, `presence_timer_seconds=300`, `arrival_window_seconds=900` | `TEXTBOOK_EXCHANGED` | Low-frequency campus P2P handover. |
| `equipment_loan` | `proximity_threshold_meters=50`, `zone_a_min_meters=1000`, `presence_timer_seconds=300`, `arrival_window_seconds=900` | `EQUIPMENT_LOAN_FULFILLED` | Higher-frequency handover; return trip can be tracked as a second commitment referencing the handover `commitment_id` via `metadata.parent_commitment_id`. |
| `tutor_booking` | `proximity_threshold_meters=50`, `zone_a_min_meters=1000`, `presence_timer_seconds=600`, `arrival_window_seconds=600` | `TUTOR_SESSION_COMPLETED` | Higher-frequency meetup; tighter `arrival_window_seconds`, longer `presence_timer_seconds`. |

### Example Trace 1 — `textbook_exchange`: Happy Path (`CREATED -> ANCHOR_DROPPED -> PROXIMITY_VERIFIED -> COMPLETED`)
1. `09:45:00Z` — `party_a` creates commitment for `scheduled_at = 10:00:00Z`, `rule_id = "rule_textbook_exchange"`, `rule_version = "sha256:..."`. State = `CREATED`, `expires_at = 10:15:00Z`. Recorder logs `COMMITMENT_CREATED` (`seq=1`).
2. `10:02:00Z` — `party_a` arrives at campus library (`23.7330, 90.3929`) and calls `POST /anchor`. State = `ANCHOR_DROPPED`, `presence_deadline_at = 10:07:00Z`, `ephemeral_qr_nonce = "qr_9f8a..."`. Recorder logs `ANCHOR_DROPPED` (`seq=2`).
3. `10:05:30Z` — `party_b` arrives at `23.7332, 90.3930` (Haversine distance `~24.5m <= 50m`), scans QR, completes BLE handshake, and calls `POST /proximity-proof` (`proof_method="ble_qr"`). State = `PROXIMITY_VERIFIED`. Recorder logs `PROXIMITY_VERIFIED` (`seq=3`).
4. `10:05:45Z` — `party_a` calls `POST /resolve`. State = `COMPLETED`, `vertical_outcome = "TEXTBOOK_EXCHANGED"`. Recorder logs `COMMITMENT_COMPLETED` (`seq=4`) and returns dual-party Ed25519 signed receipts.

### Example Trace 2 — `equipment_loan`: Zone B Near-Miss (`CREATED -> ANCHOR_DROPPED -> NO_SHOW_ZONE_B_SAFETY_TAX`)
1. `14:00:00Z` — Commitment created (`scheduled_at = 14:00:00Z`, `expires_at = 14:15:00Z`, `presence_timer_seconds = 300`). State = `CREATED`.
2. `14:01:00Z` — `party_a` (lender) drops anchor at lab (`23.7265, 90.3920`). State = `ANCHOR_DROPPED`, `presence_deadline_at = 14:06:00Z`, `window_end = 14:15:00Z`.
3. `14:15:30Z` — `party_b` (borrower) never reached the 50m radius; last reported check-in `second_party_pin` is `420m` away (`50m < 420m <= 1000m`). `POST /resolve` with `first_party_present=true` classifies Zone B -> `NO_SHOW_ZONE_B_SAFETY_TAX`. Recorder logs `NO_SHOW_ZONE_B_SAFETY_TAX`.

### Example Trace 3 — `tutor_booking`: Anti-Lazy Abandonment (`CREATED -> ANCHOR_DROPPED -> ABANDONED_EARLY`)
1. `16:00:00Z` — Commitment created (`scheduled_at = 16:00:00Z`, `arrival_window_seconds = 600`, `presence_timer_seconds = 600`). State = `CREATED`.
2. `16:01:00Z` — `party_a` drops anchor (`presence_deadline_at = 16:11:00Z`). State = `ANCHOR_DROPPED`.
3. `16:03:00Z` — `party_a` leaves the spot (`resolution_action = "abandon_early"`, `16:03:00Z < 16:11:00Z`). State = `ABANDONED_EARLY`. Recorder logs `ABANDONED_EARLY`.
