# Design Note: H-11 Terminal Resolution & Caller-Asserted Presence Options

- **Date:** 2026-12-09
- **Status:** Open core policy decision
- **Reference:** `docs/fsm.md` (T3, T5–T9), `backend/src/resolver/index.js:resolveCommitment()`, `backend/src/common/validation.js:validateResolveRequest()`

> [!IMPORTANT]
> **No Code Changes Made Yet:** No modifications have been made to the FSM specification (`docs/fsm.md`) or terminal transition logic (`backend/src/resolver/index.js`, `backend/src/common/validation.js`) pending sign-off on one of the options below.

---

## 1. Problem Statement & Observed Current Behavior

In the current codebase, terminal resolution (`POST /api/v1/resolver/commitments/{id}/resolve`) allows **unilateral transitions** and **caller-asserted presence/location evidence**:

1. **Unilateral `PROXIMITY_VERIFIED -> COMPLETED` (T9):**
   - `ResolverService._assertPartyOrSystemActor()` permits `party_a_id`, `party_b_id`, or `'system:resolver'` to trigger T9 alone.
   - No confirmation or signature is required from the second party.
   - In `resolveCommitment()`, when `actor_id === 'system:resolver'`, `partyForScoring` is arbitrarily assigned to `updated.party_a_id`.
2. **Caller-Asserted `first_party_present` Defaulting `true` (T6, T7, T8):**
   - `validateResolveRequest()` sets `first_party_present = body.first_party_present !== undefined ? body.first_party_present : true`.
   - From `ANCHOR_DROPPED`, at `evaluated_at >= window_end`, **Party A alone** can call `/resolve` (even with an empty `first_party_present` field) and classify Party B as `NO_SHOW_ZONE_A` or `NO_SHOW_ZONE_B_SAFETY_TAX` without proving Party A actually remained on-site until `presence_deadline_at`.
   - Conversely, at `evaluated_at >= presence_deadline_at`, **Party B alone** can call `/resolve` with `first_party_present: false` and force `PRESENCE_TIMER_EXPIRED` against Party A, even if Party A never left.
3. **Caller-Supplied Counterparty Pin (`second_party_pin` on T7/T8):**
   - `resolveCommitment()` computes Zone A vs. Zone B distance using `req.second_party_pin` supplied directly in the `/resolve` request body by whichever actor called `/resolve`—meaning Party A can omit `second_party_pin` (`null`) to force `NO_SHOW_ZONE_A` or supply fabricated coordinates for Party B.
4. **Auth Compounding (H-01 / H-02):**
   - Today, `actor_id` is also an unauthenticated string, so anyone can invoke `/resolve` as `'system:resolver'`. Even after H-01 API-key auth is added, the FSM rule itself still lets one party assert the other party's absence/location.

---

## 2. Options for Owner Decision

### Option 1: Mutual Ed25519 Confirmation on T9 (`COMPLETED`) + Server-Derived Presence Check-ins for T6/T7/T8

- **Mechanism:**
  - **T9 (`PROXIMITY_VERIFIED -> COMPLETED`):** Both `party_a` and `party_b` must submit signed confirmation payloads (verified against `party_a_pub_key` and `party_b_pub_key`) before transitioning to `COMPLETED`.
  - **T6 / T7 / T8 (`ANCHOR_DROPPED -> PRESENCE_TIMER_EXPIRED | NO_SHOW_ZONE_A | NO_SHOW_ZONE_B_SAFETY_TAX`):** Remove `first_party_present` and cross-party `second_party_pin` from `/resolve`. Introduce authenticated/signed location check-in pings (`POST /commitments/{id}/presence-checkin`) during the active window. At timeout, presence and Zone A/B distance are derived strictly from stored check-ins.
- **Dependencies:** Hard dependency on **H-02** (party-held Ed25519 keys, key provisioning, and custody).
- **Pros:**
  - Strongest cryptographic non-repudiation: neither party can unilaterally complete a commitment or fabricate the other party's absence/zone.
  - Aligns directly with a "dual-party signed" trust model.
- **Cons / Trade-offs:**
  - **Liveness / Griefing risk on T9:** After `PROXIMITY_VERIFIED`, a spiteful or disconnected party can withhold their T9 signature indefinitely, leaving the commitment stuck in `PROXIMITY_VERIFIED` unless a fallback rule is added.
  - Higher client complexity (periodic signed check-ins + two-step completion handshake) and blocked until H-02 is decided and built.

---

### Option 2: System-Only (`system:resolver`) Resolution for Timeouts/No-Shows (T3/T6/T7/T8) + Auto-Complete or System Completion on `PROXIMITY_VERIFIED` (T9)

- **Mechanism:**
  - **T3 / T6 / T7 / T8:** Parties are **forbidden** from calling `/resolve` for timeout or no-show outcomes. Only the internal `'system:resolver'` role (scheduled sweeper / server-clock trigger) executes T3, T6, T7, and T8 using server UTC time and each party's own submitted check-in pins.
  - **T5 (`ABANDONED_EARLY`):** Remains callable by `first_arrival_party_id` (self-abort) or `system:resolver` (if a first-party check-in moves outside `proximity_threshold_meters`).
  - **T9 (`PROXIMITY_VERIFIED -> COMPLETED`):** Either `POST /proximity-proof` transitions directly (or after a short completion action by `system:resolver`) to `COMPLETED` once mutual physical co-location is proved, or any party can trigger `COMPLETED` since proximity is already verified.
- **Dependencies:** Requires **H-01** (internal role restriction for `system:resolver`) and **H-04** (`FAIR_TEST_CLOCK_OVERRIDE=false` in production), plus a small check-in endpoint if Zone B / anti-lazy presence is tracked before `window_end`. Does **not** block on H-02.
- **Pros:**
  - Eliminates unilateral no-show framing by Party A (Party A can never pass `second_party_pin: null` or assert `first_party_present: true` on behalf of the protocol).
  - Clean UX with zero T9 deadlock risk; works cleanly in Phase 1 before H-02 party keys exist.
- **Cons / Trade-offs:**
  - Relies on a server-side background sweeper/scheduler and trusts the FAIR server's `system:resolver` execution rather than party signatures.
  - If T9 auto-completes immediately on `PROXIMITY_VERIFIED`, there is no separate post-proximity "handover confirmed" signal (though per Known Flaw #1, FAIR already does not model item condition).

---

### Option 3: Hybrid — Server-Observed Check-in Evidence for T6/T7/T8 (Removing `first_party_present`) + Mutual Confirmation with Deterministic Timeout Fallback on T9

- **Mechanism:**
  - **T6 / T7 / T8:** Remove `first_party_present` (and its `true` default) and remove opposing-party `second_party_pin` from `ResolveRequest`. Each party submits only *their own* authenticated pin/check-in (`POST /commitments/{id}/checkin`, or `anchor_pin` / `verifier_pin`). Once `evaluated_at >= presence_deadline_at` or `window_end` (server clock), any authorized caller or `system:resolver` may invoke `/resolve` as a **pure deterministic evaluation** over the server-recorded check-ins—nobody can supply the other party's pin or assert `first_party_present`.
  - **T9 (`PROXIMITY_VERIFIED -> COMPLETED`):** Support mutual confirmation (both parties acknowledge `complete`) with a deterministic timeout fallback (e.g., if `evaluated_at >= proximity_verified_at + completion_grace_seconds`, either party or `system:resolver` finalizes `COMPLETED` unless an explicit early-abandon/dispute state applies).
  - **Phase 1 -> Phase 2 Path:** In Phase 1 (pre-H-02), check-ins and T9 confirmations authenticate via H-01 marketplace/session auth; in Phase 2 (post-H-02), the exact same endpoints require party Ed25519 signatures.
- **Dependencies:** Requires **H-01** + **H-04** + adding a per-party check-in record in SQLite (`commitments` or `presence_checkins` table). Compatible with **H-02** later without redesigning the FSM.
- **Pros:**
  - Immediately kills caller-asserted no-shows (`first_party_present` default `true`, spoofed `second_party_pin`) without waiting for H-02 or requiring a background sweeper to drive every timeout.
  - Preserves mutual confirmation semantics on T9 while preventing indefinite lockup if one party goes offline.
- **Cons / Trade-offs:**
  - Requires a new rule parameter (e.g., `completion_grace_seconds` or `presence_checkin_interval_seconds`) in `RuleParameters` if timeout fallback on T9 is configurable, changing `rule_version` hashes for new rules.
  - Slightly more FSM/DB state than Option 2 (tracking per-party confirmation flags and latest verified self-pins).

---

## 3. Comparison Summary

| Dimension | Option 1 (Mutual Sig + Check-ins) | Option 2 (System-Only Timeouts + Auto/System T9) | Option 3 (Hybrid: Server-Derived T6–T8 + T9 Fallback) |
| :--- | :--- | :--- | :--- |
| **Eliminates caller-asserted `first_party_present`** | Yes | Yes | Yes |
| **Eliminates cross-party `second_party_pin` spoofing** | Yes | Yes | Yes |
| **Blocks on H-02 (Party Ed25519 keys)** | **Yes (Hard blocker)** | No | No (Phase 1 auth -> Phase 2 sigs) |
| **Requires background timeout sweeper** | Optional | **Yes** | Optional (callable by either party or system) |
| **T9 deadlock / griefing risk** | **High** (without fallback) | None | Low (bounded by fallback window) |
| **Changes `RuleParameters` / `docs/fsm.md`** | Yes (`docs/fsm.md` + sigs) | Yes (`docs/fsm.md` actor guards) | Yes (`docs/fsm.md` + optional grace param) |

---

## 4. Decision Needed from Owner

Please confirm which option (or variant) to adopt for Phase 1 vs. Phase 2 before any changes are made to `docs/fsm.md`, `docs/api-contracts.yaml`, `backend/src/common/validation.js`, or `backend/src/resolver/index.js`:
1. **Option 1** (defer H-11 code changes until H-02 party key model is decided),
2. **Option 2** (strict `system:resolver` timeouts + non-blocking T9), or
3. **Option 3** (hybrid server-derived check-ins now + T9 mutual confirmation with timeout fallback).
