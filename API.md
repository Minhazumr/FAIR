# FAIR Protocol Core API

Concise reference for running the local FAIR API server and calling the **Engine**, **Resolver**, **Recorder**, **Router**, and **Health** endpoints.

- **Stack:** Node.js v24 (CommonJS, zero external npm dependencies) using `node:http`, `node:sqlite` (`DatabaseSync`), and `node:crypto` (Ed25519 + SHA-256).
- **Contract & Specs:** [api-contracts.yaml](docs/api-contracts.yaml), [fsm.md](docs/fsm.md), [docs/schemas/](docs/schemas).
- **Scoring:** [backend/scoring/index.js](backend/scoring/index.js) is an empty `unimplemented_stub` returning `null` point deltas (no point math).

---

## Starting the Server

```bash
cd backend
PORT=8080 HOST=127.0.0.1 FAIR_OTS_MODE=mock_calendar node src/server.js
```

### Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `8080` | HTTP listen port |
| `HOST` | `0.0.0.0` | HTTP bind host |
| `FAIR_DB_PATH` | `backend/data/fair.db` | SQLite path for Engine rules & Resolver commitments |
| `FAIR_RECORDER_DB_PATH` | `backend/data/recorder.db` | SQLite path for append-only Recorder log, receipts, and batches |
| `FAIR_OTS_DIR` | `backend/data/ots` | Directory where `.ots` batch proof files are written |
| `FAIR_OTS_MODE` | `mock_calendar` | `mock_calendar`, `live`, or `testnet` |
| `FAIR_BATCH_INTERVAL_SECONDS` | `3600` | Merkle batch interval (`3600`s default) |
| `FAIR_TEST_CLOCK_OVERRIDE` | `true` | Allow `evaluated_at` timestamp overrides (`"false"` to enforce server UTC) |

### Running Tests

```bash
node --test recorder/test/*.test.js
node --test backend/test/*.test.js
```

---

## Endpoints

Base URL: `http://localhost:8080`

### 1. Health

#### `GET /health`
Check server, SQLite, Recorder subsystem, and OTS mode readiness.

```bash
curl -s http://localhost:8080/health
```

---

### 2. Engine API (Versioned Rules & `rule_version` Pinning)

#### `GET /api/v1/engine/rules`
List registered rule configs (optional `?vertical=textbook_exchange|equipment_loan|tutor_booking`). Default Phase 1 rules are seeded on startup.

```bash
curl -s "http://localhost:8080/api/v1/engine/rules?vertical=textbook_exchange"
```

#### `POST /api/v1/engine/rules`
Register a new rule configuration and compute its RFC 8785 (JCS) canonical SHA-256 `rule_version`.

```bash
curl -s -X POST http://localhost:8080/api/v1/engine/rules \
  -H "Content-Type: application/json" \
  -d '{
    "rule_id": "rule_textbook_exchange",
    "vertical": "textbook_exchange",
    "rule_version_tag": "1.1.0",
    "proximity_threshold_meters": 50,
    "zone_a_min_meters": 1000,
    "presence_timer_seconds": 300,
    "arrival_window_seconds": 900
  }'
```

#### `GET /api/v1/engine/rules/{vertical}/{version}`
Fetch a rule by `vertical` and either `rule_version_tag` (`1.0.0`) or `sha256:...` hash.

```bash
curl -s http://localhost:8080/api/v1/engine/rules/textbook_exchange/1.0.0
```

---

### 3. Resolver API (Deterministic Commitment FSM)

#### `POST /api/v1/resolver/commitments`
Create a commitment (`CREATED`), pin `rule_version` + frozen `rule_snapshot`, and log `COMMITMENT_CREATED` to Recorder with dual-party Ed25519 receipts.

```bash
curl -s -X POST http://localhost:8080/api/v1/resolver/commitments \
  -H "Content-Type: application/json" \
  -d '{
    "party_a_id": "simdev_party_a_0001",
    "party_b_id": "simdev_party_b_0002",
    "party_a_pub_key": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "party_b_pub_key": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "vertical": "textbook_exchange",
    "rule_id": "rule_textbook_exchange",
    "rule_version_tag": "1.0.0",
    "expected_rule_version": "sha256:d7e697f22e1a8b2a83a68474d6f862fbf12369717c3bbccd2a5ef3212d6cb64b",
    "scheduled_at": "2026-12-09T10:00:00Z",
    "meeting_point_hint": { "lat": 23.7330, "lon": 90.3929, "label": "Central Library Gate" }
  }'
```

#### `GET /api/v1/resolver/commitments/{id}`
Fetch a commitment's current state, pinned `rule_version`, and frozen `rule_snapshot`.

```bash
curl -s http://localhost:8080/api/v1/resolver/commitments/cmt_0001
```

#### `POST /api/v1/resolver/commitments/{id}/anchor`
First arrival drops GPS anchor pin (`CREATED -> ANCHOR_DROPPED`), starts the anti-lazy presence timer, and issues `ephemeral_qr_nonce`.

```bash
curl -s -X POST http://localhost:8080/api/v1/resolver/commitments/cmt_0001/anchor \
  -H "Content-Type: application/json" \
  -d '{
    "party_id": "simdev_party_a_0001",
    "anchor_pin": { "lat": 23.7330, "lon": 90.3929, "timestamp": "2026-12-09T10:02:00Z", "accuracy_meters": 6.5 },
    "evaluated_at": "2026-12-09T10:02:00Z"
  }'
```

#### `POST /api/v1/resolver/commitments/{id}/proximity-proof`
Second arrival submits `ble_qr` or `wifi_fallback` proof (`ANCHOR_DROPPED -> PROXIMITY_VERIFIED`). Server computes WGS-84 Haversine distance against `rule_snapshot.proximity_threshold_meters` (returns `422` if exceeded).

```bash
curl -s -X POST http://localhost:8080/api/v1/resolver/commitments/cmt_0001/proximity-proof \
  -H "Content-Type: application/json" \
  -d '{
    "schema_version": "1.0.0",
    "commitment_id": "cmt_0001",
    "party_id": "simdev_party_b_0002",
    "proof_method": "ble_qr",
    "anchor_pin": { "lat": 23.7330, "lon": 90.3929, "timestamp": "2026-12-09T10:02:00Z", "accuracy_meters": 6.5 },
    "verifier_pin": { "lat": 23.7332, "lon": 90.3930, "timestamp": "2026-12-09T10:05:30Z", "accuracy_meters": 8.0 },
    "ble_handshake_token": "ble_tok_98f1a2b3c4d5e6f70819",
    "qr_nonce": "<ephemeral_qr_nonce>",
    "wifi_ip_match": null,
    "evaluated_at": "2026-12-09T10:05:30Z"
  }'
```

#### `POST /api/v1/resolver/commitments/{id}/resolve`
Deterministically resolve to a terminal state: `COMPLETED`, `EXPIRED`, `ABANDONED_EARLY`, `PRESENCE_TIMER_EXPIRED`, `NO_SHOW_ZONE_A`, or `NO_SHOW_ZONE_B_SAFETY_TAX`.

```bash
curl -s -X POST http://localhost:8080/api/v1/resolver/commitments/cmt_0001/resolve \
  -H "Content-Type: application/json" \
  -d '{
    "actor_id": "simdev_party_a_0001",
    "resolution_action": "complete",
    "first_party_present": true,
    "evaluated_at": "2026-12-09T10:05:45Z"
  }'
```

#### `POST /api/v1/resolver/commitments/{id}/cancel`
Cancel before anchor drop (`CREATED -> CANCELLED_PRE_ARRIVAL`).

```bash
curl -s -X POST http://localhost:8080/api/v1/resolver/commitments/cmt_0001/cancel \
  -H "Content-Type: application/json" \
  -d '{
    "party_id": "simdev_party_b_0002",
    "reason": "schedule_conflict",
    "evaluated_at": "2026-12-09T09:50:00Z"
  }'
```

---

### 4. Recorder API (Immutable Log, Receipts, Merkle Batches & OTS)

#### `POST /api/v1/recorder/events`
Append a behavioral event to the hash-chained log and receive dual-party Ed25519 receipts synchronously.

```bash
curl -s -X POST http://localhost:8080/api/v1/recorder/events \
  -H "Content-Type: application/json" \
  -d '{
    "commitment_id": "cmt_manual_0001",
    "event_type": "COMMITMENT_CREATED",
    "actor_id": "simdev_party_a_0001",
    "party_a_id": "simdev_party_a_0001",
    "party_b_id": "simdev_party_b_0002",
    "party_a_pub_key": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "party_b_pub_key": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "rule_version": "sha256:d7e697f22e1a8b2a83a68474d6f862fbf12369717c3bbccd2a5ef3212d6cb64b",
    "payload": { "from_state": null, "to_state": "CREATED", "vertical": "textbook_exchange" },
    "occurred_at": "2026-12-09T09:45:00Z"
  }'
```

#### `GET /api/v1/recorder/events/{event_id}/receipts`
Retrieve dual-party Ed25519 receipts plus `merkle_proof` and `ots_anchor` (populated once batched).

```bash
curl -s http://localhost:8080/api/v1/recorder/events/evt_00000001_ab12cd34/receipts
```

#### `POST /api/v1/recorder/batches/run`
Batch all unbatched events into a domain-separated SHA-256 Merkle tree and anchor the root via OpenTimestamps (`mock_calendar`, `live`, or `testnet`).

```bash
curl -s -X POST http://localhost:8080/api/v1/recorder/batches/run \
  -H "Content-Type: application/json" \
  -d '{ "mode": "mock_calendar" }'
```

#### `GET /api/v1/recorder/batches/{batch_id}`
Retrieve Merkle batch summary and OTS anchor artifact.

```bash
curl -s http://localhost:8080/api/v1/recorder/batches/batch_20261209_085037Z_0001
```

#### `POST /api/v1/recorder/verify`
Verify dual-party Ed25519 signatures, Merkle inclusion proof, and OTS anchor artifact for a `ReceiptProofBundle`.

```bash
curl -s -X POST http://localhost:8080/api/v1/recorder/verify \
  -H "Content-Type: application/json" \
  -d @receipt-bundle.json
```

---

### 5. Router API (Inter-App State & Reliability Routing)

#### `GET /api/v1/router/parties/{party_id}/commitments`
Query commitment history for a SIM+device anchor ID (supports `?vertical=` and `?state=`, zero KYC storage, `scoring_status: "unimplemented_stub"`).

```bash
curl -s "http://localhost:8080/api/v1/router/parties/simdev_party_a_0001/commitments?vertical=textbook_exchange"
```

#### `GET /api/v1/router/commitments/{id}/route`
Retrieve the inter-app routing envelope containing `commitment`, hash-chained `events`, and `scoring_stub`.

```bash
curl -s http://localhost:8080/api/v1/router/commitments/cmt_0001/route
```
