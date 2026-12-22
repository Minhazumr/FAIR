# FAIR — Developer & Agent Context

Fairness Automated Integrity Register: a decentralized behavioral
reliability / commitment-tracking protocol. Node.js, zero external
dependencies, Ed25519 + SHA-256. Read `FAIR-MASTER-REFERENCE.md` for
the protocol design, then only the module you are changing.

## Map
- `backend/` — REST APIs. `src/app.js` wires routes; `src/engine/`
  (versioned rules, flags), `src/resolver/` (commitment FSM, identity
  and proximity checks), `src/router/`, `src/recorder-adapter/`
  (live + mock clients), `src/common/` (auth, validation, db,
  rate-limit). `scoring/` is an empty stub — scoring parameters are
  not yet finalized. Tests: `npm test` in `backend/`.
- `recorder/` — append-only signed event log, Merkle batching,
  OpenTimestamps anchoring. Tests: `npm test` in `recorder/`.
- `sim/` — simulation harness, including a Login-with-FAIR
  mandate/token simulation (`src/login-sim/`). Tests: `npm test`
  in `sim/`.
- `docs/` — FSM, JSON schemas, threat model, API contracts, and
  design notes.
- Root docs: `README.md`, `API.md`, `FAIR-MASTER-REFERENCE.md`.

## Open core questions
Scoring parameters, party-held keys (H-02), the proximity trust root
(H-03), terminal resolution (H-11), and the Bluetooth proximity field
(D-1) are deliberately undecided. See `docs/threat-model.md` and
`docs/h11-terminal-resolution-options.md`.
