<div align="center">

# ⚖️ FAIR

## Fairness Automated Integrity Register

**Make commitments measurable. Make outcomes verifiable. Make trust reusable.**

A decentralized behavioral reliability and commitment-tracking protocol —
trust infrastructure for people and agents who don't know each other yet.

[![Status](https://img.shields.io/badge/status-private%20development-blue)](#status)
[![Open source](https://img.shields.io/badge/open%20source-planned-green)](#license)
[![Dependencies](https://img.shields.io/badge/external%20dependencies-zero-brightgreen)](#principles)
[![Runtime](https://img.shields.io/badge/Node.js-%E2%89%A524-339933?logo=node.js&logoColor=white)](#quick-start)

</div>

---

## Why FAIR?

Everyday life runs on informal promises: a buyer promises to show up, a
seller promises to deliver, a freelancer promises to finish on time. When a
promise breaks, the other side usually loses time, money, or opportunity —
and nothing is recorded in a way that helps the next person decide whom to
trust.

FAIR turns promises into **commitments with evidence**:

1. A commitment is created with agreed conditions and pinned rules.
2. Participants provide the required verification.
3. The outcome is resolved deterministically against those rules.
4. The result is recorded immutably, with signed receipts for both parties.
5. The resulting reliability record can be reused — where authorized — by
   any participating app.

> People should establish trust through verifiable actions,
> not merely through claims about themselves.

## Principles

- **Zero money.** FAIR tracks commitments and reliability. It never holds,
  moves, or settles funds.
- **Weight is earned, never bought.** A Fairness record grows only from
  verified behavior.
- **Evidence before punishment.** No outcome is decided on assertion alone;
  records are correctable through due process.
- **Deterministic rules.** Commitments are governed by a finite state
  machine and version-pinned rules — the same inputs always resolve the
  same way.
- **Decentralized by design.** No single platform owns your trust record.
  Every external dependency sits behind a switchable adapter.
- **Zero external dependencies.** Node.js standard library only —
  Ed25519 signatures, SHA-256 hashing, nothing to install.
- **Agent parity.** Every capability is usable by humans and by permitted
  agents alike, under per-task permissions, caps, expiry, audit, and
  instant revocation.
- **Login with FAIR is never an identity root.** FAIR attests reliability;
  it does not become who you are.

## The four APIs

| API | Role | Responsibility |
| --- | --- | --- |
| **Engine** | Configuration | Versioned rule configuration per vertical; flags what needs a decision |
| **Resolver** | Enforcement | Deterministic resolution of commitment outcomes; identity & proximity checks |
| **Recorder** | Memory | Append-only signed event log, Merkle batching, OpenTimestamps anchoring to Bitcoin |
| **Router** | Interoperability | Routes commitment states and reliability data across participating apps |

```text
  Participating apps  ──►  Router  ──►  Engine   (rules, flags)
                              │            │
                              │            ▼
                              └──────►  Resolver (deterministic outcomes)
                                           │
                                           ▼
                                        Recorder (signed, anchored evidence)
```

Identity is anchored by SIM + device pairing — FAIR itself stores no KYC.
Proximity is proven locally (anchor pin + second-party verification,
Bluetooth handshake, ephemeral QR); GPS and IP checks are fallbacks, not
the foundation. Activity Points (participation) are kept strictly separate
from Fairness Points (reliability).

## Repository map

```text
backend/    REST APIs — Engine, Resolver, Router, Recorder adapter
            (scoring/ is an empty stub: scoring math is owner-gated)
recorder/   Append-only signed event log, Merkle batching, OTS anchoring
sim/        Simulation harness — fake users running end-to-end commitments
docs/       FSM, schemas, threat model, API contracts, design notes
```

Key documents:

- [`FAIR-MASTER-REFERENCE.md`](FAIR-MASTER-REFERENCE.md) — the living
  whitepaper and protocol truth (§0 Status & Decisions Register governs)
- [`BRIEF.md`](BRIEF.md) — architect brief, scope, and owner directives
- [`API.md`](API.md) — API reference
- [`docs/how-fair-works.md`](docs/how-fair-works.md) — plain-language
  explainer with a real-world example
- [`docs/fsm.md`](docs/fsm.md) · [`docs/threat-model.md`](docs/threat-model.md)
  · [`docs/api-contracts.yaml`](docs/api-contracts.yaml)
- [`CONTEXT.md`](CONTEXT.md) — map for developers and agents

## Quick start

Requires **Node.js ≥ 24**. There is nothing to install — zero external
dependencies in every module.

```bash
# Backend APIs (35 tests)
cd backend && npm test
npm start            # REST API server

# Recorder (42 pass, 1 skipped)
cd ../recorder && npm test

# Simulation harness (17 tests)
cd ../sim && npm test
```

## API key party binding

An API key may be bound to one party (`party_id` at key creation).
A bound key can only act for that party on commitment, party and
receipt reads+writes, and cannot use global routes (engine rules,
key lifecycle, recorder batches). Keys issued before binding have
`party_id: null` and are flagged `party_binding: "legacy_unbound"`
in key metadata; they keep their previous behaviour until rotated
to a bound key. Issue bound keys for party-facing clients; keep
unbound keys for trusted service/admin use only. Operators must rotate legacy unbound/no-expiry keys to bound keys with expires_at, then revoke the legacy keys.

An API key may also carry `expires_at` at creation; `null` (the
default, and all pre-expiry keys) means no expiry. Expired keys are
rejected after digest verification. Key creation/revocation and
sensitive-scope authorizations append `auth_audit_events` rows with
the actor `key_id` (listed by `GET /api/v1/auth/keys`); create/revoke
audit writes are transactional with the key change.

## Status

FAIR is in **private development**. The backend, recorder, and simulation
harness are built and test-verified; the protocol's core design questions
(scoring parameters and open items H-02 / H-03 / H-11 / D-1) are held for
the architect's ruling and are deliberately **not** implemented around.

The first client is a services marketplace, integrating FAIR as an external
trust service through its APIs — the marketplace introduces people, FAIR
records whether commitments were kept.

## Contributing

This repository is private while the protocol is being finalized.
Contribution guidelines will be published when FAIR opens up. Until then,
the gates in [`AGENTS.md`](AGENTS.md) bind all work here: fix existing
code, never scaffold replacements; tests are proof; core decisions
escalate to the architect.

## License

FAIR is **planned to be open source** — low-cost trust infrastructure for
the globe, free for anyone to run and build on. The license will be chosen
and added before the repository is made public. Until then, all rights are
reserved by the architect.

---

<div align="center">

**Architect:** Md Minhaz Uddin Majumder

*Trust, earned in the open — one kept commitment at a time.*

</div>
