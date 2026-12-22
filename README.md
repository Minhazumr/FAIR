<div align="center">

# ⚖️ FAIR

## Fairness Automated Integrity Register

**Make commitments measurable. Make outcomes verifiable. Make trust reusable.**

A decentralized behavioral reliability and commitment-tracking protocol —
trust infrastructure for people and agents who don't know each other yet.

[![Status](https://img.shields.io/badge/status-public%20development-blue)](#status)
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
            (scoring/ is an empty stub: scoring parameters not yet finalized)
recorder/   Append-only signed event log, Merkle batching, OTS anchoring
sim/        Simulation harness — fake users running end-to-end commitments
docs/       FSM, schemas, threat model, API contracts, design notes
```

Key documents:

- [`FAIR-MASTER-REFERENCE.md`](FAIR-MASTER-REFERENCE.md) — the
  whitepaper: protocol design, principles, and open questions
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

## Status

FAIR is in **public development**. The backend, recorder, and simulation
harness are built and test-verified; the protocol's core design questions
(scoring parameters and open items H-02 / H-03 / H-11 / D-1) are still
being decided and are deliberately **not** implemented around.

The first integration target is a services marketplace, integrating FAIR
as an external trust service through its APIs — the marketplace
introduces people, FAIR records whether commitments were kept.

## Contributing

Issues and discussion are welcome. Please read [`AGENTS.md`](AGENTS.md)
before proposing changes: fix existing code, never scaffold
replacements; tests are proof; and the open core questions listed there
are deliberately undecided, so proposals that assume an answer to one
of them should say so explicitly.

## License

FAIR is **planned to be open source** — low-cost trust infrastructure for
the globe, free for anyone to run and build on. The license has not been
chosen yet and will be added to this repository; until then, all rights
are reserved by the architect.

---

<div align="center">

**Architect:** Md Minhaz Uddin Majumder

*Trust, earned in the open — one kept commitment at a time.*

</div>
