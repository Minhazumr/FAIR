# Post-Quantum Cryptography — Design Note (DRAFT)

- **Date:** 2026-12-10 · **Status:** DRAFT — open for review
- **Design direction:** FAIR's cryptography must be chosen so that even a
  quantum computer takes years to break it.

## 0. One correction, because precision matters here

It is **quantum computing** (Shor's algorithm), not AI models, that
threatens today's public-key cryptography. No existing quantum computer —
publicly known — can break Ed25519 today; expert estimates for a
cryptographically relevant quantum computer start in the 2030s. But FAIR's
records are designed to be believed for **decades** (and TH's, forever),
so the migration is planned now, not at the emergency.

## 1. What we have vs. the quantum threat

| Component | Algorithm today | Quantum status |
|---|---|---|
| Event/batch hashing, Merkle trees | SHA-256 | **Holds.** Grover only halves effective strength → ~128-bit post-quantum security. No change needed. |
| Bitcoin anchoring (OpenTimestamps) | SHA-256 based | **Holds**, same reason. |
| Recorder + party signatures | **Ed25519** | **Breaks** under Shor on a CRQC. This is the exposure. |
| Key exchange (Login with FAIR, future) | (not built) | Must be PQ from day one — see §3. |

The real risk window is **"forge later"**: an attacker with a future CRQC
could forge Ed25519 signatures — which is why historical signatures must
be *re-anchored under PQ signatures before* a CRQC exists, while the chain
of custody is still trustworthy (see §4).

## 2. Target algorithms (NIST standards, finalized Aug 2024)

- **Signatures: ML-DSA** (FIPS 204, Dilithium family) — primary.
  **SLH-DSA** (FIPS 205, hash-based SPHINCS+) — conservative fallback whose
  security rests only on hash functions.
- **Key encapsulation: ML-KEM** (FIPS 203, Kyber family) — wherever key
  exchange/encryption to a public key is needed.
- **Hashing: SHA-256 stays** (SHA-384 for new long-horizon commitments
  where the extra margin is free).

All are royalty-free standards with open-source implementations,
so there is no licensing cost to adopt them.

## 3. Rules for new components (effective immediately)

1. **Nothing new ships classical-only.** Login with FAIR party keys
   (H-02), mandate tokens, and any future key exchange are designed
   **hybrid**: Ed25519 + ML-DSA dual signatures; ML-KEM for key
   establishment. Hybrid = security holds if *either* holds.
2. **Crypto-agility is mandatory:** every signed object carries an
   `alg_id` + version (alongside the existing `rule_version` pinning), so
   algorithms can be swapped by config, not by redesign. A signature
   format that can't name its algorithm is rejected at review.
3. Implementation via maintained open-source libraries only (e.g. liboqs
   or platform/OpenSSL-provided PQ when available), behind the project's
   own thin crypto wrapper — never called directly from business logic —
   so the library is switchable per the standing constraint.

## 4. Migration plan for existing records

1. **Now:** add `alg_id` to Recorder receipts/events (non-breaking,
   defaults to `ed25519`). Ship the crypto wrapper; dual-sign new Recorder
   batches (Ed25519 + ML-DSA) once the ML-DSA implementation passes the
   existing test suites.
2. **Re-anchoring:** periodically re-anchor historical Merkle roots under
   the current signature scheme and re-timestamp via OpenTimestamps, so
   the evidentiary chain never depends on an algorithm after it weakens.
   This is the FAIR-native answer to "forge later": history keeps getting
   re-sealed under stronger math while the old seals are still valid.
3. **Trigger points (pre-committed, not vibes):** live anchoring becomes
   default + classical-only signing is disabled when (a) a CRQC
   demonstrates ≥ 1,000 logical qubits with error correction, or (b) NIST
   publishes a deprecation timeline for Ed25519-class curves — whichever
   comes first. This trigger should be reviewed annually.

## 5. Honest limits

- PQ schemes have larger keys/signatures (ML-DSA signatures ~2.4 KB vs
  Ed25519's 64 B). Storage/bandwidth cost is real but acceptable for
  FAIR's event sizes; it is a reason the Recorder batches signatures at
  the Merkle-root level wherever possible rather than per-event.
- "Quantum takes years to break it" is achievable for the *data* — with
  ML-DSA/ML-KEM + SHA-256, no known quantum algorithm does better than
  generic search. It is not a promise about endpoints, passwords (§3A
  fallback), or human error — those stay the weakest links, as always.
