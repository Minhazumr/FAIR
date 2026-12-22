# Login with FAIR — Design Note (DRAFT)

- **Date:** 2026-12-10 · **Status:** DRAFT — open for review
- **Design direction:** make it **as simple as possible — especially for
  agents.**
- **Position in the stack:** supporting feature of FAIR (§12.3 of the
  master reference). Optional for client apps; never the identity root.

## 1. Principles

1. **Device key first; password is the fallback** .
   Identity root = SIM-verified phone number + device-held Ed25519 key
   (H-02). A password exists only as a recovery/fallback path (§3A) —
   never the primary flow, never sufficient on its own for sensitive
   actions. Login with FAIR is a delegation layer over that root, not a
   second identity system.
2. **Agents are first-class.** An agent must never need a browser, a
   redirect dance, or the user's credentials. If a flow can't be completed
   by an API client alone, it fails this spec.
3. **Simplicity budget (hard limits):**
   - Human sign-in: **≤ 3 steps**, no forms, no typed codes in the happy
     path.
   - Agent session: **≤ 2 API calls** from a standing grant to a working
     session token.
4. **Every grant is a Recorder event.** Grants, uses (sampled), and
   revocations are auditable; revocation is instant and server-enforced.
5. **Share dimensions, not history.** A relying app/agent receives the
   score dimensions it asked for — never the raw event history.

## 2. Human flow (3 steps)

1. In the client app: tap **"Continue with FAIR"**.
2. FAIR consent sheet (system-rendered, not app-rendered) shows: the app,
   the exact scopes requested, the expiry. Nothing else on the screen.
3. Approve with biometric / device key. Done — the app receives a scoped,
   short-lived token + a refresh path bound to the device key.

No account creation: a first-ever approval performs SIM verification
inline (step 0, once per device), then never again unless the device key
changes.

## 3. Agent flow (the priority)

Agents act under a **mandate** — a standing, scoped delegation from the
user, created once (via the human flow, with the agent's scopes listed in
plain language) and reusable until revoked or expired.

**Mandate contents:** agent key fingerprint · scopes (e.g. `score:read`,
`commitment:create`, `checkin:write`) · vertical limits · value caps ·
expiry · the granting device signature.

**Session (2 calls):**

1. `POST /api/v1/login/token` — agent presents: mandate ID + a signature
   by the agent key over a server nonce (challenge issued inline in the
   same round trip pattern as the Recorder's existing endpoints).
2. Server verifies mandate + caps → returns a **short-lived session token**
   (≤ 15 min) carrying the mandate's scopes, nothing more.

**Rules:**

- The agent never sees the user's device key, SIM credential, or a
  refresh token for the user's root identity — only its own mandate.
- Caps and scope ceilings are enforced **server-side** on every call; a
  token that asks beyond its mandate is rejected, not trimmed silently.
- Revocation: user (any signed-in surface), or platform safety systems
  under the admin rules, can revoke a mandate by ID; revocation is a
  Recorder event and takes effect on the next call — no grace window.
- Key discovery mirrors the existing pattern:
  `GET /.well-known/fair-login.json` (issuer keys, endpoints, supported
  scopes) so an agent can self-configure with zero human setup.

## 3A. Password fallback

For the cases the happy path can't cover: lost phone, broken device, new
device before key transfer. The fallback restores access to the root so a
**new device key can be enrolled** — that is its only job.

- **Trigger:** password + SIM verification (OTP to the registered number).
  Password alone is never enough.
- **Step-up safeguards:** enrolling a new device key via fallback starts a
  **cooling-off period** (proposed 24h) before the new key can approve
  grants or create mandates; existing devices/agents are notified
  immediately, and any existing device can cancel the enrollment.
- **What fallback can never do, even after cooling-off via the old key's
  absence:** widen an existing mandate, or approve a grant that was
  requested before the fallback began.
- **Agents:** the fallback is a human-only path. Agents have no password
  and no fallback — a compromised or lost agent key means revocation and
  a fresh mandate, nothing else.
- Password storage: modern KDF (argon2id), breach-corpus screening at set
  time, no password hints, no security questions.

## 4. Surface area (complete)

| Endpoint | Purpose |
|---|---|
| `GET /.well-known/fair-login.json` | Discovery: keys, endpoints, scopes |
| `POST /api/v1/login/grant` | Create a mandate (human-approved) |
| `POST /api/v1/login/token` | Exchange mandate → session token (agent) |
| `POST /api/v1/login/revoke` | Revoke a mandate by ID |
| `GET /api/v1/login/grants` | List my mandates (user or agent-self view) |

Five endpoints is the whole feature. Anything that seems to need a sixth
is a design smell and needs a design decision.

## 5. Explicit non-goals

- No security questions, no email-code fallback loops. Password exists
  only as the §3A fallback — never a parallel primary login.
- No social-login aggregation (this is not "Sign in with everything").
- No silent scope widening: a mandate's scopes can only shrink via API;
  widening requires a fresh human approval.
- No agent self-granting: an agent cannot create or extend its own mandate.

## 6. Open dependency

- **H-02** (party key provisioning + custody) is the root this design
  stands on. The mandate/token layer above can be built and simulated
  before H-02 is finalized, but production sign-off needs H-02 decided.
- Consent-sheet copy (Bangla-first) is a UX deliverable, routed through
  the marketplace design process incl. the UI Critic, when built.
