# AGENTS.md — working on FAIR

Read `CONTEXT.md`, then only the module you are changing.

## Rules
- Zero external dependencies. Node.js standard library only.
- One module per change; run that module's `npm test` after each change.
- Tests are proof: no change lands with a red suite.
- Fix existing code; never scaffold a replacement for working code.
- Keep files focused (400-line cap; split on touch where practical).
- Rules as data: protocol behaviour belongs in versioned rule
  configuration, not hard-coded branches.
- Agent parity: every capability should be usable by humans and by
  permitted agents alike, under per-task permissions, caps, expiry,
  audit, and instant revocation.
- Open core questions (scoring parameters, H-02, H-03, H-11, D-1) are
  deliberately undecided. Do not implement around them; flag them in
  your change description instead.
