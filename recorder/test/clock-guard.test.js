'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  ClockGuardError,
  createClockGuard,
  createRecorder,
} = require('../src');

function makeEventReq(overrides = {}) {
  return {
    commitment_id: 'cmt_clock_0001',
    event_type: 'COMMITMENT_CREATED',
    actor_id: 'simdev_party_a_0001',
    party_a_id: 'simdev_party_a_0001',
    party_b_id: 'simdev_party_b_0002',
    party_a_pub_key: 'a'.repeat(64),
    party_b_pub_key: 'b'.repeat(64),
    rule_version: 'sha256:d7e697f22e1a8b2a83a68474d6f862fbf12369717c3bbccd2a5ef3212d6cb64b',
    payload: {
      from_state: null,
      to_state: 'CREATED',
      vertical: 'textbook_exchange',
      vertical_outcome: null,
    },
    occurred_at: new Date().toISOString(),
    ...overrides,
  };
}

test('H-04: createClockGuard detects backwards jumps, wall-vs-monotonic skew, and monotonic hrtime violations (fail-closed)', () => {
  let wallMs = Date.parse('2026-12-11T10:00:00.000Z');
  let monoNs = 1_000_000_000n;

  const guard = createClockGuard({
    wallNowMs: () => wallMs,
    monotonicNowNs: () => monoNs,
    maxBackwardJumpMs: 500,
    maxClockSkewMs: 2000,
  });

  // Initial read anchors wall + monotonic clocks
  assert.equal(guard.nowMs({ context: 'init' }), wallMs);

  // Small sub-threshold backwards jitter (100ms <= 500ms) clamps cleanly without regression
  wallMs -= 100;
  monoNs += 50_000_000n;
  const clamped = guard.nowMs({ context: 'jitter' });
  assert.equal(clamped, Date.parse('2026-12-11T10:00:00.000Z'));

  // Large backwards jump (-2000ms > 500ms) fails closed with CLOCK_BACKWARDS_JUMP
  wallMs = Date.parse('2026-12-11T09:59:58.000Z');
  monoNs += 50_000_000n;
  assert.throws(
    () => guard.nowMs({ context: 'backjump' }),
    (err) => err instanceof ClockGuardError && err.statusCode === 503 && err.errorCode === 'CLOCK_BACKWARDS_JUMP'
  );

  // Forward skew (+10s wall while mono only advanced 200ms) fails closed with CLOCK_SKEW_DETECTED
  wallMs = Date.parse('2026-12-11T10:00:10.000Z');
  monoNs += 100_000_000n;
  assert.throws(
    () => guard.nowMs({ context: 'forward-skew' }),
    (err) => err instanceof ClockGuardError && err.statusCode === 503 && err.errorCode === 'CLOCK_SKEW_DETECTED'
  );

  // Frozen wall clock while monotonic clock advances +5s fails closed with CLOCK_SKEW_DETECTED
  wallMs = Date.parse('2026-12-11T10:00:00.000Z');
  monoNs += 5_000_000_000n;
  assert.throws(
    () => guard.nowMs({ context: 'frozen-wall' }),
    (err) => err instanceof ClockGuardError && err.statusCode === 503 && err.errorCode === 'CLOCK_SKEW_DETECTED'
  );

  // Monotonic hrtime jumping backwards fails closed with CLOCK_MONOTONIC_VIOLATION
  monoNs = 500_000_000n;
  assert.throws(
    () => guard.nowMs({ context: 'mono-backwards' }),
    (err) => err instanceof ClockGuardError && err.statusCode === 503 && err.errorCode === 'CLOCK_MONOTONIC_VIOLATION'
  );
});

test('H-04: recorder.appendEvent and Merkle runBatch fail closed on backwards clock jumps and skew with zero orphan artifacts', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-rec-clock-'));
  try {
    const dbPath = path.join(tmpDir, 'recorder.db');
    const otsDir = path.join(tmpDir, 'ots');
    const rootsPath = path.join(tmpDir, 'recorder-roots.jsonl');

    let wallMs = Date.parse('2026-12-11T10:00:00.000Z');
    let monoNs = 1_000_000_000n;

    const recorder = createRecorder({
      dbPath,
      otsMode: 'mock_calendar',
      allowMockOts: true,
      otsDir,
      rootsFilePath: rootsPath,
      allowOccurredAtSkew: true,
      now: () => new Date(wallMs),
      monotonicNow: () => monoNs,
      clockMaxBackwardJumpMs: 500,
      clockMaxSkewMs: 3000,
    });

    try {
      const r1 = recorder.appendEvent(
        makeEventReq({
          event_id: 'evt_clock_01',
          occurred_at: new Date(wallMs).toISOString(),
        })
      );
      assert.equal(r1.event.seq, 1);

      // Clock jumps backwards 10s -> appendEvent fails closed without creating seq=2
      wallMs -= 10_000;
      monoNs += 100_000_000n;
      assert.throws(
        () =>
          recorder.appendEvent(
            makeEventReq({
              event_id: 'evt_clock_bad',
              occurred_at: new Date(wallMs).toISOString(),
            })
          ),
        (err) => err instanceof ClockGuardError && err.errorCode === 'CLOCK_BACKWARDS_JUMP'
      );
      assert.equal(recorder.getStatus().event_count, 1);
      assert.equal(recorder.getEvent('evt_clock_bad'), null);

      // Clock jumps backwards -> runBatch fails closed with zero batch rows, zero .ots files, zero roots lines
      await assert.rejects(
        () => recorder.runBatch({ mode: 'mock_calendar' }),
        (err) => err instanceof ClockGuardError && err.errorCode === 'CLOCK_BACKWARDS_JUMP'
      );
      assert.equal(recorder.getStatus().batch_count, 0);
      assert.equal(fs.existsSync(otsDir), false);
      assert.equal(fs.existsSync(rootsPath), false);

      // Restore wall clock to match elapsed monotonic time -> runBatch succeeds cleanly
      wallMs = Date.parse('2026-12-11T10:00:05.000Z');
      monoNs = 6_000_000_000n;
      const batch = await recorder.runBatch({ mode: 'mock_calendar' });
      assert.equal(batch.status, 'batched');
      assert.equal(recorder.getStatus().batch_count, 1);
    } finally {
      recorder.close();
    }

    // Across restart: reopening DB when host clock jumped backwards before persisted batch/event fails closed
    const staleWallMs = Date.parse('2026-12-11T09:50:00.000Z');
    const reopened = createRecorder({
      dbPath,
      otsMode: 'mock_calendar',
      allowMockOts: true,
      otsDir,
      rootsFilePath: rootsPath,
      allowOccurredAtSkew: true,
      now: () => new Date(staleWallMs),
      monotonicNow: () => 10_000_000_000n,
    });
    try {
      assert.equal(reopened.getStatus().status, 'degraded');
      assert.equal(reopened.getStatus().clock_status, 'CLOCK_BACKWARDS_JUMP');
      assert.throws(
        () =>
          reopened.appendEvent(
            makeEventReq({
              event_id: 'evt_clock_restart_bad',
              occurred_at: new Date(staleWallMs).toISOString(),
            })
          ),
        (err) => err instanceof ClockGuardError && err.errorCode === 'CLOCK_BACKWARDS_JUMP'
      );
    } finally {
      reopened.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
