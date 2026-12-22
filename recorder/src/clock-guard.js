'use strict';

const { ClockGuardError, ValidationError } = require('./errors');

function parseTimeMs(value, label) {
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || value <= 0) {
      throw new ValidationError(`${label} must be a positive finite epoch ms number`);
    }
    return value;
  }
  if (value instanceof Date) {
    const ms = value.getTime();
    if (!Number.isFinite(ms) || ms <= 0) {
      throw new ValidationError(`${label} Date must be valid`);
    }
    return ms;
  }
  if (typeof value === 'string') {
    const ms = Date.parse(value);
    if (!Number.isFinite(ms) || ms <= 0) {
      throw new ValidationError(`${label} ISO timestamp must be valid`);
    }
    return ms;
  }
  throw new ValidationError(`${label} must be a timestamp string, Date, or epoch ms`);
}

/**
 * Create a production clock guard that enforces monotonic wall-clock checks,
 * detects backwards wall-clock jumps (in-process and across restarts via DB floor),
 * and detects wall-clock vs monotonic (hrtime) skew/drift, failing closed.
 *
 * @param {{
 *   wallNowMs?: () => number|Date,
 *   monotonicNowNs?: () => bigint,
 *   maxBackwardJumpMs?: number,
 *   maxClockSkewMs?: number,
 *   enforceDrift?: boolean,
 *   initialHighWaterMs?: number|string|Date|null,
 *   onViolation?: (info: { errorCode: string, message: string, details: object }) => Error
 * }} [options]
 */
function createClockGuard(options = {}) {
  const hasCustomWall = typeof options.wallNowMs === 'function';
  const hasCustomMono = typeof options.monotonicNowNs === 'function';
  const wallNowMs = hasCustomWall ? options.wallNowMs : () => Date.now();
  const monotonicNowNs = hasCustomMono ? options.monotonicNowNs : () => process.hrtime.bigint();
  const maxBackwardJumpMs = options.maxBackwardJumpMs ?? 500;
  const maxClockSkewMs = options.maxClockSkewMs ?? 5000;
  const enforceDrift =
    options.enforceDrift !== undefined
      ? Boolean(options.enforceDrift)
      : !hasCustomWall || hasCustomMono;

  if (
    typeof maxBackwardJumpMs !== 'number' ||
    !Number.isFinite(maxBackwardJumpMs) ||
    maxBackwardJumpMs < 0
  ) {
    throw new ValidationError('maxBackwardJumpMs must be a non-negative finite number');
  }
  if (
    typeof maxClockSkewMs !== 'number' ||
    !Number.isFinite(maxClockSkewMs) ||
    maxClockSkewMs < 0
  ) {
    throw new ValidationError('maxClockSkewMs must be a non-negative finite number');
  }

  const onViolation =
    typeof options.onViolation === 'function'
      ? options.onViolation
      : ({ errorCode, message, details }) =>
          new ClockGuardError(message, { errorCode, details });

  let highWaterMs = parseTimeMs(options.initialHighWaterMs, 'initialHighWaterMs');
  let anchorWallMs = null;
  let anchorMonoNs = null;
  let lastMonoNs = null;

  function evaluate({ minMs = null, minIso = null, context = 'clock', mutate = true } = {}) {
    const rawWall = wallNowMs();
    const wallMs = rawWall instanceof Date ? rawWall.getTime() : rawWall;
    if (typeof wallMs !== 'number' || !Number.isFinite(wallMs) || wallMs <= 0) {
      throw onViolation({
        errorCode: 'CLOCK_INVALID',
        message: `Production clock guard rejected invalid wall clock reading during ${context}`,
        details: { context, wall_ms: wallMs ?? null },
      });
    }

    const monoNs = monotonicNowNs();
    if (typeof monoNs !== 'bigint') {
      throw onViolation({
        errorCode: 'CLOCK_MONOTONIC_VIOLATION',
        message: `Production clock guard rejected non-bigint monotonic clock reading during ${context}`,
        details: { context },
      });
    }

    if (lastMonoNs !== null && monoNs < lastMonoNs) {
      throw onViolation({
        errorCode: 'CLOCK_MONOTONIC_VIOLATION',
        message: `Monotonic clock moved backwards during ${context}`,
        details: {
          context,
          prev_mono_ns: lastMonoNs.toString(),
          current_mono_ns: monoNs.toString(),
        },
      });
    }

    const parsedMinMs = parseTimeMs(minMs, 'minMs');
    const parsedMinIsoMs = parseTimeMs(minIso, 'minIso');
    const floorCandidates = [highWaterMs, parsedMinMs, parsedMinIsoMs].filter(
      (v) => typeof v === 'number' && Number.isFinite(v)
    );
    const floorMs = floorCandidates.length > 0 ? Math.max(...floorCandidates) : null;

    if (floorMs !== null && wallMs < floorMs - maxBackwardJumpMs) {
      throw onViolation({
        errorCode: 'CLOCK_BACKWARDS_JUMP',
        message: `Wall clock jumped backwards by ${floorMs - wallMs}ms during ${context} (limit ${maxBackwardJumpMs}ms)`,
        details: {
          context,
          wall_time: new Date(wallMs).toISOString(),
          floor_time: new Date(floorMs).toISOString(),
          backward_jump_ms: floorMs - wallMs,
          max_backward_jump_ms: maxBackwardJumpMs,
        },
      });
    }

    if (enforceDrift && anchorWallMs !== null && anchorMonoNs !== null) {
      const elapsedWallMs = wallMs - anchorWallMs;
      const elapsedMonoMs = Number(monoNs - anchorMonoNs) / 1e6;
      const driftMs = elapsedWallMs - elapsedMonoMs;
      if (Math.abs(driftMs) > maxClockSkewMs) {
        throw onViolation({
          errorCode: 'CLOCK_SKEW_DETECTED',
          message: `Wall clock skewed ${driftMs.toFixed(1)}ms relative to monotonic clock during ${context} (limit ${maxClockSkewMs}ms)`,
          details: {
            context,
            wall_time: new Date(wallMs).toISOString(),
            elapsed_wall_ms: elapsedWallMs,
            elapsed_mono_ms: Number(elapsedMonoMs.toFixed(3)),
            drift_ms: Number(driftMs.toFixed(3)),
            max_clock_skew_ms: maxClockSkewMs,
          },
        });
      }
    }

    const effectiveMs = floorMs !== null ? Math.max(wallMs, floorMs) : wallMs;
    if (mutate) {
      if (anchorWallMs === null) {
        anchorWallMs = wallMs;
        anchorMonoNs = monoNs;
      }
      lastMonoNs = monoNs;
      highWaterMs = highWaterMs !== null ? Math.max(highWaterMs, effectiveMs) : effectiveMs;
    }

    return effectiveMs;
  }

  return {
    nowMs(opts = {}) {
      return evaluate({ ...opts, mutate: true });
    },
    nowDate(opts = {}) {
      return new Date(evaluate({ ...opts, mutate: true }));
    },
    nowIso(opts = {}) {
      return new Date(evaluate({ ...opts, mutate: true })).toISOString();
    },
    observeFloor(isoOrMs) {
      const parsed = parseTimeMs(isoOrMs, 'observeFloor');
      if (parsed !== null) {
        highWaterMs = highWaterMs !== null ? Math.max(highWaterMs, parsed) : parsed;
      }
    },
    probe(opts = {}) {
      try {
        const ms = evaluate({ ...opts, mutate: false });
        return { ok: true, time: new Date(ms).toISOString() };
      } catch (err) {
        return {
          ok: false,
          error_code: err.errorCode || 'CLOCK_GUARD_VIOLATION',
          message: err.message,
        };
      }
    },
    getState() {
      return {
        enforce_drift: enforceDrift,
        max_backward_jump_ms: maxBackwardJumpMs,
        max_clock_skew_ms: maxClockSkewMs,
        high_water_time: highWaterMs !== null ? new Date(highWaterMs).toISOString() : null,
      };
    },
  };
}

module.exports = {
  createClockGuard,
  parseTimeMs,
};
