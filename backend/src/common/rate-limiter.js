'use strict';

const { TooManyRequestsError } = require('./errors');

/**
 * Create an in-memory sliding-window rate limiter keyed by client IP address.
 * @param {{ max?: number, windowMs?: number, now?: () => number }} [options]
 */
function createRateLimiter(options = {}) {
  const max = options.max ?? 120;
  const windowMs = options.windowMs ?? 60000;
  const nowFn =
    typeof options.now === 'function'
      ? options.now
      : () => Number(process.hrtime.bigint() / 1000000n);

  if (typeof max !== 'number' || !Number.isFinite(max) || max <= 0) {
    throw new TypeError('rateLimitMax must be a positive finite number');
  }
  if (typeof windowMs !== 'number' || !Number.isFinite(windowMs) || windowMs <= 0) {
    throw new TypeError('rateLimitWindowMs must be a positive finite number');
  }

  /** @type {Map<string, number[]>} */
  const buckets = new Map();

  function pruneStaleBuckets(cutoff) {
    if (buckets.size <= 1000) {
      return;
    }
    for (const [key, timestamps] of buckets.entries()) {
      const fresh = timestamps.filter((ts) => ts > cutoff);
      if (fresh.length === 0) {
        buckets.delete(key);
      } else {
        buckets.set(key, fresh);
      }
    }
  }

  function check(req) {
    const ip = (req && req.socket && req.socket.remoteAddress) || 'unknown';
    const now = nowFn();
    const cutoff = now - windowMs;

    const existing = buckets.get(ip) || [];
    const recent = existing.filter((ts) => ts > cutoff);

    if (recent.length >= max) {
      buckets.set(ip, recent);
      const retryAfterMs = Math.max(1, recent[0] + windowMs - now);
      const retryAfterSeconds = Math.max(1, Math.ceil(retryAfterMs / 1000));
      throw new TooManyRequestsError(
        'RATE_LIMIT_EXCEEDED',
        `Rate limit of ${max} requests per ${windowMs}ms exceeded`,
        { retry_after_seconds: retryAfterSeconds }
      );
    }

    recent.push(now);
    buckets.set(ip, recent);
    pruneStaleBuckets(cutoff);
  }

  return {
    max,
    windowMs,
    check,
  };
}

module.exports = {
  createRateLimiter,
};
