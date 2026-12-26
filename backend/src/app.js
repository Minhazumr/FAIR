'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs'); const path = require('node:path');
const { openDatabase } = require('./common/db');
const { createAuthenticator, assertBoundParty, assertBoundCommitment, assertBoundReceiptBundle, assertPartyScopedOnly } = require('./common/auth');
const { createRateLimiter } = require('./common/rate-limiter');
const {
  AppError,
  BadRequestError,
  ConflictError,
  ForbiddenError,
  NotFoundError,
  TooManyRequestsError,
  UnprocessableError,
} = require('./common/errors');
const {
  assertNoUnknownKeys,
  assertPlainObject,
  validateRecorderEventCreateRequest,
} = require('./common/validation');
const { EngineService } = require('./engine');
const { ResolverService } = require('./resolver');
const { RouterService } = require('./router');
const { assertRecorderClient } = require('./recorder-adapter/interface');
const { LiveRecorderClient } = require('./recorder-adapter/live-recorder-client');
const { MockRecorderClient } = require('./recorder-adapter/mock-recorder-client');
const { writeFileAtomicSync } = require('../../recorder/src/atomic-write');

const MAX_BODY_BYTES = 1024 * 1024; // 1 MiB

const LEGAL_FSM_TRANSITIONS = Object.freeze({ // recorder-event FSM mirror
  CREATED: Object.freeze({
    ANCHOR_DROPPED: 'ANCHOR_DROPPED',
    COMMITMENT_CANCELLED_PRE_ARRIVAL: 'CANCELLED_PRE_ARRIVAL',
    COMMITMENT_EXPIRED: 'EXPIRED',
  }),
  ANCHOR_DROPPED: Object.freeze({
    PROXIMITY_VERIFIED: 'PROXIMITY_VERIFIED',
    ABANDONED_EARLY: 'ABANDONED_EARLY',
    PRESENCE_TIMER_EXPIRED: 'PRESENCE_TIMER_EXPIRED',
    NO_SHOW_ZONE_A: 'NO_SHOW_ZONE_A',
    NO_SHOW_ZONE_B_SAFETY_TAX: 'NO_SHOW_ZONE_B_SAFETY_TAX',
  }),
  PROXIMITY_VERIFIED: Object.freeze({
    COMMITMENT_COMPLETED: 'COMPLETED',
  }),
});

function readJsonBody(req, { allowEmpty = false } = {}) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    req.on('data', (chunk) => {
      if (settled) {
        return;
      }
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        settled = true;
        req.pause();
        reject(new BadRequestError('PAYLOAD_TOO_LARGE', 'Request body exceeds 1 MiB limit'));
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (settled) {
        return;
      }
      settled = true;
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        if (allowEmpty) {
          resolve({});
          return;
        }
        reject(new BadRequestError('EMPTY_BODY', 'Request body must not be empty'));
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new BadRequestError('INVALID_JSON', 'Malformed JSON request body'));
      }
    });

    req.on('error', (err) => {
      if (settled) {
        return;
      }
      settled = true;
      reject(err);
    });
  });
}

function decodePathParam(raw, paramName = 'parameter') {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new BadRequestError('INVALID_URL_ENCODING', `Malformed percent-encoding in ${paramName}`);
  }
}

function loadOrCreateBleChallengeSecret(dbPath, explicitSecret) {
  if (explicitSecret !== undefined && explicitSecret !== null && explicitSecret !== '') {
    return explicitSecret;
  }
  if (!dbPath || dbPath === ':memory:') {
    return crypto.randomBytes(32);
  }
  const secretPath = path.join(path.dirname(dbPath), 'ble-challenge-secret.key');
  if (fs.existsSync(secretPath)) {
    const raw = fs.readFileSync(secretPath, 'utf8').trim();
    if (/^[0-9a-f]{64}$/i.test(raw)) {
      return Buffer.from(raw, 'hex');
    }
  }
  const generated = crypto.randomBytes(32);
  // Unique tmp name (pid + random nonce) + fsync via the shared helper;
  // the old pid-only tmp name was predictable (joint fix order (c)).
  writeFileAtomicSync(secretPath, generated.toString('hex') + '\n', { mode: 0o600 });
  return generated;
}

function sendJson(res, statusCode, data, extraHeaders = {}) {
  const payload = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload, 'utf8'),
    ...extraHeaders,
  });
  res.end(payload);
}

/**
 * Create a self-contained FAIR backend application instance.
 * Defaults to LiveRecorderClient backed by recorder/src unless
 * an explicit `recorderClient` or `useMockRecorder: true` is passed.
 * @param {{
 *   dbPath?: string,
 *   recorderClient?: object,
 *   useMockRecorder?: boolean,
 *   recorderDbPath?: string,
 *   otsMode?: 'mock_calendar'|'live'|'testnet',
 *   otsDir?: string|null,
 *   batchIntervalSeconds?: number,
 *   recorderKeyPath?: string|null,
 *   recorderKeySeed?: string|Buffer,
 *   recorderPubKey?: string,
 *   allowMockOts?: boolean,
 *   allowedCalendarUrls?: string[]|null,
 *   allowClientOccurredAt?: boolean,
 *   allowOccurredAtSkew?: boolean,
 *   startBatchScheduler?: boolean,
 *   testClockOverride?: boolean,
 *   pinTimestampSkewSeconds?: number,
 *   anchorMeetingRadiusMeters?: number,
 *   bleChallengeSecret?: string|Buffer,
 *   bleChallengeAdapter?: object,
 *   seedDefaultRules?: boolean,
 *   freezeDefaultRules?: boolean,
 *   apiKeys?: { client?: string|string[], service?: string|string[], admin?: string|string[] },
 *   rateLimitMax?: number,
 *   rateLimitWindowMs?: number
 * }} [options]
 */
function createApp(options = {}) {
  const dbPath = options.dbPath || ':memory:';
  const db = openDatabase(dbPath);

  let recorderClient;
  let ownsRecorder = false;

  if (options.recorderClient) {
    recorderClient = options.recorderClient;
  } else if (options.useMockRecorder === true) {
    recorderClient = new MockRecorderClient({
      allowClientOccurredAt: options.allowClientOccurredAt === true,
      allowOccurredAtSkew: options.allowOccurredAtSkew === true,
    });
    ownsRecorder = true;
  } else {
    const defaultRecorderDbPath =
      dbPath === ':memory:' ? ':memory:' : path.join(path.dirname(dbPath), 'recorder.db');
    const recorderDbPath = options.recorderDbPath ?? defaultRecorderDbPath;
    const defaultOtsDir =
      recorderDbPath === ':memory:' ? null : path.join(path.dirname(recorderDbPath), 'ots');
    recorderClient = new LiveRecorderClient({
      dbPath: recorderDbPath,
      otsMode: options.otsMode || 'testnet',
      otsDir: options.otsDir !== undefined ? options.otsDir : defaultOtsDir,
      batchIntervalSeconds: options.batchIntervalSeconds ?? 3600,
      keyPath: options.recorderKeyPath,
      keySeed: options.recorderKeySeed,
      recorderPubKey: options.recorderPubKey,
      allowMockOts: options.allowMockOts === true,
      allowedCalendarUrls: options.allowedCalendarUrls ?? null,
      allowClientOccurredAt: options.allowClientOccurredAt === true,
      allowOccurredAtSkew: options.allowOccurredAtSkew === true,
      startScheduler: options.startBatchScheduler === true,
      now: options.recorderNow,
      monotonicNow: options.monotonicNowNs,
      clockMaxBackwardJumpMs: options.clockMaxBackwardJumpMs,
      clockMaxSkewMs: options.clockMaxSkewMs,
      enforceClockDrift: options.enforceClockDrift,
    });
    ownsRecorder = true;
  }
  assertRecorderClient(recorderClient);

  const auth = createAuthenticator(
    options.apiKeys ?? {
      client: process.env.FAIR_CLIENT_API_KEYS,
      service: process.env.FAIR_SERVICE_API_KEYS,
      admin: process.env.FAIR_ADMIN_API_KEYS,
    },
    { db }
  );
  const rateLimiter = createRateLimiter({
    max: options.rateLimitMax ?? 120,
    windowMs: options.rateLimitWindowMs ?? 60000,
  });

  const pinTimestampSkewSeconds = options.pinTimestampSkewSeconds ?? 300;
  const engine = new EngineService(db, {
    seedDefaults: options.seedDefaultRules !== false,
    freezeDefaultRules: options.freezeDefaultRules !== false,
  });
  const bleChallengeSecret = loadOrCreateBleChallengeSecret(dbPath, options.bleChallengeSecret);
  const resolver = new ResolverService(db, engine, recorderClient, {
    testClockOverride: options.testClockOverride === true,
    pinTimestampSkewSeconds,
    anchorMeetingRadiusMeters: options.anchorMeetingRadiusMeters,
    bleChallengeSecret,
    bleChallengeAdapter: options.bleChallengeAdapter,
    wallNowMs: options.wallNowMs,
    monotonicNowNs: options.monotonicNowNs,
    clockMaxBackwardJumpMs: options.clockMaxBackwardJumpMs,
    clockMaxSkewMs: options.clockMaxSkewMs,
    enforceClockDrift: options.enforceClockDrift,
  });
  const router = new RouterService(db, resolver, recorderClient);

  async function handler(req, res) {
    try {
      rateLimiter.check(req);

      const url = new URL(req.url || '/', 'http://localhost');
      const pathname = url.pathname;
      const method = (req.method || 'GET').toUpperCase();

      // Public read-only: Health
      if (method === 'GET' && pathname === '/health') {
        let sqliteStatus = 'ok';
        try {
          db.prepare('SELECT 1 AS ok').get();
        } catch {
          sqliteStatus = 'degraded';
        }
        const recHealth = await recorderClient.health();
        const clockProbe =
          options.testClockOverride === true
            ? { ok: true }
            : resolver.clockGuard.probe({ context: 'app.health' });
        const status =
          sqliteStatus === 'ok' &&
          recHealth &&
          recHealth.status === 'ok' &&
          clockProbe.ok
            ? 'ok'
            : 'degraded';
        sendJson(res, 200, {
          status,
          service: 'fair-core',
          version: '1.0.0',
          timestamp: new Date().toISOString(),
          subsystems: {
            sqlite: sqliteStatus,
            recorder: (recHealth && recHealth.status) || 'degraded',
            ots_mode: (recHealth && recHealth.ots_mode) || 'unknown',
            clock: clockProbe.ok ? 'ok' : clockProbe.error_code || 'degraded',
          },
        });
        return;
      }

      // Public read-only: Recorder public key discovery
      if (
        method === 'GET' &&
        (pathname === '/api/v1/recorder/pubkey' || pathname === '/.well-known/fair-recorder.json')
      ) {
        const pubKey =
          typeof recorderClient.getRecorderPubKey === 'function'
            ? recorderClient.getRecorderPubKey()
            : null;
        const pqPubKey =
          typeof recorderClient.getRecorderPqPubKey === 'function'
            ? recorderClient.getRecorderPqPubKey()
            : null;
        const payload = {
          recorder_pub_key: pubKey,
          algorithm: 'Ed25519',
          alg_id: 'ed25519',
        };
        if (pqPubKey) {
          payload.pq_pub_key = pqPubKey;
          payload.pq_algorithm = 'ML-DSA-65';
          payload.pq_alg_id = 'ml-dsa-65';
        }
        sendJson(res, 200, payload);
        return;
      }

      // Engine routes
      if (pathname === '/api/v1/engine/rules') {
        if (method === 'GET') {
          const vertical = url.searchParams.get('vertical') || undefined;
          sendJson(res, 200, { rules: engine.listRules({ vertical }) });
          return;
        }
        if (method === 'POST') {
          assertPartyScopedOnly(auth.authorize(req, ['admin', 'service'], 'engine:write'), 'engine rules');
          const body = await readJsonBody(req);
          const created = engine.createRule(body);
          sendJson(res, 201, created);
          return;
        }
      }

      const engineRuleMatch = pathname.match(/^\/api\/v1\/engine\/rules\/([^/]+)\/([^/]+)$/);
      if (engineRuleMatch && method === 'GET') {
        const vertical = decodePathParam(engineRuleMatch[1], 'vertical');
        const version = decodePathParam(engineRuleMatch[2], 'version');
        sendJson(res, 200, engine.getRuleByVerticalAndVersion(vertical, version));
        return;
      }

      // Auth key lifecycle routes (admin-only, hashed-at-rest management)
      if (pathname === '/api/v1/auth/keys') {
        if (method === 'GET') {
          assertPartyScopedOnly(auth.authorize(req, ['admin'], 'auth:keys:read'), 'auth keys');
          sendJson(res, 200, { keys: auth.listKeys(), audit_events: auth.listAuditEvents() });
          return;
        }
        if (method === 'POST') {
          const actor = assertPartyScopedOnly(auth.authorize(req, ['admin'], 'auth:keys:write'), 'auth keys');
          const body = await readJsonBody(req);
          assertPlainObject(body, 'ApiKeyCreateRequest');
          assertNoUnknownKeys(
            body,
            new Set(['role', 'scopes', 'label', 'key', 'key_id', 'party_id', 'expires_at']),
            'ApiKeyCreateRequest'
          );
          const created = auth.createKey({ ...body, actor_key_id: actor.key_id });
          sendJson(res, 201, created);
          return;
        }
      }

      const authKeyRevokeMatch = pathname.match(/^\/api\/v1\/auth\/keys\/([^/]+)\/revoke$/);
      if (authKeyRevokeMatch && method === 'POST') {
        const actor = assertPartyScopedOnly(auth.authorize(req, ['admin'], 'auth:keys:write'), 'auth keys');
        const keyId = decodePathParam(authKeyRevokeMatch[1], 'key_id');
        const body = await readJsonBody(req, { allowEmpty: true });
        assertPlainObject(body, 'ApiKeyRevokeRequest');
        assertNoUnknownKeys(body, new Set(['reason']), 'ApiKeyRevokeRequest');
        const revoked = auth.revokeKey(keyId, body.reason ?? null, actor.key_id);
        sendJson(res, 200, revoked);
        return;
      }

      // Resolver routes
      if (pathname === '/api/v1/resolver/commitments' && method === 'POST') {
        const identity = auth.authorize(req, ['client', 'service', 'admin'], 'resolver:write');
        const body = await readJsonBody(req); assertBoundParty(identity, body.party_a_id, body.party_b_id);
        const result = await resolver.createCommitment(body);
        sendJson(res, 201, result);
        return;
      }

      const commitmentGetMatch = pathname.match(/^\/api\/v1\/resolver\/commitments\/([^/]+)$/);
      if (commitmentGetMatch && method === 'GET') {
        const identity = auth.authorize(req, ['client', 'service', 'admin'], 'resolver:read');
        const id = decodePathParam(commitmentGetMatch[1], 'commitment_id');
        const commitment = resolver.getCommitment(id);
        assertBoundCommitment(identity, commitment); sendJson(res, 200, commitment);
        return;
      }

      const commitmentActionMatch = pathname.match(
        /^\/api\/v1\/resolver\/commitments\/([^/]+)\/(anchor|proximity-proof|resolve|cancel)$/
      );
      if (commitmentActionMatch && method === 'POST') {
        const identity = auth.authorize(req, ['client', 'service', 'admin'], 'resolver:write');
        const id = decodePathParam(commitmentActionMatch[1], 'commitment_id');
        const action = commitmentActionMatch[2];
        const body = await readJsonBody(req); assertBoundParty(identity, body.party_id, body.actor_id);

        let result;
        if (action === 'anchor') {
          result = await resolver.dropAnchor(id, body);
        } else if (action === 'proximity-proof') {
          result = await resolver.submitProximityProof(id, body);
        } else if (action === 'resolve') {
          result = await resolver.resolveCommitment(id, body);
        } else if (action === 'cancel') {
          result = await resolver.cancelCommitment(id, body);
        }
        sendJson(res, 200, result);
        return;
      }

      // Recorder adapter routes
      if (pathname === '/api/v1/recorder/events' && method === 'POST') {
        const identity = auth.authorize(req, ['service'], 'recorder:events:write');
        const body = await readJsonBody(req);
        assertPlainObject(body, 'RecorderEventCreateRequest');
        if (body.actor_id === 'system:resolver') {
          throw new ForbiddenError(
            'SYSTEM_ACTOR_FORBIDDEN',
            "actor_id 'system:resolver' is forbidden on HTTP /api/v1/recorder/events"
          );
        }
        validateRecorderEventCreateRequest(body); assertBoundParty(identity, body.actor_id);

        const result = await resolver._withCommitmentLock(body.commitment_id, async () => {
          const commitmentRow = db
            .prepare('SELECT * FROM commitments WHERE commitment_id = ?')
            .get(body.commitment_id);
          if (!commitmentRow) {
            throw new NotFoundError(
              'COMMITMENT_NOT_FOUND',
              `Commitment '${body.commitment_id}' not found`
            );
          }
          if (
            body.actor_id !== commitmentRow.party_a_id &&
            body.actor_id !== commitmentRow.party_b_id
          ) {
            throw new ForbiddenError(
              'FORBIDDEN',
              `Actor '${body.actor_id}' is not a party to commitment '${body.commitment_id}'`
            );
          }
          if (
            body.party_a_id !== commitmentRow.party_a_id ||
            body.party_b_id !== commitmentRow.party_b_id ||
            body.party_a_pub_key !== commitmentRow.party_a_pub_key ||
            body.party_b_pub_key !== commitmentRow.party_b_pub_key ||
            body.rule_version !== commitmentRow.rule_version ||
            (body.payload.vertical !== undefined && body.payload.vertical !== commitmentRow.vertical)
          ) {
            throw new ConflictError(
              'COMMITMENT_FIELD_MISMATCH',
              'Event party IDs, public keys, rule_version, or vertical do not match commitment record'
            );
          }

          if (body.event_id !== undefined) {
            const existingEvents = await recorderClient.listCommitmentEvents(body.commitment_id);
            if (existingEvents.some((ev) => ev.event_id === body.event_id)) {
              throw new ConflictError('CONFLICT', `Duplicate event_id '${body.event_id}'`, {
                event_id: body.event_id,
              });
            }
          }

          const allowedTransitions = LEGAL_FSM_TRANSITIONS[commitmentRow.state];
          const expectedToState = allowedTransitions ? allowedTransitions[body.event_type] : undefined;
          if (
            !allowedTransitions ||
            body.payload.from_state !== commitmentRow.state ||
            !expectedToState ||
            body.payload.to_state !== expectedToState
          ) {
            throw new ConflictError(
              'INVALID_STATE_TRANSITION',
              `Illegal FSM transition from '${commitmentRow.state}' via '${body.event_type}'`,
              {
                current_state: commitmentRow.state,
                event_type: body.event_type,
                from_state: body.payload.from_state ?? null,
                to_state: body.payload.to_state,
              }
            );
          }

          // H-10 & H-04: Always enforce skew window, production clock guard, and server-stamp occurred_at
          const nowDate =
            options.testClockOverride === true
              ? new Date()
              : resolver.clockGuard.nowDate({
                  minIso: commitmentRow.updated_at,
                  context: 'app.recorderEvents',
                });
          const serverNowIso = nowDate.toISOString();
          const skewMsLimit = pinTimestampSkewSeconds * 1000;
          const claimedMs = Date.parse(body.occurred_at);
          const skewMs = Math.abs(nowDate.getTime() - claimedMs);
          if (skewMs > skewMsLimit) {
            throw new UnprocessableError(
              'OCCURRED_AT_OUT_OF_WINDOW',
              `occurred_at (${body.occurred_at}) is outside allowed skew window of ${skewMsLimit}ms`,
              {
                occurred_at: body.occurred_at,
                server_time: serverNowIso,
                skew_ms: skewMs,
                max_skew_ms: skewMsLimit,
              }
            );
          }

          const eventRequest =
            options.allowClientOccurredAt === true || options.recorderClient
              ? {
                  ...body,
                  occurred_at: serverNowIso,
                  payload: {
                    ...body.payload,
                    occurred_at_claimed: body.occurred_at,
                  },
                }
              : body;
          const appended = await recorderClient.appendEvent(eventRequest);

          const updateRes = db
            .prepare(`
              UPDATE commitments
              SET state = ?,
                  updated_at = ?
              WHERE commitment_id = ? AND state = ?
            `)
            .run(expectedToState, serverNowIso, body.commitment_id, commitmentRow.state);
          if (updateRes.changes !== 1) {
            throw new ConflictError(
              'INVALID_STATE_TRANSITION',
              'Commitment state changed concurrently during recorder event append'
            );
          }

          return appended;
        });
        sendJson(res, 201, result);
        return;
      }

      const recorderReceiptsMatch = pathname.match(
        /^\/api\/v1\/recorder\/events\/([^/]+)\/receipts$/
      );
      if (recorderReceiptsMatch && method === 'GET') {
        const identity = auth.authorize(req, ['client', 'service', 'admin'], 'recorder:read');
        const eventId = decodePathParam(recorderReceiptsMatch[1], 'event_id');
        const receipts = await recorderClient.getEventReceipts(eventId);
        assertBoundReceiptBundle(identity, receipts); sendJson(res, 200, receipts);
        return;
      }

      if (pathname === '/api/v1/recorder/batches/run' && method === 'POST') {
        assertPartyScopedOnly(auth.authorize(req, ['admin', 'service'], 'recorder:batches:write'), 'recorder batches');
        const body = await readJsonBody(req, { allowEmpty: true });
        assertPlainObject(body, 'BatchRunRequest');
        assertNoUnknownKeys(body, new Set(['mode']), 'BatchRunRequest');
        const summary = await recorderClient.runBatch(body);
        sendJson(res, 200, summary);
        return;
      }

      const recorderBatchUpgradeMatch = pathname.match(
        /^\/api\/v1\/recorder\/batches\/([^/]+)\/upgrade$/
      );
      if (recorderBatchUpgradeMatch && method === 'POST') {
        assertPartyScopedOnly(auth.authorize(req, ['admin', 'service'], 'recorder:batches:write'), 'recorder batches');
        const body = await readJsonBody(req, { allowEmpty: true });
        assertPlainObject(body, 'BatchUpgradeRequest');
        assertNoUnknownKeys(body, new Set([]), 'BatchUpgradeRequest');
        const batchId = decodePathParam(recorderBatchUpgradeMatch[1], 'batch_id');
        const upgraded = await recorderClient.upgradeBatch(batchId);
        sendJson(res, 200, upgraded);
        return;
      }

      const recorderBatchGetMatch = pathname.match(/^\/api\/v1\/recorder\/batches\/([^/]+)$/);
      if (recorderBatchGetMatch && method === 'GET') {
        assertPartyScopedOnly(auth.authorize(req, ['client', 'service', 'admin'], 'recorder:read'), 'recorder batches');
        const batchId = decodePathParam(recorderBatchGetMatch[1], 'batch_id');
        const batch = await recorderClient.getBatch(batchId);
        sendJson(res, 200, batch);
        return;
      }

      if (pathname === '/api/v1/recorder/verify' && method === 'POST') {
        const identity = auth.authorize(req, ['client', 'service', 'admin'], 'recorder:verify');
        const body = await readJsonBody(req); assertBoundReceiptBundle(identity, body);
        const requireBatched = url.searchParams.get('require_batched') === 'true';
        const requireAnchored = url.searchParams.get('require_anchored') === 'true';
        const verification = await recorderClient.verifyBundle(body, {
          requireBatched,
          requireAnchored,
        });
        sendJson(res, 200, verification);
        return;
      }

      if (pathname === '/api/v1/recorder/verify-anchored' && method === 'POST') {
        const identity = auth.authorize(req, ['client', 'service', 'admin'], 'recorder:verify');
        const body = await readJsonBody(req); assertBoundReceiptBundle(identity, body);
        const verification = await recorderClient.verifyBundle(body, {
          requireBatched: true,
          requireAnchored: true,
        });
        sendJson(res, 200, verification);
        return;
      }

      // Router routes
      const partyCommitmentsMatch = pathname.match(
        /^\/api\/v1\/router\/parties\/([^/]+)\/commitments$/
      );
      if (partyCommitmentsMatch && method === 'GET') {
        const identity = auth.authorize(req, ['client', 'service', 'admin'], 'router:read');
        const partyId = decodePathParam(partyCommitmentsMatch[1], 'party_id'); assertBoundParty(identity, partyId);
        const vertical = url.searchParams.get('vertical') || undefined;
        const state = url.searchParams.get('state') || undefined;
        sendJson(res, 200, router.getPartyCommitments(partyId, { vertical, state }));
        return;
      }

      const routeCommitmentMatch = pathname.match(
        /^\/api\/v1\/router\/commitments\/([^/]+)\/route$/
      );
      if (routeCommitmentMatch && method === 'GET') {
        const identity = auth.authorize(req, ['client', 'service', 'admin'], 'router:read');
        const id = decodePathParam(routeCommitmentMatch[1], 'commitment_id');
        const envelope = await router.routeCommitment(id);
        assertBoundCommitment(identity, envelope.commitment); sendJson(res, 200, envelope);
        return;
      }

      throw new NotFoundError('ROUTE_NOT_FOUND', `No route matches ${method} ${pathname}`);
    } catch (err) {
      if (err instanceof AppError) {
        const extraHeaders = {};
        if (
          err instanceof TooManyRequestsError &&
          err.details &&
          err.details.retry_after_seconds !== undefined
        ) {
          extraHeaders['Retry-After'] = String(err.details.retry_after_seconds);
        }
        if (err.errorCode === 'PAYLOAD_TOO_LARGE') {
          extraHeaders.Connection = 'close';
        }
        sendJson(res, err.statusCode, err.toJSON(), extraHeaders);
        return;
      }
      console.error('Unhandled error in FAIR backend:', err);
      sendJson(res, 500, {
        error_code: 'INTERNAL_SERVER_ERROR',
        message: 'Internal server error',
      });
    }
  }

  function close() {
    if (ownsRecorder && typeof recorderClient.close === 'function') {
      recorderClient.close();
    }
    db.close();
  }

  return {
    handler,
    db,
    engine,
    resolver,
    router,
    recorderClient,
    auth,
    close,
  };
}

module.exports = {
  createApp,
};
