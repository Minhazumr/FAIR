'use strict';

/**
 * ============================================================================
 * SIMULATED LOGIN WITH FAIR HTTP SERVER — NON-PRODUCTION
 * ============================================================================
 * Standalone simulated HTTP router on an ephemeral 127.0.0.1 port exposing
 * STRICTLY the 5 endpoints from docs/login-with-fair-design.md §4:
 *   1. GET  /.well-known/fair-login.json
 *   2. POST /api/v1/login/grant
 *   3. POST /api/v1/login/token
 *   4. POST /api/v1/login/revoke
 *   5. GET  /api/v1/login/grants
 *
 * §3A password fallback is intentionally NOT a 6th endpoint; it is exercised
 * at the mandate-store / identity-root level per the design note §4.
 *
 * H-02 Status: UNRESOLVED — simulation-only pending owner sign-off.
 * ============================================================================
 */

const http = require('node:http');
const { URL } = require('node:url');
const {
  H02_SIMULATION_BANNER,
  MockH02IdentityRoot,
  verifyHybridPayload,
} = require('./h02-mock-identity-root');
const {
  LoginSimError,
  MandateStore,
  SUPPORTED_SCOPES,
  SUPPORTED_VERTICALS,
  ALLOWED_SCORE_DIMENSIONS,
} = require('./mandate-store');
const { MAX_TOKEN_TTL_SECONDS, TokenService } = require('./token-service');
const { RecorderAuditAdapter } = require('./recorder-audit-adapter');

const MAX_BODY_BYTES = 1024 * 1024;
const LIST_AUTH_SKEW_MS = 60 * 1000;
const LIST_USER_DOMAIN_TAG = 'FAIR-LOGIN-LIST-USER-V1:';
const LIST_AGENT_DOMAIN_TAG = 'FAIR-LOGIN-LIST-AGENT-V1:';

const REGISTERED_ENDPOINTS = Object.freeze([
  Object.freeze({ method: 'GET', path: '/.well-known/fair-login.json' }),
  Object.freeze({ method: 'POST', path: '/api/v1/login/grant' }),
  Object.freeze({ method: 'POST', path: '/api/v1/login/token' }),
  Object.freeze({ method: 'POST', path: '/api/v1/login/revoke' }),
  Object.freeze({ method: 'GET', path: '/api/v1/login/grants' }),
]);

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    req.on('data', (chunk) => {
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        req.destroy();
        reject(new LoginSimError(413, 'PAYLOAD_TOO_LARGE', 'Request body exceeds 1 MiB limit'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        reject(new LoginSimError(400, 'EMPTY_BODY', 'Request body must not be empty'));
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          reject(new LoginSimError(400, 'INVALID_BODY', 'JSON body must be an object'));
          return;
        }
        resolve(parsed);
      } catch {
        reject(new LoginSimError(400, 'INVALID_JSON', 'Malformed JSON body'));
      }
    });
    req.on('error', (err) => reject(err));
  });
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function parseHeaderSignature(rawHeader) {
  if (typeof rawHeader !== 'string' || rawHeader.length === 0) {
    return null;
  }
  try {
    return JSON.parse(rawHeader);
  } catch {
    try {
      return JSON.parse(Buffer.from(rawHeader, 'base64url').toString('utf8'));
    } catch {
      return null;
    }
  }
}

function sanitizeMandateForUser(mandate) {
  return {
    mandate_id: mandate.mandate_id,
    user_id: mandate.user_id,
    device_id: mandate.device_id,
    agent_id: mandate.agent_id,
    agent_key_fingerprint: mandate.agent_key_fingerprint,
    app_id: mandate.app_id,
    scopes: mandate.scopes,
    vertical_limits: mandate.vertical_limits,
    value_caps: mandate.value_caps,
    requested_dimensions: mandate.requested_dimensions,
    issued_at: mandate.issued_at,
    expires_at: mandate.expires_at,
    alg_id: mandate.alg_id,
    revoked: mandate.revoked,
    revoked_at: mandate.revoked_at,
    revoked_by: mandate.revoked_by,
  };
}

function sanitizeMandateForAgentSelf(mandate) {
  // Never exposes user SIM phone, user device keys, or other users/agents
  return {
    mandate_id: mandate.mandate_id,
    agent_id: mandate.agent_id,
    agent_key_fingerprint: mandate.agent_key_fingerprint,
    app_id: mandate.app_id,
    scopes: mandate.scopes,
    vertical_limits: mandate.vertical_limits,
    value_caps: mandate.value_caps,
    requested_dimensions: mandate.requested_dimensions,
    issued_at: mandate.issued_at,
    expires_at: mandate.expires_at,
    alg_id: mandate.alg_id,
    revoked: mandate.revoked,
    revoked_at: mandate.revoked_at,
  };
}

/**
 * Create a standalone simulated Login with FAIR HTTP router & server.
 */
function createLoginSimServer(options = {}) {
  const now = typeof options.now === 'function' ? options.now : () => Date.now();
  const identityRoot = options.identityRoot || new MockH02IdentityRoot({ now });
  const mandateStore = options.mandateStore || new MandateStore({
    identityRoot,
    kdfProvider: options.kdfProvider,
    now,
  });
  const tokenService = options.tokenService || new TokenService({
    mandateStore,
    issuerKeySeed: options.issuerKeySeed,
    issuerKemSeed: options.issuerKemSeed,
    now,
  });
  const auditAdapter = options.auditAdapter || new RecorderAuditAdapter({
    tokenSampleEvery: options.tokenSampleEvery ?? 1,
    now,
  });

  function getRegisteredRoutes() {
    return REGISTERED_ENDPOINTS.map((e) => ({ ...e }));
  }

  async function handleRequest(req, res) {
    try {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      const pathname = url.pathname;
      const method = (req.method || 'GET').toUpperCase();

      // 1. GET /.well-known/fair-login.json
      if (pathname === '/.well-known/fair-login.json') {
        if (method !== 'GET') {
          sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED', message: 'Expected GET' });
          return;
        }
        const challenge = tokenService.issueChallenge();
        sendJson(res, 200, {
          ...H02_SIMULATION_BANNER,
          schema_version: '1.0.0',
          issuer: tokenService.issuer,
          alg_id: 'hybrid:ed25519+ml-dsa-65',
          supported_algs: ['hybrid:ed25519+ml-dsa-65', 'ml-kem-768'],
          issuer_keys: tokenService.getIssuerDiscoveryKeys(),
          endpoints: {
            discovery: '/.well-known/fair-login.json',
            grant: '/api/v1/login/grant',
            token: '/api/v1/login/token',
            revoke: '/api/v1/login/revoke',
            grants: '/api/v1/login/grants',
          },
          supported_scopes: [...SUPPORTED_SCOPES],
          supported_verticals: [...SUPPORTED_VERTICALS],
          allowed_score_dimensions: [...ALLOWED_SCORE_DIMENSIONS],
          max_token_ttl_seconds: MAX_TOKEN_TTL_SECONDS,
          inline_challenge: challenge,
        });
        return;
      }

      // 2. POST /api/v1/login/grant
      if (pathname === '/api/v1/login/grant') {
        if (method !== 'POST') {
          sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED', message: 'Expected POST' });
          return;
        }
        const body = await readJsonBody(req);
        const result = mandateStore.createMandate(body);
        const auditEvent = auditAdapter.logGrant(result.mandate);
        sendJson(res, 201, {
          ...H02_SIMULATION_BANNER,
          steps_used: result.steps_used,
          mandate: sanitizeMandateForUser(result.mandate),
          granting_device_signature: result.mandate.granting_device_signature,
          audit_event_id: auditEvent.event_id,
        });
        return;
      }

      // 3. POST /api/v1/login/token
      if (pathname === '/api/v1/login/token') {
        if (method !== 'POST') {
          sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED', message: 'Expected POST' });
          return;
        }
        const body = await readJsonBody(req);
        const tokenResponse = tokenService.exchangeMandateForToken(body);
        const auditResult = auditAdapter.logTokenIssued(tokenResponse);
        sendJson(res, 200, {
          ...tokenResponse,
          audit_sampled: auditResult.sampled,
        });
        return;
      }

      // 4. POST /api/v1/login/revoke
      if (pathname === '/api/v1/login/revoke') {
        if (method !== 'POST') {
          sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED', message: 'Expected POST' });
          return;
        }
        const body = await readJsonBody(req);
        const revokeRes = mandateStore.revokeMandate(body);
        const auditEvent = auditAdapter.logRevocation(revokeRes);
        sendJson(res, 200, {
          ...H02_SIMULATION_BANNER,
          ...revokeRes,
          audit_event_id: auditEvent.event_id,
        });
        return;
      }

      // 5. GET /api/v1/login/grants
      if (pathname === '/api/v1/login/grants') {
        if (method !== 'GET') {
          sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED', message: 'Expected GET' });
          return;
        }
        const authHeader = req.headers.authorization;
        if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
          const rawToken = authHeader.slice(7).trim();
          const verified = tokenService.verifySessionToken(rawToken);
          if (!verified.valid) {
            sendJson(res, 403, { error: verified.code, message: verified.reason });
            return;
          }
          const mandates = mandateStore
            .listMandatesForAgent(verified.claims.sub)
            .map(sanitizeMandateForAgentSelf);
          sendJson(res, 200, {
            ...H02_SIMULATION_BANNER,
            view: 'agent_self',
            agent_id: verified.claims.sub,
            mandates,
          });
          return;
        }

        const view = url.searchParams.get('view') || 'user';
        const tsHeader = req.headers['x-fair-timestamp'];
        const nowMs = now();
        if (typeof tsHeader !== 'string' || Number.isNaN(Date.parse(tsHeader)) || Math.abs(nowMs - Date.parse(tsHeader)) > LIST_AUTH_SKEW_MS) {
          sendJson(res, 401, {
            error: 'AUTHENTICATION_REQUIRED',
            message: 'Requires Bearer session token or signed x-fair-* headers with valid x-fair-timestamp',
          });
          return;
        }

        if (view === 'agent') {
          const agentId = req.headers['x-fair-agent-id'] || url.searchParams.get('agent_id');
          const sig = parseHeaderSignature(req.headers['x-fair-agent-signature']);
          const agent = agentId ? identityRoot.getAgent(agentId) : null;
          if (!agent || !sig) {
            sendJson(res, 401, { error: 'AUTHENTICATION_REQUIRED', message: 'Valid agent_id and x-fair-agent-signature required' });
            return;
          }
          const check = verifyHybridPayload(
            identityRoot.wrapper,
            agent.agent_public_key,
            LIST_AGENT_DOMAIN_TAG,
            { agent_id: agentId, timestamp: tsHeader },
            sig
          );
          if (!check.valid) {
            sendJson(res, 403, { error: 'INVALID_AGENT_SIGNATURE', message: check.errors.join('; ') });
            return;
          }
          const mandates = mandateStore.listMandatesForAgent(agentId).map(sanitizeMandateForAgentSelf);
          sendJson(res, 200, {
            ...H02_SIMULATION_BANNER,
            view: 'agent_self',
            agent_id: agentId,
            mandates,
          });
          return;
        }

        const userId = req.headers['x-fair-user-id'] || url.searchParams.get('user_id');
        const deviceId = req.headers['x-fair-device-id'];
        const sig = parseHeaderSignature(req.headers['x-fair-device-signature']);
        if (!userId || !deviceId || !sig) {
          sendJson(res, 401, {
            error: 'AUTHENTICATION_REQUIRED',
            message: 'User grants view requires x-fair-user-id, x-fair-device-id, and x-fair-device-signature',
          });
          return;
        }
        const check = identityRoot.verifyDeviceSignature(
          userId,
          deviceId,
          LIST_USER_DOMAIN_TAG,
          { user_id: userId, device_id: deviceId, timestamp: tsHeader },
          sig
        );
        if (!check.valid) {
          sendJson(res, 403, { error: check.code || 'INVALID_DEVICE_SIGNATURE', message: check.errors.join('; ') });
          return;
        }
        const mandates = mandateStore.listMandatesForUser(userId).map(sanitizeMandateForUser);
        sendJson(res, 200, {
          ...H02_SIMULATION_BANNER,
          view: 'user',
          user_id: userId,
          mandates,
        });
        return;
      }

      // Strictly 5 endpoints — reject any 6th endpoint
      sendJson(res, 404, {
        error: 'ENDPOINT_NOT_FOUND',
        message: 'Only the 5 endpoints specified in docs/login-with-fair-design.md §4 are exposed',
      });
    } catch (err) {
      if (err instanceof LoginSimError) {
        sendJson(res, err.statusCode, {
          error: err.code,
          message: err.message,
          ...(err.details ? { details: err.details } : {}),
        });
        return;
      }
      sendJson(res, 500, {
        error: 'INTERNAL_ERROR',
        message: 'Unexpected simulated server error',
      });
    }
  }

  const server = http.createServer(handleRequest);

  async function start(port = 0) {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, '127.0.0.1', () => {
        server.removeListener('error', reject);
        resolve();
      });
    });
    const addr = server.address();
    return {
      host: '127.0.0.1',
      port: addr.port,
      baseUrl: `http://127.0.0.1:${addr.port}`,
    };
  }

  async function close() {
    await new Promise((resolve) => server.close(resolve));
    mandateStore.close();
    auditAdapter.close();
  }

  return {
    server,
    identityRoot,
    mandateStore,
    tokenService,
    auditAdapter,
    LIST_USER_DOMAIN_TAG,
    LIST_AGENT_DOMAIN_TAG,
    getRegisteredRoutes,
    start,
    close,
  };
}

module.exports = {
  REGISTERED_ENDPOINTS,
  LIST_USER_DOMAIN_TAG,
  LIST_AGENT_DOMAIN_TAG,
  createLoginSimServer,
};
