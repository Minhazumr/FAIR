'use strict';

/**
 * ============================================================================
 * SIMULATED LOGIN WITH FAIR TOKEN SERVICE — NON-PRODUCTION
 * ============================================================================
 * Issues and verifies short-lived (<= 15 min) mandate-scoped session tokens
 * signed with hybrid Ed25519 + ML-DSA-65 via recorder/src/crypto-wrapper.js,
 * plus optional ML-KEM-768 channel/session key establishment.
 *
 * Enforces server-side scope ceilings, vertical limits, value caps (rejects
 * over-scoped requests; never silently trims), and instant revocation (zero
 * grace window).
 *
 * H-02 Status: UNRESOLVED — simulation-only pending owner sign-off.
 * ============================================================================
 */

const cryptoWrapper = require('../../../recorder/src/crypto-wrapper');
const { canonicalizeJson, sha256Prefixed } = require('../../../recorder/src/canonical');
const { evaluateScoringStub } = require('../../../backend/scoring');
const {
  HYBRID_ALG_ID,
  KEM_ALG_ID,
  H02_SIMULATION_BANNER,
  signHybridPayload,
  verifyHybridPayload,
} = require('./h02-mock-identity-root');
const { LoginSimError, randomId } = require('./mandate-store');

const MAX_TOKEN_TTL_SECONDS = 15 * 60; // 15 minutes hard ceiling
const CHALLENGE_TTL_MS = 120 * 1000; // 2 minutes for issued server challenge
const INLINE_CHALLENGE_SKEW_MS = 60 * 1000; // +-60s for single-call cached-discovery inline challenge

const AGENT_TOKEN_REQ_DOMAIN_TAG = 'FAIR-LOGIN-TOKEN-REQ-V1:';
const SESSION_TOKEN_DOMAIN_TAG = 'FAIR-LOGIN-SESSION-TOKEN-V1:';

const FORBIDDEN_RAW_HISTORY_FIELDS = new Set([
  'raw_events',
  'event_history',
  'events',
  'full_history',
  'recorder_events',
]);

function base64UrlEncodeJson(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

function base64UrlDecodeJson(tokenStr) {
  if (typeof tokenStr !== 'string' || tokenStr.length === 0) {
    throw new Error('Token must be a non-empty string');
  }
  const json = Buffer.from(tokenStr, 'base64url').toString('utf8');
  return JSON.parse(json);
}

/**
 * Build the canonical object an agent signs for POST /api/v1/login/token.
 */
function buildAgentTokenChallengePayload({
  mandate_id,
  nonce,
  signed_at,
  requested_scopes = null,
  requested_vertical = null,
  requested_value = null,
  requested_dimensions = null,
}) {
  return {
    mandate_id,
    nonce,
    signed_at,
    requested_scopes: requested_scopes ? [...requested_scopes].sort() : null,
    requested_vertical: requested_vertical ?? null,
    requested_value: requested_value ?? null,
    requested_dimensions: requested_dimensions ? [...requested_dimensions].sort() : null,
  };
}

class TokenService {
  /**
   * @param {{
   *   mandateStore: import('./mandate-store').MandateStore,
   *   cryptoWrapper?: object,
   *   issuer?: string,
   *   issuerKeySeed?: string|Buffer,
   *   issuerKemSeed?: string|Buffer,
   *   now?: () => number,
   * }} options
   */
  constructor(options = {}) {
    if (!options.mandateStore) {
      throw new TypeError('TokenService requires a mandateStore instance');
    }
    this.mandateStore = options.mandateStore;
    this.wrapper = options.cryptoWrapper || cryptoWrapper;
    this.issuer = options.issuer || 'sim://fair-login-sim';
    this.now = typeof options.now === 'function' ? options.now : () => Date.now();

    this.issuerKeyPair = options.issuerKeySeed
      ? this.wrapper.keyPairFromSeed(HYBRID_ALG_ID, options.issuerKeySeed)
      : this.wrapper.generateKeyPair(HYBRID_ALG_ID);
    this.issuerPublicKey = this.wrapper.exportPublicKey(HYBRID_ALG_ID, this.issuerKeyPair);

    this.issuerKemKeyPair = options.issuerKemSeed
      ? this.wrapper.keyPairFromSeed(KEM_ALG_ID, options.issuerKemSeed)
      : this.wrapper.generateKeyPair(KEM_ALG_ID);
    this.issuerKemPublicKeyB64 = this.wrapper.exportPublicKey(KEM_ALG_ID, this.issuerKemKeyPair);

    this.issuedChallenges = new Map(); // nonce -> { issued_at_ms, expires_at_ms, consumed }
    this.usedInlineNonces = new Map(); // `${mandateId}:${nonce}` -> expires_at_ms
  }

  getIssuerDiscoveryKeys() {
    return {
      alg_id: HYBRID_ALG_ID,
      crypto_version: this.issuerKeyPair.crypto_version,
      ed25519_pub_key: this.issuerPublicKey.ed25519_pub_key,
      mldsa_pub_key_b64: this.issuerPublicKey.mldsa_pub_key_b64,
      kem_alg_id: KEM_ALG_ID,
      mlkem_pub_key_b64: this.issuerKemPublicKeyB64,
    };
  }

  /**
   * Issue a short-lived server challenge nonce (returned inline on discovery).
   */
  issueChallenge() {
    const nowMs = this.now();
    const nonce = randomId('chl');
    const expiresAtMs = nowMs + CHALLENGE_TTL_MS;
    this.issuedChallenges.set(nonce, {
      issued_at_ms: nowMs,
      expires_at_ms: expiresAtMs,
      consumed: false,
    });
    return {
      nonce,
      issued_at: new Date(nowMs).toISOString(),
      expires_at: new Date(expiresAtMs).toISOString(),
    };
  }

  _consumeOrValidateNonce(mandateId, nonce, signedAt) {
    if (typeof nonce !== 'string' || nonce.length < 8) {
      throw new LoginSimError(422, 'INVALID_NONCE', 'nonce must be a string of at least 8 characters');
    }
    const nowMs = this.now();

    // Case A: Server-issued challenge from GET /.well-known/fair-login.json
    const serverChallenge = this.issuedChallenges.get(nonce);
    if (serverChallenge) {
      if (serverChallenge.consumed) {
        throw new LoginSimError(409, 'NONCE_REPLAYED', 'Challenge nonce has already been used');
      }
      if (nowMs > serverChallenge.expires_at_ms) {
        throw new LoginSimError(403, 'CHALLENGE_EXPIRED', 'Challenge nonce has expired');
      }
      serverChallenge.consumed = true;
      return;
    }

    // Case B: Cached-discovery 1-call inline challenge (requires recent signed_at + anti-replay)
    if (typeof signedAt !== 'string' || Number.isNaN(Date.parse(signedAt))) {
      throw new LoginSimError(403, 'INVALID_CHALLENGE', 'Unknown nonce requires valid ISO signed_at timestamp');
    }
    const signedAtMs = Date.parse(signedAt);
    if (Math.abs(nowMs - signedAtMs) > INLINE_CHALLENGE_SKEW_MS) {
      throw new LoginSimError(403, 'CHALLENGE_TIMESTAMP_SKEW', 'Inline challenge signed_at is outside skew window');
    }

    const replayKey = `${mandateId}:${nonce}`;
    if (this.usedInlineNonces.has(replayKey)) {
      throw new LoginSimError(409, 'NONCE_REPLAYED', 'Inline challenge nonce has already been used');
    }
    this.usedInlineNonces.set(replayKey, nowMs + INLINE_CHALLENGE_SKEW_MS * 2);
  }

  /**
   * Exchange a standing mandate + agent hybrid signature over a challenge nonce
   * for a short-lived (<= 15 min) session token.
   */
  exchangeMandateForToken(request = {}) {
    const {
      mandate_id,
      nonce,
      signed_at,
      agent_signature,
      requested_scopes = null,
      requested_vertical = null,
      requested_value = null,
      requested_dimensions = null,
      requested_ttl_seconds = null,
      client_kem_pub_key = null,
    } = request;

    if (!mandate_id || !nonce || !signed_at || !agent_signature) {
      throw new LoginSimError(
        422,
        'MISSING_FIELDS',
        'mandate_id, nonce, signed_at, and agent_signature are required'
      );
    }

    const mandate = this.mandateStore.getMandate(mandate_id);
    if (!mandate) {
      throw new LoginSimError(404, 'MANDATE_NOT_FOUND', `Unknown mandate '${mandate_id}'`);
    }

    // Instant revocation: zero grace window
    if (mandate.revoked) {
      throw new LoginSimError(403, 'MANDATE_REVOKED', `Mandate '${mandate_id}' has been revoked`);
    }

    const nowMs = this.now();
    if (nowMs >= mandate.expires_at_ms) {
      throw new LoginSimError(403, 'MANDATE_EXPIRED', `Mandate '${mandate_id}' has expired`);
    }

    // Verify stored granting device hybrid signature on mandate
    const mandateSigCheck = this.mandateStore.verifyMandateSignature(mandate);
    if (!mandateSigCheck.valid) {
      throw new LoginSimError(403, 'INVALID_MANDATE_SIGNATURE', 'Stored mandate signature failed verification');
    }

    // Check nonce & replay protection
    this._consumeOrValidateNonce(mandate_id, nonce, signed_at);

    // Verify agent hybrid signature over canonical challenge payload
    const challengePayload = buildAgentTokenChallengePayload({
      mandate_id,
      nonce,
      signed_at,
      requested_scopes,
      requested_vertical,
      requested_value,
      requested_dimensions,
    });

    const agentSigCheck = verifyHybridPayload(
      this.wrapper,
      mandate.agent_pub_key,
      AGENT_TOKEN_REQ_DOMAIN_TAG,
      challengePayload,
      agent_signature
    );
    if (!agentSigCheck.valid) {
      throw new LoginSimError(
        401,
        'INVALID_AGENT_SIGNATURE',
        `Agent hybrid signature verification failed: ${agentSigCheck.errors.join('; ')}`
      );
    }

    // Server-side scope ceilings & value caps (REJECT over-scoped requests; NEVER silently trim)
    let grantedScopes = mandate.scopes;
    if (requested_scopes !== null && requested_scopes !== undefined) {
      if (!Array.isArray(requested_scopes) || requested_scopes.length === 0) {
        throw new LoginSimError(422, 'INVALID_SCOPES', 'requested_scopes must be a non-empty array');
      }
      for (const s of requested_scopes) {
        if (!mandate.scopes.includes(s)) {
          throw new LoginSimError(
            403,
            'SCOPE_EXCEEDED',
            `Requested scope '${s}' exceeds mandate ceiling; over-scoped requests are rejected, never trimmed`
          );
        }
      }
      grantedScopes = [...new Set(requested_scopes)];
    }

    let grantedVerticals = mandate.vertical_limits;
    if (requested_vertical !== null && requested_vertical !== undefined) {
      if (!mandate.vertical_limits.includes(requested_vertical)) {
        throw new LoginSimError(
          403,
          'VERTICAL_LIMIT_EXCEEDED',
          `Requested vertical '${requested_vertical}' exceeds mandate vertical_limits`
        );
      }
      grantedVerticals = [requested_vertical];
    }

    if (requested_value !== null && requested_value !== undefined) {
      if (typeof requested_value !== 'number' || !Number.isFinite(requested_value) || requested_value < 0) {
        throw new LoginSimError(422, 'INVALID_VALUE', 'requested_value must be a non-negative finite number');
      }
      if (requested_value > mandate.value_caps.max_amount_bdt) {
        throw new LoginSimError(
          403,
          'VALUE_CAP_EXCEEDED',
          `Requested value ${requested_value} exceeds mandate cap ${mandate.value_caps.max_amount_bdt}`
        );
      }
    }

    let grantedDimensions = mandate.requested_dimensions;
    if (requested_dimensions !== null && requested_dimensions !== undefined) {
      if (!Array.isArray(requested_dimensions)) {
        throw new LoginSimError(422, 'INVALID_DIMENSIONS', 'requested_dimensions must be an array');
      }
      for (const d of requested_dimensions) {
        if (FORBIDDEN_RAW_HISTORY_FIELDS.has(d)) {
          throw new LoginSimError(
            403,
            'RAW_HISTORY_FORBIDDEN',
            `Raw event history field '${d}' is never shared (design note §1.5)`
          );
        }
        if (!mandate.requested_dimensions.includes(d)) {
          throw new LoginSimError(
            403,
            'DIMENSION_CEILING_EXCEEDED',
            `Requested dimension '${d}' exceeds mandate requested_dimensions`
          );
        }
      }
      grantedDimensions = [...new Set(requested_dimensions)];
    }

    const remainingMandateSec = Math.max(1, Math.floor((mandate.expires_at_ms - nowMs) / 1000));
    let ttlSeconds;
    if (requested_ttl_seconds !== null && requested_ttl_seconds !== undefined) {
      if (typeof requested_ttl_seconds !== 'number' || !Number.isFinite(requested_ttl_seconds) || requested_ttl_seconds <= 0) {
        throw new LoginSimError(422, 'INVALID_TTL', 'requested_ttl_seconds must be a positive number');
      }
      if (requested_ttl_seconds > MAX_TOKEN_TTL_SECONDS) {
        throw new LoginSimError(
          422,
          'TTL_EXCEEDS_MAX',
          `Session token TTL cannot exceed ${MAX_TOKEN_TTL_SECONDS}s (15 min)`
        );
      }
      if (requested_ttl_seconds > remainingMandateSec) {
        throw new LoginSimError(
          422,
          'TTL_EXCEEDS_MANDATE_EXPIRY',
          'Requested token TTL exceeds remaining mandate lifetime'
        );
      }
      ttlSeconds = Math.floor(requested_ttl_seconds);
    } else {
      ttlSeconds = Math.min(MAX_TOKEN_TTL_SECONDS, remainingMandateSec);
    }

    const tokenId = randomId('tok');
    const expMs = nowMs + ttlSeconds * 1000;
    const claims = {
      iss: this.issuer,
      jti: tokenId,
      sub: mandate.agent_id,
      subject_type: 'agent',
      mandate_id: mandate.mandate_id,
      user_id: mandate.user_id,
      app_id: mandate.app_id,
      agent_key_fingerprint: mandate.agent_key_fingerprint,
      scopes: grantedScopes,
      vertical_limits: grantedVerticals,
      value_caps: mandate.value_caps,
      requested_dimensions: grantedDimensions,
      iat: Math.floor(nowMs / 1000),
      exp: Math.floor(expMs / 1000),
      issued_at: new Date(nowMs).toISOString(),
      expires_at: new Date(expMs).toISOString(),
      nonce,
    };

    const signature = signHybridPayload(
      this.wrapper,
      this.issuerKeyPair,
      SESSION_TOKEN_DOMAIN_TAG,
      claims
    );

    const envelope = {
      alg_id: HYBRID_ALG_ID,
      crypto_version: signature.crypto_version,
      claims,
      signature,
    };
    const accessToken = base64UrlEncodeJson(envelope);

    // Optional ML-KEM-768 encrypted session channel key establishment demo
    let sessionChannel = null;
    if (client_kem_pub_key) {
      const kemRes = this.wrapper.encapsulate(KEM_ALG_ID, client_kem_pub_key);
      const confirmationHash = sha256Prefixed(
        Buffer.from(`${tokenId}:${kemRes.sharedSecret.toString('hex')}`, 'utf8')
      );
      sessionChannel = {
        alg_id: kemRes.alg_id,
        crypto_version: kemRes.crypto_version,
        ciphertext_b64: kemRes.ciphertext.toString('base64'),
        key_confirmation_hash: confirmationHash,
      };
    }

    const response = {
      ...H02_SIMULATION_BANNER,
      token_id: tokenId,
      token_type: 'Bearer',
      access_token: accessToken,
      alg_id: HYBRID_ALG_ID,
      crypto_version: signature.crypto_version,
      expires_in: ttlSeconds,
      expires_at: claims.expires_at,
      mandate_id: mandate.mandate_id,
      scopes: claims.scopes,
      vertical_limits: claims.vertical_limits,
      value_caps: claims.value_caps,
      requested_dimensions: claims.requested_dimensions,
      signature,
      claims,
    };
    if (sessionChannel) {
      response.session_channel = sessionChannel;
    }
    return response;
  }

  /**
   * Verify a session token:
   *  - Hybrid Ed25519 + ML-DSA-65 signature check via crypto-wrapper.js
   *  - Short-lived expiry check (<= 15 min)
   *  - Live mandate revocation & expiry check (ZERO grace window)
   *  - Optional scope/vertical/amount/dimension enforcement
   */
  verifySessionToken(accessToken, options = {}) {
    let envelope;
    try {
      envelope = base64UrlDecodeJson(accessToken);
    } catch {
      return { valid: false, code: 'MALFORMED_TOKEN', reason: 'Unable to decode token envelope' };
    }

    if (!envelope || typeof envelope !== 'object' || !envelope.claims || !envelope.signature) {
      return { valid: false, code: 'MALFORMED_TOKEN', reason: 'Token missing claims or signature' };
    }
    if (envelope.alg_id !== HYBRID_ALG_ID || envelope.signature.alg_id !== HYBRID_ALG_ID) {
      return { valid: false, code: 'UNSUPPORTED_ALG_ID', reason: `Unsupported token alg_id: ${String(envelope.alg_id)}` };
    }

    const sigCheck = verifyHybridPayload(
      this.wrapper,
      this.issuerPublicKey,
      SESSION_TOKEN_DOMAIN_TAG,
      envelope.claims,
      envelope.signature
    );
    if (!sigCheck.valid) {
      return {
        valid: false,
        code: 'INVALID_TOKEN_SIGNATURE',
        reason: sigCheck.errors.join('; '),
        ed25519_valid: sigCheck.ed25519_valid,
        mldsa_valid: sigCheck.mldsa_valid,
      };
    }

    const claims = envelope.claims;
    const nowMs = this.now();
    const expMs = Date.parse(claims.expires_at);
    const iatMs = Date.parse(claims.issued_at);
    if (!Number.isFinite(expMs) || !Number.isFinite(iatMs) || expMs - iatMs > MAX_TOKEN_TTL_SECONDS * 1000) {
      return { valid: false, code: 'INVALID_TOKEN_LIFETIME', reason: 'Token lifetime exceeds 15 min ceiling' };
    }
    if (nowMs >= expMs) {
      return { valid: false, code: 'TOKEN_EXPIRED', reason: 'Session token has expired' };
    }

    // Live server-side mandate revocation & cap check (ZERO grace window)
    const mandate = this.mandateStore.getMandate(claims.mandate_id);
    if (!mandate) {
      return { valid: false, code: 'MANDATE_NOT_FOUND', reason: 'Backing mandate does not exist' };
    }
    if (mandate.revoked) {
      return { valid: false, code: 'MANDATE_REVOKED', reason: 'Mandate has been revoked (zero grace window)' };
    }
    if (nowMs >= mandate.expires_at_ms) {
      return { valid: false, code: 'MANDATE_EXPIRED', reason: 'Backing mandate has expired' };
    }

    if (options.requiredScope) {
      if (!claims.scopes.includes(options.requiredScope) || !mandate.scopes.includes(options.requiredScope)) {
        return {
          valid: false,
          code: 'SCOPE_EXCEEDED',
          reason: `Token lacks required scope '${options.requiredScope}'`,
        };
      }
    }
    if (options.vertical) {
      if (!claims.vertical_limits.includes(options.vertical) || !mandate.vertical_limits.includes(options.vertical)) {
        return {
          valid: false,
          code: 'VERTICAL_LIMIT_EXCEEDED',
          reason: `Vertical '${options.vertical}' is outside mandate limits`,
        };
      }
    }
    if (typeof options.amount === 'number') {
      const cap = Math.min(claims.value_caps.max_amount_bdt, mandate.value_caps.max_amount_bdt);
      if (options.amount > cap) {
        return {
          valid: false,
          code: 'VALUE_CAP_EXCEEDED',
          reason: `Amount ${options.amount} exceeds cap ${cap}`,
        };
      }
    }
    if (Array.isArray(options.requestedDimensions)) {
      for (const dim of options.requestedDimensions) {
        if (FORBIDDEN_RAW_HISTORY_FIELDS.has(dim)) {
          return {
            valid: false,
            code: 'RAW_HISTORY_FORBIDDEN',
            reason: 'Raw event history cannot be shared with relying apps',
          };
        }
        if (!claims.requested_dimensions.includes(dim) || !mandate.requested_dimensions.includes(dim)) {
          return {
            valid: false,
            code: 'DIMENSION_CEILING_EXCEEDED',
            reason: `Dimension '${dim}' is outside token/mandate dimensions`,
          };
        }
      }
    }

    return {
      valid: true,
      alg_id: envelope.alg_id,
      claims,
      mandate,
    };
  }

  /**
   * Design note §1.5 guard: Share requested score dimensions + empty scoring stub only,
   * NEVER raw event history.
   */
  projectScoreDimensionsForApp({ accessToken, commitmentId, partyId, requestedDimensions = null } = {}) {
    const dimsToRead = requestedDimensions || null;
    const verification = this.verifySessionToken(accessToken, {
      requiredScope: 'score:read',
      requestedDimensions: dimsToRead || undefined,
    });
    if (!verification.valid) {
      throw new LoginSimError(403, verification.code, verification.reason);
    }

    const dims = dimsToRead || verification.claims.requested_dimensions;
    const stub = evaluateScoringStub({
      schema_version: '1.0.0',
      commitment_id: commitmentId || 'cmt_sim_login_preview',
      party_id: partyId || verification.claims.user_id,
      evaluated_at: new Date(this.now()).toISOString(),
    });

    const dimensionProjection = {};
    for (const d of dims) {
      dimensionProjection[d] = {
        status: stub.status,
        value: null,
      };
    }

    return {
      ...H02_SIMULATION_BANNER,
      user_id: verification.claims.user_id,
      mandate_id: verification.claims.mandate_id,
      shared_dimensions: dimensionProjection,
      scoring_stub: stub,
      raw_event_history_shared: false,
    };
  }
}

module.exports = {
  MAX_TOKEN_TTL_SECONDS,
  CHALLENGE_TTL_MS,
  INLINE_CHALLENGE_SKEW_MS,
  AGENT_TOKEN_REQ_DOMAIN_TAG,
  SESSION_TOKEN_DOMAIN_TAG,
  TokenService,
  buildAgentTokenChallengePayload,
  canonicalizeJson,
};
