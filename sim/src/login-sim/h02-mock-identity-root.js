'use strict';

/**
 * ============================================================================
 * SIMULATED H-02 IDENTITY ROOT STUB — SIMULATION-ONLY (NON-PRODUCTION)
 * ============================================================================
 * H-02 Status: UNRESOLVED — pending owner sign-off on party key provisioning
 *              and custody (see docs/login-with-fair-design.md §6
 *              §0.4). Do NOT deploy to production or treat as finalized H-02.
 *
 * Models:
 *   - SIM-verified phone number + device-held hybrid keypair
 *     (Ed25519 + ML-DSA-65 via recorder/src/crypto-wrapper.js)
 *   - Optional ML-KEM-768 encryption keypair via crypto-wrapper.js
 *   - Separate agent hybrid keypairs (no password, no SIM credential)
 *   - §3A simulated device-key recovery enrollment with 24h cooling-off
 * ============================================================================
 */

const cryptoWrapper = require('../../../recorder/src/crypto-wrapper');
const { canonicalizeJson, sha256Prefixed } = require('../../../recorder/src/canonical');

const HYBRID_ALG_ID = 'hybrid:ed25519+ml-dsa-65';
const KEM_ALG_ID = 'ml-kem-768';
const COOLING_OFF_MS = 24 * 60 * 60 * 1000; // 24 hours (§3A)

const H02_SIMULATION_BANNER = Object.freeze({
  h02_status: 'UNRESOLVED_SIMULATED_STUB',
  simulation_only: true,
  pending_owner_sign_off: true,
  notice:
    'SIMULATED H-02 STUB: SIM + device key custody is mocked for simulation only pending owner sign-off on H-02.',
});

/**
 * Attach explicit H-02 unresolved simulation metadata to an object copy.
 */
function tagH02Stub(payload) {
  return {
    ...payload,
    h02_status: H02_SIMULATION_BANNER.h02_status,
    simulation_only: true,
  };
}

/**
 * Compute deterministic SHA-256 fingerprint over canonicalized public key descriptor.
 */
function computeKeyFingerprint(exportedHybridPubKey) {
  if (!exportedHybridPubKey || exportedHybridPubKey.alg_id !== HYBRID_ALG_ID) {
    throw new TypeError(`Expected ${HYBRID_ALG_ID} exported public key`);
  }
  return sha256Prefixed(canonicalizeJson({
    alg_id: exportedHybridPubKey.alg_id,
    ed25519_pub_key: exportedHybridPubKey.ed25519_pub_key,
    mldsa_pub_key_b64: exportedHybridPubKey.mldsa_pub_key_b64,
  }));
}

/**
 * Sign an object payload with a hybrid Ed25519 + ML-DSA-65 keypair via crypto-wrapper.js.
 */
function signHybridPayload(wrapper, hybridKeyPair, domainTag, payloadObj) {
  if (!hybridKeyPair || hybridKeyPair.alg_id !== HYBRID_ALG_ID) {
    throw new TypeError(`Expected ${HYBRID_ALG_ID} keypair`);
  }
  const spec = wrapper.getAlgorithmSpec(HYBRID_ALG_ID);
  const messageBytes = Buffer.from(`${domainTag}${canonicalizeJson(payloadObj)}`, 'utf8');
  const edSig = wrapper.sign('ed25519', messageBytes, hybridKeyPair.ed25519.privateKey);
  const mldsaSig = wrapper.sign('ml-dsa-65', messageBytes, hybridKeyPair.mldsa.privateKey);

  return {
    alg_id: spec.alg_id,
    crypto_version: spec.crypto_version,
    ed25519_sig: Buffer.isBuffer(edSig) ? edSig.toString('hex') : Buffer.from(edSig).toString('hex'),
    mldsa_sig: Buffer.isBuffer(mldsaSig)
      ? mldsaSig.toString('base64')
      : Buffer.from(mldsaSig).toString('base64'),
  };
}

/**
 * Verify a hybrid Ed25519 + ML-DSA-65 signature over a canonicalized domain-tagged payload.
 * Security rule: BOTH Ed25519 and ML-DSA-65 halves must verify.
 */
function verifyHybridPayload(wrapper, publicKeyEncodedOrObj, domainTag, payloadObj, signature) {
  const errors = [];
  if (!signature || typeof signature !== 'object') {
    return {
      valid: false,
      alg_id: null,
      ed25519_valid: false,
      mldsa_valid: false,
      errors: ['signature object is required'],
    };
  }
  if (signature.alg_id !== HYBRID_ALG_ID) {
    return {
      valid: false,
      alg_id: signature.alg_id ?? null,
      ed25519_valid: false,
      mldsa_valid: false,
      errors: [`unsupported alg_id: ${String(signature.alg_id)}`],
    };
  }

  let resolvedPub = publicKeyEncodedOrObj;
  if (
    resolvedPub &&
    typeof resolvedPub === 'object' &&
    typeof resolvedPub.ed25519_pub_key === 'string' &&
    typeof resolvedPub.mldsa_pub_key_b64 === 'string'
  ) {
    try {
      resolvedPub = wrapper.importPublicKey(HYBRID_ALG_ID, resolvedPub);
    } catch (err) {
      return {
        valid: false,
        alg_id: HYBRID_ALG_ID,
        ed25519_valid: false,
        mldsa_valid: false,
        errors: [`invalid hybrid public key: ${err.message}`],
      };
    }
  }

  const edPub = resolvedPub?.ed25519?.publicKey ?? resolvedPub?.ed25519;
  const mldsaPub = resolvedPub?.mldsa?.publicKey ?? resolvedPub?.mldsa;
  const messageBytes = Buffer.from(`${domainTag}${canonicalizeJson(payloadObj)}`, 'utf8');

  const edValid = Boolean(edPub && signature.ed25519_sig && wrapper.verify('ed25519', messageBytes, edPub, signature.ed25519_sig));
  if (!edValid) {
    errors.push('Ed25519 signature verification failed');
  }

  const mldsaValid = Boolean(
    mldsaPub && signature.mldsa_sig && wrapper.verify('ml-dsa-65', messageBytes, mldsaPub, signature.mldsa_sig)
  );
  if (!mldsaValid) {
    errors.push('ML-DSA-65 signature verification failed');
  }

  return {
    valid: errors.length === 0 && edValid && mldsaValid,
    alg_id: HYBRID_ALG_ID,
    ed25519_valid: edValid,
    mldsa_valid: mldsaValid,
    errors,
  };
}

function generateHybridIdentityKeys(wrapper, seed) {
  const keyPair = seed
    ? wrapper.keyPairFromSeed(HYBRID_ALG_ID, seed)
    : wrapper.generateKeyPair(HYBRID_ALG_ID);
  const publicKeyExported = wrapper.exportPublicKey(HYBRID_ALG_ID, keyPair);
  const fingerprint = computeKeyFingerprint(publicKeyExported);
  return {
    keyPair,
    publicKeyExported,
    fingerprint,
  };
}

/**
 * Simulated H-02 identity root registry (non-production).
 */
class MockH02IdentityRoot {
  /**
   * @param {{ cryptoWrapper?: object, now?: () => number, coolingOffMs?: number }} [options]
   */
  constructor(options = {}) {
    this.wrapper = options.cryptoWrapper || cryptoWrapper;
    this.now = typeof options.now === 'function' ? options.now : () => Date.now();
    this.coolingOffMs = typeof options.coolingOffMs === 'number' ? options.coolingOffMs : COOLING_OFF_MS;
    this.banner = H02_SIMULATION_BANNER;
    this.users = new Map(); // userId -> user root record
    this.agents = new Map(); // agentId -> agent descriptor (public + private handle for sim clients)
    this.deviceToSubject = new Map(); // fingerprint -> { subjectType, userId, agentId, deviceId }
  }

  /**
   * Register a simulated human identity root: SIM-verified phone + primary hybrid device key.
   */
  registerHumanRoot({ userId, phone, simVerified = true, deviceId = null, seed = null } = {}) {
    if (typeof userId !== 'string' || userId.length < 3) {
      throw new TypeError('userId must be a string of at least 3 characters');
    }
    if (typeof phone !== 'string' || !/^\+?[0-9]{8,15}$/.test(phone)) {
      throw new TypeError('phone must be a valid E.164-like simulated phone number');
    }
    if (this.users.has(userId)) {
      throw new Error(`Human root '${userId}' already exists`);
    }

    const keys = generateHybridIdentityKeys(this.wrapper, seed);
    const resolvedDeviceId = deviceId || `dev_${userId}_primary`;
    const nowMs = this.now();
    const deviceRecord = {
      device_id: resolvedDeviceId,
      user_id: userId,
      subject_type: 'human_device',
      alg_id: HYBRID_ALG_ID,
      key_fingerprint: keys.fingerprint,
      public_key: keys.publicKeyExported,
      status: 'ACTIVE',
      enrolled_via: 'PRIMARY_DEVICE_ROOT',
      enrolled_at_ms: nowMs,
      cooling_off_until_ms: null,
      recovery_id: null,
      fallback_started_at_ms: null,
      cancelled_at_ms: null,
      keyPair: keys.keyPair,
    };

    const userRecord = {
      ...H02_SIMULATION_BANNER,
      user_id: userId,
      subject_type: 'human',
      sim_phone: phone,
      sim_verified: Boolean(simVerified),
      sim_verified_at: simVerified ? new Date(nowMs).toISOString() : null,
      created_at_ms: nowMs,
      devices: new Map([[resolvedDeviceId, deviceRecord]]),
      pending_recoveries: new Map(),
      notifications: [],
    };

    this.users.set(userId, userRecord);
    this.deviceToSubject.set(keys.fingerprint, {
      subjectType: 'human_device',
      userId,
      deviceId: resolvedDeviceId,
    });

    return {
      ...H02_SIMULATION_BANNER,
      user_id: userId,
      sim_phone: phone,
      sim_verified: userRecord.sim_verified,
      device_id: resolvedDeviceId,
      device_key_fingerprint: keys.fingerprint,
      device_public_key: keys.publicKeyExported,
      sign: (domainTag, payloadObj) => signHybridPayload(this.wrapper, keys.keyPair, domainTag, payloadObj),
    };
  }

  /**
   * Step-0 inline SIM verification for first-time device approval.
   */
  markSimVerified(userId) {
    const user = this.users.get(userId);
    if (!user) {
      throw new Error(`Unknown user root: ${userId}`);
    }
    user.sim_verified = true;
    user.sim_verified_at = new Date(this.now()).toISOString();
    return tagH02Stub({ user_id: userId, sim_verified: true, sim_verified_at: user.sim_verified_at });
  }

  /**
   * Create a simulated agent identity with its own hybrid keypair (and optional ML-KEM-768 keypair).
   * Agents NEVER hold the user's device key, SIM credential, or password.
   */
  createAgentIdentity({ agentId, ownerUserId = null, seed = null, withKem = true } = {}) {
    if (typeof agentId !== 'string' || agentId.length < 3) {
      throw new TypeError('agentId must be a string of at least 3 characters');
    }
    if (this.agents.has(agentId)) {
      throw new Error(`Agent '${agentId}' already exists`);
    }

    const keys = generateHybridIdentityKeys(this.wrapper, seed);
    const kemKeyPair = withKem ? this.wrapper.generateKeyPair(KEM_ALG_ID) : null;
    const kemPublicKeyB64 = kemKeyPair ? this.wrapper.exportPublicKey(KEM_ALG_ID, kemKeyPair) : null;

    const agentRecord = {
      ...H02_SIMULATION_BANNER,
      agent_id: agentId,
      subject_type: 'agent',
      owner_user_id: ownerUserId,
      alg_id: HYBRID_ALG_ID,
      agent_key_fingerprint: keys.fingerprint,
      agent_public_key: keys.publicKeyExported,
      kem_alg_id: kemKeyPair ? KEM_ALG_ID : null,
      kem_public_key_b64: kemPublicKeyB64,
      has_password: false,
      has_sim_credential: false,
      keyPair: keys.keyPair,
      kemKeyPair,
    };

    this.agents.set(agentId, agentRecord);
    this.deviceToSubject.set(keys.fingerprint, {
      subjectType: 'agent',
      agentId,
      userId: ownerUserId,
    });

    return {
      ...H02_SIMULATION_BANNER,
      agent_id: agentId,
      subject_type: 'agent',
      agent_key_fingerprint: keys.fingerprint,
      agent_public_key: keys.publicKeyExported,
      kem_alg_id: agentRecord.kem_alg_id,
      kem_public_key_b64: kemPublicKeyB64,
      sign: (domainTag, payloadObj) => signHybridPayload(this.wrapper, keys.keyPair, domainTag, payloadObj),
      decapsulateSessionKey: (ciphertextB64) => {
        if (!kemKeyPair) {
          throw new Error(`Agent '${agentId}' has no ML-KEM-768 keypair`);
        }
        return this.wrapper.decapsulate(KEM_ALG_ID, ciphertextB64, kemKeyPair.privateKey);
      },
    };
  }

  /**
   * Enroll a replacement device key via §3A password + SIM OTP recovery.
   * Starts in COOLING_OFF state for coolingOffMs (default 24h).
   */
  enrollRecoveredDeviceKey({ userId, newDeviceId = null, recoveryId, fallbackStartedAtMs, seed = null }) {
    const user = this.users.get(userId);
    if (!user) {
      throw new Error(`Unknown user root: ${userId}`);
    }
    const nowMs = this.now();
    const resolvedDeviceId = newDeviceId || `dev_${userId}_rec_${user.devices.size + 1}`;
    if (user.devices.has(resolvedDeviceId)) {
      throw new Error(`Device '${resolvedDeviceId}' already exists for user '${userId}'`);
    }

    const keys = generateHybridIdentityKeys(this.wrapper, seed);
    const coolingOffUntilMs = nowMs + this.coolingOffMs;
    const deviceRecord = {
      device_id: resolvedDeviceId,
      user_id: userId,
      subject_type: 'human_device',
      alg_id: HYBRID_ALG_ID,
      key_fingerprint: keys.fingerprint,
      public_key: keys.publicKeyExported,
      status: 'COOLING_OFF',
      enrolled_via: 'PASSWORD_SIM_FALLBACK_3A',
      enrolled_at_ms: nowMs,
      cooling_off_until_ms: coolingOffUntilMs,
      recovery_id: recoveryId,
      fallback_started_at_ms: fallbackStartedAtMs ?? nowMs,
      cancelled_at_ms: null,
      keyPair: keys.keyPair,
    };

    user.devices.set(resolvedDeviceId, deviceRecord);
    this.deviceToSubject.set(keys.fingerprint, {
      subjectType: 'human_device',
      userId,
      deviceId: resolvedDeviceId,
    });

    const notification = {
      notification_id: `ntf_${recoveryId}`,
      type: 'DEVICE_RECOVERY_COOLING_OFF_STARTED',
      user_id: userId,
      recovery_id: recoveryId,
      new_device_id: resolvedDeviceId,
      new_device_fingerprint: keys.fingerprint,
      cooling_off_until: new Date(coolingOffUntilMs).toISOString(),
      created_at: new Date(nowMs).toISOString(),
    };
    user.notifications.push(notification);

    return {
      ...H02_SIMULATION_BANNER,
      recovery_id: recoveryId,
      user_id: userId,
      device_id: resolvedDeviceId,
      device_key_fingerprint: keys.fingerprint,
      device_public_key: keys.publicKeyExported,
      status: 'COOLING_OFF',
      cooling_off_until_ms: coolingOffUntilMs,
      cooling_off_until: new Date(coolingOffUntilMs).toISOString(),
      notification,
      sign: (domainTag, payloadObj) => signHybridPayload(this.wrapper, keys.keyPair, domainTag, payloadObj),
    };
  }

  /**
   * Cancel a pending §3A device recovery enrollment from an existing active device.
   */
  cancelRecoveredDevice({ userId, recoveryId, cancellingDeviceId }) {
    const user = this.users.get(userId);
    if (!user) {
      return { ok: false, code: 'USER_NOT_FOUND' };
    }
    const cancellerCheck = this.checkDeviceCanApprove(userId, cancellingDeviceId);
    if (!cancellerCheck.allowed) {
      return { ok: false, code: cancellerCheck.code, reason: cancellerCheck.reason };
    }
    // Only pre-existing active (non-cooling-off, non-cancelled) devices may cancel
    for (const dev of user.devices.values()) {
      if (dev.recovery_id === recoveryId) {
        if (dev.status === 'CANCELLED') {
          return { ok: false, code: 'ALREADY_CANCELLED' };
        }
        dev.status = 'CANCELLED';
        dev.cancelled_at_ms = this.now();
        dev.cancelled_by_device_id = cancellingDeviceId;
        user.notifications.push({
          notification_id: `ntf_cancel_${recoveryId}`,
          type: 'DEVICE_RECOVERY_CANCELLED',
          user_id: userId,
          recovery_id: recoveryId,
          cancelled_by_device_id: cancellingDeviceId,
          cancelled_at: new Date(dev.cancelled_at_ms).toISOString(),
        });
        return {
          ok: true,
          recovery_id: recoveryId,
          device_id: dev.device_id,
          status: 'CANCELLED',
          cancelled_by_device_id: cancellingDeviceId,
        };
      }
    }
    return { ok: false, code: 'RECOVERY_NOT_FOUND' };
  }

  getUser(userId) {
    return this.users.get(userId) || null;
  }

  getDevice(userId, deviceId) {
    const user = this.users.get(userId);
    if (!user) return null;
    return user.devices.get(deviceId) || null;
  }

  getAgent(agentId) {
    return this.agents.get(agentId) || null;
  }

  /**
   * Check whether a device is eligible to approve grants/mandates at the current simulated time.
   * Automatically promotes a COOLING_OFF device to ACTIVE once coolingOffUntilMs has elapsed
   * (unless cancelled).
   */
  checkDeviceCanApprove(userId, deviceId, grantRequestedAtMs = null) {
    const user = this.users.get(userId);
    if (!user) {
      return { allowed: false, code: 'USER_NOT_FOUND', reason: 'Unknown human root' };
    }
    const dev = user.devices.get(deviceId);
    if (!dev) {
      return { allowed: false, code: 'DEVICE_NOT_FOUND', reason: 'Unknown device for user' };
    }
    if (dev.status === 'CANCELLED' || dev.status === 'REVOKED') {
      return { allowed: false, code: 'DEVICE_CANCELLED', reason: `Device is ${dev.status}` };
    }
    const nowMs = this.now();
    if (dev.status === 'COOLING_OFF') {
      if (nowMs < dev.cooling_off_until_ms) {
        return {
          allowed: false,
          code: 'COOLING_OFF_ACTIVE',
          reason: `Device key is in 24h §3A cooling-off until ${new Date(dev.cooling_off_until_ms).toISOString()}`,
        };
      }
      dev.status = 'ACTIVE';
    }
    if (
      dev.enrolled_via === 'PASSWORD_SIM_FALLBACK_3A' &&
      typeof grantRequestedAtMs === 'number' &&
      typeof dev.fallback_started_at_ms === 'number' &&
      grantRequestedAtMs < dev.fallback_started_at_ms
    ) {
      return {
        allowed: false,
        code: 'PRE_FALLBACK_GRANT_FORBIDDEN',
        reason: '§3A fallback-enrolled device key cannot approve a grant requested before fallback began',
      };
    }
    return { allowed: true, device: dev, user };
  }

  /**
   * Verify a hybrid signature claimed to come from a human device of `userId`.
   * Rejects agent keys (prevents agent self-granting).
   */
  verifyDeviceSignature(userId, deviceId, domainTag, payloadObj, signature) {
    const dev = this.getDevice(userId, deviceId);
    if (!dev) {
      return { valid: false, code: 'DEVICE_NOT_FOUND', errors: ['Unknown device'] };
    }
    if (dev.subject_type !== 'human_device') {
      return { valid: false, code: 'AGENT_SELF_GRANT_FORBIDDEN', errors: ['Only human device keys can grant'] };
    }
    const res = verifyHybridPayload(this.wrapper, dev.public_key, domainTag, payloadObj, signature);
    if (!res.valid) {
      return { ...res, code: 'INVALID_DEVICE_SIGNATURE' };
    }
    return { ...res, device: dev };
  }

  /**
   * Sign a payload with a stored device handle (test/sim helper).
   */
  signAsDevice(userId, deviceId, domainTag, payloadObj) {
    const dev = this.getDevice(userId, deviceId);
    if (!dev) {
      throw new Error(`Device '${deviceId}' not found for user '${userId}'`);
    }
    return signHybridPayload(this.wrapper, dev.keyPair, domainTag, payloadObj);
  }

  /**
   * Sign a payload with a stored agent handle (test/sim helper).
   */
  signAsAgent(agentId, domainTag, payloadObj) {
    const agent = this.agents.get(agentId);
    if (!agent) {
      throw new Error(`Agent '${agentId}' not found`);
    }
    return signHybridPayload(this.wrapper, agent.keyPair, domainTag, payloadObj);
  }
}

module.exports = {
  HYBRID_ALG_ID,
  KEM_ALG_ID,
  COOLING_OFF_MS,
  H02_SIMULATION_BANNER,
  MockH02IdentityRoot,
  tagH02Stub,
  computeKeyFingerprint,
  signHybridPayload,
  verifyHybridPayload,
};
