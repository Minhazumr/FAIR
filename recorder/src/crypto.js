'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { writeFileAtomicSync } = require('./atomic-write');
const { canonicalizeJson, sha256Prefixed } = require('./canonical');
const cryptoWrapper = require('./crypto-wrapper');

const DEFAULT_RECEIPT_ALG_ID = 'ed25519';
const SUPPORTED_RECEIPT_ALG_IDS = new Set([DEFAULT_RECEIPT_ALG_ID]);
const DEFAULT_PQ_ALG_ID = 'ml-dsa-65';
const BATCH_ROOT_DOMAIN_TAG = 'FAIR-BATCH-ROOT-V1:';

/**
 * Extract the 32-byte raw Ed25519 public key (64-char lowercase hex) from a KeyObject.
 */
function exportPublicKeyHex(publicKey) {
  return cryptoWrapper.exportPublicKey('ed25519', publicKey);
}

/**
 * Create a PublicKey KeyObject from a 64-char lowercase hex Ed25519 public key.
 */
function publicKeyFromHex(pubKeyHex) {
  return cryptoWrapper.importPublicKey('ed25519', pubKeyHex);
}

/**
 * Create an Ed25519 keypair from a 32-byte seed (Buffer or 64-char hex).
 */
function keyPairFromSeed(seed) {
  const kp = cryptoWrapper.keyPairFromSeed('ed25519', seed);
  return {
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    publicKeyHex: kp.publicKeyEncoded,
  };
}

/**
 * Generate a fresh random Ed25519 keypair.
 */
function generateEd25519KeyPair() {
  const kp = cryptoWrapper.generateKeyPair('ed25519');
  return {
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    publicKeyHex: kp.publicKeyEncoded,
  };
}

/**
 * Generate a fresh random ML-DSA-65 keypair via the thin crypto wrapper.
 */
function generatePqKeyPair() {
  const kp = cryptoWrapper.generateKeyPair(DEFAULT_PQ_ALG_ID);
  return {
    alg_id: kp.alg_id,
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    publicKeyBase64: kp.publicKeyEncoded,
  };
}

/**
 * Derive a deterministic ML-DSA-65 keypair from a 32-byte seed.
 */
function pqKeyPairFromSeed(seed) {
  const kp = cryptoWrapper.keyPairFromSeed(DEFAULT_PQ_ALG_ID, seed);
  return {
    alg_id: kp.alg_id,
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    publicKeyBase64: kp.publicKeyEncoded,
  };
}

function writeKeyFileAtomic(filePath, payload) {
  // Unique tmp name (pid + random nonce) + fsync via the shared helper;
  // the old pid-only tmp name was predictable and collided across
  // concurrent writers in one process (joint fix order (c)).
  writeFileAtomicSync(filePath, JSON.stringify(payload, null, 2) + '\n', { mode: 0o600 });
}

/**
 * Load an Ed25519 keypair from keyPath if it exists, or generate and persist it atomically.
 * Supports deterministic seed override via options.keySeed.
 */
function loadOrCreateKeyPair({ keyPath = null, keySeed = null } = {}) {
  if (keySeed !== null && keySeed !== undefined) {
    return keyPairFromSeed(keySeed);
  }
  if (!keyPath) {
    return generateEd25519KeyPair();
  }
  if (fs.existsSync(keyPath)) {
    const raw = JSON.parse(fs.readFileSync(keyPath, 'utf8'));
    if (!raw || typeof raw.private_key_pkcs8_pem !== 'string') {
      throw new Error(`Invalid recorder key file at ${keyPath}`);
    }
    const privateKey = cryptoWrapper.importPrivateKeyPem('ed25519', raw.private_key_pkcs8_pem);
    const publicKey = cryptoWrapper.derivePublicKey('ed25519', privateKey);
    const publicKeyHex = exportPublicKeyHex(publicKey);
    if (raw.public_key_hex && raw.public_key_hex !== publicKeyHex) {
      throw new Error(`Recorder key file public_key_hex mismatch at ${keyPath}`);
    }
    return { privateKey, publicKey, publicKeyHex };
  }

  const kp = generateEd25519KeyPair();
  writeKeyFileAtomic(keyPath, {
    algorithm: 'Ed25519',
    public_key_hex: kp.publicKeyHex,
    private_key_pkcs8_pem: cryptoWrapper.exportPrivateKeyPem('ed25519', kp.privateKey),
    created_at: new Date().toISOString(),
  });
  return kp;
}

/**
 * Load an ML-DSA-65 keypair from pqKeyPath if it exists, or generate and persist it atomically.
 * Supports deterministic seed override via options.pqKeySeed.
 */
function loadOrCreatePqKeyPair({ pqKeyPath = null, pqKeySeed = null } = {}) {
  if (pqKeySeed !== null && pqKeySeed !== undefined) {
    return pqKeyPairFromSeed(pqKeySeed);
  }
  if (!pqKeyPath) {
    return generatePqKeyPair();
  }
  if (fs.existsSync(pqKeyPath)) {
    const raw = JSON.parse(fs.readFileSync(pqKeyPath, 'utf8'));
    if (!raw || typeof raw.private_key_pkcs8_pem !== 'string') {
      throw new Error(`Invalid recorder PQ key file at ${pqKeyPath}`);
    }
    const privateKey = cryptoWrapper.importPrivateKeyPem(DEFAULT_PQ_ALG_ID, raw.private_key_pkcs8_pem);
    const publicKey = cryptoWrapper.derivePublicKey(DEFAULT_PQ_ALG_ID, privateKey);
    const publicKeyBase64 = cryptoWrapper.exportPublicKey(DEFAULT_PQ_ALG_ID, publicKey);
    if (raw.public_key_base64 && raw.public_key_base64 !== publicKeyBase64) {
      throw new Error(`Recorder PQ key file public_key_base64 mismatch at ${pqKeyPath}`);
    }
    return { alg_id: DEFAULT_PQ_ALG_ID, privateKey, publicKey, publicKeyBase64 };
  }

  const kp = generatePqKeyPair();
  writeKeyFileAtomic(pqKeyPath, {
    alg_id: DEFAULT_PQ_ALG_ID,
    algorithm: 'ML-DSA-65',
    crypto_version: cryptoWrapper.CRYPTO_VERSION,
    public_key_base64: kp.publicKeyBase64,
    private_key_pkcs8_pem: cryptoWrapper.exportPrivateKeyPem(DEFAULT_PQ_ALG_ID, kp.privateKey),
    created_at: new Date().toISOString(),
  });
  return kp;
}

/**
 * Compute canonical event_hash per docs/schemas/recorder-event.schema.json:
 * SHA-256 of RFC 8785 canonical JSON of
 * { actor_id, commitment_id, event_id, event_type, occurred_at, party_a_id, party_b_id, payload, prev_hash, rule_version, seq }.
 */
function computeEventHash(event) {
  const hashInput = {
    actor_id: event.actor_id,
    commitment_id: event.commitment_id,
    event_id: event.event_id,
    event_type: event.event_type,
    occurred_at: event.occurred_at,
    party_a_id: event.party_a_id,
    party_b_id: event.party_b_id,
    payload: event.payload,
    prev_hash: event.prev_hash,
    rule_version: event.rule_version,
    seq: event.seq,
  };
  return sha256Prefixed(canonicalizeJson(hashInput));
}

/**
 * Compute canonical receipt JSON and SHA-256 payload_hash per docs/schemas/receipt-proof.schema.json:
 * { commitment_id, event_hash, event_id, event_type, issued_at, party_id, receipt_id, role, seq }.
 */
function computeReceiptPayload(fields) {
  const canonicalInput = {
    commitment_id: fields.commitment_id,
    event_hash: fields.event_hash,
    event_id: fields.event_id,
    event_type: fields.event_type,
    issued_at: fields.issued_at,
    party_id: fields.party_id,
    receipt_id: fields.receipt_id,
    role: fields.role,
    seq: fields.seq,
  };
  const canonicalJson = canonicalizeJson(canonicalInput);
  const payloadHash = sha256Prefixed(canonicalJson);
  return { canonicalJson, payloadHash };
}

/**
 * Issue a signed PartySignedReceipt for either 'party_a' or 'party_b'.
 */
function signPartyReceipt({ privateKey, commitment_id, event_hash, event_id, event_type, issued_at, party_id, receipt_id, role, seq }) {
  const { canonicalJson, payloadHash } = computeReceiptPayload({
    commitment_id,
    event_hash,
    event_id,
    event_type,
    issued_at,
    party_id,
    receipt_id,
    role,
    seq,
  });
  const sigBuf = cryptoWrapper.sign('ed25519', Buffer.from(canonicalJson, 'utf8'), privateKey);
  return {
    receipt_id,
    party_id,
    role,
    alg_id: DEFAULT_RECEIPT_ALG_ID,
    payload_hash: payloadHash,
    signature: sigBuf.toString('hex'),
  };
}

/**
 * Verify a single PartySignedReceipt against the Recorder's Ed25519 public key.
 */
function verifyPartyReceipt({ recorder_pub_key, receipt, bundleFields }) {
  const algId = receipt.alg_id === undefined ? DEFAULT_RECEIPT_ALG_ID : receipt.alg_id;
  if (typeof algId !== 'string' || !SUPPORTED_RECEIPT_ALG_IDS.has(algId)) {
    return { valid: false, reason: `unsupported alg_id: ${String(algId)}` };
  }
  const { canonicalJson, payloadHash } = computeReceiptPayload({
    commitment_id: bundleFields.commitment_id,
    event_hash: bundleFields.event_hash,
    event_id: bundleFields.event_id,
    event_type: bundleFields.event_type,
    issued_at: bundleFields.issued_at,
    party_id: receipt.party_id,
    receipt_id: receipt.receipt_id,
    role: receipt.role,
    seq: bundleFields.seq,
  });
  if (receipt.payload_hash !== payloadHash) {
    return { valid: false, reason: 'payload_hash mismatch' };
  }
  if (typeof receipt.signature !== 'string' || !/^[0-9a-f]{128}$/.test(receipt.signature)) {
    return { valid: false, reason: 'invalid signature hex format' };
  }
  const pubKeyObj = publicKeyFromHex(recorder_pub_key);
  const sigOk = cryptoWrapper.verify(
    'ed25519',
    Buffer.from(canonicalJson, 'utf8'),
    pubKeyObj,
    Buffer.from(receipt.signature, 'hex')
  );
  return sigOk ? { valid: true } : { valid: false, reason: 'Ed25519 signature verification failed' };
}

/**
 * Compute domain-separated RFC 8785 JCS bytes for signing/verifying a Merkle batch root.
 * Both Ed25519 and ML-DSA-65 sign these identical bytes.
 */
function computeBatchRootSignPayload({ batch_id, merkle_root, start_seq, end_seq, event_count, created_at }) {
  const canonicalInput = {
    batch_id,
    created_at,
    end_seq,
    event_count,
    merkle_root,
    start_seq,
  };
  const canonicalJson = canonicalizeJson(canonicalInput);
  return Buffer.from(`${BATCH_ROOT_DOMAIN_TAG}${canonicalJson}`, 'utf8');
}

module.exports = {
  BATCH_ROOT_DOMAIN_TAG,
  exportPublicKeyHex,
  publicKeyFromHex,
  keyPairFromSeed,
  generateEd25519KeyPair,
  generatePqKeyPair,
  pqKeyPairFromSeed,
  loadOrCreateKeyPair,
  loadOrCreatePqKeyPair,
  computeEventHash,
  computeReceiptPayload,
  computeBatchRootSignPayload,
  signPartyReceipt,
  verifyPartyReceipt,
};
