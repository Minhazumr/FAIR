'use strict';

const canonical = require('./canonical');
const { createClockGuard } = require('./clock-guard');
const crypto = require('./crypto');
const cryptoWrapper = require('./crypto-wrapper');
const errors = require('./errors');
const merkle = require('./merkle');
const ots = require('./ots');
const { createRecorder } = require('./recorder');
const validation = require('./validation');
const verify = require('./verify');

module.exports = {
  createRecorder,
  createClockGuard,

  // Canonicalization & hashing
  GENESIS_PREV_HASH: canonical.GENESIS_PREV_HASH,
  canonicalizeJson: canonical.canonicalizeJson,
  sha256Bytes: canonical.sha256Bytes,
  sha256Prefixed: canonical.sha256Prefixed,
  parseSha256Prefixed: canonical.parseSha256Prefixed,

  // Cryptography & key management
  cryptoWrapper,
  BATCH_ROOT_DOMAIN_TAG: crypto.BATCH_ROOT_DOMAIN_TAG,
  computeEventHash: crypto.computeEventHash,
  computeReceiptPayload: crypto.computeReceiptPayload,
  computeBatchRootSignPayload: crypto.computeBatchRootSignPayload,
  signPartyReceipt: crypto.signPartyReceipt,
  verifyPartyReceipt: crypto.verifyPartyReceipt,
  generateEd25519KeyPair: crypto.generateEd25519KeyPair,
  generatePqKeyPair: crypto.generatePqKeyPair,
  pqKeyPairFromSeed: crypto.pqKeyPairFromSeed,
  loadOrCreateKeyPair: crypto.loadOrCreateKeyPair,
  loadOrCreatePqKeyPair: crypto.loadOrCreatePqKeyPair,
  keyPairFromSeed: crypto.keyPairFromSeed,
  exportPublicKeyHex: crypto.exportPublicKeyHex,
  publicKeyFromHex: crypto.publicKeyFromHex,

  // Merkle tree
  hashMerkleLeaf: merkle.hashMerkleLeaf,
  hashMerkleInternal: merkle.hashMerkleInternal,
  buildMerkleTree: merkle.buildMerkleTree,
  verifyMerkleProof: merkle.verifyMerkleProof,

  // OpenTimestamps
  OTS_MAGIC_HEADER: ots.OTS_MAGIC_HEADER,
  DEFAULT_CALENDARS: ots.DEFAULT_CALENDARS,
  frameOtsProof: ots.frameOtsProof,
  buildMockOtsProof: ots.buildMockOtsProof,
  parseOtsProof: ots.parseOtsProof,
  httpCalendarTransport: ots.httpCalendarTransport,
  upgradeOtsProof: ots.upgradeOtsProof,
  createOtsClient: ots.createOtsClient,

  // Validation
  EVENT_TYPES: validation.EVENT_TYPES,
  validateEventCreateRequest: validation.validateEventCreateRequest,

  // Verification
  verifyEventHash: verify.verifyEventHash,
  verifyEventChain: verify.verifyEventChain,
  verifyOtsArtifact: verify.verifyOtsArtifact,
  verifyReceiptBundle: verify.verifyReceiptBundle,
  verifyBatchSummarySignature: verify.verifyBatchSummarySignature,
  verifyOtsBinary: verify.verifyOtsBinary,

  // Errors
  RecorderError: errors.RecorderError,
  ValidationError: errors.ValidationError,
  NotFoundError: errors.NotFoundError,
  ConflictError: errors.ConflictError,
  ClockGuardError: errors.ClockGuardError,
};
