'use strict';

const { GENESIS_PREV_HASH, parseSha256Prefixed } = require('./canonical');
const { computeBatchRootSignPayload, computeEventHash, verifyPartyReceipt } = require('./crypto');
const cryptoWrapper = require('./crypto-wrapper');
const { verifyMerkleProof } = require('./merkle');
const { parseOtsProof } = require('./ots');
const {
  EVENT_TYPES,
  ID_PATTERN,
  PARTY_ID_PATTERN,
  HEX64_PATTERN,
  SHA256_PATTERN,
  isPlainObject,
  isValidDateTime,
} = require('./validation');

const OTS_MODES = new Set(['live', 'testnet', 'mock_calendar']);
const OTS_STATUSES = new Set(['pending', 'anchored', 'mock_anchored']);

/**
 * Verify a single RecorderEvent's SHA-256 hash over its RFC 8785 canonical fields.
 */
function verifyEventHash(event) {
  if (!isPlainObject(event)) {
    return { valid: false, expected_hash: null, actual_hash: null, error: 'event must be an object' };
  }
  try {
    const expected = computeEventHash(event);
    const valid = expected === event.event_hash;
    return {
      valid,
      expected_hash: expected,
      actual_hash: event.event_hash || null,
      error: valid ? null : `event_hash mismatch at seq=${event.seq}`,
    };
  } catch (err) {
    return { valid: false, expected_hash: null, actual_hash: event.event_hash || null, error: err.message };
  }
}

/**
 * Verify monotonic sequence numbering, prev_hash chaining, and event_hash integrity
 * across an ordered list of RecorderEvent objects.
 */
function verifyEventChain(events) {
  if (!Array.isArray(events)) {
    throw new TypeError('events must be an array');
  }
  const errors = [];
  let brokenAtSeq = null;
  let expectedPrevHash = GENESIS_PREV_HASH;

  for (let i = 0; i < events.length; i += 1) {
    const ev = events[i];
    const expectedSeq = i + 1;
    if (!ev || ev.seq !== expectedSeq) {
      if (brokenAtSeq === null) brokenAtSeq = ev ? ev.seq : expectedSeq;
      errors.push(`Expected seq=${expectedSeq} at index ${i}, got ${ev ? ev.seq : 'undefined'}`);
    }
    if (!ev || ev.prev_hash !== expectedPrevHash) {
      if (brokenAtSeq === null) brokenAtSeq = ev ? ev.seq : expectedSeq;
      errors.push(`prev_hash mismatch at seq=${ev ? ev.seq : expectedSeq}: expected ${expectedPrevHash}, got ${ev ? ev.prev_hash : 'undefined'}`);
    }
    const hashCheck = verifyEventHash(ev);
    if (!hashCheck.valid) {
      if (brokenAtSeq === null) brokenAtSeq = ev ? ev.seq : expectedSeq;
      errors.push(hashCheck.error);
    }
    expectedPrevHash = ev && typeof ev.event_hash === 'string' ? ev.event_hash : '';
  }

  return {
    valid: errors.length === 0,
    checked_count: events.length,
    broken_at_seq: brokenAtSeq,
    errors,
  };
}

/**
 * Verify an OtsAnchorArtifact object (and optional expected merkle_root / batch_id).
 */
function verifyOtsArtifact(
  otsAnchor,
  { expectedMerkleRoot = null, expectedBatchId = null, requireAnchored = false } = {}
) {
  const errors = [];
  if (!isPlainObject(otsAnchor)) {
    return { valid: false, errors: ['ots_anchor must be an object'], parsed: null };
  }

  if (typeof otsAnchor.batch_id !== 'string' || !ID_PATTERN.test(otsAnchor.batch_id)) {
    errors.push('invalid ots_anchor.batch_id');
  }
  if (typeof otsAnchor.merkle_root !== 'string' || !SHA256_PATTERN.test(otsAnchor.merkle_root)) {
    errors.push('invalid ots_anchor.merkle_root');
  }
  if (!OTS_MODES.has(otsAnchor.mode)) {
    errors.push('invalid ots_anchor.mode');
  }
  if (!OTS_STATUSES.has(otsAnchor.status)) {
    errors.push('invalid ots_anchor.status');
  }
  if (typeof otsAnchor.calendar_url !== 'string' || otsAnchor.calendar_url.length === 0) {
    errors.push('invalid ots_anchor.calendar_url');
  }
  if (typeof otsAnchor.ots_proof_base64 !== 'string' || otsAnchor.ots_proof_base64.length === 0) {
    errors.push('invalid ots_anchor.ots_proof_base64');
  }
  if (otsAnchor.bitcoin_block_height !== null && (!Number.isInteger(otsAnchor.bitcoin_block_height) || otsAnchor.bitcoin_block_height < 0)) {
    errors.push('invalid ots_anchor.bitcoin_block_height');
  }
  if (!isValidDateTime(otsAnchor.anchored_at)) {
    errors.push('invalid ots_anchor.anchored_at');
  }

  if (expectedBatchId !== null && otsAnchor.batch_id !== expectedBatchId) {
    errors.push(`ots_anchor.batch_id (${otsAnchor.batch_id}) does not match merkle_proof.batch_id (${expectedBatchId})`);
  }
  if (expectedMerkleRoot !== null && otsAnchor.merkle_root !== expectedMerkleRoot) {
    errors.push(`ots_anchor.merkle_root (${otsAnchor.merkle_root}) does not match merkle_proof.merkle_root (${expectedMerkleRoot})`);
  }

  let parsed = null;
  if (typeof otsAnchor.ots_proof_base64 === 'string' && otsAnchor.ots_proof_base64.length > 0) {
    const rawBytes = Buffer.from(otsAnchor.ots_proof_base64, 'base64');
    // Ensure input was valid canonical base64
    if (rawBytes.length === 0) {
      errors.push('ots_proof_base64 decoded to empty bytes');
    } else {
      parsed = parseOtsProof(rawBytes);
      if (!parsed.valid) {
        errors.push(`invalid OTS binary proof: ${parsed.error}`);
      } else if (typeof otsAnchor.merkle_root === 'string' && parsed.digest_hex !== otsAnchor.merkle_root) {
        errors.push(`OTS embedded digest (${parsed.digest_hex}) does not match ots_anchor.merkle_root (${otsAnchor.merkle_root})`);
      }
    }
  }

  const hasMatchingBitcoinAttestation = Boolean(
    parsed &&
      parsed.valid &&
      parsed.attestations.some(
        (a) => a.type === 'bitcoin' && a.block_height === otsAnchor.bitcoin_block_height
      )
  );

  if (otsAnchor.status === 'anchored') {
    if (
      otsAnchor.bitcoin_block_height === null ||
      !Number.isInteger(otsAnchor.bitcoin_block_height) ||
      otsAnchor.bitcoin_block_height < 0
    ) {
      errors.push('anchored ots_anchor requires a non-negative integer bitcoin_block_height');
    } else if (parsed && parsed.valid && !hasMatchingBitcoinAttestation) {
      errors.push(
        'anchored ots_anchor requires a bitcoin attestation in OTS proof matching bitcoin_block_height'
      );
    }
  }

  if (requireAnchored) {
    if (otsAnchor.mode === 'mock_calendar') {
      errors.push('mock_calendar mode is not allowed when requireAnchored=true');
    }
    if (otsAnchor.status === 'mock_anchored') {
      errors.push('mock_anchored status is not allowed when requireAnchored=true');
    } else if (otsAnchor.status !== 'anchored') {
      errors.push("ots_anchor.status must be 'anchored' when requireAnchored=true");
    }
    if (typeof otsAnchor.calendar_url === 'string' && otsAnchor.calendar_url.startsWith('mock://')) {
      errors.push('mock:// calendar_url is not allowed when requireAnchored=true');
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    parsed,
  };
}

/**
 * Verify a ReceiptProofBundle:
 * - Structural conformance to receipt-proof.schema.json
 * - Dual-party Ed25519 receipt signatures and payload_hashes
 * - Pinned expectedRecorderPubKey (if provided)
 * - Merkle inclusion proof (if non-null, or required when requireBatched/requireAnchored=true)
 * - OTS anchor artifact (if non-null, or required when requireBatched/requireAnchored=true)
 */
function verifyReceiptBundle(
  bundle,
  { requireBatched = false, requireAnchored = false, expectedRecorderPubKey = null } = {}
) {
  const effectiveRequireBatched = Boolean(requireBatched || requireAnchored);
  const errors = [];
  let partyASigValid = false;
  let partyBSigValid = false;
  let merkleProofValid = null;
  let otsAnchorValid = null;

  if (!isPlainObject(bundle)) {
    return {
      valid: false,
      party_a_signature_valid: false,
      party_b_signature_valid: false,
      merkle_proof_valid: null,
      ots_anchor_valid: null,
      errors: ['ReceiptProofBundle must be an object'],
    };
  }

  if (bundle.schema_version !== '1.0.0') errors.push('schema_version must be "1.0.0"');
  if (typeof bundle.event_id !== 'string' || !ID_PATTERN.test(bundle.event_id)) errors.push('invalid event_id');
  if (!Number.isInteger(bundle.seq) || bundle.seq < 1) errors.push('invalid seq');
  if (typeof bundle.commitment_id !== 'string' || !ID_PATTERN.test(bundle.commitment_id)) errors.push('invalid commitment_id');
  if (!EVENT_TYPES.has(bundle.event_type)) errors.push('invalid event_type');
  if (typeof bundle.event_hash !== 'string' || !SHA256_PATTERN.test(bundle.event_hash)) errors.push('invalid event_hash');
  if (!isValidDateTime(bundle.issued_at)) errors.push('invalid issued_at');
  if (typeof bundle.recorder_pub_key !== 'string' || !HEX64_PATTERN.test(bundle.recorder_pub_key)) {
    errors.push('invalid recorder_pub_key');
  }

  let verifyPubKey = bundle.recorder_pub_key;
  if (expectedRecorderPubKey !== null && expectedRecorderPubKey !== undefined) {
    if (typeof expectedRecorderPubKey !== 'string' || !HEX64_PATTERN.test(expectedRecorderPubKey)) {
      errors.push('invalid expectedRecorderPubKey');
      verifyPubKey = null;
    } else {
      if (bundle.recorder_pub_key !== expectedRecorderPubKey) {
        errors.push(`recorder_pub_key (${bundle.recorder_pub_key}) does not match expectedRecorderPubKey (${expectedRecorderPubKey})`);
      }
      verifyPubKey = expectedRecorderPubKey;
    }
  }

  const checkParty = (receipt, expectedRole) => {
    if (!isPlainObject(receipt)) {
      errors.push(`${expectedRole}_receipt must be an object`);
      return false;
    }
    if (typeof receipt.receipt_id !== 'string' || !ID_PATTERN.test(receipt.receipt_id)) {
      errors.push(`invalid ${expectedRole}_receipt.receipt_id`);
    }
    if (typeof receipt.party_id !== 'string' || !PARTY_ID_PATTERN.test(receipt.party_id)) {
      errors.push(`invalid ${expectedRole}_receipt.party_id`);
    }
    if (receipt.role !== expectedRole) {
      errors.push(`${expectedRole}_receipt.role must be '${expectedRole}'`);
    }
    const algId = receipt.alg_id === undefined ? 'ed25519' : receipt.alg_id;
    if (algId !== 'ed25519') {
      errors.push(`invalid ${expectedRole}_receipt.alg_id`);
      return false;
    }
    if (typeof verifyPubKey !== 'string' || !HEX64_PATTERN.test(verifyPubKey)) {
      return false;
    }
    try {
      const res = verifyPartyReceipt({
        recorder_pub_key: verifyPubKey,
        receipt,
        bundleFields: bundle,
      });
      if (!res.valid) {
        errors.push(`${expectedRole}_receipt invalid: ${res.reason}`);
        return false;
      }
      return true;
    } catch (err) {
      errors.push(`${expectedRole}_receipt verification error: ${err.message}`);
      return false;
    }
  };

  partyASigValid = checkParty(bundle.party_a_receipt, 'party_a');
  partyBSigValid = checkParty(bundle.party_b_receipt, 'party_b');

  if (bundle.merkle_proof === undefined) {
    errors.push('merkle_proof field is required (null when unbatched)');
  }
  if (bundle.ots_anchor === undefined) {
    errors.push('ots_anchor field is required (null when unbatched)');
  }

  if (bundle.merkle_proof === null || bundle.merkle_proof === undefined) {
    if (effectiveRequireBatched) {
      merkleProofValid = false;
      errors.push('merkle_proof is required when requireBatched=true');
    } else {
      merkleProofValid = null;
    }
  } else {
    const mRes = verifyMerkleProof(bundle.merkle_proof, bundle.event_hash);
    merkleProofValid = mRes.valid;
    if (!mRes.valid) {
      errors.push(`merkle_proof invalid: ${mRes.reason}`);
    }
  }

  if (bundle.ots_anchor === null || bundle.ots_anchor === undefined) {
    if (effectiveRequireBatched) {
      otsAnchorValid = false;
      errors.push('ots_anchor is required when requireBatched=true');
    } else {
      otsAnchorValid = null;
    }
  } else {
    const expectedRoot = bundle.merkle_proof ? bundle.merkle_proof.merkle_root : null;
    const expectedBatch = bundle.merkle_proof ? bundle.merkle_proof.batch_id : null;
    const oRes = verifyOtsArtifact(bundle.ots_anchor, {
      expectedMerkleRoot: expectedRoot,
      expectedBatchId: expectedBatch,
      requireAnchored,
    });
    otsAnchorValid = oRes.valid;
    if (!oRes.valid) {
      errors.push(...oRes.errors);
    }
  }

  // Ensure merkle_proof and ots_anchor are either both present or both null when checking consistency
  const hasMerkle = bundle.merkle_proof !== null && bundle.merkle_proof !== undefined;
  const hasOts = bundle.ots_anchor !== null && bundle.ots_anchor !== undefined;
  if (!hasMerkle && hasOts) {
    errors.push('ots_anchor present without merkle_proof');
  }

  const valid =
    errors.length === 0 &&
    partyASigValid === true &&
    partyBSigValid === true &&
    (merkleProofValid === null || merkleProofValid === true) &&
    (otsAnchorValid === null || otsAnchorValid === true);

  return {
    valid,
    party_a_signature_valid: partyASigValid,
    party_b_signature_valid: partyBSigValid,
    merkle_proof_valid: merkleProofValid,
    ots_anchor_valid: otsAnchorValid,
    errors,
  };
}

/**
 * Verify a standalone .ots binary file against an optional expected merkle_root.
 */
function verifyOtsBinary(otsBytes, { expectedMerkleRoot = null } = {}) {
  const parsed = parseOtsProof(otsBytes);
  if (!parsed.valid) {
    return { valid: false, error: parsed.error, parsed: null };
  }
  if (expectedMerkleRoot !== null && expectedMerkleRoot !== undefined) {
    parseSha256Prefixed(expectedMerkleRoot);
    if (parsed.digest_hex !== expectedMerkleRoot) {
      return {
        valid: false,
        error: `OTS digest ${parsed.digest_hex} does not match expected root ${expectedMerkleRoot}`,
        parsed,
      };
    }
  }
  return { valid: true, error: null, parsed };
}

/**
 * Verify a BatchSummary's hybrid (Ed25519 + ML-DSA-65) root_signature over its
 * domain-separated RFC 8785 canonical batch root payload.
 */
function verifyBatchSummarySignature(
  batchSummary,
  { expectedEd25519PubKey = null, expectedMldsaPubKey = null } = {}
) {
  const errors = [];
  if (!isPlainObject(batchSummary)) {
    return {
      valid: false,
      alg_id: null,
      ed25519_valid: false,
      mldsa_valid: false,
      errors: ['BatchSummary must be an object'],
    };
  }

  if (batchSummary.status !== 'batched' && batchSummary.status !== 'reanchored') {
    errors.push(`batchSummary.status must be 'batched' or 'reanchored', got '${batchSummary.status}'`);
  }
  if (typeof batchSummary.batch_id !== 'string' || !ID_PATTERN.test(batchSummary.batch_id)) {
    errors.push('invalid batchSummary.batch_id');
  }
  if (typeof batchSummary.merkle_root !== 'string' || !SHA256_PATTERN.test(batchSummary.merkle_root)) {
    errors.push('invalid batchSummary.merkle_root');
  }
  if (!Number.isInteger(batchSummary.start_seq) || batchSummary.start_seq < 1) {
    errors.push('invalid batchSummary.start_seq');
  }
  if (!Number.isInteger(batchSummary.end_seq) || batchSummary.end_seq < batchSummary.start_seq) {
    errors.push('invalid batchSummary.end_seq');
  }
  if (!Number.isInteger(batchSummary.event_count) || batchSummary.event_count < 1) {
    errors.push('invalid batchSummary.event_count');
  }
  if (!isValidDateTime(batchSummary.created_at)) {
    errors.push('invalid batchSummary.created_at');
  }

  const rootSig = batchSummary.root_signature;
  if (!isPlainObject(rootSig)) {
    errors.push('batchSummary.root_signature must be an object');
    return {
      valid: false,
      alg_id: null,
      ed25519_valid: false,
      mldsa_valid: false,
      errors,
    };
  }

  const algId = rootSig.alg_id;
  if (algId !== 'hybrid:ed25519+ml-dsa-65') {
    errors.push(`unsupported root_signature.alg_id: ${String(algId)}`);
  }

  let edPubKey = expectedEd25519PubKey || rootSig.recorder_ed25519_pub_key || null;
  if (expectedEd25519PubKey !== null && expectedEd25519PubKey !== undefined) {
    if (typeof expectedEd25519PubKey !== 'string' || !HEX64_PATTERN.test(expectedEd25519PubKey)) {
      errors.push('invalid expectedEd25519PubKey');
      edPubKey = null;
    } else if (
      rootSig.recorder_ed25519_pub_key &&
      rootSig.recorder_ed25519_pub_key !== expectedEd25519PubKey
    ) {
      errors.push('root_signature.recorder_ed25519_pub_key does not match expectedEd25519PubKey');
    }
  } else if (!edPubKey) {
    errors.push('expectedEd25519PubKey is required to verify batch Ed25519 signature');
  }

  let mldsaPubKey = rootSig.recorder_mldsa_pub_key_b64 || null;
  if (expectedMldsaPubKey !== null && expectedMldsaPubKey !== undefined) {
    if (typeof expectedMldsaPubKey !== 'string' || expectedMldsaPubKey.length === 0) {
      errors.push('invalid expectedMldsaPubKey');
      mldsaPubKey = null;
    } else {
      if (mldsaPubKey && mldsaPubKey !== expectedMldsaPubKey) {
        errors.push('root_signature.recorder_mldsa_pub_key_b64 does not match expectedMldsaPubKey');
      }
      mldsaPubKey = expectedMldsaPubKey;
    }
  } else if (!mldsaPubKey) {
    errors.push('expectedMldsaPubKey or root_signature.recorder_mldsa_pub_key_b64 is required');
  }

  if (errors.length > 0) {
    return {
      valid: false,
      alg_id: algId || null,
      ed25519_valid: false,
      mldsa_valid: false,
      errors,
    };
  }

  const batchPayload = computeBatchRootSignPayload({
    batch_id: batchSummary.batch_id,
    merkle_root: batchSummary.merkle_root,
    start_seq: batchSummary.start_seq,
    end_seq: batchSummary.end_seq,
    event_count: batchSummary.event_count,
    created_at: batchSummary.created_at,
  });

  const hybridRes = cryptoWrapper.verifyHybridBatchRoot({
    ed25519PublicKey: edPubKey,
    mldsaPublicKey: mldsaPubKey,
    batchPayload,
    rootSignature: rootSig,
  });

  return {
    valid: hybridRes.valid,
    alg_id: hybridRes.alg_id,
    ed25519_valid: hybridRes.ed25519_valid,
    mldsa_valid: hybridRes.mldsa_valid,
    errors: hybridRes.errors,
  };
}

module.exports = {
  verifyEventHash,
  verifyEventChain,
  verifyOtsArtifact,
  verifyReceiptBundle,
  verifyBatchSummarySignature,
  verifyOtsBinary,
};
