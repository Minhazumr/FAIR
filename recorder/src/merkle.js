'use strict';

const { sha256Bytes, parseSha256Prefixed } = require('./canonical');

const LEAF_DOMAIN_PREFIX = Buffer.from([0x00]);
const INTERNAL_DOMAIN_PREFIX = Buffer.from([0x01]);

/**
 * Domain-separated Merkle leaf hash:
 * 'sha256:' + hex(sha256(0x00 || raw_event_hash_bytes))
 */
function hashMerkleLeaf(eventHash) {
  const raw = parseSha256Prefixed(eventHash);
  const digest = sha256Bytes(Buffer.concat([LEAF_DOMAIN_PREFIX, raw]));
  return `sha256:${digest.toString('hex')}`;
}

/**
 * Domain-separated Merkle internal node hash:
 * 'sha256:' + hex(sha256(0x01 || left_bytes || right_bytes))
 */
function hashMerkleInternal(leftHash, rightHash) {
  const left = parseSha256Prefixed(leftHash);
  const right = parseSha256Prefixed(rightHash);
  const digest = sha256Bytes(Buffer.concat([INTERNAL_DOMAIN_PREFIX, left, right]));
  return `sha256:${digest.toString('hex')}`;
}

/**
 * Build a domain-separated binary SHA-256 Merkle tree over an ordered list of event_hash strings.
 * Odd node counts at any level duplicate the trailing node (Bitcoin/Merkle pairing).
 * For tree_size === 1, merkle_root === leaf_hash and siblings === [].
 */
function buildMerkleTree(eventHashes, batchId) {
  if (!Array.isArray(eventHashes) || eventHashes.length === 0) {
    throw new Error('Cannot build Merkle tree from empty event list');
  }
  if (typeof batchId !== 'string' || batchId.length === 0) {
    throw new TypeError('batchId is required');
  }

  const treeSize = eventHashes.length;
  const leaves = eventHashes.map(hashMerkleLeaf);

  const levels = [];
  let current = leaves;
  while (current.length > 1) {
    const working = current.length % 2 === 1
      ? [...current, current[current.length - 1]]
      : current;
    levels.push(working);

    const next = [];
    for (let i = 0; i < working.length; i += 2) {
      next.push(hashMerkleInternal(working[i], working[i + 1]));
    }
    current = next;
  }

  const merkleRoot = current[0];
  const proofs = leaves.map((leafHash, leafIndex) => {
    const siblings = [];
    let idx = leafIndex;
    for (let lvl = 0; lvl < levels.length; lvl += 1) {
      const isRight = idx % 2 === 1;
      const siblingIdx = isRight ? idx - 1 : idx + 1;
      siblings.push({
        position: isRight ? 'left' : 'right',
        hash: levels[lvl][siblingIdx],
      });
      idx = Math.floor(idx / 2);
    }
    return {
      batch_id: batchId,
      merkle_root: merkleRoot,
      leaf_hash: leafHash,
      leaf_index: leafIndex,
      tree_size: treeSize,
      siblings,
    };
  });

  return {
    batch_id: batchId,
    merkle_root: merkleRoot,
    tree_size: treeSize,
    leaves,
    proofs,
  };
}

/**
 * Verify a MerkleInclusionProof against its merkle_root and (optionally) expected event_hash.
 */
function verifyMerkleProof(proof, expectedEventHash = null) {
  if (!proof || typeof proof !== 'object') {
    return { valid: false, reason: 'merkle_proof must be an object' };
  }
  const { batch_id, merkle_root, leaf_hash, leaf_index, tree_size, siblings } = proof;

  if (typeof batch_id !== 'string' || batch_id.length === 0) {
    return { valid: false, reason: 'invalid merkle_proof.batch_id' };
  }
  if (!Number.isInteger(tree_size) || tree_size < 1) {
    return { valid: false, reason: 'merkle_proof.tree_size must be an integer >= 1' };
  }
  if (!Number.isInteger(leaf_index) || leaf_index < 0 || leaf_index >= tree_size) {
    return { valid: false, reason: 'merkle_proof.leaf_index out of bounds for tree_size' };
  }
  if (!Array.isArray(siblings)) {
    return { valid: false, reason: 'merkle_proof.siblings must be an array' };
  }

  try {
    parseSha256Prefixed(merkle_root);
    parseSha256Prefixed(leaf_hash);
  } catch (err) {
    return { valid: false, reason: err.message };
  }

  if (expectedEventHash !== null && expectedEventHash !== undefined) {
    let expectedLeaf;
    try {
      expectedLeaf = hashMerkleLeaf(expectedEventHash);
    } catch (err) {
      return { valid: false, reason: err.message };
    }
    if (leaf_hash !== expectedLeaf) {
      return { valid: false, reason: 'merkle_proof.leaf_hash does not match event_hash' };
    }
  }

  const expectedDepth = tree_size === 1 ? 0 : Math.ceil(Math.log2(tree_size));
  if (siblings.length !== expectedDepth) {
    return {
      valid: false,
      reason: `merkle_proof.siblings length ${siblings.length} does not match expected tree depth ${expectedDepth}`,
    };
  }

  let current = leaf_hash;
  let idx = leaf_index;
  for (let i = 0; i < siblings.length; i += 1) {
    const step = siblings[i];
    if (!step || typeof step !== 'object' || (step.position !== 'left' && step.position !== 'right')) {
      return { valid: false, reason: `invalid sibling entry at index ${i}` };
    }
    const expectedPos = idx % 2 === 1 ? 'left' : 'right';
    if (step.position !== expectedPos) {
      return {
        valid: false,
        reason: `sibling position mismatch at depth ${i}: expected ${expectedPos}, got ${step.position}`,
      };
    }
    try {
      current = step.position === 'left'
        ? hashMerkleInternal(step.hash, current)
        : hashMerkleInternal(current, step.hash);
    } catch (err) {
      return { valid: false, reason: err.message };
    }
    idx = Math.floor(idx / 2);
  }

  if (current !== merkle_root) {
    return { valid: false, reason: 'computed Merkle root does not match merkle_proof.merkle_root' };
  }

  return { valid: true };
}

module.exports = {
  hashMerkleLeaf,
  hashMerkleInternal,
  buildMerkleTree,
  verifyMerkleProof,
};
