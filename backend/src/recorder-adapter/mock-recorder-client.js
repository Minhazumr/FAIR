'use strict';

const crypto = require('node:crypto');
const {
  GENESIS_PREV_HASH,
  buildMockOtsProof,
  buildMerkleTree: buildRecorderMerkleTree,
  computeBatchRootSignPayload,
  computeEventHash,
  cryptoWrapper,
  signPartyReceipt,
  verifyReceiptBundle,
} = require('../../../recorder/src');
const {
  NotFoundError,
  BadRequestError,
  ConflictError,
  UnprocessableError,
} = require('../common/errors');
const {
  isPlainObject,
  validateRecorderEventCreateRequest,
} = require('../common/validation');

/**
 * In-memory, cryptographically functional, schema-compliant Stage 1 mock
 * implementing the RecorderClient interface using shared recorder/src primitives.
 */
class MockRecorderClient {
  /**
   * @param {{
   *   allowClientOccurredAt?: boolean,
   *   allowOccurredAtSkew?: boolean,
   *   occurredAtSkewMs?: number,
   *   now?: () => Date
   * }} [options]
   */
  constructor(options = {}) {
    const edKp = cryptoWrapper.generateKeyPair('ed25519');
    this.publicKey = edKp.publicKey;
    this.privateKey = edKp.privateKey;
    this.recorderPubKeyHex = edKp.publicKeyEncoded;

    const pqKp = cryptoWrapper.generateKeyPair('ml-dsa-65');
    this.pqPublicKey = pqKp.publicKey;
    this.pqPrivateKey = pqKp.privateKey;
    this.recorderPqPubKeyB64 = pqKp.publicKeyEncoded;

    this.allowClientOccurredAt = options.allowClientOccurredAt === true;
    this.allowOccurredAtSkew = options.allowOccurredAtSkew === true;
    this.occurredAtSkewMs = options.occurredAtSkewMs ?? 300000;
    this.now = options.now || (() => new Date());

    /** @type {Array<object>} */
    this.events = [];
    /** @type {Map<string, object>} */
    this.eventsById = new Map();
    /** @type {Map<string, object>} */
    this.receiptsByEventId = new Map();
    /** @type {Map<string, object>} */
    this.batchesById = new Map();
    /** @type {number} */
    this.lastBatchedSeq = 0;
    /** @type {number} */
    this.batchCounter = 0;
  }

  /**
   * Append an event to the hash-chained log and issue dual-party Ed25519 receipts.
   * @param {object} req
   * @returns {{ event: object, receipts: object }}
   */
  appendEvent(req) {
    validateRecorderEventCreateRequest(req);

    const nowDate = this.now();
    const issuedAt = nowDate.toISOString();

    if (!this.allowOccurredAtSkew) {
      const claimedMs = Date.parse(req.occurred_at);
      const skewMs = Math.abs(nowDate.getTime() - claimedMs);
      if (skewMs > this.occurredAtSkewMs) {
        throw new UnprocessableError(
          'OCCURRED_AT_OUT_OF_WINDOW',
          `request.occurred_at (${req.occurred_at}) is outside allowed skew window of ${this.occurredAtSkewMs}ms`,
          {
            occurred_at: req.occurred_at,
            server_time: issuedAt,
            skew_ms: skewMs,
            max_skew_ms: this.occurredAtSkewMs,
          }
        );
      }
    }

    const seq = this.events.length + 1;
    const prevHash =
      this.events.length === 0
        ? GENESIS_PREV_HASH
        : this.events[this.events.length - 1].event_hash;

    const eventId =
      req.event_id || `evt_${String(seq).padStart(8, '0')}_${crypto.randomBytes(4).toString('hex')}`;
    if (this.eventsById.has(eventId)) {
      throw new ConflictError('CONFLICT', `Duplicate event_id '${eventId}'`, { event_id: eventId });
    }

    const eventPayload = { ...req.payload };
    let occurredAt = req.occurred_at;
    if (!this.allowClientOccurredAt) {
      eventPayload.occurred_at_claimed = req.occurred_at;
      occurredAt = issuedAt;
    }

    const event = {
      schema_version: '1.0.0',
      event_id: eventId,
      seq,
      commitment_id: req.commitment_id,
      event_type: req.event_type,
      actor_id: req.actor_id,
      party_a_id: req.party_a_id,
      party_b_id: req.party_b_id,
      rule_version: req.rule_version,
      payload: eventPayload,
      occurred_at: occurredAt,
      prev_hash: prevHash,
      event_hash: '',
    };
    event.event_hash = computeEventHash(event);

    const seqTag = String(seq).padStart(8, '0');
    const partyAReceipt = signPartyReceipt({
      privateKey: this.privateKey,
      commitment_id: req.commitment_id,
      event_hash: event.event_hash,
      event_id: eventId,
      event_type: req.event_type,
      issued_at: issuedAt,
      party_id: req.party_a_id,
      receipt_id: `rcpt_${seqTag}_a`,
      role: 'party_a',
      seq,
    });
    const partyBReceipt = signPartyReceipt({
      privateKey: this.privateKey,
      commitment_id: req.commitment_id,
      event_hash: event.event_hash,
      event_id: eventId,
      event_type: req.event_type,
      issued_at: issuedAt,
      party_id: req.party_b_id,
      receipt_id: `rcpt_${seqTag}_b`,
      role: 'party_b',
      seq,
    });

    const bundle = {
      schema_version: '1.0.0',
      event_id: eventId,
      seq,
      commitment_id: req.commitment_id,
      event_type: req.event_type,
      event_hash: event.event_hash,
      issued_at: issuedAt,
      recorder_pub_key: this.recorderPubKeyHex,
      party_a_receipt: partyAReceipt,
      party_b_receipt: partyBReceipt,
      merkle_proof: null,
      ots_anchor: null,
    };

    this.events.push(event);
    this.eventsById.set(eventId, event);
    this.receiptsByEventId.set(eventId, bundle);

    return {
      event: structuredClone(event),
      receipts: structuredClone(bundle),
    };
  }

  /**
   * @param {string} eventId
   * @returns {object}
   */
  getEventReceipts(eventId) {
    const bundle = this.receiptsByEventId.get(eventId);
    if (!bundle) {
      throw new NotFoundError('EVENT_NOT_FOUND', `Recorder event '${eventId}' not found`);
    }
    return structuredClone(bundle);
  }

  /**
   * @param {string} commitmentId
   * @returns {object[]}
   */
  listCommitmentEvents(commitmentId) {
    return this.events
      .filter((evt) => evt.commitment_id === commitmentId)
      .map((evt) => structuredClone(evt));
  }

  /**
   * Run Merkle batching over unbatched events and produce an OTS v1 mock_calendar artifact.
   * @param {{ mode?: 'live'|'testnet'|'mock_calendar' }} [options]
   * @returns {object}
   */
  runBatch(options = {}) {
    if (options && ('calendarUrl' in options || 'calendar_url' in options)) {
      throw new BadRequestError(
        'UNKNOWN_FIELD',
        'calendarUrl override is not allowed in runBatch'
      );
    }
    const mode = options.mode || 'mock_calendar';
    if (!['live', 'testnet', 'mock_calendar'].includes(mode)) {
      throw new BadRequestError('INVALID_OTS_MODE', 'mode must be live, testnet, or mock_calendar');
    }
    if (mode === 'live' || mode === 'testnet') {
      throw new BadRequestError(
        'MOCK_CANNOT_RUN_LIVE_OTS',
        `MockRecorderClient cannot run OTS mode '${mode}'`
      );
    }

    const now = this.now().toISOString();
    const unbatched = this.events.filter((e) => e.seq > this.lastBatchedSeq);
    if (unbatched.length === 0) {
      return {
        batch_id: 'batch_empty_noop',
        status: 'empty_noop',
        event_count: 0,
        start_seq: null,
        end_seq: null,
        merkle_root: null,
        ots_anchor: null,
        root_signature: null,
        created_at: now,
      };
    }

    this.batchCounter += 1;
    const batchId = `batch_mock_${String(this.batchCounter).padStart(6, '0')}`;
    const tree = buildRecorderMerkleTree(unbatched.map((e) => e.event_hash), batchId);
    const root = tree.merkle_root;

    const calendarUrl = 'mock://local-ots-calendar';
    const mockOtsBytes = buildMockOtsProof({
      batchId,
      merkleRoot: root,
      calendarUrl,
    });

    const otsAnchor = {
      batch_id: batchId,
      merkle_root: root,
      mode: 'mock_calendar',
      status: 'mock_anchored',
      calendar_url: calendarUrl,
      ots_proof_base64: mockOtsBytes.toString('base64'),
      bitcoin_block_height: null,
      anchored_at: now,
    };

    unbatched.forEach((evt, idx) => {
      const bundle = this.receiptsByEventId.get(evt.event_id);
      bundle.merkle_proof = tree.proofs[idx];
      bundle.ots_anchor = structuredClone(otsAnchor);
    });

    this.lastBatchedSeq = unbatched[unbatched.length - 1].seq;

    const startSeq = unbatched[0].seq;
    const endSeq = unbatched[unbatched.length - 1].seq;
    const signPayload = computeBatchRootSignPayload({
      batch_id: batchId,
      merkle_root: root,
      start_seq: startSeq,
      end_seq: endSeq,
      event_count: unbatched.length,
      created_at: now,
    });
    const hybridSig = cryptoWrapper.signHybridBatchRoot({
      ed25519PrivateKey: this.privateKey,
      mldsaPrivateKey: this.pqPrivateKey,
      batchPayload: signPayload,
    });
    const rootSignature = {
      alg_id: hybridSig.alg_id,
      crypto_version: hybridSig.crypto_version,
      ed25519_sig: hybridSig.ed25519_sig,
      mldsa_sig: hybridSig.mldsa_sig,
      recorder_mldsa_pub_key_b64: this.recorderPqPubKeyB64,
    };

    const summary = {
      batch_id: batchId,
      status: 'batched',
      event_count: unbatched.length,
      start_seq: startSeq,
      end_seq: endSeq,
      merkle_root: root,
      ots_anchor: otsAnchor,
      root_signature: rootSignature,
      created_at: now,
    };
    this.batchesById.set(batchId, summary);
    return structuredClone(summary);
  }

  /**
   * @param {string} batchId
   */
  upgradeBatch(batchId) {
    throw new BadRequestError(
      'MOCK_CANNOT_RUN_LIVE_OTS',
      `MockRecorderClient cannot upgrade batch '${batchId}'`
    );
  }

  /**
   * @returns {string}
   */
  getRecorderPubKey() {
    return this.recorderPubKeyHex;
  }

  /**
   * @returns {string}
   */
  getRecorderPqPubKey() {
    return this.recorderPqPubKeyB64;
  }

  /**
   * @param {string} batchId
   * @returns {object}
   */
  getBatch(batchId) {
    const batch = this.batchesById.get(batchId);
    if (!batch) {
      throw new NotFoundError('BATCH_NOT_FOUND', `Batch '${batchId}' not found`);
    }
    return structuredClone(batch);
  }

  /**
   * Verify dual-party Ed25519 signatures, Merkle inclusion proof, and OTS anchor envelope
   * via recorder/src verifyReceiptBundle.
   * @param {object} bundle
   * @param {{ requireBatched?: boolean, requireAnchored?: boolean, expectedRecorderPubKey?: string }} [verifyOptions]
   * @returns {object}
   */
  verifyBundle(bundle, verifyOptions = {}) {
    if (!isPlainObject(bundle)) {
      throw new BadRequestError('INVALID_PAYLOAD', 'ReceiptProofBundle must be a JSON object');
    }
    return verifyReceiptBundle(bundle, {
      requireBatched: Boolean(verifyOptions?.requireBatched),
      requireAnchored: Boolean(verifyOptions?.requireAnchored),
      expectedRecorderPubKey: verifyOptions?.expectedRecorderPubKey ?? this.recorderPubKeyHex,
    });
  }

  /**
   * @returns {{ status: string, ots_mode: string }}
   */
  health() {
    return {
      status: 'ok',
      ots_mode: 'mock_calendar',
    };
  }
}

module.exports = {
  MockRecorderClient,
};
