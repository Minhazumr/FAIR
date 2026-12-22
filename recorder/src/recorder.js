'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { GENESIS_PREV_HASH } = require('./canonical');
const { createClockGuard } = require('./clock-guard');
const {
  computeBatchRootSignPayload,
  computeEventHash,
  loadOrCreateKeyPair,
  loadOrCreatePqKeyPair,
  signPartyReceipt,
} = require('./crypto');
const cryptoWrapper = require('./crypto-wrapper');
const { ConflictError, NotFoundError, RecorderError, ValidationError } = require('./errors');
const { buildMerkleTree } = require('./merkle');
const { createOtsClient } = require('./ots');
const {
  openRecorderDatabase,
  withTransaction,
  rowToEvent,
  rowToBatchSummary,
  rowToReceiptBundle,
} = require('./store');
const { validateEventCreateRequest } = require('./validation');
const { verifyEventChain, verifyReceiptBundle } = require('./verify');

function formatCompactUtc(date) {
  return date.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z').replace('T', '_');
}

/**
 * Create a FAIR Recorder instance backed by append-only SQLite (node:sqlite DatabaseSync).
 */
function createRecorder(options = {}) {
  const {
    dbPath = ':memory:',
    keyPath = undefined,
    keySeed = undefined,
    pqKeyPath = undefined,
    pqKeySeed = undefined,
    otsMode = 'testnet',
    otsCalendarUrl = null,
    otsDir = undefined,
    otsTransport = null,
    otsTimeoutMs = 10000,
    allowMockOts = false,
    allowedCalendarUrls = null,
    rootsFilePath = undefined,
    occurredAtSkewMs = 300000,
    allowClientOccurredAt = false,
    allowOccurredAtSkew = false,
    batchIntervalSeconds = 3600,
    now = undefined,
    monotonicNow = undefined,
    clockGuard = null,
    clockMaxBackwardJumpMs = undefined,
    clockMaxSkewMs = undefined,
    enforceClockDrift = undefined,
  } = options;

  if (typeof batchIntervalSeconds !== 'number' || !Number.isFinite(batchIntervalSeconds) || batchIntervalSeconds <= 0) {
    throw new ValidationError('batchIntervalSeconds must be a positive finite number');
  }
  if (typeof occurredAtSkewMs !== 'number' || !Number.isFinite(occurredAtSkewMs) || occurredAtSkewMs < 0) {
    throw new ValidationError('occurredAtSkewMs must be a non-negative finite number');
  }

  const resolvedKeyPath = keyPath !== undefined
    ? keyPath
    : (dbPath && dbPath !== ':memory:' ? path.join(path.dirname(dbPath), 'recorder-key.json') : null);

  const resolvedPqKeyPath = pqKeyPath !== undefined
    ? pqKeyPath
    : (resolvedKeyPath ? path.join(path.dirname(resolvedKeyPath), 'recorder-pq-key.json') : null);

  const resolvedOtsDir = otsDir !== undefined
    ? otsDir
    : (dbPath && dbPath !== ':memory:' ? path.join(path.dirname(dbPath), 'ots') : null);

  const resolvedRootsFilePath = rootsFilePath !== undefined
    ? rootsFilePath
    : (dbPath && dbPath !== ':memory:' ? path.join(path.dirname(dbPath), 'recorder-roots.jsonl') : null);

  const otsClient = createOtsClient({
    defaultMode: otsMode,
    calendarUrl: otsCalendarUrl,
    transport: otsTransport,
    timeoutMs: otsTimeoutMs,
    allowMockOts,
    allowedCalendarUrls,
  });

  const keyPair = loadOrCreateKeyPair({ keyPath: resolvedKeyPath, keySeed });
  const pqKeyPair = loadOrCreatePqKeyPair({ pqKeyPath: resolvedPqKeyPath, pqKeySeed });
  const db = openRecorderDatabase(dbPath);

  // Prepared statements
  const stmtLastEvent = db.prepare('SELECT seq, event_hash, created_at FROM events ORDER BY seq DESC LIMIT 1');
  const stmtLastBatch = db.prepare('SELECT batch_id, created_at FROM batches ORDER BY rowid DESC LIMIT 1');
  const stmtMaxEventCreatedAt = db.prepare('SELECT MAX(created_at) AS max_ts FROM events');
  const stmtMaxBatchCreatedAt = db.prepare('SELECT MAX(created_at) AS max_ts FROM batches');
  const stmtInsertEvent = db.prepare(`
    INSERT INTO events (
      seq, schema_version, event_id, commitment_id, event_type, actor_id,
      party_a_id, party_b_id, party_a_pub_key, party_b_pub_key,
      rule_version, payload_json, occurred_at, prev_hash, event_hash, created_at
    ) VALUES (?, '1.0.0', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const stmtInsertReceipt = db.prepare(`
    INSERT INTO receipts (
      event_id, schema_version, seq, commitment_id, event_type, event_hash, issued_at, recorder_pub_key,
      party_a_receipt_id, party_a_id, party_a_alg_id, party_a_payload_hash, party_a_signature,
      party_b_receipt_id, party_b_id, party_b_alg_id, party_b_payload_hash, party_b_signature
    ) VALUES (?, '1.0.0', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const stmtGetEventById = db.prepare('SELECT * FROM events WHERE event_id = ?');
  const stmtListEventsByCommitment = db.prepare('SELECT * FROM events WHERE commitment_id = ? ORDER BY seq ASC');
  const stmtListAllEvents = db.prepare('SELECT * FROM events ORDER BY seq ASC');
  const stmtListEventsRange = db.prepare('SELECT * FROM events WHERE seq >= ? ORDER BY seq ASC LIMIT ?');
  const stmtGetReceiptByEventId = db.prepare('SELECT * FROM receipts WHERE event_id = ?');
  const stmtGetBatchEventByEventId = db.prepare('SELECT * FROM batch_events WHERE event_id = ?');
  const stmtGetBatchById = db.prepare('SELECT * FROM batches WHERE batch_id = ?');
  const stmtListUnbatchedEvents = db.prepare(`
    SELECT e.*
    FROM events e
    LEFT JOIN batch_events be ON be.event_id = e.event_id
    WHERE be.event_id IS NULL
    ORDER BY e.seq ASC
  `);
  const stmtCountBatches = db.prepare('SELECT COUNT(*) AS cnt FROM batches');
  const stmtCountEvents = db.prepare('SELECT COUNT(*) AS cnt FROM events');
  const stmtCountUnbatched = db.prepare(`
    SELECT COUNT(*) AS cnt
    FROM events e
    LEFT JOIN batch_events be ON be.event_id = e.event_id
    WHERE be.event_id IS NULL
  `);
  const stmtInsertBatch = db.prepare(`
    INSERT INTO batches (
      batch_id, status, event_count, start_seq, end_seq, merkle_root,
      ots_mode, ots_status, ots_calendar_url, ots_proof_base64,
      bitcoin_block_height, ots_anchored_at, ots_file_path,
      root_alg_id, root_ed25519_sig, root_mldsa_sig, recorder_mldsa_pub_key_b64,
      reanchor_parent_batch_id, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const stmtListBatchedForReanchor = db.prepare(
    "SELECT * FROM batches WHERE status = 'batched' ORDER BY rowid ASC"
  );
  const stmtInsertBatchEvent = db.prepare(`
    INSERT INTO batch_events (
      event_id, seq, batch_id, merkle_root, leaf_hash, leaf_index, tree_size, siblings_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const stmtGetLatestBatchUpgrade = db.prepare(`
    SELECT * FROM batch_attestation_upgrades
    WHERE batch_id = ?
    ORDER BY upgrade_id DESC
    LIMIT 1
  `);
  const stmtInsertBatchUpgrade = db.prepare(`
    INSERT INTO batch_attestation_upgrades (
      batch_id, ots_status, ots_proof_base64, bitcoin_block_height, ots_anchored_at, ots_file_path, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?)
  `);

  // Startup integrity check (H-09b): verify event hash chain and append-only roots log
  {
    const existingEvents = stmtListAllEvents.all().map(rowToEvent);
    const startupChain = verifyEventChain(existingEvents);
    if (!startupChain.valid) {
      db.close();
      throw new RecorderError(
        `Event chain integrity check failed on startup: ${startupChain.errors.join('; ')}`,
        { statusCode: 500, errorCode: 'CHAIN_INTEGRITY_ERROR', details: startupChain }
      );
    }

    if (resolvedRootsFilePath && fs.existsSync(resolvedRootsFilePath)) {
      const content = fs.readFileSync(resolvedRootsFilePath, 'utf8');
      const lines = content.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length > 0);
      for (let i = 0; i < lines.length; i += 1) {
        let entry;
        try {
          entry = JSON.parse(lines[i]);
        } catch (err) {
          db.close();
          throw new RecorderError(
            `Corrupt JSON in roots file '${resolvedRootsFilePath}' at line ${i + 1}: ${err.message}`,
            { statusCode: 500, errorCode: 'CHAIN_INTEGRITY_ERROR' }
          );
        }
        if (!entry || entry.recorder_pub_key !== keyPair.publicKeyHex) {
          db.close();
          throw new RecorderError(
            `Roots file recorder_pub_key mismatch at line ${i + 1}`,
            { statusCode: 500, errorCode: 'CHAIN_INTEGRITY_ERROR', details: { line: i + 1 } }
          );
        }
        const batchRow = typeof entry.batch_id === 'string' ? stmtGetBatchById.get(entry.batch_id) : null;
        if (!batchRow || batchRow.merkle_root !== entry.merkle_root) {
          db.close();
          throw new RecorderError(
            `Roots file integrity mismatch for batch '${entry.batch_id}': missing or mismatched merkle_root in DB`,
            { statusCode: 500, errorCode: 'CHAIN_INTEGRITY_ERROR', details: { batch_id: entry.batch_id, line: i + 1 } }
          );
        }
        if (entry.root_signature !== undefined && entry.root_signature !== null) {
          if (
            typeof entry.root_signature !== 'object' ||
            (entry.root_alg_id !== undefined && entry.root_alg_id !== entry.root_signature.alg_id)
          ) {
            db.close();
            throw new RecorderError(
              `Roots file root_signature metadata mismatch at line ${i + 1}`,
              { statusCode: 500, errorCode: 'CHAIN_INTEGRITY_ERROR', details: { batch_id: entry.batch_id, line: i + 1 } }
            );
          }
          if (
            entry.root_signature.recorder_mldsa_pub_key_b64 &&
            entry.root_signature.recorder_mldsa_pub_key_b64 !== pqKeyPair.publicKeyBase64
          ) {
            db.close();
            throw new RecorderError(
              `Roots file recorder_mldsa_pub_key_b64 mismatch at line ${i + 1}`,
              { statusCode: 500, errorCode: 'CHAIN_INTEGRITY_ERROR', details: { batch_id: entry.batch_id, line: i + 1 } }
            );
          }
          const signPayload = computeBatchRootSignPayload({
            batch_id: entry.batch_id,
            merkle_root: entry.merkle_root,
            start_seq: entry.start_seq ?? batchRow.start_seq,
            end_seq: entry.end_seq ?? batchRow.end_seq,
            event_count: entry.event_count ?? batchRow.event_count,
            created_at: entry.created_at ?? batchRow.created_at,
          });
          const sigCheck = cryptoWrapper.verifyHybridBatchRoot({
            ed25519PublicKey: keyPair.publicKeyHex,
            mldsaPublicKey: pqKeyPair.publicKeyBase64,
            batchPayload: signPayload,
            rootSignature: entry.root_signature,
          });
          if (!sigCheck.valid) {
            db.close();
            throw new RecorderError(
              `Roots file hybrid root_signature verification failed at line ${i + 1}: ${sigCheck.errors.join('; ')}`,
              { statusCode: 500, errorCode: 'CHAIN_INTEGRITY_ERROR', details: { batch_id: entry.batch_id, line: i + 1 } }
            );
          }
        }
      }
    }
  }

  let closed = false;
  let schedulerTimer = null;
  let inFlightBatch = null;
  let noopCounter = 0;

  const maxEventTs = stmtMaxEventCreatedAt.get()?.max_ts || null;
  const maxBatchTs = stmtMaxBatchCreatedAt.get()?.max_ts || null;
  let initialFloorMs = null;
  for (const ts of [maxEventTs, maxBatchTs]) {
    if (ts) {
      const parsed = Date.parse(ts);
      if (Number.isFinite(parsed)) {
        initialFloorMs = initialFloorMs === null ? parsed : Math.max(initialFloorMs, parsed);
      }
    }
  }

  const activeClockGuard = clockGuard || createClockGuard({
    wallNowMs: typeof now === 'function' ? () => now() : undefined,
    monotonicNowNs: typeof monotonicNow === 'function' ? monotonicNow : undefined,
    maxBackwardJumpMs: clockMaxBackwardJumpMs,
    maxClockSkewMs: clockMaxSkewMs,
    enforceDrift: enforceClockDrift,
    initialHighWaterMs: initialFloorMs,
  });

  function maxIsoTimestamps(candidates) {
    let bestIso = null;
    let bestMs = -Infinity;
    for (const candidate of candidates) {
      if (!candidate) continue;
      const ms = Date.parse(candidate);
      if (Number.isFinite(ms) && ms > bestMs) {
        bestMs = ms;
        bestIso = candidate;
      }
    }
    return bestIso;
  }

  function ensureOpen() {
    if (closed) {
      throw new Error('Recorder is closed');
    }
  }

  /**
   * Append a behavioral event to the hash-chained SQLite log and immediately issue
   * dual-party Ed25519 signed receipts (with merkle_proof: null, ots_anchor: null until batched).
   */
  function appendEvent(request) {
    ensureOpen();
    validateEventCreateRequest(request);

    const lastBefore = stmtLastEvent.get();
    const nowDate = activeClockGuard.nowDate({
      minIso: lastBefore?.created_at || null,
      context: 'recorder.appendEvent',
    });
    const issuedAt = nowDate.toISOString();
    if (!allowOccurredAtSkew) {
      const claimedMs = Date.parse(request.occurred_at);
      const skewMs = Math.abs(nowDate.getTime() - claimedMs);
      if (skewMs > occurredAtSkewMs) {
        throw new RecorderError(
          `request.occurred_at (${request.occurred_at}) is outside allowed skew window of ${occurredAtSkewMs}ms`,
          {
            statusCode: 422,
            errorCode: 'OCCURRED_AT_OUT_OF_WINDOW',
            details: {
              occurred_at: request.occurred_at,
              server_time: issuedAt,
              skew_ms: skewMs,
              max_skew_ms: occurredAtSkewMs,
            },
          }
        );
      }
    }

    return withTransaction(db, () => {
      const last = stmtLastEvent.get();
      const seq = last ? last.seq + 1 : 1;
      const prevHash = last ? last.event_hash : GENESIS_PREV_HASH;
      const eventId = request.event_id || `evt_${String(seq).padStart(8, '0')}_${crypto.randomBytes(4).toString('hex')}`;

      const eventPayload = { ...request.payload };
      let occurredAt = request.occurred_at;
      if (!allowClientOccurredAt) {
        eventPayload.occurred_at_claimed = request.occurred_at;
        occurredAt = issuedAt;
      }

      const event = {
        schema_version: '1.0.0',
        event_id: eventId,
        seq,
        commitment_id: request.commitment_id,
        event_type: request.event_type,
        actor_id: request.actor_id,
        party_a_id: request.party_a_id,
        party_b_id: request.party_b_id,
        rule_version: request.rule_version,
        payload: eventPayload,
        occurred_at: occurredAt,
        prev_hash: prevHash,
        event_hash: '',
      };
      event.event_hash = computeEventHash(event);

      try {
        stmtInsertEvent.run(
          event.seq,
          event.event_id,
          event.commitment_id,
          event.event_type,
          event.actor_id,
          event.party_a_id,
          event.party_b_id,
          request.party_a_pub_key,
          request.party_b_pub_key,
          event.rule_version,
          JSON.stringify(event.payload),
          event.occurred_at,
          event.prev_hash,
          event.event_hash,
          issuedAt
        );
      } catch (err) {
        if (err && typeof err.message === 'string' && err.message.includes('UNIQUE constraint failed')) {
          throw new ConflictError(`Duplicate event_id '${eventId}'`, { event_id: eventId });
        }
        throw err;
      }

      const seqTag = String(seq).padStart(8, '0');
      const partyAReceipt = signPartyReceipt({
        privateKey: keyPair.privateKey,
        commitment_id: event.commitment_id,
        event_hash: event.event_hash,
        event_id: event.event_id,
        event_type: event.event_type,
        issued_at: issuedAt,
        party_id: event.party_a_id,
        receipt_id: `rcpt_${seqTag}_a`,
        role: 'party_a',
        seq: event.seq,
      });

      const partyBReceipt = signPartyReceipt({
        privateKey: keyPair.privateKey,
        commitment_id: event.commitment_id,
        event_hash: event.event_hash,
        event_id: event.event_id,
        event_type: event.event_type,
        issued_at: issuedAt,
        party_id: event.party_b_id,
        receipt_id: `rcpt_${seqTag}_b`,
        role: 'party_b',
        seq: event.seq,
      });

      stmtInsertReceipt.run(
        event.event_id,
        event.seq,
        event.commitment_id,
        event.event_type,
        event.event_hash,
        issuedAt,
        keyPair.publicKeyHex,
        partyAReceipt.receipt_id,
        partyAReceipt.party_id,
        partyAReceipt.alg_id,
        partyAReceipt.payload_hash,
        partyAReceipt.signature,
        partyBReceipt.receipt_id,
        partyBReceipt.party_id,
        partyBReceipt.alg_id,
        partyBReceipt.payload_hash,
        partyBReceipt.signature
      );

      const receipts = {
        schema_version: '1.0.0',
        event_id: event.event_id,
        seq: event.seq,
        commitment_id: event.commitment_id,
        event_type: event.event_type,
        event_hash: event.event_hash,
        issued_at: issuedAt,
        recorder_pub_key: keyPair.publicKeyHex,
        party_a_receipt: partyAReceipt,
        party_b_receipt: partyBReceipt,
        merkle_proof: null,
        ots_anchor: null,
      };

      return { event, receipts };
    });
  }

  function getEvent(eventId) {
    ensureOpen();
    return rowToEvent(stmtGetEventById.get(eventId));
  }

  function getReceipts(eventId) {
    ensureOpen();
    const receiptRow = stmtGetReceiptByEventId.get(eventId);
    if (!receiptRow) return null;
    const batchEventRow = stmtGetBatchEventByEventId.get(eventId);
    const batchRow = batchEventRow ? stmtGetBatchById.get(batchEventRow.batch_id) : null;
    const upgradeRow = batchRow ? stmtGetLatestBatchUpgrade.get(batchRow.batch_id) : null;
    return rowToReceiptBundle(receiptRow, batchEventRow, batchRow, upgradeRow);
  }

  function listEventsByCommitment(commitmentId) {
    ensureOpen();
    return stmtListEventsByCommitment.all(commitmentId).map(rowToEvent);
  }

  function listEvents({ fromSeq = 1, limit = 1000 } = {}) {
    ensureOpen();
    return stmtListEventsRange.all(fromSeq, limit).map(rowToEvent);
  }

  function getBatch(batchId) {
    ensureOpen();
    const batchRow = stmtGetBatchById.get(batchId);
    if (!batchRow) return null;
    const upgradeRow = stmtGetLatestBatchUpgrade.get(batchId);
    return rowToBatchSummary(batchRow, upgradeRow);
  }

  function signBatchRoot({ batchId, merkleRoot, startSeq, endSeq, eventCount, createdAt }) {
    const signPayload = computeBatchRootSignPayload({
      batch_id: batchId,
      merkle_root: merkleRoot,
      start_seq: startSeq,
      end_seq: endSeq,
      event_count: eventCount,
      created_at: createdAt,
    });
    const hybridSig = cryptoWrapper.signHybridBatchRoot({
      ed25519PrivateKey: keyPair.privateKey,
      mldsaPrivateKey: pqKeyPair.privateKey,
      batchPayload: signPayload,
    });
    return {
      alg_id: hybridSig.alg_id,
      crypto_version: hybridSig.crypto_version,
      ed25519_sig: hybridSig.ed25519_sig,
      mldsa_sig: hybridSig.mldsa_sig,
      recorder_mldsa_pub_key_b64: pqKeyPair.publicKeyBase64,
    };
  }

  /**
   * Batch all currently unbatched events into a domain-separated Merkle tree
   * and anchor the Merkle root via OpenTimestamps (mock_calendar, live, or testnet).
   */
  async function runBatch({ mode = otsMode, calendarUrl = null } = {}) {
    ensureOpen();
    if (inFlightBatch) {
      return inFlightBatch;
    }

    const task = (async () => {
      const unbatchedRows = stmtListUnbatchedEvents.all();
      const lastBatchRow = stmtLastBatch.get();
      const latestUnbatched = unbatchedRows.length > 0 ? unbatchedRows[unbatchedRows.length - 1] : null;
      const batchFloorIso = maxIsoTimestamps([
        lastBatchRow?.created_at || null,
        latestUnbatched?.created_at || null,
        !allowClientOccurredAt && !allowOccurredAtSkew ? latestUnbatched?.occurred_at || null : null,
      ]);
      const createdAt = activeClockGuard.nowIso({
        minIso: batchFloorIso,
        context: 'recorder.runBatch',
      });

      if (unbatchedRows.length === 0) {
        noopCounter += 1;
        return {
          batch_id: `batch_noop_${formatCompactUtc(new Date(createdAt))}_${String(noopCounter).padStart(4, '0')}`,
          status: 'empty_noop',
          event_count: 0,
          start_seq: null,
          end_seq: null,
          merkle_root: null,
          ots_anchor: null,
          root_signature: null,
          created_at: createdAt,
        };
      }

      const batchSeq = (stmtCountBatches.get().cnt || 0) + 1;
      const batchId = `batch_${formatCompactUtc(new Date(createdAt))}_${String(batchSeq).padStart(4, '0')}`;
      const eventHashes = unbatchedRows.map((r) => r.event_hash);
      const tree = buildMerkleTree(eventHashes, batchId);

      const { artifact, otsBytes } = await otsClient.anchor({
        batchId,
        merkleRoot: tree.merkle_root,
        mode,
        calendarUrl,
        anchoredAt: createdAt,
      });

      const otsFilePath = resolvedOtsDir ? path.join(resolvedOtsDir, `${batchId}.ots`) : null;

      const startSeq = unbatchedRows[0].seq;
      const endSeq = unbatchedRows[unbatchedRows.length - 1].seq;
      const rootSignature = signBatchRoot({
        batchId,
        merkleRoot: tree.merkle_root,
        startSeq,
        endSeq,
        eventCount: unbatchedRows.length,
        createdAt,
      });

      withTransaction(db, () => {
        stmtInsertBatch.run(
          batchId,
          'batched',
          unbatchedRows.length,
          startSeq,
          endSeq,
          tree.merkle_root,
          artifact.mode,
          artifact.status,
          artifact.calendar_url,
          artifact.ots_proof_base64,
          artifact.bitcoin_block_height,
          artifact.anchored_at,
          otsFilePath,
          rootSignature.alg_id,
          rootSignature.ed25519_sig,
          rootSignature.mldsa_sig,
          rootSignature.recorder_mldsa_pub_key_b64,
          null,
          createdAt
        );

        for (let i = 0; i < unbatchedRows.length; i += 1) {
          const evRow = unbatchedRows[i];
          const proof = tree.proofs[i];
          stmtInsertBatchEvent.run(
            evRow.event_id,
            evRow.seq,
            batchId,
            proof.merkle_root,
            proof.leaf_hash,
            proof.leaf_index,
            proof.tree_size,
            JSON.stringify(proof.siblings)
          );
        }
      });

      // H-17 & H-09(b): Write .ots artifact and append roots log ONLY AFTER DB transaction commits.
      if (resolvedOtsDir) {
        fs.mkdirSync(resolvedOtsDir, { recursive: true });
        fs.writeFileSync(otsFilePath, otsBytes);
      }

      if (resolvedRootsFilePath) {
        fs.mkdirSync(path.dirname(resolvedRootsFilePath), { recursive: true });
        const rootRecord = {
          batch_id: batchId,
          merkle_root: tree.merkle_root,
          start_seq: startSeq,
          end_seq: endSeq,
          event_count: unbatchedRows.length,
          recorder_pub_key: keyPair.publicKeyHex,
          root_alg_id: rootSignature.alg_id,
          root_signature: rootSignature,
          created_at: createdAt,
        };
        fs.appendFileSync(resolvedRootsFilePath, `${JSON.stringify(rootRecord)}\n`, { encoding: 'utf8' });
      }

      return {
        batch_id: batchId,
        status: 'batched',
        event_count: unbatchedRows.length,
        start_seq: startSeq,
        end_seq: endSeq,
        merkle_root: tree.merkle_root,
        ots_anchor: artifact,
        root_signature: rootSignature,
        created_at: createdAt,
      };
    })();

    inFlightBatch = task;
    try {
      return await task;
    } finally {
      inFlightBatch = null;
    }
  }

  /**
   * Re-anchor historical Merkle batch roots under the Recorder's current hybrid
   * (Ed25519 + ML-DSA-65) signature and a fresh OpenTimestamps attestation.
   * Append-only: writes new 'reanchored' batch records referencing reanchor_parent_batch_id.
   */
  async function reanchorBatchHistory({ mode = otsMode, calendarUrl = null, batchIds = null } = {}) {
    ensureOpen();
    let targetRows;
    if (batchIds !== null && batchIds !== undefined) {
      if (!Array.isArray(batchIds)) {
        throw new ValidationError('batchIds must be an array of batch_id strings');
      }
      targetRows = [];
      for (const id of batchIds) {
        if (typeof id !== 'string' || id.length === 0) {
          throw new ValidationError('Each batchId in batchIds must be a non-empty string');
        }
        const row = stmtGetBatchById.get(id);
        if (!row) {
          throw new NotFoundError(`Batch '${id}' not found`, { batch_id: id });
        }
        if (!row.merkle_root) {
          throw new ValidationError(`Batch '${id}' has no merkle_root to re-anchor`, { batch_id: id });
        }
        targetRows.push(row);
      }
    } else {
      targetRows = stmtListBatchedForReanchor.all();
    }

    const reanchored = [];
    for (const parentRow of targetRows) {
      const lastBatchRow = stmtLastBatch.get();
      const createdAt = activeClockGuard.nowIso({
        minIso: maxIsoTimestamps([lastBatchRow?.created_at || null, parentRow.created_at]),
        context: 'recorder.reanchorBatchHistory',
      });
      const batchSeq = (stmtCountBatches.get().cnt || 0) + 1;
      const reanchorBatchId = `reanchor_${formatCompactUtc(new Date(createdAt))}_${String(batchSeq).padStart(4, '0')}`;

      const { artifact, otsBytes } = await otsClient.anchor({
        batchId: reanchorBatchId,
        merkleRoot: parentRow.merkle_root,
        mode,
        calendarUrl,
        anchoredAt: createdAt,
      });

      const otsFilePath = resolvedOtsDir ? path.join(resolvedOtsDir, `${reanchorBatchId}.ots`) : null;
      const rootSignature = signBatchRoot({
        batchId: reanchorBatchId,
        merkleRoot: parentRow.merkle_root,
        startSeq: parentRow.start_seq,
        endSeq: parentRow.end_seq,
        eventCount: parentRow.event_count,
        createdAt,
      });

      withTransaction(db, () => {
        stmtInsertBatch.run(
          reanchorBatchId,
          'reanchored',
          parentRow.event_count,
          parentRow.start_seq,
          parentRow.end_seq,
          parentRow.merkle_root,
          artifact.mode,
          artifact.status,
          artifact.calendar_url,
          artifact.ots_proof_base64,
          artifact.bitcoin_block_height,
          artifact.anchored_at,
          otsFilePath,
          rootSignature.alg_id,
          rootSignature.ed25519_sig,
          rootSignature.mldsa_sig,
          rootSignature.recorder_mldsa_pub_key_b64,
          parentRow.batch_id,
          createdAt
        );
      });

      if (resolvedOtsDir) {
        fs.mkdirSync(resolvedOtsDir, { recursive: true });
        fs.writeFileSync(otsFilePath, otsBytes);
      }

      if (resolvedRootsFilePath) {
        fs.mkdirSync(path.dirname(resolvedRootsFilePath), { recursive: true });
        const rootRecord = {
          batch_id: reanchorBatchId,
          merkle_root: parentRow.merkle_root,
          start_seq: parentRow.start_seq,
          end_seq: parentRow.end_seq,
          event_count: parentRow.event_count,
          recorder_pub_key: keyPair.publicKeyHex,
          root_alg_id: rootSignature.alg_id,
          root_signature: rootSignature,
          reanchor_parent_batch_id: parentRow.batch_id,
          created_at: createdAt,
        };
        fs.appendFileSync(resolvedRootsFilePath, `${JSON.stringify(rootRecord)}\n`, { encoding: 'utf8' });
      }

      reanchored.push({
        batch_id: reanchorBatchId,
        status: 'reanchored',
        event_count: parentRow.event_count,
        start_seq: parentRow.start_seq,
        end_seq: parentRow.end_seq,
        merkle_root: parentRow.merkle_root,
        ots_anchor: artifact,
        root_signature: rootSignature,
        reanchor_parent_batch_id: parentRow.batch_id,
        created_at: createdAt,
      });
    }

    return {
      reanchored_count: reanchored.length,
      batches: reanchored,
    };
  }

  /**
   * Upgrade a pending batch's OTS proof by querying the OpenTimestamps calendar for Bitcoin
   * attestation operations and recording the upgraded proof in batch_attestation_upgrades.
   */
  async function upgradeBatch(batchId, { calendarUrl = null } = {}) {
    ensureOpen();
    const batchRow = stmtGetBatchById.get(batchId);
    if (!batchRow) {
      throw new NotFoundError(`Batch '${batchId}' not found`, { batch_id: batchId });
    }
    const latestUpgrade = stmtGetLatestBatchUpgrade.get(batchId);
    if ((latestUpgrade && latestUpgrade.ots_status === 'anchored') || batchRow.ots_status === 'anchored') {
      return { ...rowToBatchSummary(batchRow, latestUpgrade), upgraded: false };
    }
    if (batchRow.ots_mode === 'mock_calendar' || batchRow.ots_status === 'mock_anchored') {
      throw new ValidationError('Cannot upgrade mock_calendar batch to Bitcoin attestation', { batch_id: batchId });
    }

    const currentOtsBytes = Buffer.from(batchRow.ots_proof_base64, 'base64');
    const res = await otsClient.upgrade({ otsBytes: currentOtsBytes, calendarUrl });
    if (!res.upgraded || res.status !== 'anchored') {
      return { ...rowToBatchSummary(batchRow, latestUpgrade), upgraded: false };
    }

    const anchoredAt = activeClockGuard.nowIso({
      minIso: batchRow.created_at,
      context: 'recorder.upgradeBatch',
    });
    const otsProofBase64 = res.otsBytes.toString('base64');
    const otsFilePath = resolvedOtsDir ? path.join(resolvedOtsDir, `${batchId}.ots`) : null;

    withTransaction(db, () => {
      stmtInsertBatchUpgrade.run(
        batchId,
        'anchored',
        otsProofBase64,
        res.bitcoin_block_height,
        anchoredAt,
        otsFilePath,
        anchoredAt
      );
    });

    if (resolvedOtsDir) {
      fs.mkdirSync(resolvedOtsDir, { recursive: true });
      const tmpOtsPath = `${otsFilePath}.tmp.${process.pid}`;
      fs.writeFileSync(tmpOtsPath, res.otsBytes);
      fs.renameSync(tmpOtsPath, otsFilePath);
    }

    return { ...getBatch(batchId), upgraded: true };
  }

  function startBatchScheduler({
    intervalSeconds = batchIntervalSeconds,
    mode = otsMode,
    onBatch = null,
    onError = null,
  } = {}) {
    ensureOpen();
    if (schedulerTimer) {
      return;
    }
    if (typeof intervalSeconds !== 'number' || !Number.isFinite(intervalSeconds) || intervalSeconds <= 0) {
      throw new ValidationError('intervalSeconds must be a positive finite number');
    }
    schedulerTimer = setInterval(() => {
      runBatch({ mode })
        .then((summary) => {
          if (onBatch) onBatch(summary);
        })
        .catch((err) => {
          if (onError) onError(err);
        });
    }, intervalSeconds * 1000);
    if (typeof schedulerTimer.unref === 'function') {
      schedulerTimer.unref();
    }
  }

  function stopBatchScheduler() {
    if (schedulerTimer) {
      clearInterval(schedulerTimer);
      schedulerTimer = null;
    }
  }

  function verifyChain() {
    ensureOpen();
    const events = stmtListAllEvents.all().map(rowToEvent);
    return verifyEventChain(events);
  }

  function getStatus() {
    ensureOpen();
    const clockProbe = activeClockGuard.probe({ context: 'recorder.health' });
    return {
      status: clockProbe.ok ? 'ok' : 'degraded',
      recorder_pub_key: keyPair.publicKeyHex,
      recorder_pq_pub_key: pqKeyPair.publicKeyBase64,
      event_count: stmtCountEvents.get().cnt,
      unbatched_count: stmtCountUnbatched.get().cnt,
      batch_count: stmtCountBatches.get().cnt,
      ots_mode: otsMode,
      batch_interval_seconds: batchIntervalSeconds,
      scheduler_running: schedulerTimer !== null,
      clock_status: clockProbe.ok ? 'ok' : clockProbe.error_code,
    };
  }

  function close() {
    if (!closed) {
      stopBatchScheduler();
      db.close();
      closed = true;
    }
  }

  return {
    recorderPubKey: keyPair.publicKeyHex,
    recorderPqPubKey: pqKeyPair.publicKeyBase64,
    appendEvent,
    getEvent,
    getReceipts,
    listEventsByCommitment,
    listEvents,
    runBatch,
    reanchorBatchHistory,
    upgradeBatch,
    getBatch,
    startBatchScheduler,
    stopBatchScheduler,
    verifyReceiptBundle,
    verifyChain,
    getStatus,
    clockGuard: activeClockGuard,
    close,
    // Exposed for diagnostics/tamper-resistance tests
    _db: db,
  };
}

module.exports = {
  createRecorder,
};
