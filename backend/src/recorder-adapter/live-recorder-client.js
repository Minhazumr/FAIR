'use strict';

const path = require('node:path');
const {
  createRecorder,
  verifyReceiptBundle,
  RecorderError,
} = require('../../../recorder/src');
const {
  AppError,
  BadRequestError,
  ConflictError,
  ForbiddenError,
  NotFoundError,
  ServiceUnavailableError,
  UnprocessableError,
} = require('../common/errors');
const { isPlainObject } = require('../common/validation');

function mapRecorderError(err) {
  if (err instanceof AppError) {
    return err;
  }
  if (err instanceof RecorderError) {
    if (err.statusCode === 400) {
      return new BadRequestError(err.errorCode || 'VALIDATION_ERROR', err.message, err.details);
    }
    if (err.statusCode === 403) {
      return new ForbiddenError(err.errorCode || 'FORBIDDEN', err.message, err.details);
    }
    if (err.statusCode === 404) {
      return new NotFoundError(err.errorCode || 'NOT_FOUND', err.message, err.details);
    }
    if (err.statusCode === 409) {
      return new ConflictError(err.errorCode || 'CONFLICT', err.message, err.details);
    }
    if (err.statusCode === 422) {
      return new UnprocessableError(err.errorCode || 'UNPROCESSABLE', err.message, err.details);
    }
    if (err.statusCode === 503) {
      return new ServiceUnavailableError(err.errorCode || 'SERVICE_UNAVAILABLE', err.message, err.details);
    }
    return new AppError(
      err.statusCode || 500,
      err.errorCode || 'RECORDER_ERROR',
      err.message,
      err.details
    );
  }
  return err;
}

/**
 * Live RecorderClient adapter wrapping recorder/src (`createRecorder` and `verifyReceiptBundle`).
 */
class LiveRecorderClient {
  /**
   * @param {{
   *   dbPath?: string,
   *   otsMode?: 'mock_calendar'|'live'|'testnet',
   *   otsDir?: string|null,
   *   batchIntervalSeconds?: number,
   *   keyPath?: string|null,
   *   keySeed?: string|Buffer,
   *   pqKeyPath?: string|null,
   *   pqKeySeed?: string|Buffer,
   *   otsCalendarUrl?: string|null,
   *   otsTransport?: Function|null,
   *   otsTimeoutMs?: number,
   *   allowMockOts?: boolean,
   *   allowedCalendarUrls?: string[]|null,
   *   allowClientOccurredAt?: boolean,
   *   allowOccurredAtSkew?: boolean,
   *   occurredAtSkewMs?: number,
   *   recorderPubKey?: string,
   *   recorderPqPubKey?: string,
   *   startScheduler?: boolean
   * }} [options]
   */
  constructor(options = {}) {
    const dataDir = path.resolve(__dirname, '..', '..', 'data');
    const dbPath = options.dbPath ?? path.join(dataDir, 'recorder.db');
    const otsMode = options.otsMode ?? 'testnet';
    const otsDir =
      options.otsDir !== undefined
        ? options.otsDir
        : dbPath === ':memory:'
          ? null
          : path.join(path.dirname(dbPath), 'ots');
    const batchIntervalSeconds = options.batchIntervalSeconds ?? 3600;

    try {
      this.recorder = createRecorder({
        dbPath,
        otsMode,
        otsDir,
        batchIntervalSeconds,
        keyPath: options.keyPath,
        keySeed: options.keySeed,
        pqKeyPath: options.pqKeyPath,
        pqKeySeed: options.pqKeySeed,
        otsCalendarUrl: options.otsCalendarUrl ?? null,
        otsTransport: options.otsTransport ?? null,
        otsTimeoutMs: options.otsTimeoutMs ?? 10000,
        allowMockOts: options.allowMockOts === true,
        allowedCalendarUrls: options.allowedCalendarUrls ?? null,
        allowClientOccurredAt: options.allowClientOccurredAt === true,
        allowOccurredAtSkew: options.allowOccurredAtSkew === true,
        ...(options.occurredAtSkewMs !== undefined
          ? { occurredAtSkewMs: options.occurredAtSkewMs }
          : {}),
        ...(options.now !== undefined ? { now: options.now } : {}),
        ...(options.monotonicNow !== undefined ? { monotonicNow: options.monotonicNow } : {}),
        ...(options.clockGuard !== undefined ? { clockGuard: options.clockGuard } : {}),
        ...(options.clockMaxBackwardJumpMs !== undefined
          ? { clockMaxBackwardJumpMs: options.clockMaxBackwardJumpMs }
          : {}),
        ...(options.clockMaxSkewMs !== undefined
          ? { clockMaxSkewMs: options.clockMaxSkewMs }
          : {}),
        ...(options.enforceClockDrift !== undefined
          ? { enforceClockDrift: options.enforceClockDrift }
          : {}),
      });
    } catch (err) {
      throw mapRecorderError(err);
    }

    if (
      options.recorderPubKey !== undefined &&
      options.recorderPubKey !== null &&
      options.recorderPubKey !== ''
    ) {
      if (options.recorderPubKey !== this.recorder.recorderPubKey) {
        this.recorder.close();
        throw new Error(
          `Pinned recorderPubKey (${options.recorderPubKey}) does not match recorder key (${this.recorder.recorderPubKey})`
        );
      }
    }
    this.pinnedRecorderPubKey = options.recorderPubKey || this.recorder.recorderPubKey;

    if (
      options.recorderPqPubKey !== undefined &&
      options.recorderPqPubKey !== null &&
      options.recorderPqPubKey !== ''
    ) {
      if (options.recorderPqPubKey !== this.recorder.recorderPqPubKey) {
        this.recorder.close();
        throw new Error(
          `Pinned recorderPqPubKey does not match recorder PQ key`
        );
      }
    }
    this.pinnedRecorderPqPubKey = options.recorderPqPubKey || this.recorder.recorderPqPubKey;

    if (options.startScheduler) {
      this.recorder.startBatchScheduler({ intervalSeconds: batchIntervalSeconds, mode: otsMode });
    }
  }

  /**
   * @param {object} req
   * @returns {{ event: object, receipts: object }}
   */
  appendEvent(req) {
    try {
      return this.recorder.appendEvent(req);
    } catch (err) {
      throw mapRecorderError(err);
    }
  }

  /**
   * @param {string} eventId
   * @returns {object}
   */
  getEventReceipts(eventId) {
    try {
      const receipts = this.recorder.getReceipts(eventId);
      if (!receipts) {
        throw new NotFoundError('EVENT_NOT_FOUND', `Recorder event '${eventId}' not found`);
      }
      return receipts;
    } catch (err) {
      throw mapRecorderError(err);
    }
  }

  /**
   * @param {string} commitmentId
   * @returns {object[]}
   */
  listCommitmentEvents(commitmentId) {
    try {
      return this.recorder.listEventsByCommitment(commitmentId);
    } catch (err) {
      throw mapRecorderError(err);
    }
  }

  /**
   * @param {{ mode?: 'live'|'testnet'|'mock_calendar' }} [options]
   * @returns {Promise<object>}
   */
  async runBatch(options = {}) {
    if (options && ('calendarUrl' in options || 'calendar_url' in options)) {
      throw new BadRequestError(
        'UNKNOWN_FIELD',
        'calendarUrl override is not allowed in runBatch'
      );
    }
    if (options && options.mode !== undefined) {
      if (!['live', 'testnet', 'mock_calendar'].includes(options.mode)) {
        throw new BadRequestError(
          'INVALID_OTS_MODE',
          'mode must be live, testnet, or mock_calendar'
        );
      }
    }
    try {
      const batchOpts = options && options.mode !== undefined ? { mode: options.mode } : {};
      return await this.recorder.runBatch(batchOpts);
    } catch (err) {
      throw mapRecorderError(err);
    }
  }

  /**
   * @param {string} batchId
   * @returns {Promise<object>}
   */
  async upgradeBatch(batchId) {
    try {
      return await this.recorder.upgradeBatch(batchId);
    } catch (err) {
      throw mapRecorderError(err);
    }
  }

  /**
   * @returns {string}
   */
  getRecorderPubKey() {
    return this.pinnedRecorderPubKey;
  }

  /**
   * @returns {string}
   */
  getRecorderPqPubKey() {
    return this.pinnedRecorderPqPubKey;
  }

  /**
   * @param {{ mode?: 'live'|'testnet'|'mock_calendar', batchIds?: string[]|null }} [options]
   * @returns {Promise<object>}
   */
  async reanchorBatchHistory(options = {}) {
    try {
      return await this.recorder.reanchorBatchHistory(options);
    } catch (err) {
      throw mapRecorderError(err);
    }
  }

  /**
   * @param {string} batchId
   * @returns {object}
   */
  getBatch(batchId) {
    try {
      const batch = this.recorder.getBatch(batchId);
      if (!batch) {
        throw new NotFoundError('BATCH_NOT_FOUND', `Batch '${batchId}' not found`);
      }
      return batch;
    } catch (err) {
      throw mapRecorderError(err);
    }
  }

  /**
   * @param {object} bundle
   * @param {{ requireBatched?: boolean, requireAnchored?: boolean, expectedRecorderPubKey?: string }} [verifyOptions]
   * @returns {object}
   */
  verifyBundle(bundle, verifyOptions = {}) {
    if (!isPlainObject(bundle)) {
      throw new BadRequestError('INVALID_PAYLOAD', 'ReceiptProofBundle must be a JSON object');
    }
    try {
      return verifyReceiptBundle(bundle, {
        expectedRecorderPubKey:
          verifyOptions?.expectedRecorderPubKey ?? this.pinnedRecorderPubKey,
        requireBatched: Boolean(verifyOptions?.requireBatched),
        requireAnchored: Boolean(verifyOptions?.requireAnchored),
      });
    } catch (err) {
      throw mapRecorderError(err);
    }
  }

  /**
   * @returns {object}
   */
  health() {
    try {
      return this.recorder.getStatus();
    } catch (err) {
      return {
        status: 'degraded',
        ots_mode: 'unknown',
        error: err && err.message ? err.message : 'Recorder unavailable',
      };
    }
  }

  /**
   * Cleanly close the underlying Recorder SQLite database and batch scheduler.
   */
  close() {
    this.recorder.close();
  }
}

module.exports = {
  LiveRecorderClient,
};
