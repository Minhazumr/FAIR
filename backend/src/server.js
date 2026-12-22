'use strict';

const http = require('node:http');
const path = require('node:path');
const { createApp } = require('./app');

function parseAllowlistEnv(raw) {
  if (!raw || typeof raw !== 'string') {
    return undefined;
  }
  const items = raw
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  return items.length > 0 ? items : undefined;
}

function startServer(options = {}) {
  const dataDir = path.join(__dirname, '..', 'data');
  const port = options.port ?? Number(process.env.PORT || 8080);
  const host = options.host ?? (process.env.HOST || '127.0.0.1');
  const dbPath =
    options.dbPath ?? (process.env.FAIR_DB_PATH || path.join(dataDir, 'fair.db'));

  const derivedRecorderDbPath =
    dbPath === ':memory:' ? ':memory:' : path.join(path.dirname(dbPath), 'recorder.db');
  const recorderDbPath =
    options.recorderDbPath ?? (process.env.FAIR_RECORDER_DB_PATH || derivedRecorderDbPath);

  const derivedOtsDir =
    recorderDbPath === ':memory:' ? null : path.join(path.dirname(recorderDbPath), 'ots');
  const otsDir =
    options.otsDir !== undefined
      ? options.otsDir
      : process.env.FAIR_OTS_DIR || derivedOtsDir;

  const otsMode = options.otsMode ?? (process.env.FAIR_OTS_MODE || 'testnet');
  const allowMockOts =
    options.allowMockOts ?? process.env.FAIR_ALLOW_MOCK_OTS === 'true';
  const allowedCalendarUrls =
    options.allowedCalendarUrls ?? parseAllowlistEnv(process.env.FAIR_OTS_CALENDAR_ALLOWLIST);
  const recorderPubKey =
    options.recorderPubKey ?? (process.env.FAIR_RECORDER_PUB_KEY || undefined);
  const bleChallengeSecret =
    options.bleChallengeSecret ?? (process.env.FAIR_BLE_CHALLENGE_SECRET || undefined);
  const freezeDefaultRules =
    options.freezeDefaultRules ?? process.env.FAIR_FREEZE_DEFAULT_RULES !== 'false';
  const pinTimestampSkewSeconds =
    options.pinTimestampSkewSeconds ??
    (process.env.FAIR_PIN_TIMESTAMP_SKEW_SECONDS !== undefined
      ? Number(process.env.FAIR_PIN_TIMESTAMP_SKEW_SECONDS)
      : 300);

  const batchIntervalSeconds =
    options.batchIntervalSeconds ??
    (process.env.FAIR_BATCH_INTERVAL_SECONDS
      ? Number(process.env.FAIR_BATCH_INTERVAL_SECONDS)
      : 3600);
  const testClockOverride =
    options.testClockOverride ?? process.env.FAIR_TEST_CLOCK_OVERRIDE === 'true';

  const apiKeys = options.apiKeys ?? {
    client: process.env.FAIR_CLIENT_API_KEYS,
    service: process.env.FAIR_SERVICE_API_KEYS,
    admin: process.env.FAIR_ADMIN_API_KEYS,
  };
  const rateLimitMax =
    options.rateLimitMax ??
    (process.env.FAIR_RATE_LIMIT_MAX !== undefined
      ? Number(process.env.FAIR_RATE_LIMIT_MAX)
      : 120);
  const rateLimitWindowMs =
    options.rateLimitWindowMs ??
    (process.env.FAIR_RATE_LIMIT_WINDOW_MS !== undefined
      ? Number(process.env.FAIR_RATE_LIMIT_WINDOW_MS)
      : 60000);
  const clockMaxBackwardJumpMs =
    options.clockMaxBackwardJumpMs ??
    (process.env.FAIR_CLOCK_MAX_BACKWARD_JUMP_MS !== undefined
      ? Number(process.env.FAIR_CLOCK_MAX_BACKWARD_JUMP_MS)
      : undefined);
  const clockMaxSkewMs =
    options.clockMaxSkewMs ??
    (process.env.FAIR_CLOCK_MAX_SKEW_MS !== undefined
      ? Number(process.env.FAIR_CLOCK_MAX_SKEW_MS)
      : undefined);

  const app = createApp({
    dbPath,
    recorderClient: options.recorderClient,
    useMockRecorder: options.useMockRecorder,
    recorderDbPath,
    otsMode,
    otsDir,
    allowMockOts,
    allowedCalendarUrls,
    recorderPubKey,
    bleChallengeSecret,
    freezeDefaultRules,
    pinTimestampSkewSeconds,
    batchIntervalSeconds,
    recorderKeyPath: options.recorderKeyPath,
    recorderKeySeed: options.recorderKeySeed,
    startBatchScheduler: options.startBatchScheduler,
    testClockOverride,
    allowClientOccurredAt: options.allowClientOccurredAt,
    allowOccurredAtSkew: options.allowOccurredAtSkew,
    anchorMeetingRadiusMeters: options.anchorMeetingRadiusMeters,
    bleChallengeAdapter: options.bleChallengeAdapter,
    seedDefaultRules: options.seedDefaultRules,
    apiKeys,
    rateLimitMax,
    rateLimitWindowMs,
    wallNowMs: options.wallNowMs,
    recorderNow: options.recorderNow,
    monotonicNowNs: options.monotonicNowNs,
    clockMaxBackwardJumpMs,
    clockMaxSkewMs,
    enforceClockDrift: options.enforceClockDrift,
  });

  const server = http.createServer(app.handler);

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      resolve({
        server,
        app,
        address: server.address(),
        close: () =>
          new Promise((resClose) => {
            server.close(() => {
              app.close();
              resClose();
            });
          }),
      });
    });
  });
}

if (require.main === module) {
  startServer()
    .then(({ address }) => {
      const boundPort = typeof address === 'object' && address ? address.port : address;
      console.log(`FAIR Core API listening on port ${boundPort}`);
    })
    .catch((err) => {
      console.error('Failed to start FAIR Core API:', err);
      process.exit(1);
    });
}

module.exports = {
  startServer,
};
