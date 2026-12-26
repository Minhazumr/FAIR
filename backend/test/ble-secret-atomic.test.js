'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { createApp } = require('../src/app');

test('BLE challenge secret is written atomically, 0600, no tmp litter, stable on reload', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-ble-secret-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const dbPath = path.join(dir, 'fair.db');

  const app = createApp({ dbPath, useMockRecorder: true });
  app.close();

  const secretPath = path.join(dir, 'ble-challenge-secret.key');
  const first = fs.readFileSync(secretPath, 'utf8');
  assert.match(first, /^[0-9a-f]{64}\n$/);
  assert.equal(fs.statSync(secretPath).mode & 0o777, 0o600);
  assert.deepEqual(fs.readdirSync(dir).filter((f) => f.includes('.tmp.')), []);

  const app2 = createApp({ dbPath, useMockRecorder: true });
  app2.close();
  assert.equal(fs.readFileSync(secretPath, 'utf8'), first);
});
