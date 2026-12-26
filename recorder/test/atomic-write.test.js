'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { appendLineFsyncSync, writeFileAtomicSync } = require('../src/atomic-write');

function tmpDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fair-atomic-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('writeFileAtomicSync creates, overwrites, leaves no tmp file', (t) => {
  const dir = tmpDir(t);
  const file = path.join(dir, 'sub', 'batch.ots');
  writeFileAtomicSync(file, Buffer.from([1, 2, 3]));
  assert.deepEqual([...fs.readFileSync(file)], [1, 2, 3]);
  writeFileAtomicSync(file, Buffer.from([9]));
  assert.deepEqual([...fs.readFileSync(file)], [9]);
  assert.deepEqual(fs.readdirSync(path.dirname(file)), ['batch.ots']);
});

test('writeFileAtomicSync failure leaves previous file intact, no tmp litter', (t) => {
  const dir = tmpDir(t);
  const file = path.join(dir, 'batch.ots');
  writeFileAtomicSync(file, 'original');
  // A directory at the target path makes rename fail after tmp write.
  const blocked = path.join(dir, 'blocked.ots');
  fs.mkdirSync(blocked);
  assert.throws(() => writeFileAtomicSync(blocked, 'new'));
  assert.equal(fs.readFileSync(file, 'utf8'), 'original');
  assert.deepEqual(fs.readdirSync(dir).sort(), ['batch.ots', 'blocked.ots']);
});

test('appendLineFsyncSync appends whole lines in order', (t) => {
  const dir = tmpDir(t);
  const file = path.join(dir, 'roots.jsonl');
  appendLineFsyncSync(file, '{"batch_id":"a"}');
  appendLineFsyncSync(file, '{"batch_id":"b"}\n');
  assert.equal(fs.readFileSync(file, 'utf8'), '{"batch_id":"a"}\n{"batch_id":"b"}\n');
});

test('loadOrCreateKeyPair persists key file atomically, 0600, no tmp litter', (t) => {
  const { loadOrCreateKeyPair } = require('../src/crypto');
  const dir = tmpDir(t);
  const keyPath = path.join(dir, 'keys', 'recorder-key.json');
  const first = loadOrCreateKeyPair({ keyPath });
  assert.equal(fs.statSync(keyPath).mode & 0o777, 0o600);
  assert.deepEqual(fs.readdirSync(path.dirname(keyPath)), ['recorder-key.json']);
  const second = loadOrCreateKeyPair({ keyPath });
  assert.equal(second.publicKeyHex, first.publicKeyHex);
});
