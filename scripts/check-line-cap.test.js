'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { countLines, evaluate } = require('./check-line-cap');

const baseline = { cap: 400, files: { 'src/legacy.js': 500 } };

test('countLines matches wc -l on trailing-newline files', () => {
  assert.equal(countLines(''), 0);
  assert.equal(countLines('a\n'), 1);
  assert.equal(countLines('a\nb\n'), 2);
  assert.equal(countLines('a\nb'), 2);
});

test('ratchet passes baselined violator at or below baseline', () => {
  assert.equal(evaluate({ 'src/legacy.js': 500 }, baseline).failures.length, 0);
  assert.equal(evaluate({ 'src/legacy.js': 450 }, baseline).failures.length, 0);
  assert.equal(evaluate({ 'src/small.js': 400 }, baseline).failures.length, 0);
});

test('ratchet fails new over-cap file and growth past baseline', () => {
  const fresh = evaluate({ 'src/new.js': 401 }, baseline);
  assert.deepEqual(fresh.failures.map((f) => f.reason), ['new-over-cap']);
  const grew = evaluate({ 'src/legacy.js': 501 }, baseline);
  assert.deepEqual(grew.failures.map((f) => f.reason), ['grew-past-baseline']);
});

test('strict fails every over-cap file, baseline ignored', () => {
  const r = evaluate({ 'src/legacy.js': 450, 'src/small.js': 10 }, baseline, { strict: true });
  assert.deepEqual(r.failures.map((f) => f.file), ['src/legacy.js']);
});

test('stale baseline entries are reported', () => {
  const shrunk = evaluate({ 'src/legacy.js': 399 }, baseline);
  assert.deepEqual(shrunk.stale.map((s) => s.reason), ['at-or-under-cap']);
  const gone = evaluate({}, baseline);
  assert.deepEqual(gone.stale.map((s) => s.reason), ['missing-file']);
});
