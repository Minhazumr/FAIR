'use strict';

/**
 * 400-line cap gate (joint fix order (c), Chats rows 1320-1326).
 *
 * Ratchet mode (default, used in CI): files already over the cap are
 * listed in line-cap-baseline.json with their line count at adoption.
 * The gate fails when a file not in the baseline exceeds the cap, or
 * a baselined file grows past its baseline count. Baselined files may
 * only shrink; when one reaches the cap its baseline entry must be
 * removed in the same change (the gate reports it as stale). This
 * stops new violations today without making CI red on the 22 legacy
 * violators, which are split on touch in the order recorded in the
 * baseline file.
 *
 * Strict mode (--strict): fails on every file over the cap, baseline
 * ignored. Use it to measure remaining legacy debt.
 *
 * There is deliberately no --update-baseline flag: raising a baseline
 * count is exactly the growth this gate exists to block, so baseline
 * edits go through review like any other change.
 */

const fs = require('node:fs');
const path = require('node:path');

const SKIP_DIRS = new Set(['node_modules', '.git']);

function countLines(content) {
  if (content === '') return 0;
  const lines = content.split('\n').length;
  return content.endsWith('\n') ? lines - 1 : lines;
}

function collectJsFiles(rootDir, dir = rootDir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) collectJsFiles(rootDir, path.join(dir, entry.name), out);
    } else if (entry.isFile() && entry.name.endsWith('.js')) {
      out.push(path.relative(rootDir, path.join(dir, entry.name)).split(path.sep).join('/'));
    }
  }
  return out;
}

/**
 * Pure evaluation, exported for tests.
 * counts: { relPath: lines }, baseline: { cap, files: { relPath: lines } }
 */
function evaluate(counts, baseline, { strict = false } = {}) {
  const cap = baseline.cap;
  const failures = [];
  const stale = [];
  for (const [file, lines] of Object.entries(counts)) {
    if (lines <= cap) {
      if (file in baseline.files) stale.push({ file, lines, reason: 'at-or-under-cap' });
      continue;
    }
    if (strict) {
      failures.push({ file, lines, reason: 'over-cap-strict' });
    } else if (!(file in baseline.files)) {
      failures.push({ file, lines, reason: 'new-over-cap' });
    } else if (lines > baseline.files[file]) {
      failures.push({ file, lines, baseline: baseline.files[file], reason: 'grew-past-baseline' });
    }
  }
  for (const file of Object.keys(baseline.files)) {
    if (!(file in counts)) stale.push({ file, lines: 0, reason: 'missing-file' });
  }
  const byLinesDesc = (a, b) => b.lines - a.lines || a.file.localeCompare(b.file);
  failures.sort(byLinesDesc);
  stale.sort(byLinesDesc);
  const violators = Object.entries(counts)
    .filter(([, lines]) => lines > cap)
    .map(([file, lines]) => ({ file, lines, baseline: baseline.files[file] ?? null }))
    .sort(byLinesDesc);
  return { cap, failures, stale, violators };
}

function main(argv = process.argv.slice(2)) {
  const strict = argv.includes('--strict');
  const rootArg = argv.find((a) => !a.startsWith('--'));
  const rootDir = rootArg ? path.resolve(rootArg) : path.resolve(__dirname, '..');
  const baseline = JSON.parse(
    fs.readFileSync(path.join(__dirname, 'line-cap-baseline.json'), 'utf8'),
  );
  const counts = {};
  for (const file of collectJsFiles(rootDir)) {
    counts[file] = countLines(fs.readFileSync(path.join(rootDir, file), 'utf8'));
  }
  const { cap, failures, stale, violators } = evaluate(counts, baseline, { strict });

  console.log(`line-cap: cap=${cap} mode=${strict ? 'strict' : 'ratchet'} files=${Object.keys(counts).length} over-cap=${violators.length}`);
  for (const v of violators) {
    console.log(`  over-cap ${v.lines} ${v.file}${v.baseline === null ? ' (no baseline)' : ` (baseline ${v.baseline})`}`);
  }
  for (const s of stale) {
    console.log(`  stale-baseline ${s.file}: ${s.reason} - remove its baseline entry`);
  }
  if (failures.length > 0 || stale.length > 0) {
    for (const f of failures) {
      console.error(`FAIL ${f.reason}: ${f.file} is ${f.lines} lines (cap ${cap}${f.baseline ? `, baseline ${f.baseline}` : ''}) - split it, do not raise the baseline`);
    }
    process.exitCode = 1;
    return;
  }
  console.log('line-cap: PASS (no new or growing violators)');
}

if (require.main === module) main();

module.exports = { countLines, collectJsFiles, evaluate };
