'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

/**
 * Crash-safe file writes for recorder artifacts (joint fix order (a),
 * Chats rows 1320-1323). Replaces bare writeFileSync/appendFileSync,
 * which can leave a torn .ots file or a torn final roots-log line if
 * the process or host dies mid-write.
 */

function fsyncDirSync(dir) {
  let fd;
  try {
    fd = fs.openSync(dir, 'r');
    fs.fsyncSync(fd);
  } catch (err) {
    // Directory fsync is unsupported on some platforms/filesystems;
    // the file fsync + atomic rename still hold there.
    if (!err || !['EINVAL', 'ENOTSUP', 'EISDIR', 'EPERM'].includes(err.code)) {
      throw err;
    }
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function writeAllSync(fd, buffer) {
  let offset = 0;
  while (offset < buffer.length) {
    offset += fs.writeSync(fd, buffer, offset, buffer.length - offset);
  }
}

/**
 * Write `data` to `filePath` atomically: unique tmp file in the same
 * directory (pid + random nonce, never a predictable shared name),
 * fsync, rename over the target, fsync the directory. Readers only
 * ever see the old or the new complete file.
 */
function writeFileAtomicSync(filePath, data, { mode = 0o644 } = {}) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const buffer = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
  const tmpPath = `${filePath}.tmp.${process.pid}.${crypto.randomBytes(8).toString('hex')}`;
  let fd;
  try {
    fd = fs.openSync(tmpPath, 'wx', mode);
    writeAllSync(fd, buffer);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(tmpPath, filePath);
    fsyncDirSync(dir);
  } catch (err) {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* already failing */ }
    }
    try { fs.unlinkSync(tmpPath); } catch { /* tmp may not exist */ }
    throw err;
  }
}

/**
 * Append one line and fsync before returning, so a returned batch is
 * durable in the roots log. The whole line is written in a single
 * write loop on an O_APPEND descriptor; a crash mid-append can still
 * tear the final line (append cannot be made atomic), but fsync
 * bounds the loss to that in-flight record, whose batch is already
 * committed in SQLite and re-derivable.
 */
function appendLineFsyncSync(filePath, line) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const buffer = Buffer.from(line.endsWith('\n') ? line : `${line}\n`, 'utf8');
  const fd = fs.openSync(filePath, 'a', 0o644);
  try {
    writeAllSync(fd, buffer);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fsyncDirSync(dir);
}

module.exports = { writeFileAtomicSync, appendLineFsyncSync };
