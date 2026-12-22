'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const { URL } = require('node:url');
const { sha256Bytes, parseSha256Prefixed } = require('./canonical');
const { RecorderError, ValidationError } = require('./errors');

// Official OpenTimestamps .ots binary header (31 bytes):
// \x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94
const OTS_MAGIC_HEADER = Buffer.from(
  '004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294',
  'hex'
);

const OTS_VERSION = 0x01;
const OTS_OP_SHA1 = 0x02;
const OTS_OP_RIPEMD160 = 0x03;
const OTS_OP_SHA256 = 0x08;
const OTS_OP_PREPEND = 0xf0;
const OTS_OP_APPEND = 0xf1;
const OTS_OP_REVERSE = 0xf2;
const OTS_OP_HEXLIFY = 0xf3;
const OTS_TAG_ATTESTATION = 0x00;
const OTS_TAG_FORK = 0xff;
const OTS_PENDING_ATTESTATION_MAGIC = Buffer.from('83dfe30d2ef90c8e', 'hex');
const OTS_BITCOIN_ATTESTATION_MAGIC = Buffer.from('0588960d73d71901', 'hex');

const DEFAULT_CALENDARS = {
  mock_calendar: 'mock://local-ots-calendar',
  live: 'https://a.pool.opentimestamps.org',
  testnet: 'https://testnet.calendar.opentimestamps.org',
};

function normalizeCalendarUrl(url) {
  return url.trim().replace(/\/+$/, '');
}

function buildAllowedCalendarUrls({ allowedCalendarUrls = null, calendarUrl = null } = {}) {
  const allowed = new Set(Object.values(DEFAULT_CALENDARS).map(normalizeCalendarUrl));
  const envList = process.env.FAIR_OTS_CALENDAR_ALLOWLIST;
  if (typeof envList === 'string' && envList.trim().length > 0) {
    for (const entry of envList.split(',')) {
      const trimmed = entry.trim();
      if (trimmed.length > 0) {
        allowed.add(normalizeCalendarUrl(trimmed));
      }
    }
  }
  if (allowedCalendarUrls) {
    for (const entry of allowedCalendarUrls) {
      if (typeof entry === 'string' && entry.trim().length > 0) {
        allowed.add(normalizeCalendarUrl(entry));
      }
    }
  }
  if (typeof calendarUrl === 'string' && calendarUrl.trim().length > 0) {
    allowed.add(normalizeCalendarUrl(calendarUrl));
  }
  return allowed;
}

function assertAllowedCalendarUrl(url, allowedSet) {
  if (typeof url !== 'string' || url.trim().length === 0) {
    throw new RecorderError('Calendar URL must be a non-empty string', {
      statusCode: 400,
      errorCode: 'CALENDAR_URL_NOT_ALLOWED',
      details: { calendar_url: url },
    });
  }
  const normalized = normalizeCalendarUrl(url);
  if (!allowedSet.has(normalized)) {
    throw new RecorderError(`Calendar URL '${url}' is not in allowlist`, {
      statusCode: 400,
      errorCode: 'CALENDAR_URL_NOT_ALLOWED',
      details: { calendar_url: url },
    });
  }
  return normalized;
}

function isMockOtsAllowed(allowMockOts) {
  return allowMockOts === true || process.env.FAIR_ALLOW_MOCK_OTS === 'true';
}

function assertMockOtsAllowed(allowMockOts) {
  if (!isMockOtsAllowed(allowMockOts)) {
    throw new RecorderError(
      'mock_calendar OTS mode is disabled; set allowMockOts: true or FAIR_ALLOW_MOCK_OTS=true',
      { statusCode: 403, errorCode: 'MOCK_OTS_DISABLED' }
    );
  }
}

function encodeVarUint(n) {
  if (!Number.isInteger(n) || n < 0) {
    throw new RangeError('VarUint must be a non-negative integer');
  }
  const bytes = [];
  let value = n;
  do {
    let byte = value & 0x7f;
    value = Math.floor(value / 128);
    if (value > 0) {
      byte |= 0x80;
    }
    bytes.push(byte);
  } while (value > 0);
  return Buffer.from(bytes);
}

function decodeVarUint(buf, offset) {
  let result = 0;
  let shift = 0;
  let pos = offset;
  while (pos < buf.length) {
    const byte = buf[pos];
    pos += 1;
    result += (byte & 0x7f) * (2 ** shift);
    if ((byte & 0x80) === 0) {
      return { value: result, nextOffset: pos };
    }
    shift += 7;
    if (shift > 49) {
      throw new Error('VarUint overflow in OTS payload');
    }
  }
  throw new Error('Unexpected EOF reading OTS VarUint');
}

function encodeVarBytes(data) {
  return Buffer.concat([encodeVarUint(data.length), data]);
}

/**
 * Wrap raw OTS calendar timestamp operations with the standard OpenTimestamps v1 file header.
 */
function frameOtsProof(digestBytes, calendarOpsBytes) {
  if (!Buffer.isBuffer(digestBytes) || digestBytes.length !== 32) {
    throw new TypeError('OTS digestBytes must be a 32-byte Buffer');
  }
  if (!Buffer.isBuffer(calendarOpsBytes) || calendarOpsBytes.length === 0) {
    throw new TypeError('OTS calendarOpsBytes must be a non-empty Buffer');
  }
  return Buffer.concat([
    OTS_MAGIC_HEADER,
    Buffer.from([OTS_VERSION, OTS_OP_SHA256]),
    digestBytes,
    calendarOpsBytes,
  ]);
}

/**
 * Build deterministic mock OTS calendar operations (append nonce + sha256 + PendingAttestation).
 */
function buildMockCalendarOps({ batchId, merkleRoot, calendarUrl = DEFAULT_CALENDARS.mock_calendar }) {
  const nonce = sha256Bytes(Buffer.from(`fair-mock-ots:${batchId}:${merkleRoot}`, 'utf8')).subarray(0, 16);
  const uriPayload = encodeVarBytes(Buffer.from(calendarUrl, 'utf8'));
  return Buffer.concat([
    Buffer.from([OTS_OP_APPEND]),
    encodeVarBytes(nonce),
    Buffer.from([OTS_OP_SHA256]),
    Buffer.from([OTS_TAG_ATTESTATION]),
    OTS_PENDING_ATTESTATION_MAGIC,
    encodeVarBytes(uriPayload),
  ]);
}

/**
 * Build a complete deterministic OTS v1 .ots binary proof in mock_calendar mode.
 */
function buildMockOtsProof({ batchId, merkleRoot, calendarUrl = DEFAULT_CALENDARS.mock_calendar }) {
  const digestBytes = parseSha256Prefixed(merkleRoot);
  const ops = buildMockCalendarOps({ batchId, merkleRoot, calendarUrl });
  return frameOtsProof(digestBytes, ops);
}

/**
 * Parse and validate an OTS v1 .ots binary proof buffer.
 * Returns { valid, version, digest_hex, attestations, error }.
 */
function parseOtsProof(otsBytes) {
  if (!Buffer.isBuffer(otsBytes) || otsBytes.length < OTS_MAGIC_HEADER.length + 35) {
    return { valid: false, error: 'OTS binary too short' };
  }
  if (!otsBytes.subarray(0, OTS_MAGIC_HEADER.length).equals(OTS_MAGIC_HEADER)) {
    return { valid: false, error: 'Invalid OpenTimestamps magic header' };
  }

  let offset = OTS_MAGIC_HEADER.length;
  let version;
  try {
    const v = decodeVarUint(otsBytes, offset);
    version = v.value;
    offset = v.nextOffset;
  } catch (err) {
    return { valid: false, error: err.message };
  }
  if (version !== OTS_VERSION) {
    return { valid: false, error: `Unsupported OTS version: ${version}` };
  }
  if (offset >= otsBytes.length || otsBytes[offset] !== OTS_OP_SHA256) {
    return { valid: false, error: 'Expected SHA256 file hash opcode (0x08) in OTS header' };
  }
  offset += 1;

  if (offset + 32 > otsBytes.length) {
    return { valid: false, error: 'Truncated 32-byte digest in OTS file' };
  }
  const digestHex = `sha256:${otsBytes.subarray(offset, offset + 32).toString('hex')}`;
  offset += 32;

  if (offset >= otsBytes.length) {
    return { valid: false, error: 'Missing OTS timestamp operations/attestation body' };
  }

  // Walk the timestamp tree to confirm structural validity and extract attestations.
  const MAX_FORK_DEPTH = 32;
  const attestations = [];
  function walkTimestamp(pos, depth = 0) {
    if (depth > MAX_FORK_DEPTH) {
      throw new Error(`OTS fork nesting exceeds maximum depth (${MAX_FORK_DEPTH})`);
    }
    while (pos < otsBytes.length) {
      const tag = otsBytes[pos];
      pos += 1;
      if (tag === OTS_TAG_FORK) {
        pos = walkTimestamp(pos, depth + 1);
        continue;
      }
      if (tag === OTS_TAG_ATTESTATION) {
        if (pos + 8 > otsBytes.length) {
          throw new Error('Truncated OTS attestation tag');
        }
        const magic = otsBytes.subarray(pos, pos + 8);
        pos += 8;
        const payloadLen = decodeVarUint(otsBytes, pos);
        pos = payloadLen.nextOffset;
        if (pos + payloadLen.value > otsBytes.length) {
          throw new Error('Truncated OTS attestation payload');
        }
        const payload = otsBytes.subarray(pos, pos + payloadLen.value);
        pos += payloadLen.value;

        if (magic.equals(OTS_PENDING_ATTESTATION_MAGIC)) {
          const uriLen = decodeVarUint(payload, 0);
          if (uriLen.nextOffset + uriLen.value > payload.length) {
            throw new Error('Truncated OTS pending attestation URI');
          }
          const uri = payload.subarray(uriLen.nextOffset, uriLen.nextOffset + uriLen.value).toString('utf8');
          attestations.push({ type: 'pending', calendar_url: uri });
        } else if (magic.equals(OTS_BITCOIN_ATTESTATION_MAGIC)) {
          const height = decodeVarUint(payload, 0);
          attestations.push({ type: 'bitcoin', block_height: height.value });
        } else {
          attestations.push({ type: 'unknown', magic: magic.toString('hex') });
        }
        return pos;
      }
      if (tag === OTS_OP_APPEND || tag === OTS_OP_PREPEND) {
        const argLen = decodeVarUint(otsBytes, pos);
        pos = argLen.nextOffset + argLen.value;
        if (pos > otsBytes.length) {
          throw new Error('Truncated OTS unary-arg operation');
        }
        continue;
      }
      if (tag === OTS_OP_SHA256 || tag === 0x02 || tag === 0x03 || tag === 0x67) {
        // Unary hash op (sha256, sha1, ripemd160, keccak256)
        continue;
      }
      if (tag === 0xf2 || tag === 0xf3) {
        // Reverse / Hexlify unary ops
        continue;
      }
      throw new Error(`Unknown OTS opcode 0x${tag.toString(16)}`);
    }
    return pos;
  }

  try {
    walkTimestamp(offset);
  } catch (err) {
    return { valid: false, error: err.message };
  }

  if (attestations.length === 0) {
    return { valid: false, error: 'OTS proof contains zero attestations' };
  }

  return {
    valid: true,
    version,
    digest_hex: digestHex,
    attestations,
  };
}

/**
 * Default HTTP/HTTPS transport for live/testnet OpenTimestamps calendars.
 * POSTs raw 32-byte digest to `<calendarUrl>/digest`.
 */
function httpCalendarTransport({ timeoutMs = 10000 } = {}) {
  return {
    submitDigest({ digestBytes, calendarUrl }) {
      return new Promise((resolve, reject) => {
        const target = new URL(`${calendarUrl.replace(/\/+$/, '')}/digest`);
        const client = target.protocol === 'https:' ? https : http;
        const req = client.request(
          target,
          {
            method: 'POST',
            headers: {
              Accept: 'application/vnd.opentimestamps.v1',
              'Content-Type': 'application/x-www-form-urlencoded',
              'Content-Length': digestBytes.length,
              'User-Agent': 'fair-recorder/1.0.0',
            },
            timeout: timeoutMs,
          },
          (res) => {
            const chunks = [];
            res.on('data', (chunk) => chunks.push(chunk));
            res.on('end', () => {
              const body = Buffer.concat(chunks);
              if (res.statusCode !== 200) {
                reject(new Error(`OTS calendar HTTP ${res.statusCode}: ${body.toString('utf8').slice(0, 200)}`));
                return;
              }
              if (body.length === 0) {
                reject(new Error('OTS calendar returned empty response body'));
                return;
              }
              resolve(body);
            });
          }
        );
        req.on('timeout', () => {
          req.destroy(new Error(`OTS calendar request timed out after ${timeoutMs}ms`));
        });
        req.on('error', reject);
        req.write(digestBytes);
        req.end();
      });
    },
    fetchTimestamp({ commitmentHex, calendarUrl }) {
      if (typeof commitmentHex !== 'string' || !/^[0-9a-f]+$/i.test(commitmentHex) || commitmentHex.length % 2 !== 0) {
        return Promise.reject(new ValidationError('commitmentHex must be a valid even-length hex string'));
      }
      return new Promise((resolve, reject) => {
        const target = new URL(`${calendarUrl.replace(/\/+$/, '')}/timestamp/${commitmentHex.toLowerCase()}`);
        const client = target.protocol === 'https:' ? https : http;
        const req = client.request(
          target,
          {
            method: 'GET',
            headers: {
              Accept: 'application/vnd.opentimestamps.v1',
              'User-Agent': 'fair-recorder/1.0.0',
            },
            timeout: timeoutMs,
          },
          (res) => {
            const chunks = [];
            res.on('data', (chunk) => chunks.push(chunk));
            res.on('end', () => {
              const body = Buffer.concat(chunks);
              if (res.statusCode === 404) {
                resolve(null);
                return;
              }
              if (res.statusCode !== 200) {
                const err = new Error(`OTS calendar HTTP ${res.statusCode}: ${body.toString('utf8').slice(0, 200)}`);
                err.statusCode = res.statusCode;
                reject(err);
                return;
              }
              if (body.length === 0) {
                reject(new Error('OTS calendar returned empty response body'));
                return;
              }
              resolve(body);
            });
          }
        );
        req.on('timeout', () => {
          req.destroy(new Error(`OTS calendar request timed out after ${timeoutMs}ms`));
        });
        req.on('error', reject);
        req.end();
      });
    },
  };
}

/**
 * Evaluate OTS operations from the 32-byte digest to each PendingAttestation commitment,
 * fetch upgraded operations from the calendar, splice them in place, and re-parse.
 */
async function upgradeOtsProof({
  otsBytes,
  transport = null,
  allowedCalendarUrls = null,
  calendarUrl: overrideCalendarUrl = null,
} = {}) {
  const initialParsed = parseOtsProof(otsBytes);
  if (!initialParsed.valid) {
    throw new ValidationError(`Invalid OTS proof: ${initialParsed.error}`);
  }

  const allowedSet = buildAllowedCalendarUrls({ allowedCalendarUrls });
  if (overrideCalendarUrl !== null && overrideCalendarUrl !== undefined) {
    const normOverride = assertAllowedCalendarUrl(overrideCalendarUrl, allowedSet);
    if (!normOverride.startsWith('http://') && !normOverride.startsWith('https://')) {
      throw new RecorderError(`Calendar URL '${overrideCalendarUrl}' must use http:// or https://`, {
        statusCode: 400,
        errorCode: 'CALENDAR_URL_NOT_ALLOWED',
        details: { calendar_url: overrideCalendarUrl },
      });
    }
  }

  let offset = OTS_MAGIC_HEADER.length;
  const v = decodeVarUint(otsBytes, offset);
  offset = v.nextOffset + 1; // skip version + file hash op (0x08)
  const digestBytes = otsBytes.subarray(offset, offset + 32);
  const bodyStartOffset = offset + 32;

  const MAX_FORK_DEPTH = 32;
  const pendingAttestations = [];
  function walkEval(pos, currentMsg, depth = 0) {
    if (depth > MAX_FORK_DEPTH) {
      throw new Error(`OTS fork nesting exceeds maximum depth (${MAX_FORK_DEPTH})`);
    }
    let msg = currentMsg;
    while (pos < otsBytes.length) {
      const tag = otsBytes[pos];
      pos += 1;
      if (tag === OTS_TAG_FORK) {
        pos = walkEval(pos, msg, depth + 1);
        continue;
      }
      if (tag === OTS_TAG_ATTESTATION) {
        const attStart = pos - 1;
        const magic = otsBytes.subarray(pos, pos + 8);
        pos += 8;
        const payloadLen = decodeVarUint(otsBytes, pos);
        pos = payloadLen.nextOffset;
        const payload = otsBytes.subarray(pos, pos + payloadLen.value);
        pos += payloadLen.value;
        const attEnd = pos;
        if (magic.equals(OTS_PENDING_ATTESTATION_MAGIC)) {
          const uriLen = decodeVarUint(payload, 0);
          if (uriLen.nextOffset + uriLen.value > payload.length) {
            throw new Error('Truncated OTS pending attestation URI');
          }
          const uri = payload.subarray(uriLen.nextOffset, uriLen.nextOffset + uriLen.value).toString('utf8');
          pendingAttestations.push({
            start: attStart,
            end: attEnd,
            commitmentBytes: msg,
            calendarUrl: uri,
          });
        }
        return pos;
      }
      if (tag === OTS_OP_PREPEND) {
        const argLen = decodeVarUint(otsBytes, pos);
        pos = argLen.nextOffset;
        const arg = otsBytes.subarray(pos, pos + argLen.value);
        pos += argLen.value;
        msg = Buffer.concat([arg, msg]);
        continue;
      }
      if (tag === OTS_OP_APPEND) {
        const argLen = decodeVarUint(otsBytes, pos);
        pos = argLen.nextOffset;
        const arg = otsBytes.subarray(pos, pos + argLen.value);
        pos += argLen.value;
        msg = Buffer.concat([msg, arg]);
        continue;
      }
      if (tag === OTS_OP_SHA256) {
        msg = crypto.createHash('sha256').update(msg).digest();
        continue;
      }
      if (tag === OTS_OP_SHA1) {
        msg = crypto.createHash('sha1').update(msg).digest();
        continue;
      }
      if (tag === OTS_OP_RIPEMD160) {
        msg = crypto.createHash('ripemd160').update(msg).digest();
        continue;
      }
      if (tag === OTS_OP_REVERSE) {
        msg = Buffer.from(msg).reverse();
        continue;
      }
      if (tag === OTS_OP_HEXLIFY) {
        msg = Buffer.from(msg.toString('hex'), 'ascii');
        continue;
      }
      throw new Error(`Unsupported OTS opcode 0x${tag.toString(16)} during upgrade evaluation`);
    }
    return pos;
  }

  walkEval(bodyStartOffset, digestBytes);

  const initialBtc = initialParsed.attestations.filter((a) => a.type === 'bitcoin');
  if (pendingAttestations.length === 0) {
    return {
      upgraded: false,
      status: initialBtc.length > 0 ? 'anchored' : 'pending',
      bitcoin_block_height: initialBtc.length > 0 ? Math.min(...initialBtc.map((a) => a.block_height)) : null,
      otsBytes,
    };
  }

  const liveTransport = transport || httpCalendarTransport();
  const replacements = [];

  for (const pending of pendingAttestations) {
    const targetUrl = overrideCalendarUrl || pending.calendarUrl;
    const normalizedUrl = assertAllowedCalendarUrl(targetUrl, allowedSet);
    if (!normalizedUrl.startsWith('http://') && !normalizedUrl.startsWith('https://')) {
      throw new RecorderError(`Calendar URL '${targetUrl}' must use http:// or https:// for upgrade`, {
        statusCode: 400,
        errorCode: 'CALENDAR_URL_NOT_ALLOWED',
        details: { calendar_url: targetUrl },
      });
    }

    let upgradedSegment = null;
    try {
      upgradedSegment = await liveTransport.fetchTimestamp({
        commitmentHex: pending.commitmentBytes.toString('hex'),
        calendarUrl: normalizedUrl,
      });
    } catch (err) {
      if (err && err.statusCode === 404) {
        upgradedSegment = null;
      } else {
        throw err;
      }
    }

    if (Buffer.isBuffer(upgradedSegment) && upgradedSegment.length > 0) {
      replacements.push({
        start: pending.start,
        end: pending.end,
        replacement: upgradedSegment,
      });
    }
  }

  if (replacements.length === 0) {
    return {
      upgraded: false,
      status: initialBtc.length > 0 ? 'anchored' : 'pending',
      bitcoin_block_height: initialBtc.length > 0 ? Math.min(...initialBtc.map((a) => a.block_height)) : null,
      otsBytes,
    };
  }

  replacements.sort((a, b) => a.start - b.start);
  const chunks = [];
  let cursor = 0;
  for (const rep of replacements) {
    chunks.push(otsBytes.subarray(cursor, rep.start));
    chunks.push(rep.replacement);
    cursor = rep.end;
  }
  chunks.push(otsBytes.subarray(cursor));
  const newOtsBytes = Buffer.concat(chunks);

  const reParsed = parseOtsProof(newOtsBytes);
  if (!reParsed.valid) {
    throw new Error(`Upgraded OTS proof failed validation: ${reParsed.error}`);
  }

  const btcAtts = reParsed.attestations.filter((a) => a.type === 'bitcoin');
  if (btcAtts.length > 0) {
    return {
      upgraded: true,
      status: 'anchored',
      bitcoin_block_height: Math.min(...btcAtts.map((a) => a.block_height)),
      otsBytes: newOtsBytes,
    };
  }

  return {
    upgraded: false,
    status: 'pending',
    bitcoin_block_height: null,
    otsBytes: newOtsBytes,
  };
}

/**
 * Create an OTS anchoring client behind a clean transport interface.
 */
function createOtsClient({
  defaultMode = 'testnet',
  calendarUrl = null,
  transport = null,
  timeoutMs = 10000,
  allowMockOts = false,
  allowedCalendarUrls = null,
} = {}) {
  if (!DEFAULT_CALENDARS[defaultMode]) {
    throw new ValidationError(`Invalid OTS mode '${defaultMode}'`, { field: 'mode' });
  }
  if (defaultMode === 'mock_calendar') {
    assertMockOtsAllowed(allowMockOts);
  }
  const allowedSet = buildAllowedCalendarUrls({ allowedCalendarUrls, calendarUrl });
  const liveTransport = transport || httpCalendarTransport({ timeoutMs });

  return {
    defaultMode,
    allowedCalendarUrls: Array.from(allowedSet),
    async anchor({ batchId, merkleRoot, mode = defaultMode, calendarUrl: overrideUrl = null, anchoredAt }) {
      if (!DEFAULT_CALENDARS[mode]) {
        throw new ValidationError(`Invalid OTS mode '${mode}'`, { field: 'mode' });
      }
      if (mode === 'mock_calendar') {
        assertMockOtsAllowed(allowMockOts);
      }
      if (overrideUrl !== null && overrideUrl !== undefined) {
        assertAllowedCalendarUrl(overrideUrl, allowedSet);
      }
      const digestBytes = parseSha256Prefixed(merkleRoot);
      const resolvedUrl = overrideUrl || calendarUrl || DEFAULT_CALENDARS[mode];
      const normalizedUrl = assertAllowedCalendarUrl(resolvedUrl, allowedSet);
      if (mode !== 'mock_calendar' && !normalizedUrl.startsWith('http://') && !normalizedUrl.startsWith('https://')) {
        throw new RecorderError(`Calendar URL '${resolvedUrl}' must use http:// or https:// for ${mode} mode`, {
          statusCode: 400,
          errorCode: 'CALENDAR_URL_NOT_ALLOWED',
          details: { calendar_url: resolvedUrl },
        });
      }
      const timestamp = anchoredAt || new Date().toISOString();

      let otsBytes;
      let status;
      if (mode === 'mock_calendar') {
        otsBytes = buildMockOtsProof({ batchId, merkleRoot, calendarUrl: resolvedUrl });
        status = 'mock_anchored';
      } else {
        const opsBytes = await liveTransport.submitDigest({
          digestBytes,
          calendarUrl: resolvedUrl,
          mode,
          batchId,
          merkleRoot,
        });
        otsBytes = frameOtsProof(digestBytes, opsBytes);
        const parsed = parseOtsProof(otsBytes);
        if (!parsed.valid) {
          throw new Error(`Calendar returned invalid OTS proof: ${parsed.error}`);
        }
        status = 'pending';
      }

      const artifact = {
        batch_id: batchId,
        merkle_root: merkleRoot,
        mode,
        status,
        calendar_url: resolvedUrl,
        ots_proof_base64: otsBytes.toString('base64'),
        bitcoin_block_height: null,
        anchored_at: timestamp,
      };

      return { artifact, otsBytes };
    },
    async upgrade({ otsBytes, calendarUrl: overrideUrl = null } = {}) {
      if (overrideUrl !== null && overrideUrl !== undefined) {
        assertAllowedCalendarUrl(overrideUrl, allowedSet);
      }
      return upgradeOtsProof({
        otsBytes,
        transport: liveTransport,
        allowedCalendarUrls: allowedSet,
        calendarUrl: overrideUrl,
      });
    },
  };
}

module.exports = {
  OTS_MAGIC_HEADER,
  DEFAULT_CALENDARS,
  frameOtsProof,
  buildMockCalendarOps,
  buildMockOtsProof,
  parseOtsProof,
  httpCalendarTransport,
  upgradeOtsProof,
  createOtsClient,
};
