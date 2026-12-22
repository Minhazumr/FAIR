'use strict';

const nodeCrypto = require('node:crypto');

const CRYPTO_VERSION = '1.0.0';

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const MLDSA65_PKCS8_SEED_PREFIX = Buffer.from('3034020100300b060960864801650304031204228020', 'hex');
const MLKEM768_PKCS8_SEED_PREFIX = Buffer.from('3054020100300b060960864801650304040204428040', 'hex');

const ALGORITHM_REGISTRY = Object.freeze({
  ed25519: Object.freeze({
    alg_id: 'ed25519',
    crypto_version: CRYPTO_VERSION,
    kind: 'signature',
    family: 'Ed25519',
    standard: 'RFC-8032',
    supportsSeed: true,
    seedBytes: 32,
    publicKeyEncoding: 'hex-raw-32',
    signatureEncoding: 'hex',
  }),
  'ml-dsa-65': Object.freeze({
    alg_id: 'ml-dsa-65',
    crypto_version: CRYPTO_VERSION,
    kind: 'signature',
    family: 'ML-DSA-65',
    standard: 'FIPS-204',
    supportsSeed: true,
    seedBytes: 32,
    publicKeyEncoding: 'spki-base64',
    signatureEncoding: 'base64',
  }),
  'hybrid:ed25519+ml-dsa-65': Object.freeze({
    alg_id: 'hybrid:ed25519+ml-dsa-65',
    crypto_version: CRYPTO_VERSION,
    kind: 'hybrid-signature',
    family: 'Ed25519+ML-DSA-65',
    standard: 'RFC-8032+FIPS-204',
    components: Object.freeze(['ed25519', 'ml-dsa-65']),
    supportsSeed: true,
    seedBytes: 32,
  }),
  'ml-kem-768': Object.freeze({
    alg_id: 'ml-kem-768',
    crypto_version: CRYPTO_VERSION,
    kind: 'kem',
    family: 'ML-KEM-768',
    standard: 'FIPS-203',
    supportsSeed: true,
    seedBytes: 64,
    publicKeyEncoding: 'spki-base64',
  }),
});

function getAlgorithmSpec(algId) {
  if (typeof algId !== 'string' || !Object.prototype.hasOwnProperty.call(ALGORITHM_REGISTRY, algId)) {
    throw new Error(`Unsupported crypto algorithm: ${String(algId)}`);
  }
  return ALGORITHM_REGISTRY[algId];
}

function listAlgorithms() {
  return Object.values(ALGORITHM_REGISTRY);
}

function toBytes(input, label = 'messageBytes') {
  if (Buffer.isBuffer(input)) {
    return input;
  }
  if (input instanceof Uint8Array) {
    return Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  }
  if (typeof input === 'string') {
    return Buffer.from(input, 'utf8');
  }
  throw new TypeError(`${label} must be a Buffer, Uint8Array, or UTF-8 string`);
}

function parseSeedBytes(seed, expectedBytes, algId) {
  let seedBuf;
  if (Buffer.isBuffer(seed)) {
    seedBuf = seed;
  } else if (seed instanceof Uint8Array) {
    seedBuf = Buffer.from(seed.buffer, seed.byteOffset, seed.byteLength);
  } else if (typeof seed === 'string') {
    if (!/^[0-9a-fA-F]+$/.test(seed) || seed.length % 2 !== 0) {
      throw new TypeError(`${algId} seed hex string is invalid`);
    }
    seedBuf = Buffer.from(seed, 'hex');
  } else {
    throw new TypeError(`${algId} seed must be a Buffer, Uint8Array, or hex string`);
  }
  if (seedBuf.length !== expectedBytes) {
    throw new TypeError(`${algId} seed must be exactly ${expectedBytes} bytes`);
  }
  return seedBuf;
}

/**
 * Default zero-dependency provider backed by Node.js v24 node:crypto (OpenSSL 3.5.9).
 * Swappable via setCryptoProvider / createCryptoWrapper({ provider }).
 */
function createNodeCryptoProvider() {
  function exportPublicKey(algId, publicKey) {
    if (algId === 'ed25519') {
      const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
      if (
        spkiDer.length !== ED25519_SPKI_PREFIX.length + 32 ||
        !spkiDer.subarray(0, ED25519_SPKI_PREFIX.length).equals(ED25519_SPKI_PREFIX)
      ) {
        throw new Error('Unexpected Ed25519 SPKI DER structure');
      }
      return spkiDer.subarray(ED25519_SPKI_PREFIX.length).toString('hex');
    }
    if (algId === 'ml-dsa-65' || algId === 'ml-kem-768') {
      if (!publicKey || publicKey.asymmetricKeyType !== algId) {
        throw new TypeError(`Expected ${algId} public KeyObject`);
      }
      const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
      return spkiDer.toString('base64');
    }
    throw new Error(`Unsupported single-key algorithm for exportPublicKey: ${algId}`);
  }

  function importPublicKey(algId, encoded) {
    if (algId === 'ed25519') {
      if (typeof encoded !== 'string' || !/^[0-9a-f]{64}$/.test(encoded)) {
        throw new TypeError('Ed25519 public key must be 64-char lowercase hex');
      }
      const der = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(encoded, 'hex')]);
      return nodeCrypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
    }
    if (algId === 'ml-dsa-65' || algId === 'ml-kem-768') {
      if (typeof encoded !== 'string' || encoded.length === 0) {
        throw new TypeError(`${algId} public key must be a non-empty base64 SPKI string`);
      }
      const der = Buffer.from(encoded, 'base64');
      if (der.length === 0 || der.toString('base64') !== encoded) {
        throw new TypeError(`${algId} public key must be valid canonical base64 SPKI DER`);
      }
      const keyObj = nodeCrypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
      if (keyObj.asymmetricKeyType !== algId) {
        throw new TypeError(`Imported key type '${keyObj.asymmetricKeyType}' does not match '${algId}'`);
      }
      return keyObj;
    }
    throw new Error(`Unsupported single-key algorithm for importPublicKey: ${algId}`);
  }

  function exportPrivateKeyPem(algId, privateKey) {
    if (!privateKey || privateKey.asymmetricKeyType !== algId) {
      throw new TypeError(`Expected ${algId} private KeyObject`);
    }
    return privateKey.export({ format: 'pem', type: 'pkcs8' });
  }

  function importPrivateKeyPem(algId, pem) {
    if (typeof pem !== 'string' || pem.length === 0) {
      throw new TypeError(`${algId} private key PEM must be a non-empty string`);
    }
    const keyObj = nodeCrypto.createPrivateKey(pem);
    if (keyObj.asymmetricKeyType !== algId) {
      throw new TypeError(`Imported private key type '${keyObj.asymmetricKeyType}' does not match '${algId}'`);
    }
    return keyObj;
  }

  function derivePublicKey(algId, privateKey) {
    if (!privateKey || privateKey.asymmetricKeyType !== algId) {
      throw new TypeError(`Expected ${algId} private KeyObject`);
    }
    return nodeCrypto.createPublicKey(privateKey);
  }

  function generateKeyPair(algId) {
    if (algId !== 'ed25519' && algId !== 'ml-dsa-65' && algId !== 'ml-kem-768') {
      throw new Error(`Unsupported single-key algorithm for generateKeyPair: ${algId}`);
    }
    const { privateKey, publicKey } = nodeCrypto.generateKeyPairSync(algId);
    return { privateKey, publicKey };
  }

  function keyPairFromSeed(algId, seedBuf) {
    let pkcs8Der;
    if (algId === 'ed25519') {
      if (seedBuf.length !== 32) {
        throw new TypeError('Ed25519 seed must be exactly 32 bytes');
      }
      pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, seedBuf]);
    } else if (algId === 'ml-dsa-65') {
      if (seedBuf.length !== 32) {
        throw new TypeError('ML-DSA-65 seed must be exactly 32 bytes');
      }
      pkcs8Der = Buffer.concat([MLDSA65_PKCS8_SEED_PREFIX, seedBuf]);
    } else if (algId === 'ml-kem-768') {
      if (seedBuf.length !== 64) {
        throw new TypeError('ML-KEM-768 seed must be exactly 64 bytes');
      }
      pkcs8Der = Buffer.concat([MLKEM768_PKCS8_SEED_PREFIX, seedBuf]);
    } else {
      throw new Error(`Deterministic seed key generation not supported for ${algId}`);
    }
    const privateKey = nodeCrypto.createPrivateKey({ key: pkcs8Der, format: 'der', type: 'pkcs8' });
    const publicKey = nodeCrypto.createPublicKey(privateKey);
    return { privateKey, publicKey };
  }

  function sign(algId, msgBuf, privateKey) {
    if (algId !== 'ed25519' && algId !== 'ml-dsa-65') {
      throw new Error(`Signing not supported for algorithm: ${algId}`);
    }
    if (!privateKey || privateKey.asymmetricKeyType !== algId) {
      throw new TypeError(`Expected ${algId} private KeyObject`);
    }
    return nodeCrypto.sign(null, msgBuf, privateKey);
  }

  function verify(algId, msgBuf, publicKey, sigBuf) {
    if (algId !== 'ed25519' && algId !== 'ml-dsa-65') {
      throw new Error(`Verification not supported for algorithm: ${algId}`);
    }
    if (!publicKey || publicKey.asymmetricKeyType !== algId) {
      return false;
    }
    try {
      return nodeCrypto.verify(null, msgBuf, publicKey, sigBuf);
    } catch {
      return false;
    }
  }

  function encapsulate(algId, publicKey) {
    if (algId !== 'ml-kem-768') {
      throw new Error(`Encapsulation not supported for algorithm: ${algId}`);
    }
    if (!publicKey || publicKey.asymmetricKeyType !== 'ml-kem-768') {
      throw new TypeError('Expected ml-kem-768 public KeyObject');
    }
    const { ciphertext, sharedKey } = nodeCrypto.encapsulate(publicKey);
    return {
      ciphertext,
      sharedSecret: sharedKey,
    };
  }

  function decapsulate(algId, ciphertextBuf, privateKey) {
    if (algId !== 'ml-kem-768') {
      throw new Error(`Decapsulation not supported for algorithm: ${algId}`);
    }
    if (!privateKey || privateKey.asymmetricKeyType !== 'ml-kem-768') {
      throw new TypeError('Expected ml-kem-768 private KeyObject');
    }
    return nodeCrypto.decapsulate(privateKey, ciphertextBuf);
  }

  function sha256(bytes) {
    return nodeCrypto.createHash('sha256').update(bytes).digest();
  }

  return Object.freeze({
    name: 'node:crypto',
    crypto_version: CRYPTO_VERSION,
    generateKeyPair,
    keyPairFromSeed,
    exportPublicKey,
    importPublicKey,
    exportPrivateKeyPem,
    importPrivateKeyPem,
    derivePublicKey,
    sign,
    verify,
    encapsulate,
    decapsulate,
    sha256,
  });
}

const REQUIRED_PROVIDER_METHODS = [
  'generateKeyPair',
  'exportPublicKey',
  'importPublicKey',
  'sign',
  'verify',
  'encapsulate',
  'decapsulate',
];

function validateProvider(provider) {
  if (!provider || typeof provider !== 'object') {
    throw new TypeError('Crypto provider must be an object');
  }
  for (const method of REQUIRED_PROVIDER_METHODS) {
    if (typeof provider[method] !== 'function') {
      throw new TypeError(`Crypto provider is missing required method '${method}'`);
    }
  }
}

/**
 * Create an isolated thin crypto wrapper instance backed by an injected or default provider.
 */
function createCryptoWrapper(options = {}) {
  let activeProvider = options.provider || createNodeCryptoProvider();
  validateProvider(activeProvider);

  function setCryptoProvider(provider) {
    validateProvider(provider);
    activeProvider = provider;
    return activeProvider;
  }

  function getCryptoProvider() {
    return activeProvider;
  }

  function resetCryptoProvider() {
    activeProvider = createNodeCryptoProvider();
    return activeProvider;
  }

  function generateKeyPair(algId) {
    const spec = getAlgorithmSpec(algId);
    if (algId === 'hybrid:ed25519+ml-dsa-65') {
      const ed = generateKeyPair('ed25519');
      const mldsa = generateKeyPair('ml-dsa-65');
      return {
        alg_id: spec.alg_id,
        crypto_version: spec.crypto_version,
        ed25519: ed,
        mldsa,
      };
    }
    const kp = activeProvider.generateKeyPair(algId);
    const publicKeyEncoded = activeProvider.exportPublicKey(algId, kp.publicKey);
    const result = {
      alg_id: spec.alg_id,
      crypto_version: spec.crypto_version,
      privateKey: kp.privateKey,
      publicKey: kp.publicKey,
      publicKeyEncoded,
    };
    if (algId === 'ed25519') {
      result.publicKeyHex = publicKeyEncoded;
    } else {
      result.publicKeyBase64 = publicKeyEncoded;
    }
    return result;
  }

  function keyPairFromSeed(algId, seed) {
    const spec = getAlgorithmSpec(algId);
    if (typeof activeProvider.keyPairFromSeed !== 'function') {
      throw new Error(`Active crypto provider '${activeProvider.name || 'custom'}' does not implement keyPairFromSeed`);
    }
    if (algId === 'hybrid:ed25519+ml-dsa-65') {
      let edSeed;
      let mldsaSeed;
      if (seed && typeof seed === 'object' && !Buffer.isBuffer(seed) && !(seed instanceof Uint8Array)) {
        edSeed = parseSeedBytes(seed.ed25519Seed ?? seed.ed25519, 32, 'ed25519');
        mldsaSeed = parseSeedBytes(seed.mldsaSeed ?? seed.mldsa, 32, 'ml-dsa-65');
      } else {
        const rawBuf = Buffer.isBuffer(seed) || seed instanceof Uint8Array
          ? Buffer.from(seed.buffer, seed.byteOffset, seed.byteLength)
          : parseSeedBytes(seed, typeof seed === 'string' && seed.length === 128 ? 64 : 32, algId);
        if (rawBuf.length === 64) {
          edSeed = rawBuf.subarray(0, 32);
          mldsaSeed = rawBuf.subarray(32, 64);
        } else if (rawBuf.length === 32) {
          const hashFn = typeof activeProvider.sha256 === 'function'
            ? activeProvider.sha256
            : (buf) => nodeCrypto.createHash('sha256').update(buf).digest();
          edSeed = hashFn(Buffer.concat([Buffer.from('ed25519:', 'utf8'), rawBuf]));
          mldsaSeed = hashFn(Buffer.concat([Buffer.from('ml-dsa-65:', 'utf8'), rawBuf]));
        } else {
          throw new TypeError('hybrid:ed25519+ml-dsa-65 seed must be 32 or 64 bytes');
        }
      }
      return {
        alg_id: spec.alg_id,
        crypto_version: spec.crypto_version,
        ed25519: keyPairFromSeed('ed25519', edSeed),
        mldsa: keyPairFromSeed('ml-dsa-65', mldsaSeed),
      };
    }

    const seedBuf = parseSeedBytes(seed, spec.seedBytes, algId);
    const kp = activeProvider.keyPairFromSeed(algId, seedBuf);
    const publicKeyEncoded = activeProvider.exportPublicKey(algId, kp.publicKey);
    const result = {
      alg_id: spec.alg_id,
      crypto_version: spec.crypto_version,
      privateKey: kp.privateKey,
      publicKey: kp.publicKey,
      publicKeyEncoded,
    };
    if (algId === 'ed25519') {
      result.publicKeyHex = publicKeyEncoded;
    } else {
      result.publicKeyBase64 = publicKeyEncoded;
    }
    return result;
  }

  function exportPublicKey(algId, keyObj) {
    getAlgorithmSpec(algId);
    if (algId === 'hybrid:ed25519+ml-dsa-65') {
      if (!keyObj || typeof keyObj !== 'object') {
        throw new TypeError('Expected hybrid key object');
      }
      return {
        alg_id: algId,
        ed25519_pub_key: exportPublicKey('ed25519', keyObj.ed25519?.publicKey ?? keyObj.ed25519),
        mldsa_pub_key_b64: exportPublicKey('ml-dsa-65', keyObj.mldsa?.publicKey ?? keyObj.mldsa),
      };
    }
    const pub = keyObj && keyObj.publicKey ? keyObj.publicKey : keyObj;
    return activeProvider.exportPublicKey(algId, pub);
  }

  function importPublicKey(algId, encoded) {
    getAlgorithmSpec(algId);
    if (algId === 'hybrid:ed25519+ml-dsa-65') {
      if (!encoded || typeof encoded !== 'object') {
        throw new TypeError('Expected hybrid encoded public key object');
      }
      return {
        alg_id: algId,
        ed25519: importPublicKey('ed25519', encoded.ed25519_pub_key ?? encoded.ed25519),
        mldsa: importPublicKey('ml-dsa-65', encoded.mldsa_pub_key_b64 ?? encoded.mldsa),
      };
    }
    return activeProvider.importPublicKey(algId, encoded);
  }

  function exportPrivateKeyPem(algId, privateKey) {
    getAlgorithmSpec(algId);
    if (typeof activeProvider.exportPrivateKeyPem !== 'function') {
      throw new Error(`Active crypto provider '${activeProvider.name || 'custom'}' does not implement exportPrivateKeyPem`);
    }
    return activeProvider.exportPrivateKeyPem(algId, privateKey);
  }

  function importPrivateKeyPem(algId, pem) {
    getAlgorithmSpec(algId);
    if (typeof activeProvider.importPrivateKeyPem !== 'function') {
      throw new Error(`Active crypto provider '${activeProvider.name || 'custom'}' does not implement importPrivateKeyPem`);
    }
    return activeProvider.importPrivateKeyPem(algId, pem);
  }

  function derivePublicKey(algId, privateKey) {
    getAlgorithmSpec(algId);
    if (typeof activeProvider.derivePublicKey !== 'function') {
      throw new Error(`Active crypto provider '${activeProvider.name || 'custom'}' does not implement derivePublicKey`);
    }
    return activeProvider.derivePublicKey(algId, privateKey);
  }

  function sign(algId, messageBytes, privateKey) {
    const spec = getAlgorithmSpec(algId);
    if (spec.kind !== 'signature') {
      throw new Error(`Algorithm '${algId}' does not support single-key signing`);
    }
    const msgBuf = toBytes(messageBytes, 'messageBytes');
    return activeProvider.sign(algId, msgBuf, privateKey);
  }

  function decodeSignatureBytes(algId, signature) {
    if (Buffer.isBuffer(signature)) {
      return signature;
    }
    if (signature instanceof Uint8Array) {
      return Buffer.from(signature.buffer, signature.byteOffset, signature.byteLength);
    }
    if (typeof signature === 'string') {
      if (algId === 'ed25519') {
        if (!/^[0-9a-f]+$/i.test(signature) || signature.length % 2 !== 0) {
          return null;
        }
        return Buffer.from(signature, 'hex');
      }
      const buf = Buffer.from(signature, 'base64');
      if (buf.length === 0 || buf.toString('base64') !== signature) {
        return null;
      }
      return buf;
    }
    return null;
  }

  function verify(algId, messageBytes, publicKey, signature) {
    const spec = getAlgorithmSpec(algId);
    if (spec.kind !== 'signature') {
      throw new Error(`Algorithm '${algId}' does not support single-key verification`);
    }
    const msgBuf = toBytes(messageBytes, 'messageBytes');
    const sigBuf = decodeSignatureBytes(algId, signature);
    if (!sigBuf) {
      return false;
    }
    let resolvedPubKey = publicKey;
    if (typeof publicKey === 'string') {
      try {
        resolvedPubKey = importPublicKey(algId, publicKey);
      } catch {
        return false;
      }
    }
    if (!resolvedPubKey) {
      return false;
    }
    return Boolean(activeProvider.verify(algId, msgBuf, resolvedPubKey, sigBuf));
  }

  function signHybridBatchRoot({ ed25519PrivateKey, mldsaPrivateKey, batchPayload } = {}) {
    if (!ed25519PrivateKey) {
      throw new TypeError('ed25519PrivateKey is required');
    }
    if (!mldsaPrivateKey) {
      throw new TypeError('mldsaPrivateKey is required');
    }
    if (batchPayload === undefined || batchPayload === null) {
      throw new TypeError('batchPayload is required');
    }
    const spec = getAlgorithmSpec('hybrid:ed25519+ml-dsa-65');
    const payloadBuf = toBytes(batchPayload, 'batchPayload');
    const edSig = sign('ed25519', payloadBuf, ed25519PrivateKey);
    const mldsaSig = sign('ml-dsa-65', payloadBuf, mldsaPrivateKey);

    return {
      alg_id: spec.alg_id,
      crypto_version: spec.crypto_version,
      ed25519_sig: Buffer.isBuffer(edSig) ? edSig.toString('hex') : Buffer.from(edSig).toString('hex'),
      mldsa_sig: Buffer.isBuffer(mldsaSig) ? mldsaSig.toString('base64') : Buffer.from(mldsaSig).toString('base64'),
    };
  }

  function verifyHybridBatchRoot({
    ed25519PublicKey,
    mldsaPublicKey,
    batchPayload,
    rootSignature = null,
    signature = null,
    ed25519Sig = null,
    mldsaSig = null,
    algId = null,
  } = {}) {
    const errors = [];
    const sigObj = rootSignature || signature || null;
    const resolvedAlgId = algId ?? sigObj?.alg_id ?? 'hybrid:ed25519+ml-dsa-65';

    if (resolvedAlgId !== 'hybrid:ed25519+ml-dsa-65') {
      errors.push(`unsupported hybrid alg_id: ${String(resolvedAlgId)}`);
      return {
        valid: false,
        alg_id: resolvedAlgId,
        ed25519_valid: false,
        mldsa_valid: false,
        errors,
      };
    }

    if (batchPayload === undefined || batchPayload === null) {
      errors.push('batchPayload is required');
      return {
        valid: false,
        alg_id: resolvedAlgId,
        ed25519_valid: false,
        mldsa_valid: false,
        errors,
      };
    }

    const payloadBuf = toBytes(batchPayload, 'batchPayload');
    const resolvedEdSig = ed25519Sig ?? sigObj?.ed25519_sig ?? null;
    const resolvedMldsaSig = mldsaSig ?? sigObj?.mldsa_sig ?? null;

    let edValid = false;
    if (!ed25519PublicKey) {
      errors.push('ed25519PublicKey is required');
    } else if (!resolvedEdSig) {
      errors.push('ed25519_sig is missing');
    } else {
      edValid = verify('ed25519', payloadBuf, ed25519PublicKey, resolvedEdSig);
      if (!edValid) {
        errors.push('Ed25519 batch root signature verification failed');
      }
    }

    let mldsaValid = false;
    if (!mldsaPublicKey) {
      errors.push('mldsaPublicKey is required');
    } else if (!resolvedMldsaSig) {
      errors.push('mldsa_sig is missing');
    } else {
      mldsaValid = verify('ml-dsa-65', payloadBuf, mldsaPublicKey, resolvedMldsaSig);
      if (!mldsaValid) {
        errors.push('ML-DSA-65 batch root signature verification failed');
      }
    }

    return {
      valid: errors.length === 0 && edValid && mldsaValid,
      alg_id: resolvedAlgId,
      ed25519_valid: edValid,
      mldsa_valid: mldsaValid,
      errors,
    };
  }

  function encapsulate(algId, publicKey) {
    const spec = getAlgorithmSpec(algId);
    if (spec.kind !== 'kem') {
      throw new Error(`Algorithm '${algId}' does not support key encapsulation`);
    }
    const resolvedPubKey = typeof publicKey === 'string' ? importPublicKey(algId, publicKey) : publicKey;
    const res = activeProvider.encapsulate(algId, resolvedPubKey);
    return {
      alg_id: spec.alg_id,
      crypto_version: spec.crypto_version,
      ciphertext: res.ciphertext,
      sharedSecret: res.sharedSecret,
    };
  }

  function decapsulate(algId, ciphertext, privateKey) {
    const spec = getAlgorithmSpec(algId);
    if (spec.kind !== 'kem') {
      throw new Error(`Algorithm '${algId}' does not support key decapsulation`);
    }
    const ctBuf = typeof ciphertext === 'string'
      ? Buffer.from(ciphertext, 'base64')
      : toBytes(ciphertext, 'ciphertext');
    return activeProvider.decapsulate(algId, ctBuf, privateKey);
  }

  return {
    CRYPTO_VERSION,
    ALGORITHM_REGISTRY,
    getAlgorithmSpec,
    listAlgorithms,
    setCryptoProvider,
    getCryptoProvider,
    resetCryptoProvider,
    generateKeyPair,
    keyPairFromSeed,
    exportPublicKey,
    importPublicKey,
    exportPrivateKeyPem,
    importPrivateKeyPem,
    derivePublicKey,
    sign,
    verify,
    signHybridBatchRoot,
    verifyHybridBatchRoot,
    encapsulate,
    decapsulate,
  };
}

const defaultWrapper = createCryptoWrapper();

module.exports = {
  ...defaultWrapper,
  createCryptoWrapper,
  createNodeCryptoProvider,
};
