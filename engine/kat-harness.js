'use strict';
// Air-Gapped KAT & Crypto Property Verification Harness (engine/kat-harness.js).
// Verifies pinned pqc-nist-catalog SHA-256 integrity (fail-closed on tamper),
// executes NIST ACVP KAT vectors, and proves round-trip, tamper rejection,
// downgrade rejection, dual-read backward compatibility, HKDF hybrid combiner
// domain/transcript binding, and constant-time equality behavior.

const crypto = require('crypto');
const { loadCatalog, isEnclaveMode } = require('./datasets');

function runAcvpVectors(catalog) {
  const results = [];
  for (const vec of catalog.acvpKatVectors) {
    try {
      if (vec.primitive === 'SHA3-256') {
        const actual = crypto.createHash('sha3-256').update(Buffer.from(vec.inputHex, 'hex')).digest('hex');
        results.push({ id: vec.id, ok: actual === vec.expectedHex, actual });
      } else if (vec.primitive === 'SHAKE256') {
        const actual = crypto
          .createHash('shake256', { outputLength: vec.outputLength })
          .update(Buffer.from(vec.inputHex, 'hex'))
          .digest('hex');
        results.push({ id: vec.id, ok: actual === vec.expectedHex, actual });
      } else if (vec.primitive === 'HKDF-SHA256') {
        const actual = Buffer.from(
          crypto.hkdfSync(
            'sha256',
            Buffer.from(vec.ikmHex, 'hex'),
            Buffer.from(vec.saltHex, 'hex'),
            Buffer.from(vec.infoHex, 'hex'),
            vec.outputLength
          )
        ).toString('hex');
        results.push({ id: vec.id, ok: actual === vec.expectedHex, actual });
      } else if (vec.primitive === 'AES-256-GCM') {
        const cipher = crypto.createCipheriv(
          'aes-256-gcm',
          Buffer.from(vec.keyHex, 'hex'),
          Buffer.from(vec.ivHex, 'hex')
        );
        if (vec.aadHex) cipher.setAAD(Buffer.from(vec.aadHex, 'hex'));
        const ct = Buffer.concat([cipher.update(Buffer.from(vec.plaintextHex, 'hex')), cipher.final()]).toString('hex');
        const tag = cipher.getAuthTag().toString('hex');
        results.push({
          id: vec.id,
          ok: ct === vec.expectedCiphertextHex && tag === vec.expectedTagHex,
          actual: { ct, tag },
        });
      } else if (vec.primitive === 'PARAMETER-SET-CHECK') {
        const spec = catalog.algorithms[vec.algorithm];
        const ok = Boolean(
          spec &&
          spec.publicKeyBytes === vec.expectedPublicKeyBytes &&
          (vec.expectedCiphertextBytes === undefined || spec.ciphertextBytes === vec.expectedCiphertextBytes) &&
          (vec.expectedSignatureBytes === undefined || spec.signatureBytes === vec.expectedSignatureBytes) &&
          (vec.expectedSharedSecretBytes === undefined || spec.sharedSecretBytes === vec.expectedSharedSecretBytes)
        );
        results.push({ id: vec.id, ok });
      }
    } catch (err) {
      results.push({ id: vec.id, ok: false, error: err.message });
    }
  }
  return results;
}

// Reference versioned { v, alg, kid } agile envelope codec used to verify property invariants
function sealAgileEnvelope(plaintextBuf, keyMap, { v = 2, alg = 'X-Wing+AES-256-GCM', kid = 'k-2026-01' }) {
  const key = keyMap[kid];
  if (!key) throw new Error(`Unknown kid: ${kid}`);
  const nonce = crypto.randomBytes(12);
  const aad = Buffer.from(JSON.stringify({ v, alg, kid }), 'utf8');
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    v,
    alg,
    kid,
    nonce: nonce.toString('base64url'),
    ct: ct.toString('base64url'),
    tag: tag.toString('base64url'),
  };
}

function openAgileEnvelope(env, keyMap, { allowedAlgs, minVersion = 1 }) {
  if (!env || typeof env !== 'object') throw new Error('Invalid envelope');
  if (!Number.isInteger(env.v) || env.v < minVersion) {
    throw new Error(`Downgrade rejected: envelope v=${env.v} < minVersion=${minVersion}`);
  }
  if (!allowedAlgs.has(env.alg)) {
    throw new Error(`Disallowed algorithm rejected: ${env.alg}`);
  }
  const key = keyMap[env.kid];
  if (!key) throw new Error(`Unknown kid: ${env.kid}`);
  const aad = Buffer.from(JSON.stringify({ v: env.v, alg: env.alg, kid: env.kid }), 'utf8');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(env.nonce, 'base64url'));
  decipher.setAAD(aad);
  decipher.setAuthTag(Buffer.from(env.tag, 'base64url'));
  return Buffer.concat([decipher.update(Buffer.from(env.ct, 'base64url')), decipher.final()]);
}

function deriveHybridKey({ pqSs, classicalSs, pqCt, classicalCt, classicalPk, domain = 'cipherpunk-xwing-v1' }) {
  const ikm = Buffer.concat([pqSs, classicalSs]);
  const info = Buffer.concat([Buffer.from(domain, 'utf8'), pqCt, classicalCt, classicalPk]);
  return Buffer.from(crypto.hkdfSync('sha256', ikm, Buffer.alloc(32, 0), info, 32));
}

function runPropertyChecks() {
  const checks = [];
  const keyV1 = crypto.randomBytes(32);
  const keyV2 = crypto.randomBytes(32);
  const keyMap = { 'k-v1': keyV1, 'k-v2': keyV2 };
  const sample = Buffer.from('cipherpunk-kat-roundtrip-payload', 'utf8');

  // 1. Round-trip encrypt/decrypt
  const envV2 = sealAgileEnvelope(sample, keyMap, { v: 2, alg: 'X-Wing+AES-256-GCM', kid: 'k-v2' });
  const decV2 = openAgileEnvelope(envV2, keyMap, {
    allowedAlgs: new Set(['X-Wing+AES-256-GCM']),
    minVersion: 2,
  });
  checks.push({ id: 'PROP-ROUNDTRIP', ok: crypto.timingSafeEqual(sample, decV2) });

  // 2. Tamper rejection (ciphertext bit flip + auth tag bit flip + AAD kid tamper)
  const tamperedCt = { ...envV2 };
  const rawCt = Buffer.from(tamperedCt.ct, 'base64url');
  rawCt[0] ^= 0xff;
  tamperedCt.ct = rawCt.toString('base64url');
  let ctTamperRejected = false;
  try {
    openAgileEnvelope(tamperedCt, keyMap, { allowedAlgs: new Set(['X-Wing+AES-256-GCM']), minVersion: 2 });
  } catch {
    ctTamperRejected = true;
  }
  const tamperedTag = { ...envV2 };
  const rawTag = Buffer.from(tamperedTag.tag, 'base64url');
  rawTag[0] ^= 0x01;
  tamperedTag.tag = rawTag.toString('base64url');
  let tagTamperRejected = false;
  try {
    openAgileEnvelope(tamperedTag, keyMap, { allowedAlgs: new Set(['X-Wing+AES-256-GCM']), minVersion: 2 });
  } catch {
    tagTamperRejected = true;
  }
  let aadTamperRejected = false;
  try {
    openAgileEnvelope({ ...envV2, kid: 'k-v1' }, keyMap, { allowedAlgs: new Set(['X-Wing+AES-256-GCM']), minVersion: 2 });
  } catch {
    aadTamperRejected = true;
  }
  checks.push({ id: 'PROP-TAMPER-REJECT', ok: ctTamperRejected && tagTamperRejected && aadTamperRejected });

  // 3. Sign/verify round-trip + signature tamper rejection (Ed25519 universal + ML-DSA-65 when runtime supports FIPS 204)
  const edKeys = crypto.generateKeyPairSync('ed25519');
  const edSig = crypto.sign(null, sample, edKeys.privateKey);
  const edValid = crypto.verify(null, sample, edKeys.publicKey, edSig);
  const edSigTampered = Buffer.from(edSig);
  edSigTampered[0] ^= 0x80;
  const edTamperRejected = !crypto.verify(null, sample, edKeys.publicKey, edSigTampered);
  const edPayloadTamperRejected = !crypto.verify(null, Buffer.concat([sample, Buffer.from('!')]), edKeys.publicKey, edSig);
  checks.push({ id: 'PROP-SIGN-VERIFY-ROUNDTRIP', ok: edValid });
  checks.push({ id: 'PROP-SIGNATURE-TAMPER-REJECT', ok: edTamperRejected && edPayloadTamperRejected });

  try {
    const mlDsaKeys = crypto.generateKeyPairSync('ml-dsa-65');
    const pqSig = crypto.sign(null, sample, mlDsaKeys.privateKey);
    const pqValid = crypto.verify(null, sample, mlDsaKeys.publicKey, pqSig);
    const pqTampered = Buffer.from(pqSig);
    pqTampered[0] ^= 0x01;
    const pqRejected = !crypto.verify(null, sample, mlDsaKeys.publicKey, pqTampered);
    checks.push({ id: 'PROP-MLDSA65-SIGN-VERIFY', ok: pqValid && pqRejected, mode: 'native-fips204' });
  } catch {
    // Node < 24.7 / OpenSSL < 3.5 lacks native ML-DSA-65; Ed25519 sign/verify + tamper checks already enforced above
  }

  // 4. Downgrade rejection (minVersion=2 rejects v=1, alg='none', and disallowed classical alg)
  const envV1 = sealAgileEnvelope(sample, keyMap, { v: 1, alg: 'AES-256-GCM', kid: 'k-v1' });
  let downgradeRejected = false;
  try {
    openAgileEnvelope(envV1, keyMap, { allowedAlgs: new Set(['AES-256-GCM', 'X-Wing+AES-256-GCM']), minVersion: 2 });
  } catch {
    downgradeRejected = true;
  }
  let algNoneRejected = false;
  try {
    openAgileEnvelope({ ...envV2, alg: 'none' }, keyMap, { allowedAlgs: new Set(['X-Wing+AES-256-GCM']), minVersion: 1 });
  } catch {
    algNoneRejected = true;
  }
  let classicalAlgRejected = false;
  try {
    openAgileEnvelope({ ...envV1, v: 2 }, keyMap, { allowedAlgs: new Set(['X-Wing+AES-256-GCM']), minVersion: 2 });
  } catch {
    classicalAlgRejected = true;
  }
  checks.push({ id: 'PROP-DOWNGRADE-REJECT', ok: downgradeRejected && algNoneRejected && classicalAlgRejected });

  // 5. Dual-read backward compatibility (Wave 2/3 reads both v1 and v2)
  const dualAllowed = new Set(['AES-256-GCM', 'X-Wing+AES-256-GCM']);
  const dualV1 = openAgileEnvelope(envV1, keyMap, { allowedAlgs: dualAllowed, minVersion: 1 });
  const dualV2 = openAgileEnvelope(envV2, keyMap, { allowedAlgs: dualAllowed, minVersion: 1 });
  checks.push({
    id: 'PROP-DUAL-READ-COMPAT',
    ok: crypto.timingSafeEqual(sample, dualV1) && crypto.timingSafeEqual(sample, dualV2),
  });

  // 6. Hybrid combiner HKDF ciphertext & domain binding
  const baseInputs = {
    pqSs: crypto.randomBytes(32),
    classicalSs: crypto.randomBytes(32),
    pqCt: crypto.randomBytes(64),
    classicalCt: crypto.randomBytes(32),
    classicalPk: crypto.randomBytes(32),
  };
  const k1 = deriveHybridKey(baseInputs);
  const kDiffCt = deriveHybridKey({ ...baseInputs, pqCt: crypto.randomBytes(64) });
  const kDiffDomain = deriveHybridKey({ ...baseInputs, domain: 'other-domain-v1' });
  checks.push({
    id: 'PROP-HYBRID-COMBINER-BINDING',
    ok: !k1.equals(kDiffCt) && !k1.equals(kDiffDomain),
  });

  // 7. Constant-time comparison sanity (timingSafeEqual exact behavior + mismatched-length guard)
  const macA = crypto.createHmac('sha256', keyV2).update(sample).digest();
  const macB = crypto.createHmac('sha256', keyV2).update(sample).digest();
  const macBad = Buffer.from(macB);
  macBad[macBad.length - 1] ^= 0x01;
  let lenMismatchThrows = false;
  try {
    crypto.timingSafeEqual(macA, macA.subarray(0, 16));
  } catch {
    lenMismatchThrows = true;
  }
  checks.push({
    id: 'PROP-CONSTANT-TIME-MAC',
    ok: crypto.timingSafeEqual(macA, macB) === true && crypto.timingSafeEqual(macA, macBad) === false && lenMismatchThrows,
  });

  return checks;
}

function runKatHarness(options = {}) {
  // Fail-closed: loadCatalog throws if catalog SHA-256 digest does not match pinned digest
  const loaded = loadCatalog(options);
  const katResults = runAcvpVectors(loaded.data);
  const propertyResults = runPropertyChecks();
  const allChecks = [...katResults, ...propertyResults];
  const passed = allChecks.filter((c) => c.ok).length;
  const failed = allChecks.length - passed;

  return {
    persona: 'cipherpunk',
    wireEnvelope: '[CIPHERPUNK-CRYPTO]',
    mode: 'kat',
    enclave: isEnclaveMode(options, options.env || process.env),
    catalog: {
      id: loaded.data.id,
      version: loaded.data.catalogVersion,
      sha256: loaded.integrity.actualSha256,
      verified: loaded.integrity.ok,
    },
    summary: {
      total: allChecks.length,
      passed,
      failed,
      ok: failed === 0,
    },
    katVectors: katResults,
    propertyChecks: propertyResults,
  };
}

module.exports = {
  runAcvpVectors,
  sealAgileEnvelope,
  openAgileEnvelope,
  deriveHybridKey,
  runPropertyChecks,
  runKatHarness,
};
