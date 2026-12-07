'use strict';
// Air-gapped pinned NIST PQC Catalog (engine/datasets.js).
// Zero runtime dependencies. Provides FIPS 203/204/205/206 parameter sets,
// IETF X-Wing/HPKE/TLS codepoints, CNSA 2.0 & NIST IR 8547 deadlines,
// runtime PQC support matrix, and NIST ACVP KAT vectors with SHA-256 integrity.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { canonicalJsonStringify } = require('../lib/censor');
const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  readJsonObjectBounded,
  resolveContainedPath,
  resolveCrewConfigDir,
} = require('../lib/fs-safe');

const CATALOG_DATA = Object.freeze({
  id: 'pqc-nist-catalog',
  schemaVersion: 1,
  catalogVersion: '2026.12.0',
  publishedAt: '2026-12-01',
  sourceRefs: [
    'NIST FIPS 203 (ML-KEM)',
    'NIST FIPS 204 (ML-DSA)',
    'NIST FIPS 205 (SLH-DSA)',
    'NIST FIPS 206 Draft (FN-DSA)',
    'NIST IR 8547 (Transition to Post-Quantum Cryptography Standards)',
    'NSA CNSA 2.0 Algorithm Suite',
    'IETF draft-connolly-cfrg-xwing-kem / RFC 9180 HPKE / TLS 1.3 MLKEM Hybrid NamedGroups',
  ],
  algorithms: {
    'ML-KEM-512': {
      standard: 'FIPS 203',
      family: 'KEM',
      nistLevel: 1,
      oid: '2.16.840.1.101.3.4.4.1',
      publicKeyBytes: 800,
      secretKeyBytes: 1632,
      ciphertextBytes: 768,
      sharedSecretBytes: 32,
      quantumSafe: true,
      cnsa2Approved: false,
    },
    'ML-KEM-768': {
      standard: 'FIPS 203',
      family: 'KEM',
      nistLevel: 3,
      oid: '2.16.840.1.101.3.4.4.2',
      publicKeyBytes: 1184,
      secretKeyBytes: 2400,
      ciphertextBytes: 1088,
      sharedSecretBytes: 32,
      quantumSafe: true,
      cnsa2Approved: false,
      recommendedDefault: true,
    },
    'ML-KEM-1024': {
      standard: 'FIPS 203',
      family: 'KEM',
      nistLevel: 5,
      oid: '2.16.840.1.101.3.4.4.3',
      publicKeyBytes: 1568,
      secretKeyBytes: 3168,
      ciphertextBytes: 1568,
      sharedSecretBytes: 32,
      quantumSafe: true,
      cnsa2Approved: true,
    },
    'X-Wing': {
      standard: 'IETF-X-Wing',
      family: 'HYBRID-KEM',
      components: ['ML-KEM-768', 'X25519'],
      nistLevel: 3,
      oid: '1.3.6.1.4.1.62253.25722',
      publicKeyBytes: 1216,
      secretKeyBytes: 32,
      ciphertextBytes: 1120,
      sharedSecretBytes: 32,
      quantumSafe: true,
      hybrid: true,
      recommendedDefault: true,
    },
    'X25519MLKEM768': {
      standard: 'IETF-TLS-Hybrid-KEM',
      family: 'HYBRID-KEM',
      components: ['X25519', 'ML-KEM-768'],
      nistLevel: 3,
      tlsCodepoint: '0x11ec',
      tlsCodepointInt: 4588,
      publicKeyBytes: 1216,
      ciphertextBytes: 1120,
      sharedSecretBytes: 64,
      quantumSafe: true,
      hybrid: true,
      recommendedDefault: true,
    },
    'SecP256r1MLKEM768': {
      standard: 'IETF-TLS-Hybrid-KEM',
      family: 'HYBRID-KEM',
      components: ['P-256', 'ML-KEM-768'],
      nistLevel: 3,
      tlsCodepoint: '0x11eb',
      tlsCodepointInt: 4587,
      publicKeyBytes: 1249,
      ciphertextBytes: 1153,
      sharedSecretBytes: 64,
      quantumSafe: true,
      hybrid: true,
    },
    'ML-DSA-44': {
      standard: 'FIPS 204',
      family: 'SIGNATURE',
      nistLevel: 2,
      oid: '2.16.840.1.101.3.4.3.17',
      publicKeyBytes: 1312,
      secretKeyBytes: 2560,
      signatureBytes: 2420,
      quantumSafe: true,
      cnsa2Approved: false,
    },
    'ML-DSA-65': {
      standard: 'FIPS 204',
      family: 'SIGNATURE',
      nistLevel: 3,
      oid: '2.16.840.1.101.3.4.3.18',
      publicKeyBytes: 1952,
      secretKeyBytes: 4032,
      signatureBytes: 3309,
      quantumSafe: true,
      cnsa2Approved: false,
      recommendedDefault: true,
    },
    'ML-DSA-87': {
      standard: 'FIPS 204',
      family: 'SIGNATURE',
      nistLevel: 5,
      oid: '2.16.840.1.101.3.4.3.19',
      publicKeyBytes: 2592,
      secretKeyBytes: 4896,
      signatureBytes: 4627,
      quantumSafe: true,
      cnsa2Approved: true,
    },
    'SLH-DSA-SHA2-128s': {
      standard: 'FIPS 205',
      family: 'SIGNATURE',
      nistLevel: 1,
      oid: '2.16.840.1.101.3.4.3.20',
      publicKeyBytes: 32,
      secretKeyBytes: 64,
      signatureBytes: 7856,
      quantumSafe: true,
      statelessHashBased: true,
    },
    'SLH-DSA-SHA2-128f': {
      standard: 'FIPS 205',
      family: 'SIGNATURE',
      nistLevel: 1,
      oid: '2.16.840.1.101.3.4.3.21',
      publicKeyBytes: 32,
      secretKeyBytes: 64,
      signatureBytes: 17088,
      quantumSafe: true,
      statelessHashBased: true,
    },
    'SLH-DSA-SHA2-192s': {
      standard: 'FIPS 205',
      family: 'SIGNATURE',
      nistLevel: 3,
      oid: '2.16.840.1.101.3.4.3.22',
      publicKeyBytes: 48,
      secretKeyBytes: 96,
      signatureBytes: 16224,
      quantumSafe: true,
      statelessHashBased: true,
    },
    'SLH-DSA-SHA2-256s': {
      standard: 'FIPS 205',
      family: 'SIGNATURE',
      nistLevel: 5,
      oid: '2.16.840.1.101.3.4.3.24',
      publicKeyBytes: 64,
      secretKeyBytes: 128,
      signatureBytes: 29792,
      quantumSafe: true,
      statelessHashBased: true,
    },
    'FN-DSA-512': {
      standard: 'FIPS 206-Draft',
      family: 'SIGNATURE',
      nistLevel: 1,
      publicKeyBytes: 897,
      secretKeyBytes: 1281,
      signatureBytes: 666,
      quantumSafe: true,
    },
    'FN-DSA-1024': {
      standard: 'FIPS 206-Draft',
      family: 'SIGNATURE',
      nistLevel: 5,
      publicKeyBytes: 1793,
      secretKeyBytes: 2305,
      signatureBytes: 1280,
      quantumSafe: true,
    },
  },
  tlsCodepoints: {
    X25519MLKEM768: { hex: '0x11ec', decimal: 4588, status: 'preferred-hybrid' },
    SecP256r1MLKEM768: { hex: '0x11eb', decimal: 4587, status: 'supported-hybrid' },
    SecP384r1MLKEM1024: { hex: '0x11ed', decimal: 4589, status: 'cnsa2-hybrid' },
    MLKEM512: { hex: '0x0200', decimal: 512, status: 'pure-pqc' },
    MLKEM768: { hex: '0x0201', decimal: 513, status: 'pure-pqc' },
    MLKEM1024: { hex: '0x0202', decimal: 514, status: 'pure-pqc' },
    X25519: { hex: '0x001d', decimal: 29, status: 'classical-only' },
    secp256r1: { hex: '0x0017', decimal: 23, status: 'classical-only' },
    secp384r1: { hex: '0x0018', decimal: 24, status: 'classical-only' },
  },
  hpkeCodepoints: {
    'X-Wing': { kemId: '0x647a', kdf: 'HKDF-SHA256', aead: 'AES-256-GCM' },
    'ML-KEM-768': { kemId: '0x0041', kdf: 'HKDF-SHA256', aead: 'AES-256-GCM' },
    'ML-KEM-1024': { kemId: '0x0042', kdf: 'HKDF-SHA384', aead: 'AES-256-GCM' },
  },
  deadlines: {
    nistIr8547: {
      deprecate112BitYear: 2030,
      disallowQuantumVulnerableYear: 2035,
      reference: 'NIST IR 8547',
    },
    cnsa2: {
      softwareFirmwareSigningYear: 2025,
      webBrowserServersCloudYear: 2025,
      networkingEquipmentYear: 2026,
      exclusivelyCnsa2Year: 2030,
      fullTransitionYear: 2033,
      reference: 'NSA CNSA 2.0',
    },
  },
  runtimeMatrix: {
    openssl: { minVersion: '3.5.0', features: ['ML-KEM', 'ML-DSA', 'SLH-DSA', 'X25519MLKEM768'] },
    node: { minVersion: '24.7.0', features: ['ML-KEM', 'ML-DSA', 'OpenSSL 3.5+'], fallbackNote: 'Node 18-22 require OpenSSL 3.5+ / liboqs or edge TLS termination' },
    go: { minVersion: '1.24.0', fullPqcVersion: '1.27.0', features: ['crypto/mlkem', 'X25519MLKEM768 TLS default'] },
    java: { minVersion: '24.0.0', ltsVersion: '27.0.0', features: ['JEP 496 ML-KEM', 'JEP 497 ML-DSA'] },
    dotnet: { minVersion: '10.0.0', features: ['MLKem', 'MLDsa', 'SlhDsa'] },
    rust: { crates: ['ml-kem', 'ml-dsa', 'aws-lc-rs', 'rustls'], minRustls: '0.23.0' },
  },
  acvpKatVectors: [
    {
      id: 'NIST-SHA3-256-EMPTY',
      primitive: 'SHA3-256',
      standard: 'FIPS 202 / ML-KEM internal',
      inputHex: '',
      expectedHex: 'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a',
    },
    {
      id: 'NIST-SHAKE256-ABC-32',
      primitive: 'SHAKE256',
      standard: 'FIPS 202 / FIPS 203-204 XOF',
      inputHex: '616263',
      outputLength: 32,
      expectedHex: '483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739',
    },
    {
      id: 'RFC5869-HKDF-SHA256-TC1',
      primitive: 'HKDF-SHA256',
      standard: 'RFC 5869 / Hybrid Combiner KDF',
      ikmHex: '0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b',
      saltHex: '000102030405060708090a0b0c',
      infoHex: 'f0f1f2f3f4f5f6f7f8f9',
      outputLength: 42,
      expectedHex: '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
    },
    {
      id: 'NIST-AES-256-GCM-EMPTY-TAG',
      primitive: 'AES-256-GCM',
      standard: 'NIST SP 800-38D',
      keyHex: '0000000000000000000000000000000000000000000000000000000000000000',
      ivHex: '000000000000000000000000',
      aadHex: '',
      plaintextHex: '',
      expectedCiphertextHex: '',
      expectedTagHex: '530f8afbc74536b9a963b4f1c4cb738b',
    },
    {
      id: 'FIPS203-MLKEM768-SIZES',
      primitive: 'PARAMETER-SET-CHECK',
      standard: 'FIPS 203',
      algorithm: 'ML-KEM-768',
      expectedPublicKeyBytes: 1184,
      expectedCiphertextBytes: 1088,
      expectedSharedSecretBytes: 32,
    },
    {
      id: 'FIPS204-MLDSA65-SIZES',
      primitive: 'PARAMETER-SET-CHECK',
      standard: 'FIPS 204',
      algorithm: 'ML-DSA-65',
      expectedPublicKeyBytes: 1952,
      expectedSignatureBytes: 3309,
    },
  ],
});

function computeCatalogSha256(catalogData = CATALOG_DATA) {
  return crypto
    .createHash('sha256')
    .update(canonicalJsonStringify(catalogData), 'utf8')
    .digest('hex');
}

// Pinned SHA-256 of canonical CATALOG_DATA (verified fail-closed at load/KAT time).
const PINNED_CATALOG_SHA256 = '2e957333e9ff3f0a11ab54cadb6f33a97facb5b5784566305e61204a9968987e';

function isEnclaveMode(options = {}, env = process.env) {
  if (options && options.enclave === true) return true;
  const safe = env || process.env;
  const raw = String(safe.CIPHERPUNK_ENCLAVE || safe.CREW_ENCLAVE || '').trim().toLowerCase();
  return raw === '1' || raw === 'true' || raw === 'yes' || raw === 'on';
}

function verifyCatalogIntegrity(catalogObj = CATALOG_DATA, expectedSha256 = PINNED_CATALOG_SHA256) {
  if (!catalogObj || typeof catalogObj !== 'object' || Array.isArray(catalogObj)) {
    return {
      ok: false,
      expectedSha256,
      actualSha256: null,
      reason: 'Catalog payload must be a plain JSON object',
    };
  }
  const actualSha256 = computeCatalogSha256(catalogObj);
  const expectedBuf = Buffer.from(String(expectedSha256 || ''), 'utf8');
  const actualBuf = Buffer.from(actualSha256, 'utf8');
  const match = expectedBuf.length === actualBuf.length && crypto.timingSafeEqual(expectedBuf, actualBuf);
  if (!match) {
    return {
      ok: false,
      expectedSha256,
      actualSha256,
      reason: 'Catalog SHA-256 integrity mismatch (possible tamper)',
    };
  }
  return {
    ok: true,
    expectedSha256,
    actualSha256,
    catalogId: catalogObj.id,
    catalogVersion: catalogObj.catalogVersion,
  };
}

function getDatasetsDir(env = process.env) {
  return path.join(resolveCrewConfigDir(env), 'datasets');
}

function resolveDiskCatalogPath(env = process.env) {
  const datasetsDir = getDatasetsDir(env);
  const crewDir = resolveCrewConfigDir(env);
  assertNoAncestorSymlinks(datasetsDir, 'datasets directory', crewDir);
  const dirStat = assertNotSymlinkIfExists(datasetsDir, 'datasets directory');
  if (!dirStat) {
    return { datasetsDir, catalogPath: path.join(datasetsDir, 'pqc-nist-catalog.json'), exists: false };
  }
  if (!dirStat.isDirectory()) {
    throw new Error(`Datasets path is not a directory: ${datasetsDir}`);
  }
  const contained = resolveContainedPath(datasetsDir, 'pqc-nist-catalog.json', 'PQC catalog file');
  const fileStat = assertNotSymlinkIfExists(contained.absPath, 'PQC catalog file');
  if (fileStat && !fileStat.isFile()) {
    throw new Error(`Refusing non-regular PQC catalog file: ${contained.absPath}`);
  }
  return { datasetsDir, catalogPath: contained.absPath, exists: Boolean(fileStat) };
}

function loadCatalog(options = {}) {
  const env = options.env || process.env;
  let data = CATALOG_DATA;
  let expectedSha = options.expectedSha256 || PINNED_CATALOG_SHA256;
  let source = 'bundled-airgapped';
  let diskStatus = 'missing';

  if (options.catalogPath) {
    const resolvedPath = path.resolve(options.catalogPath);
    assertNoAncestorSymlinks(resolvedPath, 'PQC catalog file');
    const raw = readJsonObjectBounded(resolvedPath, 512 * 1024, 'PQC catalog file');
    if (raw.sha256 && raw.data && typeof raw.data === 'object') {
      data = raw.data;
      expectedSha = options.expectedSha256 || raw.sha256;
    } else {
      data = raw;
    }
    source = 'file';
    diskStatus = 'file';
  } else if (options.catalogOverride) {
    data = options.catalogOverride;
    source = 'override';
    diskStatus = 'override';
  } else {
    const disk = resolveDiskCatalogPath(env);
    if (disk.exists) {
      const raw = readJsonObjectBounded(disk.catalogPath, 512 * 1024, 'PQC catalog file', disk.datasetsDir);
      if (raw.sha256 && raw.data && typeof raw.data === 'object') {
        data = raw.data;
        expectedSha = options.expectedSha256 || PINNED_CATALOG_SHA256;
      } else {
        data = raw;
      }
      source = 'disk-catalog';
      diskStatus = 'synced';
    }
  }

  const integrity = verifyCatalogIntegrity(data, expectedSha);
  if (!integrity.ok) {
    const err = new Error(`Fail-closed catalog integrity error: ${integrity.reason}`);
    err.code = 'CATALOG_INTEGRITY_FAILED';
    err.integrity = integrity;
    throw err;
  }

  return {
    data,
    source,
    diskStatus,
    integrity,
  };
}

function inspectDatasets(options = {}) {
  const loaded = loadCatalog(options);
  return {
    enclave: isEnclaveMode(options, options.env || process.env),
    networkRequired: false,
    verifyMode: Boolean(options.verify),
    datasets: [
      {
        id: loaded.data.id,
        version: loaded.data.catalogVersion,
        publishedAt: loaded.data.publishedAt,
        source: loaded.source,
        diskStatus: loaded.diskStatus,
        sha256: loaded.integrity.actualSha256,
        verified: loaded.integrity.ok,
        algorithmCount: Object.keys(loaded.data.algorithms).length,
        katVectorCount: loaded.data.acvpKatVectors.length,
      },
    ],
  };
}

module.exports = {
  CATALOG_DATA,
  PINNED_CATALOG_SHA256,
  getDatasetsDir,
  resolveDiskCatalogPath,
  computeCatalogSha256,
  isEnclaveMode,
  verifyCatalogIntegrity,
  loadCatalog,
  inspectDatasets,
};
