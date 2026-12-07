'use strict';
// Attested Live TLS & Certificate PQC Probe (engine/tls-cert-probe.js).
// Loopback (127.0.0.1 / ::1 / localhost) is allowed by default.
// Remote hosts require explicit signed, unexpired scope attestation.
// --enclave hard-blocks all outbound network probes.

const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const path = require('path');
const tls = require('tls');
const { isEnclaveMode } = require('./datasets');
const { canonicalJsonStringify, sanitizeText } = require('../lib/censor');
const { assertNoAncestorSymlinks, assertNotSymlinkIfExists, readJsonObjectBounded, writeAtomicNoFollow } = require('../lib/fs-safe');

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);
const BLOCKED_METADATA_HOSTS = new Set([
  '169.254.169.254',
  'metadata.google.internal',
  'metadata.goog',
  '100.100.100.200',
  'fd00:ec2::254',
]);
const PQC_TLS_GROUPS = new Set([
  'X25519MLKEM768',
  'SecP256r1MLKEM768',
  'SecP384r1MLKEM1024',
  'MLKEM512',
  'MLKEM768',
  'MLKEM1024',
  'x25519_mlkem768',
]);

function normalizeHost(rawHost) {
  return String(rawHost || '')
    .trim()
    .replace(/^\[|\]$/g, '')
    .toLowerCase();
}

function isLoopbackHost(host) {
  const norm = normalizeHost(host);
  if (LOOPBACK_HOSTS.has(norm)) return true;
  if (net.isIPv4(norm) && norm.startsWith('127.')) return true;
  return false;
}

function isBlockedSsrfHost(host) {
  const norm = normalizeHost(host);
  if (BLOCKED_METADATA_HOSTS.has(norm)) return true;
  if (norm.startsWith('169.254.')) return true;
  if (norm.startsWith('::ffff:169.254.') || norm === '::ffff:a9fe:a9fe') return true;
  if (norm === '0.0.0.0' || norm === '::') return true;
  return false;
}

function computeAttestationDigest(payload) {
  const clone = { ...payload };
  delete clone.attestationSha256;
  return crypto
    .createHash('sha256')
    .update(canonicalJsonStringify(clone), 'utf8')
    .digest('hex');
}

function verifyScopeAttestation(attestationPath, targetHost, options = {}) {
  if (!attestationPath) {
    return {
      ok: false,
      code: 'REMOTE_ATTESTATION_REQUIRED',
      reason: `Remote TLS probe to "${targetHost}" refused: explicit signed scope attestation (--attestation <file>) is required for non-loopback hosts.`,
    };
  }

  let doc;
  try {
    doc = readJsonObjectBounded(attestationPath, 64 * 1024, 'TLS scope attestation');
  } catch (err) {
    return {
      ok: false,
      code: 'ATTESTATION_UNREADABLE',
      reason: `Failed to read attestation file: ${err.message}`,
    };
  }

  if (doc.kind !== 'cipherpunk-tls-probe-attestation' || doc.schemaVersion !== 1) {
    return {
      ok: false,
      code: 'ATTESTATION_INVALID_SCHEMA',
      reason: 'Attestation must have kind="cipherpunk-tls-probe-attestation" and schemaVersion=1.',
    };
  }
  if (typeof doc.approvedBy !== 'string' || !doc.approvedBy.trim()) {
    return { ok: false, code: 'ATTESTATION_MISSING_APPROVER', reason: 'Attestation missing approvedBy.' };
  }
  if (!Array.isArray(doc.allowedHosts) || doc.allowedHosts.length === 0) {
    return { ok: false, code: 'ATTESTATION_MISSING_HOSTS', reason: 'Attestation missing allowedHosts[].' };
  }
  const normHost = normalizeHost(targetHost);
  const allowed = doc.allowedHosts.map(normalizeHost);
  if (!allowed.includes(normHost)) {
    return {
      ok: false,
      code: 'ATTESTATION_HOST_NOT_IN_SCOPE',
      reason: `Host "${normHost}" is not in attested allowedHosts.`,
    };
  }

  const nowMs = options.nowMs !== undefined ? options.nowMs : Date.now();
  const expMs = Date.parse(String(doc.expiresAtUtc || ''));
  if (!Number.isFinite(expMs) || expMs <= nowMs) {
    return {
      ok: false,
      code: 'ATTESTATION_EXPIRED',
      reason: 'Remote TLS probe attestation is missing or expired.',
    };
  }

  const expectedDigest = computeAttestationDigest(doc);
  const provided = String(doc.attestationSha256 || '');
  const a = Buffer.from(expectedDigest, 'utf8');
  const b = Buffer.from(provided, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return {
      ok: false,
      code: 'ATTESTATION_SIGNATURE_MISMATCH',
      reason: 'Attestation SHA-256 digest mismatch (tampered or unsigned).',
    };
  }

  return {
    ok: true,
    approvedBy: doc.approvedBy,
    expiresAtUtc: doc.expiresAtUtc,
    attestationSha256: expectedDigest,
  };
}

function classifyCertPublicKey(cert) {
  if (!cert || typeof cert !== 'object') {
    return { algorithm: 'unknown', bits: 0, quantumSafe: false };
  }
  const bits = Number(cert.bits) || 0;
  if (cert.asn1Curve) {
    return { algorithm: `ECDSA-${cert.asn1Curve}`, bits, quantumSafe: false };
  }
  if (cert.modulus) {
    return { algorithm: `RSA-${bits || 2048}`, bits: bits || 2048, quantumSafe: false };
  }
  return { algorithm: 'unknown', bits, quantumSafe: false };
}

function singleTlsHandshake({ host, port, servername, ecdhCurve, timeoutMs, rejectUnauthorized }) {
  return new Promise((resolve) => {
    const startMs = Date.now();
    let settled = false;
    const finish = (payload) => {
      if (settled) return;
      settled = true;
      resolve(payload);
    };

    const socket = tls.connect({
      host,
      port,
      servername: servername || (net.isIP(host) ? undefined : host),
      rejectUnauthorized: Boolean(rejectUnauthorized),
      ...(ecdhCurve ? { ecdhCurve } : {}),
    });

    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      finish({ ok: false, error: `TLS handshake timed out after ${timeoutMs}ms` });
    });

    socket.once('secureConnect', () => {
      try {
        const protocol = socket.getProtocol() || 'unknown';
        const cipher = socket.getCipher() || {};
        const ephemeral = typeof socket.getEphemeralKeyInfo === 'function' ? (socket.getEphemeralKeyInfo() || {}) : {};
        const peerCert = socket.getPeerCertificate(true) || {};
        const chain = [];
        const seenFp = new Set();
        let cur = peerCert;
        while (cur && cur.fingerprint256 && !seenFp.has(cur.fingerprint256) && chain.length < 8) {
          seenFp.add(cur.fingerprint256);
          const pkInfo = classifyCertPublicKey(cur);
          chain.push({
            subjectCN: cur.subject && cur.subject.CN ? sanitizeText(String(cur.subject.CN), 128) : '',
            issuerCN: cur.issuer && cur.issuer.CN ? sanitizeText(String(cur.issuer.CN), 128) : '',
            validFrom: cur.valid_from || '',
            validTo: cur.valid_to || '',
            algorithm: pkInfo.algorithm,
            bits: pkInfo.bits,
            quantumSafe: pkInfo.quantumSafe,
          });
          if (!cur.issuerCertificate || cur.issuerCertificate === cur) break;
          cur = cur.issuerCertificate;
        }

        const negotiatedGroup = ephemeral.name || ephemeral.type || 'unknown';
        const pqcHybridNegotiated = PQC_TLS_GROUPS.has(negotiatedGroup) || /mlkem/i.test(negotiatedGroup);

        socket.end();
        finish({
          ok: true,
          elapsedMs: Date.now() - startMs,
          protocol,
          cipher: cipher.name || 'unknown',
          keyExchangeGroup: negotiatedGroup,
          keyExchangeSize: ephemeral.size || 0,
          pqcHybridNegotiated,
          certChain: chain,
        });
      } catch (err) {
        socket.destroy();
        finish({ ok: false, error: err.message });
      }
    });

    socket.once('error', (err) => {
      finish({ ok: false, error: err && err.message ? err.message : String(err) });
    });
  });
}

async function probeTlsEndpoint(options = {}) {
  const host = normalizeHost(options.host || '127.0.0.1');
  const port = Number(options.port || 443);
  const enclave = isEnclaveMode(options, options.env || process.env);

  if (enclave) {
    const err = new Error('Hard-blocked in --enclave mode: outbound network TLS probing is disabled in air-gapped enclave environments.');
    err.code = 'ENCLAVE_NETWORK_BLOCKED';
    throw err;
  }

  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
    const err = new Error(`Invalid probe target: host="${host}", port=${port}`);
    err.code = 'INVALID_PROBE_TARGET';
    throw err;
  }

  if (isBlockedSsrfHost(host)) {
    const err = new Error(`Refusing probe to blocked SSRF/metadata address: ${host}`);
    err.code = 'SSRF_BLOCKED';
    throw err;
  }

  const loopback = isLoopbackHost(host);
  let attestation = null;
  if (!loopback) {
    const check = verifyScopeAttestation(options.attestation, host, options);
    if (!check.ok) {
      const err = new Error(check.reason);
      err.code = check.code;
      throw err;
    }
    attestation = check;
  }

  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : 4000;
  const rejectUnauthorized = options.rejectUnauthorized !== undefined ? Boolean(options.rejectUnauthorized) : !loopback;

  // Attempt hybrid-first handshake, then classical fallback check
  const primary = await singleTlsHandshake({
    host,
    port,
    servername: options.servername,
    ecdhCurve: options.ecdhCurve || undefined,
    timeoutMs,
    rejectUnauthorized,
  });

  const classicalFallback = await singleTlsHandshake({
    host,
    port,
    servername: options.servername,
    ecdhCurve: 'X25519:P-256',
    timeoutMs,
    rejectUnauthorized,
  });

  return {
    persona: 'cipherpunk',
    wireEnvelope: '[CIPHERPUNK-CRYPTO]',
    mode: 'probe',
    target: { host, port, loopback },
    enclave: false,
    attestation: loopback ? { mode: 'loopback-default' } : attestation,
    primary,
    classicalFallback: {
      ok: classicalFallback.ok,
      protocol: classicalFallback.protocol || null,
      keyExchangeGroup: classicalFallback.keyExchangeGroup || null,
      error: classicalFallback.error || null,
    },
    pqcReady: Boolean(primary.ok && primary.pqcHybridNegotiated),
    recommendation: primary.ok && !primary.pqcHybridNegotiated
      ? `Endpoint negotiated classical group (${primary.keyExchangeGroup}); enable X25519MLKEM768 on TLS 1.3 ingress (OpenSSL 3.5+ / Go 1.24+ / Envoy PQ).`
      : primary.ok
        ? 'Endpoint negotiated PQ-hybrid key exchange.'
        : `TLS probe failed: ${primary.error}`,
  };
}

function createScopeAttestation(options = {}) {
  if (!options.humanConfirmed) {
    const err = new Error('Creating a remote TLS probe attestation requires explicit --human-confirmed approval.');
    err.code = 'HUMAN_CONFIRMATION_REQUIRED';
    throw err;
  }
  const approvedBy = String(options.approvedBy || '').trim();
  if (!approvedBy) {
    const err = new Error('Attestation requires --approved-by <approver>.');
    err.code = 'ATTESTATION_MISSING_APPROVER';
    throw err;
  }
  const rawHosts = Array.isArray(options.allowedHosts) ? options.allowedHosts : [options.host];
  const allowedHosts = [...new Set(rawHosts.map(normalizeHost).filter(Boolean))];
  if (allowedHosts.length === 0) {
    const err = new Error('Attestation requires at least one non-empty host (--host <hostname>).');
    err.code = 'ATTESTATION_MISSING_HOSTS';
    throw err;
  }
  for (const h of allowedHosts) {
    if (isBlockedSsrfHost(h)) {
      const err = new Error(`Refusing attestation for blocked SSRF/metadata address: ${h}`);
      err.code = 'SSRF_BLOCKED';
      throw err;
    }
  }
  const ttlDays = Math.min(7, Math.max(1, Number(options.ttlDays) || 7));
  const nowMs = options.nowMs !== undefined ? options.nowMs : Date.now();
  const base = {
    kind: 'cipherpunk-tls-probe-attestation',
    schemaVersion: 1,
    approvedBy,
    allowedHosts,
    issuedAtUtc: new Date(nowMs).toISOString(),
    expiresAtUtc: new Date(nowMs + ttlDays * 24 * 60 * 60 * 1000).toISOString(),
  };
  const doc = {
    ...base,
    attestationSha256: computeAttestationDigest(base),
  };

  let outPath = null;
  if (options.outPath) {
    outPath = path.resolve(options.outPath);
    assertNoAncestorSymlinks(outPath, 'TLS scope attestation');
    assertNotSymlinkIfExists(outPath, 'TLS scope attestation');
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    writeAtomicNoFollow(outPath, JSON.stringify(doc, null, 2) + '\n', 'TLS scope attestation', 0o600);
  }
  return { doc, outPath };
}

module.exports = {
  LOOPBACK_HOSTS,
  PQC_TLS_GROUPS,
  isLoopbackHost,
  isBlockedSsrfHost,
  computeAttestationDigest,
  createScopeAttestation,
  verifyScopeAttestation,
  probeTlsEndpoint,
};
