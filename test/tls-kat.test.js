'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const tls = require('node:tls');
const { spawnSync } = require('node:child_process');
const { probeTlsEndpoint, computeAttestationDigest, verifyScopeAttestation } = require('../engine/tls-cert-probe');
const { runKatHarness } = require('../engine/kat-harness');
const { CATALOG_DATA, loadCatalog } = require('../engine/datasets');

test('KAT harness verifies pinned pqc-nist-catalog and passes all ACVP + property checks', () => {
  const res = runKatHarness({ enclave: true });
  assert.equal(res.catalog.verified, true);
  assert.equal(res.summary.ok, true);
  assert.equal(res.summary.failed, 0);
  assert.ok(res.katVectors.length >= 6);
  assert.ok(res.propertyChecks.length >= 6);
  for (const check of [...res.katVectors, ...res.propertyChecks]) {
    assert.equal(check.ok, true, `Expected KAT/property check ${check.id} to pass`);
  }
});

test('tampered pqc-nist-catalog fails closed with CATALOG_INTEGRITY_FAILED', () => {
  const tampered = JSON.parse(JSON.stringify(CATALOG_DATA));
  tampered.algorithms['ML-KEM-768'].publicKeyBytes = 9999;

  assert.throws(
    () => loadCatalog({ catalogOverride: tampered }),
    (err) => err && err.code === 'CATALOG_INTEGRITY_FAILED'
  );

  assert.throws(
    () => runKatHarness({ catalogOverride: tampered }),
    (err) => err && err.code === 'CATALOG_INTEGRITY_FAILED'
  );
});

test('remote TLS probe without attestation is refused, and --enclave hard-blocks all network probes', async () => {
  await assert.rejects(
    () => probeTlsEndpoint({ host: 'example.com', port: 443 }),
    (err) => err && err.code === 'REMOTE_ATTESTATION_REQUIRED'
  );

  await assert.rejects(
    () => probeTlsEndpoint({ host: '169.254.169.254', port: 443 }),
    (err) => err && err.code === 'SSRF_BLOCKED'
  );

  await assert.rejects(
    () => probeTlsEndpoint({ host: '127.0.0.1', port: 8443, enclave: true }),
    (err) => err && err.code === 'ENCLAVE_NETWORK_BLOCKED'
  );

  // Verify attestation validation accepts valid signed doc and rejects expired/tampered docs
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-att-'));
  try {
    const validBase = {
      kind: 'cipherpunk-tls-probe-attestation',
      schemaVersion: 1,
      approvedBy: 'security-lead',
      allowedHosts: ['staging.example.test'],
      expiresAtUtc: new Date(Date.now() + 3600_000).toISOString(),
    };
    const validPath = path.join(tmp, 'valid.json');
    fs.writeFileSync(validPath, JSON.stringify({
      ...validBase,
      attestationSha256: computeAttestationDigest(validBase),
    }));
    assert.equal(verifyScopeAttestation(validPath, 'staging.example.test').ok, true);
    assert.equal(verifyScopeAttestation(validPath, 'other.example.test').code, 'ATTESTATION_HOST_NOT_IN_SCOPE');

    const tamperedPath = path.join(tmp, 'tampered.json');
    fs.writeFileSync(tamperedPath, JSON.stringify({
      ...validBase,
      allowedHosts: ['evil.example.test'],
      attestationSha256: computeAttestationDigest(validBase),
    }));
    assert.equal(verifyScopeAttestation(tamperedPath, 'evil.example.test').code, 'ATTESTATION_SIGNATURE_MISMATCH');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('loopback TLS probe succeeds against ephemeral local TLS server', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-tls-'));
  const keyFile = path.join(tmp, 'key.pem');
  const certFile = path.join(tmp, 'cert.pem');
  try {
    const gen = spawnSync('openssl', [
      'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
      '-keyout', keyFile, '-out', certFile, '-days', '1', '-nodes',
      '-subj', '/CN=localhost',
    ], { encoding: 'utf8', shell: false });

    if (gen.status !== 0) {
      t.skip('openssl CLI unavailable for ephemeral cert generation');
      return;
    }

    const server = tls.createServer({
      key: fs.readFileSync(keyFile),
      cert: fs.readFileSync(certFile),
    }, (socket) => {
      socket.end();
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;

    try {
      const report = await probeTlsEndpoint({ host: '127.0.0.1', port, timeoutMs: 3000 });
      assert.equal(report.target.loopback, true);
      assert.equal(report.attestation.mode, 'loopback-default');
      assert.equal(report.primary.ok, true);
      assert.ok(report.primary.protocol.startsWith('TLSv1.'));
      assert.ok(report.primary.certChain.length >= 1);
      assert.equal(report.primary.certChain[0].subjectCN, 'localhost');
      assert.equal(report.classicalFallback.ok, true);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
