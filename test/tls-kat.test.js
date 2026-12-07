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
const { CATALOG_DATA, PINNED_CATALOG_SHA256, inspectDatasets, loadCatalog } = require('../engine/datasets');
const { runCli, MAX_STDOUT_JSON_BYTES } = require('../engine/cli');

test('KAT harness verifies pinned pqc-nist-catalog and passes all ACVP + property checks', () => {
  const res = runKatHarness({ enclave: true });
  assert.equal(res.catalog.verified, true);
  assert.equal(res.summary.ok, true);
  assert.equal(res.summary.failed, 0);
  assert.ok(res.katVectors.length >= 6);
  assert.ok(res.propertyChecks.length >= 8);
  const propIds = new Set(res.propertyChecks.map((c) => c.id));
  for (const reqId of [
    'PROP-ROUNDTRIP',
    'PROP-TAMPER-REJECT',
    'PROP-SIGN-VERIFY-ROUNDTRIP',
    'PROP-SIGNATURE-TAMPER-REJECT',
    'PROP-DOWNGRADE-REJECT',
    'PROP-DUAL-READ-COMPAT',
    'PROP-HYBRID-COMBINER-BINDING',
    'PROP-CONSTANT-TIME-MAC',
  ]) {
    assert.ok(propIds.has(reqId), `Expected KAT property check ${reqId}`);
  }
  for (const check of [...res.katVectors, ...res.propertyChecks]) {
    assert.equal(check.ok, true, `Expected KAT/property check ${check.id} to pass`);
  }
  assert.ok(Buffer.byteLength(JSON.stringify(res), 'utf8') <= MAX_STDOUT_JSON_BYTES);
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

test('datasets manages $CREW_CONFIG_DIR/datasets catalog, discloses missing fallback, enforces --verify tamper and symlink fail-closed', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-ds-'));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-ds-out-'));
  const env = { ...process.env, CREW_CONFIG_DIR: tmp };
  try {
    // Unsynced disk catalog discloses missing cleanly with verified built-in fallback
    const missingRes = await runCli(['datasets', '--verify', '--json'], env);
    assert.equal(missingRes.exitCode, 0);
    assert.ok(Buffer.byteLength(missingRes.text, 'utf8') <= MAX_STDOUT_JSON_BYTES);
    const missingJson = JSON.parse(missingRes.text);
    assert.equal(missingJson.verifyMode, true);
    assert.equal(missingJson.datasets[0].diskStatus, 'missing');
    assert.equal(missingJson.datasets[0].source, 'bundled-airgapped');
    assert.equal(missingJson.datasets[0].verified, true);

    // Synced valid disk catalog verifies cleanly
    const dsDir = path.join(tmp, 'datasets');
    fs.mkdirSync(dsDir, { recursive: true });
    const catalogFile = path.join(dsDir, 'pqc-nist-catalog.json');
    fs.writeFileSync(catalogFile, JSON.stringify({ sha256: PINNED_CATALOG_SHA256, data: CATALOG_DATA }));
    const synced = inspectDatasets({ verify: true, env });
    assert.equal(synced.datasets[0].diskStatus, 'synced');
    assert.equal(synced.datasets[0].source, 'disk-catalog');
    assert.equal(synced.datasets[0].verified, true);

    // Tampered disk catalog fails closed on --verify
    const tampered = JSON.parse(JSON.stringify(CATALOG_DATA));
    tampered.algorithms['ML-DSA-65'].signatureBytes = 1234;
    fs.writeFileSync(catalogFile, JSON.stringify({ sha256: PINNED_CATALOG_SHA256, data: tampered }));
    assert.throws(
      () => inspectDatasets({ verify: true, env }),
      (err) => err && err.code === 'CATALOG_INTEGRITY_FAILED'
    );

    // Symlink disk catalog fails closed
    fs.unlinkSync(catalogFile);
    const outsideFile = path.join(outside, 'evil.json');
    fs.writeFileSync(outsideFile, JSON.stringify(CATALOG_DATA));
    fs.symlinkSync(outsideFile, catalogFile);
    assert.throws(() => inspectDatasets({ verify: true, env }), /Refusing symlink/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test('tls-cert-probe blocks IPv4-mapped SSRF, expired/symlink attestations, and CLI returns deterministic non-zero JSON error on enclave block', async () => {
  await assert.rejects(
    () => probeTlsEndpoint({ host: '::ffff:169.254.169.254', port: 443 }),
    (err) => err && err.code === 'SSRF_BLOCKED'
  );
  await assert.rejects(
    () => probeTlsEndpoint({ host: '0.0.0.0', port: 443 }),
    (err) => err && err.code === 'SSRF_BLOCKED'
  );

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-att-hard-'));
  try {
    const expiredBase = {
      kind: 'cipherpunk-tls-probe-attestation',
      schemaVersion: 1,
      approvedBy: 'sec-lead',
      allowedHosts: ['staging.example.test'],
      expiresAtUtc: '2020-01-01T00:00:00.000Z',
    };
    const expiredPath = path.join(tmp, 'expired.json');
    fs.writeFileSync(expiredPath, JSON.stringify({
      ...expiredBase,
      attestationSha256: computeAttestationDigest(expiredBase),
    }));
    assert.equal(verifyScopeAttestation(expiredPath, 'staging.example.test').code, 'ATTESTATION_EXPIRED');

    const symAtt = path.join(tmp, 'sym-att.json');
    fs.symlinkSync(expiredPath, symAtt);
    assert.equal(verifyScopeAttestation(symAtt, 'staging.example.test').code, 'ATTESTATION_UNREADABLE');

    const malformedPath = path.join(tmp, 'malformed.json');
    fs.writeFileSync(malformedPath, '{not-valid-json');
    assert.equal(verifyScopeAttestation(malformedPath, 'staging.example.test').code, 'ATTESTATION_UNREADABLE');

    const badSchemaPath = path.join(tmp, 'bad-schema.json');
    fs.writeFileSync(badSchemaPath, JSON.stringify({ kind: 'wrong-kind', schemaVersion: 99 }));
    assert.equal(verifyScopeAttestation(badSchemaPath, 'staging.example.test').code, 'ATTESTATION_INVALID_SCHEMA');

    // End-to-end probeTlsEndpoint rejects expired and malformed attestations fail-closed
    await assert.rejects(
      () => probeTlsEndpoint({ host: 'staging.example.test', port: 443, attestation: expiredPath }),
      (err) => err && err.code === 'ATTESTATION_EXPIRED'
    );
    await assert.rejects(
      () => probeTlsEndpoint({ host: 'staging.example.test', port: 443, attestation: malformedPath }),
      (err) => err && err.code === 'ATTESTATION_UNREADABLE'
    );

    // CLI subprocess with CREW_ENCLAVE=1 returns structured JSON error on stderr + non-zero exit code
    const cliPath = path.resolve(__dirname, '..', 'engine', 'cli.js');
    const res = spawnSync(process.execPath, [cliPath, 'probe', '--host', '127.0.0.1', '--port', '443', '--json'], {
      env: { ...process.env, CREW_ENCLAVE: '1' },
      encoding: 'utf8',
      shell: false,
    });
    assert.equal(res.status, 1);
    const errJson = JSON.parse(res.stderr.trim());
    assert.equal(errJson.ok, false);
    assert.equal(errJson.error.code, 'ENCLAVE_NETWORK_BLOCKED');

    // CLI subprocess with --enclave flag also hard-blocks network probe
    const resFlag = spawnSync(process.execPath, [cliPath, 'probe', '--host', '127.0.0.1', '--port', '443', '--enclave', '--json'], {
      encoding: 'utf8',
      shell: false,
    });
    assert.equal(resFlag.status, 1);
    const flagErr = JSON.parse(resFlag.stderr.trim());
    assert.equal(flagErr.error.code, 'ENCLAVE_NETWORK_BLOCKED');

    // CLI kat, datasets, and doctor all strictly enforce <= 8192 B UTF-8 JSON stdout
    for (const args of [['kat', '--json'], ['datasets', '--json'], ['datasets', '--verify', '--json'], ['doctor', '--json']]) {
      const cliOut = await runCli(args, { ...process.env, CREW_CONFIG_DIR: tmp });
      assert.equal(cliOut.exitCode, 0, `Expected exit 0 for ${args.join(' ')}`);
      const bytes = Buffer.byteLength(cliOut.text, 'utf8');
      assert.ok(bytes <= MAX_STDOUT_JSON_BYTES, `${args.join(' ')} exceeded 8 KiB (${bytes} B)`);
      JSON.parse(cliOut.text);
    }

    // Tampered disk catalog returns deterministic non-zero exit via CLI datasets --verify
    const dsDir = path.join(tmp, 'datasets');
    fs.mkdirSync(dsDir, { recursive: true });
    const badCatalog = JSON.parse(JSON.stringify(CATALOG_DATA));
    badCatalog.algorithms['ML-KEM-768'].ciphertextBytes = 1;
    fs.writeFileSync(path.join(dsDir, 'pqc-nist-catalog.json'), JSON.stringify({ sha256: PINNED_CATALOG_SHA256, data: badCatalog }));
    const verifyTamper = spawnSync(process.execPath, [cliPath, 'datasets', '--verify', '--json'], {
      env: { ...process.env, CREW_CONFIG_DIR: tmp },
      encoding: 'utf8',
      shell: false,
    });
    assert.equal(verifyTamper.status, 1);
    const tamperErr = JSON.parse(verifyTamper.stderr.trim());
    assert.equal(tamperErr.error.code, 'CATALOG_INTEGRITY_FAILED');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
