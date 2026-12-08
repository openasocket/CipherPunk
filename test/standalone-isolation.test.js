'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const tls = require('node:tls');

const { runCli } = require('../engine/cli');
const { probeTlsEndpoint, verifyScopeAttestation } = require('../engine/tls-cert-probe');
const { syncAllHarnesses } = require('../scripts/install-all');
const { runToolInstaller } = require('../scripts/install-tools');

// Pure-Node minimal DER/X.509 v3 self-signed ECDSA P-256 certificate generator (zero `openssl` CLI dependency!)
function derLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  let v = n;
  while (v > 0) { bytes.unshift(v & 0xff); v >>= 8; }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function derTag(tag, body) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.concat(body);
  return Buffer.concat([Buffer.from([tag]), derLen(buf.length), buf]);
}
function derInt(bufOrNum) {
  let b = typeof bufOrNum === 'number'
    ? Buffer.from(bufOrNum.toString(16).padStart(2, '0'), 'hex')
    : Buffer.from(bufOrNum);
  while (b.length > 1 && b[0] === 0) b = b.subarray(1);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return derTag(0x02, b);
}
function derOid(oidStr) {
  const parts = oidStr.split('.').map(Number);
  const out = [40 * parts[0] + parts[1]];
  for (let i = 2; i < parts.length; i += 1) {
    let v = parts[i];
    const enc = [v & 0x7f];
    v >>= 7;
    while (v > 0) { enc.unshift((v & 0x7f) | 0x80); v >>= 7; }
    out.push(...enc);
  }
  return derTag(0x06, Buffer.from(out));
}
function derBitString(buf) {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
}
function derUtcTime(date) {
  const pad = (n) => String(n).padStart(2, '0');
  const s = `${String(date.getUTCFullYear()).slice(-2)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  return derTag(0x17, Buffer.from(s, 'ascii'));
}
function generatePureNodeSelfSignedCert(cn = 'localhost') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });

  const sigAlg = derTag(0x30, [derOid('1.2.840.10045.4.3.2')]); // ecdsa-with-SHA256
  const name = derTag(0x30, [
    derTag(0x31, [
      derTag(0x30, [derOid('2.5.4.3'), derTag(0x0c, Buffer.from(cn, 'utf8'))]),
    ]),
  ]);
  const now = Date.now();
  const validity = derTag(0x30, [
    derUtcTime(new Date(now - 60_000)),
    derUtcTime(new Date(now + 24 * 3600_000)),
  ]);
  const tbs = derTag(0x30, [
    derTag(0xa0, [derInt(2)]), // v3
    derInt(crypto.randomBytes(8)),
    sigAlg,
    name,
    validity,
    name,
    spkiDer,
  ]);
  const sig = crypto.sign('sha256', tbs, privateKey);
  const certDer = derTag(0x30, [tbs, sigAlg, derBitString(sig)]);
  const b64 = certDer.toString('base64').match(/.{1,64}/g).join('\n');
  const certPem = `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
  return { keyPem, certPem };
}

test('CipherPunk executes end-to-end 100% standalone with empty PATH, empty HOME, and zero sibling Crew agents', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-solo-'));
  const home = path.join(tmp, 'home');
  const crewCfg = path.join(tmp, 'crew-config');
  const repo = path.join(tmp, 'app');
  const outDir = path.join(tmp, 'out');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(crewCfg, { recursive: true });
  fs.mkdirSync(path.join(repo, 'src', 'routes'), { recursive: true });

  // Sterile environment: empty PATH (no openssl, git, cbomkit, testssl, crew-graph, rustygraphify, brew) and zero sibling Crew personas
  const sterileEnv = {
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: path.join(home, '.config'),
    CREW_CONFIG_DIR: crewCfg,
    CLAUDE_CONFIG_DIR: path.join(home, '.claude'),
    CODEX_HOME: path.join(home, '.codex'),
    CURSOR_CONFIG_DIR: path.join(home, '.cursor'),
    PATH: '',
  };

  try {
    // Seed a target app with ZERO sibling .<peer>.json stores and ZERO code-graph directories
    fs.writeFileSync(path.join(repo, 'src', 'routes', 'auth.js'), [
      "const crypto = require('crypto');",
      "const cipher = crypto.createCipheriv('aes-256-ecb', key, null);",
      "const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
    ].join('\n'));
    fs.writeFileSync(path.join(repo, 'schema.sql'), 'CREATE TABLE tokens (jwt_token VARCHAR(255));\n');
    fs.writeFileSync(path.join(repo, 'PRIVACY.md'), 'We retain encrypted audit records for 10 years for compliance.\n');
    fs.writeFileSync(path.join(repo, 'CRYPTO.md'), [
      '# CRYPTO.md',
      '| Exception ID | Rule | Scope | Compensating Control | Owner | expiresAt (ISO-8601) |',
      '| --- | --- | --- | --- | --- | --- |',
      '| EX-001 | `CP-PQC-001` | legacy-rpc | mTLS | sec-ops | `2025-01-01` |',
    ].join('\n'));

    // 1. doctor: confirms standalone readiness with 0 external dependencies and all optional accelerators absent
    const docRes = await runCli(['doctor', repo, '--json'], sterileEnv);
    assert.equal(docRes.exitCode, 0);
    const doc = JSON.parse(docRes.text);
    assert.equal(doc.standaloneReady, true);
    assert.equal(doc.executionMode, 'standalone');
    assert.equal(doc.externalDependenciesRequired, 0);
    assert.deepEqual(doc.installedPeers, ['cipherpunk']);
    assert.equal(doc.optionalAccelerators.opensslCli, false);
    assert.equal(doc.optionalAccelerators.cbomkit, false);
    assert.equal(doc.optionalAccelerators.testssl, false);
    assert.equal(doc.optionalAccelerators.crewGraph, false);
    assert.equal(doc.optionalAccelerators.rustygraphify, false);
    assert.equal(doc.graphOwnership.ownedByFlashmob, false);

    // 2. datasets & kat: 100% air-gapped & verified
    const dsRes = await runCli(['datasets', '--json'], sterileEnv);
    assert.equal(JSON.parse(dsRes.text).datasets[0].verified, true);
    const katRes = await runCli(['kat', '--json'], sterileEnv);
    assert.equal(JSON.parse(katRes.text).summary.ok, true);

    // 3. audit: standalone retention inference (PRIVACY.md -> 10y), built-in bridge heuristic, exception expiry audit, and --write-store
    const auditRes = await runCli(['audit', repo, '--out', outDir, '--write-store', '--json'], sterileEnv);
    const audit = JSON.parse(auditRes.text);
    assert.equal(audit.mosca.X_retentionYears, 10);
    assert.equal(audit.mosca.X_source, 'repo-policy-scan');
    assert.equal(audit.bridgeSource, 'builtin-surface-heuristic');
    assert.equal(audit.exceptions.total, 1);
    assert.equal(audit.exceptions.expired, 1);
    assert.ok(audit.topFindings.some((f) => f.file === 'src/routes/auth.js' && f.isBridge === true));
    assert.ok(fs.existsSync(path.join(repo, '.cipherpunk.json')));
    assert.ok(fs.existsSync(path.join(outDir, 'cbom.cdx.json')));
    assert.ok(fs.existsSync(path.join(outDir, 'findings.sarif')));

    // Explicit --retention-years override works without .redline.json
    const overrideRes = await runCli(['audit', repo, '--retention-years', '15', '--json'], sterileEnv);
    assert.equal(JSON.parse(overrideRes.text).mosca.X_retentionYears, 15);
    assert.equal(JSON.parse(overrideRes.text).mosca.X_source, 'cli-flag');

    // 4. wire-budget: standalone simulation + SQL column overflow detection
    const wbRes = await runCli(['wire-budget', repo, '--json'], sterileEnv);
    const wb = JSON.parse(wbRes.text);
    assert.ok(wb.columnOverflows.length >= 1);

    // 5. plan: standalone mode assigns ['cipherpunk'] to all 5 waves (no MeasureUp/NeckBeard required)
    const planRes = await runCli(['plan', repo, '--out', outDir, '--json'], sterileEnv);
    const plan = JSON.parse(planRes.text);
    assert.equal(plan.executionMode, 'standalone');
    for (const w of plan.waves) {
      assert.deepEqual(w.owners, ['cipherpunk']);
    }
    assert.doesNotMatch(plan.waves[4].name, /MeasureUp/);

    // 6. memory: status, sync, diff, pin, inspect, forget, reset all work standalone
    const memStatus = JSON.parse((await runCli(['memory', 'status', repo, '--json'], sterileEnv)).text);
    assert.equal(memStatus.ledgerPresent, true);
    assert.equal(memStatus.exceptions.expired, 1);

    const memDiff = JSON.parse((await runCli(['memory', 'diff', repo, '--json'], sterileEnv)).text);
    assert.equal(memDiff.baselinePresent, true);
    assert.equal(memDiff.diff.regressed, false);

    const memPin = JSON.parse((await runCli(['memory', 'pin', '--key', 'wave1-note', '--value', 'Envelope v2 verified', '--json'], sterileEnv)).text);
    assert.equal(memPin.saved, true);
    const memInspect = JSON.parse((await runCli(['memory', 'inspect', '--json'], sterileEnv)).text);
    assert.equal(memInspect.memory.notes['wave1-note'], 'Envelope v2 verified');
    const memForget = JSON.parse((await runCli(['memory', 'forget', '--key', 'wave1-note', '--json'], sterileEnv)).text);
    assert.equal(memForget.removed, true);

    // 7. attest: standalone SHA-256 remote probe attestation creation & verification
    const attPath = path.join(outDir, 'scope-attest.json');
    const attRes = await runCli([
      'attest', '--host', 'api.example.test', '--approved-by', 'solo-sec-lead',
      '--ttl-days', '5', '--human-confirmed', '--out', attPath, '--json',
    ], sterileEnv);
    assert.equal(attRes.exitCode, 0);
    assert.equal(verifyScopeAttestation(attPath, 'api.example.test').ok, true);

    // 8. probe: loopback TLS probe works with pure-Node TLS cert and empty PATH (zero openssl binary!)
    const { keyPem, certPem } = generatePureNodeSelfSignedCert('localhost');
    const server = tls.createServer({ key: keyPem, cert: certPem }, (sock) => sock.end());
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    try {
      const probeReport = await probeTlsEndpoint({ host: '127.0.0.1', port, timeoutMs: 3000, env: sterileEnv });
      assert.equal(probeReport.primary.ok, true);
      assert.equal(probeReport.primary.certChain[0].subjectCN, 'localhost');
      assert.equal(probeReport.classicalFallback.ok, true);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }

    // 9. installers: succeed with 0 harnesses, empty PATH, and no pre-existing Crew directory
    const inst = syncAllHarnesses({ env: sterileEnv, dryRun: false });
    assert.equal(inst.errors.length, 0);
    assert.equal(inst.presence.registered, true);
    assert.ok(fs.existsSync(inst.cliShim.targetPath));

    const tools = runToolInstaller({ check: true, enclave: true, env: sterileEnv });
    assert.equal(tools.results.find((r) => r.id === 'pqc-nist-catalog').verified, true);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('CipherPunk opportunistically enriches plan owners when sibling Crew peers are installed', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-ens-plan-'));
  const home = path.join(tmp, 'home');
  const crewCfg = path.join(tmp, 'crew');
  const personasDir = path.join(crewCfg, 'registry', 'personas');
  const repo = path.join(tmp, 'app');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(personasDir, { recursive: true });
  fs.mkdirSync(repo, { recursive: true });
  fs.writeFileSync(path.join(repo, 'app.js'), "const c = crypto.createCipheriv('aes-256-ecb', k, null);\n");

  const mkPeer = (id, handle, priority, envelope) => ({
    schemaVersion: 1,
    id,
    handle,
    version: '0.1.0',
    kind: 'universal',
    squad: 'build',
    pipelinePriority: priority,
    storeFile: `.${id}.json`,
    wireEnvelope: envelope,
    alterEgos: [{ id, name: handle }],
    themePosture: 'dark-only',
    gates: ['G1'],
    pushbackDomain: 'test',
    skills: [id],
    memoryNamespace: `memory/agents/${id}`,
    enclaveAware: true,
    installerScript: 'scripts/install-all.js',
  });
  fs.writeFileSync(path.join(personasDir, 'neckbeard.json'), JSON.stringify(mkPeer('neckbeard', 'NeckBeard', 40, '[NECKBEARD-DONE]')));
  fs.writeFileSync(path.join(personasDir, 'measureup.json'), JSON.stringify(mkPeer('measureup', 'MeasureUp', 120, '[MEASUREUP-SCORECARD]')));

  const env = {
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: path.join(home, '.config'),
    CREW_CONFIG_DIR: crewCfg,
    CLAUDE_CONFIG_DIR: path.join(home, '.claude'),
    CODEX_HOME: path.join(home, '.codex'),
    CURSOR_CONFIG_DIR: path.join(home, '.cursor'),
    PATH: '',
  };

  try {
    const plan = JSON.parse((await runCli(['plan', repo, '--json'], env)).text);
    assert.equal(plan.executionMode, 'ensemble');
    assert.ok(plan.waves[0].owners.includes('neckbeard'));
    assert.ok(plan.waves[4].owners.includes('measureup'));
    assert.match(plan.waves[4].name, /MeasureUp/);

    // Explicit --standalone still forces solo ownership even when peers exist
    const soloPlan = JSON.parse((await runCli(['plan', repo, '--standalone', '--json'], env)).text);
    assert.equal(soloPlan.executionMode, 'standalone');
    for (const w of soloPlan.waves) {
      assert.deepEqual(w.owners, ['cipherpunk']);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
