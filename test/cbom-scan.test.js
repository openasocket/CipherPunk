'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scanRepository } = require('../engine/cbom-scan');
const { runCli, MAX_STDOUT_JSON_BYTES } = require('../engine/cli');
const { resolveContainedPath } = require('../lib/fs-safe');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('cbom-scan detects classical bugs (CP-CLS-001..007) and PQC rules (CP-PQC-001..006) across languages', () => {
  const tmp = makeTempDir('cp-scan-');
  const outDir = path.join(tmp, '.local-out');
  try {
    fs.writeFileSync(path.join(tmp, 'crypto.js'), [
      "const crypto = require('crypto');",
      "const cipher1 = crypto.createCipheriv('aes-256-ecb', key, null);",
      "const iv = Buffer.alloc(12);",
      "const cipher2 = crypto.createCipheriv('aes-256-gcm', key, iv);",
      "const sessionToken = Math.random().toString(36).slice(2);",
      "if (expectedSig === providedSig) { return true; }",
      "const pwHash = crypto.createHash('md5').update(password).digest('hex');",
      "jwt.verify(tok, pubKey, { algorithms: ['RS256', 'HS256'] });",
      "const combined = Buffer.concat([pqSecret, classicalSecret]);",
      "const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
    ].join('\n'));

    fs.writeFileSync(path.join(tmp, 'auth.py'), [
      'import hashlib',
      'from cryptography.hazmat.primitives.asymmetric import ec',
      'curve = ec.SECP256R1()',
      'digest = hashlib.sha256(password.encode()).hexdigest()',
      'jwt_opts = {"verify_signature": False}',
    ].join('\n'));

    fs.writeFileSync(path.join(tmp, 'keys.go'), [
      'package main',
      'import "crypto/ed25519"',
      'func gen() { ed25519.GenerateKey(nil) }',
    ].join('\n'));

    fs.writeFileSync(path.join(tmp, 'nginx.conf'), [
      'ssl_protocols TLSv1.2;',
      'ssl_ecdh_curve prime256v1;',
    ].join('\n'));

    fs.writeFileSync(path.join(tmp, 'kms.tf'), [
      'resource "aws_kms_key" "signing" {',
      '  customer_master_key_spec = "RSA_2048"',
      '}',
    ].join('\n'));

    fs.writeFileSync(path.join(tmp, 'Dockerfile'), 'FROM node:20-alpine\n');
    fs.writeFileSync(path.join(tmp, 'go.mod'), 'module example.com/app\ngo 1.24.0\n');
    fs.writeFileSync(path.join(tmp, '.redline.json'), JSON.stringify({ retentionYears: 12 }));
    fs.writeFileSync(path.join(tmp, '.neckbeard.json'), JSON.stringify({ bridges: ['crypto.js'] }));
    fs.mkdirSync(path.join(tmp, 'rustygraphify-out'), { recursive: true });
    fs.writeFileSync(path.join(tmp, 'rustygraphify-out', 'graph.json'), JSON.stringify({
      nodes: [{ file: 'crypto.js', name: 'encrypt' }],
      edges: [],
    }));

    const res = scanRepository(tmp, { outDir });
    const rules = new Set(res.findings.map((f) => f.ruleId));

    for (const expectedRule of [
      'CP-CLS-001', 'CP-CLS-002', 'CP-CLS-003', 'CP-CLS-004', 'CP-CLS-005', 'CP-CLS-006', 'CP-CLS-007',
      'CP-PQC-001', 'CP-PQC-002', 'CP-PQC-003', 'CP-PQC-004', 'CP-PQC-005', 'CP-PQC-006',
    ]) {
      assert.ok(rules.has(expectedRule), `Expected rule ${expectedRule} to fire; got ${[...rules].join(', ')}`);
    }

    // Mosca HNDL with .redline.json (X=12)
    assert.equal(res.mosca.X_retentionYears, 12);
    assert.equal(res.mosca.X_source, '.redline.json');
    assert.equal(res.mosca.hndlNistExposed, true);
    assert.equal(res.mosca.hndlCnsaExposed, true);
    assert.equal(res.mosca.riskLevel, 'critical');

    // Sibling bridge & graph reachability
    const cryptoJsHit = res.findings.find((f) => f.file === 'crypto.js');
    assert.equal(cryptoJsHit.isBridge, true);
    assert.equal(cryptoJsHit.reachable, true);

    // Runtime readiness probe
    const dockerNode = res.runtimes.find((r) => r.runtime === 'docker-node');
    const goMod = res.runtimes.find((r) => r.runtime === 'go-mod');
    assert.equal(dockerNode.pqcReady, false);
    assert.equal(goMod.pqcReady, true);

    // CycloneDX 1.6 CBOM schema
    assert.equal(res.cbom.bomFormat, 'CycloneDX');
    assert.equal(res.cbom.specVersion, '1.6');
    assert.ok(res.cbom.components.length > 0);
    assert.equal(res.cbom.components[0].type, 'cryptographic-asset');
    assert.ok(res.cbom.components[0].cryptoProperties);

    // SARIF 2.1.0 schema & artifact emission
    assert.equal(res.sarif.version, '2.1.0');
    assert.equal(res.sarif.runs[0].tool.driver.name, 'CipherPunk');
    assert.ok(Array.isArray(res.sarif.runs[0].tool.driver.rules) && res.sarif.runs[0].tool.driver.rules.length >= 13);
    assert.ok(Array.isArray(res.sarif.runs[0].results) && res.sarif.runs[0].results.length >= 13);
    for (const r of res.sarif.runs[0].results) {
      assert.ok(typeof r.ruleId === 'string' && /^CP-(CLS|PQC)-\d{3}$/.test(r.ruleId));
      assert.ok(['error', 'warning', 'note'].includes(r.level));
      assert.ok(typeof r.message?.text === 'string' && r.message.text.length > 0);
      const phys = r.locations?.[0]?.physicalLocation;
      assert.ok(phys && typeof phys.artifactLocation?.uri === 'string');
      assert.ok(!phys.artifactLocation.uri.startsWith('/') && !phys.artifactLocation.uri.includes('..'));
      assert.ok(Number.isInteger(phys.region?.startLine) && phys.region.startLine >= 1);
    }
    assert.ok(fs.existsSync(res.artifacts.cbom));
    assert.ok(fs.existsSync(res.artifacts.sarif));
    assert.ok(fs.existsSync(res.artifacts.cryptoMd));
    const cryptoMdText = fs.readFileSync(res.artifacts.cryptoMd, 'utf8');
    assert.match(cryptoMdText, /expiresAt \(ISO-8601\)/);

    // Direct compatibility with TinFoil/engine/ingest/sarif.js when sibling repo is present
    const tinfoilSarifIngestPath = path.resolve(__dirname, '..', '..', 'TinFoil', 'engine', 'ingest', 'sarif.js');
    if (fs.existsSync(tinfoilSarifIngestPath)) {
      const { ingestSarifFile } = require(tinfoilSarifIngestPath);
      const ingested = ingestSarifFile(res.artifacts.sarif, { repoRoot: tmp });
      assert.equal(ingested.format, 'sarif');
      assert.ok(ingested.tools.includes('cipherpunk'));
      assert.ok(ingested.findings.length >= 10);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('CLI audit --json strictly enforces <= 8 KiB compact JSON stdout budget even on large finding sets', async () => {
  const tmp = makeTempDir('cp-budget-');
  try {
    for (let i = 0; i < 60; i += 1) {
      fs.writeFileSync(
        path.join(tmp, `mod_${i}.js`),
        `const c = crypto.createCipheriv('aes-256-ecb', k, null);\nconst t = Math.random() + token;\n`
      );
    }
    const res = await runCli(['audit', tmp, '--json']);
    assert.equal(res.exitCode, 0);
    const bytes = Buffer.byteLength(res.text, 'utf8');
    assert.ok(bytes <= MAX_STDOUT_JSON_BYTES, `Expected <= ${MAX_STDOUT_JSON_BYTES} bytes, got ${bytes}`);
    const parsed = JSON.parse(res.text);
    assert.equal(parsed.persona, 'cipherpunk');
    assert.equal(parsed.wireEnvelope, '[CIPHERPUNK-CRYPTO]');
    assert.ok(parsed.counts.classical >= 60);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('cbom-scan enforces precision on safe code, runtime matrix (oqs-provider/Java/single-major Docker), CRYPTO.md exceptions, PEM redaction, and symlink fail-closed', () => {
  const tmp = makeTempDir('cp-scan-harden-');
  const outDir = path.join(tmp, '.local-out');
  const outsideDir = makeTempDir('cp-scan-outside-');
  try {
    // Safe code that previously triggered false positives (colorIdx, enum 'SIGNATURE', empty-string/byteLength checks)
    fs.writeFileSync(path.join(tmp, 'safe.js'), [
      "const colorIdx = Math.floor(Math.random() * 5);",
      "const divWidth = Math.floor(Math.random() * 100);",
      "const isSignature = spec.family === 'SIGNATURE';",
      "if (hmac === '' || expectedSig.byteLength !== providedSig.byteLength) return false;",
    ].join('\n'));

    // Single-line PEM secret next to classical bug must be redacted in snippet
    fs.writeFileSync(path.join(tmp, 'leak.js'), [
      "const key = '-----BEGIN RSA PRIVATE KEY-----MIIEowIBAAKCAQEA123456'; const c = crypto.createCipheriv('aes-256-ecb', key, null);",
    ].join('\n'));

    // Runtime readiness: single-major Docker tags, oqs-provider, OpenSSL 3.5, Java pom.xml
    fs.writeFileSync(path.join(tmp, 'Dockerfile'), [
      'FROM node:25-alpine',
      'FROM eclipse-temurin:24-jdk',
      'RUN apk add openssl-3.5.0 oqs-provider',
    ].join('\n'));
    fs.writeFileSync(path.join(tmp, 'pom.xml'), '<project><properties><java.version>24</java.version></properties></project>\n');

    // CRYPTO.md with both a 6-col Findings Inventory table (must NOT be parsed as exceptions) and an Exception Register (1 active, 1 expired, 1 undated)
    fs.writeFileSync(path.join(tmp, 'CRYPTO.md'), [
      '# CRYPTO.md',
      '',
      '## Findings Inventory',
      '',
      '| Rule | Severity | Wave | Location | Algorithm | Remediation |',
      '| --- | --- | --- | --- | --- | --- |',
      '| `CP-CLS-001` | critical | Wave 0 | `leak.js:1` | `AES-ECB` | Replace with AES-256-GCM |',
      '',
      '## Exception Register (Mandatory Expiry Dates Required)',
      '',
      '| Exception ID | Rule | Scope | Compensating Control | Owner | expiresAt (ISO-8601) |',
      '| --- | --- | --- | --- | --- | --- |',
      '| EX-001 | `CP-PQC-001` | Legacy partner | Edge hybrid TLS | sec-team | `2099-01-01` |',
      '| EX-002 | `CP-PQC-002` | Expired waiver | None | sec-team | `2020-01-01` |',
      '| EX-003 | `CP-PQC-003` | Undated waiver | Pending | sec-team | `` |',
      '',
    ].join('\n'));

    const res = scanRepository(tmp, { outDir, nowMs: Date.parse('2026-12-07T00:00:00Z') });

    // Zero false positives on safe.js
    const safeHits = res.findings.filter((f) => f.file === 'safe.js');
    assert.equal(safeHits.length, 0, `Expected 0 findings on safe.js, got ${JSON.stringify(safeHits)}`);

    // PEM private key redacted from snippet
    const leakHit = res.findings.find((f) => f.file === 'leak.js' && f.ruleId === 'CP-CLS-001');
    assert.ok(leakHit);
    assert.doesNotMatch(leakHit.snippet, /MIIEowIBAAK/);
    assert.match(leakHit.snippet, /\[REDACTED_PRIVATE_KEY\]/);

    // Runtime readiness matrix checks
    const dockerNode = res.runtimes.find((r) => r.runtime === 'docker-node');
    const dockerJava = res.runtimes.find((r) => r.runtime === 'docker-java');
    const oqsProv = res.runtimes.find((r) => r.runtime === 'oqs-provider');
    const dockerOssl = res.runtimes.find((r) => r.runtime === 'docker-openssl');
    const javaMaven = res.runtimes.find((r) => r.runtime === 'java-maven');
    assert.equal(dockerNode.pqcReady, true);
    assert.equal(dockerJava.pqcReady, true);
    assert.equal(oqsProv.pqcReady, true);
    assert.equal(dockerOssl.pqcReady, true);
    assert.equal(javaMaven.pqcReady, true);

    // Exception parsing ignores Findings Inventory and flags expired + undated exceptions
    assert.equal(res.exceptions.total, 3);
    assert.equal(res.exceptions.active, 1);
    assert.equal(res.exceptions.expired, 1);
    assert.equal(res.exceptions.invalidDate, 1);
    assert.match(res.cryptoMd, /Exception gate failing: 1 expired, 1 undated\/invalid-date/);
    assert.match(res.cryptoMd, /EX-002/);
    assert.match(res.cryptoMd, /EX-003/);

    // CycloneDX 1.6 classification & nistQuantumSecurityLevel
    const comp = res.cbom.components[0];
    assert.equal(comp.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel, 0);
    assert.ok(comp.properties.some((p) => p.name === 'cipherpunk:classification'));

    // Fail-closed symlink rejection on target directory and outDir
    const symTarget = path.join(tmp, 'sym-target');
    fs.symlinkSync(outsideDir, symTarget);
    assert.throws(() => scanRepository(symTarget), /Refusing symlink/);

    const symOut = path.join(tmp, 'sym-out');
    fs.symlinkSync(outsideDir, symOut);
    assert.throws(() => scanRepository(tmp, { outDir: symOut }), /Refusing symlink/);

    // In-repo symlinked file pointing outside repo MUST be ignored (never read outside boundary)
    const outsideVuln = path.join(outsideDir, 'outside_ecb.js');
    fs.writeFileSync(outsideVuln, "const c = crypto.createCipheriv('aes-256-ecb', key, null);\n");
    const symFile = path.join(tmp, 'escaped_symlink.js');
    fs.symlinkSync(outsideVuln, symFile);
    const resAfterSym = scanRepository(tmp, { nowMs: Date.parse('2026-12-07T00:00:00Z') });
    assert.equal(resAfterSym.findings.some((f) => f.file === 'escaped_symlink.js'), false);

    // Path-traversal containment rejects escaping relative paths fail-closed
    assert.throws(() => resolveContainedPath(tmp, '../outside-secret.js', 'scan path'), /escapes|traversal|outside/i);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test('cbom-scan degrades Mosca HNDL gracefully without sibling ledgers and honors --enclave CLI <= 8 KiB budget', async () => {
  const tmp = makeTempDir('cp-mosca-deg-');
  try {
    fs.writeFileSync(path.join(tmp, 'svc.js'), "const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n");
    const defaultRes = scanRepository(tmp);
    assert.equal(defaultRes.mosca.X_source, 'default');
    assert.deepEqual(defaultRes.summary.siblingsDetected, []);

    const overrideRes = scanRepository(tmp, { retentionYears: 15 });
    assert.equal(overrideRes.mosca.X_retentionYears, 15);
    assert.equal(overrideRes.mosca.hndlNistExposed, true);

    const cliRes = await runCli(['audit', tmp, '--enclave', '--json']);
    assert.equal(cliRes.exitCode, 0);
    assert.ok(Buffer.byteLength(cliRes.text, 'utf8') <= MAX_STDOUT_JSON_BYTES);
    const parsed = JSON.parse(cliRes.text);
    assert.equal(parsed.enclave, true);
    assert.equal(parsed.counts.pqc, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('cbom-scan resists exponential/cubic ReDoS, skips binary/minified/lockfiles, and enforces runaway/recursion guardrails', async () => {
  const { scanFileContent, stripQuotedStrings } = require('../engine/cbom-scan');
  const { canonicalJsonStringify, findSensitiveMatch } = require('../lib/censor');
  const { assertJsonDepth } = require('../lib/fs-safe');

  // 1. Former O(2^K) exponential ReDoS in quote stripping (unclosed quote + 60 backslashes)
  const expLine = `/\\b(here'?s${'\\s+word'.repeat(60)})\\b/i === expectedHmac`;
  const tExp = performance.now();
  const stripped = stripQuotedStrings(expLine);
  const expHits = scanFileContent('regex.ts', expLine);
  const expMs = performance.now() - tExp;
  assert.ok(expMs < 100, `Expected linear-time quote stripping (< 100ms), got ${expMs.toFixed(1)}ms`);
  assert.ok(stripped.includes('expectedHmac'));
  assert.ok(expHits.some((f) => f.ruleId === 'CP-CLS-004'));

  // 2. Former O(N^3) CP-CLS-006 nested bracket ReDoS + O(N^2) CP-CLS-002 encrypt( ReDoS
  const cRedos = process.cpuUsage();
  scanFileContent('jwt.js', 'algorithms:['.repeat(1500) + 'RS256,'.repeat(1500));
  scanFileContent('enc.js', 'encrypt('.repeat(5000) + 'x');
  const redosCpu = process.cpuUsage(cRedos);
  const redosMs = (redosCpu.user + redosCpu.system) / 1000;
  assert.ok(redosMs < 150, `Expected linear-time rule scanning (< 150ms CPU), got ${redosMs.toFixed(1)}ms`);

  // 3. Former O(N^2) censor (local-path/email/internal-host), guard, migration-planner, and recursion/cycle guards
  const { checkShellCommand } = require('../hooks/guard');
  const { sanitizeSlug } = require('../engine/migration-planner');
  const cSlash = process.cpuUsage();
  assert.equal(findSensitiveMatch('/'.repeat(60000) + 'x'), null);
  assert.equal(findSensitiveMatch('a-'.repeat(15000) + '!'), null);
  assert.equal(findSensitiveMatch('a.'.repeat(15000) + '!'), null);
  assert.equal(findSensitiveMatch('user@example.com')?.kind, 'email');
  assert.equal(findSensitiveMatch('db.prod.internal')?.kind, 'internal-host');
  assert.equal(sanitizeSlug('ab' + '-'.repeat(20000) + '!'), 'ab');
  assert.equal(checkShellCommand('sed a '.repeat(3000) + '!', process.cwd(), process.env, false), null);
  assert.equal(checkShellCommand('perl a '.repeat(3000) + '!', process.cwd(), process.env, false), null);
  assert.equal(checkShellCommand('dd a '.repeat(3000) + '!', process.cwd(), process.env, false), null);
  assert.equal(checkShellCommand('node -e "' + 'open(a '.repeat(2000) + '"', process.cwd(), process.env, false), null);
  assert.match(checkShellCommand('sed -i "s/a/b/" .neckbeard.json', process.cwd(), process.env, false) || '', /Refusing in-place/);
  assert.match(checkShellCommand('python3 -c "open(\'.neckbeard.json\', \'w\')"', process.cwd(), process.env, false) || '', /Refusing inline script/);
  const slashCpu = process.cpuUsage(cSlash);
  const slashCpuMs = (slashCpu.user + slashCpu.system) / 1000;
  assert.ok(slashCpuMs < 300, `Expected linear-time censor/guard/slugify checks (< 300ms CPU), got ${slashCpuMs.toFixed(1)}ms`);

  const cyclic = { a: 1 };
  cyclic.self = cyclic;
  assert.throws(() => canonicalJsonStringify(cyclic), /Circular reference/);
  assert.throws(() => assertJsonDepth(cyclic), /Circular reference/);

  // 4. Repository runaway controls: minified bundles, lockfiles, binary files, long lines, maxDepth, maxTotalBytes
  const tmp = makeTempDir('cp-runaway-');
  try {
    // Legit finding that MUST still be caught
    fs.writeFileSync(path.join(tmp, 'real.js'), "const c = crypto.createCipheriv('aes-256-ecb', key, null);\n");
    // Minified & lockfiles that MUST be skipped
    fs.writeFileSync(path.join(tmp, 'app.min.js'), "const c = crypto.createCipheriv('aes-256-ecb', key, null);\n");
    fs.writeFileSync(path.join(tmp, 'package-lock.json'), JSON.stringify({ note: 'aes-256-ecb' }));
    fs.writeFileSync(path.join(tmp, 'generated.js'), 'var x="' + 'a'.repeat(20000) + '";');
    // Binary file disguised as .js (contains NUL byte)
    fs.writeFileSync(path.join(tmp, 'blob.js'), Buffer.from([0x2f, 0x2f, 0x00, 0x01, 0x02, 0x03]));
    // Normal file with one giant line (> 4096 chars) + one normal finding line
    fs.writeFileSync(
      path.join(tmp, 'mixed.js'),
      `const huge = "${'x'.repeat(5000)}";\nconst h = crypto.createHash('md5').update(pw).digest('hex');\n`
    );
    // Deep nested directory exceeding maxDepth=4
    let deep = tmp;
    for (let d = 0; d < 7; d += 1) {
      deep = path.join(deep, `d${d}`);
      fs.mkdirSync(deep);
    }
    fs.writeFileSync(path.join(deep, 'too_deep.js'), "const c = crypto.createCipheriv('aes-256-ecb', key, null);\n");

    const res = scanRepository(tmp, { maxDepth: 4, maxDurationMs: 5000 });
    assert.ok(res.findings.some((f) => f.file === 'real.js' && f.ruleId === 'CP-CLS-001'));
    assert.ok(res.findings.some((f) => f.file === 'mixed.js' && f.ruleId === 'CP-CLS-005'));
    assert.equal(res.findings.some((f) => f.file === 'app.min.js'), false);
    assert.equal(res.findings.some((f) => f.file === 'package-lock.json'), false);
    assert.equal(res.findings.some((f) => f.file.endsWith('too_deep.js')), false);
    assert.ok(Array.isArray(res.summary.limitsHit));
    assert.ok(res.summary.limitsHit.includes('maxDepth'));
    assert.ok(res.summary.limitsHit.some((s) => s.startsWith('skippedMinifiedFiles:')));
    assert.ok(res.summary.limitsHit.some((s) => s.startsWith('skippedLongLines:')));
    assert.ok(res.summary.limitsHit.some((s) => s.startsWith('skippedBinaryFiles:')));

    // CLI --timeout-ms flag passes through cleanly
    const cliRes = await runCli(['audit', tmp, '--timeout-ms', '5000', '--json']);
    assert.equal(cliRes.exitCode, 0);
    assert.ok(Buffer.byteLength(cliRes.text, 'utf8') <= MAX_STDOUT_JSON_BYTES);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('cbom-scan prioritizes .crew/graph.json -> .propellerhead-graph/graph.json -> rustygraphify-out/graph.json and parses from/to edges', () => {
  const tmp = makeTempDir('cp-graph-prio-');
  try {
    fs.mkdirSync(path.join(tmp, 'src'), { recursive: true });
    fs.writeFileSync(path.join(tmp, 'src', 'a.js'), "const c = crypto.createCipheriv('aes-256-ecb', key, null);\n");
    fs.writeFileSync(path.join(tmp, 'src', 'b.js'), "const c = crypto.createCipheriv('aes-256-ecb', key, null);\n");
    fs.writeFileSync(path.join(tmp, 'src', 'orphan.js'), "const c = crypto.createCipheriv('aes-256-ecb', key, null);\n");

    // 1. Seed legacy rustygraphify-out/graph.json AND .propellerhead-graph/graph.json (from/to edges)
    fs.mkdirSync(path.join(tmp, 'rustygraphify-out'), { recursive: true });
    fs.writeFileSync(path.join(tmp, 'rustygraphify-out', 'graph.json'), JSON.stringify({
      nodes: [{ file: 'src/orphan.js' }],
      edges: [],
    }));
    fs.mkdirSync(path.join(tmp, '.propellerhead-graph'), { recursive: true });
    fs.writeFileSync(path.join(tmp, '.propellerhead-graph', 'graph.json'), JSON.stringify({
      schema: 'propellerhead.code-graph.v1',
      nodes: [{ id: 'src/a.js', file: 'src/a.js', language: 'javascript' }],
      edges: [{ from: 'src/a.js', to: 'src/b.js', relation: 'imports' }],
    }));

    const pgRes = scanRepository(tmp);
    assert.equal(pgRes.summary.reachabilitySource, '.propellerhead-graph/graph.json');
    assert.equal(pgRes.findings.find((f) => f.file === 'src/a.js').reachable, true);
    assert.equal(pgRes.findings.find((f) => f.file === 'src/b.js').reachable, true);
    assert.equal(pgRes.findings.find((f) => f.file === 'src/orphan.js').reachable, false);

    // 2. Seed canonical .crew/graph.json (crew.code-graph.v1) — must take highest priority
    fs.mkdirSync(path.join(tmp, '.crew'), { recursive: true });
    fs.writeFileSync(path.join(tmp, '.crew', 'graph.json'), JSON.stringify({
      schema: 'crew.code-graph.v1',
      owner: 'crew-flashmob',
      nodes: [{ id: 'node-b', file: 'src/b.js', language: 'javascript' }],
      edges: [{ from: 'node-b', to: 'src/orphan.js', relation: 'calls' }],
    }));

    const cgRes = scanRepository(tmp);
    assert.equal(cgRes.summary.reachabilitySource, '.crew/graph.json');
    assert.equal(cgRes.findings.find((f) => f.file === 'src/b.js').reachable, true);
    assert.equal(cgRes.findings.find((f) => f.file === 'src/orphan.js').reachable, true);
    assert.equal(cgRes.findings.find((f) => f.file === 'src/a.js').reachable, false);

    // 3. Symlinked .crew/graph.json is rejected fail-closed and never followed
    const externalGraph = path.join(tmp, 'external.json');
    fs.writeFileSync(externalGraph, JSON.stringify({
      schema: 'crew.code-graph.v1',
      nodes: [{ file: 'src/orphan.js' }],
      edges: [],
    }));
    fs.unlinkSync(path.join(tmp, '.crew', 'graph.json'));
    fs.symlinkSync(externalGraph, path.join(tmp, '.crew', 'graph.json'));
    const symRes = scanRepository(tmp);
    assert.equal(symRes.summary.reachabilitySource, '.propellerhead-graph/graph.json');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
