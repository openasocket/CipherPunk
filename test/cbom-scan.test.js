'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scanRepository } = require('../engine/cbom-scan');
const { runCli, MAX_STDOUT_JSON_BYTES } = require('../engine/cli');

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
