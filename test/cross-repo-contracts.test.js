'use strict';
// Tier 2 cross-repo contract tests:
//   1. TinFoil SARIF 2.1.0 zero-drop ingestion contract (../TinFoil/engine/ingest/sarif.js)
//   2. CrewFlashMob planFlashmob DAG & disjoint-slice contract (../CrewFlashMob/lib/flashmob.js)
// Automatically skips individual subtests cleanly when sibling repos are absent (e.g. standalone CI).

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scanRepository } = require('../engine/cbom-scan');
const { generateMigrationPlan } = require('../engine/migration-planner');

const REPO_ROOT = path.resolve(__dirname, '..');
const TINFOIL_SARIF_PATH = path.resolve(REPO_ROOT, '..', 'TinFoil', 'engine', 'ingest', 'sarif.js');
const FLASHMOB_LIB_PATH = path.resolve(REPO_ROOT, '..', 'CrewFlashMob', 'lib', 'flashmob.js');
const FLASHMOB_HARNESS_PATH = path.resolve(REPO_ROOT, '..', 'CrewFlashMob', 'lib', 'harness.js');

test('Tier 2 contract: TinFoil SARIF 2.1.0 zero-drop ingestion preserves rule ID, severity, file, line, and sanitized message', (t) => {
  if (!fs.existsSync(TINFOIL_SARIF_PATH)) {
    t.skip(`Sibling TinFoil repo not present at ${TINFOIL_SARIF_PATH}`);
    return;
  }

  const { ingestSarifFile } = require(TINFOIL_SARIF_PATH);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-t2-tinfoil-'));
  const outDir = path.join(tmp, '.local-out');
  try {
    // Synthetic fixture covering both CP-CLS-* and CP-PQC-* findings plus an adjacent synthetic secret to verify sanitization
    fs.writeFileSync(path.join(tmp, 'crypto.js'), [
      "const crypto = require('crypto');",
      "const pem = '-----BEGIN RSA PRIVATE KEY-----MIIEowIBAAKCAQEA999999';",
      "const c1 = crypto.createCipheriv('aes-256-ecb', key, null);",
      "const iv = Buffer.alloc(12);",
      "const c2 = crypto.createCipheriv('aes-256-gcm', key, iv);",
      "const resetToken = Math.random().toString(36).slice(2);",
      "if (expectedHmac === providedHmac) { return true; }",
      "const pwHash = crypto.createHash('md5').update(password).digest('hex');",
      "jwt.verify(tok, pubKey, { algorithms: ['RS256', 'HS256'] });",
      "const combined = Buffer.concat([pqSecret, classicalSecret]);",
      "const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
    ].join('\n'));

    fs.writeFileSync(path.join(tmp, 'edge.conf'), [
      'ssl_protocols TLSv1.2;',
      'ssl_ecdh_curve prime256v1;',
    ].join('\n'));

    fs.writeFileSync(path.join(tmp, 'kms.tf'), [
      'resource "aws_kms_key" "legacy" {',
      '  customer_master_key_spec = "ECC_NIST_P256"',
      '}',
    ].join('\n'));

    const scan = scanRepository(tmp, { outDir });
    assert.ok(fs.existsSync(scan.artifacts.sarif), 'Expected SARIF 2.1.0 artifact to be written');
    assert.ok(scan.findings.some((f) => f.ruleId.startsWith('CP-CLS-')), 'Fixture must emit CP-CLS-* findings');
    assert.ok(scan.findings.some((f) => f.ruleId.startsWith('CP-PQC-')), 'Fixture must emit CP-PQC-* findings');

    const sarifDoc = JSON.parse(fs.readFileSync(scan.artifacts.sarif, 'utf8'));
    assert.equal(sarifDoc.version, '2.1.0');
    assert.equal(sarifDoc.runs[0].results.length, scan.findings.length);

    const ingested = ingestSarifFile(scan.artifacts.sarif, { repoRoot: tmp });
    assert.equal(ingested.format, 'sarif');
    assert.deepEqual(ingested.tools, ['cipherpunk']);

    // Zero-drop ingestion: exact 1:1 count match between CipherPunk findings and canonical TinFoil findings
    assert.equal(
      ingested.findings.length,
      scan.findings.length,
      `Expected zero-drop ingestion (${scan.findings.length}), got ${ingested.findings.length}`
    );

    // Every emitted finding preserves ruleId, severity, file path, line number, and sanitized message
    for (let i = 0; i < scan.findings.length; i += 1) {
      const emitted = scan.findings[i];
      const sarifResult = sarifDoc.runs[0].results[i];
      const tfFinding = ingested.findings[i];

      assert.equal(sarifResult.ruleId, emitted.ruleId);
      assert.equal(tfFinding.severity, emitted.severity, `Severity mismatch for ${emitted.ruleId}`);
      assert.equal(tfFinding.location.file, emitted.file, `File mismatch for ${emitted.ruleId}`);
      assert.equal(tfFinding.location.line, Math.max(1, Number(emitted.line) || 1), `Line mismatch for ${emitted.ruleId}`);
      assert.ok(
        tfFinding.evidence.summary.includes(`[${emitted.ruleId}]`),
        `Canonical TinFoil summary missing rule ID [${emitted.ruleId}]: ${tfFinding.evidence.summary}`
      );
      assert.equal(tfFinding.evidence.redactionApplied, true);
      assert.doesNotMatch(tfFinding.evidence.summary, /MIIEowIBAAK/);
      assert.ok(tfFinding.tools.includes('cipherpunk'));
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Tier 2 contract: CrewFlashMob planFlashmob validates emitted plan.json with valid wave DAG and 6 disjoint slices', (t) => {
  if (!fs.existsSync(FLASHMOB_LIB_PATH)) {
    t.skip(`Sibling CrewFlashMob repo not present at ${FLASHMOB_LIB_PATH}`);
    return;
  }

  const { planFlashmob, parseBoard, pathsConflict } = require(FLASHMOB_LIB_PATH);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-t2-flashmob-'));
  const outDir = path.join(tmp, '.local-out');
  try {
    fs.writeFileSync(path.join(tmp, 'service.js'), [
      "const crypto = require('crypto');",
      "const c = crypto.createCipheriv('aes-256-ecb', k, null);",
      "const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
    ].join('\n'));

    const plan = generateMigrationPlan(tmp, {
      outDir,
      emitFlashmob: true,
      host: 'antigravity',
      flashmobName: 'cipherpunk-pqc-contract',
    });

    // Valid 4-wave (Wave 0 -> Wave 4) DAG structure
    assert.deepEqual(plan.waves.map((w) => w.id), ['wave-0', 'wave-1', 'wave-2', 'wave-3', 'wave-4']);
    for (let idx = 0; idx < plan.waves.length; idx += 1) {
      const expectedDeps = idx === 0 ? [] : [`wave-${idx - 1}`];
      assert.deepEqual(plan.waves[idx].dependsOn, expectedDeps);
    }

    assert.ok(fs.existsSync(plan.artifacts.flashmobPlan), 'Expected plan.json artifact to be written');
    const emittedReq = JSON.parse(fs.readFileSync(plan.artifacts.flashmobPlan, 'utf8'));

    // Exact 6 expected lanes
    assert.deepEqual(
      emittedReq.slices.map((s) => s.lane),
      ['crypto', 'decompose', 'implement', 'infra', 'audit', 'metrics']
    );

    // Pass directly into CrewFlashMob planFlashmob — must succeed with zero validation errors
    const planned = planFlashmob(emittedReq);
    assert.equal(planned.name, 'cipherpunk-pqc-contract');
    assert.equal(planned.host, 'antigravity');
    assert.equal(planned.coordinatorDoesTheWork, false);
    assert.equal(planned.separateWorkingCopies, true);

    // Strictly disjoint writer ownership paths verified via CrewFlashMob's own pathsConflict()
    const writerMembers = planned.members.filter((m) => m.kind === 'worker' && m.writes === true);
    assert.equal(writerMembers.length, 5, 'Expected 5 writer lanes (crypto, decompose, implement, infra, metrics)');
    for (let i = 0; i < writerMembers.length; i += 1) {
      for (let j = i + 1; j < writerMembers.length; j += 1) {
        for (const pA of writerMembers[i].owns) {
          for (const pB of writerMembers[j].owns) {
            assert.equal(
              pathsConflict(pA, pB),
              false,
              `Writer slices ${writerMembers[i].handle} (${pA}) and ${writerMembers[j].handle} (${pB}) must be disjoint`
            );
          }
        }
      }
    }

    // Read-only audit lane + read-only cipherpunk-verifier present; Antigravity 1x spawn mapping enforced
    const auditMember = planned.members.find((m) => m.handle === 'edgelord');
    assert.ok(auditMember && auditMember.writes === false);
    const cryptoVerifier = planned.members.find((m) => m.handle === 'cipherpunk-verifier');
    assert.ok(cryptoVerifier && cryptoVerifier.kind === 'verifier' && cryptoVerifier.writes === false);
    assert.equal(cryptoVerifier.spawn, 'research');
    for (const w of writerMembers) {
      assert.equal(w.spawn, 'self', `Antigravity writer ${w.handle} must spawn built-in self`);
    }

    // Generated board parses cleanly with CrewFlashMob's board codec
    const parsedBoard = parseBoard(planned.board);
    assert.equal(parsedBoard.flashmob, 'cipherpunk-pqc-contract');
    assert.ok(parsedBoard.posts.length >= 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Tier 2 contract: CipherPunk agents/*.md maxTurns never undercut CrewFlashMob DEFAULT_AGENT_TURN_LIMITS.hardMax', (t) => {
  if (!fs.existsSync(FLASHMOB_HARNESS_PATH)) {
    t.skip(`Sibling CrewFlashMob harness not present at ${FLASHMOB_HARNESS_PATH}`);
    return;
  }

  const { DEFAULT_AGENT_TURN_LIMITS } = require(FLASHMOB_HARNESS_PATH);
  const hardMax = Number(DEFAULT_AGENT_TURN_LIMITS && DEFAULT_AGENT_TURN_LIMITS.hardMax);
  assert.ok(Number.isInteger(hardMax) && hardMax >= 500, `Expected CrewFlashMob hardMax >= 500, got ${hardMax}`);

  const agentsDir = path.join(REPO_ROOT, 'agents');
  const agentFiles = fs.readdirSync(agentsDir).filter((f) => f.endsWith('.md'));
  assert.ok(agentFiles.length >= 2);
  for (const name of agentFiles) {
    const content = fs.readFileSync(path.join(agentsDir, name), 'utf8');
    const m = content.match(/^maxTurns:\s*(\d+)\b/m);
    assert.ok(m, `agents/${name} missing maxTurns`);
    const cap = Number(m[1]);
    assert.ok(
      cap >= hardMax,
      `agents/${name} maxTurns (${cap}) must be >= CrewFlashMob hardMax (${hardMax})`
    );
  }
});
