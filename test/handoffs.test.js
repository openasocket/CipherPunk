'use strict';
// Tests for default Medium/High (Must Fix + Should Fix) reporting and cross-agent handoffs
// in both Crew FlashMob and singular/standalone execution modes.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scanRepository } = require('../engine/cbom-scan');
const { generateMigrationPlan } = require('../engine/migration-planner');
const { runCli, MAX_STDOUT_JSON_BYTES } = require('../engine/cli');
const {
  DEFAULT_MIN_SEVERITY,
  filterFindingsByMinSeverity,
  buildCrossAgentHandoffs,
} = require('../engine/handoffs');
const { checkCrewStoreJson } = require('../lib/censor');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('default reporting threshold is medium (all Must-Fix & Should-Fix) with zero silent >200 truncation in CRYPTO.md/findings.json', () => {
  assert.equal(DEFAULT_MIN_SEVERITY, 'medium');

  // Unit check: filterFindingsByMinSeverity includes critical/high/medium and excludes low/info by default
  const synthetic = [
    { ruleId: 'CP-CLS-001', severity: 'critical' },
    { ruleId: 'CP-CLS-003', severity: 'high' },
    { ruleId: 'CP-PQC-001', severity: 'medium' },
    { ruleId: 'CP-INFO-1', severity: 'low' },
    { ruleId: 'CP-INFO-2', severity: 'info' },
  ];
  const def = filterFindingsByMinSeverity(synthetic);
  assert.equal(def.counts.reported, 3);
  assert.equal(def.counts.mustFix, 2);
  assert.equal(def.counts.shouldFix, 1);
  assert.equal(def.counts.excludedLowInfo, 2);

  const highOnly = filterFindingsByMinSeverity(synthetic, 'high');
  assert.equal(highOnly.counts.reported, 2);
  const allSev = filterFindingsByMinSeverity(synthetic, 'all');
  assert.equal(allSev.counts.reported, 5);

  // Integration check: >220 findings (mix of high/critical Must Fix and medium Should Fix) are ALL emitted in CRYPTO.md & findings.json
  const tmp = makeTempDir('cp-all-med-high-');
  const outDir = path.join(tmp, 'out');
  try {
    const lines = ["const envelope = { v: 2, alg: 'aes', kid: 'k1' };"];
    for (let i = 0; i < 115; i += 1) {
      lines.push(`const c${i} = crypto.createCipheriv('aes-256-ecb', k, null);`);
      lines.push(`const kp${i} = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });`);
    }
    fs.writeFileSync(path.join(tmp, 'crypto_bulk.js'), lines.join('\n') + '\n');

    // Use retentionYears=1 & currentYear=2020 so Mosca HNDL stays medium (testing both Must-Fix and Should-Fix buckets > 200 total)
    const res = scanRepository(tmp, { outDir, retentionYears: 1, currentYear: 2020, standalone: true });
    assert.ok(res.findings.length >= 230, `Expected >= 230 findings, got ${res.findings.length}`);
    assert.equal(res.summary.reportThreshold, 'medium');
    assert.equal(res.summary.counts.mustFix, 115);
    assert.equal(res.summary.counts.shouldFix, 115);
    assert.equal(res.summary.counts.reported, 230);

    // Every single Must-Fix and Should-Fix finding must appear in CRYPTO.md (no slice(0, 200) drop)
    const cryptoMd = fs.readFileSync(res.artifacts.cryptoMd, 'utf8');
    assert.match(cryptoMd, /### Must Fix — Critical & High \(115\)/);
    assert.match(cryptoMd, /### Should Fix — Medium \(115\)/);
    assert.ok(cryptoMd.includes('crypto_bulk.js:231'), 'Last finding (line 231) must NOT be truncated in CRYPTO.md');

    const findingsDoc = JSON.parse(fs.readFileSync(res.artifacts.findingsJson, 'utf8'));
    assert.equal(findingsDoc.findings.length, 230);
    assert.equal(findingsDoc.counts.mustFix, 115);
    assert.equal(findingsDoc.counts.shouldFix, 115);

    // Narrowing with minSeverity='high' excludes medium findings cleanly
    const highRes = scanRepository(tmp, { retentionYears: 1, currentYear: 2020, minSeverity: 'high', standalone: true });
    assert.equal(highRes.findings.length, 115);
    assert.equal(highRes.summary.counts.shouldFix, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('cross-agent handoffs route relevant crypto findings to sibling Crew personas in standalone mode and pass RT-GATE-01 censorship', async () => {
  const tmp = makeTempDir('cp-handoff-solo-');
  const outDir = path.join(tmp, '.local-out');
  const emptyHome = path.join(tmp, 'empty-home');
  try {
    fs.mkdirSync(emptyHome, { recursive: true });
    fs.writeFileSync(path.join(tmp, 'auth.js'), [
      "const crypto = require('crypto');",
      "const iv = Buffer.alloc(12);",
      "const c = crypto.createCipheriv('aes-256-gcm', key, iv);",
      "const resetToken = Math.random().toString(16);",
      "if (expectedHmac === providedHmac) return true;",
      "jwt.verify(tok, pub, { algorithms: ['RS256', 'HS256'] });",
      "const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
    ].join('\n'));
    fs.writeFileSync(path.join(tmp, 'nginx.conf'), 'ssl_protocols TLSv1.2;\nssl_ecdh_curve prime256v1;\n');
    fs.writeFileSync(path.join(tmp, 'kms.tf'), 'customer_master_key_spec = "ECC_NIST_P256"\n');
    fs.writeFileSync(path.join(tmp, 'schema.sql'), 'CREATE TABLE s (jwt_token VARCHAR(256), pubkey VARCHAR(128));\n');
    fs.writeFileSync(path.join(tmp, 'CRYPTO.md'), [
      '| Exception ID | Rule | Scope | Compensating Control | Owner | expiresAt (ISO-8601) |',
      '| --- | --- | --- | --- | --- | --- |',
      '| EX-OLD-1 | CP-PQC-001 | Legacy API | Edge TLS | sec | 2020-01-01 |',
    ].join('\n'));

    const soloEnv = {
      PATH: process.env.PATH,
      HOME: emptyHome,
      CREW_CONFIG_DIR: path.join(emptyHome, '.crew-cfg'),
    };

    const res = await runCli(['handoff', tmp, '--standalone', '--out', outDir, '--json'], soloEnv);
    assert.equal(res.exitCode, 0);
    assert.ok(Buffer.byteLength(res.text, 'utf8') <= MAX_STDOUT_JSON_BYTES, 'handoff --json must stay <= 8 KiB');

    const payload = JSON.parse(res.text);
    assert.equal(payload.mode, 'handoff');
    assert.equal(payload.executionContext, 'standalone');
    assert.equal(payload.minSeverity, 'medium');
    assert.equal(checkCrewStoreJson(payload), null, 'Handoff payload must pass RT-GATE-01 censorship');

    const byTarget = new Map(payload.targets.map((t) => [t.target, t]));
    for (const expected of ['tinfoil', 'edgelord', 'neckbeard', 'infrasmith', 'propellerhead', 'redline', 'measureup', 'rainmaker']) {
      assert.ok(byTarget.has(expected), `Expected handoff target "${expected}" to be emitted`);
      assert.equal(byTarget.get(expected).installed, false, `Standalone mode should mark ${expected} installed=false`);
    }

    assert.ok(byTarget.get('propellerhead').rules.includes('CP-WIRE-DB'));
    assert.ok(byTarget.get('infrasmith').rules.includes('CP-PQC-004'));
    assert.ok(byTarget.get('infrasmith').rules.includes('CP-PQC-005'));
    assert.ok(byTarget.get('edgelord').rules.includes('CP-CLS-006'));
    assert.ok(byTarget.get('rainmaker').rules.includes('CP-EX-001'));
    assert.ok(byTarget.get('redline').rules.includes('CP-WIRE-COOKIE'));

    // Single-target filter works cleanly
    const edgeRes = await runCli(['handoff', tmp, '--target', 'edgelord', '--standalone', '--json'], soloEnv);
    assert.equal(edgeRes.exitCode, 0);
    const edgeDoc = JSON.parse(edgeRes.text);
    assert.deepEqual(edgeDoc.targets.map((t) => t.target), ['edgelord']);

    // Files written on disk
    assert.ok(fs.existsSync(path.join(outDir, 'crew-handoffs.json')));
    assert.ok(fs.existsSync(path.join(outDir, 'HANDOFFS.md')));
    const handoffsMd = fs.readFileSync(path.join(outDir, 'HANDOFFS.md'), 'utf8');
    assert.match(handoffsMd, /\[CREW-SYNC\] cipherpunk -> tinfoil/);
    assert.match(handoffsMd, /\[CREW-SYNC\] cipherpunk -> propellerhead/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('cross-agent handoffs detect active Crew FlashMob board and enrich plan --emit-flashmob slices with concrete handoff counts', () => {
  const tmp = makeTempDir('cp-handoff-flashmob-');
  const outDir = path.join(tmp, 'out');
  try {
    // Create an active Crew FlashMob board directory inside repo
    const boardDir = path.join(tmp, '.crew', 'flashmob', 'pqc-rollout');
    fs.mkdirSync(boardDir, { recursive: true });
    fs.writeFileSync(path.join(boardDir, 'board.md'), '# FlashMob Board: pqc-rollout\n');

    fs.writeFileSync(path.join(tmp, 'app.js'), [
      "const c = crypto.createCipheriv('aes-256-ecb', k, null);",
      "const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
    ].join('\n'));
    fs.writeFileSync(path.join(tmp, 'edge.conf'), 'ssl_ecdh_curve prime256v1;\n');
    fs.writeFileSync(path.join(tmp, 'schema.sql'), 'CREATE TABLE t (jwt_token VARCHAR(128));\n');

    const plan = generateMigrationPlan(tmp, {
      outDir,
      emitFlashmob: true,
      host: 'antigravity',
      installedPeers: ['cipherpunk', 'tinfoil', 'edgelord', 'neckbeard', 'infrasmith', 'propellerhead', 'measureup'],
    });

    assert.equal(plan.reportThreshold, 'medium');
    assert.ok(plan.activeFlashmob && plan.activeFlashmob.active === true);
    assert.equal(plan.activeFlashmob.boardRel, '.crew/flashmob/pqc-rollout/board.md');
    assert.ok(Array.isArray(plan.handoffs) && plan.handoffs.length >= 5);
    assert.ok(fs.existsSync(plan.artifacts.handoffs));
    assert.ok(fs.existsSync(plan.artifacts.handoffsMd));

    const handoffDoc = JSON.parse(fs.readFileSync(plan.artifacts.handoffs, 'utf8'));
    assert.equal(handoffDoc.executionContext, 'flashmob');
    assert.equal(handoffDoc.flashmob.boardRel, '.crew/flashmob/pqc-rollout/board.md');

    const fmPlan = JSON.parse(fs.readFileSync(plan.artifacts.flashmobPlan, 'utf8'));
    const propSlice = fmPlan.slices.find((s) => s.id === 'propellerhead');
    const infraSlice = fmPlan.slices.find((s) => s.id === 'infrasmith');
    assert.match(propSlice.summary, /Handoff: \d+ Must-Fix/);
    assert.match(propSlice.summary, /CP-WIRE-DB/);
    assert.match(infraSlice.summary, /CP-PQC-004/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('buildCrossAgentHandoffs rejects uncensored inputs or invalid targets cleanly', () => {
  assert.throws(() => buildCrossAgentHandoffs({ target: 'bogus-agent' }), /Invalid handoff target/);
  assert.throws(() => filterFindingsByMinSeverity([], 'bogus-sev'), /Invalid minSeverity/);
});

test('end-user 3-option reporting verbosity toggle (high-only | high-med | all) works via CLI, env, persistent config, and /cipherpunk prompt hook', async () => {
  const { normalizeReportVerbosity, verbosityToMinSeverity } = require('../engine/handoffs');
  const { handlePrompt } = require('../hooks/prompt');
  const tmp = makeTempDir('cp-verbosity-');
  const crewCfg = path.join(tmp, '.crew-cfg');
  const sessionDir = path.join(tmp, '.session-state');
  try {
    fs.mkdirSync(crewCfg, { recursive: true });
    fs.mkdirSync(sessionDir, { recursive: true });

    // Canonical options + natural aliases
    assert.equal(normalizeReportVerbosity('high-only'), 'high-only');
    assert.equal(normalizeReportVerbosity('high'), 'high-only');
    assert.equal(normalizeReportVerbosity('high-med'), 'high-med');
    assert.equal(normalizeReportVerbosity('high/med'), 'high-med');
    assert.equal(normalizeReportVerbosity('all'), 'all');
    assert.equal(verbosityToMinSeverity('high-only'), 'high');
    assert.equal(verbosityToMinSeverity('high-med'), 'medium');
    assert.equal(verbosityToMinSeverity('all'), 'all');
    assert.throws(() => normalizeReportVerbosity('bogus'), /Invalid report verbosity/);

    fs.writeFileSync(path.join(tmp, 'sample.js'), [
      "const envelope = { v: 2, alg: 'aes', kid: 'k1' };",
      "const c = crypto.createCipheriv('aes-256-ecb', k, null);",
      "const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
    ].join('\n'));

    const env = {
      ...process.env,
      CREW_CONFIG_DIR: crewCfg,
      CREW_SESSION_STATE_DIR: sessionDir,
    };
    delete env.CIPHERPUNK_REPORT_VERBOSITY;

    // 1. Default is high-med
    const st0 = JSON.parse((await runCli(['verbosity', '--json'], env)).text);
    assert.equal(st0.verbosity, 'high-med');
    assert.equal(st0.source, 'default');
    assert.deepEqual(st0.options, ['high-only', 'high-med', 'all']);

    // 2. Toggle persistently via CLI `verbosity high-only` -> audit obeys saved config
    const setHigh = JSON.parse((await runCli(['verbosity', 'high-only', '--json'], env)).text);
    assert.equal(setHigh.verbosity, 'high-only');
    assert.equal(setHigh.minSeverity, 'high');
    assert.equal(setHigh.saved, true);

    const auditSaved = JSON.parse((await runCli(['audit', tmp, '--retention-years', '1', '--standalone', '--json'], env)).text);
    assert.equal(auditSaved.reportVerbosity, 'high-only');
    assert.equal(auditSaved.reportThreshold, 'high');
    assert.equal(auditSaved.counts.mustFix, 1);
    assert.equal(auditSaved.counts.shouldFix, 0);

    // 3. Per-command --verbosity overrides saved config (high/med and all)
    const auditHighMed = JSON.parse((await runCli(['audit', tmp, '--verbosity', 'high/med', '--retention-years', '1', '--standalone', '--json'], env)).text);
    assert.equal(auditHighMed.reportVerbosity, 'high-med');
    assert.equal(auditHighMed.reportThreshold, 'medium');
    assert.equal(auditHighMed.counts.mustFix, 1);
    assert.equal(auditHighMed.counts.shouldFix, 1);

    const auditAll = JSON.parse((await runCli(['audit', tmp, '--verbosity', 'all', '--retention-years', '1', '--standalone', '--json'], env)).text);
    assert.equal(auditAll.reportVerbosity, 'all');
    assert.equal(auditAll.reportThreshold, 'all');

    // 4. Env var CIPHERPUNK_REPORT_VERBOSITY overrides saved config without modifying disk
    const envAll = { ...env, CIPHERPUNK_REPORT_VERBOSITY: 'all' };
    const stEnv = JSON.parse((await runCli(['verbosity', 'status', '--json'], envAll)).text);
    assert.equal(stEnv.verbosity, 'all');
    assert.equal(stEnv.source, 'env');

    // 5. Chat slash-command toggle via /cipherpunk verbosity ...
    const sid = 'sess-verbosity-test';
    const rSet = handlePrompt({ prompt: '/cipherpunk verbosity high/med', session_id: sid }, env);
    assert.match(rSet, /Reporting verbosity set to high-med/);
    const rStatus = handlePrompt({ prompt: '/cipherpunk status', session_id: sid }, env);
    assert.match(rStatus, /verbosity=high-med/);
    const rAll = handlePrompt({ prompt: '/cipherpunk verbosity all', session_id: sid }, env);
    assert.match(rAll, /Reporting verbosity set to all/);
    const rHighSpace = handlePrompt({ prompt: '/cipherpunk verbosity high only', session_id: sid }, env);
    assert.match(rHighSpace, /Reporting verbosity set to high-only/);
    const rBad = handlePrompt({ prompt: '/cipherpunk verbosity nope', session_id: sid }, env);
    assert.match(rBad, /Unknown reporting verbosity/);

    // 6. Reset restores default high-med
    const resetRes = JSON.parse((await runCli(['verbosity', 'reset', '--json'], env)).text);
    assert.equal(resetRes.verbosity, 'high-med');
    assert.equal(resetRes.source, 'default');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
