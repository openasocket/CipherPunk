'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { generateMigrationPlan, buildFlashmobRequest } = require('../engine/migration-planner');
const { runCli, MAX_STDOUT_JSON_BYTES } = require('../engine/cli');

test('migration-planner emits strict 4-wave DAG ordering (Wave 0 -> Wave 1 -> Wave 2 -> Wave 3 -> Wave 4)', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-plan-'));
  const outDir = path.join(tmp, 'out');
  try {
    fs.writeFileSync(path.join(tmp, 'app.js'), "const c = crypto.createCipheriv('aes-256-ecb', k, null);\n");
    const plan = generateMigrationPlan(tmp, { outDir, emitFlashmob: true, host: 'antigravity' });

    assert.equal(plan.waves.length, 5);
    assert.deepEqual(plan.waves.map((w) => w.id), ['wave-0', 'wave-1', 'wave-2', 'wave-3', 'wave-4']);
    assert.deepEqual(plan.waves[0].dependsOn, []);
    assert.deepEqual(plan.waves[1].dependsOn, ['wave-0']);
    assert.deepEqual(plan.waves[2].dependsOn, ['wave-1']);
    assert.deepEqual(plan.waves[3].dependsOn, ['wave-2']);
    assert.deepEqual(plan.waves[4].dependsOn, ['wave-3']);

    // Every wave has rollback + exit criteria
    for (const w of plan.waves) {
      assert.ok(typeof w.rollback === 'string' && w.rollback.length > 10);
      assert.ok(Array.isArray(w.exitCriteria) && w.exitCriteria.length >= 2);
    }

    // Wave 3 emits envelope version telemetry counters; Wave 4 gates classical fallback removal on telemetry (and MeasureUp when installed)
    assert.ok(plan.waves[3].tasks.some((t) => /v1_read_count/.test(t) && /v2_read_count/.test(t)));
    assert.match(plan.waves[4].name, /Telemetry-Gated Classical Fallback Removal/);

    const withMeasureUp = generateMigrationPlan(tmp, {
      installedPeers: ['cipherpunk', 'measureup', 'edgelord'],
      standalone: false,
    });
    assert.match(withMeasureUp.waves[4].name, /MeasureUp Telemetry-Gated Classical Fallback Removal/);
    assert.ok(withMeasureUp.waves[4].owners.includes('measureup'));
    assert.ok(withMeasureUp.waves[4].exitCriteria.some((c) => /MeasureUp/.test(c)));

    assert.ok(fs.existsSync(plan.artifacts.migrationPlan));
    assert.ok(fs.existsSync(plan.artifacts.flashmobPlan));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('CLI plan --emit-flashmob --json enforces <= 8 KiB stdout cap and writes valid disjoint plan artifact', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-plan-cli-'));
  const outDir = path.join(tmp, 'out');
  try {
    fs.writeFileSync(path.join(tmp, 'auth.js'), "const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n");
    const res = await runCli(['plan', tmp, '--emit-flashmob', '--host', 'antigravity', '--out', outDir, '--json']);
    assert.equal(res.exitCode, 0);
    const bytes = Buffer.byteLength(res.text, 'utf8');
    assert.ok(bytes <= MAX_STDOUT_JSON_BYTES, `Expected <= ${MAX_STDOUT_JSON_BYTES} B, got ${bytes}`);
    const parsed = JSON.parse(res.text);
    assert.equal(parsed.persona, 'cipherpunk');
    assert.equal(parsed.wireEnvelope, '[CIPHERPUNK-CRYPTO]');
    assert.equal(parsed.waves.length, 5);
    assert.ok(fs.existsSync(path.join(outDir, 'plan.json')));
    const fmReq = JSON.parse(fs.readFileSync(path.join(outDir, 'plan.json'), 'utf8'));
    assert.deepEqual(fmReq.slices.map((s) => s.lane), ['crypto', 'decompose', 'implement', 'infra', 'audit', 'metrics']);
    const writerOwns = fmReq.slices.filter((s) => s.writes).flatMap((s) => s.owns);
    assert.equal(new Set(writerOwns).size, writerOwns.length);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('--emit-flashmob payload achieves 100% schema parity with CrewFlashMob/lib/flashmob.js planFlashmob', () => {
  const req = buildFlashmobRequest({ host: 'antigravity', flashmobName: 'pqc-cutover-2026' });

  // Strict allowed top-level keys matching CrewFlashMob ALLOWED_REQUEST_KEYS
  assert.deepEqual(Object.keys(req).sort(), ['host', 'name', 'slices']);
  assert.equal(req.slices.length, 6);

  const ids = req.slices.map((s) => s.id);
  assert.deepEqual(ids, ['cipherpunk', 'propellerhead', 'neckbeard', 'infrasmith', 'edgelord', 'measureup']);
  const lanes = req.slices.map((s) => s.lane);
  assert.deepEqual(lanes, ['crypto', 'decompose', 'implement', 'infra', 'audit', 'metrics']);

  // Verify writer slices have strictly disjoint ownership paths
  const writerPaths = req.slices.filter((s) => s.writes).flatMap((s) => s.owns);
  assert.equal(new Set(writerPaths).size, writerPaths.length);

  // Verify directly against real CrewFlashMob/lib/flashmob.js when sibling repo is present
  const flashmobLibPath = path.resolve(__dirname, '..', '..', 'CrewFlashMob', 'lib', 'flashmob.js');
  if (fs.existsSync(flashmobLibPath)) {
    const { planFlashmob } = require(flashmobLibPath);
    const planned = planFlashmob(req);
    assert.equal(planned.name, 'pqc-cutover-2026');
    assert.equal(planned.host, 'antigravity');
    assert.equal(planned.coordinatorDoesTheWork, false);
    assert.equal(planned.separateWorkingCopies, true);
    assert.ok(planned.members.some((m) => m.handle === 'cipherpunk' && m.writes === true));
    assert.ok(planned.members.some((m) => m.handle === 'cipherpunk-verifier' && m.writes === false));
    assert.ok(planned.members.some((m) => m.handle === 'edgelord' && m.writes === false));
    assert.ok(typeof planned.board === 'string' && planned.board.includes('<!-- crew-board:v1'));
  }

  // Symlink outDir must fail closed
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-plan-sym-'));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-plan-out-'));
  try {
    const symOut = path.join(tmp, 'sym-out');
    fs.symlinkSync(outside, symOut);
    assert.throws(() => generateMigrationPlan(tmp, { outDir: symOut, emitFlashmob: true }), /Refusing symlink/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test('cipherpunk-plan resists ReDoS/minified/large-file stalls and shares unified timeout budget across scan + wire-budget', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-plan-redos-'));
  try {
    // 1. Former O(2^60) exponential ReDoS line (regex literal with apostrophe + 60 backslashes)
    fs.writeFileSync(
      path.join(tmp, 'detector.ts'),
      `export const re = /\\b(here'?s${'\\s+word'.repeat(60)})\\b/i;\n`
    );
    // 2. Former O(N^3) CP-CLS-006 + O(N^2) wire-budget minified bundle
    fs.writeFileSync(
      path.join(tmp, 'bundle.js'),
      'var a={' + Array.from({ length: 15000 }, (_, i) => `k_key_${i}:1`).join(',') + '};'
    );
    fs.writeFileSync(
      path.join(tmp, 'jwt_stress.js'),
      'algorithms:['.repeat(1200) + 'RS256,'.repeat(1200) + '\n'
    );
    // 3. Real crypto finding + DB overflow that must still show up in the plan
    fs.writeFileSync(path.join(tmp, 'legacy.js'), "const c = crypto.createCipheriv('aes-256-ecb', key, null);\n");
    fs.writeFileSync(path.join(tmp, 'schema.sql'), 'CREATE TABLE keys (user_pubkey VARCHAR(128));\n');

    const t0 = performance.now();
    const res = await runCli(['plan', tmp, '--standalone', '--timeout-ms', '5000', '--json']);
    const dt = performance.now() - t0;

    assert.equal(res.exitCode, 0);
    assert.ok(dt < 300, `Expected fast linear plan execution (< 300ms), got ${dt.toFixed(1)}ms`);
    assert.ok(Buffer.byteLength(res.text, 'utf8') <= MAX_STDOUT_JSON_BYTES);
    const parsed = JSON.parse(res.text);
    assert.equal(parsed.counts.classical, 1);
    assert.equal(parsed.waves.length, 5);
    assert.ok(Array.isArray(parsed.limitsHit));
    assert.ok(parsed.limitsHit.some((s) => s.startsWith('audit:skippedMinifiedFiles:')));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
