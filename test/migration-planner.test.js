'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { generateMigrationPlan, buildFlashmobRequest } = require('../engine/migration-planner');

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

    assert.ok(fs.existsSync(plan.artifacts.migrationPlan));
    assert.ok(fs.existsSync(plan.artifacts.flashmobPlan));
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
