'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const toon = require('../engine/toon-format');
const { runCli, MAX_STDOUT_JSON_BYTES } = require('../engine/cli');
const { scanRepository, runCbomScanCli } = require('../engine/cbom-scan');
const { simulateWireBudget, runWireBudgetCli } = require('../engine/wire-budget');
const { generateMigrationPlan, runMigrationPlannerCli } = require('../engine/migration-planner');

const REPO_ROOT = path.resolve(__dirname, '..');
const FLASHMOB_TOON_PATH = path.resolve(REPO_ROOT, '..', 'CrewFlashMob', 'lib', 'toon-format.js');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function countTabularRowsForKey(toonText, key) {
  const lines = toonText.split('\n');
  const headerRe = new RegExp(`^(\\s*)${key}\\[(\\d+)\\]\\{[^}]+\\}:$`);
  for (let i = 0; i < lines.length; i += 1) {
    const m = lines[i].match(headerRe);
    if (!m) continue;
    const declared = Number(m[2]);
    const expectedIndent = m[1].length + 2;
    let actual = 0;
    for (let j = i + 1; j < lines.length; j += 1) {
      const line = lines[j];
      const leading = line.length - line.trimStart().length;
      if (leading < expectedIndent) break;
      if (leading === expectedIndent) actual += 1;
    }
    return { found: true, declared, actual };
  }
  return { found: false, declared: 0, actual: 0 };
}

test('toon-format: O(N) quoting, isNumericLikeStringLinear, control/surrogate stripping, and two-pass HTML board-marker neutralization', () => {
  // Exact numeric-like string quoting parity
  for (const numStr of ['0', '42', '01', '0x1f', '0x10', '0o755', '0b1010', '3.14', '-3.14', '+1', '.5', '1e-6', '100_000', '2026-12-23']) {
    assert.equal(toon.isNumericLikeStringLinear(numStr), true, `Expected numeric-like: ${numStr}`);
    assert.equal(toon.encodeToon(numStr), `"${numStr}"`);
  }
  for (const plain of ['F-01', 'src/auth.js', 'v1.2.0', 'CP-CLS-001', 'ML-KEM-768']) {
    assert.equal(toon.isNumericLikeStringLinear(plain), false, `Expected non-numeric: ${plain}`);
    assert.equal(toon.encodeToon(plain), plain);
  }
  // Reserved literals, leading dash/hash, delimiter, whitespace, empty string
  for (const quoted of ['', 'true', 'false', 'null', 'NaN', 'Infinity', '-Infinity', '+Infinity', '-item', '#tag', 'a,b', 'a:b', ' lead', 'trail ']) {
    assert.ok(toon.encodeToon(quoted).startsWith('"') && toon.encodeToon(quoted).endsWith('"'), `Expected quoted: ${JSON.stringify(quoted)}`);
  }

  // Control-byte stripping + lone surrogate replacement + two-pass HTML comment neutralization on BOTH keys and values
  const adversarial = {
    'safe_key': 'hello\x00\x07world',
    ['<!' + '---' + '>key']: '<!' + '---' + '> <!--a--> ---' + '> --' + '><!' + '--',
    loneSurrogate: 'a\ud800b\udfffc',
    protoCheck: Object.assign(Object.create(null), { __proto__: 'bad', constructor: 'bad', prototype: 'bad', ok: 1 }),
  };
  const encoded = toon.encodeToon(adversarial);
  assert.doesNotMatch(encoded, /\x00|\x07/);
  assert.equal(encoded.includes('<!' + '--'), false, 'Raw HTML comment open must be 100% eliminated');
  assert.equal(encoded.includes('--' + '>'), false, 'Raw HTML comment close must be 100% eliminated');
  assert.ok(encoded.includes('<!- -'));
  assert.ok(encoded.includes('- ->'));
  assert.ok(encoded.includes('a\ufffdb\ufffdc'));
  assert.doesNotMatch(encoded, /__proto__|constructor|prototype/);

  // O(N) linear-time performance on 100k-char adversarial string
  const big = ('<!' + '---' + '>a\\b"c,d:e').repeat(8000);
  const t0 = performance.now();
  const out = toon.encodeToon({ big });
  const dt = performance.now() - t0;
  assert.ok(dt < 250, `Expected linear O(N) encoding (< 250ms), got ${dt.toFixed(1)}ms`);
  assert.equal(out.includes('<!' + '--'), false);
  assert.equal(out.includes('--' + '>'), false);
});

test('toon-format: uniform tabular collapsing, YAML list fallback, depth/cycle/DAG guards, BigInt/Date normalization', () => {
  // Uniform primitive-object array with varied key insertion order on row 2
  const tabular = {
    findings: [
      { id: 'F-01', file: 'src/a.js', line: 10, sev: 'high' },
      { sev: 'medium', line: 22, file: 'src/b.js', id: 'F-02' },
    ],
  };
  assert.deepEqual(toon.isUniformPrimitiveObjectArray(tabular.findings), {
    uniform: true,
    columns: ['id', 'file', 'line', 'sev'],
  });
  assert.equal(
    toon.encodeToon(tabular),
    [
      'findings[2]{id,file,line,sev}:',
      '  F-01,src/a.js,10,high',
      '  F-02,src/b.js,22,medium',
    ].join('\n')
  );

  // Non-uniform & nested arrays fall back losslessly to YAML-style list
  const nonUniform = {
    events: [
      { id: 'E-01', tags: ['a', 'b'] },
      { id: 'E-02', extra: true },
    ],
  };
  assert.equal(toon.isUniformPrimitiveObjectArray(nonUniform.events).uniform, false);
  const listOut = toon.encodeToon(nonUniform);
  assert.match(listOut, /^events\[2\]:\n  - id: E-01\n    tags\[2\]: a,b\n  - id: E-02\n    extra: true$/);

  // BigInt safe/unsafe, -0, NaN/Infinity, Date.toJSON, non-cyclic shared DAG ref
  const shared = { tag: 'shared' };
  const normalized = toon.encodeToon({
    negZero: -0,
    nanVal: NaN,
    infVal: Infinity,
    safeBig: 42n,
    hugeBig: 9007199254740993n,
    when: new Date('2026-12-23T00:00:00.000Z'),
    a: shared,
    b: shared,
  });
  assert.match(normalized, /^negZero: 0$/m);
  assert.match(normalized, /^nanVal: null$/m);
  assert.match(normalized, /^infVal: null$/m);
  assert.match(normalized, /^safeBig: 42$/m);
  assert.match(normalized, /^hugeBig: "9007199254740993"$/m);
  assert.match(normalized, /^when: "2026-12-23T00:00:00.000Z"$/m);

  // Active-ancestor circular reference throws fail-closed
  const cyclic = { a: 1 };
  cyclic.self = cyclic;
  assert.throws(() => toon.encodeToon(cyclic), (err) => err && err.code === 'CIRCULAR_REFERENCE');

  // Depth > MAX_TOON_DEPTH (16) throws fail-closed
  let deep = { leaf: 1 };
  for (let i = 0; i < 18; i += 1) deep = { n: deep };
  assert.throws(() => toon.encodeToon(deep), (err) => err && err.code === 'MAX_DEPTH_EXCEEDED');

  // Invalid delimiter & maxBytes fail-closed
  assert.throws(() => toon.encodeToon({ a: 1 }, { delimiter: ';' }), (err) => err && err.code === 'INVALID_DELIMITER');
  assert.throws(() => toon.capToonPayload({ a: 1 }, 32), (err) => err && err.code === 'INVALID_MAX_BYTES');

  // Non-comma delimiters declare delimiter in bracket tag
  assert.equal(toon.encodeToon({ tags: ['a', 'b'] }, { delimiter: '|' }), 'tags[2|]: a|b');
});

test('toon-format: capToonPayload 3-stage ladder never mutates input, slices mid-line, or leaves stale [N] counts', () => {
  // Stage A: array trimming with exact updated [N] count and omittedRows
  const rows = Array.from({ length: 120 }, (_, i) => ({
    ruleId: 'CP-CLS-001',
    severity: 'critical',
    file: `src/module_${i}.js`,
    line: i + 1,
    algorithm: 'AES-ECB',
  }));
  const payload = { persona: 'cipherpunk', mode: 'audit', topFindings: rows };
  const snapshotBefore = JSON.stringify(payload);
  const capped = toon.capToonPayload(payload, 1024);
  assert.equal(JSON.stringify(payload), snapshotBefore, 'capToonPayload must never mutate input');
  assert.ok(Buffer.byteLength(capped, 'utf8') <= 1024);
  assert.match(capped, /^truncated: true$/m);
  const tabInfo = countTabularRowsForKey(capped, 'topFindings');
  assert.equal(tabInfo.found, true);
  assert.equal(tabInfo.declared, tabInfo.actual, 'Header [N] must match exact emitted row count');
  assert.ok(tabInfo.declared > 0 && tabInfo.declared < 120);
  assert.match(capped, new RegExp(`^omittedRows: ${120 - tabInfo.declared}$`, 'm'));

  // Stage B: oversized multi-byte UTF-8 string clamped cleanly on codepoint boundary
  const bigUnicode = { persona: 'cipherpunk', mode: 'audit', note: '🔐🔑'.repeat(400) };
  const cappedUnicode = toon.capToonPayload(bigUnicode, 256);
  assert.ok(Buffer.byteLength(cappedUnicode, 'utf8') <= 256);
  assert.equal(cappedUnicode.includes('\ufffd'), false, 'UTF-8 codepoint clamping must not split surrogate pairs');
  assert.match(cappedUnicode, /^truncated: true$/m);

  // Stage C: minimal envelope when scalar keys exceed tiny budget
  const hugeKeys = { schema: 'cp.v1', ok: true, persona: 'cipherpunk', mode: 'audit' };
  for (let i = 0; i < 40; i += 1) hugeKeys[`k_${i}`] = i;
  const cappedTiny = toon.capToonPayload(hugeKeys, 80);
  assert.ok(Buffer.byteLength(cappedTiny, 'utf8') <= 80);
  assert.match(cappedTiny, /^truncated: true$/m);
});

test('toon-format: exact cross-repo parity with CrewFlashMob/lib/toon-format.js when sibling repo is present', (t) => {
  if (!fs.existsSync(FLASHMOB_TOON_PATH)) {
    t.skip(`Sibling CrewFlashMob TOON reference not present at ${FLASHMOB_TOON_PATH}`);
    return;
  }
  const ref = require(FLASHMOB_TOON_PATH);
  const samples = [
    {
      persona: 'cipherpunk',
      counts: { critical: 2, high: 4, medium: 6 },
      topFindings: [
        { ruleId: 'CP-CLS-001', severity: 'critical', wave: 0, file: 'src/a.js', line: 12, alg: 'AES-ECB' },
        { ruleId: 'CP-PQC-001', severity: 'medium', wave: 2, file: 'src/b.js', line: 44, alg: 'RSA' },
      ],
      tags: ['pqc', '01', 'true', 'F-01', 'a,b'],
      weird: { ['<!' + '---' + '>k']: 'v--' + '>x\x00', big: 9007199254740993n, d: new Date('2026-12-23T00:00:00Z') },
    },
    [{ a: 1, b: 'x' }, { b: 'y', a: 2 }],
    { nested: [{ id: 1, arr: [1, 2] }, { id: 2, extra: null }] },
  ];
  for (const s of samples) {
    assert.equal(toon.encodeToon(s), ref.encodeToon(s));
    assert.equal(toon.capToonPayload(s, 220), ref.capToonPayload(s, 220));
    assert.deepEqual(toon.estimateToonSavings(s), ref.estimateToonSavings(s));
  }
});

test('toon-format: parseOutputFormatFlag & resolveOutputFormatFlags fail closed on invalid or contradictory flags', () => {
  assert.equal(toon.parseOutputFormatFlag(undefined), 'json');
  assert.equal(toon.parseOutputFormatFlag('json'), 'json');
  assert.equal(toon.parseOutputFormatFlag('TOON'), 'toon');
  for (const bad of ['', 'yaml', 'csv', 'bogus', 123]) {
    assert.throws(() => toon.parseOutputFormatFlag(bad), (err) => err && err.code === 'INVALID_OUTPUT_FORMAT');
  }
  assert.equal(toon.resolveOutputFormatFlags({}), 'default');
  assert.equal(toon.resolveOutputFormatFlags({ json: true }), 'json');
  assert.equal(toon.resolveOutputFormatFlags({ format: 'json' }), 'json');
  assert.equal(toon.resolveOutputFormatFlags({ json: true, format: 'json' }), 'json');
  assert.equal(toon.resolveOutputFormatFlags({ format: 'toon' }), 'toon');
  assert.equal(toon.resolveOutputFormatFlags({ toon: true }), 'toon');
  assert.equal(toon.resolveOutputFormatFlags({ toon: true, format: 'toon' }), 'toon');

  for (const conflict of [
    { json: true, toon: true },
    { json: true, format: 'toon' },
    { toon: true, format: 'json' },
  ]) {
    assert.throws(
      () => toon.resolveOutputFormatFlags(conflict),
      (err) => err && err.code === 'CONFLICTING_OUTPUT_FORMAT'
    );
  }
});

test('empirical $0.00 TOON savings >= 30% & strictly higher row density under 8192 B on real CipherPunk audit, wire-budget, and plan fixtures', async () => {
  const tmp = makeTempDir('cp-toon-emp-');
  const outDir = path.join(tmp, '.local-out');
  try {
    // 1. Audit fixture: 60 files with classical + PQC findings (120+ reported findings)
    for (let i = 0; i < 60; i += 1) {
      fs.writeFileSync(
        path.join(tmp, `svc_${String(i).padStart(2, '0')}.js`),
        [
          "const crypto = require('crypto');",
          "const c = crypto.createCipheriv('aes-256-ecb', key, null);",
          "const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
        ].join('\n')
      );
    }
    // 2. Wire-budget fixture: 50 narrow VARCHAR SQL columns
    const sqlLines = ['CREATE TABLE auth_keys ('];
    for (let i = 0; i < 50; i += 1) {
      sqlLines.push(`  user_pubkey_${String(i).padStart(2, '0')} VARCHAR(256),`);
    }
    sqlLines.push('  jwt_token VARCHAR(512)\n);');
    fs.writeFileSync(path.join(tmp, 'schema.sql'), sqlLines.join('\n'));
    fs.writeFileSync(path.join(tmp, 'Dockerfile'), 'FROM node:20-alpine\n');

    // --- AUDIT: empirical savings + row density + JSON artifact preservation ---
    const uncappedAudit = scanRepository(tmp, { skipJsonBudget: true, standalone: true }).summary;
    const auditSavings = toon.estimateToonSavings(uncappedAudit);
    assert.ok(
      auditSavings.savedPct >= 30,
      `Expected audit TOON savings >= 30%, got ${auditSavings.savedPct}% (json=${auditSavings.jsonBytes}B, toon=${auditSavings.toonBytes}B)`
    );

    const auditJsonRes = await runCli(['audit', tmp, '--standalone', '--json']);
    const auditToonRes = await runCli(['audit', tmp, '--standalone', '--out', outDir, '--write-store', '--format', 'toon']);
    assert.equal(auditJsonRes.exitCode, 0);
    assert.equal(auditToonRes.exitCode, 0);
    assert.ok(Buffer.byteLength(auditToonRes.text + '\n', 'utf8') <= toon.MAX_TOON_OUTPUT_BYTES);

    const jsonAuditObj = JSON.parse(auditJsonRes.text);
    const toonAuditTab = countTabularRowsForKey(auditToonRes.text, 'topFindings');
    assert.equal(toonAuditTab.found, true, 'Expected uniform tabular topFindings in audit TOON output');
    assert.equal(toonAuditTab.declared, toonAuditTab.actual, 'audit topFindings [N] must match exact row count');
    assert.ok(
      toonAuditTab.declared > jsonAuditObj.topFindings.length,
      `Expected TOON audit to fit strictly more rows under 8 KiB than JSON (toon=${toonAuditTab.declared}, json=${jsonAuditObj.topFindings.length})`
    );

    // On-disk CBOM, SARIF, findings.json, and .cipherpunk.json MUST stay strictly valid JSON
    const cbomDisk = JSON.parse(fs.readFileSync(path.join(outDir, 'cbom.cdx.json'), 'utf8'));
    const sarifDisk = JSON.parse(fs.readFileSync(path.join(outDir, 'findings.sarif'), 'utf8'));
    const findingsDisk = JSON.parse(fs.readFileSync(path.join(outDir, 'findings.json'), 'utf8'));
    const ledgerDisk = JSON.parse(fs.readFileSync(path.join(tmp, '.cipherpunk.json'), 'utf8'));
    assert.equal(cbomDisk.bomFormat, 'CycloneDX');
    assert.equal(sarifDisk.version, '2.1.0');
    assert.ok(Array.isArray(findingsDisk.findings) && findingsDisk.findings.length >= 120);
    assert.ok(['quint', 'quinn', 'cipherpunk'].includes(ledgerDisk.persona));

    // --- WIRE-BUDGET: empirical savings + row density ---
    const uncappedWire = simulateWireBudget(tmp, { skipJsonBudget: true, standalone: true });
    const wireSavings = toon.estimateToonSavings(uncappedWire);
    assert.ok(
      wireSavings.savedPct >= 30,
      `Expected wire-budget TOON savings >= 30%, got ${wireSavings.savedPct}% (json=${wireSavings.jsonBytes}B, toon=${wireSavings.toonBytes}B)`
    );

    const wireJsonRes = await runCli(['wire-budget', tmp, '--standalone', '--json']);
    const wireToonRes = await runCli(['wire-budget', tmp, '--standalone', '--toon']);
    assert.equal(wireJsonRes.exitCode, 0);
    assert.equal(wireToonRes.exitCode, 0);
    assert.ok(Buffer.byteLength(wireToonRes.text + '\n', 'utf8') <= toon.MAX_TOON_OUTPUT_BYTES);

    const jsonWireObj = JSON.parse(wireJsonRes.text);
    const toonWireTab = countTabularRowsForKey(wireToonRes.text, 'columnOverflows');
    assert.equal(toonWireTab.found, true, 'Expected uniform tabular columnOverflows in wire-budget TOON output');
    assert.equal(toonWireTab.declared, toonWireTab.actual, 'wire-budget columnOverflows [N] must match exact row count');
    assert.ok(
      toonWireTab.declared > jsonWireObj.columnOverflows.length,
      `Expected TOON wire-budget to fit strictly more columnOverflows under 8 KiB than JSON (toon=${toonWireTab.declared}, json=${jsonWireObj.columnOverflows.length})`
    );

    // --- PLAN: <= 8 KiB TOON output + strictly JSON on-disk artifacts ---
    const planOutDir = path.join(tmp, '.plan-out');
    const planToonRes = await runCli(['plan', tmp, '--emit-flashmob', '--out', planOutDir, '--format=toon']);
    assert.equal(planToonRes.exitCode, 0);
    assert.ok(Buffer.byteLength(planToonRes.text + '\n', 'utf8') <= toon.MAX_TOON_OUTPUT_BYTES);
    assert.match(planToonRes.text, /^persona: cipherpunk$/m);
    assert.match(planToonRes.text, /^mode: plan$/m);
    assert.match(planToonRes.text, /^waves\[5\]:/m);
    const planJsonDisk = JSON.parse(fs.readFileSync(path.join(planOutDir, 'migration-plan.json'), 'utf8'));
    const fmPlanDisk = JSON.parse(fs.readFileSync(path.join(planOutDir, 'plan.json'), 'utf8'));
    assert.equal(planJsonDisk.waves.length, 5);
    assert.equal(fmPlanDisk.slices.length, 6);

    // --- HANDOFF: <= 8 KiB TOON output ---
    const handoffToonRes = await runCli(['handoff', tmp, '--standalone', '--format', 'toon']);
    assert.equal(handoffToonRes.exitCode, 0);
    assert.ok(Buffer.byteLength(handoffToonRes.text + '\n', 'utf8') <= toon.MAX_TOON_OUTPUT_BYTES);
    assert.match(handoffToonRes.text, /^mode: handoff$/m);

    // --- --format json backward compatibility ---
    const fmtJsonRes = await runCli(['audit', tmp, '--standalone', '--format', 'json']);
    assert.equal(fmtJsonRes.exitCode, 0);
    assert.ok(Buffer.byteLength(fmtJsonRes.text, 'utf8') <= MAX_STDOUT_JSON_BYTES);
    assert.equal(JSON.parse(fmtJsonRes.text).mode, 'audit');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('all 4 target engine CLIs support --format json|toon and --toon, enforce <= 8192 B stdout, and fail closed on invalid/conflicting flags', () => {
  const tmp = makeTempDir('cp-toon-clis-');
  try {
    fs.writeFileSync(path.join(tmp, 'a.js'), "const c = crypto.createCipheriv('aes-256-ecb', k, null);\n");
    fs.writeFileSync(path.join(tmp, 'b.js'), "const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n");
    fs.writeFileSync(path.join(tmp, 'schema.sql'), 'CREATE TABLE t (jwt_token VARCHAR(256), user_pubkey VARCHAR(128));\n');

    const targets = [
      { name: 'cli.js audit', file: 'engine/cli.js', baseArgs: ['audit', tmp, '--standalone'] },
      { name: 'cli.js wire-budget', file: 'engine/cli.js', baseArgs: ['wire-budget', tmp, '--standalone'] },
      { name: 'cli.js plan', file: 'engine/cli.js', baseArgs: ['plan', tmp, '--standalone'] },
      { name: 'cbom-scan.js', file: 'engine/cbom-scan.js', baseArgs: [tmp, '--standalone'] },
      { name: 'wire-budget.js', file: 'engine/wire-budget.js', baseArgs: [tmp, '--standalone'] },
      { name: 'migration-planner.js', file: 'engine/migration-planner.js', baseArgs: [tmp, '--standalone'] },
    ];

    for (const t of targets) {
      const script = path.join(REPO_ROOT, t.file);

      // 1. --format toon
      const toonOut = execFileSync(process.execPath, [script, ...t.baseArgs, '--format', 'toon'], { encoding: 'utf8' });
      assert.ok(
        Buffer.byteLength(toonOut, 'utf8') <= toon.MAX_TOON_OUTPUT_BYTES,
        `${t.name} --format toon exceeded 8192 B`
      );
      assert.match(toonOut, /^persona: cipherpunk$/m, `${t.name} --format toon missing persona header`);

      // 2. --toon shorthand
      const shortOut = execFileSync(process.execPath, [script, ...t.baseArgs, '--toon'], { encoding: 'utf8' });
      assert.ok(Buffer.byteLength(shortOut, 'utf8') <= toon.MAX_TOON_OUTPUT_BYTES);
      assert.match(shortOut, /^persona: cipherpunk$/m);

      // 3. --format json
      const jsonOut = execFileSync(process.execPath, [script, ...t.baseArgs, '--format', 'json'], { encoding: 'utf8' });
      assert.equal(JSON.parse(jsonOut).persona, 'cipherpunk');

      // 4. Fail-closed on bogus --format and contradictory flags
      for (const badFlags of [
        ['--format', 'bogus'],
        ['--format='],
        ['--format'],
        ['--json', '--format', 'toon'],
        ['--json', '--toon'],
        ['--format', 'json', '--toon'],
      ]) {
        const res = spawnSync(process.execPath, [script, ...t.baseArgs, ...badFlags], { encoding: 'utf8' });
        assert.notEqual(res.status, 0, `${t.name} must fail closed on ${badFlags.join(' ')}`);
        assert.match(res.stderr, /INVALID_OUTPUT_FORMAT|CONFLICTING_OUTPUT_FORMAT/);
      }
    }

    // Direct programmatic CLI helper smoke checks
    assert.equal(runCbomScanCli([tmp, '--standalone', '--toon']).exitCode, 0);
    assert.equal(runWireBudgetCli([tmp, '--standalone', '--toon']).exitCode, 0);
    assert.equal(runMigrationPlannerCli([tmp, '--standalone', '--toon']).exitCode, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
