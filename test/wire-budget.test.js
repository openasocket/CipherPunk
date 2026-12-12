'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { simulateWireBudget } = require('../engine/wire-budget');
const { runCli, MAX_STDOUT_JSON_BYTES } = require('../engine/cli');

test('wire-budget evaluates FIPS 203/204/205 & X-Wing sizes and flags cookie, header, JWT, DB VARCHAR, and MTU overflows', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-wire-'));
  try {
    fs.writeFileSync(path.join(tmp, 'schema.sql'), [
      'CREATE TABLE auth_sessions (',
      '  id UUID PRIMARY KEY,',
      '  jwt_token VARCHAR(1024) NOT NULL,',
      '  user_pubkey VARCHAR(512) NOT NULL,',
      '  kem_ciphertext VARCHAR(800) NOT NULL,',
      '  safe_blob TEXT',
      ');',
    ].join('\n'));

    const res = simulateWireBudget(tmp, {
      algorithms: ['ML-KEM-768', 'X-Wing', 'ML-DSA-65', 'SLH-DSA-SHA2-128s'],
    });

    const byAlg = Object.fromEntries(res.algorithms.map((a) => [a.algorithm, a]));

    // Exact FIPS 203 / 204 / 205 / X-Wing byte sizes
    assert.equal(byAlg['ML-KEM-768'].publicKeyBytes, 1184);
    assert.equal(byAlg['ML-KEM-768'].ciphertextBytes, 1088);
    assert.equal(byAlg['X-Wing'].publicKeyBytes, 1216);
    assert.equal(byAlg['X-Wing'].ciphertextBytes, 1120);
    assert.equal(byAlg['ML-DSA-65'].publicKeyBytes, 1952);
    assert.equal(byAlg['ML-DSA-65'].signatureBytes, 3309);
    assert.equal(byAlg['SLH-DSA-SHA2-128s'].signatureBytes, 7856);

    // Cookie overflow: ML-DSA-65 JWT (~4694 B) & SLH-DSA-SHA2-128s JWT (~10757 B) > 4096 B
    assert.equal(byAlg['ML-DSA-65'].cookieOverflow, true);
    assert.equal(byAlg['SLH-DSA-SHA2-128s'].cookieOverflow, true);
    assert.equal(byAlg['ML-KEM-768'].cookieOverflow, false);

    // Header overflow: SLH-DSA-SHA2-128s > 8192 B
    assert.equal(byAlg['SLH-DSA-SHA2-128s'].headerOverflow, true);
    assert.equal(byAlg['ML-DSA-65'].headerOverflow, false);

    // MTU fragmentation: ML-KEM-768 (2272 B > 1200 QUIC / 1460 TCP MSS)
    assert.equal(byAlg['ML-KEM-768'].mtuFragmentation, true);
    assert.ok(byAlg['ML-KEM-768'].quicPackets >= 2);
    assert.ok(byAlg['ML-DSA-65'].tcpSegments >= 4);

    // JWT guidance recommends HMAC/opaque cookies
    assert.match(res.summary.jwtGuidance, /opaque|HMAC/i);

    // DB VARCHAR overflows detected on all 3 narrow SQL columns
    assert.equal(res.columnOverflows.length, 3);
    const cols = new Set(res.columnOverflows.map((c) => c.column));
    assert.ok(cols.has('jwt_token'));
    assert.ok(cols.has('user_pubkey'));
    assert.ok(cols.has('kem_ciphertext'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('wire-budget ignores commented schemas, resolves SLH-DSA aliases, enforces <= 8 KiB budget, and fails closed on symlinks', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-wire-harden-'));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-wire-out-'));
  try {
    // Commented lines must NOT trigger column overflows
    fs.writeFileSync(path.join(tmp, 'comments.js'), [
      '// Prisma / ORM: publicKey String @db.VarChar(512)',
      '/* jwt_token VARCHAR(255) */',
    ].join('\n'));

    // Generate 60 real narrow SQL columns to verify <= 8 KiB stdout budget trimming
    const sqlLines = ['CREATE TABLE many_keys ('];
    for (let i = 0; i < 60; i += 1) {
      sqlLines.push(`  user_pubkey_${i} CHARACTER VARYING(128),`);
    }
    sqlLines.push('  session_mac VARBINARY(64)\n);');
    fs.writeFileSync(path.join(tmp, 'many.sql'), sqlLines.join('\n'));

    const res = simulateWireBudget(tmp, {
      algorithms: ['ML-KEM-768', 'X25519MLKEM768', 'ML-DSA-65', 'SLH-DSA-128f'],
    });
    const bytes = Buffer.byteLength(JSON.stringify(res), 'utf8');
    assert.ok(bytes <= 8192, `Expected wire-budget JSON <= 8192 bytes, got ${bytes}`);
    assert.equal(res.summary.overflows.dbColumnCount, 61);
    assert.equal(res.truncated, true);
    assert.ok(!res.columnOverflows.some((c) => c.file === 'comments.js'));
    assert.ok(res.algorithms.some((a) => a.algorithm === 'SLH-DSA-SHA2-128f' && a.headerOverflow === true));
    assert.ok(res.algorithms.some((a) => a.algorithm === 'X25519MLKEM768' && a.publicKeyBytes === 1216));

    // Symlink target must fail closed
    const sym = path.join(tmp, 'sym-dir');
    fs.symlinkSync(outside, sym);
    assert.throws(() => simulateWireBudget(sym), /Refusing symlink/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test('CLI wire-budget --json enforces <= 8 KiB compact JSON stdout cap on large schema sets', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-wire-cli-'));
  try {
    const lines = ['CREATE TABLE wide_keys ('];
    for (let i = 0; i < 80; i += 1) {
      lines.push(`  jwt_token_${i} VARCHAR(256),`);
    }
    lines.push('  user_pubkey VARCHAR(512)\n);');
    fs.writeFileSync(path.join(tmp, 'schema.sql'), lines.join('\n'));

    const res = await runCli(['wire-budget', tmp, '--json']);
    assert.equal(res.exitCode, 0);
    const bytes = Buffer.byteLength(res.text, 'utf8');
    assert.ok(bytes <= MAX_STDOUT_JSON_BYTES, `Expected <= ${MAX_STDOUT_JSON_BYTES} B, got ${bytes}`);
    const parsed = JSON.parse(res.text);
    assert.equal(parsed.persona, 'cipherpunk');
    assert.equal(parsed.wireEnvelope, '[CIPHERPUNK-CRYPTO]');
    assert.equal(parsed.summary.overflows.dbColumnCount, 81);
    assert.match(parsed.summary.jwtGuidance, /opaque|HMAC/i);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('wire-budget resists O(N^2) ORM/SQL ReDoS on minified bundles and enforces depth/binary/long-line/timeout guardrails', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-wire-redos-'));
  try {
    // 1. Former O(N^2) 240KB minified JS with 15,000 `key` identifiers and no VarChar
    const bigMinified = 'var a={' + Array.from({ length: 15000 }, (_, i) => `k_key_${i}:1`).join(',') + '};';
    fs.writeFileSync(path.join(tmp, 'bundle.js'), bigMinified);
    // 2. Former O(N^2) long identifier with repeated `_key` + VarChar(x) (minified single-line)
    fs.writeFileSync(path.join(tmp, 'repeated.sql'), 'a' + '_key'.repeat(5000) + ' VarChar(x)\n');
    // 2b. Multi-line SQL file with one giant line (> 4096 chars) + one normal column
    fs.writeFileSync(
      path.join(tmp, 'mixed.sql'),
      Array.from({ length: 12 }, (_, i) => `-- comment line ${i}`).join('\n') +
      `\nCREATE TABLE t (huge_${'x'.repeat(5000)} VARCHAR(64),\n  session_token VARCHAR(128));\n`
    );
    // 3. Binary file disguised as .sql + .min.js
    fs.writeFileSync(path.join(tmp, 'bin.sql'), Buffer.from([0x53, 0x51, 0x00, 0x01]));
    fs.writeFileSync(path.join(tmp, 'vendor.min.js'), 'publicKey String @db.VarChar(64)\n');
    // 4. Deep directory exceeding maxDepth
    let deep = tmp;
    for (let d = 0; d < 6; d += 1) {
      deep = path.join(deep, `n${d}`);
      fs.mkdirSync(deep);
    }
    fs.writeFileSync(path.join(deep, 'deep.sql'), 'CREATE TABLE t (deep_pubkey VARCHAR(64));\n');
    // 5. Real schema file that MUST still be caught
    fs.writeFileSync(path.join(tmp, 'real.prisma'), 'model K { user_pubkey String @db.VarChar(255) }\n');

    const c0 = process.cpuUsage();
    const res = simulateWireBudget(tmp, { maxDepth: 3, maxDurationMs: 5000 });
    const cpu = process.cpuUsage(c0);
    const dt = (cpu.user + cpu.system) / 1000;

    assert.ok(dt < 250, `Expected fast linear wire-budget scan (< 250ms CPU), got ${dt.toFixed(1)}ms`);
    assert.equal(res.columnsChecked, 2);
    assert.ok(res.columnOverflows.some((c) => c.column === 'user_pubkey'));
    assert.ok(res.columnOverflows.some((c) => c.column === 'session_token'));
    assert.equal(res.columnOverflows.some((c) => c.column === 'deep_pubkey'), false);
    assert.ok(Array.isArray(res.limitsHit));
    assert.ok(res.limitsHit.includes('maxDepth'));
    assert.ok(res.limitsHit.some((s) => s.startsWith('skippedMinifiedFiles:')));
    assert.ok(res.limitsHit.some((s) => s.startsWith('skippedLongLines:')));
    assert.ok(res.limitsHit.some((s) => s.startsWith('skippedBinaryFiles:')));

    // CLI --timeout-ms flag passes through cleanly
    const cliRes = await runCli(['wire-budget', tmp, '--timeout-ms', '5000', '--json']);
    assert.equal(cliRes.exitCode, 0);
    assert.ok(Buffer.byteLength(cliRes.text, 'utf8') <= MAX_STDOUT_JSON_BYTES);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
