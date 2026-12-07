'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scanRepository } = require('../engine/cbom-scan');

test('value-validation: labeled classical+PQC corpus achieves >= 0.90 recall and <= 0.05 FP rate', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-val-'));
  try {
    // 10 labeled positive cases (vulnerable / quantum-vulnerable)
    const positives = [
      { file: 'pos_ecb.js', rule: 'CP-CLS-001', code: "const c = crypto.createCipheriv('aes-256-ecb', key, null);\n" },
      { file: 'pos_nonce.js', rule: 'CP-CLS-002', code: "const iv = Buffer.alloc(12);\nconst c = crypto.createCipheriv('aes-256-gcm', key, iv);\n" },
      { file: 'pos_rng.js', rule: 'CP-CLS-003', code: "const resetToken = Math.random().toString(16);\n" },
      { file: 'pos_timing.js', rule: 'CP-CLS-004', code: "function check(expectedHmac, provided) { return expectedHmac === provided; }\n" },
      { file: 'pos_md5.js', rule: 'CP-CLS-005', code: "const h = crypto.createHash('md5').update(pw).digest('hex');\n" },
      { file: 'pos_jwt.js', rule: 'CP-CLS-006', code: "jwt.verify(tok, pub, { algorithms: ['RS256', 'HS256'] });\n" },
      { file: 'pos_combiner.js', rule: 'CP-CLS-007', code: "const ss = Buffer.concat([pqSecret, classicalSecret]);\n" },
      { file: 'pos_rsa.js', rule: 'CP-PQC-001', code: "const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n" },
      { file: 'pos_tls.conf', rule: 'CP-PQC-004', code: "ssl_ecdh_curve prime256v1;\n" },
      { file: 'pos_kms.tf', rule: 'CP-PQC-005', code: 'customer_master_key_spec = "ECC_NIST_P256"\n' },
    ];

    // 20 labeled negative cases (safe / PQC-hybrid / non-crypto code)
    const negatives = [
      {
        file: 'neg_aead_agile.js',
        code: [
          "const crypto = require('crypto');",
          "function seal(key, plaintext, kid) {",
          "  const nonce = crypto.randomBytes(12);",
          "  const alg = 'X-Wing+AES-256-GCM';",
          "  const v = 2;",
          "  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);",
          "  c.setAAD(Buffer.from(JSON.stringify({ v, alg, kid })));",
          "  return { v, alg, kid, nonce, ct: Buffer.concat([c.update(plaintext), c.final()]), tag: c.getAuthTag() };",
          "}",
        ].join('\n'),
      },
      {
        file: 'neg_constant_time.js',
        code: "const crypto = require('crypto');\nfunction verify(expectedHmac, actual) { return crypto.timingSafeEqual(expectedHmac, actual); }\n",
      },
      {
        file: 'neg_hybrid_tls.conf',
        code: "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n",
      },
      {
        file: 'neg_hybrid_hkdf.js',
        code: "const key = crypto.hkdfSync('sha256', Buffer.concat([pqSecret, classicalSecret]), salt, info, 32);\n",
      },
      {
        file: 'neg_hybrid_x25519.go',
        code: "package main\nimport \"crypto/mlkem\"\n// X25519MLKEM768 hybrid wrapper\nfunc kex() { _ = mlkem.EncapsulationKeySize768 }\n",
      },
      {
        file: 'neg_math_ui.js',
        code: "const jitterMs = Math.floor(Math.random() * 100);\nconst colorIdx = Math.floor(Math.random() * 5);\n",
      },
      {
        file: 'neg_comments.js',
        code: "// Never use aes-256-ecb or Math.random() for tokens or RSA_2048\nconst ok = 42;\n",
      },
      {
        file: 'neg_argon2.py',
        code: "from argon2 import PasswordHasher\nph = PasswordHasher()\nhash_val = ph.hash(user_input)\n",
      },
    ];
    for (let i = 0; i < 12; i += 1) {
      negatives.push({
        file: `neg_business_${i}.js`,
        code: `export function calcOrderTotal_${i}(items) { return items.reduce((a, b) => a + b.price, 0); }\n`,
      });
    }

    for (const p of positives) fs.writeFileSync(path.join(tmp, p.file), p.code);
    for (const n of negatives) fs.writeFileSync(path.join(tmp, n.file), n.code);

    const res = scanRepository(tmp);
    let tp = 0;
    for (const p of positives) {
      if (res.findings.some((f) => f.file === p.file && f.ruleId === p.rule)) tp += 1;
    }
    let fp = 0;
    for (const n of negatives) {
      if (res.findings.some((f) => f.file === n.file)) fp += 1;
    }

    const recall = tp / positives.length;
    const fpRate = fp / negatives.length;
    assert.ok(recall >= 0.90, `Expected recall >= 0.90, got ${recall.toFixed(3)} (${tp}/${positives.length})`);
    assert.ok(fpRate <= 0.05, `Expected FP rate <= 0.05, got ${fpRate.toFixed(3)} (${fp}/${negatives.length})`);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('value-validation: 200-file scan finishes in < 1000 ms with >= 90% context-byte compression', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-perf-'));
  try {
    let rawCorpusBytes = 0;
    const padding = '// ' + 'deterministic-application-logic-padding-'.repeat(12) + '\n';
    for (let i = 0; i < 200; i += 1) {
      const hasBug = i % 25 === 0;
      const body = [
        `export function handler_${i}(req, res) {`,
        padding,
        padding,
        hasBug
          ? "  const c = crypto.createCipheriv('aes-256-ecb', key, null);"
          : "  const sum = req.items.length * 10;",
        '  return res.json({ ok: true });',
        '}',
      ].join('\n');
      rawCorpusBytes += Buffer.byteLength(body, 'utf8');
      fs.writeFileSync(path.join(tmp, `service_${i}.js`), body);
    }

    const t0 = Date.now();
    const res = scanRepository(tmp);
    const elapsedMs = Date.now() - t0;

    assert.equal(res.summary.filesScanned, 200);
    assert.ok(elapsedMs < 1000, `Expected 200-file scan < 1000 ms, took ${elapsedMs} ms`);

    const summaryBytes = Buffer.byteLength(JSON.stringify(res.summary), 'utf8');
    const compressionRatio = 1 - (summaryBytes / rawCorpusBytes);
    assert.ok(
      compressionRatio >= 0.90,
      `Expected >= 90% context-byte compression, got ${(compressionRatio * 100).toFixed(2)}% (raw=${rawCorpusBytes}B, summary=${summaryBytes}B)`
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
