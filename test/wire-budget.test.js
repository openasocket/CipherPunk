'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { simulateWireBudget } = require('../engine/wire-budget');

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
