'use strict';
// PQC Wire-Size, Cookie/Header, DB Column, JWT & MTU Impact Simulator (engine/wire-budget.js).
// Zero runtime dependencies. Uses canonical byte sizes from engine/datasets.js.

const fs = require('fs');
const path = require('path');
const { loadCatalog } = require('./datasets');
const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  readRegularFileBounded,
} = require('../lib/fs-safe');

const LIMITS = Object.freeze({
  browserCookieBytes: 4096,
  httpHeaderBytes: 8192,
  quicInitialMtuBytes: 1200,
  tcpMssBytes: 1460,
  jwtHeaderAndClaimsBytes: 280,
});

const DEFAULT_ALGORITHMS = Object.freeze([
  'ML-KEM-768',
  'X-Wing',
  'ML-DSA-65',
  'SLH-DSA-SHA2-128s',
]);

const ALGORITHM_ALIASES = Object.freeze({
  'SLH-DSA-128s': 'SLH-DSA-SHA2-128s',
  'SLH-DSA-128f': 'SLH-DSA-SHA2-128f',
  'SLH-DSA-192s': 'SLH-DSA-SHA2-192s',
  'SLH-DSA-256s': 'SLH-DSA-SHA2-256s',
});

function isCommentLine(trimmed, ext) {
  if (!trimmed) return true;
  if (trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) return true;
  if (ext === '.sql' && trimmed.startsWith('--')) return true;
  if (ext === '.py' && trimmed.startsWith('#')) return true;
  return false;
}

function base64UrlLen(rawBytes) {
  return Math.ceil((rawBytes * 4) / 3);
}

function hexLen(rawBytes) {
  return rawBytes * 2;
}

function evaluateAlgorithmBudget(algName, algSpec, customLimits = {}) {
  const limits = { ...LIMITS, ...customLimits };
  const pk = Number(algSpec.publicKeyBytes) || 0;
  const ct = Number(algSpec.ciphertextBytes) || 0;
  const sig = Number(algSpec.signatureBytes) || 0;
  const wireArtifactBytes = sig > 0 ? sig : ct;
  const wireArtifactB64 = base64UrlLen(wireArtifactBytes);
  const pkB64 = base64UrlLen(pk);

  const isSignature = algSpec.family === 'SIGNATURE';
  const jwtTotalBytes = isSignature
    ? limits.jwtHeaderAndClaimsBytes + wireArtifactB64 + 2 // header.payload.sig
    : null;

  const cookieOverheadBytes = 48; // "session=; Path=/; Secure; HttpOnly; SameSite=Lax"
  const cookieTotalBytes = jwtTotalBytes !== null
    ? jwtTotalBytes + cookieOverheadBytes
    : wireArtifactB64 + cookieOverheadBytes;

  const httpHeaderTotalBytes = (jwtTotalBytes !== null ? jwtTotalBytes : wireArtifactB64) + 32; // "Authorization: Bearer "

  const cookieOverflow = cookieTotalBytes > limits.browserCookieBytes;
  const headerOverflow = httpHeaderTotalBytes > limits.httpHeaderBytes;
  const quicPackets = Math.max(1, Math.ceil((pk + wireArtifactBytes) / limits.quicInitialMtuBytes));
  const tcpSegments = Math.max(1, Math.ceil((pk + wireArtifactBytes) / limits.tcpMssBytes));
  const mtuFragmentation = quicPackets > 1 || tcpSegments > 1;

  const recommendations = [];
  if (isSignature && cookieOverflow) {
    recommendations.push(
      `${algName} JWT (~${jwtTotalBytes} B) overflows 4 KiB browser cookie cap (${limits.browserCookieBytes} B); use opaque server-side session handles or HMAC-SHA-256 session cookies and reserve ${algName} for offline/service tokens.`
    );
  }
  if (headerOverflow) {
    recommendations.push(
      `${algName} HTTP header (~${httpHeaderTotalBytes} B) exceeds 8 KiB default proxy/server header cap; move signature to request body or raise proxy header buffers intentionally.`
    );
  }
  if (mtuFragmentation) {
    recommendations.push(
      `${algName} handshake/artifact (${pk + wireArtifactBytes} B) spans ${quicPackets} QUIC initial packets / ${tcpSegments} TCP MSS segments; verify TLS/QUIC amplification limits and Path MTU discovery.`
    );
  }

  return {
    algorithm: algName,
    standard: algSpec.standard,
    family: algSpec.family,
    publicKeyBytes: pk,
    ciphertextBytes: ct,
    signatureBytes: sig,
    wireArtifactB64Bytes: wireArtifactB64,
    publicKeyB64Bytes: pkB64,
    jwtTotalBytes,
    cookieTotalBytes,
    cookieOverflow,
    httpHeaderTotalBytes,
    headerOverflow,
    quicPackets,
    tcpSegments,
    mtuFragmentation,
    minVarcharBase64: Math.max(pkB64, wireArtifactB64) + 64,
    minVarcharHex: Math.max(hexLen(pk), hexLen(wireArtifactBytes)) + 64,
    recommendations,
  };
}

function scanDbColumnsInRepo(rootDir) {
  const columns = [];
  if (!rootDir) return columns;

  const absRoot = path.resolve(rootDir);
  assertNoAncestorSymlinks(absRoot, 'wire-budget target directory');
  const rootStat = assertNotSymlinkIfExists(absRoot, 'wire-budget target directory');
  if (!rootStat) return columns;
  if (!rootStat.isDirectory()) {
    throw new Error(`wire-budget target is not a directory: ${absRoot}`);
  }

  const stack = [absRoot];
  const skip = new Set(['.git', 'node_modules', '.local', '.maestro', '.crew', 'dist', 'build', 'target', 'vendor']);
  const schemaExts = new Set(['.sql', '.prisma', '.ts', '.js', '.py', '.go']);

  let scanned = 0;
  while (stack.length > 0 && scanned < 1000) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const ent of entries) {
      if (ent.isSymbolicLink()) continue;
      const full = path.join(dir, ent.name);
      let st;
      try {
        st = fs.lstatSync(full);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        if (!skip.has(ent.name)) stack.push(full);
        continue;
      }
      if (!st.isFile()) continue;
      const ext = path.extname(ent.name).toLowerCase();
      if (!schemaExts.has(ext)) continue;
      scanned += 1;

      let text;
      try {
        text = readRegularFileBounded(full, 256 * 1024, full, absRoot);
      } catch {
        continue;
      }

      const rel = path.relative(absRoot, full).split(path.sep).join('/');
      const lines = text.split(/\r?\n/);
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        const trimmed = line.trim();
        if (isCommentLine(trimmed, ext)) continue;
        // SQL: col_name VARCHAR(255) / CHARACTER VARYING(255) / NVARCHAR(255) / VARBINARY(255)
        const sqlMatch = trimmed.match(/\b([a-zA-Z_][a-zA-Z0-9_]*(?:key|sig|signature|token|jwt|cert|cipher|ciphertext|kem|pubkey|public_key|envelope|wrapped|mac|digest)[a-zA-Z0-9_]*)\s+(?:N?VAR(?:CHAR|BINARY)|CHARACTER\s+VARYING|N?CHAR|BINARY)\s*\(\s*(\d+)\s*\)/i);
        if (sqlMatch) {
          columns.push({
            file: rel,
            line: i + 1,
            column: sqlMatch[1],
            declaredChars: Number(sqlMatch[2]),
            kind: 'sql-varchar',
          });
          continue;
        }
        // Prisma / ORM: publicKey String @db.VarChar(512)
        const ormMatch = trimmed.match(/\b([a-zA-Z_][a-zA-Z0-9_]*(?:key|sig|signature|token|jwt|cert|cipher|ciphertext|kem|pubkey|envelope)[a-zA-Z0-9_]*)\b[^\n]*?(?:VarChar|varchar|max_length|maxLength)\s*[=(]\s*(\d+)/i);
        if (ormMatch) {
          columns.push({
            file: rel,
            line: i + 1,
            column: ormMatch[1],
            declaredChars: Number(ormMatch[2]),
            kind: 'orm-varchar',
          });
        }
      }
    }
  }
  return columns;
}

function fitWireBudgetOutput(payload, maxBytes = 8192) {
  let out = { ...payload };
  if (Buffer.byteLength(JSON.stringify(out), 'utf8') <= maxBytes) return out;
  if (Array.isArray(out.columnOverflows)) {
    out.columnOverflows = out.columnOverflows.slice();
    while (out.columnOverflows.length > 0 && Buffer.byteLength(JSON.stringify(out), 'utf8') > maxBytes) {
      out.columnOverflows.pop();
      out.truncated = true;
    }
  }
  return out;
}

function simulateWireBudget(targetDir = null, options = {}) {
  const catalog = loadCatalog({ enclave: options.enclave }).data;
  const requestedAlgs = Array.isArray(options.algorithms) && options.algorithms.length > 0
    ? options.algorithms.map((a) => ALGORITHM_ALIASES[a] || a)
    : DEFAULT_ALGORITHMS;

  const evaluations = [];
  for (const name of requestedAlgs) {
    const spec = catalog.algorithms[name];
    if (!spec) {
      throw new Error(`Unknown PQC algorithm in wire-budget: ${name}`);
    }
    evaluations.push(evaluateAlgorithmBudget(name, spec, options.limits));
  }

  const maxRequiredVarchar = Math.max(...evaluations.map((e) => e.minVarcharBase64));
  const minRequiredVarchar = Math.min(...evaluations.map((e) => e.minVarcharBase64));

  const explicitColumns = Array.isArray(options.columns) ? options.columns : [];
  const scannedColumns = targetDir ? scanDbColumnsInRepo(targetDir) : [];
  const allColumns = [...explicitColumns, ...scannedColumns];

  const columnOverflows = [];
  for (const col of allColumns) {
    const lowerName = String(col.column || '').toLowerCase();
    const isSigCol = /(?:sig|signature|jwt|token|cert)/.test(lowerName);
    const refAlg = isSigCol
      ? evaluations.find((e) => e.algorithm === 'ML-DSA-65') || evaluations.find((e) => e.family === 'SIGNATURE') || evaluations[0]
      : evaluations.find((e) => e.algorithm === 'X-Wing' || e.algorithm === 'ML-KEM-768') || evaluations[0];
    const needed = refAlg.minVarcharBase64;
    if (Number(col.declaredChars) < needed) {
      columnOverflows.push({
        file: col.file || 'inline',
        line: col.line || 0,
        column: col.column,
        declaredChars: Number(col.declaredChars),
        requiredChars: needed,
        referenceAlgorithm: refAlg.algorithm,
        recommendation: `Widen ${col.column} from VARCHAR(${col.declaredChars}) to TEXT/BYTEA or VARCHAR(${Math.max(needed, 8192)}) before Wave 2 dual-write.`,
      });
    }
  }

  const overflows = {
    cookie: evaluations.filter((e) => e.cookieOverflow).map((e) => e.algorithm),
    header: evaluations.filter((e) => e.headerOverflow).map((e) => e.algorithm),
    mtuFragmented: evaluations.filter((e) => e.mtuFragmentation).map((e) => e.algorithm),
    dbColumnCount: columnOverflows.length,
  };

  return fitWireBudgetOutput({
    persona: 'cipherpunk',
    wireEnvelope: '[CIPHERPUNK-CRYPTO]',
    mode: 'wire-budget',
    limits: { ...LIMITS, ...(options.limits || {}) },
    algorithms: evaluations,
    columnsChecked: allColumns.length,
    columnOverflows,
    summary: {
      overflows,
      minVarcharBase64: minRequiredVarchar,
      maxVarcharBase64: maxRequiredVarchar,
      jwtGuidance: overflows.cookie.length > 0
        ? 'ML-DSA/SLH-DSA JWTs exceed 4 KiB browser cookie limits; use opaque session handles or HMAC-SHA-256 cookies for browsers.'
        : 'Selected algorithms fit within 4 KiB browser cookie budget.',
    },
  });
}

module.exports = {
  LIMITS,
  DEFAULT_ALGORITHMS,
  ALGORITHM_ALIASES,
  base64UrlLen,
  evaluateAlgorithmBudget,
  scanDbColumnsInRepo,
  fitWireBudgetOutput,
  simulateWireBudget,
};
