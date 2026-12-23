'use strict';
// PQC Wire-Size, Cookie/Header, DB Column, JWT & MTU Impact Simulator (engine/wire-budget.js).
// Zero runtime dependencies. Uses canonical byte sizes from engine/datasets.js.

const fs = require('fs');
const path = require('path');
const { loadCatalog } = require('./datasets');
const { buildCrossAgentHandoffs } = require('./handoffs');
const { detectCrewEnsemble } = require('../hooks/ensemble');
const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  readRegularFileBounded,
} = require('../lib/fs-safe');
const {
  MAX_TOON_OUTPUT_BYTES,
  ToonFormatError,
  capToonPayload,
  parseOutputFormatFlag,
  resolveOutputFormatFlags,
} = require('./toon-format');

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

const MAX_WIRE_FILES = 1000;
const MAX_WIRE_FILE_BYTES = 256 * 1024;
const MAX_WIRE_TOTAL_BYTES = 16 * 1024 * 1024;
const MAX_WIRE_DURATION_MS = 15000;
const MAX_WIRE_DIR_DEPTH = 32;
const MAX_WIRE_LINE_LENGTH = 4096;
const MAX_WIRE_LINES_PER_FILE = 25000;
const MAX_WIRE_COLUMNS = 2000;

const WIRE_SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  '.local',
  '.maestro',
  '.crew',
  'dist',
  'build',
  'out',
  'target',
  'vendor',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  '.cache',
  '.parcel-cache',
  '.webpack',
  '.venv',
  'venv',
  '__pycache__',
  'coverage',
  '.yarn',
  '.pnpm-store',
  'Pods',
  'DerivedData',
  'third_party',
  'bower_components',
  'storybook-static',
  '.terraform',
  '.gradle',
  '.worktrees',
]);

const WIRE_MINIFIED_RE = /(?:\.min|\.bundle|\.chunk)\.(?:[cm]?js|ts)$|\.map$/i;
const TYPE_KEYWORD_HINT_RE = /\b(?:n?var(?:char|binary)|character\s+varying|n?char|binary|max_length|maxlength)\b/i;
const SQL_COL_RE = /\b([a-zA-Z_][a-zA-Z0-9_]{0,80})\s+(?:N?VAR(?:CHAR|BINARY)|CHARACTER\s+VARYING|N?CHAR|BINARY)\s*\(\s*(\d{1,6})\s*\)/i;
const SQL_CRYPTO_NAME_RE = /(?:key|sig|signature|token|jwt|cert|cipher|ciphertext|kem|pubkey|public_key|envelope|wrapped|mac|digest)/i;
const ORM_TYPE_RE = /(?:VarChar|varchar|max_length|maxLength)\s*[=(]\s*(\d{1,6})/i;
const ORM_CRYPTO_NAME_RE = /(?:key|sig|signature|token|jwt|cert|cipher|ciphertext|kem|pubkey|envelope)/i;
const IDENT_TOKEN_RE = /\b[a-zA-Z_][a-zA-Z0-9_]{0,80}\b/g;

function dirInodeKey(st) {
  if (!st || !Number.isFinite(st.dev) || !Number.isFinite(st.ino) || st.ino === 0) return null;
  return `${st.dev}:${st.ino}`;
}

function isLikelyBinary(text) {
  const sampleLen = Math.min(text.length, 8192);
  for (let i = 0; i < sampleLen; i += 1) {
    if (text.charCodeAt(i) === 0) return true;
  }
  return false;
}

function isLikelyMinified(text, lines) {
  return text.length >= 8192 && lines.length <= 8 && (text.length / Math.max(1, lines.length)) > 1500;
}

function scanDbColumnsInRepo(rootDir, options = {}) {
  const columns = [];
  if (!rootDir) return columns;

  const startMs = Date.now();
  const maxDurationMs = Number.isFinite(Number(options.maxDurationMs)) && Number(options.maxDurationMs) > 0
    ? Number(options.maxDurationMs)
    : MAX_WIRE_DURATION_MS;
  const maxFiles = Number.isInteger(options.maxFiles) && options.maxFiles > 0 ? options.maxFiles : MAX_WIRE_FILES;
  const maxFileBytes = Number.isInteger(options.maxFileBytes) && options.maxFileBytes > 0 ? options.maxFileBytes : MAX_WIRE_FILE_BYTES;
  const maxTotalBytes = Number.isInteger(options.maxTotalBytes) && options.maxTotalBytes > 0 ? options.maxTotalBytes : MAX_WIRE_TOTAL_BYTES;
  const maxDepth = Number.isInteger(options.maxDepth) && options.maxDepth > 0 ? options.maxDepth : MAX_WIRE_DIR_DEPTH;
  const maxLineLength = Number.isInteger(options.maxLineLength) && options.maxLineLength > 0 ? options.maxLineLength : MAX_WIRE_LINE_LENGTH;
  const maxColumns = Number.isInteger(options.maxColumns) && options.maxColumns > 0 ? options.maxColumns : MAX_WIRE_COLUMNS;
  const deadlineMs = startMs + maxDurationMs;
  const stats = options.stats || null;

  const absRoot = path.resolve(rootDir);
  assertNoAncestorSymlinks(absRoot, 'wire-budget target directory');
  const rootStat = assertNotSymlinkIfExists(absRoot, 'wire-budget target directory');
  if (!rootStat) return columns;
  if (!rootStat.isDirectory()) {
    throw new Error(`wire-budget target is not a directory: ${absRoot}`);
  }

  const seenDirs = new Set();
  const rootKey = dirInodeKey(rootStat);
  if (rootKey) seenDirs.add(rootKey);

  const stack = [{ dir: absRoot, depth: 0 }];
  const schemaExts = new Set(['.sql', '.prisma', '.ts', '.js', '.py', '.go']);

  let scanned = 0;
  let totalBytes = 0;
  while (stack.length > 0 && scanned < maxFiles && columns.length < maxColumns) {
    if (Date.now() > deadlineMs) {
      if (stats) stats.timeoutHit = true;
      break;
    }
    if (totalBytes >= maxTotalBytes) {
      if (stats) stats.maxTotalBytesHit = true;
      break;
    }
    const { dir, depth } = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const ent of entries) {
      if (scanned >= maxFiles || columns.length >= maxColumns) break;
      if (Date.now() > deadlineMs) {
        if (stats) stats.timeoutHit = true;
        break;
      }
      if (totalBytes >= maxTotalBytes) {
        if (stats) stats.maxTotalBytesHit = true;
        break;
      }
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
        if (WIRE_SKIP_DIRS.has(ent.name)) continue;
        if (depth >= maxDepth) {
          if (stats) stats.maxDepthHit = true;
          continue;
        }
        const key = dirInodeKey(st);
        if (key) {
          if (seenDirs.has(key)) {
            if (stats) stats.cycleSkipped = (stats.cycleSkipped || 0) + 1;
            continue;
          }
          seenDirs.add(key);
        }
        stack.push({ dir: full, depth: depth + 1 });
        continue;
      }
      if (!st.isFile()) continue;
      const lowerName = ent.name.toLowerCase();
      if (WIRE_MINIFIED_RE.test(lowerName)) continue;
      const ext = path.extname(lowerName);
      if (!schemaExts.has(ext)) continue;
      if (st.size > maxFileBytes) {
        if (stats) stats.skippedLargeFiles = (stats.skippedLargeFiles || 0) + 1;
        continue;
      }
      scanned += 1;

      let text;
      try {
        text = readRegularFileBounded(full, maxFileBytes, full, absRoot);
      } catch {
        continue;
      }
      if (isLikelyBinary(text)) {
        if (stats) stats.skippedBinaryFiles = (stats.skippedBinaryFiles || 0) + 1;
        continue;
      }
      totalBytes += Buffer.byteLength(text, 'utf8');

      // Fast whole-file pre-check: skip files that never mention any column-width keyword
      if (!TYPE_KEYWORD_HINT_RE.test(text)) continue;

      const lines = text.split(/\r?\n/);
      if (isLikelyMinified(text, lines)) {
        if (stats) stats.skippedMinifiedFiles = (stats.skippedMinifiedFiles || 0) + 1;
        continue;
      }

      const rel = path.relative(absRoot, full).split(path.sep).join('/');
      const lineCap = Math.min(lines.length, MAX_WIRE_LINES_PER_FILE);
      for (let i = 0; i < lineCap && columns.length < maxColumns; i += 1) {
        if ((i & 255) === 0 && Date.now() > deadlineMs) {
          if (stats) stats.timeoutHit = true;
          break;
        }
        const line = lines[i];
        if (line.length > maxLineLength) {
          if (stats) stats.skippedLongLines = (stats.skippedLongLines || 0) + 1;
          continue;
        }
        const trimmed = line.trim();
        if (isCommentLine(trimmed, ext)) continue;
        if (!TYPE_KEYWORD_HINT_RE.test(trimmed)) continue;

        // SQL: col_name VARCHAR(255) / CHARACTER VARYING(255) / NVARCHAR(255) / VARBINARY(255)
        const sqlMatch = SQL_COL_RE.exec(trimmed);
        if (sqlMatch && SQL_CRYPTO_NAME_RE.test(sqlMatch[1])) {
          columns.push({
            file: rel,
            line: i + 1,
            column: sqlMatch[1],
            declaredChars: Number(sqlMatch[2]),
            kind: 'sql-varchar',
          });
          continue;
        }

        // Prisma / ORM: find VarChar/maxLength token first, then inspect bounded prefix (strictly O(L))
        const ormType = ORM_TYPE_RE.exec(trimmed);
        if (ormType) {
          const prefixStart = Math.max(0, ormType.index - 160);
          const prefix = trimmed.slice(prefixStart, ormType.index);
          IDENT_TOKEN_RE.lastIndex = 0;
          let identMatch;
          let matchedCol = null;
          while ((identMatch = IDENT_TOKEN_RE.exec(prefix)) !== null) {
            if (ORM_CRYPTO_NAME_RE.test(identMatch[0])) {
              matchedCol = identMatch[0];
              break;
            }
          }
          if (matchedCol) {
            columns.push({
              file: rel,
              line: i + 1,
              column: matchedCol,
              declaredChars: Number(ormType[1]),
              kind: 'orm-varchar',
            });
          }
        }
      }
    }
  }
  if (scanned >= maxFiles && stack.length > 0 && stats) stats.maxFilesHit = true;
  if (columns.length >= maxColumns && stats) stats.maxColumnsHit = true;
  return columns;
}

function fitWireBudgetOutput(payload, maxBytes = 8192) {
  const out = { ...payload };
  if (Buffer.byteLength(JSON.stringify(out), 'utf8') <= maxBytes) return out;
  if (Array.isArray(out.columnOverflows) && out.columnOverflows.length > 0) {
    const full = out.columnOverflows;
    let lo = 0;
    let hi = full.length;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      out.columnOverflows = full.slice(0, mid);
      out.truncated = true;
      if (Buffer.byteLength(JSON.stringify(out), 'utf8') <= maxBytes) {
        lo = mid;
      } else {
        hi = mid - 1;
      }
    }
    out.columnOverflows = full.slice(0, lo);
    out.truncated = true;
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

  let maxRequiredVarchar = 0;
  let minRequiredVarchar = Infinity;
  for (const e of evaluations) {
    if (e.minVarcharBase64 > maxRequiredVarchar) maxRequiredVarchar = e.minVarcharBase64;
    if (e.minVarcharBase64 < minRequiredVarchar) minRequiredVarchar = e.minVarcharBase64;
  }
  if (!Number.isFinite(minRequiredVarchar)) minRequiredVarchar = 0;

  const wireStats = {
    timeoutHit: false,
    maxTotalBytesHit: false,
    maxFilesHit: false,
    maxDepthHit: false,
    maxColumnsHit: false,
    skippedLargeFiles: 0,
    skippedBinaryFiles: 0,
    skippedMinifiedFiles: 0,
    skippedLongLines: 0,
    cycleSkipped: 0,
  };
  const explicitColumns = Array.isArray(options.columns) ? options.columns : [];
  const scannedColumns = targetDir
    ? scanDbColumnsInRepo(targetDir, {
      maxDurationMs: options.maxDurationMs,
      maxFiles: options.maxFiles,
      maxFileBytes: options.maxFileBytes,
      maxTotalBytes: options.maxTotalBytes,
      maxDepth: options.maxDepth,
      maxLineLength: options.maxLineLength,
      maxColumns: options.maxColumns,
      stats: wireStats,
    })
    : [];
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
        severity: 'high',
        priorityTier: 'must-fix',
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

  const limitsHit = [];
  if (wireStats.timeoutHit) limitsHit.push('timeout');
  if (wireStats.maxTotalBytesHit) limitsHit.push('maxTotalBytes');
  if (wireStats.maxFilesHit) limitsHit.push('maxFiles');
  if (wireStats.maxDepthHit) limitsHit.push('maxDepth');
  if (wireStats.maxColumnsHit) limitsHit.push('maxColumns');
  if (wireStats.skippedLargeFiles > 0) limitsHit.push(`skippedLargeFiles:${wireStats.skippedLargeFiles}`);
  if (wireStats.skippedMinifiedFiles > 0) limitsHit.push(`skippedMinifiedFiles:${wireStats.skippedMinifiedFiles}`);
  if (wireStats.skippedLongLines > 0) limitsHit.push(`skippedLongLines:${wireStats.skippedLongLines}`);
  if (wireStats.skippedBinaryFiles > 0) limitsHit.push(`skippedBinaryFiles:${wireStats.skippedBinaryFiles}`);
  if (wireStats.cycleSkipped > 0) limitsHit.push(`cycleSkipped:${wireStats.cycleSkipped}`);

  const wireSummary = {
    overflows,
    minVarcharBase64: minRequiredVarchar,
    maxVarcharBase64: maxRequiredVarchar,
    jwtGuidance: overflows.cookie.length > 0
      ? 'ML-DSA/SLH-DSA JWTs exceed 4 KiB browser cookie limits; use opaque session handles or HMAC-SHA-256 cookies for browsers.'
      : 'Selected algorithms fit within 4 KiB browser cookie budget.',
  };

  const ensemble = options.standalone === true
    ? { isEnsemble: false, installedPeers: ['cipherpunk'] }
    : detectCrewEnsemble('cipherpunk', targetDir ? path.resolve(targetDir) : process.cwd(), options.env || process.env);
  const installedPeers = Array.isArray(options.installedPeers)
    ? options.installedPeers
    : ensemble.installedPeers;
  const handoffResult = buildCrossAgentHandoffs({
    findings: [],
    wireBudget: { columnOverflows, summary: wireSummary },
    installedPeers,
    targetDir: targetDir ? path.resolve(targetDir) : null,
  });

  const payload = {
    persona: 'cipherpunk',
    wireEnvelope: '[CIPHERPUNK-CRYPTO]',
    mode: 'wire-budget',
    limits: { ...LIMITS, ...(options.limits || {}) },
    algorithms: evaluations,
    columnsChecked: allColumns.length,
    columnOverflows,
    handoffs: handoffResult.compactHandoffs,
    ...(limitsHit.length > 0 ? { limitsHit } : {}),
    ...(wireStats.timeoutHit || wireStats.maxTotalBytesHit || wireStats.maxFilesHit || wireStats.maxColumnsHit ? { truncated: true } : {}),
    summary: wireSummary,
  };
  return options.skipJsonBudget ? payload : fitWireBudgetOutput(payload);
}

function runWireBudgetCli(argv = process.argv.slice(2), env = process.env) {
  const opts = {
    target: '.',
    algorithms: null,
    enclave: false,
    standalone: false,
    timeoutMs: null,
    json: false,
    toon: false,
    format: null,
  };
  const positionals = [];
  for (let i = 0; i < argv.length; i += 1) {
    const tok = String(argv[i]);
    if (tok === '--json') opts.json = true;
    else if (tok === '--toon') opts.toon = true;
    else if (tok === '--format' || tok.startsWith('--format=')) {
      const rawFmt = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : (i + 1 < argv.length ? argv[++i] : '');
      const parsedFmt = parseOutputFormatFlag(rawFmt);
      if (opts.format !== null && opts.format !== parsedFmt) {
        throw new ToonFormatError('CONFLICTING_OUTPUT_FORMAT', `Conflicting --format values: '${opts.format}' vs '${parsedFmt}'`);
      }
      opts.format = parsedFmt;
    } else if (tok === '--enclave') opts.enclave = true;
    else if (tok === '--standalone') opts.standalone = true;
    else if (tok === '--algorithms' || tok.startsWith('--algorithms=')) {
      const val = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : argv[++i];
      opts.algorithms = String(val || '').split(',').map((s) => s.trim()).filter(Boolean);
    } else if (tok === '--timeout-ms' || tok.startsWith('--timeout-ms=')) {
      opts.timeoutMs = Number(tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : argv[++i]);
    } else if (!tok.startsWith('-')) positionals.push(tok);
    else throw new Error(`Unknown option for wire-budget: ${tok}`);
  }
  if (positionals.length > 0) opts.target = positionals[0];
  const outputFormat = resolveOutputFormatFlags({ json: opts.json, toon: opts.toon, format: opts.format });
  const isToon = outputFormat === 'toon';
  const payload = simulateWireBudget(opts.target, {
    algorithms: opts.algorithms,
    enclave: opts.enclave,
    standalone: opts.standalone,
    skipJsonBudget: isToon,
    env,
    ...(Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0 ? { maxDurationMs: opts.timeoutMs } : {}),
  });
  const text = isToon
    ? capToonPayload(payload, MAX_TOON_OUTPUT_BYTES - 1)
    : JSON.stringify(payload);
  return { exitCode: 0, text, payload };
}

if (require.main === module) {
  try {
    const res = runWireBudgetCli(process.argv.slice(2), process.env);
    process.stdout.write(res.text + '\n');
    process.exit(res.exitCode);
  } catch (err) {
    process.stderr.write(`Error [${(err && err.code) || 'CLI_ERROR'}]: ${err && err.message ? err.message : String(err)}\n`);
    process.exit(1);
  }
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
  runWireBudgetCli,
};
