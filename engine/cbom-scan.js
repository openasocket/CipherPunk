'use strict';
// Graph-aware & reachability-aware Classical + PQC Crypto Scanner & CBOM/SARIF Emitter (engine/cbom-scan.js).
// Zero external runtime dependencies. Node >= 18 stdlib only.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { loadCatalog } = require('./datasets');
const { parseCryptoExceptions, writeLedger, getReportVerbosityPreference } = require('./memory');
const {
  DEFAULT_MIN_SEVERITY,
  normalizeMinSeverity,
  normalizeReportVerbosity,
  verbosityToMinSeverity,
  minSeverityToVerbosity,
  priorityTierForSeverity,
  filterFindingsByMinSeverity,
  buildCrossAgentHandoffs,
  buildHandoffsMarkdown,
} = require('./handoffs');
const { detectCrewEnsemble } = require('../hooks/ensemble');
const { redactEvidence, sanitizeText } = require('../lib/censor');
const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  readJsonObjectBounded,
  readRegularFileBounded,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const { formatGraphAbsentLine } = require('../lib/graph-owner');
const {
  MAX_TOON_OUTPUT_BYTES,
  ToonFormatError,
  capToonPayload,
  parseOutputFormatFlag,
  resolveOutputFormatFlags,
} = require('./toon-format');

const MAX_SCAN_FILE_BYTES = 512 * 1024;
const MAX_SCAN_FILES = 5000;
const MAX_DIR_DEPTH = 32;
const MAX_LINE_LENGTH = 4096;
const MAX_LINES_PER_FILE = 25000;
const MAX_TOTAL_SCAN_BYTES = 32 * 1024 * 1024;
const MAX_SCAN_DURATION_MS = 30000;
const MAX_FINDINGS = 5000;

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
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
  '.local',
  '.venv',
  'venv',
  '__pycache__',
  'coverage',
  '.cipherpunk-raw',
  '.maestro',
  '.crew',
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

const SKIP_FILENAMES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'cargo.lock',
  'composer.lock',
  'poetry.lock',
  'gemfile.lock',
  'bun.lock',
  'bun.lockb',
]);

const MINIFIED_FILE_RE = /(?:\.min|\.bundle|\.chunk)\.(?:[cm]?js|ts|css)$|\.map$/i;

const CODE_EXTENSIONS = new Set([
  '.js', '.cjs', '.mjs', '.ts', '.tsx', '.jsx',
  '.py', '.go', '.rs', '.java', '.kt', '.cs',
  '.c', '.cc', '.cpp', '.h', '.hpp',
  '.tf', '.tfvars', '.hcl',
  '.conf', '.cfg', '.ini', '.yaml', '.yml', '.toml', '.json', '.sql',
]);

const SPECIAL_FILENAMES = new Set([
  'dockerfile',
  'caddyfile',
  'nginx.conf',
  'envoy.yaml',
  'envoy.yml',
  'ssh_config',
  'sshd_config',
  'package.json',
  'go.mod',
  'cargo.toml',
  'requirements.txt',
  'pyproject.toml',
  'pom.xml',
]);

const RULE_CATALOG = Object.freeze({
  'CP-CLS-001': {
    id: 'CP-CLS-001',
    family: 'classical',
    severity: 'critical',
    cvss: 8.6,
    cwe: ['CWE-327'],
    wave: 0,
    assetType: 'algorithm',
    primitive: 'block-cipher',
    algorithm: 'AES-ECB',
    title: 'Insecure AES-ECB block cipher mode',
    remediation: 'Replace AES-ECB with an authenticated cipher (AES-256-GCM or ChaCha20-Poly1305) using a unique CSPRNG nonce per encryption.',
  },
  'CP-CLS-002': {
    id: 'CP-CLS-002',
    family: 'classical',
    severity: 'critical',
    cvss: 9.1,
    cwe: ['CWE-329'],
    wave: 0,
    assetType: 'algorithm',
    primitive: 'ae',
    algorithm: 'AES-GCM-STATIC-NONCE',
    title: 'Static or zero-filled GCM/CTR nonce/IV reuse',
    remediation: 'Generate a fresh 96-bit CSPRNG nonce per encryption (crypto.randomBytes(12) / os.urandom(12)) and bind key version in AAD.',
  },
  'CP-CLS-003': {
    id: 'CP-CLS-003',
    family: 'classical',
    severity: 'high',
    cvss: 7.5,
    cwe: ['CWE-338'],
    wave: 0,
    assetType: 'algorithm',
    primitive: 'drbg',
    algorithm: 'NON-CSPRNG',
    title: 'Non-cryptographic PRNG used for security token, key, or nonce',
    remediation: 'Use OS CSPRNG (crypto.randomBytes, WebCrypto getRandomValues, Python secrets, Go crypto/rand, Rust OsRng).',
  },
  'CP-CLS-004': {
    id: 'CP-CLS-004',
    family: 'classical',
    severity: 'high',
    cvss: 7.4,
    cwe: ['CWE-208'],
    wave: 0,
    assetType: 'algorithm',
    primitive: 'mac',
    algorithm: 'NON-CONSTANT-TIME-COMPARE',
    title: 'Non-constant-time comparison of MAC, signature, digest, or secret token',
    remediation: 'Use constant-time comparison (crypto.timingSafeEqual, hmac.compare_digest, subtle.ConstantTimeCompare, MessageDigest.isEqual).',
  },
  'CP-CLS-005': {
    id: 'CP-CLS-005',
    family: 'classical',
    severity: 'high',
    cvss: 7.5,
    cwe: ['CWE-328', 'CWE-916'],
    wave: 0,
    assetType: 'algorithm',
    primitive: 'hash',
    algorithm: 'WEAK-HASH-OR-UNSTRETCHED-KDF',
    title: 'Weak hash (MD5/SHA-1) or un-stretched password hash',
    remediation: 'Use Argon2id or scrypt with per-record CSPRNG salt for passwords, and SHA-256/SHA-3-256 for integrity digests.',
  },
  'CP-CLS-006': {
    id: 'CP-CLS-006',
    family: 'classical',
    severity: 'critical',
    cvss: 9.0,
    cwe: ['CWE-347'],
    wave: 0,
    assetType: 'protocol',
    primitive: 'signature',
    algorithm: 'JWT-ALG-CONFUSION',
    title: 'JWT alg:none, disabled signature verification, or RS256/HS256 confusion',
    remediation: 'Pin an explicit single-family algorithm allowlist during JWT verification and never accept alg:none or mixed symmetric/asymmetric sets.',
  },
  'CP-CLS-007': {
    id: 'CP-CLS-007',
    family: 'classical',
    severity: 'high',
    cvss: 8.1,
    cwe: ['CWE-327'],
    wave: 0,
    assetType: 'algorithm',
    primitive: 'combiner',
    algorithm: 'UNSAFE-HYBRID-COMBINER',
    title: 'Unsafe custom hybrid key combiner missing HKDF domain separation or ciphertext binding',
    remediation: 'Use standardized X-Wing or HKDF(salt, pq_ss || classical_ss || pq_ct || classical_ct || classical_pk || domain_label).',
  },
  'CP-PQC-001': {
    id: 'CP-PQC-001',
    family: 'pqc',
    severity: 'medium',
    cvss: 6.5,
    cwe: ['CWE-327'],
    wave: 2,
    assetType: 'algorithm',
    primitive: 'pke',
    algorithm: 'RSA',
    title: 'Quantum-vulnerable classical RSA primitive',
    remediation: 'Wrap behind a versioned crypto-agility boundary and migrate key establishment to X25519MLKEM768/X-Wing and signing to ML-DSA-65 hybrid.',
  },
  'CP-PQC-002': {
    id: 'CP-PQC-002',
    family: 'pqc',
    severity: 'medium',
    cvss: 6.2,
    cwe: ['CWE-327'],
    wave: 2,
    assetType: 'algorithm',
    primitive: 'signature',
    algorithm: 'ECDSA/ECDH',
    title: 'Quantum-vulnerable classical ECDSA/ECDH curve (P-256/P-384/secp256k1)',
    remediation: 'Plan hybrid transition to ML-KEM-768/X-Wing for key agreement and ML-DSA-65 dual-signatures for long-lived trust anchors.',
  },
  'CP-PQC-003': {
    id: 'CP-PQC-003',
    family: 'pqc',
    severity: 'medium',
    cvss: 5.9,
    cwe: ['CWE-327'],
    wave: 2,
    assetType: 'algorithm',
    primitive: 'key-agree',
    algorithm: 'X25519/Ed25519-ONLY',
    title: 'Classical-only X25519/Ed25519 without post-quantum hybrid pairing',
    remediation: 'Upgrade X25519 key agreement to X25519MLKEM768 / X-Wing and add ML-DSA-65 dual-verify for Ed25519 signatures.',
  },
  'CP-PQC-004': {
    id: 'CP-PQC-004',
    family: 'pqc',
    severity: 'medium',
    cvss: 6.8,
    cwe: ['CWE-326'],
    wave: 2,
    assetType: 'protocol',
    primitive: 'other',
    algorithm: 'CLASSICAL-TLS-GROUP',
    title: 'Classical-only TLS/SSH key exchange configuration lacking PQ hybrid group',
    remediation: 'Configure TLS 1.3 with X25519MLKEM768 preferred group (OpenSSL 3.5+, Go 1.24+, Envoy/Nginx/Caddy PQ-enabled builds) or sntrup761x25519-sha512 / mlkem768x25519-sha256 for SSH.',
  },
  'CP-PQC-005': {
    id: 'CP-PQC-005',
    family: 'pqc',
    severity: 'medium',
    cvss: 6.4,
    cwe: ['CWE-327'],
    wave: 3,
    assetType: 'related-crypto-material',
    primitive: 'key-agree',
    algorithm: 'CLASSICAL-KMS-KEY',
    title: 'Classical asymmetric KMS/HSM key specification',
    remediation: 'Abstract KMS/HSM operations behind { v, alg, kid } key routing and schedule PQ/hybrid KMS key rotation.',
  },
  'CP-PQC-006': {
    id: 'CP-PQC-006',
    family: 'pqc',
    severity: 'medium',
    cvss: 5.8,
    cwe: ['CWE-327'],
    wave: 1,
    assetType: 'protocol',
    primitive: 'other',
    algorithm: 'UNVERSIONED-ENVELOPE',
    title: 'Ciphertext or encrypted payload missing { v, alg, kid } agility envelope',
    remediation: 'Wrap ciphertexts in a versioned envelope { v, alg, kid, nonce, ct, tag } to enable zero-downtime dual-read rotation.',
  },
});

function isCommentLine(trimmed, ext) {
  if (!trimmed) return true;
  if (trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) return true;
  if (trimmed.startsWith('#') && !['.conf', '.cfg', '.tf', '.yaml', '.yml'].includes(ext)) return true;
  if (trimmed.startsWith('#') && (trimmed.startsWith('# ') || trimmed === '#')) return true;
  if (ext === '.sql' && trimmed.startsWith('--')) return true;
  return false;
}

function isScannableFile(fileName) {
  const lower = fileName.toLowerCase();
  if (SKIP_FILENAMES.has(lower) || MINIFIED_FILE_RE.test(lower)) return false;
  if (SPECIAL_FILENAMES.has(lower) || lower.startsWith('dockerfile.')) return true;
  const ext = path.extname(lower);
  return CODE_EXTENSIONS.has(ext);
}

function isLikelyBinary(text) {
  const sampleLen = Math.min(text.length, 8192);
  for (let i = 0; i < sampleLen; i += 1) {
    if (text.charCodeAt(i) === 0) return true;
  }
  return false;
}

function isLikelyMinified(text, lines) {
  if (text.length < 8192) return false;
  if (lines.length <= 8 && text.length / Math.max(1, lines.length) > 1500) return true;
  return false;
}

function maxFinite(nums) {
  if (!Array.isArray(nums) || nums.length === 0) return null;
  let best = -Infinity;
  let found = false;
  for (let i = 0; i < nums.length; i += 1) {
    const n = nums[i];
    if (Number.isFinite(n) && (!found || n > best)) {
      best = n;
      found = true;
    }
  }
  return found ? best : null;
}

function dirInodeKey(st) {
  if (!st || !Number.isFinite(st.dev) || !Number.isFinite(st.ino) || st.ino === 0) return null;
  return `${st.dev}:${st.ino}`;
}

function collectFiles(rootDir, opts = {}) {
  const maxFiles = Number.isInteger(opts.maxFiles) && opts.maxFiles > 0 ? opts.maxFiles : MAX_SCAN_FILES;
  const maxDepth = Number.isInteger(opts.maxDepth) && opts.maxDepth > 0 ? opts.maxDepth : MAX_DIR_DEPTH;
  const maxFileBytes = Number.isInteger(opts.maxFileBytes) && opts.maxFileBytes > 0 ? opts.maxFileBytes : MAX_SCAN_FILE_BYTES;
  const deadlineMs = Number.isFinite(opts.deadlineMs) ? opts.deadlineMs : Infinity;
  const stats = opts.stats || {
    skippedLargeFiles: 0,
    skippedSymlinks: 0,
    maxDepthHit: false,
    maxFilesHit: false,
    timeoutHit: false,
    cycleSkipped: 0,
  };

  const results = [];
  const seenDirs = new Set();
  try {
    const rst = fs.lstatSync(rootDir);
    const rk = dirInodeKey(rst);
    if (rk) seenDirs.add(rk);
  } catch { /* ignore */ }

  const stack = [{ dir: rootDir, depth: 0 }];
  while (stack.length > 0) {
    if (results.length >= maxFiles) {
      stats.maxFilesHit = true;
      break;
    }
    if (Date.now() > deadlineMs) {
      stats.timeoutHit = true;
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
      if (results.length >= maxFiles) {
        stats.maxFilesHit = true;
        break;
      }
      if (Date.now() > deadlineMs) {
        stats.timeoutHit = true;
        break;
      }
      const full = path.join(dir, ent.name);
      if (ent.isSymbolicLink()) {
        stats.skippedSymlinks += 1;
        continue;
      }
      let st;
      try {
        st = fs.lstatSync(full);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) {
        stats.skippedSymlinks += 1;
        continue;
      }
      if (st.isDirectory()) {
        if (SKIP_DIRS.has(ent.name)) continue;
        if (depth >= maxDepth) {
          stats.maxDepthHit = true;
          continue;
        }
        const key = dirInodeKey(st);
        if (key) {
          if (seenDirs.has(key)) {
            stats.cycleSkipped += 1;
            continue;
          }
          seenDirs.add(key);
        }
        stack.push({ dir: full, depth: depth + 1 });
      } else if (st.isFile() && isScannableFile(ent.name)) {
        if (st.size > maxFileBytes) {
          stats.skippedLargeFiles += 1;
          continue;
        }
        results.push(full);
      }
    }
  }
  return results;
}

function inferStandaloneRetentionYears(targetDir) {
  const candidates = ['CRYPTO.md', 'PRIVACY.md', 'SECURITY.md', 'docs/PRIVACY.md', 'docs/SECURITY.md'];
  const years = [];
  for (const rel of candidates) {
    const p = path.join(targetDir, rel);
    try {
      const st = assertNotSymlinkIfExists(p, rel);
      if (!st || !st.isFile()) continue;
      const text = readRegularFileBounded(p, 128 * 1024, rel, targetDir);
      for (const m of text.matchAll(/(?:retention|retain(?:ed)?|shelf[- ]life|archive(?:d)?|keep\s+data)\b[^\n.]{0,60}?(\d{1,2})\s*(?:\+\s*)?(?:years?|yrs?)/gi)) {
        const n = Number(m[1]);
        if (Number.isFinite(n) && n >= 1 && n <= 50) years.push(n);
      }
    } catch { /* ignore unreadable docs */ }
  }
  return maxFinite(years);
}

const STANDALONE_BRIDGE_PATH_RE = /(?:^|\/)(?:routes?|controllers?|handlers?|endpoints?|api|auth|login|session|oauth|jwt|webhook|ingress|gateway|edge|middleware|proxy|tls|nginx|caddy|envoy)(?:\/|\.|-|_)/i;
const STANDALONE_BRIDGE_CONTENT_RE = /\b(?:app\.(?:get|post|put|patch|delete|use)|router\.(?:get|post|put|patch|delete)|http\.HandleFunc|@app\.route|@RequestMapping|ssl_protocols|tls_min_version|Authorization|Set-Cookie|jwt\.verify)\b/;

function isStandaloneExternalBridge(relPath, content) {
  return STANDALONE_BRIDGE_PATH_RE.test(relPath) || STANDALONE_BRIDGE_CONTENT_RE.test(content);
}

function readSiblingContext(targetDir, options = {}) {
  const ctx = {
    retentionYears: null,
    retentionSource: 'default',
    bridges: new Set(),
    bridgeSource: 'builtin-surface-heuristic',
    graphReachableFiles: new Set(),
    reachabilitySource: 'builtin-full-scan',
    siblingsDetected: [],
  };

  if (Number.isFinite(Number(options.retentionYears)) && Number(options.retentionYears) > 0) {
    ctx.retentionYears = Number(options.retentionYears);
    ctx.retentionSource = 'cli-flag';
  }

  const tryReadJson = (rel, maxBytes = 512 * 1024) => {
    const p = path.join(targetDir, rel);
    try {
      const st = assertNotSymlinkIfExists(p, rel);
      if (!st || !st.isFile()) return null;
      return readJsonObjectBounded(p, maxBytes, rel, targetDir);
    } catch {
      return null;
    }
  };

  // .redline.json -> retention TTLs (X) for Mosca HNDL risk
  const redline = tryReadJson('.redline.json');
  if (redline) {
    ctx.siblingsDetected.push('.redline.json');
    const candidates = [];
    if (Number.isFinite(Number(redline.retentionYears))) candidates.push(Number(redline.retentionYears));
    if (Number.isFinite(Number(redline.dataRetentionYears))) candidates.push(Number(redline.dataRetentionYears));
    if (redline.retention && Number.isFinite(Number(redline.retention.maxYears))) {
      candidates.push(Number(redline.retention.maxYears));
    }
    if (redline.retention && Number.isFinite(Number(redline.retention.years))) {
      candidates.push(Number(redline.retention.years));
    }
    if (Array.isArray(redline.retentionPolicies)) {
      for (const pol of redline.retentionPolicies) {
        if (pol && Number.isFinite(Number(pol.years))) candidates.push(Number(pol.years));
        if (pol && Number.isFinite(Number(pol.ttlDays))) candidates.push(Number(pol.ttlDays) / 365);
      }
    }
    if (candidates.length > 0 && ctx.retentionYears === null) {
      ctx.retentionYears = maxFinite(candidates);
      ctx.retentionSource = '.redline.json';
    }
  }

  // Standalone fallback: infer retention horizon from repo policy docs when .redline.json is absent
  if (ctx.retentionYears === null) {
    const inferred = inferStandaloneRetentionYears(targetDir);
    if (inferred !== null) {
      ctx.retentionYears = inferred;
      ctx.retentionSource = 'repo-policy-scan';
    }
  }

  // .neckbeard.json -> [ext]->[int] boundary bridges
  const neckbeard = tryReadJson('.neckbeard.json');
  if (neckbeard) {
    ctx.siblingsDetected.push('.neckbeard.json');
    const rawBridges = [
      ...(Array.isArray(neckbeard.bridges) ? neckbeard.bridges : []),
      ...(Array.isArray(neckbeard.boundaries) ? neckbeard.boundaries : []),
    ];
    for (const b of rawBridges) {
      const f = typeof b === 'string' ? b : (b && (b.file || b.path || b.target || ''));
      if (f) ctx.bridges.add(String(f).replace(/^\.\//, ''));
    }
    if (ctx.bridges.size > 0) ctx.bridgeSource = '.neckbeard.json';
  }

  for (const sib of ['.propellerhead.json', '.tinfoil.json', '.infrasmith.json', '.rainmaker.json']) {
    if (tryReadJson(sib)) ctx.siblingsDetected.push(sib);
  }

  // Code-graph reachability enrichment (optional strictly read-only accelerator):
  // Priority: .crew/graph.json (crew.code-graph.v1) -> .propellerhead-graph/graph.json
  // (propellerhead.code-graph.v1 legacy) -> rustygraphify-out/graph.json (read-only legacy fallback).
  const normalizeGraphFile = (raw) => {
    if (typeof raw !== 'string') return '';
    const cleaned = raw.trim().replace(/\\/g, '/').replace(/^\.\//, '');
    if (!cleaned || cleaned.startsWith('/') || /^[a-zA-Z]:\//.test(cleaned)) return '';
    if (cleaned.split('/').includes('..')) return '';
    return cleaned;
  };
  const codeGraphCandidates = [
    { rel: '.crew/graph.json', pathRel: path.join('.crew', 'graph.json') },
    { rel: '.propellerhead-graph/graph.json', pathRel: path.join('.propellerhead-graph', 'graph.json') },
    { rel: 'rustygraphify-out/graph.json', pathRel: path.join('rustygraphify-out', 'graph.json') },
  ];
  for (const cand of codeGraphCandidates) {
    const graph = tryReadJson(cand.pathRel, 4 * 1024 * 1024);
    if (!graph) continue;
    ctx.siblingsDetected.push(cand.rel);
    const nodeIdToFile = new Map();
    const nodes = Array.isArray(graph.nodes) ? graph.nodes : [];
    for (const n of nodes) {
      if (!n || typeof n !== 'object') continue;
      const f = normalizeGraphFile(n.file || n.path || n.source_file || '');
      if (f) {
        ctx.graphReachableFiles.add(f);
        if (typeof n.id === 'string' && n.id.trim()) {
          nodeIdToFile.set(n.id.trim(), f);
        }
      }
    }
    const edges = Array.isArray(graph.edges) ? graph.edges : [];
    for (const e of edges) {
      if (!e || typeof e !== 'object') continue;
      const rawFrom =
        (typeof e.from === 'string' && e.from.trim()) ||
        (typeof e.source === 'string' && e.source.trim()) ||
        '';
      const rawTo =
        (typeof e.to === 'string' && e.to.trim()) ||
        (typeof e.target === 'string' && e.target.trim()) ||
        '';
      for (const endpoint of [rawFrom, rawTo]) {
        if (!endpoint) continue;
        const mapped = nodeIdToFile.get(endpoint);
        if (mapped) {
          ctx.graphReachableFiles.add(mapped);
        } else {
          const asFile = normalizeGraphFile(endpoint);
          if (asFile && (asFile.includes('/') || asFile.includes('.'))) {
            ctx.graphReachableFiles.add(asFile);
          }
        }
      }
    }
    if (ctx.graphReachableFiles.size > 0) ctx.reachabilitySource = cand.rel;
    break;
  }

  return ctx;
}

function parseSemverTuple(raw) {
  const m = String(raw || '').match(/(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2] || 0), Number(m[3] || 0)];
}

function versionGte(actual, min) {
  const a = parseSemverTuple(actual);
  const b = parseSemverTuple(min);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i += 1) {
    if (a[i] > b[i]) return true;
    if (a[i] < b[i]) return false;
  }
  return true;
}

function probeRuntimeReadiness(targetDir, catalog) {
  const matrix = catalog.runtimeMatrix;
  const runtimes = [];

  // Local Node & OpenSSL
  const nodeVer = process.versions.node || '0.0.0';
  const opensslVer = (process.versions.openssl || '0.0.0').replace(/\+.*$/, '');
  runtimes.push({
    runtime: 'node-local',
    detected: nodeVer,
    minPqc: matrix.node.minVersion,
    pqcReady: versionGte(nodeVer, matrix.node.minVersion),
    source: 'process.versions.node',
  });
  runtimes.push({
    runtime: 'openssl-local',
    detected: opensslVer,
    minPqc: matrix.openssl.minVersion,
    pqcReady: versionGte(opensslVer, matrix.openssl.minVersion),
    source: 'process.versions.openssl',
  });

  // Scan repo files for Dockerfile / go.mod / Cargo.toml / pom.xml / *.csproj
  const checkFile = (rel) => {
    const p = path.join(targetDir, rel);
    try {
      const st = assertNotSymlinkIfExists(p, rel);
      if (!st || !st.isFile()) return null;
      return readRegularFileBounded(p, 128 * 1024, rel, targetDir);
    } catch {
      return null;
    }
  };

  const dockerfile = checkFile('Dockerfile');
  if (dockerfile) {
    for (const line of dockerfile.split(/\r?\n/)) {
      const m = line.match(/^\s*FROM\s+(?:--platform=\S+\s+)?([^\s:]+):([^\s@]+)/i);
      if (!m) continue;
      const img = m[1].toLowerCase();
      const tag = m[2];
      if (img.includes('node')) {
        runtimes.push({
          runtime: 'docker-node',
          detected: tag,
          minPqc: matrix.node.minVersion,
          pqcReady: versionGte(tag, matrix.node.minVersion),
          source: 'Dockerfile',
        });
      } else if (img.includes('golang') || img === 'go') {
        runtimes.push({
          runtime: 'docker-go',
          detected: tag,
          minPqc: matrix.go.minVersion,
          pqcReady: versionGte(tag, matrix.go.minVersion),
          source: 'Dockerfile',
        });
      } else if (img.includes('openjdk') || img.includes('temurin') || img.includes('corretto') || img.includes('java')) {
        runtimes.push({
          runtime: 'docker-java',
          detected: tag,
          minPqc: matrix.java.minVersion,
          pqcReady: versionGte(tag, matrix.java.minVersion),
          source: 'Dockerfile',
        });
      } else if (img.includes('dotnet')) {
        runtimes.push({
          runtime: 'docker-dotnet',
          detected: tag,
          minPqc: matrix.dotnet.minVersion,
          pqcReady: versionGte(tag, matrix.dotnet.minVersion),
          source: 'Dockerfile',
        });
      } else if (img.includes('rust')) {
        runtimes.push({
          runtime: 'docker-rust',
          detected: tag,
          minPqc: 'ml-kem / aws-lc-rs',
          pqcReady: versionGte(tag, '1.80.0'),
          source: 'Dockerfile',
        });
      }
    }
    if (/\b(?:oqs-provider|oqsprovider|liboqs)\b/i.test(dockerfile)) {
      runtimes.push({
        runtime: 'oqs-provider',
        detected: 'configured',
        minPqc: 'oqs-provider / OpenSSL 3.5+',
        pqcReady: true,
        source: 'Dockerfile',
      });
    }
    const osslMatch = dockerfile.match(/openssl[-_\s:=]+(\d+\.\d+\.\d+)/i);
    if (osslMatch) {
      runtimes.push({
        runtime: 'docker-openssl',
        detected: osslMatch[1],
        minPqc: matrix.openssl.minVersion,
        pqcReady: versionGte(osslMatch[1], matrix.openssl.minVersion),
        source: 'Dockerfile',
      });
    }
  }

  const opensslCnf = checkFile('openssl.cnf');
  if (opensslCnf && /\boqsprovider\b/i.test(opensslCnf)) {
    runtimes.push({
      runtime: 'oqs-provider',
      detected: 'openssl.cnf',
      minPqc: 'oqs-provider / OpenSSL 3.5+',
      pqcReady: true,
      source: 'openssl.cnf',
    });
  }

  const pomXml = checkFile('pom.xml');
  if (pomXml) {
    const javaVerMatch = pomXml.match(/<(?:java\.version|maven\.compiler\.(?:release|source|target))>\s*([0-9.]+)\s*<\//i);
    const hasBcPqc = /bcprov-jdk18on|org\.bouncycastle/i.test(pomXml);
    if (javaVerMatch || hasBcPqc) {
      const detected = javaVerMatch ? javaVerMatch[1] : 'bouncy-castle-pqc';
      runtimes.push({
        runtime: 'java-maven',
        detected,
        minPqc: matrix.java.minVersion,
        pqcReady: (javaVerMatch ? versionGte(javaVerMatch[1], matrix.java.minVersion) : false) || hasBcPqc,
        source: 'pom.xml',
      });
    }
  }

  const goMod = checkFile('go.mod');
  if (goMod) {
    const m = goMod.match(/^go\s+(\d+\.\d+(?:\.\d+)?)/m);
    if (m) {
      runtimes.push({
        runtime: 'go-mod',
        detected: m[1],
        minPqc: matrix.go.minVersion,
        pqcReady: versionGte(m[1], matrix.go.minVersion),
        source: 'go.mod',
      });
    }
  }

  const cargoToml = checkFile('Cargo.toml');
  if (cargoToml) {
    const hasPqcCrate = /\b(ml-kem|ml-dsa|aws-lc-rs|oqs|pqcrypto)\b/.test(cargoToml);
    runtimes.push({
      runtime: 'rust-cargo',
      detected: hasPqcCrate ? 'pqc-crate-present' : 'classical-only',
      minPqc: 'ml-kem / aws-lc-rs',
      pqcReady: hasPqcCrate,
      source: 'Cargo.toml',
    });
  }

  return runtimes;
}

// Precompiled strictly linear-time O(L) regexes for scanFileContent
const FILE_HYBRID_PQC_RE = /\b(X25519MLKEM768|SecP256r1MLKEM768|ML-KEM|MLKEM|ML-DSA|MLDSA|SLH-DSA|X-Wing|XWing|mlkem768|crypto\/mlkem|sntrup761x25519)\b/i;
const FILE_KID_RE = /\b(?:kid|keyId|key_id)\b/;
const FILE_ALG_RE = /\b(?:alg|algorithm)\b/;
const FILE_VER_RE = /\b(?:v|version|envelopeVersion)\b/;
const FILE_CONST_TIME_RE = /\b(timingSafeEqual|compare_digest|ConstantTimeCompare|ConstantTimeEq|ct_eq|MessageDigest\.isEqual|FixedTimeEquals|CRYPTO_memcmp)\b/;
const FILE_HKDF_RE = /\b(hkdf|hkdfSync|HKDF|ExtractAndExpand|sha3_256|SHA3-256)\b/i;

const RE_CLS_001 = /\b(?:aes-(?:128|192|256)-ecb|AES\/ECB|MODE_ECB|CipherMode\.ECB|EVP_aes_(?:128|192|256)_ecb|aes_ecb)\b/i;
const RE_CLS_002_STATIC_HINT = /(?:Buffer\.alloc|Buffer\.from|['"][0]{12,}['"]|new\s+byte\[|new\s+Uint8Array|\\x00|bytes\s*\(\s*(?:12|16)|make\(\[\]byte|0(?:u8)?\s*;\s*(?:12|16))/i;
const RE_CLS_002_CALL = /(?:createCipheriv|AESGCM|NewGCM|GCMParameterSpec|AesGcm|EVP_aes_256_gcm|encrypt)\s*\([^)]{0,512}(?:Buffer\.alloc\s*\(\s*12(?:\s*,\s*[^)]{1,64})?\s*\)|Buffer\.from\s*\(\s*['"][0-9a-fA-F]{12,128}['"]|['"][0]{12,128}['"]|new\s+byte\[\s*12\s*\]|b["']\\x00["']\s*\*\s*12|bytes\s*\(\s*12\s*\)|make\(\[\]byte,\s*12\)|\[\s*0u8\s*;\s*12\s*\])/i;
const RE_CLS_002_ASSIGN = /^\s*(?:(?:const|let|var|static|final|readonly)\s+)?(?:[A-Za-z0-9_.]{0,48}(?:gcm|aes|cipher)?(?:nonce|iv)|iv|nonce)\s*(?::[^=]{1,64})?=\s*(?:Buffer\.alloc\s*\(\s*(?:12|16)(?:\s*,\s*[^)]{1,64})?\s*\)|Buffer\.from\s*\(\s*['"][^'"]{8,128}['"]|['"][0-9a-zA-Z_-]{8,128}['"]|b['"][^'"]{8,128}['"]|bytes\s*\(\s*(?:12|16)\s*\)|b["'](?:\\x00){4,32}|b["']\\x00["']\s*\*\s*(?:12|16)|new\s+Uint8Array\s*\(\s*(?:12|16)\s*\)|new\s+byte\[\s*(?:12|16)\s*\]|\[\s*0(?:u8)?\s*;\s*(?:12|16)\s*\])/i;
const RE_CLS_003_RNG = /(?:Math\.random\s*\(|random\.(?:random|randint|choice|choices|randrange|getrandbits)\s*\(|math\/rand|new\s+(?:java\.util\.)?Random\s*\(|\brand\s*\(\s*\))/i;
const RE_CLS_003_CTX = /(?:\b(?:token|secret|key|nonce|iv|salt|session|otp|csrf|password|passwd|auth|reset|bearer|api[_-]?key|seed|session[_-]?id|token[_-]?id|auth[_-]?code|verify[_-]?code|reset[_-]?code)\b|(?:token|secret|nonce|salt|session|otp|csrf|password|passwd|bearer|apiKey|authCode|verifyCode|resetCode|sessionId|tokenId|secretKey|privateKey|signingKey|encryptionKey))/i;
const RE_CLS_004_OP = /(?:===|!==|==|!=|\.equals\s*\()/;
const RE_CLS_004_VAR = /\b(?:hmac|mac|sig|signature|digest|expectedSig|expectedMac|computedMac|expectedHmac|authTag|webhookSig|expectedToken|apiKey|secretToken|csrfToken)\b/i;
const RE_CLS_004_SAFE = /\b(?:null|undefined|None|nil|typeof|length|byteLength)\b|len\s*\(|(?:===|!==|==|!=)\s*(?:""|'')|(?:""|'')\s*(?:===|!==|==|!=)/;
const RE_CLS_005_WEAK = /(?:createHash\s*\(\s*['"](?:md5|sha1|sha-1)['"]\s*\)|hashlib\.(?:md5|sha1)\s*\(|MessageDigest\.getInstance\s*\(\s*['"](?:MD5|SHA-?1)['"]\s*\)|crypto\/(?:md5|sha1)|MD5\.Create\s*\(|SHA1\.Create\s*\(|Md5::new|Sha1::new)/i;
const RE_CLS_005_SHA2 = /(?:createHash\s*\(\s*['"]sha-?(?:256|384|512)['"]\s*\)|hashlib\.sha(?:256|384|512)\s*\()/i;
const RE_CLS_005_PWD = /(?:password|passwd|passphrase|pwd)/i;
const RE_CLS_006_NONE = /alg(?:orithm)?['"]?\s*[:=]\s*['"]none['"]/i;
const RE_CLS_006_NOVERIFY = /verify_signature['"]?\s*[:=]\s*(?:False|false)/i;
const RE_CLS_006_JWT_NONE = /jwt\.verify\s*\([^)]{0,256}algorithms\s*:\s*\[\s*['"]none['"]/i;
const RE_CLS_006_ALG_START = /algorithms\s*[:=]\s*\[/gi;
const RE_CLS_006_ASYM = /\b(?:RS256|ES256)\b/i;
const RE_CLS_006_SYM = /\b(?:HS256|HS384|HS512)\b/i;
const RE_CLS_007_HINT = /(?:pqSecret|pq_ss|mlkem_ss|kemSecret|kyber_ss|shared_?secret)/i;
const RE_CLS_007_A = /(?:pqSecret|pq_ss|mlkem_ss|kemSecret|kyber_ss)\s*\^\s*(?:classicalSecret|ecdh_ss|x25519_ss|classical_ss)/i;
const RE_CLS_007_B = /(?:classicalSecret|ecdh_ss|x25519_ss|classical_ss)\s*\^\s*(?:pqSecret|pq_ss|mlkem_ss|kemSecret|kyber_ss)/i;
const RE_CLS_007_C = /\bxor\s*\(\s*(?:pqSecret|pq_ss|mlkem_ss|kemSecret|kyber_ss|classicalSecret|ecdh_ss|x25519_ss|classical_ss)\s*,\s*(?:classicalSecret|ecdh_ss|x25519_ss|classical_ss|pqSecret|pq_ss|mlkem_ss|kemSecret|kyber_ss)\s*\)/i;
const RE_CLS_007_D = /Buffer\.concat\s*\(\s*\[\s*(?:pqSecret|pq_ss|mlkem_ss|classicalSecret|ecdh_ss|x25519_ss)\s*,\s*(?:classicalSecret|ecdh_ss|x25519_ss|pqSecret|pq_ss|mlkem_ss)\s*\]\s*\)/i;
const RE_CLS_007_E = /b['"]{2}\.join\s*\(\s*\[\s*(?:pq_ss|mlkem_ss|pqSecret|classical_ss|x25519_ss|ecdh_ss)\s*,\s*(?:classical_ss|x25519_ss|ecdh_ss|pq_ss|mlkem_ss|pqSecret)\s*\]\s*\)/i;
const RE_CLS_007_F = /shared_?secret\s*=\s*(?:pq_ss|mlkem_ss)\s*\+\s*(?:classical_ss|x25519_ss|ecdh_ss)/i;

const RE_PQC_001 = /(?:generateKeyPair(?:Sync)?\s*\(\s*['"]rsa['"]|RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|rsa\.GenerateKey|rsa\.generate_private_key|KeyPairGenerator\.getInstance\s*\(\s*['"]RSA['"]\s*\)|RSA\.Create\s*\(|EVP_PKEY_RSA|\bRS(?:256|384|512)\b|\bPS(?:256|384|512)\b|\bssh-rsa\b)/i;
const RE_PQC_002 = /(?:generateKeyPair(?:Sync)?\s*\(\s*['"]ec['"]|createECDH\s*\(|namedCurve\s*[:=]\s*['"](?:P-256|P-384|P-521|prime256v1|secp256r1|secp384r1|secp256k1)['"]|elliptic\.P(?:256|384|521)\s*\(|ecdsa\.GenerateKey|ec\.SECP(?:256R1|384R1|256K1)|\bES(?:256|384|512)\b|KeyPairGenerator\.getInstance\s*\(\s*['"]EC['"]\s*\))/i;
const RE_PQC_003 = /(?:generateKeyPair(?:Sync)?\s*\(\s*['"](?:ed25519|x25519)['"]|\bEd25519PrivateKey\b|\bX25519PrivateKey\b|ed25519\.GenerateKey|ecdh\.X25519\s*\(|SigningKey::generate|EphemeralSecret::random)/i;
const RE_PQC_004_KEY = /(?:ssl_ecdh_curve|ecdh_curves|KexAlgorithms|ssl_protocols|ssl_policy|min_protocol_version|tls_min_version)/i;
const RE_PQC_004_HYBRID = /(?:X25519MLKEM768|SecP256r1MLKEM768|mlkem768|sntrup761x25519|MLKEM)/i;
const RE_PQC_004_CLASSICAL = /(?:prime256v1|secp256r1|secp384r1|X25519|curve25519-sha256|diffie-hellman|TLSv1\.[012]|TLS-1-2|TLS1_2)/i;
const RE_PQC_005 = /(?:customer_master_key_spec|key_spec|KeySpec|algorithm)\s*[:=]\s*['"](?:RSA_2048|RSA_3072|RSA_4096|ECC_NIST_P256|ECC_NIST_P384|ECC_NIST_P521|RSA_SIGN_PKCS1_2048_SHA256|EC_SIGN_P256_SHA256)['"]/i;
const RE_PQC_006_ENC = /(?:createCipheriv|AESGCM|subtle\.encrypt|NewGCM|encryptPayload|sealSecret)/i;

// Strictly O(N) linear string literal stripper (zero backtracking, immune to unclosed quotes & backslashes)
function stripQuotedStrings(line) {
  let out = '';
  let i = 0;
  const len = line.length;
  while (i < len) {
    const ch = line[i];
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let j = i + 1;
      let closed = false;
      while (j < len) {
        const c = line[j];
        if (c === '\\') {
          j += 2;
          continue;
        }
        if (c === quote) {
          closed = true;
          j += 1;
          break;
        }
        j += 1;
      }
      if (closed) {
        out += '""';
        i = j;
      } else {
        out += ch;
        i += 1;
      }
    } else {
      out += ch;
      i += 1;
    }
  }
  return out;
}

// Strictly O(N) bracket scanner for JWT RS256/ES256 + HS256/384/512 confusion
function hasJwtAlgConfusion(line) {
  if (!line.includes('[')) return false;
  RE_CLS_006_ALG_START.lastIndex = 0;
  let m;
  let checks = 0;
  while ((m = RE_CLS_006_ALG_START.exec(line)) !== null && checks < 16) {
    checks += 1;
    const start = m.index + m[0].length;
    const closeIdx = line.indexOf(']', start);
    const end = closeIdx === -1 ? Math.min(line.length, start + 512) : Math.min(closeIdx, start + 512);
    const slice = line.slice(start, end);
    if (RE_CLS_006_ASYM.test(slice) && RE_CLS_006_SYM.test(slice)) {
      return true;
    }
    RE_CLS_006_ALG_START.lastIndex = end;
  }
  return false;
}

function scanFileContent(relPath, content, options = {}) {
  const ext = path.extname(relPath).toLowerCase();
  const base = path.basename(relPath).toLowerCase();
  const findings = [];
  const maxLineLength = Number.isInteger(options.maxLineLength) && options.maxLineLength > 0
    ? options.maxLineLength
    : MAX_LINE_LENGTH;
  const maxLines = Number.isInteger(options.maxLines) && options.maxLines > 0
    ? options.maxLines
    : MAX_LINES_PER_FILE;
  const maxFindings = Number.isInteger(options.maxFindings) && options.maxFindings > 0
    ? options.maxFindings
    : MAX_FINDINGS;
  const deadlineMs = Number.isFinite(options.deadlineMs) ? options.deadlineMs : Infinity;
  const stats = options.stats || null;

  if (typeof content !== 'string' || content.length === 0) return findings;
  if (isLikelyBinary(content)) {
    if (stats) stats.skippedBinaryFiles = (stats.skippedBinaryFiles || 0) + 1;
    return findings;
  }

  const lines = content.split(/\r?\n/);
  if (isLikelyMinified(content, lines)) {
    if (stats) stats.skippedMinifiedFiles = (stats.skippedMinifiedFiles || 0) + 1;
    return findings;
  }

  const fileHasHybridPqc = FILE_HYBRID_PQC_RE.test(content);
  const fileHasVersionedEnvelope = FILE_KID_RE.test(content) && FILE_ALG_RE.test(content) && FILE_VER_RE.test(content);
  const fileHasConstantTime = FILE_CONST_TIME_RE.test(content);
  const fileHasHkdf = FILE_HKDF_RE.test(content);

  const seenOnLine = new Set();
  const pushHit = (ruleId, lineNo, snippet, extra = {}) => {
    if (findings.length >= maxFindings) return;
    const key = `${ruleId}:${lineNo}`;
    if (seenOnLine.has(key)) return;
    seenOnLine.add(key);
    const meta = RULE_CATALOG[ruleId];
    const boundedSnippet = String(snippet || '').slice(0, 1024);
    findings.push({
      ruleId,
      family: meta.family,
      severity: extra.severity || meta.severity,
      cvss: meta.cvss,
      cwe: meta.cwe,
      wave: meta.wave,
      algorithm: extra.algorithm || meta.algorithm,
      assetType: meta.assetType,
      primitive: meta.primitive,
      title: meta.title,
      remediation: meta.remediation,
      file: relPath,
      line: lineNo,
      snippet: sanitizeText(redactEvidence(boundedSnippet).text, 140),
    });
  };

  let encryptLineNo = 0;
  const lineCap = Math.min(lines.length, maxLines);
  if (lines.length > maxLines && stats) {
    stats.maxLinesHit = true;
  }

  for (let i = 0; i < lineCap; i += 1) {
    if (findings.length >= maxFindings) break;
    if ((i & 255) === 0 && Date.now() > deadlineMs) {
      if (stats) stats.timeoutHit = true;
      break;
    }
    const rawLine = lines[i];
    if (rawLine.length > maxLineLength) {
      if (stats) stats.skippedLongLines = (stats.skippedLongLines || 0) + 1;
      continue;
    }
    const trimmed = rawLine.trim();
    if (!trimmed || isCommentLine(trimmed, ext)) continue;
    const lineNo = i + 1;

    // CP-CLS-001: AES-ECB
    if (RE_CLS_001.test(trimmed)) {
      pushHit('CP-CLS-001', lineNo, trimmed);
    }

    // CP-CLS-002: Static/reused GCM or CTR nonce/IV
    if (
      (RE_CLS_002_STATIC_HINT.test(trimmed) && RE_CLS_002_CALL.test(trimmed)) ||
      (trimmed.includes('=') && RE_CLS_002_ASSIGN.test(trimmed))
    ) {
      pushHit('CP-CLS-002', lineNo, trimmed);
    }

    // CP-CLS-003: Non-CSPRNG tokens/keys/nonces/secrets
    if (RE_CLS_003_RNG.test(trimmed) && RE_CLS_003_CTX.test(trimmed)) {
      pushHit('CP-CLS-003', lineNo, trimmed);
    }

    // CP-CLS-004: Non-constant-time MAC/signature/token comparison (strictly linear stripQuotedStrings)
    if (
      !fileHasConstantTime &&
      RE_CLS_004_OP.test(trimmed) &&
      RE_CLS_004_VAR.test(trimmed) &&
      !RE_CLS_004_SAFE.test(trimmed)
    ) {
      const unquotedLine = stripQuotedStrings(trimmed);
      if (RE_CLS_004_OP.test(unquotedLine) && RE_CLS_004_VAR.test(unquotedLine)) {
        pushHit('CP-CLS-004', lineNo, trimmed);
      }
    }

    // CP-CLS-005: MD5 / SHA-1 / un-stretched password hashes
    if (
      RE_CLS_005_WEAK.test(trimmed) ||
      (RE_CLS_005_SHA2.test(trimmed) && RE_CLS_005_PWD.test(trimmed))
    ) {
      pushHit('CP-CLS-005', lineNo, trimmed);
    }

    // CP-CLS-006: JWT alg:none / RS256<->HS256 confusion / verify disabled
    if (
      RE_CLS_006_NONE.test(trimmed) ||
      RE_CLS_006_NOVERIFY.test(trimmed) ||
      hasJwtAlgConfusion(trimmed) ||
      RE_CLS_006_JWT_NONE.test(trimmed)
    ) {
      pushHit('CP-CLS-006', lineNo, trimmed);
    }

    // CP-CLS-007: Unsafe custom hybrid combiner (XOR or raw concat without HKDF/domain separation)
    if (
      !fileHasHkdf &&
      RE_CLS_007_HINT.test(trimmed) &&
      (
        RE_CLS_007_A.test(trimmed) ||
        RE_CLS_007_B.test(trimmed) ||
        RE_CLS_007_C.test(trimmed) ||
        RE_CLS_007_D.test(trimmed) ||
        RE_CLS_007_E.test(trimmed) ||
        RE_CLS_007_F.test(trimmed)
      )
    ) {
      pushHit('CP-CLS-007', lineNo, trimmed);
    }

    // CP-PQC-001: Classical RSA
    if (RE_PQC_001.test(trimmed)) {
      pushHit('CP-PQC-001', lineNo, trimmed);
    }

    // CP-PQC-002: Classical ECDSA / ECDH / P-256 / P-384 / secp256k1
    if (RE_PQC_002.test(trimmed)) {
      pushHit('CP-PQC-002', lineNo, trimmed);
    }

    // CP-PQC-003: Classical-only Ed25519 / X25519 (only when no hybrid PQ present in file)
    if (!fileHasHybridPqc && RE_PQC_003.test(trimmed)) {
      pushHit('CP-PQC-003', lineNo, trimmed);
    }

    // CP-PQC-004: Classical TLS/SSH groups in Nginx/Caddy/Envoy/Terraform/SSH
    if (
      RE_PQC_004_KEY.test(trimmed) &&
      !RE_PQC_004_HYBRID.test(trimmed) &&
      RE_PQC_004_CLASSICAL.test(trimmed)
    ) {
      pushHit('CP-PQC-004', lineNo, trimmed);
    }

    // CP-PQC-005: Classical KMS/HSM asymmetric key specs
    if (RE_PQC_005.test(trimmed)) {
      pushHit('CP-PQC-005', lineNo, trimmed);
    }

    // Track encryption boundary for CP-PQC-006
    if (!encryptLineNo && RE_PQC_006_ENC.test(trimmed)) {
      encryptLineNo = lineNo;
    }
  }

  // CP-PQC-006: Un-versioned ciphertext lacking { v, alg, kid } agility envelope
  if (encryptLineNo > 0 && !fileHasVersionedEnvelope && base !== 'cbom-scan.js' && base !== 'kat-harness.js') {
    pushHit('CP-PQC-006', encryptLineNo, lines[encryptLineNo - 1] || 'encrypt boundary without { v, alg, kid }');
  }

  return findings;
}

function computeMoscaScore(findings, siblingCtx, catalog, currentYear = 2026) {
  const X = siblingCtx.retentionYears !== null ? siblingCtx.retentionYears : 5;
  const pqcCount = findings.filter((f) => f.family === 'pqc').length;
  const clsCount = findings.filter((f) => f.family === 'classical').length;
  const Y = Number(Math.min(4.0, Math.max(1.0, 1.0 + pqcCount * 0.15 + clsCount * 0.25)).toFixed(2));
  const cnsaDeadlineYear = catalog.deadlines.cnsa2.exclusivelyCnsa2Year;
  const nistDeadlineYear = catalog.deadlines.nistIr8547.disallowQuantumVulnerableYear;
  const Z_cnsa = Math.max(0, cnsaDeadlineYear - currentYear);
  const Z_nist = Math.max(0, nistDeadlineYear - currentYear);
  const sumXY = Number((X + Y).toFixed(2));
  const hndlCnsaExposed = pqcCount > 0 && sumXY > Z_cnsa;
  const hndlNistExposed = pqcCount > 0 && sumXY > Z_nist;
  return {
    formula: 'X + Y > Z',
    X_retentionYears: X,
    X_source: siblingCtx.retentionSource,
    Y_migrationYears: Y,
    Z_cnsa2YearsRemaining: Z_cnsa,
    Z_nistIr8547YearsRemaining: Z_nist,
    sumXY,
    hndlCnsaExposed,
    hndlNistExposed,
    riskLevel: hndlNistExposed ? 'critical' : hndlCnsaExposed ? 'high' : pqcCount > 0 ? 'medium' : 'low',
  };
}

function buildCycloneDxCbom(findings, runtimes, mosca, targetDir, version = '0.2.7') {
  const seenAssets = new Map();
  const oidByAlg = {
    RSA: '1.2.840.113549.1.1.1',
    'ECDSA/ECDH': '1.2.840.10045.2.1',
    'X25519/Ed25519-ONLY': '1.3.101.110',
  };
  for (const f of findings) {
    const key = `${f.algorithm}|${f.file}|${f.line}`;
    if (seenAssets.has(key)) continue;
    const bomRef = `crypto-${crypto.createHash('sha256').update(key).digest('hex').slice(0, 12)}`;
    const oid = oidByAlg[f.algorithm];
    const classification = f.family === 'classical' ? 'classical-implementation-bug' : 'quantum-vulnerable-classical';
    seenAssets.set(key, {
      type: 'cryptographic-asset',
      'bom-ref': bomRef,
      name: f.algorithm,
      description: `${f.title} (${f.file}:${f.line})`,
      cryptoProperties: {
        assetType: f.assetType,
        algorithmProperties: {
          primitive: f.primitive,
          classicalSecurityLevel: f.family === 'classical' ? 0 : 128,
          nistQuantumSecurityLevel: 0,
        },
        ...(oid ? { oid } : {}),
      },
      properties: [
        { name: 'cipherpunk:ruleId', value: f.ruleId },
        { name: 'cipherpunk:family', value: f.family },
        { name: 'cipherpunk:classification', value: classification },
        { name: 'cipherpunk:wave', value: String(f.wave) },
        { name: 'cipherpunk:file', value: f.file },
        { name: 'cipherpunk:line', value: String(f.line) },
      ],
    });
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: 'CipherPunk',
            version,
          },
        ],
      },
      component: {
        type: 'application',
        name: path.basename(path.resolve(targetDir)) || 'workspace',
      },
      properties: [
        { name: 'cipherpunk:moscaRisk', value: mosca.riskLevel },
        { name: 'cipherpunk:moscaXY', value: String(mosca.sumXY) },
        { name: 'cipherpunk:runtimesChecked', value: String(runtimes.length) },
      ],
    },
    components: [...seenAssets.values()],
  };
}

function severityToSarifLevel(sev) {
  if (sev === 'critical' || sev === 'high') return 'error';
  if (sev === 'medium') return 'warning';
  return 'note';
}

function buildSarif210(findings, version = '0.2.7') {
  const rulesMap = new Map();
  const results = [];

  for (const f of findings) {
    const level = severityToSarifLevel(f.severity);
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: sanitizeText(f.title, 120),
        shortDescription: { text: sanitizeText(f.title, 160) },
        fullDescription: { text: sanitizeText(f.remediation, 320) },
        help: { text: sanitizeText(f.remediation, 400) },
        defaultConfiguration: { level },
        properties: {
          tags: ['security', 'cryptography', f.family, ...f.cwe],
          cwe: f.cwe,
          'security-severity': String(f.cvss),
        },
      });
    }

    const fp = crypto
      .createHash('sha256')
      .update(`${f.ruleId}|${f.file}|${f.line}|${f.algorithm}`, 'utf8')
      .digest('hex');

    results.push({
      ruleId: f.ruleId,
      level,
      message: {
        text: sanitizeText(`[${f.ruleId}] ${f.title} (${f.algorithm}) — ${f.remediation}`, 500),
      },
      partialFingerprints: {
        primaryLocationLineHash: fp,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: f.file },
            region: {
              startLine: Math.max(1, Number(f.line) || 1),
            },
          },
        },
      ],
      properties: {
        severity: f.severity,
        verification: 'static-only',
        cwe: f.cwe,
        cvssScore: f.cvss,
        family: f.family,
        wave: f.wave,
        hndlExposed: Boolean(f.hndlExposed),
        reachable: Boolean(f.reachable),
        bridge: Boolean(f.isBridge),
      },
    });
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'CipherPunk',
            version,
            informationUri: 'https://thecrewis.here/cipherpunk',
            rules: [...rulesMap.values()],
          },
        },
        invocations: [
          {
            executionSuccessful: true,
          },
        ],
        results,
      },
    ],
  };
}

function buildCryptoMarkdown(report) {
  const defaultExpiry = new Date(Date.now() + 90 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  const reportThreshold = report.reportThreshold || DEFAULT_MIN_SEVERITY;
  const reportVerbosity = report.reportVerbosity || minSeverityToVerbosity(reportThreshold);
  const mustFixList = report.findings.filter((f) => priorityTierForSeverity(f.severity) === 'must-fix');
  const shouldFixList = report.findings.filter((f) => priorityTierForSeverity(f.severity) === 'should-fix');
  const advisoryList = report.findings.filter((f) => priorityTierForSeverity(f.severity) === 'advisory');

  const lines = [
    '# CRYPTO.md — CipherPunk Cryptographic Posture & CBOM Summary',
    '',
    `- **Generated:** ${report.generatedAt}`,
    `- **Domain Scope:** Cryptography & its usage in applications`,
    `- **Reporting Verbosity:** \`${reportVerbosity}\` (min-severity: \`${reportThreshold}\`; options: \`high-only\` | \`high-med\` [default] | \`all\`)`,
    `- **Files Scanned:** ${report.filesScanned}`,
    `- **Must Fix (\`critical\`/\`high\`):** ${mustFixList.length} | **Should Fix (\`medium\`):** ${shouldFixList.length}${advisoryList.length > 0 ? ` | **Advisory (\`low\`/\`info\`):** ${advisoryList.length}` : ''}`,
    `- **Classical Implementation Bugs (\`CP-CLS-*\`):** ${report.counts.classical}`,
    `- **PQC Readiness Findings (\`CP-PQC-*\`):** ${report.counts.pqc}`,
    `- **Mosca HNDL Risk (\`X + Y > Z\`):** \`${report.mosca.riskLevel.toUpperCase()}\` (X=${report.mosca.X_retentionYears}y [${report.mosca.X_source}], Y=${report.mosca.Y_migrationYears}y, Z_CNSA2=${report.mosca.Z_cnsa2YearsRemaining}y, Z_NIST=${report.mosca.Z_nistIr8547YearsRemaining}y)`,
    ...(!report.reachabilitySource || report.reachabilitySource === 'builtin-full-scan' || report.reachabilitySource === 'none'
      ? [`- **Coverage / Not Checked:** ${formatGraphAbsentLine(report.graphAbsentReason || 'graph-missing')}`]
      : []),
    '',
    '## Runtime & Container PQC Readiness Matrix',
    '',
    '| Runtime | Detected | Minimum PQC | Ready | Source |',
    '| --- | --- | --- | --- | --- |',
  ];

  for (const rt of report.runtimes) {
    lines.push(`| ${rt.runtime} | \`${rt.detected}\` | \`${rt.minPqc}\` | ${rt.pqcReady ? 'YES' : 'NO'} | \`${rt.source}\` |`);
  }

  const pushFindingsTable = (heading, items) => {
    lines.push('', heading, '');
    if (items.length === 0) {
      lines.push('None detected.');
      return;
    }
    lines.push('| Rule | Severity | Priority | Wave | Location | Algorithm | Remediation |');
    lines.push('| --- | --- | --- | --- | --- | --- | --- |');
    for (const f of items) {
      const label = priorityTierForSeverity(f.severity) === 'must-fix'
        ? 'Must Fix'
        : priorityTierForSeverity(f.severity) === 'should-fix'
          ? 'Should Fix'
          : 'Advisory';
      lines.push(`| \`${f.ruleId}\` | ${f.severity} | ${label} | Wave ${f.wave} | \`${f.file}:${f.line}\` | \`${f.algorithm}\` | ${f.remediation} |`);
    }
  };

  lines.push('', '## Findings Inventory (All Must-Fix & Should-Fix Findings)', '');
  if (report.findings.length === 0) {
    lines.push('No Medium, High, or Critical cryptographic issues detected.');
  } else {
    pushFindingsTable(`### Must Fix — Critical & High (${mustFixList.length})`, mustFixList);
    pushFindingsTable(`### Should Fix — Medium (${shouldFixList.length})`, shouldFixList);
    if (advisoryList.length > 0) {
      pushFindingsTable(`### Advisory — Low & Info (${advisoryList.length})`, advisoryList);
    }
  }

  if (report.handoffs && typeof report.handoffs === 'object') {
    lines.push('', buildHandoffsMarkdown(report.handoffs, { headingLevel: 2 }).trimEnd());
  }

  const exceptions = report.exceptions || { total: 0, active: 0, expired: 0, expiringSoon: 0, invalidDate: 0, items: [] };
  lines.push(
    '',
    '## Exception Register (Mandatory Expiry Dates Required)',
    '',
    'Every temporary cryptographic exception MUST specify an owner, compensating control, and ISO-8601 `expiresAt` date (maximum 90 days for classical exceptions). Expired or undated exceptions fail CI.',
    ''
  );
  if (exceptions.expired > 0 || exceptions.invalidDate > 0) {
    lines.push(
      `> [!WARNING] Exception gate failing: ${exceptions.expired} expired, ${exceptions.invalidDate} undated/invalid-date exception(s) detected.`,
      ''
    );
  }
  lines.push(
    '| Exception ID | Rule | Scope | Compensating Control | Owner | expiresAt (ISO-8601) | Status |',
    '| --- | --- | --- | --- | --- | --- | --- |'
  );
  if (Array.isArray(exceptions.items) && exceptions.items.length > 0) {
    for (const ex of exceptions.items) {
      lines.push(
        `| ${ex.id} | \`${ex.rule}\` | ${ex.scope} | ${ex.control} | ${ex.owner} | \`${ex.expiresAt || 'MISSING'}\` | ${ex.status} |`
      );
    }
  } else {
    lines.push(
      `| EX-TEMPLATE-001 | \`CP-PQC-001\` | Example legacy partner endpoint | TLS 1.3 \`X25519MLKEM768\` at edge | security-team | \`${defaultExpiry}\` | template |`
    );
  }
  lines.push('');
  return lines.join('\n');
}

function fitCompactSummaryBudget(summaryObj, maxBytes = 8192) {
  let out = { ...summaryObj };
  let raw = JSON.stringify(out);
  if (Buffer.byteLength(raw, 'utf8') <= maxBytes) return out;

  // Progressively trim topFindings, then runtimes/siblings, to guarantee <= 8 KiB compact JSON stdout
  if (Array.isArray(out.topFindings)) {
    while (out.topFindings.length > 0 && Buffer.byteLength(JSON.stringify(out), 'utf8') > maxBytes) {
      out.topFindings = out.topFindings.slice(0, Math.max(0, out.topFindings.length - 2));
      out.truncated = true;
    }
  }
  if (Array.isArray(out.runtimes)) {
    while (out.runtimes.length > 2 && Buffer.byteLength(JSON.stringify(out), 'utf8') > maxBytes) {
      out.runtimes = out.runtimes.slice(0, out.runtimes.length - 1);
      out.truncated = true;
    }
  }
  if (Array.isArray(out.siblingsDetected)) {
    while (out.siblingsDetected.length > 0 && Buffer.byteLength(JSON.stringify(out), 'utf8') > maxBytes) {
      out.siblingsDetected = out.siblingsDetected.slice(0, out.siblingsDetected.length - 1);
      out.truncated = true;
    }
  }
  if (Array.isArray(out.handoffs)) {
    while (out.handoffs.length > 0 && Buffer.byteLength(JSON.stringify(out), 'utf8') > maxBytes) {
      out.handoffs = out.handoffs.slice(0, out.handoffs.length - 1);
      out.truncated = true;
    }
  }
  return out;
}

function scanRepository(targetDir, options = {}) {
  const startMs = Date.now();
  const maxDurationMs = Number.isFinite(Number(options.maxDurationMs)) && Number(options.maxDurationMs) > 0
    ? Number(options.maxDurationMs)
    : MAX_SCAN_DURATION_MS;
  const maxTotalBytes = Number.isInteger(options.maxTotalBytes) && options.maxTotalBytes > 0
    ? options.maxTotalBytes
    : MAX_TOTAL_SCAN_BYTES;
  const maxFileBytes = Number.isInteger(options.maxFileBytes) && options.maxFileBytes > 0
    ? options.maxFileBytes
    : MAX_SCAN_FILE_BYTES;
  const maxFiles = Number.isInteger(options.maxFiles) && options.maxFiles > 0
    ? options.maxFiles
    : MAX_SCAN_FILES;
  const maxDepth = Number.isInteger(options.maxDepth) && options.maxDepth > 0
    ? options.maxDepth
    : MAX_DIR_DEPTH;
  const maxLineLength = Number.isInteger(options.maxLineLength) && options.maxLineLength > 0
    ? options.maxLineLength
    : MAX_LINE_LENGTH;
  const maxFindings = Number.isInteger(options.maxFindings) && options.maxFindings > 0
    ? options.maxFindings
    : MAX_FINDINGS;
  const deadlineMs = startMs + maxDurationMs;

  const absRoot = path.resolve(targetDir || '.');
  assertNoAncestorSymlinks(absRoot, 'scan target directory');
  const rootStat = assertNotSymlinkIfExists(absRoot, 'scan target directory');
  if (rootStat && !rootStat.isDirectory()) {
    throw new Error(`Scan target is not a directory: ${absRoot}`);
  }
  const loadedCatalog = loadCatalog({ enclave: options.enclave });
  const catalog = loadedCatalog.data;
  const siblingCtx = readSiblingContext(absRoot, options);
  const exceptions = parseCryptoExceptions(absRoot, options.nowMs);
  const scanStats = {
    skippedLargeFiles: 0,
    skippedSymlinks: 0,
    skippedBinaryFiles: 0,
    skippedMinifiedFiles: 0,
    skippedLongLines: 0,
    maxDepthHit: false,
    maxFilesHit: false,
    maxTotalBytesHit: false,
    maxFindingsHit: false,
    maxLinesHit: false,
    timeoutHit: false,
    cycleSkipped: 0,
  };
  const files = collectFiles(absRoot, { maxFiles, maxDepth, maxFileBytes, deadlineMs, stats: scanStats });

  const allFindings = [];
  let totalBytesScanned = 0;
  let filesScanned = 0;
  for (const absFile of files) {
    if (Date.now() > deadlineMs) {
      scanStats.timeoutHit = true;
      break;
    }
    if (totalBytesScanned >= maxTotalBytes) {
      scanStats.maxTotalBytesHit = true;
      break;
    }
    if (allFindings.length >= maxFindings) {
      scanStats.maxFindingsHit = true;
      break;
    }
    let text;
    try {
      text = readRegularFileBounded(absFile, maxFileBytes, absFile, absRoot);
    } catch {
      scanStats.skippedLargeFiles += 1;
      continue;
    }
    totalBytesScanned += Buffer.byteLength(text, 'utf8');
    filesScanned += 1;
    const relPath = path.relative(absRoot, absFile).split(path.sep).join('/');
    const remainingFindings = Math.max(1, maxFindings - allFindings.length);
    const fileFindings = scanFileContent(relPath, text, {
      maxLineLength,
      maxFindings: remainingFindings,
      deadlineMs,
      stats: scanStats,
    });
    const heuristicBridge = siblingCtx.bridges.size === 0 ? isStandaloneExternalBridge(relPath, text) : false;
    for (const f of fileFindings) {
      if (allFindings.length >= maxFindings) {
        scanStats.maxFindingsHit = true;
        break;
      }
      f.isBridge = siblingCtx.bridges.size > 0 ? siblingCtx.bridges.has(relPath) : heuristicBridge;
      f.reachable = siblingCtx.graphReachableFiles.size > 0
        ? siblingCtx.graphReachableFiles.has(relPath)
        : true;
      allFindings.push(f);
    }
  }

  const limitsHit = [];
  if (scanStats.timeoutHit) limitsHit.push('timeout');
  if (scanStats.maxTotalBytesHit) limitsHit.push('maxTotalBytes');
  if (scanStats.maxFilesHit) limitsHit.push('maxFiles');
  if (scanStats.maxDepthHit) limitsHit.push('maxDepth');
  if (scanStats.maxFindingsHit) limitsHit.push('maxFindings');
  if (scanStats.maxLinesHit) limitsHit.push('maxLines');
  if (scanStats.skippedLargeFiles > 0) limitsHit.push(`skippedLargeFiles:${scanStats.skippedLargeFiles}`);
  if (scanStats.skippedMinifiedFiles > 0) limitsHit.push(`skippedMinifiedFiles:${scanStats.skippedMinifiedFiles}`);
  if (scanStats.skippedLongLines > 0) limitsHit.push(`skippedLongLines:${scanStats.skippedLongLines}`);
  if (scanStats.skippedBinaryFiles > 0) limitsHit.push(`skippedBinaryFiles:${scanStats.skippedBinaryFiles}`);
  if (scanStats.cycleSkipped > 0) limitsHit.push(`cycleSkipped:${scanStats.cycleSkipped}`);

  const pref = getReportVerbosityPreference(options.env || process.env);
  let minSeverity;
  let reportVerbosity;
  if (options.minSeverity) {
    minSeverity = normalizeMinSeverity(options.minSeverity);
    reportVerbosity = minSeverityToVerbosity(minSeverity);
  } else if (options.reportVerbosity) {
    reportVerbosity = normalizeReportVerbosity(options.reportVerbosity);
    minSeverity = verbosityToMinSeverity(reportVerbosity);
  } else {
    reportVerbosity = pref.verbosity;
    minSeverity = pref.minSeverity;
  }
  const mosca = computeMoscaScore(allFindings, siblingCtx, catalog, options.currentYear || 2026);
  for (const f of allFindings) {
    if (f.family === 'pqc' && (mosca.hndlCnsaExposed || mosca.hndlNistExposed)) {
      f.hndlExposed = true;
      if (f.severity === 'medium') f.severity = 'high';
    } else {
      f.hndlExposed = false;
    }
    f.priorityTier = priorityTierForSeverity(f.severity);
  }

  // Deterministic sort: classical wave 0 first, then severity, then file, then line
  const sevRank = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  allFindings.sort((a, b) => {
    if (a.wave !== b.wave) return a.wave - b.wave;
    if (sevRank[b.severity] !== sevRank[a.severity]) return sevRank[b.severity] - sevRank[a.severity];
    if (a.file !== b.file) return a.file < b.file ? -1 : 1;
    if (a.line !== b.line) return a.line - b.line;
    return a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0;
  });

  // Default reporting threshold: include ALL Critical/High (Must Fix) and Medium (Should Fix) findings
  const filtered = filterFindingsByMinSeverity(allFindings, minSeverity);
  const reportedFindings = filtered.reported;

  const runtimes = probeRuntimeReadiness(absRoot, catalog);
  const byRule = {};
  const counts = {
    total: reportedFindings.length,
    reported: reportedFindings.length,
    mustFix: filtered.counts.mustFix,
    shouldFix: filtered.counts.shouldFix,
    excludedLowInfo: filtered.counts.excludedLowInfo,
    classical: 0,
    pqc: 0,
    critical: 0,
    high: 0,
    medium: 0,
  };
  for (const f of reportedFindings) {
    byRule[f.ruleId] = (byRule[f.ruleId] || 0) + 1;
    if (f.family === 'classical') counts.classical += 1;
    else counts.pqc += 1;
    if (counts[f.severity] !== undefined) counts[f.severity] += 1;
  }

  const ensemble = options.standalone === true
    ? { isEnsemble: false, installedPeers: ['cipherpunk'] }
    : detectCrewEnsemble('cipherpunk', absRoot, options.env || process.env);
  const installedPeers = Array.isArray(options.installedPeers)
    ? options.installedPeers
    : ensemble.installedPeers;

  const generatedAt = new Date().toISOString();
  const cbom = buildCycloneDxCbom(reportedFindings, runtimes, mosca, absRoot);
  const sarif = buildSarif210(reportedFindings);
  const handoffResult = buildCrossAgentHandoffs({
    findings: reportedFindings,
    runtimes,
    mosca,
    exceptions,
    installedPeers,
    minSeverity,
    targetDir: absRoot,
  });
  const handoffs = handoffResult.bundle;
  const handoffsMd = buildHandoffsMarkdown(handoffs);

  const fullReport = {
    generatedAt,
    reportVerbosity,
    reportThreshold: minSeverity,
    includedSeverities: filtered.includedSeverities,
    filesScanned,
    elapsedMs: Date.now() - startMs,
    counts,
    byRule,
    mosca,
    runtimes,
    exceptions,
    reachabilitySource: siblingCtx.reachabilitySource,
    ...(siblingCtx.reachabilitySource === 'builtin-full-scan' || siblingCtx.reachabilitySource === 'none'
      ? {
          graphAbsentReason:
            String((process.env && process.env.CREW_GRAPH_NAVIGATION_MODE) || '').trim().toLowerCase() === 'disabled'
              ? 'CREW_GRAPH_NAVIGATION_MODE=disabled'
              : 'graph-missing',
        }
      : {}),
    siblingsDetected: siblingCtx.siblingsDetected,
    handoffs,
    ...(limitsHit.length > 0 ? { limitsHit } : {}),
    findings: reportedFindings,
  };
  const cryptoMd = buildCryptoMarkdown(fullReport);

  const artifacts = {};
  if (options.outDir) {
    const outAbs = path.resolve(options.outDir);
    assertNoAncestorSymlinks(outAbs, 'output directory');
    assertNotSymlinkIfExists(outAbs, 'output directory');
    fs.mkdirSync(outAbs, { recursive: true });
    const cbomPath = path.join(outAbs, 'cbom.cdx.json');
    const sarifPath = path.join(outAbs, 'findings.sarif');
    const findingsJsonPath = path.join(outAbs, 'findings.json');
    const cryptoMdPath = path.join(outAbs, 'CRYPTO.md');
    const handoffsJsonPath = path.join(outAbs, 'crew-handoffs.json');
    const handoffsMdPath = path.join(outAbs, 'HANDOFFS.md');
    writeAtomicNoFollow(cbomPath, JSON.stringify(cbom, null, 2) + '\n', 'CycloneDX 1.6 CBOM', 0o644, outAbs);
    writeAtomicNoFollow(sarifPath, JSON.stringify(sarif, null, 2) + '\n', 'SARIF 2.1.0 report', 0o644, outAbs);
    writeAtomicNoFollow(
      findingsJsonPath,
      JSON.stringify({
        schemaVersion: 1,
        persona: 'cipherpunk',
        generatedAt,
        reportVerbosity,
        reportThreshold: minSeverity,
        includedSeverities: filtered.includedSeverities,
        counts,
        byRule,
        mosca,
        findings: reportedFindings,
        handoffs: handoffResult.compactHandoffs,
      }, null, 2) + '\n',
      'findings.json report',
      0o644,
      outAbs
    );
    writeAtomicNoFollow(cryptoMdPath, cryptoMd, 'CRYPTO.md report', 0o644, outAbs);
    writeAtomicNoFollow(handoffsJsonPath, JSON.stringify(handoffs, null, 2) + '\n', 'crew-handoffs.json', 0o644, outAbs);
    writeAtomicNoFollow(handoffsMdPath, handoffsMd, 'HANDOFFS.md report', 0o644, outAbs);
    artifacts.cbom = cbomPath;
    artifacts.sarif = sarifPath;
    artifacts.findingsJson = findingsJsonPath;
    artifacts.cryptoMd = cryptoMdPath;
    artifacts.handoffs = handoffsJsonPath;
    artifacts.handoffsMd = handoffsMdPath;
  }

  const toSummaryFinding = (f) => ({
    ruleId: f.ruleId,
    severity: f.severity,
    priorityTier: f.priorityTier,
    wave: f.wave,
    file: f.file,
    line: f.line,
    algorithm: f.algorithm,
    hndlExposed: f.hndlExposed,
    reachable: f.reachable,
    isBridge: f.isBridge,
  });

  const scanLimitsHit = Boolean(
    scanStats.timeoutHit || scanStats.maxTotalBytesHit || scanStats.maxFilesHit || scanStats.maxFindingsHit
  );

  const summaryBase = {
    persona: 'cipherpunk',
    wireEnvelope: '[CIPHERPUNK-CRYPTO]',
    mode: 'audit',
    enclave: Boolean(options.enclave),
    reportVerbosity,
    reportThreshold: minSeverity,
    filesScanned,
    elapsedMs: fullReport.elapsedMs,
    counts,
    byRule,
    mosca,
    runtimes,
    exceptions: {
      source: exceptions.source,
      total: exceptions.total,
      expired: exceptions.expired,
      expiringSoon: exceptions.expiringSoon,
      invalidDate: exceptions.invalidDate,
    },
    bridgeSource: siblingCtx.bridgeSource,
    reachabilitySource: siblingCtx.reachabilitySource,
    siblingsDetected: siblingCtx.siblingsDetected,
    handoffs: handoffResult.compactHandoffs,
    ...(handoffs.flashmob ? { flashmob: handoffs.flashmob } : {}),
    ...(limitsHit.length > 0 ? { limitsHit } : {}),
    artifacts,
  };

  const compactSummary = fitCompactSummaryBudget({
    ...summaryBase,
    topFindings: reportedFindings.slice(0, 20).map(toSummaryFinding),
    truncated: reportedFindings.length > 20 || scanLimitsHit,
  });

  const summary = options.skipJsonBudget
    ? {
        ...summaryBase,
        topFindings: reportedFindings.map(toSummaryFinding),
        truncated: scanLimitsHit,
      }
    : compactSummary;

  let ledgerWritten = null;
  if (options.writeStore) {
    const written = writeLedger(
      absRoot,
      { summary: compactSummary, exceptions },
      { catalogSha256: loadedCatalog.integrity.actualSha256, persona: options.persona }
    );
    ledgerWritten = written.ledger;
    artifacts.ledger = written.path;
  }

  return {
    summary,
    findings: reportedFindings,
    cbom,
    sarif,
    cryptoMd,
    handoffs,
    handoffsMd,
    mosca,
    runtimes,
    exceptions,
    ledger: ledgerWritten,
    artifacts,
  };
}

function runCbomScanCli(argv = process.argv.slice(2), env = process.env) {
  const opts = {
    target: '.',
    outDir: null,
    enclave: false,
    writeStore: false,
    standalone: false,
    retentionYears: null,
    reportVerbosity: null,
    minSeverity: null,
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
    else if (tok === '--write-store') opts.writeStore = true;
    else if (tok === '--standalone') opts.standalone = true;
    else if (tok === '--out' || tok.startsWith('--out=')) opts.outDir = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : argv[++i];
    else if (tok === '--retention-years' || tok.startsWith('--retention-years=')) opts.retentionYears = Number(tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : argv[++i]);
    else if (tok === '--verbosity' || tok.startsWith('--verbosity=') || tok === '--report-verbosity' || tok.startsWith('--report-verbosity=')) {
      opts.reportVerbosity = normalizeReportVerbosity(tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : argv[++i]);
    } else if (tok === '--min-severity' || tok.startsWith('--min-severity=')) {
      opts.minSeverity = normalizeMinSeverity(tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : argv[++i]);
    } else if (tok === '--timeout-ms' || tok.startsWith('--timeout-ms=')) opts.timeoutMs = Number(tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : argv[++i]);
    else if (!tok.startsWith('-')) positionals.push(tok);
    else throw new Error(`Unknown option for cbom-scan: ${tok}`);
  }
  if (positionals.length > 0) opts.target = positionals[0];
  const outputFormat = resolveOutputFormatFlags({ json: opts.json, toon: opts.toon, format: opts.format });
  const isToon = outputFormat === 'toon';
  const res = scanRepository(opts.target, {
    outDir: opts.outDir,
    enclave: opts.enclave,
    writeStore: opts.writeStore,
    standalone: opts.standalone,
    retentionYears: opts.retentionYears,
    reportVerbosity: opts.reportVerbosity,
    minSeverity: opts.minSeverity,
    skipJsonBudget: isToon,
    env,
    ...(Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0 ? { maxDurationMs: opts.timeoutMs } : {}),
  });
  const text = isToon
    ? capToonPayload(res.summary, MAX_TOON_OUTPUT_BYTES - 1)
    : JSON.stringify(res.summary);
  return { exitCode: 0, text, payload: res.summary };
}

if (require.main === module) {
  try {
    const res = runCbomScanCli(process.argv.slice(2), process.env);
    process.stdout.write(res.text + '\n');
    process.exit(res.exitCode);
  } catch (err) {
    process.stderr.write(`Error [${(err && err.code) || 'CLI_ERROR'}]: ${err && err.message ? err.message : String(err)}\n`);
    process.exit(1);
  }
}

module.exports = {
  RULE_CATALOG,
  stripQuotedStrings,
  hasJwtAlgConfusion,
  scanFileContent,
  scanRepository,
  buildCycloneDxCbom,
  buildSarif210,
  buildCryptoMarkdown,
  computeMoscaScore,
  probeRuntimeReadiness,
  fitCompactSummaryBudget,
  runCbomScanCli,
};
