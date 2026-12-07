'use strict';
// Cross-Agent Cryptographic Handoff Engine & Severity Reporting Policy (engine/handoffs.js).
// Zero external dependencies (Node >= 18 stdlib only).
// Default reporting policy: include ALL Critical/High (Must Fix) and Medium (Should Fix) findings.
// Routes crypto-domain findings to relevant sibling Crew agents both during Crew FlashMob runs
// and when CipherPunk runs singularly standalone, strictly censored for RT-GATE-01 parity.

const fs = require('fs');
const path = require('path');
const {
  checkCrewStoreJson,
  findSensitiveMatch,
  redactEvidence,
  sanitizeText,
} = require('../lib/censor');

const DEFAULT_MIN_SEVERITY = 'medium';
const DEFAULT_REPORT_VERBOSITY = 'high-med';
const MAX_HANDOFF_BYTES = 8192;

const REPORT_VERBOSITIES = Object.freeze(['high-only', 'high-med', 'all']);
const REPORT_VERBOSITY_ALIASES = Object.freeze({
  'high-only': 'high-only',
  high_only: 'high-only',
  highonly: 'high-only',
  high: 'high-only',
  'must-fix': 'high-only',
  mustfix: 'high-only',
  'high-med': 'high-med',
  'high/med': 'high-med',
  high_med: 'high-med',
  highmed: 'high-med',
  medium: 'high-med',
  med: 'high-med',
  default: 'high-med',
  'must-and-should': 'high-med',
  all: 'all',
  low: 'all',
  info: 'all',
  verbose: 'all',
  everything: 'all',
});
const VERBOSITY_TO_MIN_SEVERITY = Object.freeze({
  'high-only': 'high',
  'high-med': 'medium',
  all: 'all',
});
const MIN_SEVERITY_TO_VERBOSITY = Object.freeze({
  critical: 'high-only',
  high: 'high-only',
  medium: 'high-med',
  low: 'all',
  all: 'all',
});

const SEVERITY_RANK = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
});

const VALID_MIN_SEVERITIES = Object.freeze(['critical', 'high', 'medium', 'low', 'all']);
const VALID_MIN_SEVERITY_SET = new Set(VALID_MIN_SEVERITIES);

const HANDOFF_TARGET_ORDER = Object.freeze([
  'tinfoil',
  'edgelord',
  'neckbeard',
  'infrasmith',
  'propellerhead',
  'redline',
  'measureup',
  'rainmaker',
]);

const VALID_HANDOFF_TARGETS = Object.freeze(['all', ...HANDOFF_TARGET_ORDER]);
const VALID_HANDOFF_TARGET_SET = new Set(VALID_HANDOFF_TARGETS);

const TARGET_META = Object.freeze({
  tinfoil: {
    name: 'TinFoil',
    role: 'Security / AppSec / SARIF & STRIDE Threat Model',
    command: 'tinfoil ingest --in <findings.sarif>',
    purpose: 'Ingest cryptographic SARIF 2.1.0 findings into attack-graph reachability, CWE/CVSS ranking, and STRIDE threat model.',
  },
  edgelord: {
    name: 'EdgeLord',
    role: 'Adversarial QA / Exploit & Negative Test Verification',
    command: '/edgelord',
    purpose: 'Write adversarial reproducers for nonce reuse, predictable tokens, timing oracles, JWT alg confusion, downgrade paths, and cookie truncation.',
  },
  neckbeard: {
    name: 'NeckBeard',
    role: 'Core Application Implementation & Service Call Sites',
    command: '/neckbeard',
    purpose: 'Route application service call sites through CipherPunk crypto-agility boundaries and wire idempotent background re-encryption.',
  },
  infrasmith: {
    name: 'InfraSmith',
    role: 'Edge TLS, Container Runtimes & KMS/HSM Infrastructure',
    command: '/infrasmith',
    purpose: 'Enable X25519MLKEM768 hybrid TLS at ingress, upgrade non-PQC runtimes/containers, tune proxy header/MTU budgets, and schedule KMS key rotation.',
  },
  propellerhead: {
    name: 'PropellerHead',
    role: 'Architecture, ADRs & Database Schema Contracts',
    command: '/propellerhead',
    purpose: 'Author 4-wave migration ADR, { v, alg, kid } envelope contract, and widen overflowing DB VARCHAR columns to TEXT/BYTEA before Wave 2.',
  },
  redline: {
    name: 'RedLine',
    role: 'Performance, Latency, Wire-Size & Retention Budgets',
    command: '/redline',
    purpose: 'Benchmark PQC handshake/signature payload overhead (MTU/header/cookie expansion) and confirm data-retention TTLs (X) for Mosca HNDL scoring.',
  },
  measureup: {
    name: 'MeasureUp',
    role: 'Observability, Telemetry & Wave 4 Cutover Gates',
    command: '/measureup',
    purpose: 'Instrument v1_read_count, v2_read_count, v2_write_count, and tls_hybrid_kex_ratio counters gating zero-downtime Wave 4 fallback removal.',
  },
  rainmaker: {
    name: 'RainMaker',
    role: 'Compliance, Governance, Exception Expiry & Release Risk',
    command: '/rainmaker',
    purpose: 'Track CNSA 2.0 / NIST IR 8547 HNDL exposure, expired/undated CRYPTO.md exceptions, and Wave 0 classical release blockers.',
  },
});

const EDGELORD_RULES = new Set([
  'CP-CLS-002',
  'CP-CLS-003',
  'CP-CLS-004',
  'CP-CLS-006',
  'CP-CLS-007',
  'CP-PQC-006',
]);

const NECKBEARD_RULES = new Set([
  'CP-CLS-001',
  'CP-CLS-002',
  'CP-CLS-003',
  'CP-CLS-004',
  'CP-CLS-005',
  'CP-CLS-006',
  'CP-CLS-007',
  'CP-PQC-001',
  'CP-PQC-002',
  'CP-PQC-003',
  'CP-PQC-006',
]);

const INFRASMITH_RULES = new Set([
  'CP-PQC-004',
  'CP-PQC-005',
]);

const PROPELLERHEAD_RULES = new Set([
  'CP-PQC-001',
  'CP-PQC-002',
  'CP-PQC-003',
  'CP-PQC-005',
  'CP-PQC-006',
]);

function normalizeMinSeverity(raw) {
  const val = String(raw || DEFAULT_MIN_SEVERITY).trim().toLowerCase();
  if (!VALID_MIN_SEVERITY_SET.has(val)) {
    throw new Error(`Invalid minSeverity "${sanitizeText(raw, 32)}". Expected one of: ${VALID_MIN_SEVERITIES.join(', ')}`);
  }
  return val;
}

function normalizeReportVerbosity(raw) {
  const key = String(raw || '').trim().toLowerCase();
  if (!key) return DEFAULT_REPORT_VERBOSITY;
  if (Object.prototype.hasOwnProperty.call(REPORT_VERBOSITY_ALIASES, key)) {
    return REPORT_VERBOSITY_ALIASES[key];
  }
  throw new Error(`Invalid report verbosity "${sanitizeText(raw, 32)}". Expected one of: high-only, high-med (high/med), all`);
}

function tryNormalizeReportVerbosity(raw) {
  const key = String(raw || '').trim().toLowerCase();
  if (!key) return null;
  return Object.prototype.hasOwnProperty.call(REPORT_VERBOSITY_ALIASES, key)
    ? REPORT_VERBOSITY_ALIASES[key]
    : null;
}

function verbosityToMinSeverity(verbosity) {
  const norm = normalizeReportVerbosity(verbosity);
  return VERBOSITY_TO_MIN_SEVERITY[norm];
}

function minSeverityToVerbosity(minSeverity) {
  const norm = normalizeMinSeverity(minSeverity);
  return MIN_SEVERITY_TO_VERBOSITY[norm] || DEFAULT_REPORT_VERBOSITY;
}

function normalizeHandoffTarget(raw) {
  const val = String(raw || 'all').trim().toLowerCase();
  if (!VALID_HANDOFF_TARGET_SET.has(val)) {
    throw new Error(`Invalid handoff target "${sanitizeText(raw, 32)}". Expected one of: ${VALID_HANDOFF_TARGETS.join(', ')}`);
  }
  return val;
}

function priorityTierForSeverity(severity) {
  const sev = String(severity || 'medium').trim().toLowerCase();
  if (sev === 'critical' || sev === 'high') return 'must-fix';
  if (sev === 'medium') return 'should-fix';
  return 'advisory';
}

function priorityLabelForSeverity(severity) {
  const tier = priorityTierForSeverity(severity);
  if (tier === 'must-fix') return 'Must Fix';
  if (tier === 'should-fix') return 'Should Fix';
  return 'Advisory';
}

function meetsMinSeverity(severity, minSeverity = DEFAULT_MIN_SEVERITY) {
  const normMin = normalizeMinSeverity(minSeverity);
  if (normMin === 'all') return true;
  const sev = String(severity || 'medium').trim().toLowerCase();
  const rank = Object.prototype.hasOwnProperty.call(SEVERITY_RANK, sev) ? SEVERITY_RANK[sev] : 0;
  const minRank = SEVERITY_RANK[normMin];
  return rank >= minRank;
}

function filterFindingsByMinSeverity(findings, minSeverity = DEFAULT_MIN_SEVERITY) {
  const normMin = normalizeMinSeverity(minSeverity);
  const list = Array.isArray(findings) ? findings : [];
  const reported = [];
  let excludedLowInfo = 0;
  let excludedOther = 0;
  let mustFix = 0;
  let shouldFix = 0;
  let advisory = 0;

  for (const f of list) {
    if (!f || typeof f !== 'object') continue;
    const sev = String(f.severity || 'medium').trim().toLowerCase();
    const tier = priorityTierForSeverity(sev);
    if (meetsMinSeverity(sev, normMin)) {
      reported.push({
        ...f,
        priorityTier: f.priorityTier || tier,
      });
      if (tier === 'must-fix') mustFix += 1;
      else if (tier === 'should-fix') shouldFix += 1;
      else advisory += 1;
    } else if (sev === 'low' || sev === 'info') {
      excludedLowInfo += 1;
    } else {
      excludedOther += 1;
    }
  }

  return {
    minSeverity: normMin,
    includedSeverities: normMin === 'all'
      ? ['critical', 'high', 'medium', 'low', 'info']
      : Object.keys(SEVERITY_RANK).filter((s) => SEVERITY_RANK[s] >= SEVERITY_RANK[normMin]),
    reported,
    counts: {
      reported: reported.length,
      mustFix,
      shouldFix,
      advisory,
      excludedLowInfo,
      excludedTotal: excludedLowInfo + excludedOther,
    },
  };
}

function sanitizeSafeText(raw, maxLen = 180) {
  const redacted = redactEvidence(String(raw ?? '')).text;
  const cleaned = sanitizeText(redacted, maxLen);
  if (!cleaned) return '';
  return findSensitiveMatch(cleaned) ? '[redacted]' : cleaned;
}

function sanitizeSafeRelPath(raw) {
  let rel = String(raw || '').trim().replace(/\\/g, '/');
  if (!rel) return '';
  if (rel.startsWith('/') || /^[A-Za-z]:\//.test(rel)) return '';
  while (rel.startsWith('./')) rel = rel.slice(2);
  const parts = rel.split('/').filter(Boolean);
  if (parts.length === 0 || parts.some((p) => p === '..' || p === '.')) return '';
  rel = parts.join('/');
  if (findSensitiveMatch(rel)) return '';
  return sanitizeText(rel, 140);
}

function detectActiveFlashmobContext(targetDir) {
  if (!targetDir) return null;
  const absRoot = path.resolve(targetDir);
  const fmRoot = path.join(absRoot, '.crew', 'flashmob');
  try {
    const st = fs.lstatSync(fmRoot);
    if (!st.isDirectory() || st.isSymbolicLink()) return null;
    const entries = fs.readdirSync(fmRoot, { withFileTypes: true });
    const boards = [];
    for (const ent of entries) {
      if (!ent.isDirectory() || ent.isSymbolicLink()) continue;
      const boardAbs = path.join(fmRoot, ent.name, 'board.md');
      try {
        const bst = fs.lstatSync(boardAbs);
        if (bst.isFile() && !bst.isSymbolicLink()) {
          boards.push({
            name: sanitizeSafeText(ent.name, 64),
            boardRel: `.crew/flashmob/${sanitizeSafeText(ent.name, 64)}/board.md`,
            mtimeMs: bst.mtimeMs,
          });
        }
      } catch { /* ignore */ }
    }
    if (boards.length === 0) return null;
    boards.sort((a, b) => b.mtimeMs - a.mtimeMs);
    return {
      active: true,
      name: boards[0].name,
      boardRel: boards[0].boardRel,
    };
  } catch {
    return null;
  }
}

function toSafeFindingRef(f) {
  return {
    ruleId: sanitizeSafeText(f.ruleId || 'CP-WIRE', 32),
    severity: String(f.severity || 'medium').toLowerCase(),
    priorityTier: priorityTierForSeverity(f.severity),
    wave: Number.isInteger(f.wave) ? f.wave : 1,
    file: sanitizeSafeRelPath(f.file || ''),
    line: Number.isInteger(Number(f.line)) && Number(f.line) > 0 ? Number(f.line) : 0,
    algorithm: sanitizeSafeText(f.algorithm || '', 48),
    title: sanitizeSafeText(f.title || '', 120),
    remediation: sanitizeSafeText(f.remediation || '', 180),
  };
}

function buildCrossAgentHandoffs({
  findings = [],
  wireBudget = null,
  runtimes = [],
  mosca = null,
  exceptions = null,
  installedPeers = [],
  target = 'all',
  minSeverity = DEFAULT_MIN_SEVERITY,
  artifacts = {},
  targetDir = null,
  flashmobContext = undefined,
} = {}) {
  const normTarget = normalizeHandoffTarget(target);
  const filtered = filterFindingsByMinSeverity(findings, minSeverity);
  const activeFindings = filtered.reported;
  const peerSet = new Set(Array.isArray(installedPeers) ? installedPeers.map((p) => String(p).toLowerCase()) : []);
  const activeFm = flashmobContext !== undefined && flashmobContext !== null
    ? flashmobContext
    : detectActiveFlashmobContext(targetDir);

  const buckets = Object.create(null);
  for (const id of HANDOFF_TARGET_ORDER) {
    buckets[id] = {
      target: id,
      name: TARGET_META[id].name,
      role: TARGET_META[id].role,
      installed: peerSet.has(id),
      purpose: TARGET_META[id].purpose,
      followUpCommand: TARGET_META[id].command,
      mustFix: 0,
      shouldFix: 0,
      advisory: 0,
      rules: new Set(),
      files: new Set(),
      items: [],
      signals: [],
    };
  }

  const pushItem = (targetId, ref) => {
    const b = buckets[targetId];
    if (!b) return;
    b.items.push(ref);
    if (ref.priorityTier === 'must-fix') b.mustFix += 1;
    else if (ref.priorityTier === 'should-fix') b.shouldFix += 1;
    else b.advisory += 1;
    if (ref.ruleId) b.rules.add(ref.ruleId);
    if (ref.file) b.files.add(ref.file);
  };

  const pushSignal = (targetId, severity, ruleId, summary, file = '', line = 0) => {
    if (!meetsMinSeverity(severity, filtered.minSeverity)) return;
    const tier = priorityTierForSeverity(severity);
    const b = buckets[targetId];
    if (!b) return;
    const ref = {
      ruleId: sanitizeSafeText(ruleId, 32),
      severity: String(severity).toLowerCase(),
      priorityTier: tier,
      wave: tier === 'must-fix' ? 1 : 2,
      file: sanitizeSafeRelPath(file),
      line: Number.isInteger(Number(line)) && Number(line) > 0 ? Number(line) : 0,
      algorithm: '',
      title: sanitizeSafeText(summary, 140),
      remediation: '',
    };
    b.signals.push(sanitizeSafeText(summary, 160));
    pushItem(targetId, ref);
  };

  // 1. Route code/config cryptographic findings
  for (const raw of activeFindings) {
    const ref = toSafeFindingRef(raw);
    pushItem('tinfoil', ref);
    if (EDGELORD_RULES.has(ref.ruleId)) pushItem('edgelord', ref);
    if (NECKBEARD_RULES.has(ref.ruleId)) pushItem('neckbeard', ref);
    if (INFRASMITH_RULES.has(ref.ruleId)) pushItem('infrasmith', ref);
    if (PROPELLERHEAD_RULES.has(ref.ruleId)) pushItem('propellerhead', ref);
    if (raw.family === 'pqc') pushItem('measureup', ref);
    if (ref.priorityTier === 'must-fix' && raw.family === 'classical') {
      pushItem('rainmaker', ref);
    }
  }

  // 2. Route runtime/container PQC readiness gaps -> InfraSmith & MeasureUp
  for (const rt of Array.isArray(runtimes) ? runtimes : []) {
    if (!rt || rt.pqcReady) continue;
    const msg = `Runtime ${rt.runtime} (${rt.detected}) below PQC baseline ${rt.minPqc}`;
    pushSignal('infrasmith', 'medium', 'CP-RT-001', msg, rt.source || '', 0);
  }

  // 3. Route wire-budget overflows -> PropellerHead, InfraSmith, RedLine, EdgeLord, NeckBeard
  if (wireBudget && typeof wireBudget === 'object') {
    const colOverflows = Array.isArray(wireBudget.columnOverflows) ? wireBudget.columnOverflows : [];
    for (const col of colOverflows) {
      const msg = `DB column ${col.column} VARCHAR(${col.declaredChars}) overflows ${col.referenceAlgorithm} (needs >= ${col.requiredChars} chars)`;
      pushSignal('propellerhead', 'high', 'CP-WIRE-DB', msg, col.file || '', col.line || 0);
      pushSignal('neckbeard', 'high', 'CP-WIRE-DB', msg, col.file || '', col.line || 0);
    }
    const ov = wireBudget.summary && wireBudget.summary.overflows ? wireBudget.summary.overflows : {};
    if (Array.isArray(ov.cookie) && ov.cookie.length > 0) {
      const msg = `Browser cookie 4 KiB overflow for ${ov.cookie.join(', ')} — switch browser sessions to opaque handles`;
      pushSignal('edgelord', 'high', 'CP-WIRE-COOKIE', msg);
      pushSignal('neckbeard', 'high', 'CP-WIRE-COOKIE', msg);
      pushSignal('redline', 'high', 'CP-WIRE-COOKIE', msg);
    }
    if (Array.isArray(ov.header) && ov.header.length > 0) {
      const msg = `HTTP 8 KiB header overflow for ${ov.header.join(', ')} — verify ingress/proxy header buffer limits`;
      pushSignal('infrasmith', 'high', 'CP-WIRE-HEADER', msg);
      pushSignal('redline', 'high', 'CP-WIRE-HEADER', msg);
    }
    if (Array.isArray(ov.mtuFragmented) && ov.mtuFragmented.length > 0) {
      const msg = `QUIC/TLS 1200B MTU fragmentation expected for ${ov.mtuFragmented.join(', ')} — benchmark handshake latency`;
      pushSignal('infrasmith', 'medium', 'CP-WIRE-MTU', msg);
      pushSignal('redline', 'medium', 'CP-WIRE-MTU', msg);
    }
  }

  // 4. Route Mosca HNDL & retention horizon gaps -> RainMaker, RedLine, MeasureUp
  if (mosca && typeof mosca === 'object') {
    if (mosca.hndlNistExposed || mosca.hndlCnsaExposed) {
      const sev = mosca.hndlNistExposed ? 'critical' : 'high';
      const msg = `Mosca HNDL exposure (${String(mosca.riskLevel || '').toUpperCase()}): X(${mosca.X_retentionYears}y)+Y(${mosca.Y_migrationYears}y) exceeds CNSA2/NIST deadline`;
      pushSignal('rainmaker', sev, 'CP-HNDL-001', msg);
      pushSignal('measureup', 'medium', 'CP-HNDL-001', `Track v1/v2 cutover telemetry to close HNDL window (${mosca.sumXY}y)`);
    }
    if (mosca.X_source === 'default' && activeFindings.some((f) => f.family === 'pqc')) {
      pushSignal('redline', 'medium', 'CP-MOSCA-TTL', 'Retention horizon X defaulted to 7y — confirm data retention TTLs in .redline.json');
    }
  }

  // 5. Route CRYPTO.md exception register gate failures -> RainMaker
  if (exceptions && typeof exceptions === 'object') {
    if ((exceptions.expired || 0) > 0 || (exceptions.invalidDate || 0) > 0) {
      const msg = `CRYPTO.md exception gate failing: ${exceptions.expired || 0} expired, ${exceptions.invalidDate || 0} undated/invalid-date`;
      pushSignal('rainmaker', 'high', 'CP-EX-001', msg, exceptions.source || 'CRYPTO.md', 0);
    } else if ((exceptions.expiringSoon || 0) > 0) {
      const msg = `CRYPTO.md has ${exceptions.expiringSoon} exception(s) expiring within 14 days`;
      pushSignal('rainmaker', 'medium', 'CP-EX-002', msg, exceptions.source || 'CRYPTO.md', 0);
    }
  }

  // Finalize only targets that have actionable items, filtered by requested target
  const targets = [];
  for (const id of HANDOFF_TARGET_ORDER) {
    if (normTarget !== 'all' && id !== normTarget) continue;
    const b = buckets[id];
    if (b.items.length === 0) continue;
    targets.push({
      target: b.target,
      name: b.name,
      role: b.role,
      installed: b.installed,
      mustFix: b.mustFix,
      shouldFix: b.shouldFix,
      ...(b.advisory > 0 ? { advisory: b.advisory } : {}),
      totalItems: b.items.length,
      rules: [...b.rules].sort(),
      files: [...b.files].sort(),
      purpose: b.purpose,
      followUpCommand: b.followUpCommand,
      items: b.items,
    });
  }

  const safeArtifacts = {};
  for (const [k, v] of Object.entries(artifacts || {})) {
    if (typeof v === 'string' && v.trim()) {
      const rel = sanitizeSafeRelPath(path.basename(v));
      if (rel) safeArtifacts[k] = rel;
    }
  }

  const compactHandoffs = targets.map((t) => ({
    target: t.target,
    installed: t.installed,
    mustFix: t.mustFix,
    shouldFix: t.shouldFix,
    rules: t.rules,
  }));

  const bundle = {
    schemaVersion: 1,
    persona: 'cipherpunk',
    wireEnvelope: '[CIPHERPUNK-CRYPTO]',
    scope: 'cryptography-and-application-usage',
    reportVerbosity: minSeverityToVerbosity(filtered.minSeverity),
    minSeverity: filtered.minSeverity,
    includedSeverities: filtered.includedSeverities,
    targetFilter: normTarget,
    executionContext: activeFm ? 'flashmob' : (peerSet.size > 1 ? 'ensemble' : 'standalone'),
    ...(activeFm ? { flashmob: activeFm } : {}),
    counts: filtered.counts,
    artifacts: safeArtifacts,
    targets,
  };

  const violation = checkCrewStoreJson(bundle);
  if (violation) {
    throw new Error(`Refusing to emit uncensored CipherPunk handoff bundle: ${violation}`);
  }

  return {
    bundle,
    compactHandoffs,
    filterSummary: filtered,
  };
}

function buildHandoffsMarkdown(bundle, { headingLevel = 1 } = {}) {
  const h = '#'.repeat(Math.max(1, Math.min(3, headingLevel)));
  const sub = '#'.repeat(Math.max(2, Math.min(4, headingLevel + 1)));
  const verbosityLabel = bundle.reportVerbosity || minSeverityToVerbosity(bundle.minSeverity);
  const lines = [
    `${h} Cross-Agent Cryptographic Handoffs`,
    '',
    `- **Scope:** Cryptography & application usage (CipherPunk owns crypto boundaries/primitives/envelopes/KAT; relevant downstream impact is handed off to sibling Crew agents).`,
    `- **Reporting Verbosity:** \`${verbosityLabel}\` (min-severity: \`${bundle.minSeverity}\`; options: \`high-only\` | \`high-med\` [default] | \`all\`).`,
    `- **Execution Context:** \`${bundle.executionContext}\`${bundle.flashmob ? ` (active board: \`${bundle.flashmob.boardRel}\`)` : ''}`,
    '',
  ];

  if (!Array.isArray(bundle.targets) || bundle.targets.length === 0) {
    lines.push('No Medium/High/Critical cryptographic findings require cross-agent handoff.', '');
    return lines.join('\n');
  }

  lines.push(
    '| Target Agent | Installed | Must Fix | Should Fix | Rules / Signals | Handoff Purpose | Follow-Up |',
    '| --- | --- | ---: | ---: | --- | --- | --- |'
  );
  for (const t of bundle.targets) {
    lines.push(
      `| **${t.name}** (\`${t.target}\`) | ${t.installed ? 'yes' : 'no (standalone)'} | ${t.mustFix} | ${t.shouldFix} | ${t.rules.map((r) => `\`${r}\``).join(', ')} | ${t.purpose} | \`${t.followUpCommand}\` |`
    );
  }

  lines.push('', `${sub} Crew Wire / FlashMob Board Handoff Lines`, '');
  for (const t of bundle.targets) {
    const filePreview = t.files.slice(0, 5).map((f) => `\`${f}\``).join(', ') || 'repo-wide';
    lines.push(
      `- \`[CREW-SYNC] cipherpunk -> ${t.target}\`: ${t.mustFix} Must-Fix, ${t.shouldFix} Should-Fix (${t.rules.join(', ')}) across ${filePreview} — ${t.purpose}`
    );
  }
  lines.push('');
  return lines.join('\n');
}

function fitHandoffBriefBudget(bundle, maxBytes = MAX_HANDOFF_BYTES) {
  const rawBytes = (obj) => Buffer.byteLength(JSON.stringify(obj), 'utf8');
  if (rawBytes(bundle) <= maxBytes) return bundle;

  // Binary search max items per target so every relevant sibling agent remains represented within <= 8 KiB
  const maxLen = bundle.targets.reduce((m, t) => Math.max(m, t.items.length), 0);
  const makeTrimmed = (perTargetCap) => ({
    ...bundle,
    truncated: true,
    targets: bundle.targets.map((t) => ({
      ...t,
      items: t.items.slice(0, perTargetCap),
      truncatedItems: Math.max(0, t.items.length - perTargetCap),
    })),
  });

  let lo = 0;
  let hi = maxLen;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (rawBytes(makeTrimmed(mid)) <= maxBytes) lo = mid;
    else hi = mid - 1;
  }
  let out = makeTrimmed(lo);
  if (rawBytes(out) <= maxBytes) return out;

  // Fallback: drop file arrays if still over cap
  out = {
    ...out,
    targets: out.targets.map(({ files, items, ...rest }) => ({
      ...rest,
      fileCount: Array.isArray(files) ? files.length : 0,
      truncatedItems: rest.totalItems,
    })),
  };
  return out;
}

module.exports = {
  DEFAULT_MIN_SEVERITY,
  DEFAULT_REPORT_VERBOSITY,
  REPORT_VERBOSITIES,
  VERBOSITY_TO_MIN_SEVERITY,
  MIN_SEVERITY_TO_VERBOSITY,
  MAX_HANDOFF_BYTES,
  SEVERITY_RANK,
  VALID_MIN_SEVERITIES,
  HANDOFF_TARGET_ORDER,
  VALID_HANDOFF_TARGETS,
  TARGET_META,
  normalizeMinSeverity,
  normalizeReportVerbosity,
  tryNormalizeReportVerbosity,
  verbosityToMinSeverity,
  minSeverityToVerbosity,
  normalizeHandoffTarget,
  priorityTierForSeverity,
  priorityLabelForSeverity,
  meetsMinSeverity,
  filterFindingsByMinSeverity,
  detectActiveFlashmobContext,
  buildCrossAgentHandoffs,
  buildHandoffsMarkdown,
  fitHandoffBriefBudget,
};
