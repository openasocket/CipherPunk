'use strict';
// Zero-Downtime 4-Wave PQC Migration Planner + CrewFlashMob plan.json Emitter (engine/migration-planner.js).
// Zero runtime dependencies. Produces strict Wave 0 -> Wave 1 -> Wave 2 -> Wave 3 -> Wave 4 DAG
// and CrewFlashMob-compatible planFlashmob() request payloads with disjoint writer slices.

const fs = require('fs');
const path = require('path');
const { scanRepository } = require('./cbom-scan');
const { simulateWireBudget } = require('./wire-budget');
const {
  normalizeMinSeverity,
  normalizeReportVerbosity,
  verbosityToMinSeverity,
  minSeverityToVerbosity,
  buildCrossAgentHandoffs,
  buildHandoffsMarkdown,
} = require('./handoffs');
const { getReportVerbosityPreference } = require('./memory');
const { detectCrewEnsemble } = require('../hooks/ensemble');
const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const {
  MAX_TOON_OUTPUT_BYTES,
  ToonFormatError,
  capToonPayload,
  parseOutputFormatFlag,
  resolveOutputFormatFlags,
} = require('./toon-format');

const VALID_FLASHMOB_HOSTS = new Set([
  'antigravity',
  'claude',
  'codex',
  'cursor',
  'grok',
  'gemini',
  'copilot',
  'pi',
  'opencode',
  'crew',
]);

function sanitizeSlug(raw, fallback = 'pqc-migration') {
  const cleaned = String(raw || '')
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/-{2,}/g, '-')
    .replace(/^-+/, '')
    .replace(/(?<!-)-+$/, '')
    .slice(0, 44);
  if (cleaned.length >= 2 && /^[a-z][a-z0-9-]*[a-z0-9]$/.test(cleaned)) {
    return cleaned;
  }
  return fallback;
}

function buildMigrationWaves(auditResult, wireBudget, options = {}) {
  const clsCount = auditResult.summary.counts.classical;
  const pqcCount = auditResult.summary.counts.pqc;
  const colOverflows = wireBudget.columnOverflows.length;

  const installedPeers = new Set(
    Array.isArray(options.installedPeers) && options.installedPeers.length > 0
      ? options.installedPeers
      : ['cipherpunk']
  );
  const standalone = options.standalone === true || (installedPeers.size === 1 && installedPeers.has('cipherpunk'));
  const pickOwners = (preferred) => {
    if (standalone) return ['cipherpunk'];
    const present = preferred.filter((id) => id === 'cipherpunk' || installedPeers.has(id));
    return present.length > 0 ? present : ['cipherpunk'];
  };
  const hasMeasureUp = !standalone && installedPeers.has('measureup');
  const hasEdgeLord = !standalone && installedPeers.has('edgelord');
  const telemetryOwner = hasMeasureUp ? 'MeasureUp telemetry' : 'application telemetry (OpenTelemetry / Prometheus / structured counters)';

  return [
    {
      id: 'wave-0',
      order: 0,
      name: 'Classical Defect Remediation & Legacy Key Freeze',
      dependsOn: [],
      owners: pickOwners(['cipherpunk', 'neckbeard']),
      blockingFindings: clsCount,
      tasks: [
        'Eliminate all CP-CLS-* findings (AES-ECB, static GCM nonces, non-CSPRNG tokens, non-constant-time MACs, weak KDFs, JWT alg confusion, unsafe hybrid combiners).',
        'Add CI lint gate blocking any new classical RSA/ECDSA key generation or un-versioned ciphertext serialization.',
        'Record any temporary exceptions in CRYPTO.md with mandatory <= 90-day ISO-8601 expiresAt dates.',
      ],
      exitCriteria: [
        'CP-CLS-* count == 0 across repository',
        'KAT & constant-time verification suite passes (node engine/cli.js kat)',
      ],
      rollback: 'Revert individual defect commits via feature flag; never re-enable alg:none or static nonces.',
    },
    {
      id: 'wave-1',
      order: 1,
      name: 'Single Crypto-Agility Boundary & { v, alg, kid } Envelope',
      dependsOn: ['wave-0'],
      owners: pickOwners(['cipherpunk', 'propellerhead', 'neckbeard']),
      blockingFindings: pqcCount,
      tasks: [
        'Consolidate scattered crypto call sites behind a single crypto-agility boundary module using platform-native / vetted libraries.',
        'Adopt versioned ciphertext/token envelope { v, alg, kid, nonce, ct, tag } with strict algorithm allowlist dispatch.',
        colOverflows > 0
          ? `Widen ${colOverflows} overflowing DB VARCHAR columns to TEXT/BYTEA before dual-write rollout.`
          : 'Confirm DB schema and HTTP cookie/header budgets accommodate ML-KEM-768/X-Wing and opaque session handles.',
      ],
      exitCriteria: [
        'All encrypt/decrypt/sign/verify callers route through the versioned boundary module',
        'Wire-budget simulation reports zero unmitigated cookie/header/DB overflows',
      ],
      rollback: 'Keep v1 envelope codec active; route reads/writes through v1 compatibility adapter.',
    },
    {
      id: 'wave-2',
      order: 2,
      name: 'PQ-Hybrid Edge TLS & Dual-Read / Dual-Verify',
      dependsOn: ['wave-1'],
      owners: pickOwners(['cipherpunk', 'infrasmith', 'edgelord']),
      tasks: [
        'Enable TLS 1.3 hybrid key exchange (X25519MLKEM768) at edge ingress/load balancers and verify via attested TLS probe.',
        'Upgrade non-ready container/runtime images to PQC-capable baselines (OpenSSL 3.5+, Go 1.24+, Node 24.7+, JDK 24+, .NET 10).',
        'Deploy dual-read / dual-verify support so every consumer decodes both v1 classical and v2 PQ-hybrid envelopes.',
      ],
      exitCriteria: [
        'Edge TLS negotiates X25519MLKEM768 with verified classical fallback',
        'Dual-read compatibility tests pass across v1 and v2 envelopes',
        hasEdgeLord
          ? 'EdgeLord + CipherPunk adversarial checks confirm downgrade attempts are rejected'
          : 'CipherPunk KAT and negative downgrade tests confirm downgrade attempts are rejected',
      ],
      rollback: 'Remove X25519MLKEM768 preference from ingress TLS group list; dual-read consumers remain backward compatible.',
    },
    {
      id: 'wave-3',
      order: 3,
      name: 'PQ-Hybrid Write Cutover & Idempotent Re-Encryption',
      dependsOn: ['wave-2'],
      owners: pickOwners(['cipherpunk', 'neckbeard', 'infrasmith']),
      tasks: [
        'Flip envelope writer flag to emit v2 PQ-hybrid ciphertexts/signatures (X-Wing / ML-KEM-768 + ML-DSA-65 where budgeted).',
        'Run resumable, idempotent background re-encryption job migrating stored v1 records to v2 with checksum/tag verification.',
        `Emit envelope version counters (v1_read_count, v2_read_count, v2_write_count) to ${telemetryOwner}.`,
      ],
      exitCriteria: [
        '100% of new writes emit v2 PQ-hybrid envelopes',
        'Background re-encryption backlog reaches 0 v1 records in active retention window',
      ],
      rollback: 'Flip writer flag back to v1; Wave 2 dual-read continues decrypting already-written v2 records seamlessly.',
    },
    {
      id: 'wave-4',
      order: 4,
      name: hasMeasureUp
        ? 'MeasureUp Telemetry-Gated Classical Fallback Removal'
        : 'Telemetry-Gated Classical Fallback Removal',
      dependsOn: ['wave-3'],
      owners: pickOwners(['cipherpunk', 'measureup', 'edgelord']),
      tasks: [
        `Verify ${telemetryOwner} shows 0 v1 classical reads/verifications over a full key-rotation soak window (>= 14 days).`,
        'Disable legacy classical write/verify paths and retire classical KMS/HSM keys per CNSA 2.0 / NIST IR 8547 schedule.',
        'Archive final CycloneDX 1.6 CBOM, SARIF 2.1.0, and KAT verification receipt.',
      ],
      exitCriteria: [
        `${hasMeasureUp ? 'MeasureUp' : 'Envelope telemetry'} reports v1_read_count == 0 for soak window`,
        'Downgrade tests confirm v1 classical envelopes are rejected after cutover',
      ],
      rollback: 'Re-enable v1 read-only fallback flag for emergency historical recovery without changing v2 writers.',
    },
  ];
}

function buildFlashmobRequest(options = {}) {
  const host = VALID_FLASHMOB_HOSTS.has(options.host) ? options.host : 'antigravity';
  const name = sanitizeSlug(options.flashmobName || 'cipherpunk-pqc-migration', 'cipherpunk-pqc-migration');
  const useOfficialCryptoLane = options.officialCryptoLane !== false;
  const handoffIndex = new Map();
  if (options.handoffs && Array.isArray(options.handoffs.targets)) {
    for (const t of options.handoffs.targets) {
      handoffIndex.set(t.target, t);
    }
  }
  const suffixFor = (id) => {
    const h = handoffIndex.get(id);
    if (!h) return '';
    return ` Handoff: ${h.mustFix} Must-Fix, ${h.shouldFix} Should-Fix (${h.rules.slice(0, 6).join(', ')}).`;
  };
  const extraPeers = ['tinfoil', 'redline', 'rainmaker']
    .map((id) => handoffIndex.get(id))
    .filter(Boolean)
    .map((h) => `${h.target}(${h.mustFix}M/${h.shouldFix}S)`);
  const extraNote = extraPeers.length > 0
    ? ` Publish crew-handoffs.json & findings.sarif for ${extraPeers.join(', ')}.`
    : '';

  const cryptoSlice = useOfficialCryptoLane
    ? {
        id: 'cipherpunk',
        lane: 'crypto',
        summary: `Implement crypto-agility boundary, {v,alg,kid} envelopes, hybrid KEM/DSA wrappers, and KAT checks.${extraNote}`,
        owns: ['src/crypto'],
        writes: true,
        doneWhen: 'Crypto boundary passes KAT, tamper, downgrade, and dual-read tests with zero CP-CLS findings and handoffs published.',
      }
    : {
        id: 'cipherpunk',
        persona: {
          id: 'cipherpunk',
          name: 'CipherPunk',
          basis: 'neckbeard',
          role: 'implement',
        },
        summary: `Crypto lane: implement crypto-agility boundary, {v,alg,kid} envelopes, hybrid KEM/DSA wrappers, and KAT checks.${extraNote}`,
        owns: ['src/crypto'],
        writes: true,
        doneWhen: 'Crypto boundary passes KAT, tamper, downgrade, and dual-read tests with zero CP-CLS findings and handoffs published.',
      };

  return {
    name,
    host,
    slices: [
      cryptoSlice,
      {
        id: 'propellerhead',
        lane: 'decompose',
        summary: `Author 4-wave PQC migration ADR, envelope schema contract, and DB column widening plan.${suffixFor('propellerhead')}`,
        owns: ['docs/crypto-migration'],
        writes: true,
        doneWhen: 'Migration ADR and schema version contract are documented with rollback criteria.',
      },
      {
        id: 'neckbeard',
        lane: 'implement',
        summary: `Adopt crypto-agility boundary across application services and wire idempotent background re-encryption.${suffixFor('neckbeard')}`,
        owns: ['src/services'],
        writes: true,
        doneWhen: 'All application callers use the versioned crypto boundary and dual-read tests pass.',
      },
      {
        id: 'infrasmith',
        lane: 'infra',
        summary: `Enable X25519MLKEM768 hybrid TLS at ingress, upgrade container runtimes, and provision KMS key routing.${suffixFor('infrasmith')}`,
        owns: ['infra/tls'],
        writes: true,
        doneWhen: 'Ingress negotiates X25519MLKEM768 and container images meet PQC runtime matrix.',
      },
      {
        id: 'edgelord',
        lane: 'audit',
        summary: `Adversarially verify classical bug fixes, downgrade rejection, and hybrid combiner transcript binding.${suffixFor('edgelord')}`,
        owns: ['src/crypto', 'src/services', 'infra/tls'],
        writes: false,
        doneWhen: 'Zero bypasses remain on downgrade, tamper, or un-versioned ciphertext paths.',
      },
      {
        id: 'measureup',
        lane: 'metrics',
        summary: `Instrument v1/v2 envelope read/write telemetry and handshake latency SLOs gating Wave 4 fallback removal.${suffixFor('measureup')}`,
        owns: ['telemetry/crypto'],
        writes: true,
        doneWhen: 'Envelope version counters and Wave 4 zero-v1-read alert gates are wired and verified.',
      },
    ],
  };
}

function generateMigrationPlan(targetDir = '.', options = {}) {
  const startMs = Date.now();
  const totalBudgetMs = Number.isFinite(Number(options.maxDurationMs)) && Number(options.maxDurationMs) > 0
    ? Number(options.maxDurationMs)
    : 30000;
  const deadlineMs = startMs + totalBudgetMs;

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
  const auditBudgetMs = Math.max(1, Math.min(totalBudgetMs, Math.floor(totalBudgetMs * 0.75) || totalBudgetMs));
  const auditResult = options.auditResult || scanRepository(targetDir, {
    enclave: options.enclave,
    retentionYears: options.retentionYears,
    minSeverity,
    reportVerbosity,
    standalone: options.standalone,
    installedPeers: options.installedPeers,
    env: options.env,
    maxDurationMs: auditBudgetMs,
    ...(options.maxFiles ? { maxFiles: options.maxFiles } : {}),
    ...(options.maxDepth ? { maxDepth: options.maxDepth } : {}),
    ...(options.maxTotalBytes ? { maxTotalBytes: options.maxTotalBytes } : {}),
  });

  const remainingMs = Math.max(1, deadlineMs - Date.now());
  const wireBudget = options.wireBudget || simulateWireBudget(
    Date.now() < deadlineMs ? targetDir : null,
    {
      enclave: options.enclave,
      standalone: options.standalone,
      installedPeers: options.installedPeers,
      skipJsonBudget: Boolean(options.skipJsonBudget),
      env: options.env,
      maxDurationMs: remainingMs,
      ...(options.maxFiles ? { maxFiles: options.maxFiles } : {}),
      ...(options.maxDepth ? { maxDepth: options.maxDepth } : {}),
      ...(options.maxTotalBytes ? { maxTotalBytes: options.maxTotalBytes } : {}),
    }
  );
  const ensemble = options.standalone === true
    ? { isEnsemble: false, installedPeers: ['cipherpunk'] }
    : detectCrewEnsemble('cipherpunk', path.resolve(targetDir || '.'), options.env || process.env);
  const installedPeers = Array.isArray(options.installedPeers)
    ? options.installedPeers
    : ensemble.installedPeers;
  const standalone = options.standalone === true || installedPeers.length <= 1;

  const handoffResult = buildCrossAgentHandoffs({
    findings: auditResult.findings || [],
    wireBudget,
    runtimes: auditResult.runtimes || [],
    mosca: auditResult.mosca,
    exceptions: auditResult.exceptions,
    installedPeers,
    minSeverity,
    targetDir: path.resolve(targetDir || '.'),
  });
  const handoffs = handoffResult.bundle;
  const handoffsMd = buildHandoffsMarkdown(handoffs);

  const waves = buildMigrationWaves(auditResult, wireBudget, { standalone, installedPeers });
  const flashmob = options.emitFlashmob ? buildFlashmobRequest({ ...options, handoffs }) : null;
  const limitsHit = [
    ...(Array.isArray(auditResult.summary && auditResult.summary.limitsHit) ? auditResult.summary.limitsHit.map((s) => `audit:${s}`) : []),
    ...(Array.isArray(wireBudget.limitsHit) ? wireBudget.limitsHit.map((s) => `wire:${s}`) : []),
    ...(Date.now() >= deadlineMs ? ['plan:timeout'] : []),
  ];

  const artifacts = {};
  if (options.outDir) {
    const outAbs = path.resolve(options.outDir);
    assertNoAncestorSymlinks(outAbs, 'output directory');
    assertNotSymlinkIfExists(outAbs, 'output directory');
    fs.mkdirSync(outAbs, { recursive: true });
    const planPath = path.join(outAbs, 'migration-plan.json');
    const handoffsJsonPath = path.join(outAbs, 'crew-handoffs.json');
    const handoffsMdPath = path.join(outAbs, 'HANDOFFS.md');
    writeAtomicNoFollow(
      planPath,
      JSON.stringify({
        executionMode: standalone ? 'standalone' : 'ensemble',
        reportVerbosity,
        reportThreshold: minSeverity,
        installedPeers,
        waves,
        mosca: auditResult.mosca,
        wireBudget: wireBudget.summary,
        handoffs: handoffResult.compactHandoffs,
      }, null, 2) + '\n',
      'migration plan',
      0o644,
      outAbs
    );
    writeAtomicNoFollow(handoffsJsonPath, JSON.stringify(handoffs, null, 2) + '\n', 'crew-handoffs.json', 0o644, outAbs);
    writeAtomicNoFollow(handoffsMdPath, handoffsMd, 'HANDOFFS.md', 0o644, outAbs);
    artifacts.migrationPlan = planPath;
    artifacts.handoffs = handoffsJsonPath;
    artifacts.handoffsMd = handoffsMdPath;

    if (flashmob) {
      const fmPath = path.join(outAbs, 'plan.json');
      writeAtomicNoFollow(fmPath, JSON.stringify(flashmob, null, 2) + '\n', 'CrewFlashMob plan.json', 0o644, outAbs);
      artifacts.flashmobPlan = fmPath;
    }
  }

  const result = {
    persona: 'cipherpunk',
    wireEnvelope: '[CIPHERPUNK-CRYPTO]',
    mode: 'plan',
    reportVerbosity,
    reportThreshold: minSeverity,
    executionMode: standalone ? 'standalone' : 'ensemble',
    installedPeers,
    enclave: Boolean(options.enclave),
    mosca: auditResult.mosca,
    counts: auditResult.summary.counts,
    handoffs: handoffResult.compactHandoffs,
    ...(handoffs.flashmob ? { activeFlashmob: handoffs.flashmob } : {}),
    waves,
    ...(flashmob ? { flashmob } : {}),
    ...(limitsHit.length > 0 ? { limitsHit } : {}),
    ...(auditResult.summary.truncated || wireBudget.truncated ? { truncated: true } : {}),
    artifacts,
  };

  if (!options.skipJsonBudget) {
    if (Buffer.byteLength(JSON.stringify(result), 'utf8') > 8192 && result.flashmob) {
      result.flashmob = {
        name: flashmob.name,
        host: flashmob.host,
        lanes: flashmob.slices.map((s) => s.lane || (s.persona && s.persona.id) || s.id),
        sliceCount: flashmob.slices.length,
      };
      result.truncated = true;
    }
    if (Buffer.byteLength(JSON.stringify(result), 'utf8') > 8192 && Array.isArray(result.handoffs)) {
      result.handoffs = result.handoffs.map(({ target, installed, mustFix, shouldFix }) => ({
        target,
        installed,
        mustFix,
        shouldFix,
      }));
      result.truncated = true;
    }
  }

  return result;
}

function runMigrationPlannerCli(argv = process.argv.slice(2), env = process.env) {
  const opts = {
    target: '.',
    outDir: null,
    enclave: false,
    standalone: false,
    emitFlashmob: false,
    host: 'antigravity',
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
    else if (tok === '--standalone') opts.standalone = true;
    else if (tok === '--emit-flashmob') opts.emitFlashmob = true;
    else if (tok === '--host' || tok.startsWith('--host=')) opts.host = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : argv[++i];
    else if (tok === '--out' || tok.startsWith('--out=')) opts.outDir = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : argv[++i];
    else if (tok === '--retention-years' || tok.startsWith('--retention-years=')) opts.retentionYears = Number(tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : argv[++i]);
    else if (tok === '--verbosity' || tok.startsWith('--verbosity=') || tok === '--report-verbosity' || tok.startsWith('--report-verbosity=')) {
      opts.reportVerbosity = normalizeReportVerbosity(tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : argv[++i]);
    } else if (tok === '--min-severity' || tok.startsWith('--min-severity=')) {
      opts.minSeverity = normalizeMinSeverity(tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : argv[++i]);
    } else if (tok === '--timeout-ms' || tok.startsWith('--timeout-ms=')) opts.timeoutMs = Number(tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : argv[++i]);
    else if (!tok.startsWith('-')) positionals.push(tok);
    else throw new Error(`Unknown option for migration-planner: ${tok}`);
  }
  if (positionals.length > 0) opts.target = positionals[0];
  const outputFormat = resolveOutputFormatFlags({ json: opts.json, toon: opts.toon, format: opts.format });
  const isToon = outputFormat === 'toon';
  const payload = generateMigrationPlan(opts.target, {
    outDir: opts.outDir,
    enclave: opts.enclave,
    standalone: opts.standalone,
    emitFlashmob: opts.emitFlashmob,
    host: opts.host,
    retentionYears: opts.retentionYears,
    reportVerbosity: opts.reportVerbosity,
    minSeverity: opts.minSeverity,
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
    const res = runMigrationPlannerCli(process.argv.slice(2), process.env);
    process.stdout.write(res.text + '\n');
    process.exit(res.exitCode);
  } catch (err) {
    process.stderr.write(`Error [${(err && err.code) || 'CLI_ERROR'}]: ${err && err.message ? err.message : String(err)}\n`);
    process.exit(1);
  }
}

module.exports = {
  VALID_FLASHMOB_HOSTS,
  sanitizeSlug,
  buildMigrationWaves,
  buildFlashmobRequest,
  generateMigrationPlan,
  runMigrationPlannerCli,
};
