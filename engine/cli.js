#!/usr/bin/env node
'use strict';
// Unified CipherPunk CLI Router (engine/cli.js).
// Zero npm runtime dependencies (Node >= 18). Fully standalone; accelerates opportunistically with optional peers/tools.
// Enforces <= 8 KiB compact JSON stdout.

const fs = require('fs');
const path = require('path');
const { scanRepository, probeRuntimeReadiness, fitCompactSummaryBudget } = require('./cbom-scan');
const { simulateWireBudget } = require('./wire-budget');
const { generateMigrationPlan } = require('./migration-planner');
const { probeTlsEndpoint, createScopeAttestation } = require('./tls-cert-probe');
const { runKatHarness } = require('./kat-harness');
const { inspectDatasets, loadCatalog, isEnclaveMode } = require('./datasets');
const {
  parseCryptoExceptions,
  readLedger,
  writeLedger,
  diffLedgers,
  manageEnclaveMemory,
  getReportVerbosityPreference,
  setReportVerbosityPreference,
  resetReportVerbosityPreference,
} = require('./memory');
const {
  normalizeMinSeverity,
  normalizeReportVerbosity,
  verbosityToMinSeverity,
  minSeverityToVerbosity,
  normalizeHandoffTarget,
  buildCrossAgentHandoffs,
  buildHandoffsMarkdown,
  fitHandoffBriefBudget,
} = require('./handoffs');
const { detectCrewEnsemble } = require('../hooks/ensemble');
const {
  MIN_CREW_GRAPH_VERSION,
  compareSemver,
  findCrewGraphBinary,
  getCrewGraphVersion,
  getGraphOwnership,
} = require('../lib/graph-owner');
const {
  parseIntervalHours,
  updateAutoUpdateConfig,
  checkAndMaybeAutoUpdate,
  getAutoUpdateStatusSummary,
} = require('../lib/auto-update');
const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  filterWindowsPathext,
  getHomeDir,
  resolveCrewConfigDir,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const {
  MAX_TOON_OUTPUT_BYTES,
  ToonFormatError,
  capToonPayload,
  parseOutputFormatFlag,
  resolveOutputFormatFlags,
} = require('./toon-format');

const MAX_STDOUT_JSON_BYTES = 8192;

function formatHelp() {
  return [
    'CipherPunk CLI (Quantum Quint / Quantum Quinn) — Standalone Applied Crypto & PQC Readiness',
    '',
    'Usage: node engine/cli.js <command> [target] [options]',
    '',
    'Commands:',
    '  audit [dir]       Scan classical bugs (CP-CLS-*) & PQC readiness (CP-PQC-*), emit CBOM/SARIF/CRYPTO.md & handoffs',
    '  wire-budget [dir] Simulate PQC wire-size impact on cookies, headers, JWTs, DB columns, and MTU',
    '  plan [dir]        Generate 4-wave zero-downtime migration plan & cross-agent handoffs (optional --emit-flashmob)',
    '  handoff [dir]     Emit <= 8 KiB censored cross-agent handoff brief for sibling Crew personas (--target <persona|all>)',
    '  verbosity [mode]  Show or toggle reporting verbosity: high-only | high-med (default) | all | reset',
    '  probe             Attested TLS PQC group & certificate probe (--host, --port, --attestation)',
    '  attest            Create a SHA-256 signed remote TLS probe scope attestation (--human-confirmed)',
    '  kat               Run air-gapped NIST PQC catalog integrity & KAT/property verification harness',
    '  memory [action]   Manage censored .cipherpunk.json ledger, CBOM diffs, exception expiries & enclave memory',
    '  update [action]   Manage solo daily (24h) auto-update: status | config | check (defers to CrewFlashMob when present)',
    '  datasets          Inspect & verify pinned pqc-nist-catalog SHA-256 digest',
    '  doctor            Inspect standalone runtime PQC readiness, catalog health & optional accelerators',
    '',
    'Options:',
    '  --json                  Emit compact <= 8 KiB machine-readable JSON to stdout',
    '  --format <json|toon>    Output format for stdout receipt (json or compact tabular toon <= 8 KiB)',
    '  --toon                  Shorthand for --format toon (encode-only tabular stdout <= 8 KiB)',
    '  --enclave               Air-gapped mode (hard-blocks outbound network probes and auto-updates)',
    '  --out <dir|file>        Output directory for artifacts (or file path for attest)',
    '  --write-store           (audit) Atomically write strictly censored .cipherpunk.json ledger',
    '  --retention-years <n>   (audit / plan / handoff) Explicit data confidentiality horizon X for Mosca HNDL (X + Y > Z)',
    '  --verbosity <mode>      (audit / plan / handoff) Reporting verbosity: high-only | high-med (high/med, default) | all',
    '  --min-severity <level>  (audit / plan / handoff) Explicit minimum severity override: critical|high|medium|low|all',
    '  --target <persona|all>  (handoff) Target sibling persona: all|tinfoil|edgelord|neckbeard|infrasmith|propellerhead|redline|measureup|rainmaker',
    '  --timeout-ms <ms>       (audit / wire-budget / plan / handoff / update) Wall-clock scan or HTTP timeout in ms',
    '  --standalone            (plan) Force solo CipherPunk ownership across all 4 waves',
    '  --emit-flashmob         (plan) Emit optional CrewFlashMob-compatible plan.json payload',
    '  --host <host>           (probe / attest / plan --emit-flashmob) Target host or CrewFlashMob harness',
    '  --port <port>           (probe) Target TLS port (default: 443)',
    '  --attestation <file>    (probe) Signed scope attestation file for non-loopback hosts',
    '  --approved-by <name>    (attest) Human approver identifier',
    '  --ttl-days <1..7>       (attest) Attestation lifetime in days (default: 7)',
    '  --human-confirmed       (attest) Explicit human confirmation flag',
    '  --key <k> --value <v>   (memory pin|edit|forget) Enclave memory note key/value',
    '  --confirm               (memory reset) Confirm clearing enclave memory',
    '  --enable|--disable|--toggle (update config) Enable, disable, or toggle solo daily auto-update',
    '  --interval-hours <1..168>   (update config) Set solo auto-update interval in hours (default: 24)',
    '  --harness <id>          (update status|check) Explicit CLI harness override',
    '  --force                 (update check) Check immediately regardless of 24h interval or disabled flag',
    '  --check-only            (update check) Check latest release without applying updates',
    '  --background            (update check) Silent background worker mode (0 stdout bytes)',
    '  --ignore-flashmob       (update check) Bypass CrewFlashMob deferral for manual solo checks',
    '  --verify                (datasets) Strictly verify catalog SHA-256 digest fail-closed',
    '  --catalog <file>        (kat / datasets) Verify custom catalog file fail-closed',
    '  -h, --help              Show help',
  ].join('\n');
}

function parseArgs(argv) {
  const args = argv.slice();
  const out = {
    command: null,
    subcommand: null,
    target: '.',
    json: false,
    toon: false,
    format: null,
    outputFormat: 'default',
    enclave: false,
    writeStore: false,
    standalone: false,
    emitFlashmob: false,
    humanConfirmed: false,
    confirm: false,
    verify: false,
    outDir: null,
    host: null,
    port: null,
    attestation: null,
    approvedBy: null,
    ttlDays: null,
    retentionYears: null,
    minSeverity: null,
    reportVerbosity: null,
    handoffTarget: 'all',
    timeoutMs: null,
    catalogPath: null,
    algorithms: null,
    key: null,
    value: null,
    enable: false,
    disable: false,
    toggle: false,
    force: false,
    checkOnly: false,
    background: false,
    ignoreFlashmob: false,
    harness: null,
    intervalHours: null,
    help: false,
  };

  const positionals = [];
  for (let i = 0; i < args.length; i += 1) {
    const tok = String(args[i]);
    if (tok === '--help' || tok === '-h') out.help = true;
    else if (tok === '--json') out.json = true;
    else if (tok === '--toon') out.toon = true;
    else if (tok === '--format' || tok.startsWith('--format=')) {
      const rawFmt = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : (i + 1 < args.length ? args[++i] : '');
      const parsedFmt = parseOutputFormatFlag(rawFmt);
      if (out.format !== null && out.format !== parsedFmt) {
        throw new ToonFormatError('CONFLICTING_OUTPUT_FORMAT', `Conflicting --format values: '${out.format}' vs '${parsedFmt}'`);
      }
      out.format = parsedFmt;
    } else if (tok === '--enclave') out.enclave = true;
    else if (tok === '--write-store') out.writeStore = true;
    else if (tok === '--standalone') out.standalone = true;
    else if (tok === '--emit-flashmob') out.emitFlashmob = true;
    else if (tok === '--human-confirmed') out.humanConfirmed = true;
    else if (tok === '--confirm') out.confirm = true;
    else if (tok === '--verify') out.verify = true;
    else if (tok === '--enable') out.enable = true;
    else if (tok === '--disable') out.disable = true;
    else if (tok === '--toggle') out.toggle = true;
    else if (tok === '--force') out.force = true;
    else if (tok === '--check-only') out.checkOnly = true;
    else if (tok === '--background') out.background = true;
    else if (tok === '--ignore-flashmob') out.ignoreFlashmob = true;
    else if (tok === '--harness' || tok.startsWith('--harness=')) {
      out.harness = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i];
    } else if (tok === '--interval-hours' || tok.startsWith('--interval-hours=')) {
      const rawHours = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i];
      out.intervalHours = parseIntervalHours(rawHours);
    } else if (tok === '--out' || tok.startsWith('--out=')) {
      out.outDir = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i];
    } else if (tok === '--host' || tok.startsWith('--host=')) {
      out.host = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i];
    } else if (tok === '--port' || tok.startsWith('--port=')) {
      out.port = Number(tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i]);
    } else if (tok === '--attestation' || tok.startsWith('--attestation=')) {
      out.attestation = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i];
    } else if (tok === '--approved-by' || tok.startsWith('--approved-by=')) {
      out.approvedBy = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i];
    } else if (tok === '--ttl-days' || tok.startsWith('--ttl-days=')) {
      out.ttlDays = Number(tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i]);
    } else if (tok === '--retention-years' || tok.startsWith('--retention-years=')) {
      out.retentionYears = Number(tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i]);
    } else if (tok === '--verbosity' || tok.startsWith('--verbosity=') || tok === '--report-verbosity' || tok.startsWith('--report-verbosity=')) {
      out.reportVerbosity = normalizeReportVerbosity(tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i]);
    } else if (tok === '--min-severity' || tok.startsWith('--min-severity=')) {
      out.minSeverity = normalizeMinSeverity(tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i]);
    } else if (tok === '--target' || tok.startsWith('--target=')) {
      out.handoffTarget = normalizeHandoffTarget(tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i]);
    } else if (tok === '--timeout-ms' || tok.startsWith('--timeout-ms=')) {
      out.timeoutMs = Number(tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i]);
    } else if (tok === '--catalog' || tok.startsWith('--catalog=')) {
      out.catalogPath = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i];
    } else if (tok === '--algorithms' || tok.startsWith('--algorithms=')) {
      const val = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i];
      out.algorithms = String(val || '').split(',').map((s) => s.trim()).filter(Boolean);
    } else if (tok === '--key' || tok.startsWith('--key=')) {
      out.key = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i];
    } else if (tok === '--value' || tok.startsWith('--value=')) {
      out.value = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i];
    } else if (!tok.startsWith('-')) {
      positionals.push(tok);
    } else {
      throw new Error(`Unknown CLI option: ${tok}`);
    }
  }

  if (positionals.length > 0) out.command = positionals[0];
  if (out.command === 'memory') {
    out.subcommand = positionals[1] || 'status';
    if (positionals[2]) out.target = positionals[2];
  } else if (out.command === 'verbosity') {
    out.subcommand = positionals[1] || 'status';
  } else if (out.command === 'update') {
    out.subcommand = positionals[1] || 'status';
  } else if (positionals.length > 1) {
    out.target = positionals[1];
  }

  out.outputFormat = resolveOutputFormatFlags({ json: out.json, toon: out.toon, format: out.format });
  return out;
}

function enforceCompactStdout(payload) {
  let obj = payload;
  let str = JSON.stringify(obj);
  if (Buffer.byteLength(str, 'utf8') <= MAX_STDOUT_JSON_BYTES) return str;
  if (obj && typeof obj === 'object' && Array.isArray(obj.topFindings)) {
    obj = fitCompactSummaryBudget(obj, MAX_STDOUT_JSON_BYTES);
    str = JSON.stringify(obj);
  }
  if (Buffer.byteLength(str, 'utf8') > MAX_STDOUT_JSON_BYTES && obj && typeof obj === 'object') {
    const slim = {
      persona: obj.persona || 'cipherpunk',
      wireEnvelope: obj.wireEnvelope || '[CIPHERPUNK-CRYPTO]',
      mode: obj.mode || 'unknown',
      summary: obj.summary || obj.counts || {},
      artifacts: obj.artifacts || {},
      truncated: true,
    };
    str = JSON.stringify(slim);
    if (Buffer.byteLength(str, 'utf8') > MAX_STDOUT_JSON_BYTES) {
      str = JSON.stringify({
        persona: slim.persona,
        wireEnvelope: slim.wireEnvelope,
        mode: slim.mode,
        truncated: true,
      });
    }
  }
  return str;
}

function probeOptionalBinary(name, env = process.env) {
  const isWin = process.platform === 'win32';
  const sep = isWin ? ';' : ':';
  const pathDirs = String((env && (env.PATH || env.Path)) || '').split(sep).filter(Boolean);
  const extraDirs = [];
  try {
    const home = getHomeDir(env);
    if (home) {
      extraDirs.push(path.join(home, '.local', 'bin'));
      extraDirs.push(path.join(home, '.cargo', 'bin'));
    }
  } catch { /* ignore */ }
  try {
    extraDirs.push(path.join(resolveCrewConfigDir(env), 'bin'));
  } catch { /* ignore */ }
  const dirs = [...new Set([...pathDirs, ...extraDirs])];
  const exts = isWin ? filterWindowsPathext(env && env.PATHEXT) : [''];
  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${name}${ext}` : name);
      try {
        const st = fs.lstatSync(candidate);
        if (st.isSymbolicLink()) {
          const target = fs.statSync(candidate);
          if (!target.isFile()) continue;
        } else if (!st.isFile()) {
          continue;
        }
        if (!isWin) fs.accessSync(candidate, fs.constants.X_OK);
        return true;
      } catch { /* next */ }
    }
  }
  return false;
}

function runDoctor(options = {}) {
  const env = options.env || process.env;
  const target = path.resolve(options.target || '.');
  const catalogLoaded = loadCatalog(options);
  const runtimes = probeRuntimeReadiness(target, catalogLoaded.data);
  const ensemble = detectCrewEnsemble('cipherpunk', target, env);
  const crewGraphBin = findCrewGraphBinary(env);
  const crewGraphVersion = crewGraphBin.found ? getCrewGraphVersion(crewGraphBin.path, { env }) : null;
  const crewGraphOutdated = Boolean(
    crewGraphVersion && compareSemver(crewGraphVersion, MIN_CREW_GRAPH_VERSION) < 0
  );
  const optionalAccelerators = {
    opensslCli: probeOptionalBinary('openssl', env),
    cbomkit: probeOptionalBinary('cbomkit', env) || probeOptionalBinary('cbomkit-theia', env),
    testssl: probeOptionalBinary('testssl', env) || probeOptionalBinary('testssl.sh', env),
    crewGraph: crewGraphBin.found,
    rustygraphify: probeOptionalBinary('rustygraphify', env),
  };

  let graphOwnership;
  try {
    const own = getGraphOwnership({ env, cwd: target });
    graphOwnership = {
      owner: own.owner,
      ownedByFlashmob: own.ownedByFlashmob,
      ownershipSource: own.ownershipSource,
      storePath: own.repoGraph.path,
      present: own.repoGraph.present,
      schema: own.repoGraph.schema,
      bootstrapCommand: own.bootstrapCommand,
      ...(crewGraphVersion ? { version: crewGraphVersion, minVersion: MIN_CREW_GRAPH_VERSION, outdated: crewGraphOutdated } : {}),
      ...(crewGraphOutdated ? { upgradeCommand: own.upgradeCommand } : {}),
      ...(own.ownedByFlashmob
        ? { delegateCommand: own.delegateCommand }
        : { soloBuildCommand: own.soloBuildCommand }),
    };
  } catch {
    graphOwnership = {
      owner: null,
      ownedByFlashmob: false,
      error: 'GRAPH_OWNER_SYMLINK_REJECTED',
    };
  }

  let autoUpdate;
  try {
    const au = getAutoUpdateStatusSummary({ env });
    autoUpdate = {
      enabled: au.enabled,
      intervalHours: au.intervalHours,
      status: au.status,
      deferredToFlashmob: au.deferredToFlashmob,
    };
  } catch {
    autoUpdate = {
      enabled: false,
      error: 'AUTO_UPDATE_SYMLINK_REJECTED',
    };
  }

  return {
    persona: 'cipherpunk',
    wireEnvelope: '[CIPHERPUNK-CRYPTO]',
    mode: 'doctor',
    executionMode: ensemble.isEnsemble ? 'ensemble' : 'standalone',
    standaloneReady: Boolean(catalogLoaded.integrity.ok),
    externalDependenciesRequired: 0,
    enclave: isEnclaveMode(options, env),
    node: process.versions.node,
    openssl: process.versions.openssl,
    catalog: {
      id: catalogLoaded.data.id,
      version: catalogLoaded.data.catalogVersion,
      sha256: catalogLoaded.integrity.actualSha256,
      verified: catalogLoaded.integrity.ok,
    },
    runtimes,
    optionalAccelerators,
    graphOwnership,
    autoUpdate,
    installedPeers: ensemble.installedPeers,
    ok: catalogLoaded.integrity.ok,
  };
}

function runMemoryCommand(opts, env) {
  const action = String(opts.subcommand || 'status').toLowerCase();
  const absTarget = path.resolve(opts.target || '.');
  const enclave = isEnclaveMode({ enclave: opts.enclave }, env);

  if (action === 'status') {
    const ledger = readLedger(absTarget);
    const exceptions = parseCryptoExceptions(absTarget);
    const mem = manageEnclaveMemory('inspect', { env });
    return {
      persona: 'cipherpunk',
      wireEnvelope: '[CIPHERPUNK-CRYPTO]',
      mode: 'memory',
      action: 'status',
      enclave,
      ledgerPresent: Boolean(ledger),
      ledger,
      exceptions: {
        source: exceptions.source,
        total: exceptions.total,
        expired: exceptions.expired,
        expiringSoon: exceptions.expiringSoon,
        invalidDate: exceptions.invalidDate,
      },
      enclaveMemoryCount: mem.count,
    };
  }

  if (action === 'sync') {
    const prev = readLedger(absTarget);
    const scan = scanRepository(absTarget, {
      enclave,
      retentionYears: opts.retentionYears,
      writeStore: true,
    });
    return {
      persona: 'cipherpunk',
      wireEnvelope: '[CIPHERPUNK-CRYPTO]',
      mode: 'memory',
      action: 'sync',
      enclave,
      ledger: scan.ledger,
      diff: diffLedgers(prev, scan.ledger),
      artifacts: scan.artifacts,
    };
  }

  if (action === 'diff') {
    const prev = readLedger(absTarget);
    const scan = scanRepository(absTarget, {
      enclave,
      retentionYears: opts.retentionYears,
    });
    const nextLedger = {
      posture: scan.summary.counts.classical > 0 || scan.summary.counts.critical > 0 ? 'fail' : (scan.summary.counts.pqc > 0 ? 'warn' : 'pass'),
      currentWave: scan.summary.counts.classical > 0 ? 'wave-0' : (scan.summary.counts.pqc > 0 ? 'wave-1' : 'wave-4'),
      counts: scan.summary.counts,
      byRule: scan.summary.byRule,
    };
    return {
      persona: 'cipherpunk',
      wireEnvelope: '[CIPHERPUNK-CRYPTO]',
      mode: 'memory',
      action: 'diff',
      enclave,
      baselinePresent: Boolean(prev),
      diff: diffLedgers(prev, nextLedger),
    };
  }

  return {
    persona: 'cipherpunk',
    wireEnvelope: '[CIPHERPUNK-CRYPTO]',
    mode: 'memory',
    enclave,
    ...manageEnclaveMemory(action, { env, key: opts.key, value: opts.value, confirm: opts.confirm }),
  };
}

async function runCli(argv = process.argv.slice(2), env = process.env) {
  const opts = parseArgs(argv);
  if (opts.help || !opts.command) {
    return { exitCode: 0, text: formatHelp() };
  }

  const enclave = isEnclaveMode({ enclave: opts.enclave }, env);
  const isToon = opts.outputFormat === 'toon';
  let payload;

  const pref = getReportVerbosityPreference(env);
  const resolvedMinSeverity = opts.minSeverity
    ? normalizeMinSeverity(opts.minSeverity)
    : (opts.reportVerbosity ? verbosityToMinSeverity(opts.reportVerbosity) : pref.minSeverity);
  const resolvedVerbosity = opts.minSeverity
    ? minSeverityToVerbosity(resolvedMinSeverity)
    : (opts.reportVerbosity || pref.verbosity);

  if (opts.command === 'audit') {
    const res = scanRepository(opts.target, {
      outDir: opts.outDir,
      enclave,
      retentionYears: opts.retentionYears,
      minSeverity: resolvedMinSeverity,
      reportVerbosity: resolvedVerbosity,
      standalone: opts.standalone,
      writeStore: opts.writeStore,
      skipJsonBudget: isToon,
      env,
      ...(Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0 ? { maxDurationMs: opts.timeoutMs } : {}),
    });
    payload = res.summary;
  } else if (opts.command === 'wire-budget') {
    payload = simulateWireBudget(opts.target, {
      algorithms: opts.algorithms,
      enclave,
      standalone: opts.standalone,
      skipJsonBudget: isToon,
      env,
      ...(Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0 ? { maxDurationMs: opts.timeoutMs } : {}),
    });
  } else if (opts.command === 'plan') {
    payload = generateMigrationPlan(opts.target, {
      outDir: opts.outDir,
      enclave,
      retentionYears: opts.retentionYears,
      minSeverity: resolvedMinSeverity,
      reportVerbosity: resolvedVerbosity,
      standalone: opts.standalone,
      emitFlashmob: opts.emitFlashmob,
      host: opts.host || 'antigravity',
      skipJsonBudget: isToon,
      ...(Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0 ? { maxDurationMs: opts.timeoutMs } : {}),
      env,
    });
  } else if (opts.command === 'handoff') {
    const absTarget = path.resolve(opts.target || '.');
    const budgetMs = Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0 ? opts.timeoutMs : 30000;
    const auditBudgetMs = Math.max(1, Math.floor(budgetMs * 0.75) || budgetMs);
    const t0 = Date.now();
    const scanRes = scanRepository(absTarget, {
      enclave,
      retentionYears: opts.retentionYears,
      minSeverity: resolvedMinSeverity,
      reportVerbosity: resolvedVerbosity,
      standalone: opts.standalone,
      env,
      maxDurationMs: auditBudgetMs,
    });
    const remMs = Math.max(1, t0 + budgetMs - Date.now());
    const wireRes = simulateWireBudget(absTarget, {
      enclave,
      standalone: opts.standalone,
      skipJsonBudget: isToon,
      env,
      maxDurationMs: remMs,
    });
    const ensemble = opts.standalone === true
      ? { isEnsemble: false, installedPeers: ['cipherpunk'] }
      : detectCrewEnsemble('cipherpunk', absTarget, env);
    const { bundle } = buildCrossAgentHandoffs({
      findings: scanRes.findings,
      wireBudget: wireRes,
      runtimes: scanRes.runtimes,
      mosca: scanRes.mosca,
      exceptions: scanRes.exceptions,
      installedPeers: ensemble.installedPeers,
      target: opts.handoffTarget,
      minSeverity: resolvedMinSeverity,
      targetDir: absTarget,
    });
    const artifacts = {};
    if (opts.outDir) {
      const outAbs = path.resolve(opts.outDir);
      assertNoAncestorSymlinks(outAbs, 'output directory');
      assertNotSymlinkIfExists(outAbs, 'output directory');
      fs.mkdirSync(outAbs, { recursive: true });
      const jsonPath = path.join(outAbs, 'crew-handoffs.json');
      const mdPath = path.join(outAbs, 'HANDOFFS.md');
      writeAtomicNoFollow(jsonPath, JSON.stringify(bundle, null, 2) + '\n', 'crew-handoffs.json', 0o644, outAbs);
      writeAtomicNoFollow(mdPath, buildHandoffsMarkdown(bundle), 'HANDOFFS.md', 0o644, outAbs);
      const relJson = path.relative(absTarget, jsonPath).split(path.sep).join('/');
      const relMd = path.relative(absTarget, mdPath).split(path.sep).join('/');
      artifacts.handoffs = relJson && !relJson.startsWith('..') && !path.isAbsolute(relJson) ? relJson : 'crew-handoffs.json';
      artifacts.handoffsMd = relMd && !relMd.startsWith('..') && !path.isAbsolute(relMd) ? relMd : 'HANDOFFS.md';
    }
    const rawHandoffPayload = {
      ...bundle,
      mode: 'handoff',
      enclave,
      ...(Object.keys(artifacts).length > 0 ? { artifacts } : {}),
    };
    payload = isToon ? rawHandoffPayload : fitHandoffBriefBudget(rawHandoffPayload, MAX_STDOUT_JSON_BYTES);
  } else if (opts.command === 'verbosity') {
    const action = String(opts.subcommand || 'status').trim().toLowerCase();
    let res;
    if (action === 'status' || action === 'get' || action === 'show') {
      res = getReportVerbosityPreference(env);
    } else if (action === 'reset' || action === 'clear') {
      res = resetReportVerbosityPreference(env);
    } else {
      res = setReportVerbosityPreference(action, env);
    }
    payload = {
      persona: 'cipherpunk',
      wireEnvelope: '[CIPHERPUNK-CRYPTO]',
      mode: 'verbosity',
      ...res,
    };
  } else if (opts.command === 'probe') {
    payload = await probeTlsEndpoint({
      host: opts.host || '127.0.0.1',
      port: opts.port || 443,
      attestation: opts.attestation,
      enclave,
      env,
    });
  } else if (opts.command === 'attest') {
    const hosts = String(opts.host || '').split(',').map((s) => s.trim()).filter(Boolean);
    const created = createScopeAttestation({
      humanConfirmed: opts.humanConfirmed,
      approvedBy: opts.approvedBy,
      allowedHosts: hosts,
      ttlDays: opts.ttlDays,
      outPath: opts.outDir,
    });
    payload = {
      persona: 'cipherpunk',
      wireEnvelope: '[CIPHERPUNK-CRYPTO]',
      mode: 'attest',
      outPath: created.outPath,
      attestation: created.doc,
    };
  } else if (opts.command === 'kat') {
    payload = runKatHarness({ catalogPath: opts.catalogPath, enclave, env });
  } else if (opts.command === 'memory') {
    payload = runMemoryCommand(opts, env);
  } else if (opts.command === 'update') {
    const action = String(opts.subcommand || 'status').trim().toLowerCase();
    const effectiveEnv = enclave ? { ...env, CREW_ENCLAVE: '1' } : env;
    if (action === 'status' || action === 'show') {
      payload = {
        persona: 'cipherpunk',
        wireEnvelope: '[CIPHERPUNK-CRYPTO]',
        mode: 'update',
        action: 'status',
        ...getAutoUpdateStatusSummary({ env: effectiveEnv, harness: opts.harness }),
      };
    } else if (action === 'config' || action === 'set') {
      if (opts.enable && opts.disable) {
        throw new Error('Cannot pass both --enable and --disable to update config');
      }
      const patch = {};
      if (opts.toggle) patch.toggle = true;
      else if (opts.enable) patch.enabled = true;
      else if (opts.disable) patch.enabled = false;
      if (opts.intervalHours !== null) patch.intervalHours = opts.intervalHours;
      const saved = updateAutoUpdateConfig(patch, { env: effectiveEnv });
      payload = {
        persona: 'cipherpunk',
        wireEnvelope: '[CIPHERPUNK-CRYPTO]',
        mode: 'update',
        action: 'config',
        ...saved,
      };
    } else if (action === 'check' || action === 'run') {
      const checkRes = await checkAndMaybeAutoUpdate({
        env: effectiveEnv,
        harness: opts.harness,
        force: opts.force,
        checkOnly: opts.checkOnly,
        ignoreFlashmob: opts.ignoreFlashmob,
        ...(Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0 ? { timeoutMs: opts.timeoutMs } : {}),
      });
      payload = {
        persona: 'cipherpunk',
        wireEnvelope: '[CIPHERPUNK-CRYPTO]',
        mode: 'update',
        action: 'check',
        ...checkRes,
      };
      if (opts.background) {
        return { exitCode: 0, text: '', silent: true, payload };
      }
    } else {
      throw new Error(`Unknown update subcommand: ${action} (expected status | config | check)`);
    }
  } else if (opts.command === 'datasets') {
    payload = {
      persona: 'cipherpunk',
      wireEnvelope: '[CIPHERPUNK-CRYPTO]',
      mode: 'datasets',
      ...inspectDatasets({ catalogPath: opts.catalogPath, verify: opts.verify, enclave, env }),
    };
  } else if (opts.command === 'doctor') {
    payload = runDoctor({ target: opts.target, catalogPath: opts.catalogPath, enclave, env });
  } else {
    throw new Error(`Unknown command: ${opts.command}`);
  }

  const exitCode = opts.command === 'kat' && payload && payload.summary && payload.summary.ok === false ? 1 : 0;

  if (opts.outputFormat === 'toon') {
    return { exitCode, text: capToonPayload(payload, MAX_TOON_OUTPUT_BYTES - 1), payload };
  }

  if (opts.outputFormat === 'json') {
    return { exitCode, text: enforceCompactStdout(payload), payload };
  }

  const pretty = [
    `[CIPHERPUNK-CRYPTO] command=${opts.command} enclave=${enclave}`,
    enforceCompactStdout(payload),
  ].join('\n');
  return { exitCode, text: pretty, payload };
}

if (require.main === module) {
  const argv = process.argv.slice(2);
  const wantJson = argv.includes('--json');
  runCli(argv, process.env)
    .then((res) => {
      if (!res.silent && res.text !== '') {
        process.stdout.write(res.text + '\n');
      }
      process.exit(res.exitCode);
    })
    .catch((err) => {
      const code = (err && err.code) || 'CLI_ERROR';
      if (wantJson && code !== 'CONFLICTING_OUTPUT_FORMAT' && code !== 'INVALID_OUTPUT_FORMAT') {
        process.stderr.write(enforceCompactStdout({
          persona: 'cipherpunk',
          wireEnvelope: '[CIPHERPUNK-CRYPTO]',
          ok: false,
          error: {
            code,
            message: err && err.message ? err.message : String(err),
          },
        }) + '\n');
      } else {
        process.stderr.write(`Error [${code}]: ${err && err.message ? err.message : String(err)}\n`);
      }
      process.exit(1);
    });
}

module.exports = {
  MAX_STDOUT_JSON_BYTES,
  formatHelp,
  parseArgs,
  enforceCompactStdout,
  runDoctor,
  runMemoryCommand,
  runCli,
};
