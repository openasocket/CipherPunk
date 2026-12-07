'use strict';
// Standalone Censored Ledger (.cipherpunk.json), CRYPTO.md Exception Audit & Enclave Memory (engine/memory.js).
// Zero external dependencies (Node >= 18 stdlib only). Works identically standalone or inside Crew Ensemble.

const fs = require('fs');
const path = require('path');
const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  isPlainObject,
  readJsonObjectBounded,
  readRegularFileBounded,
  resolveCrewConfigDir,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const { checkCrewStoreJson, sanitizeText } = require('../lib/censor');
const {
  DEFAULT_REPORT_VERBOSITY,
  REPORT_VERBOSITIES,
  normalizeReportVerbosity,
  tryNormalizeReportVerbosity,
  verbosityToMinSeverity,
} = require('./handoffs');

const MAX_STORE_BYTES = 256 * 1024;
const MAX_MEMORY_BYTES = 256 * 1024;
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)?$/;

function getEnclaveMemoryPath(env = process.env) {
  return path.join(resolveCrewConfigDir(env), 'memory', 'agents', 'cipherpunk', 'memory.json');
}

function parseCryptoExceptions(targetDir, nowMs = Date.now()) {
  const result = {
    source: null,
    total: 0,
    active: 0,
    expired: 0,
    expiringSoon: 0,
    invalidDate: 0,
    items: [],
  };

  const candidates = [
    path.join(targetDir, 'CRYPTO.md'),
    path.join(targetDir, '.local', 'cipherpunk', 'CRYPTO.md'),
  ];

  let foundPath = null;
  let content = null;
  for (const p of candidates) {
    try {
      const st = assertNotSymlinkIfExists(p, 'CRYPTO.md');
      if (st && st.isFile()) {
        content = readRegularFileBounded(p, MAX_STORE_BYTES, 'CRYPTO.md', targetDir);
        foundPath = path.relative(targetDir, p).split(path.sep).join('/');
        break;
      }
    } catch { /* try next */ }
  }

  if (!content) return result;
  result.source = foundPath;

  const lines = content.split(/\r?\n/);
  const soonWindowMs = 14 * 24 * 60 * 60 * 1000;
  let inExceptionTable = false;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line.startsWith('|') || !line.endsWith('|')) {
      inExceptionTable = false;
      continue;
    }
    const cols = line.split('|').slice(1, -1).map((c) => c.trim().replace(/^`|`$/g, ''));
    if (cols.length < 5) continue;
    const firstCol = cols[0] || '';
    if (/^-{3,}$/.test(firstCol)) continue;
    if (/^exception\s*id$/i.test(firstCol) || cols.some((c) => /expiresAt/i.test(c))) {
      inExceptionTable = true;
      continue;
    }
    if (/^(?:rule|runtime|finding|wave)$/i.test(firstCol)) {
      inExceptionTable = false;
      continue;
    }
    if (!inExceptionTable) continue;

    const [id, rule, scope, control, owner, expiresAt = ''] = cols;
    if (!id || /^EX-TEMPLATE-/i.test(id)) continue;

    result.total += 1;
    const validFormat = ISO_DATE_RE.test(expiresAt);
    const expMs = validFormat ? Date.parse(expiresAt.length === 10 ? `${expiresAt}T23:59:59Z` : expiresAt) : NaN;
    let status = 'invalid-date';
    if (!Number.isFinite(expMs)) {
      result.invalidDate += 1;
    } else if (expMs < nowMs) {
      status = 'expired';
      result.expired += 1;
    } else if (expMs - nowMs <= soonWindowMs) {
      status = 'expiring-soon';
      result.expiringSoon += 1;
      result.active += 1;
    } else {
      status = 'active';
      result.active += 1;
    }

    result.items.push({
      id: sanitizeText(id, 48),
      rule: sanitizeText(rule, 32),
      scope: sanitizeText(scope, 80),
      control: sanitizeText(control, 80),
      owner: sanitizeText(owner, 48),
      expiresAt: sanitizeText(expiresAt, 32),
      status,
    });
  }

  return result;
}

function buildCensoredLedger(auditResult, options = {}) {
  const summary = auditResult && auditResult.summary ? auditResult.summary : auditResult;
  const exceptions = (auditResult && auditResult.exceptions) || { total: 0, expired: 0, expiringSoon: 0, invalidDate: 0 };
  const classical = Number((summary && summary.counts && summary.counts.classical) || 0);
  const pqc = Number((summary && summary.counts && summary.counts.pqc) || 0);
  const critical = Number((summary && summary.counts && summary.counts.critical) || 0);
  const high = Number((summary && summary.counts && summary.counts.high) || 0);
  const medium = Number((summary && summary.counts && summary.counts.medium) || 0);

  let wave = 'wave-4';
  if (classical > 0) wave = 'wave-0';
  else if (pqc > 0) wave = 'wave-1';

  const posture = classical > 0 || critical > 0 || exceptions.expired > 0 || exceptions.invalidDate > 0
    ? 'fail'
    : (pqc > 0 || high > 0 || exceptions.expiringSoon > 0 ? 'warn' : 'pass');

  const ledger = {
    schemaVersion: 1,
    persona: options.persona === 'quinn' ? 'quinn' : 'quint',
    updatedAt: new Date().toISOString(),
    posture,
    currentWave: wave,
    counts: {
      total: classical + pqc,
      mustFix: critical + high,
      shouldFix: medium,
      classical,
      pqc,
      critical,
      high,
      medium,
    },
    byRule: isPlainObject(summary && summary.byRule) ? summary.byRule : {},
    handoffTargets: Array.isArray(summary && summary.handoffs)
      ? summary.handoffs.map((h) => ({
          target: sanitizeText(h.target, 32),
          installed: Boolean(h.installed),
          mustFix: Number(h.mustFix) || 0,
          shouldFix: Number(h.shouldFix) || 0,
        }))
      : [],
    mosca: summary && summary.mosca
      ? {
          riskLevel: summary.mosca.riskLevel,
          X_retentionYears: summary.mosca.X_retentionYears,
          X_source: summary.mosca.X_source,
          Y_migrationYears: summary.mosca.Y_migrationYears,
          Z_cnsa2YearsRemaining: summary.mosca.Z_cnsa2YearsRemaining,
          Z_nistIr8547YearsRemaining: summary.mosca.Z_nistIr8547YearsRemaining,
          hndlCnsaExposed: Boolean(summary.mosca.hndlCnsaExposed),
          hndlNistExposed: Boolean(summary.mosca.hndlNistExposed),
        }
      : null,
    exceptions: {
      total: Number(exceptions.total) || 0,
      expired: Number(exceptions.expired) || 0,
      expiringSoon: Number(exceptions.expiringSoon) || 0,
      invalidDate: Number(exceptions.invalidDate) || 0,
    },
    catalogSha256: options.catalogSha256 || null,
    siblingsDetected: Array.isArray(summary && summary.siblingsDetected) ? summary.siblingsDetected : [],
  };

  const raw = JSON.stringify(ledger, null, 2) + '\n';
  const censorErr = checkCrewStoreJson(raw);
  if (censorErr) {
    const err = new Error(`Refusing uncensored .cipherpunk.json write: ${censorErr}`);
    err.code = 'RT_GATE_01_VIOLATION';
    throw err;
  }
  return { ledger, raw };
}

function writeLedger(targetDir, auditResult, options = {}) {
  const absRoot = path.resolve(targetDir || '.');
  const storePath = path.join(absRoot, '.cipherpunk.json');
  assertNoAncestorSymlinks(storePath, '.cipherpunk.json', absRoot);
  assertNotSymlinkIfExists(storePath, '.cipherpunk.json');
  const { ledger, raw } = buildCensoredLedger(auditResult, options);
  writeAtomicNoFollow(storePath, raw, '.cipherpunk.json', 0o644, absRoot);
  return { path: storePath, ledger };
}

function readLedger(targetDir) {
  const absRoot = path.resolve(targetDir || '.');
  const storePath = path.join(absRoot, '.cipherpunk.json');
  const st = assertNotSymlinkIfExists(storePath, '.cipherpunk.json');
  if (!st || !st.isFile()) return null;
  return readJsonObjectBounded(storePath, MAX_STORE_BYTES, '.cipherpunk.json', absRoot);
}

function diffLedgers(prevLedger, nextLedger) {
  const prevCounts = (prevLedger && prevLedger.counts) || { total: 0, classical: 0, pqc: 0, critical: 0, high: 0, medium: 0 };
  const nextCounts = (nextLedger && nextLedger.counts) || { total: 0, classical: 0, pqc: 0, critical: 0, high: 0, medium: 0 };
  const delta = {
    total: (nextCounts.total || 0) - (prevCounts.total || 0),
    classical: (nextCounts.classical || 0) - (prevCounts.classical || 0),
    pqc: (nextCounts.pqc || 0) - (prevCounts.pqc || 0),
    critical: (nextCounts.critical || 0) - (prevCounts.critical || 0),
    high: (nextCounts.high || 0) - (prevCounts.high || 0),
    medium: (nextCounts.medium || 0) - (prevCounts.medium || 0),
  };
  const ruleDeltas = {};
  const keys = new Set([
    ...Object.keys((prevLedger && prevLedger.byRule) || {}),
    ...Object.keys((nextLedger && nextLedger.byRule) || {}),
  ]);
  for (const k of [...keys].sort()) {
    const d = Number((nextLedger && nextLedger.byRule && nextLedger.byRule[k]) || 0) -
      Number((prevLedger && prevLedger.byRule && prevLedger.byRule[k]) || 0);
    if (d !== 0) ruleDeltas[k] = d;
  }
  return {
    previousPosture: prevLedger ? prevLedger.posture : 'none',
    currentPosture: nextLedger ? nextLedger.posture : 'none',
    previousWave: prevLedger ? prevLedger.currentWave : 'none',
    currentWave: nextLedger ? nextLedger.currentWave : 'none',
    delta,
    ruleDeltas,
    regressed: delta.classical > 0 || delta.critical > 0,
  };
}

function readEnclaveMemory(env = process.env) {
  const memPath = getEnclaveMemoryPath(env);
  try {
    const st = assertNotSymlinkIfExists(memPath, 'enclave memory');
    if (!st || !st.isFile()) {
      return { schemaVersion: 1, persona: 'cipherpunk', notes: {}, preferences: {}, updatedAt: null };
    }
    const parsed = readJsonObjectBounded(memPath, MAX_MEMORY_BYTES, 'enclave memory');
    return {
      schemaVersion: 1,
      persona: 'cipherpunk',
      notes: isPlainObject(parsed.notes) ? parsed.notes : {},
      preferences: isPlainObject(parsed.preferences) ? parsed.preferences : {},
      updatedAt: parsed.updatedAt || null,
    };
  } catch {
    return { schemaVersion: 1, persona: 'cipherpunk', notes: {}, preferences: {}, updatedAt: null };
  }
}

function writeEnclaveMemory(memObj, env = process.env) {
  const memPath = getEnclaveMemoryPath(env);
  const crewDir = resolveCrewConfigDir(env);
  assertNoAncestorSymlinks(memPath, 'enclave memory');
  assertNotSymlinkIfExists(memPath, 'enclave memory');
  fs.mkdirSync(path.dirname(memPath), { recursive: true, mode: 0o700 });
  const payload = {
    schemaVersion: 1,
    persona: 'cipherpunk',
    notes: isPlainObject(memObj.notes) ? memObj.notes : {},
    preferences: isPlainObject(memObj.preferences) ? memObj.preferences : {},
    updatedAt: new Date().toISOString(),
  };
  const raw = JSON.stringify(payload, null, 2) + '\n';
  if (Buffer.byteLength(raw, 'utf8') > MAX_MEMORY_BYTES) {
    throw new Error(`Enclave memory exceeds ${MAX_MEMORY_BYTES} bytes`);
  }
  const censorErr = checkCrewStoreJson(raw);
  if (censorErr) {
    const err = new Error(`Refusing uncensored enclave memory write: ${censorErr}`);
    err.code = 'RT_GATE_01_VIOLATION';
    throw err;
  }
  writeAtomicNoFollow(memPath, raw, 'enclave memory', 0o600, crewDir);
  return { path: memPath, memory: payload };
}

function getReportVerbosityPreference(env = process.env) {
  const safeEnv = env || process.env;
  const fromEnv = tryNormalizeReportVerbosity(safeEnv.CIPHERPUNK_REPORT_VERBOSITY);
  if (fromEnv) {
    return {
      verbosity: fromEnv,
      minSeverity: verbosityToMinSeverity(fromEnv),
      source: 'env',
      options: [...REPORT_VERBOSITIES],
    };
  }
  const mem = readEnclaveMemory(safeEnv);
  const fromCfg = tryNormalizeReportVerbosity(mem.preferences && mem.preferences.reportVerbosity);
  if (fromCfg) {
    return {
      verbosity: fromCfg,
      minSeverity: verbosityToMinSeverity(fromCfg),
      source: 'config',
      options: [...REPORT_VERBOSITIES],
    };
  }
  return {
    verbosity: DEFAULT_REPORT_VERBOSITY,
    minSeverity: verbosityToMinSeverity(DEFAULT_REPORT_VERBOSITY),
    source: 'default',
    options: [...REPORT_VERBOSITIES],
  };
}

function setReportVerbosityPreference(value, env = process.env) {
  const norm = normalizeReportVerbosity(value);
  const mem = readEnclaveMemory(env);
  mem.preferences = { ...(isPlainObject(mem.preferences) ? mem.preferences : {}), reportVerbosity: norm };
  writeEnclaveMemory(mem, env);
  return {
    verbosity: norm,
    minSeverity: verbosityToMinSeverity(norm),
    source: 'config',
    saved: true,
    options: [...REPORT_VERBOSITIES],
  };
}

function resetReportVerbosityPreference(env = process.env) {
  const mem = readEnclaveMemory(env);
  const prefs = isPlainObject(mem.preferences) ? { ...mem.preferences } : {};
  const hadPref = Object.prototype.hasOwnProperty.call(prefs, 'reportVerbosity');
  delete prefs.reportVerbosity;
  mem.preferences = prefs;
  if (hadPref) {
    writeEnclaveMemory(mem, env);
  }
  return {
    ...getReportVerbosityPreference(env),
    reset: true,
  };
}

function manageEnclaveMemory(action, options = {}) {
  const env = options.env || process.env;
  const act = String(action || 'inspect').toLowerCase();
  if (act === 'inspect' || act === 'list') {
    const mem = readEnclaveMemory(env);
    return { action: 'inspect', count: Object.keys(mem.notes).length, memory: mem };
  }
  if (act === 'pin' || act === 'edit') {
    const key = sanitizeText(String(options.key || '').trim(), 64);
    const value = sanitizeText(String(options.value || '').trim(), 512);
    if (!key || !value) throw new Error('memory pin/edit requires --key <k> and --value <v>');
    const mem = readEnclaveMemory(env);
    mem.notes[key] = value;
    const saved = writeEnclaveMemory(mem, env);
    return { action: act, key, saved: true, count: Object.keys(saved.memory.notes).length };
  }
  if (act === 'forget' || act === 'delete') {
    const key = String(options.key || '').trim();
    if (!key) throw new Error('memory forget requires --key <k>');
    const mem = readEnclaveMemory(env);
    const existed = Object.prototype.hasOwnProperty.call(mem.notes, key);
    delete mem.notes[key];
    writeEnclaveMemory(mem, env);
    return { action: 'forget', key, removed: existed, count: Object.keys(mem.notes).length };
  }
  if (act === 'reset') {
    if (!options.confirm) throw new Error('memory reset requires --confirm');
    const prev = readEnclaveMemory(env);
    writeEnclaveMemory({ notes: {}, preferences: prev.preferences || {} }, env);
    return { action: 'reset', count: 0 };
  }
  throw new Error(`Unknown memory action: ${action}`);
}

module.exports = {
  getEnclaveMemoryPath,
  parseCryptoExceptions,
  buildCensoredLedger,
  writeLedger,
  readLedger,
  diffLedgers,
  readEnclaveMemory,
  writeEnclaveMemory,
  manageEnclaveMemory,
  getReportVerbosityPreference,
  setReportVerbosityPreference,
  resetReportVerbosityPreference,
};
