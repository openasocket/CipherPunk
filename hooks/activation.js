'use strict';
// Standalone Standby & activation coordinator for CipherPunk (hooks/activation.js).
// Guarantees 0-byte context emission while dormant in standalone or Crew Ensemble mode.

const os = require('os');
const path = require('path');
const { createHash } = require('crypto');
const { isPlainObject, readRegularFileBounded, writeAtomicNoFollow } = require('../lib/fs-safe');
const {
  tryNormalizeReportVerbosity,
  DEFAULT_REPORT_VERBOSITY,
} = require('../engine/handoffs');
const { getReportVerbosityPreference } = require('../engine/memory');

const VALID_LEVELS = new Set(['lite', 'full', 'paranoid']);
const MAX_STATE_BYTES = 64 * 1024;

function normalizeLevel(value) {
  const v = String(value || '').trim().toLowerCase();
  if (v === 'ultra') return 'paranoid';
  if (v === 'off' || VALID_LEVELS.has(v)) return v;
  return null;
}

function normalizeAlterEgo(value) {
  const v = String(value || '').trim().toLowerCase();
  if (v === 'quint' || v === 'quantum-quint' || v === 'quantum quint') return 'quint';
  if (v === 'quinn' || v === 'quantum-quinn' || v === 'quantum quinn') return 'quinn';
  return null;
}

function sessionHash(sessionId) {
  return createHash('sha256').update(String(sessionId || 'default')).digest('hex').slice(0, 32);
}

function crewSessionStateDir(env = process.env) {
  const safe = env || process.env;
  if (safe.CREW_SESSION_STATE_DIR && String(safe.CREW_SESSION_STATE_DIR).trim()) {
    return String(safe.CREW_SESSION_STATE_DIR).trim();
  }
  if (safe.CREW_CONFIG_DIR && String(safe.CREW_CONFIG_DIR).trim()) {
    return path.join(String(safe.CREW_CONFIG_DIR).trim(), 'session-state');
  }
  const envHome = safe.HOME || safe.USERPROFILE;
  if (envHome && path.resolve(envHome) !== path.resolve(os.homedir())) {
    return path.join(envHome, '.config', 'crew', 'session-state');
  }
  const uid = typeof process.getuid === 'function' ? process.getuid() : 'u';
  return path.join(os.tmpdir(), `crew-sessions-${uid}`);
}

function unifiedSessionStatePath(sessionId, env = process.env) {
  if (!sessionId) return null;
  return path.join(crewSessionStateDir(env), `${sessionHash(sessionId)}.json`);
}

function readUnifiedSessionState(sessionId, env = process.env) {
  const file = unifiedSessionStatePath(sessionId, env);
  if (!file) return { crewEnabled: false, personas: {}, oneshot: null };
  try {
    const parsed = JSON.parse(readRegularFileBounded(file, MAX_STATE_BYTES, 'activation state'));
    if (isPlainObject(parsed)) return parsed;
  } catch { /* dormant default */ }
  return { crewEnabled: false, personas: {}, oneshot: null };
}

function writePersonaSessionState(personaId, sessionId, patch, env = process.env) {
  const file = unifiedSessionStatePath(sessionId, env);
  if (!file) return null;
  const cur = readUnifiedSessionState(sessionId, env);
  const personas = isPlainObject(cur.personas) ? { ...cur.personas } : {};
  const prev = isPlainObject(personas[personaId]) ? { ...personas[personaId] } : {};
  const next = { ...prev };
  if (patch && typeof patch.enabled === 'boolean') next.enabled = patch.enabled;
  if (patch && patch.level) next.level = normalizeLevel(patch.level) || prev.level || 'full';
  if (patch && patch.persona) next.persona = normalizeAlterEgo(patch.persona) || prev.persona || 'quint';
  if (patch && typeof patch.readonly === 'boolean') next.readonly = patch.readonly;
  if (patch && Object.prototype.hasOwnProperty.call(patch, 'reportVerbosity')) {
    const normVerb = tryNormalizeReportVerbosity(patch.reportVerbosity);
    if (normVerb) next.reportVerbosity = normVerb;
    else delete next.reportVerbosity;
  }
  personas[personaId] = next;

  const updated = {
    crewEnabled: typeof (patch && patch.crewEnabled) === 'boolean' ? patch.crewEnabled : Boolean(cur.crewEnabled),
    crewLevel: cur.crewLevel || 'full',
    personas,
    oneshot: patch && patch.oneShot === true
      ? { persona: personaId, level: normalizeLevel(patch.oneShotLevel) || 'full', readonly: Boolean(patch.readonly) }
      : (patch && patch.oneShot === false && cur.oneshot && cur.oneshot.persona === personaId ? null : cur.oneshot || null),
    updatedAt: Date.now(),
  };
  try {
    writeAtomicNoFollow(file, JSON.stringify(updated), 'activation state', 0o600);
  } catch { /* best-effort */ }
  return updated;
}

function resolveAlterEgo(sessionEntry, env = process.env) {
  const safe = env || process.env;
  const fromSession = sessionEntry && normalizeAlterEgo(sessionEntry.persona);
  if (fromSession) return fromSession;
  const fromEnv = normalizeAlterEgo(safe.CIPHERPUNK_PERSONA);
  return fromEnv || 'quint';
}

function resolveReportVerbosity(sessionEntry, env = process.env) {
  const safe = env || process.env;
  const fromSession = sessionEntry && tryNormalizeReportVerbosity(sessionEntry.reportVerbosity);
  if (fromSession) return fromSession;
  return getReportVerbosityPreference(safe).verbosity || DEFAULT_REPORT_VERBOSITY;
}

function resolveActivation(personaId = 'cipherpunk', sessionId = '', env = process.env) {
  const safe = env || process.env;
  const st = readUnifiedSessionState(sessionId, safe);
  const entry = isPlainObject(st.personas) && isPlainObject(st.personas[personaId]) ? st.personas[personaId] : null;
  const persona = resolveAlterEgo(entry, safe);
  const reportVerbosity = resolveReportVerbosity(entry, safe);

  const envLevel = normalizeLevel(safe.CIPHERPUNK_LEVEL);
  if (envLevel === 'off') {
    return { active: false, mode: 'off', level: 'off', persona, reportVerbosity, readonly: false };
  }
  const activeEnv = String(safe.CREW_ACTIVE_PERSONA || safe.CREW_SOLO_PERSONA || '').trim().toLowerCase();
  if (activeEnv === personaId) {
    return { active: true, mode: 'env', level: envLevel || 'full', persona, reportVerbosity, readonly: false };
  }
  if (envLevel && envLevel !== 'off') {
    return { active: true, mode: 'env', level: envLevel, persona, reportVerbosity, readonly: false };
  }
  if (safe.CIPHERPUNK_AUTO_ACTIVATE === '1' || safe.CREW_EAGER_LOAD === '1') {
    return { active: true, mode: 'env', level: 'full', persona, reportVerbosity, readonly: false };
  }
  if (st.oneshot && st.oneshot.persona === personaId) {
    return { active: true, mode: 'one-shot', level: st.oneshot.level || 'full', persona, reportVerbosity, readonly: Boolean(st.oneshot.readonly) };
  }
  if (entry && entry.enabled === false) {
    return { active: false, mode: 'off', level: 'off', persona, reportVerbosity, readonly: false };
  }
  if (entry && entry.enabled === true) {
    return { active: true, mode: 'persona', level: entry.level || 'full', persona, reportVerbosity, readonly: Boolean(entry.readonly) };
  }
  if (st.crewEnabled === true || safe.CREW_ENABLED === '1') {
    return { active: true, mode: 'crew', level: st.crewLevel || 'full', persona, reportVerbosity, readonly: false };
  }
  return { active: false, mode: 'standby', level: 'off', persona, reportVerbosity, readonly: false };
}

module.exports = {
  VALID_LEVELS,
  normalizeLevel,
  normalizeAlterEgo,
  crewSessionStateDir,
  readUnifiedSessionState,
  writePersonaSessionState,
  resolveAlterEgo,
  resolveReportVerbosity,
  resolveActivation,
};
