'use strict';
// Crew Universe Persona Descriptor Validator & Registry Helpers (hooks/ensemble.js).

const path = require('path');
const { isPlainObject, resolveCrewConfigDir } = require('../lib/fs-safe');
const { checkCrewStoreJson, containsUuid } = require('../lib/censor');

const ALLOWED_DESCRIPTOR_KEYS = new Set([
  'schemaVersion', 'id', 'handle', 'version', 'kind', 'squad', 'pipelinePriority',
  'storeFile', 'wireEnvelope', 'alterEgos', 'themePosture', 'gates', 'pushbackDomain',
  'skills', 'memoryNamespace', 'enclaveAware', 'installerScript', 'installerTargets', 'tooling',
]);
const ALLOWED_TOOLING_KEYS = new Set(['engine', 'toolInstaller', 'datasets', 'foundryBuiltins']);
const PERSONA_ID_RE = /^[a-z][a-z0-9-]{1,47}$/;
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const WIRE_ENVELOPE_RE = /^\[([A-Z][A-Z0-9-]{1,40})\]$/;

function getCrewConfigDir(env = process.env) {
  return resolveCrewConfigDir(env);
}

function getPersonasRegistryDir(env = process.env) {
  return path.join(getCrewConfigDir(env), 'registry', 'personas');
}

function getPresenceLogPath(env = process.env) {
  return path.join(getCrewConfigDir(env), 'registry', 'presence.jsonl');
}

function validatePersonaDescriptor(rawOrObj, opts = {}) {
  let parsed = rawOrObj;
  if (typeof rawOrObj === 'string') {
    if (rawOrObj.includes('\0')) return { valid: false, reason: 'contains NUL bytes' };
    if (containsUuid(rawOrObj)) return { valid: false, reason: 'static UUID rejected' };
    const censorErr = checkCrewStoreJson(rawOrObj);
    if (censorErr) return { valid: false, reason: censorErr };
    try {
      parsed = JSON.parse(rawOrObj);
    } catch (err) {
      return { valid: false, reason: `invalid JSON: ${err.message}` };
    }
  }
  if (!isPlainObject(parsed)) return { valid: false, reason: 'root must be a JSON object' };

  for (const k of Object.keys(parsed)) {
    if (!ALLOWED_DESCRIPTOR_KEYS.has(k)) return { valid: false, reason: `unknown field "${k}"` };
    if (opts.fromRegistry && (k === 'installerTargets' || k === 'tooling')) {
      return { valid: false, reason: `${k} must be stripped from drop-in registry descriptor` };
    }
  }

  if (parsed.schemaVersion !== 1) return { valid: false, reason: 'schemaVersion must be 1' };
  if (typeof parsed.id !== 'string' || !PERSONA_ID_RE.test(parsed.id)) {
    return { valid: false, reason: 'invalid persona id' };
  }
  if (opts.expectedStem && opts.expectedStem !== parsed.id) {
    return { valid: false, reason: 'filename stem does not match id' };
  }
  if (parsed.storeFile !== `.${parsed.id}.json`) return { valid: false, reason: 'storeFile mismatch' };
  if (parsed.memoryNamespace !== `memory/agents/${parsed.id}`) return { valid: false, reason: 'memoryNamespace mismatch' };
  if (typeof parsed.version !== 'string' || !SEMVER_RE.test(parsed.version)) {
    return { valid: false, reason: 'invalid semver version' };
  }
  if (!WIRE_ENVELOPE_RE.test(String(parsed.wireEnvelope || ''))) {
    return { valid: false, reason: 'invalid wireEnvelope' };
  }
  if (parsed.tooling !== undefined) {
    if (!isPlainObject(parsed.tooling)) return { valid: false, reason: 'tooling must be object' };
    for (const tk of Object.keys(parsed.tooling)) {
      if (!ALLOWED_TOOLING_KEYS.has(tk)) return { valid: false, reason: `unknown tooling key "${tk}"` };
    }
  }

  return { valid: true, descriptor: parsed };
}

module.exports = {
  getCrewConfigDir,
  getPersonasRegistryDir,
  getPresenceLogPath,
  validatePersonaDescriptor,
};
