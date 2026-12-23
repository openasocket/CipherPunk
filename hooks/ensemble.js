'use strict';
// Dynamic Self-Describing Persona Discovery & Multi-Peer Ensemble Coexistence (hooks/ensemble.js).
// Enforces Crew Universe §4.5 dynamic registry discovery and anti-hijack invariants:
//   - Loads $CREW_CONFIG_DIR/registry/personas/*.json (honoring CREW_CONFIG_DIR, XDG_CONFIG_HOME, HOME)
//   - Rejects symlinks (lstatSync), non-regular files, realpath escapes, and descriptors > 32 KiB
//   - Rejects reserved IDs (crew, ai-audit, rainmaker-inbox, git, env), storeFile mismatches,
//     .crew.json / .ai-audit spoofing, duplicate JSON keys, and prototype-pollution keys
//   - Clamps any non-Core-13 persona with pipelinePriority < 200 to 200
//   - Sorts deterministically by (pipelinePriority ASC, id ASC).

const fs = require('fs');
const path = require('path');
const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  getHomeDir,
  isPlainObject,
  readRegularFileBounded,
  resolveCrewConfigDir,
} = require('../lib/fs-safe');
const { checkCrewStoreJson, containsUuid } = require('../lib/censor');

const OFFICIAL_CORE_PRIORITIES = Object.freeze({
  headhoncho: 10,
  rainmaker: 20,
  propellerhead: 30,
  neckbeard: 40,
  hipster: 50,
  edgelord: 60,
  infrasmith: 70,
  storyteller: 80,
  cloutchaser: 90,
  userchamp: 100,
  redline: 110,
  measureup: 120,
  dealmaker: 130,
});

const KNOWN_UNIVERSE_PRIORITIES = Object.freeze({
  ...OFFICIAL_CORE_PRIORITIES,
  pacemaker: 200,
  tinfoil: 200,
  cipherpunk: 210,
});

const OFFICIAL_WIRE_TAGS = Object.freeze({
  headhoncho: 'HEADHONCHO-DECISION',
  rainmaker: 'RAINMAKER-TASK',
  propellerhead: 'PROPELLERHEAD-SPEC',
  neckbeard: 'NECKBEARD-DONE',
  hipster: 'HIPSTER-VERIFIED',
  edgelord: 'EDGELORD-REPORT',
  infrasmith: 'INFRASMITH-DEPLOY',
  storyteller: 'STORYTELLER-CAMPAIGN',
  cloutchaser: 'CLOUTCHASER-PUBLISH',
  userchamp: 'USERCHAMP-RESOLUTION',
  redline: 'REDLINE-REVIEW',
  measureup: 'MEASUREUP-SCORECARD',
  dealmaker: 'DEALMAKER-PROPOSAL',
});

const CREW_PIPELINE_ORDER = Object.freeze(Object.keys(OFFICIAL_CORE_PRIORITIES));
const CREW_STORE_FILES = Object.freeze(
  Object.keys(KNOWN_UNIVERSE_PRIORITIES).reduce((acc, id) => {
    acc[id] = `.${id}.json`;
    return acc;
  }, {})
);

const PERSONA_ID_RE = /^[a-z][a-z0-9-]{1,47}$/;
const SLUG_RE = /^[a-z][a-z0-9_-]{0,63}$/;
const WINDOWS_RESERVED_DEVICE_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])$/i;
const RESERVED_PERSONA_IDS = new Set([
  'crew', 'crew-policy', 'ai-audit', 'rainmaker-inbox', 'universe-links',
  'git', 'env', 'maestro', 'all', 'coordinator',
  'constructor', 'prototype', '__proto__', 'tostring', 'valueof',
]);
const RESERVED_SYSTEM_WIRE_TAGS = new Set(['CREW-PUSHBACK', 'CREW-SYNC', 'DYNAMIC-PERSONA']);
const ALLOWED_DESCRIPTOR_KEYS = new Set([
  'schemaVersion', 'id', 'handle', 'version', 'kind', 'squad', 'pipelinePriority',
  'storeFile', 'wireEnvelope', 'alterEgos', 'themePosture', 'gates', 'pushbackDomain',
  'skills', 'memoryNamespace', 'enclaveAware', 'installerScript', 'installerTargets', 'tooling',
]);
const ALLOWED_ALTER_EGO_KEYS = new Set(['id', 'name']);
const ALLOWED_TOOLING_KEYS = new Set(['engine', 'toolInstaller', 'datasets', 'foundryBuiltins']);
const VALID_KINDS = new Set(['universal', 'domaincraft', 'community']);
const VALID_THEMES = new Set(['dual-adaptive', 'dark-only', 'multi-theme', 'light-only']);
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const WIRE_ENVELOPE_RE = /^\[([A-Z0-9][A-Z0-9_-]{1,63})\]$/;
const MAX_DESCRIPTOR_BYTES = 32768;
const MAX_REGISTRY_FILES = 128;
const NON_CORE_MIN_PRIORITY = 200;

function asciiCompare(a, b) {
  return a < b ? -1 : (a > b ? 1 : 0);
}

function comparePeers(a, b) {
  if (a.pipelinePriority !== b.pipelinePriority) return a.pipelinePriority - b.pipelinePriority;
  return asciiCompare(String(a.id || ''), String(b.id || ''));
}

function getCrewConfigDir(env = process.env) {
  return resolveCrewConfigDir(env);
}

function getPersonasRegistryDir(env = process.env) {
  return path.join(getCrewConfigDir(env), 'registry', 'personas');
}

function getPresenceLogPath(env = process.env) {
  return path.join(getCrewConfigDir(env), 'registry', 'presence.jsonl');
}

function clampPipelinePriority(id, kind, rawPriority) {
  const normId = String(id || '').trim().toLowerCase();
  const isOfficialCore = kind === 'universal' && OFFICIAL_CORE_PRIORITIES[normId] !== undefined;
  if (isOfficialCore) {
    return OFFICIAL_CORE_PRIORITIES[normId];
  }
  const n = Number(rawPriority);
  if (!Number.isFinite(n)) return NON_CORE_MIN_PRIORITY;
  const rounded = Math.trunc(n);
  return rounded < NON_CORE_MIN_PRIORITY ? NON_CORE_MIN_PRIORITY : rounded;
}

function hasDuplicateJsonKeys(raw) {
  const stack = [];
  let i = 0;
  const len = raw.length;
  const readStr = () => {
    let out = '';
    i += 1;
    while (i < len) {
      const ch = raw[i];
      if (ch === '\\') {
        out += raw.slice(i, i + 2);
        i += 2;
        continue;
      }
      if (ch === '"') {
        i += 1;
        return out;
      }
      out += ch;
      i += 1;
    }
    return out;
  };
  while (i < len) {
    const ch = raw[i];
    if (ch === '{') {
      stack.push({ type: 'obj', keys: new Set(), expectKey: true });
      i += 1;
    } else if (ch === '[') {
      stack.push({ type: 'arr' });
      i += 1;
    } else if (ch === '}' || ch === ']') {
      stack.pop();
      i += 1;
    } else if (ch === ',') {
      const top = stack[stack.length - 1];
      if (top && top.type === 'obj') top.expectKey = true;
      i += 1;
    } else if (ch === '"') {
      const top = stack[stack.length - 1];
      const str = readStr();
      if (top && top.type === 'obj' && top.expectKey) {
        let j = i;
        while (j < len && /\s/.test(raw[j])) j += 1;
        if (raw[j] === ':') {
          if (top.keys.has(str)) return true;
          top.keys.add(str);
          top.expectKey = false;
        }
      }
    } else {
      i += 1;
    }
  }
  return false;
}

function hasForbiddenProtoKeys(obj, depth = 0, seen = new WeakSet()) {
  if (depth > 8 || !obj || typeof obj !== 'object') return false;
  if (seen.has(obj)) return false;
  seen.add(obj);
  for (const k of Object.keys(obj)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') return true;
    if (hasForbiddenProtoKeys(obj[k], depth + 1, seen)) return true;
  }
  return false;
}

function validatePersonaDescriptor(rawOrObj, opts = {}) {
  let parsed = rawOrObj;
  if (typeof rawOrObj === 'string') {
    if (Buffer.byteLength(rawOrObj, 'utf8') > MAX_DESCRIPTOR_BYTES) {
      return { valid: false, reason: `descriptor exceeds ${MAX_DESCRIPTOR_BYTES} bytes` };
    }
    if (rawOrObj.includes('\0')) return { valid: false, reason: 'contains NUL bytes' };
    if (containsUuid(rawOrObj)) return { valid: false, reason: 'static UUID rejected' };
    const censorErr = checkCrewStoreJson(rawOrObj);
    if (censorErr) return { valid: false, reason: censorErr };
    if (/"(?:__proto__|constructor|prototype)"\s*:/.test(rawOrObj)) {
      return { valid: false, reason: 'forbidden prototype key rejected' };
    }
    if (hasDuplicateJsonKeys(rawOrObj)) {
      return { valid: false, reason: 'duplicate JSON keys rejected' };
    }
    try {
      parsed = JSON.parse(rawOrObj);
    } catch (err) {
      return { valid: false, reason: `invalid JSON: ${err.message}` };
    }
  } else if (isPlainObject(rawOrObj)) {
    const censorErr = checkCrewStoreJson(rawOrObj);
    if (censorErr) return { valid: false, reason: censorErr };
  } else {
    return { valid: false, reason: 'expected JSON object' };
  }

  if (!isPlainObject(parsed)) return { valid: false, reason: 'root must be a JSON object' };
  if (hasForbiddenProtoKeys(parsed)) return { valid: false, reason: 'forbidden prototype key rejected' };

  for (const k of Object.keys(parsed)) {
    if (!ALLOWED_DESCRIPTOR_KEYS.has(k)) return { valid: false, reason: `unknown field "${k}"` };
  }

  if (parsed.schemaVersion !== 1) return { valid: false, reason: 'schemaVersion must be 1' };

  const id = parsed.id;
  if (
    typeof id !== 'string' ||
    !PERSONA_ID_RE.test(id) ||
    id.endsWith('-') ||
    id.includes('--') ||
    WINDOWS_RESERVED_DEVICE_RE.test(id)
  ) {
    return { valid: false, reason: 'invalid persona id' };
  }
  if (RESERVED_PERSONA_IDS.has(id)) {
    return { valid: false, reason: `reserved persona id "${id}"` };
  }
  if (opts.expectedStem && opts.expectedStem !== id) {
    return { valid: false, reason: 'filename stem does not match id' };
  }

  const storeFile = typeof parsed.storeFile === 'string' ? parsed.storeFile : '';
  if (
    storeFile === '.crew.json' ||
    storeFile === '.ai-audit' ||
    storeFile.includes('.ai-audit') ||
    storeFile.includes('/') ||
    storeFile.includes('\\') ||
    storeFile.includes('..') ||
    storeFile !== `.${id}.json`
  ) {
    return { valid: false, reason: 'storeFile mismatch or forbidden spoof target' };
  }
  if (parsed.memoryNamespace !== `memory/agents/${id}`) {
    return { valid: false, reason: 'memoryNamespace mismatch' };
  }
  if (typeof parsed.handle !== 'string' || parsed.handle.trim().length < 1 || parsed.handle.length > 64) {
    return { valid: false, reason: 'invalid handle' };
  }
  if (typeof parsed.version !== 'string' || !SEMVER_RE.test(parsed.version)) {
    return { valid: false, reason: 'invalid semver version' };
  }
  if (!VALID_KINDS.has(parsed.kind)) {
    return { valid: false, reason: 'invalid kind' };
  }
  if (typeof parsed.squad !== 'string' || !SLUG_RE.test(parsed.squad.trim())) {
    return { valid: false, reason: 'invalid squad' };
  }
  if (!VALID_THEMES.has(parsed.themePosture)) {
    return { valid: false, reason: 'invalid themePosture' };
  }

  const wireMatch = String(parsed.wireEnvelope || '').match(WIRE_ENVELOPE_RE);
  if (!wireMatch) return { valid: false, reason: 'invalid wireEnvelope' };
  const wireTag = wireMatch[1];
  if (RESERVED_SYSTEM_WIRE_TAGS.has(wireTag)) {
    return { valid: false, reason: `reserved wireEnvelope [${wireTag}]` };
  }
  for (const [officialId, officialTag] of Object.entries(OFFICIAL_WIRE_TAGS)) {
    if (wireTag === officialTag && id !== officialId) {
      return { valid: false, reason: `wireEnvelope [${wireTag}] owned by ${officialId}` };
    }
  }

  if (!Array.isArray(parsed.alterEgos) || parsed.alterEgos.length === 0 || parsed.alterEgos.length > 8) {
    return { valid: false, reason: 'invalid alterEgos' };
  }
  for (const ae of parsed.alterEgos) {
    if (!isPlainObject(ae)) return { valid: false, reason: 'alterEgos entries must be objects' };
    for (const ak of Object.keys(ae)) {
      if (!ALLOWED_ALTER_EGO_KEYS.has(ak)) return { valid: false, reason: `unknown alterEgos field "${ak}"` };
    }
  }
  if (!Array.isArray(parsed.gates) || parsed.gates.length === 0 || parsed.gates.length > 8) {
    return { valid: false, reason: 'invalid gates' };
  }
  if (!Array.isArray(parsed.skills) || parsed.skills.length > 32) {
    return { valid: false, reason: 'invalid skills' };
  }

  if (parsed.installerTargets !== undefined && !isPlainObject(parsed.installerTargets)) {
    return { valid: false, reason: 'installerTargets must be object' };
  }
  if (parsed.tooling !== undefined) {
    if (!isPlainObject(parsed.tooling)) return { valid: false, reason: 'tooling must be object' };
    for (const tk of Object.keys(parsed.tooling)) {
      if (!ALLOWED_TOOLING_KEYS.has(tk)) return { valid: false, reason: `unknown tooling key "${tk}"` };
    }
  }

  const rawPriority = parsed.pipelinePriority;
  if (
    typeof rawPriority !== 'number' ||
    !Number.isInteger(rawPriority) ||
    rawPriority < 1 ||
    rawPriority > 10000
  ) {
    return { valid: false, reason: 'invalid pipelinePriority' };
  }
  const effectivePriority = clampPipelinePriority(id, parsed.kind, rawPriority);

  return { valid: true, descriptor: { ...parsed, pipelinePriority: effectivePriority } };
}

function loadRegisteredPersonas(env = process.env) {
  const dir = getPersonasRegistryDir(env);
  const peers = [];
  let dirStat;
  try {
    dirStat = fs.lstatSync(dir);
  } catch {
    return peers;
  }
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) return peers;

  try {
    assertNoAncestorSymlinks(dir, 'Crew persona registry directory');
  } catch {
    return peers;
  }

  let realDir;
  try {
    realDir = fs.realpathSync(dir);
  } catch {
    return peers;
  }

  let entries;
  try {
    entries = fs.readdirSync(dir).filter((f) => f.endsWith('.json')).sort(asciiCompare).slice(0, MAX_REGISTRY_FILES);
  } catch {
    return peers;
  }

  const seenIds = new Set();
  for (const file of entries) {
    const full = path.join(dir, file);
    const stem = file.slice(0, -5);
    try {
      const lst = fs.lstatSync(full);
      if (lst.isSymbolicLink() || !lst.isFile() || lst.size > MAX_DESCRIPTOR_BYTES) continue;
      const realFull = fs.realpathSync(full);
      const rel = path.relative(realDir, realFull);
      if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) continue;

      const raw = readRegularFileBounded(full, MAX_DESCRIPTOR_BYTES, `persona descriptor ${file}`, dir);
      const res = validatePersonaDescriptor(raw, { expectedStem: stem, fromRegistry: true });
      if (res.valid && !seenIds.has(res.descriptor.id)) {
        seenIds.add(res.descriptor.id);
        peers.push(res.descriptor);
      }
    } catch { /* fail-closed: ignore invalid, symlinked, or oversized descriptors */ }
  }

  peers.sort(comparePeers);
  return peers;
}

function resolveClaudePluginRoots(env = process.env, home = null) {
  const safeEnv = env || process.env;
  const resolvedHome = home || getHomeDir(safeEnv);
  const defaultClaudeRoot = path.join(resolvedHome, '.claude');
  const rawExplicit = typeof safeEnv.CLAUDE_CONFIG_DIR === 'string' ? safeEnv.CLAUDE_CONFIG_DIR.trim() : '';
  const claudeRoot = rawExplicit ? path.resolve(rawExplicit) : defaultClaudeRoot;
  return path.resolve(claudeRoot) !== path.resolve(defaultClaudeRoot)
    ? [claudeRoot, defaultClaudeRoot]
    : [claudeRoot];
}

function scanInstalledHarnessPeers(env = process.env) {
  const safeEnv = env || process.env;
  const home = getHomeDir(safeEnv);
  const xdgConfig = (typeof safeEnv.XDG_CONFIG_HOME === 'string' && safeEnv.XDG_CONFIG_HOME.trim())
    ? path.resolve(safeEnv.XDG_CONFIG_HOME.trim())
    : path.join(home, '.config');

  const detectedHarnesses = new Set();
  const discoveredIds = new Set();

  // Claude Code 2.1.356+: resolve CLAUDE_CONFIG_DIR first with safe read-only fallback to ~/.claude
  const claudeRoots = resolveClaudePluginRoots(safeEnv, home);
  const harnessProbes = [];
  for (const cRoot of claudeRoots) {
    const resolvedHome = path.resolve(home);
    const resolvedRoot = path.resolve(cRoot);
    const stopDir =
      resolvedRoot === resolvedHome || resolvedRoot.startsWith(`${resolvedHome}${path.sep}`)
        ? resolvedHome
        : path.dirname(resolvedRoot);
    harnessProbes.push(
      { id: 'claude', dir: path.join(cRoot, 'plugins', 'marketplaces'), stopDir },
      { id: 'claude', dir: path.join(cRoot, 'plugins', 'cache'), stopDir }
    );
  }
  harnessProbes.push(
    { id: 'codex', dir: path.join(safeEnv.CODEX_HOME || path.join(home, '.codex'), 'plugins', 'cache') },
    { id: 'grok', dir: path.join(home, '.grok', 'installed-plugins') },
    { id: 'antigravity', dir: path.join(home, '.gemini', 'config', 'plugins') },
    { id: 'gemini', dir: path.join(home, '.gemini', 'extensions') },
    { id: 'pi', dir: path.join(home, '.pi', 'agent', 'extensions') },
    { id: 'opencode', dir: path.join(xdgConfig, 'opencode', 'plugins') },
    { id: 'cursor', dir: path.join(safeEnv.CURSOR_CONFIG_DIR || path.join(home, '.cursor'), 'plugins') }
  );

  for (const probe of harnessProbes) {
    try {
      if (probe.stopDir) {
        assertNoAncestorSymlinks(probe.dir, `${probe.id} plugins dir`, probe.stopDir);
        const st = assertNotSymlinkIfExists(probe.dir, `${probe.id} plugins dir`);
        if (!st || !st.isDirectory()) continue;
      } else {
        if (!fs.existsSync(probe.dir)) continue;
      }
      detectedHarnesses.add(probe.id);
      const entries = fs.readdirSync(probe.dir);
      for (const name of entries) {
        const clean = name.replace(/(?:-local)?(?:\.(?:m?js|ts))?$/i, '').toLowerCase();
        if (KNOWN_UNIVERSE_PRIORITIES[clean] !== undefined) {
          discoveredIds.add(clean);
        }
      }
    } catch { /* fail-closed: ignore unreadable or symlinked harness dir */ }
  }

  return { detectedHarnesses: [...detectedHarnesses].sort(asciiCompare), discoveredIds };
}

function scanWorkspaceStores(cwd = process.cwd(), knownIds = new Set()) {
  const ids = new Set();
  try {
    const entries = fs.readdirSync(cwd);
    for (const name of entries) {
      const m = name.match(/^\.([a-z][a-z0-9-]{1,47})\.json$/);
      if (m && !RESERVED_PERSONA_IDS.has(m[1]) && (KNOWN_UNIVERSE_PRIORITIES[m[1]] !== undefined || knownIds.has(m[1]))) {
        ids.add(m[1]);
      }
    }
  } catch { /* ignore */ }
  return ids;
}

function getDynamicPeerStoreFiles(selfId = 'cipherpunk', env = process.env) {
  const map = { ...CREW_STORE_FILES };
  for (const p of loadRegisteredPersonas(env)) {
    if (p.id && p.storeFile && !RESERVED_PERSONA_IDS.has(p.id) && p.storeFile === `.${p.id}.json`) {
      map[p.id] = p.storeFile;
    }
  }
  if (selfId) delete map[selfId];
  return map;
}

function loadSelfDescriptor(selfId) {
  if (selfId !== 'cipherpunk') return null;
  try {
    const manifestPath = path.resolve(__dirname, '..', 'crew-persona.json');
    const raw = readRegularFileBounded(manifestPath, MAX_DESCRIPTOR_BYTES, 'self crew-persona.json');
    const res = validatePersonaDescriptor(raw, { fromRegistry: false });
    if (res.valid && res.descriptor.id === selfId) return res.descriptor;
  } catch { /* fall back to default */ }
  return null;
}

function detectCrewEnsemble(selfId = 'cipherpunk', cwd = process.cwd(), env = process.env) {
  const safeSelf = String(selfId || 'cipherpunk').trim().toLowerCase();
  const registered = loadRegisteredPersonas(env);
  const registeredIds = new Set(registered.map((p) => p.id));
  const { detectedHarnesses, discoveredIds } = scanInstalledHarnessPeers(env);
  const workspaceIds = scanWorkspaceStores(cwd, registeredIds);

  const byId = new Map();
  for (const p of registered) byId.set(p.id, p);

  const ensureEntry = (id) => {
    if (byId.has(id)) return;
    if (id === safeSelf) {
      const selfDesc = loadSelfDescriptor(safeSelf);
      if (selfDesc) {
        byId.set(id, selfDesc);
        return;
      }
    }
    byId.set(id, {
      id,
      handle: id === 'cipherpunk' ? 'CipherPunk' : id,
      pipelinePriority: KNOWN_UNIVERSE_PRIORITIES[id] ?? NON_CORE_MIN_PRIORITY,
      storeFile: `.${id}.json`,
      wireEnvelope: OFFICIAL_WIRE_TAGS[id]
        ? `[${OFFICIAL_WIRE_TAGS[id]}]`
        : (id === 'cipherpunk' ? '[CIPHERPUNK-CRYPTO]' : `[${id.toUpperCase()}-WIRE]`),
    });
  };

  ensureEntry(safeSelf);
  for (const id of discoveredIds) ensureEntry(id);
  for (const id of workspaceIds) ensureEntry(id);

  const peerDescriptors = [...byId.values()].sort(comparePeers);
  const installedPeers = peerDescriptors.map((p) => p.id);
  const leader = peerDescriptors[0] || { id: safeSelf, pipelinePriority: KNOWN_UNIVERSE_PRIORITIES[safeSelf] ?? NON_CORE_MIN_PRIORITY };
  const protectedSiblingStores = Object.values(getDynamicPeerStoreFiles(safeSelf, env)).sort(asciiCompare);

  return {
    selfId: safeSelf,
    cwd,
    installedPeers,
    peerDescriptors,
    detectedHarnesses,
    protectedSiblingStores,
    leaderId: leader.id,
    isEnsembleLeader: leader.id === safeSelf,
    isEnsemble: installedPeers.length > 1,
    isMultiPeer: installedPeers.length > 1,
  };
}

function shouldDeferSessionStart(ensembleInfo, env = process.env) {
  if (!ensembleInfo) return false;
  const safeEnv = env || process.env;
  if (safeEnv.CREW_EAGER_LOAD === '1') return false;
  if (String(safeEnv.CREW_SOLO_PERSONA || safeEnv.CREW_ACTIVE_PERSONA || '').toLowerCase() === ensembleInfo.selfId) {
    return false;
  }
  return Boolean(ensembleInfo.isEnsemble);
}

function formatEnsembleRosterIndex(ensembleInfo) {
  const peers = (ensembleInfo && ensembleInfo.peerDescriptors) || [];
  if (peers.length === 0) return '';
  const list = peers.map((p) => `${p.handle || p.id} (/${p.id})`).join(', ');
  return `[CIPHERPUNK-CRYPTO] Crew Ensemble active (${peers.length} personas): ${list}. Hydrate any persona on demand via /<id>.`;
}

module.exports = {
  OFFICIAL_CORE_PRIORITIES,
  KNOWN_UNIVERSE_PRIORITIES,
  OFFICIAL_WIRE_TAGS,
  CREW_PIPELINE_ORDER,
  CREW_STORE_FILES,
  RESERVED_PERSONA_IDS,
  MAX_DESCRIPTOR_BYTES,
  NON_CORE_MIN_PRIORITY,
  getCrewConfigDir,
  getPersonasRegistryDir,
  getPresenceLogPath,
  clampPipelinePriority,
  validatePersonaDescriptor,
  loadRegisteredPersonas,
  resolveClaudePluginRoots,
  scanInstalledHarnessPeers,
  getDynamicPeerStoreFiles,
  detectCrewEnsemble,
  shouldDeferSessionStart,
  formatEnsembleRosterIndex,
};
