'use strict';
// Zero-dependency CipherPunk Code-Graph Ownership & `crew-graph` Coordinator (Option A).
//
// Ownership handoff contract between solo CipherPunk and CrewFlashMob:
//   - Solo persona mode (CrewFlashMob absent): CipherPunk installs `crew-graph` from
//     `https://github.com/openasocket/crew-graph` (SHA-256-verified prebuilt release binary
//     or `cargo install --git https://github.com/openasocket/crew-graph.git --locked crew-graph`)
//     and invokes `crew-graph build --json --owner cipherpunk --respect-owner`.
//   - CrewFlashMob takeover (`$CREW_CONFIG_DIR/graph-owner.json` or `.crew/graph.json` has
//     `owner === "crew-flashmob"`): CipherPunk yields writes completely, reads `.crew/graph.json`
//     read-only (with legacy read-only fallback `.propellerhead-graph/graph.json` ->
//     `rustygraphify-out/graph.json`), and delegates rebuilds to `crew-flashmob graph refresh`.
//
// Security invariants:
//   - Fail-closed symlink rejection on `$CREW_CONFIG_DIR`, `graph-owner.json`, and repo graph paths.
//   - `shell: false` execution with scrubbed child environment and strict argv arrays.
//   - Zero local user-home path leaks in JSON status outputs.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  filterWindowsPathext,
  getHomeDir,
  readRegularFileBounded,
  resolveCrewConfigDir,
} = require('./fs-safe');

const GRAPH_OWNER_SCHEMA_VERSION = 1;
const PERSONA_OWNER = 'cipherpunk';
const FLASHMOB_OWNER = 'crew-flashmob';
const CREW_GRAPH_BINARY = 'crew-graph';
const CREW_FLASHMOB_BINARY = 'crew-flashmob';
const CREW_GRAPH_REPO = 'openasocket/crew-graph';
const CREW_GRAPH_REPO_URL = `https://github.com/${CREW_GRAPH_REPO}`;
const CREW_GRAPH_RELEASE_BASE = `${CREW_GRAPH_REPO_URL}/releases/latest/download`;
const MIN_CREW_GRAPH_VERSION = '0.4.0';
const CREW_GRAPH_STORE_REL = '.crew/graph.json';
const LEGACY_PROPELLER_STORE_REL = '.propellerhead-graph/graph.json';
const LEGACY_RUSTY_STORE_REL = 'rustygraphify-out/graph.json';
const MAX_OWNER_FILE_BYTES = 16 * 1024;
const MAX_GRAPH_META_READ_BYTES = 4 * 1024 * 1024;
const DEFAULT_BUILD_TIMEOUT_MS = 60000;
const DEFAULT_VERSION_TIMEOUT_MS = 3000;
const OWNER_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const SEMVER_TOKEN_RE = /^v?(\d{1,5})\.(\d{1,5})\.(\d{1,5})(?:-([0-9A-Za-z.-]{1,32}))?$/;

const RELEASE_ASSETS = Object.freeze({
  'darwin:arm64': Object.freeze({
    asset: 'crew-graph-aarch64-apple-darwin.tar.gz',
    format: 'tar.gz',
    binaryName: 'crew-graph',
  }),
  'darwin:x64': Object.freeze({
    asset: 'crew-graph-x86_64-apple-darwin.tar.gz',
    format: 'tar.gz',
    binaryName: 'crew-graph',
  }),
  'linux:x64': Object.freeze({
    asset: 'crew-graph-x86_64-unknown-linux-gnu.tar.gz',
    format: 'tar.gz',
    binaryName: 'crew-graph',
  }),
  'linux:arm64': Object.freeze({
    asset: 'crew-graph-aarch64-unknown-linux-gnu.tar.gz',
    format: 'tar.gz',
    binaryName: 'crew-graph',
  }),
  'win32:x64': Object.freeze({
    asset: 'crew-graph-x86_64-pc-windows-msvc.zip',
    format: 'zip',
    binaryName: 'crew-graph.exe',
  }),
});

const SCRUBBED_ENV_KEYS = Object.freeze(new Set([
  'NODE_OPTIONS',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'LD_AUDIT',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'DYLD_FALLBACK_LIBRARY_PATH',
  'DYLD_FRAMEWORK_PATH',
  'BASH_ENV',
  'ENV',
  'PROMPT_COMMAND',
  'GIT_SSH_COMMAND',
  'GIT_EXEC_PATH',
]));

function scrubChildEnv(env = process.env) {
  const out = {};
  for (const [k, v] of Object.entries(env || {})) {
    if (v === undefined || v === null) continue;
    const upper = k.toUpperCase();
    if (SCRUBBED_ENV_KEYS.has(upper)) continue;
    if (upper.startsWith('LD_') || upper.startsWith('DYLD_') || upper.startsWith('BASH_FUNC_')) continue;
    out[k] = String(v);
  }
  return out;
}

function isValidOwnerId(raw) {
  return typeof raw === 'string' && OWNER_ID_RE.test(raw.trim());
}

function isEnclaveBlocked(env = process.env, explicitEnclave = false) {
  if (explicitEnclave === true) return true;
  if (!env || typeof env !== 'object') return false;
  for (const key of ['CREW_ENCLAVE', 'CIPHERPUNK_ENCLAVE', 'CREW_NO_NETWORK']) {
    const val = String(env[key] || '').trim().toLowerCase();
    if (val === '1' || val === 'true' || val === 'yes') return true;
  }
  return false;
}

function parseSemverParts(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 64) return null;
  const m = SEMVER_TOKEN_RE.exec(trimmed);
  if (!m) return null;
  const major = Number.parseInt(m[1], 10);
  const minor = Number.parseInt(m[2], 10);
  const patch = Number.parseInt(m[3], 10);
  const prerelease = m[4] || '';
  return {
    major,
    minor,
    patch,
    prerelease,
    normalized: `${major}.${minor}.${patch}${prerelease ? `-${prerelease}` : ''}`,
  };
}

/**
 * Linear O(N) semver extractor for `crew-graph --version` stdout/stderr (zero ReDoS).
 */
function parseCrewGraphVersion(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  const bounded = raw.slice(0, 512);
  for (const tok of bounded.split(/[\s,();]+/)) {
    if (!tok) continue;
    const parsed = parseSemverParts(tok);
    if (parsed) return parsed.normalized;
  }
  return null;
}

function compareSemver(a, b) {
  const pa = parseSemverParts(String(a || ''));
  const pb = parseSemverParts(String(b || ''));
  if (!pa || !pb) return null;
  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1;
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1;
  if (pa.patch !== pb.patch) return pa.patch < pb.patch ? -1 : 1;
  if (pa.prerelease === pb.prerelease) return 0;
  if (!pa.prerelease) return 1;
  if (!pb.prerelease) return -1;
  return pa.prerelease < pb.prerelease ? -1 : 1;
}

/**
 * Offline `<10 ms` binary version probe (`crew-graph --version`, `shell: false`, scrubbed env).
 */
function getCrewGraphVersion(binPath, options = {}) {
  if (typeof binPath !== 'string' || !binPath.trim()) return null;
  const env = options.env || process.env;
  const execFn = typeof options.spawnFn === 'function' ? options.spawnFn : spawnSync;
  const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0
    ? Math.min(options.timeoutMs, 10000)
    : DEFAULT_VERSION_TIMEOUT_MS;
  try {
    const res = execFn(binPath, ['--version'], {
      encoding: 'utf8',
      shell: false,
      env: scrubChildEnv(env),
      timeout: timeoutMs,
      maxBuffer: 16 * 1024,
    });
    if (!res || res.error || res.status !== 0) return null;
    return parseCrewGraphVersion(`${String(res.stdout || '')}\n${String(res.stderr || '')}`);
  } catch {
    return null;
  }
}

function formatGraphAbsentLine(reason) {
  const clean = String(reason || 'graph-missing').replace(/[\r\n]+/g, ' ').trim().slice(0, 160) || 'graph-missing';
  return `GRAPH-ABSENT: no reachability/sink analysis (reason=${clean})`;
}

function resolveCrewGraphReleaseAsset(platform = process.platform, arch = process.arch) {
  const key = `${String(platform || '').toLowerCase()}:${String(arch || '').toLowerCase()}`;
  const spec = RELEASE_ASSETS[key];
  if (!spec) return null;
  return {
    asset: spec.asset,
    format: spec.format,
    binaryName: spec.binaryName,
    archiveUrl: `${CREW_GRAPH_RELEASE_BASE}/${spec.asset}`,
    checksumsUrl: `${CREW_GRAPH_RELEASE_BASE}/SHA256SUMS.txt`,
  };
}

function parseSha256Sums(text, assetName) {
  if (typeof text !== 'string' || typeof assetName !== 'string' || !assetName.trim()) return null;
  const target = assetName.trim();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const m = line.match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
    if (!m) continue;
    const digest = m[1].toLowerCase();
    const fileField = m[2].trim().replace(/^\.\//, '');
    if (fileField === target || path.posix.basename(fileField) === target) {
      return digest;
    }
  }
  return null;
}

function verifySha256Buffer(buf, expectedHex) {
  if (!Buffer.isBuffer(buf) || typeof expectedHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(expectedHex.trim())) {
    return { ok: false, actual: null, expected: expectedHex || null };
  }
  const actual = crypto.createHash('sha256').update(buf).digest('hex');
  const expected = expectedHex.trim().toLowerCase();
  const ok = crypto.timingSafeEqual(Buffer.from(actual, 'hex'), Buffer.from(expected, 'hex'));
  return { ok, actual, expected };
}

function resolveGraphOwnerPath(env = process.env, crewConfigDir = null) {
  const baseDir = crewConfigDir ? path.resolve(crewConfigDir) : resolveCrewConfigDir(env);
  return {
    configDir: baseDir,
    ownerPath: path.join(baseDir, 'graph-owner.json'),
  };
}

function resolveStopDirForConfig(configDir, env = process.env) {
  try {
    const home = getHomeDir(env);
    if (home) {
      const resolvedHome = path.resolve(home);
      const resolvedCfg = path.resolve(configDir);
      if (resolvedCfg === resolvedHome || resolvedCfg.startsWith(`${resolvedHome}${path.sep}`)) {
        return resolvedHome;
      }
    }
  } catch { /* ignore */ }
  return path.dirname(path.resolve(configDir));
}

/**
 * Read `$CREW_CONFIG_DIR/graph-owner.json` fail-closed.
 * Throws on symlink tampering; returns `{ exists: false, ownedByFlashmob: false }` when absent.
 */
function readGraphOwner(options = {}) {
  const env = options.env || process.env;
  const { configDir, ownerPath } = resolveGraphOwnerPath(env, options.crewConfigDir || null);
  const stopDir = resolveStopDirForConfig(configDir, env);

  assertNoAncestorSymlinks(ownerPath, 'graph-owner.json', stopDir);
  const st = assertNotSymlinkIfExists(ownerPath, 'graph-owner.json');
  if (!st || !st.isFile()) {
    return {
      exists: false,
      owner: null,
      ownedByFlashmob: false,
      version: null,
      binary: CREW_GRAPH_BINARY,
      storePath: CREW_GRAPH_STORE_REL,
      repoUrl: CREW_GRAPH_REPO_URL,
      updatedAt: null,
      ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
    };
  }

  const raw = readRegularFileBounded(ownerPath, MAX_OWNER_FILE_BYTES, 'graph-owner.json', stopDir);
  let parsed = null;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {
      exists: true,
      owner: null,
      ownedByFlashmob: false,
      version: null,
      binary: CREW_GRAPH_BINARY,
      storePath: CREW_GRAPH_STORE_REL,
      repoUrl: CREW_GRAPH_REPO_URL,
      updatedAt: null,
      ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
      invalid: true,
    };
  }

  const owner = parsed && isValidOwnerId(parsed.owner) ? parsed.owner.trim() : null;
  return {
    exists: true,
    owner,
    ownedByFlashmob: owner === FLASHMOB_OWNER,
    version: parsed && typeof parsed.version === 'string' ? parsed.version : null,
    binary: parsed && typeof parsed.binary === 'string' ? parsed.binary : CREW_GRAPH_BINARY,
    storePath: parsed && typeof parsed.storePath === 'string' ? parsed.storePath : CREW_GRAPH_STORE_REL,
    repoUrl: parsed && typeof parsed.repoUrl === 'string' ? parsed.repoUrl : CREW_GRAPH_REPO_URL,
    updatedAt: parsed && typeof parsed.updatedAt === 'string' ? parsed.updatedAt : null,
    ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
  };
}

/**
 * Inspect repo code-graph metadata in canonical priority order:
 *   1. `.crew/graph.json`
 *   2. `.propellerhead-graph/graph.json` (read-only legacy fallback)
 *   3. `rustygraphify-out/graph.json` (read-only legacy fallback)
 */
function inspectRepoGraphMetadata(cwd) {
  const resolvedCwd = path.resolve(cwd || process.cwd());
  const candidates = [
    { rel: CREW_GRAPH_STORE_REL, source: 'crew-graph' },
    { rel: LEGACY_PROPELLER_STORE_REL, source: 'propeller-graph' },
    { rel: LEGACY_RUSTY_STORE_REL, source: 'rustygraphify' },
  ];

  for (const cand of candidates) {
    const full = path.join(resolvedCwd, ...cand.rel.split('/'));
    try {
      assertNoAncestorSymlinks(full, cand.rel, resolvedCwd);
      const st = assertNotSymlinkIfExists(full, cand.rel);
      if (!st || !st.isFile()) continue;

      let owner = null;
      let schema = null;
      let generatorVersion = null;
      if (st.size > 0 && st.size <= MAX_GRAPH_META_READ_BYTES) {
        try {
          const raw = readRegularFileBounded(full, MAX_GRAPH_META_READ_BYTES, cand.rel, resolvedCwd);
          const parsed = JSON.parse(raw);
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            owner = isValidOwnerId(parsed.owner) ? parsed.owner.trim() : null;
            schema = typeof parsed.schema === 'string' ? parsed.schema : null;
            const rawGen = parsed.generatorVersion || parsed.generator_version || parsed.toolVersion || null;
            generatorVersion = typeof rawGen === 'string' ? parseCrewGraphVersion(rawGen) : null;
          }
        } catch {
          // leave metadata null if unparseable
        }
      }

      return {
        present: true,
        path: cand.rel,
        source: cand.source,
        owner,
        schema,
        generatorVersion,
        bytes: st.size,
      };
    } catch {
      // Fail closed: skip tampered/symlinked path
    }
  }

  return {
    present: false,
    path: CREW_GRAPH_STORE_REL,
    source: 'none',
    owner: null,
    schema: null,
    generatorVersion: null,
    bytes: null,
  };
}

function getGraphOwnership(options = {}) {
  const env = options.env || process.env;
  const cwd = options.cwd ? path.resolve(options.cwd) : null;
  const globalOwner = readGraphOwner({ env, crewConfigDir: options.crewConfigDir || null });
  const repoGraph = cwd ? inspectRepoGraphMetadata(cwd) : {
    present: false,
    path: CREW_GRAPH_STORE_REL,
    source: 'none',
    owner: null,
    schema: null,
    generatorVersion: null,
    bytes: null,
  };

  const repoOwnedByFlashmob = repoGraph.present && repoGraph.path === CREW_GRAPH_STORE_REL && repoGraph.owner === FLASHMOB_OWNER;
  const ownedByFlashmob = Boolean(globalOwner.ownedByFlashmob || repoOwnedByFlashmob);
  const effectiveOwner = ownedByFlashmob
    ? FLASHMOB_OWNER
    : (globalOwner.owner || repoGraph.owner || null);
  const ownershipSource = globalOwner.ownedByFlashmob
    ? 'global-owner-file'
    : repoOwnedByFlashmob
      ? 'repo-graph'
      : globalOwner.owner
        ? 'global-owner-file'
        : repoGraph.owner
          ? 'repo-graph'
          : 'none';

  return {
    schemaVersion: GRAPH_OWNER_SCHEMA_VERSION,
    owner: effectiveOwner,
    ownedByFlashmob,
    ownershipSource,
    globalOwner,
    repoGraph,
    delegateCommand: 'crew-flashmob graph refresh',
    bootstrapCommand: ownedByFlashmob
      ? 'crew-flashmob graph build'
      : 'crew-graph build --json --owner cipherpunk --respect-owner',
    soloBuildCommand: 'crew-graph build --json --owner cipherpunk --respect-owner',
    upgradeCommand: ownedByFlashmob
      ? 'crew-flashmob graph upgrade'
      : 'node scripts/install-tools.js --tools crew-graph --upgrade',
  };
}

function findExecutableBinary(binaryName, env = process.env, options = {}) {
  const platform = options.platform || process.platform;
  const isWin = platform === 'win32';
  const sep = isWin ? ';' : ':';
  const pathEnv = (env && (env.PATH || env.Path)) || '';
  const searchDirs = [];
  const seen = new Set();
  const addDir = (d) => {
    if (typeof d !== 'string' || !d.trim()) return;
    const resolved = path.resolve(d.trim());
    if (!seen.has(resolved)) {
      seen.add(resolved);
      searchDirs.push(resolved);
    }
  };

  for (const entry of String(pathEnv).split(sep)) addDir(entry);
  try {
    const home = getHomeDir(env);
    if (home) {
      addDir(path.join(home, '.local', 'bin'));
      addDir(path.join(home, '.cargo', 'bin'));
    }
  } catch { /* ignore */ }
  try {
    addDir(path.join(resolveCrewConfigDir(env), 'bin'));
  } catch { /* ignore */ }

  const exts = isWin ? filterWindowsPathext(env && env.PATHEXT) : [''];
  for (const dir of searchDirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binaryName}${ext}` : binaryName);
      try {
        const st = fs.lstatSync(candidate);
        if (st.isSymbolicLink()) {
          const target = fs.statSync(candidate);
          if (!target.isFile()) continue;
        } else if (!st.isFile()) {
          continue;
        }
        if (!isWin) fs.accessSync(candidate, fs.constants.X_OK);
        return { found: true, binary: binaryName, path: candidate };
      } catch { /* next */ }
    }
  }

  return { found: false, binary: null, path: null };
}

function findCrewGraphBinary(env = process.env, options = {}) {
  return findExecutableBinary(CREW_GRAPH_BINARY, env, options);
}

function findCrewFlashmobBinary(env = process.env, options = {}) {
  return findExecutableBinary(CREW_FLASHMOB_BINARY, env, options);
}

function buildSoloCrewGraphArgs(options = {}) {
  const cwd = path.resolve(options.cwd || process.cwd());
  const args = ['build', '--json', '--owner', PERSONA_OWNER, '--respect-owner', '--root', cwd];
  if (options.force) args.push('--force');
  return args;
}

/**
 * Build `.crew/graph.json` in solo CipherPunk mode using `--owner cipherpunk --respect-owner`.
 * Yields automatically (read-only deferral) when CrewFlashMob owns the graph.
 */
function runSoloGraphBuild(options = {}) {
  const env = options.env || process.env;
  const cwd = path.resolve(options.cwd || process.cwd());
  const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0
    ? Math.min(options.timeoutMs, 300000)
    : DEFAULT_BUILD_TIMEOUT_MS;
  const execFn = typeof options.spawnFn === 'function' ? options.spawnFn : spawnSync;

  const ownership = getGraphOwnership({ env, cwd, crewConfigDir: options.crewConfigDir || null });
  if (ownership.ownedByFlashmob) {
    return {
      schemaVersion: GRAPH_OWNER_SCHEMA_VERSION,
      ok: true,
      deferred: true,
      owner: FLASHMOB_OWNER,
      ownedByFlashmob: true,
      ownershipSource: ownership.ownershipSource,
      graphPath: ownership.repoGraph.present ? ownership.repoGraph.path : CREW_GRAPH_STORE_REL,
      delegateCommand: ownership.delegateCommand,
      message: `Graph is owned by ${FLASHMOB_OWNER}; CipherPunk reads ${CREW_GRAPH_STORE_REL} read-only. Run \`${ownership.delegateCommand}\` to rebuild.`,
    };
  }

  const bin = options.binaryPath
    ? { found: true, binary: CREW_GRAPH_BINARY, path: options.binaryPath }
    : findCrewGraphBinary(env, { platform: options.platform });
  if (!bin.found) {
    return {
      schemaVersion: GRAPH_OWNER_SCHEMA_VERSION,
      ok: false,
      deferred: false,
      owner: PERSONA_OWNER,
      ownedByFlashmob: false,
      binaryAvailable: false,
      graphPath: CREW_GRAPH_STORE_REL,
      error: `crew-graph binary not found; install via \`node scripts/install-tools.js --tools crew-graph\` or \`cargo install --git ${CREW_GRAPH_REPO_URL}.git --locked crew-graph\``,
    };
  }

  const args = buildSoloCrewGraphArgs({ cwd, force: Boolean(options.force) });
  const res = execFn(bin.path, args, {
    encoding: 'utf8',
    shell: false,
    env: scrubChildEnv(env),
    timeout: timeoutMs,
    maxBuffer: 256 * 1024,
  });

  if (res.error) {
    return {
      schemaVersion: GRAPH_OWNER_SCHEMA_VERSION,
      ok: false,
      deferred: false,
      owner: PERSONA_OWNER,
      ownedByFlashmob: false,
      binaryAvailable: true,
      graphPath: CREW_GRAPH_STORE_REL,
      command: [CREW_GRAPH_BINARY, ...args],
      error: res.error.message || 'crew-graph execution failed',
    };
  }

  if (res.status !== 0) {
    return {
      schemaVersion: GRAPH_OWNER_SCHEMA_VERSION,
      ok: false,
      deferred: false,
      owner: PERSONA_OWNER,
      ownedByFlashmob: false,
      binaryAvailable: true,
      graphPath: CREW_GRAPH_STORE_REL,
      command: [CREW_GRAPH_BINARY, ...args],
      exitCode: res.status,
      error: String(res.stderr || res.stdout || '').trim().slice(0, 300) || `crew-graph exited with code ${res.status}`,
    };
  }

  let buildJson = null;
  try {
    buildJson = JSON.parse(String(res.stdout || '').trim());
  } catch {
    buildJson = null;
  }

  return {
    schemaVersion: GRAPH_OWNER_SCHEMA_VERSION,
    ok: true,
    deferred: false,
    owner: (buildJson && isValidOwnerId(buildJson.owner) ? buildJson.owner.trim() : PERSONA_OWNER),
    ownedByFlashmob: false,
    binaryAvailable: true,
    graphPath: CREW_GRAPH_STORE_REL,
    command: [CREW_GRAPH_BINARY, ...args],
    nodeCount: buildJson && Number.isInteger(buildJson.nodeCount) ? buildJson.nodeCount : null,
    edgeCount: buildJson && Number.isInteger(buildJson.edgeCount) ? buildJson.edgeCount : null,
  };
}

/**
 * Deterministic `$0` graph bootstrapper for code repos:
 * - Honors `CREW_GRAPH_NAVIGATION_MODE=disabled|off|0` with explicit `GRAPH-ABSENT` disclosure.
 * - Returns immediately (`rebuilt: false`, `warning: null`) when a repo graph is already present
 *   and up to date with the installed `crew-graph` binary.
 * - When `.crew/graph.json` is missing and `crew-graph` is available, bootstraps via
 *   `crew-flashmob graph build` (when `$CREW_CONFIG_DIR/graph-owner.json` sets `owner: "crew-flashmob"`)
 *   or `crew-graph build --json --owner cipherpunk --respect-owner` (solo).
 * - Never fails silently: returns explicit `graphStatus: 'absent'` +
 *   `warning: 'GRAPH-ABSENT: no reachability/sink analysis (reason=<...>)'` whenever no graph is available.
 */
function ensureRepoGraph(options = {}) {
  const env = options.env || process.env;
  const cwd = path.resolve(options.cwd || process.cwd());
  const autoBuild = options.autoBuild !== false;
  const refreshIfStaleGenerator = options.refreshIfStaleGenerator !== false;
  const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0
    ? Math.min(options.timeoutMs, 300000)
    : DEFAULT_BUILD_TIMEOUT_MS;
  const execFn = typeof options.spawnFn === 'function' ? options.spawnFn : spawnSync;
  const navMode = String((env && env.CREW_GRAPH_NAVIGATION_MODE) || '').trim().toLowerCase();

  if (navMode === 'disabled' || navMode === 'off' || navMode === '0') {
    return {
      available: false,
      graphStatus: 'absent',
      rebuilt: false,
      reason: 'CREW_GRAPH_NAVIGATION_MODE=disabled',
      warning: formatGraphAbsentLine('CREW_GRAPH_NAVIGATION_MODE=disabled'),
    };
  }

  const ownership = getGraphOwnership({ env, cwd, crewConfigDir: options.crewConfigDir || null });
  const meta = ownership.repoGraph;
  const bin = options.binaryPath
    ? { found: true, binary: CREW_GRAPH_BINARY, path: options.binaryPath }
    : findCrewGraphBinary(env, { platform: options.platform });
  const binaryVersion = bin.found
    ? getCrewGraphVersion(bin.path, { env, spawnFn: options.versionSpawnFn || options.spawnFn })
    : null;
  const outdated = Boolean(binaryVersion && compareSemver(binaryVersion, MIN_CREW_GRAPH_VERSION) < 0);
  const staleGenerator = Boolean(
    refreshIfStaleGenerator &&
    meta.present &&
    meta.source === 'crew-graph' &&
    meta.generatorVersion &&
    binaryVersion &&
    compareSemver(meta.generatorVersion, binaryVersion) < 0
  );

  if (meta.present && !staleGenerator) {
    return {
      available: true,
      graphStatus: 'present',
      rebuilt: false,
      source: meta.source,
      path: meta.path,
      owner: ownership.owner,
      ownedByFlashmob: ownership.ownedByFlashmob,
      binaryVersion,
      minRecommendedVersion: MIN_CREW_GRAPH_VERSION,
      outdated,
      generatorVersion: meta.generatorVersion,
      warning: null,
    };
  }

  if (!bin.found) {
    if (meta.present) {
      return {
        available: true,
        graphStatus: 'present',
        rebuilt: false,
        source: meta.source,
        path: meta.path,
        owner: ownership.owner,
        ownedByFlashmob: ownership.ownedByFlashmob,
        binaryVersion: null,
        minRecommendedVersion: MIN_CREW_GRAPH_VERSION,
        outdated: false,
        generatorVersion: meta.generatorVersion,
        warning: null,
      };
    }
    return {
      available: false,
      graphStatus: 'absent',
      rebuilt: false,
      reason: 'crew-graph-missing',
      bootstrapCommand: ownership.bootstrapCommand,
      warning: formatGraphAbsentLine('crew-graph binary not found'),
    };
  }

  if (!autoBuild) {
    return {
      available: false,
      graphStatus: 'absent',
      rebuilt: false,
      reason: 'graph-missing',
      bootstrapCommand: ownership.bootstrapCommand,
      warning: formatGraphAbsentLine('graph-missing'),
    };
  }

  // Bootstrap via crew-flashmob when crew-flashmob owns the graph; else solo crew-graph build
  if (ownership.ownedByFlashmob) {
    const fmBin = options.flashmobBinaryPath
      ? { found: true, binary: CREW_FLASHMOB_BINARY, path: options.flashmobBinaryPath }
      : findCrewFlashmobBinary(env, { platform: options.platform });
    if (!fmBin.found) {
      return {
        available: false,
        graphStatus: 'absent',
        rebuilt: false,
        owner: FLASHMOB_OWNER,
        ownedByFlashmob: true,
        reason: 'crew-flashmob-missing',
        bootstrapCommand: 'crew-flashmob graph build',
        warning: formatGraphAbsentLine('crew-flashmob binary not found for owner=crew-flashmob bootstrap'),
      };
    }
    const fmArgs = ['graph', 'build', '--root', cwd, '--json'];
    const fmRes = execFn(fmBin.path, fmArgs, {
      encoding: 'utf8',
      shell: false,
      env: scrubChildEnv(env),
      timeout: timeoutMs,
      maxBuffer: 256 * 1024,
    });
    if (!fmRes || fmRes.error || fmRes.status !== 0) {
      const detail = fmRes && fmRes.error
        ? fmRes.error.message
        : `exit ${fmRes ? fmRes.status : 'unknown'}`;
      return {
        available: false,
        graphStatus: 'absent',
        rebuilt: false,
        owner: FLASHMOB_OWNER,
        ownedByFlashmob: true,
        command: [CREW_FLASHMOB_BINARY, ...fmArgs],
        reason: `build-failed (${detail})`,
        warning: formatGraphAbsentLine(`crew-flashmob graph build failed: ${detail}`),
      };
    }
    return {
      available: true,
      graphStatus: 'present',
      rebuilt: true,
      source: 'crew-graph',
      path: CREW_GRAPH_STORE_REL,
      owner: FLASHMOB_OWNER,
      ownedByFlashmob: true,
      command: [CREW_FLASHMOB_BINARY, ...fmArgs],
      binaryVersion,
      minRecommendedVersion: MIN_CREW_GRAPH_VERSION,
      outdated,
      warning: null,
    };
  }

  const soloRes = runSoloGraphBuild({
    env,
    cwd,
    crewConfigDir: options.crewConfigDir || null,
    binaryPath: bin.path,
    platform: options.platform,
    timeoutMs,
    force: staleGenerator || Boolean(options.force),
    spawnFn: execFn,
  });
  if (!soloRes.ok) {
    const detail = soloRes.error || 'solo build failed';
    return {
      available: false,
      graphStatus: 'absent',
      rebuilt: false,
      owner: PERSONA_OWNER,
      ownedByFlashmob: false,
      command: soloRes.command || null,
      reason: `build-failed (${detail})`,
      warning: formatGraphAbsentLine(`crew-graph build failed: ${detail}`),
    };
  }

  return {
    available: true,
    graphStatus: 'present',
    rebuilt: true,
    source: 'crew-graph',
    path: soloRes.graphPath || CREW_GRAPH_STORE_REL,
    owner: soloRes.owner,
    ownedByFlashmob: false,
    command: soloRes.command || null,
    binaryVersion,
    minRecommendedVersion: MIN_CREW_GRAPH_VERSION,
    outdated,
    nodeCount: soloRes.nodeCount,
    edgeCount: soloRes.edgeCount,
    warning: null,
  };
}

module.exports = {
  GRAPH_OWNER_SCHEMA_VERSION,
  PERSONA_OWNER,
  FLASHMOB_OWNER,
  CREW_GRAPH_BINARY,
  CREW_FLASHMOB_BINARY,
  CREW_GRAPH_REPO,
  CREW_GRAPH_REPO_URL,
  CREW_GRAPH_RELEASE_BASE,
  MIN_CREW_GRAPH_VERSION,
  CREW_GRAPH_STORE_REL,
  LEGACY_PROPELLER_STORE_REL,
  LEGACY_RUSTY_STORE_REL,
  RELEASE_ASSETS,
  isValidOwnerId,
  isEnclaveBlocked,
  parseSemverParts,
  parseCrewGraphVersion,
  compareSemver,
  getCrewGraphVersion,
  formatGraphAbsentLine,
  resolveCrewGraphReleaseAsset,
  parseSha256Sums,
  verifySha256Buffer,
  resolveGraphOwnerPath,
  readGraphOwner,
  inspectRepoGraphMetadata,
  getGraphOwnership,
  findCrewGraphBinary,
  findCrewFlashmobBinary,
  buildSoloCrewGraphArgs,
  runSoloGraphBuild,
  ensureRepoGraph,
};
