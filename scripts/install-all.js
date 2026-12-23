#!/usr/bin/env node
'use strict';
// Cross-platform 9-harness installer & Crew Registry registrar for CipherPunk (scripts/install-all.js).
// Supports --harness, --dry-run, --no-pull, --antigravity-mode=skills|agents (default skills 1x),
// --json, lstatSync symlink fail-closed, atomic writes, shell: false, and Crew presence registration.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { applyAntigravityPluginMode, normalizeAntigravityMode } = require('./antigravity-mode');
const { syncCursorHarness } = require('./cursor-sync');
const {
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  assertNoSymlinksInTree,
  readRegularFileBounded,
  readJsonObjectBounded,
  isPlainObject,
  writeAtomicNoFollow,
  appendNoFollow,
  copyTreeSafe,
  filterWindowsPathext,
  getHomeDir,
} = require('../lib/fs-safe');
const { checkCrewStoreJson, containsUuid } = require('../lib/censor');
const {
  getCrewConfigDir,
  getPersonasRegistryDir,
  getPresenceLogPath,
  validatePersonaDescriptor,
} = require('../hooks/ensemble');

const ROOT = path.resolve(__dirname, '..');
const PLUGIN_ID = 'cipherpunk';
const REPO_SLUG = 'openasocket/CipherPunk';
const REPO_URL = 'https://github.com/openasocket/CipherPunk';
const PERSONA_MANIFEST_FILE = path.join(ROOT, 'crew-persona.json');
const MAX_PRESENCE_LINE_BYTES = 4096;
const MAX_CONFIG_BYTES = 1024 * 1024;
const MAX_MANIFEST_BYTES = 256 * 1024;

const SCRUBBED_CHILD_ENV_KEYS = new Set([
  'NODE_OPTIONS',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'GIT_SSH_COMMAND',
  'GIT_EXEC_PATH',
  'BASH_ENV',
  'ENV',
  'PROMPT_COMMAND',
]);

const SUPPORTED_HARNESSES = Object.freeze([
  'claude',
  'codex',
  'copilot',
  'cursor',
  'grok',
  'antigravity',
  'gemini',
  'pi',
  'opencode',
]);
const HARNESS_ALLOWLIST = new Set(SUPPORTED_HARNESSES);

const HARNESS_LABELS = Object.freeze({
  claude: 'Claude Code',
  codex: 'OpenAI Codex',
  copilot: 'GitHub Copilot CLI',
  cursor: 'Cursor',
  grok: 'Grok CLI',
  antigravity: 'Antigravity CLI',
  gemini: 'Gemini CLI',
  pi: 'Pi / Oh My Pi',
  opencode: 'OpenCode / Kilo',
});

const SYNC_ITEMS = [
  'AGENTS.md',
  'CLAUDE.md',
  'CREW_PROTOCOL.md',
  'README.md',
  'INSTALL.md',
  'SPEC.md',
  'LICENSE',
  'crew-persona.json',
  'package.json',
  'plugin.json',
  'gemini-extension.json',
  'lib',
  'engine',
  '.claude-plugin',
  '.cursor-plugin',
  'rules',
  '.codex-plugin',
  '.github',
  '.grok-plugin',
  '.opencode',
  'pi-extension',
  'agents',
  'skills',
  'hooks',
  'assets',
];

function pathExistsOrSymlink(targetPath) {
  try {
    fs.lstatSync(targetPath);
    return true;
  } catch (err) {
    if (err && err.code === 'ENOENT') return false;
    return fs.existsSync(targetPath);
  }
}

function scrubChildEnv(env = process.env) {
  const clean = {};
  for (const [k, v] of Object.entries(env || {})) {
    if (!SCRUBBED_CHILD_ENV_KEYS.has(k.toUpperCase())) clean[k] = v;
  }
  return clean;
}

function readCurrentVersion() {
  try {
    const pkg = readJsonObjectBounded(path.join(ROOT, 'package.json'), MAX_MANIFEST_BYTES, 'package.json');
    return typeof pkg.version === 'string' && pkg.version.trim() ? pkg.version.trim() : '0.2.7';
  } catch {
    return '0.2.7';
  }
}

function findBinaryOnPath(binaryName, env = process.env) {
  if (typeof binaryName !== 'string' || !binaryName.trim()) return null;
  const isWin = process.platform === 'win32';
  const home = getHomeDir(env);
  const sep = isWin ? ';' : ':';
  const rawDirs = String((env && env.PATH) || '').split(sep).filter(Boolean);
  const extraDirs = isWin
    ? [path.join(home, '.grok', 'bin')]
    : [path.join(home, '.grok', 'bin'), path.join(home, '.local', 'bin'), '/opt/homebrew/bin', '/usr/local/bin'];
  const dirs = [...new Set([...rawDirs, ...extraDirs])];
  const exts = isWin ? filterWindowsPathext(env && env.PATHEXT) : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binaryName}${ext}` : binaryName);
      try {
        const st = fs.statSync(candidate);
        if (!st.isFile()) continue;
        if (!isWin) fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      } catch { /* next */ }
    }
  }
  return null;
}

function runCliSafe(binPath, args, env = process.env, timeoutMs = 20000) {
  const res = spawnSync(binPath, args, {
    cwd: ROOT,
    env: scrubChildEnv(env),
    encoding: 'utf8',
    timeout: timeoutMs,
    shell: false,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: res.status === 0,
    status: res.status ?? -1,
    stdout: String(res.stdout || '').trim(),
    stderr: String(res.stderr || '').trim(),
  };
}

function createSyncFilter(srcRoot) {
  const resolvedSrc = path.resolve(srcRoot);
  return function syncFilter(srcPath) {
    if (path.basename(srcPath) === '.DS_Store') return false;
    const rel = path.relative(resolvedSrc, srcPath);
    if (!rel) return true;
    const norm = rel.split(path.sep).join('/');
    if (norm === '.github/workflows' || norm.startsWith('.github/workflows/')) return false;
    if (norm.startsWith('assets/') && /\.(?:png|ico)$/i.test(norm)) return false;
    return true;
  };
}

function copyTreeFiltered(srcRoot, destDir, label = 'plugin sync directory', stopDir = null) {
  return copyTreeSafe(srcRoot, destDir, { items: SYNC_ITEMS, filter: createSyncFilter(srcRoot), label, stopDir });
}

function resolveEnvDirOverride(env, key, fallbackPath) {
  const raw = env && typeof env[key] === 'string' ? env[key].trim() : '';
  return raw ? path.resolve(raw) : fallbackPath;
}

function resolveStopDir(targetRoot, home) {
  const resolvedHome = path.resolve(home);
  const resolvedTarget = path.resolve(targetRoot);
  const insideHome =
    resolvedTarget === resolvedHome || resolvedTarget.startsWith(`${resolvedHome}${path.sep}`);
  return insideHome ? resolvedHome : path.dirname(resolvedTarget);
}

function isClaudeProfileDirectory(dirPath) {
  try {
    const st = fs.lstatSync(dirPath);
    if (st.isSymbolicLink() || !st.isDirectory()) return false;
    for (const marker of ['settings.json', '.claude.json', 'plugins', 'projects']) {
      if (pathExistsOrSymlink(path.join(dirPath, marker))) return true;
    }
    return false;
  } catch {
    return false;
  }
}

function discoverClaudeConfigRoots(home, env, binPath) {
  const explicit = env && typeof env.CLAUDE_CONFIG_DIR === 'string' && env.CLAUDE_CONFIG_DIR.trim()
    ? env.CLAUDE_CONFIG_DIR.trim()
    : '';
  if (explicit) {
    const root = resolveEnvDirOverride(env, 'CLAUDE_CONFIG_DIR', path.join(home, '.claude'));
    return pathExistsOrSymlink(root) || binPath ? [root] : [];
  }

  const roots = [];
  const defaultRoot = path.join(home, '.claude');
  if (pathExistsOrSymlink(defaultRoot) || binPath) {
    roots.push(defaultRoot);
  }

  try {
    const homeSt = fs.lstatSync(home);
    if (!homeSt.isSymbolicLink() && homeSt.isDirectory()) {
      const entries = fs.readdirSync(home).sort();
      for (const name of entries) {
        if (!/^\.claude-[A-Za-z0-9._-]+$/.test(name)) continue;
        const candidate = path.join(home, name);
        if (isClaudeProfileDirectory(candidate)) {
          roots.push(candidate);
        }
      }
    }
  } catch {
    // Ignore unreadable home directory
  }

  return roots;
}

function mergeGrokEnabledPluginsToml(existingToml, pluginName = PLUGIN_ID) {
  const text = String(existingToml || '');
  const sectionRe = /(\[plugins\][^\r\n]*(?:\r?\n(?!\[)[^\r\n]*)*?\r?\n\s*enabled\s*=\s*\[)([\s\S]*?)(\])/;
  const m = text.match(sectionRe);
  if (m) {
    const inner = m[2];
    if (inner.includes(`"${pluginName}"`) || inner.includes(`'${pluginName}'`)) return text;
    const trimmed = inner.trim();
    const nextInner = trimmed ? `${trimmed}, "${pluginName}"` : `"${pluginName}"`;
    return text.replace(sectionRe, `$1${nextInner}$3`);
  }
  if (/^\[plugins\]\s*$/m.test(text)) {
    return text.replace(/^\[plugins\]\s*$/m, `[plugins]\nenabled = ["${pluginName}"]`);
  }
  const block = `[plugins]\nenabled = ["${pluginName}"]\n`;
  return text.trim().length === 0 ? block : `${text.trimEnd()}\n\n${block}`;
}

function mergeCodexConfigToml(existingToml, pluginName = PLUGIN_ID, repoUrl = REPO_URL) {
  let out = String(existingToml || '');
  let changed = false;
  const mpHeader = `[marketplaces.${pluginName}]`;
  if (!out.includes(mpHeader)) {
    const block = `${mpHeader}\nsource_type = "git"\nsource = "${repoUrl}.git"\n`;
    out = out.trim().length === 0 ? block : `${out.trimEnd()}\n\n${block}`;
    changed = true;
  }
  const plHeader = `[plugins."${pluginName}@${pluginName}"]`;
  if (!out.includes(plHeader)) {
    const block = `${plHeader}\nenabled = true\n`;
    out = out.trim().length === 0 ? block : `${out.trimEnd()}\n\n${block}`;
    changed = true;
  }
  return { content: out, changed };
}

function syncSingleClaudeConfigRoot(claudeRoot, home, version) {
  const stopDir = resolveStopDir(claudeRoot, home);
  assertNoAncestorSymlinks(claudeRoot, 'Claude config directory', stopDir);
  const rootSt = assertNotSymlinkIfExists(claudeRoot, 'Claude config directory');
  if (rootSt && !rootSt.isDirectory()) {
    throw new Error(`Invalid Claude config directory: must be a directory (${claudeRoot})`);
  }

  const pluginsRoot = path.join(claudeRoot, 'plugins');
  assertNoAncestorSymlinks(pluginsRoot, 'Claude plugins directory', stopDir);
  const pluginsSt = assertNotSymlinkIfExists(pluginsRoot, 'Claude plugins directory');
  if (pluginsSt && !pluginsSt.isDirectory()) {
    throw new Error(`Invalid Claude plugins directory: must be a directory (${pluginsRoot})`);
  }

  const mpDir = path.join(pluginsRoot, 'marketplaces', PLUGIN_ID);
  const cacheDir = path.join(pluginsRoot, 'cache', PLUGIN_ID, PLUGIN_ID, version);
  assertNoSymlinksInTree(mpDir, 'Claude marketplace directory');
  assertNoSymlinksInTree(cacheDir, 'Claude cache directory');
  fs.mkdirSync(pluginsRoot, { recursive: true });
  copyTreeFiltered(ROOT, mpDir, 'Claude marketplace directory', stopDir);
  copyTreeFiltered(ROOT, cacheDir, 'Claude cache directory', stopDir);
  return { claudeRoot, mpDir, cacheDir };
}

function syncClaudeCode(binPath, home, version, opts) {
  const roots = discoverClaudeConfigRoots(home, opts.env, binPath);
  if (roots.length === 0) {
    return { id: 'claude', harness: HARNESS_LABELS.claude, detected: false, action: 'skipped (not installed)' };
  }
  const profiles = roots.map((r) => path.basename(r));
  const profileSuffix = roots.length > 1
    ? ` across ${roots.length} profiles (${profiles.join(', ')})`
    : '';
  if (opts.dryRun) {
    return {
      id: 'claude',
      harness: HARNESS_LABELS.claude,
      detected: true,
      binary: binPath || roots[0],
      profiles,
      action: `would update${profileSuffix} to v${version}`,
    };
  }
  for (const claudeRoot of roots) {
    syncSingleClaudeConfigRoot(claudeRoot, home, version);
  }
  return {
    id: 'claude',
    harness: HARNESS_LABELS.claude,
    detected: true,
    binary: binPath || roots[0],
    profiles,
    action: `cache synced${profileSuffix} -> v${version}`,
  };
}

function syncCodex(binPath, home, version, opts) {
  const codexRoot = opts.env.CODEX_HOME || path.join(home, '.codex');
  if (!binPath && !pathExistsOrSymlink(codexRoot)) {
    return { id: 'codex', harness: HARNESS_LABELS.codex, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'codex', harness: HARNESS_LABELS.codex, detected: true, binary: binPath || codexRoot, action: `would update to v${version}` };
  }
  assertNoAncestorSymlinks(codexRoot, 'Codex config directory');
  const cacheDir = path.join(codexRoot, 'plugins', 'cache', PLUGIN_ID, PLUGIN_ID, version);
  const configToml = path.join(codexRoot, 'config.toml');
  copyTreeFiltered(ROOT, cacheDir, 'Codex plugin cache directory');
  const existing = assertNotSymlinkIfExists(configToml, 'Codex config.toml')
    ? readRegularFileBounded(configToml, MAX_CONFIG_BYTES, 'Codex config.toml')
    : '';
  const merged = mergeCodexConfigToml(existing);
  if (merged.changed || !existing) {
    writeAtomicNoFollow(configToml, merged.content, 'Codex config.toml', 0o600);
  }
  return { id: 'codex', harness: HARNESS_LABELS.codex, detected: true, binary: binPath || codexRoot, action: `cache synced -> v${version}` };
}

function syncGrok(binPath, home, version, opts) {
  const grokRoot = path.join(home, '.grok');
  if (!binPath && !pathExistsOrSymlink(grokRoot)) {
    return { id: 'grok', harness: HARNESS_LABELS.grok, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'grok', harness: HARNESS_LABELS.grok, detected: true, binary: binPath || grokRoot, action: `would update to v${version}` };
  }
  assertNoAncestorSymlinks(grokRoot, 'Grok config directory');
  const targetPath = path.join(grokRoot, 'installed-plugins', `${PLUGIN_ID}-local`);
  copyTreeFiltered(ROOT, targetPath, 'Grok installed plugin directory');
  const cfgFile = path.join(grokRoot, 'config.toml');
  const existingCfg = assertNotSymlinkIfExists(cfgFile, 'Grok config.toml')
    ? readRegularFileBounded(cfgFile, MAX_CONFIG_BYTES, 'Grok config.toml')
    : '';
  const updatedCfg = mergeGrokEnabledPluginsToml(existingCfg);
  if (!existingCfg || updatedCfg !== existingCfg) {
    writeAtomicNoFollow(cfgFile, updatedCfg, 'Grok config.toml', 0o600);
  }
  return { id: 'grok', harness: HARNESS_LABELS.grok, detected: true, binary: binPath || grokRoot, action: `synced & enabled in config.toml -> v${version}` };
}

function syncAntigravity(binPath, home, version, opts) {
  const agyPluginsRoot = path.join(home, '.gemini', 'config', 'plugins');
  const agyPluginDir = path.join(agyPluginsRoot, PLUGIN_ID);
  if (!binPath && !pathExistsOrSymlink(agyPluginsRoot)) {
    return { id: 'antigravity', harness: HARNESS_LABELS.antigravity, detected: false, action: 'skipped (not installed)' };
  }
  const mode = normalizeAntigravityMode(opts.antigravityMode || opts.env.CREW_ANTIGRAVITY_MODE || 'skills');
  if (opts.dryRun) {
    return { id: 'antigravity', harness: HARNESS_LABELS.antigravity, detected: true, binary: binPath || agyPluginDir, action: `would update to v${version} (mode=${mode})` };
  }
  assertNoAncestorSymlinks(agyPluginDir, 'Antigravity plugin directory');
  copyTreeFiltered(ROOT, agyPluginDir, 'Antigravity plugin directory');
  applyAntigravityPluginMode(agyPluginDir, mode);
  return { id: 'antigravity', harness: HARNESS_LABELS.antigravity, detected: true, binary: binPath || agyPluginDir, action: `synced ~/.gemini/config/plugins/${PLUGIN_ID} -> v${version} (mode=${mode})` };
}

function syncGeminiCli(binPath, home, version, opts) {
  const geminiExtRoot = path.join(home, '.gemini', 'extensions');
  if (!binPath && !pathExistsOrSymlink(geminiExtRoot)) {
    return { id: 'gemini', harness: HARNESS_LABELS.gemini, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'gemini', harness: HARNESS_LABELS.gemini, detected: true, binary: binPath || geminiExtRoot, action: `would update to v${version}` };
  }
  const extDir = path.join(geminiExtRoot, PLUGIN_ID);
  assertNoAncestorSymlinks(extDir, 'Gemini extension directory');
  copyTreeFiltered(ROOT, extDir, 'Gemini extension directory');
  return { id: 'gemini', harness: HARNESS_LABELS.gemini, detected: true, binary: binPath || extDir, action: `synced ~/.gemini/extensions/${PLUGIN_ID} -> v${version}` };
}

function syncCopilotCli(binPath, version, opts) {
  if (!binPath) {
    return { id: 'copilot', harness: HARNESS_LABELS.copilot, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'copilot', harness: HARNESS_LABELS.copilot, detected: true, binary: binPath, action: `would update to v${version}` };
  }
  runCliSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.env);
  const up = runCliSafe(binPath, ['plugin', 'update', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.env);
  if (!up.ok) runCliSafe(binPath, ['plugin', 'install', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.env);
  return { id: 'copilot', harness: HARNESS_LABELS.copilot, detected: true, binary: binPath, action: `CLI updated -> v${version}` };
}

function syncPi(bins, home, version, opts) {
  const piBin = bins.pi || bins.omp;
  const piRoot = path.join(home, '.pi', 'agent');
  const piExtDir = path.join(piRoot, 'extensions');
  if (!piBin && !pathExistsOrSymlink(piRoot) && !pathExistsOrSymlink(piExtDir)) {
    return { id: 'pi', harness: HARNESS_LABELS.pi, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'pi', harness: HARNESS_LABELS.pi, detected: true, binary: piBin || piExtDir, action: `would sync ~/.pi/agent/extensions/${PLUGIN_ID} -> v${version}` };
  }
  const destDir = path.join(piExtDir, PLUGIN_ID);
  assertNoAncestorSymlinks(destDir, 'Pi extension directory');
  copyTreeFiltered(ROOT, destDir, 'Pi extension directory');
  return { id: 'pi', harness: HARNESS_LABELS.pi, detected: true, binary: piBin || destDir, action: `synced ~/.pi/agent/extensions/${PLUGIN_ID} -> v${version}` };
}

function syncOpenCode(bins, home, version, opts) {
  const ocBin = bins.opencode || bins.kilo;
  const ocRoot = path.join(home, '.config', 'opencode');
  const ocDir = path.join(ocRoot, 'plugins');
  if (!ocBin && !pathExistsOrSymlink(ocRoot)) {
    return { id: 'opencode', harness: HARNESS_LABELS.opencode, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'opencode', harness: HARNESS_LABELS.opencode, detected: true, binary: ocBin || ocDir, action: `would sync ${PLUGIN_ID}/ + loader -> v${version}` };
  }
  assertNoAncestorSymlinks(ocDir, 'OpenCode plugins directory');
  const pkgDest = path.join(ocDir, PLUGIN_ID);
  copyTreeFiltered(ROOT, pkgDest, 'OpenCode plugin package directory');
  const loaderShim = `// Auto-generated CipherPunk OpenCode loader shim (v${version})\nexport { default } from './${PLUGIN_ID}/.opencode/plugins/${PLUGIN_ID}.mjs';\n`;
  writeAtomicNoFollow(path.join(ocDir, `${PLUGIN_ID}.mjs`), loaderShim, 'OpenCode plugin loader shim', 0o644);
  return { id: 'opencode', harness: HARNESS_LABELS.opencode, detected: true, binary: ocBin || ocDir, action: `synced ${PLUGIN_ID}/ + loader -> v${version}` };
}

function registerPersonaPresence(options = {}) {
  const env = options.env || process.env;
  const dryRun = Boolean(options.dryRun);
  const manifestPath = options.manifestPath || PERSONA_MANIFEST_FILE;

  const rawManifest = readRegularFileBounded(manifestPath, MAX_MANIFEST_BYTES, 'crew-persona.json');
  const validated = validatePersonaDescriptor(rawManifest, { fromRegistry: false });
  if (!validated.valid) {
    throw new Error(`Invalid crew-persona.json: ${validated.reason}`);
  }
  const manifestObj = JSON.parse(rawManifest);
  delete manifestObj.installerTargets;
  delete manifestObj.tooling;
  const desc = validated.descriptor;

  const regCheck = validatePersonaDescriptor(JSON.stringify(manifestObj), { expectedStem: desc.id, fromRegistry: true });
  if (!regCheck.valid) {
    throw new Error(`Invalid registry persona descriptor: ${regCheck.reason}`);
  }

  const crewDir = getCrewConfigDir(env);
  const personasDir = getPersonasRegistryDir(env);
  const targetPath = path.join(personasDir, `${desc.id}.json`);
  const presencePath = getPresenceLogPath(env);
  const alreadyExists = pathExistsOrSymlink(targetPath);

  if (dryRun) {
    return {
      registered: false,
      dryRun: true,
      id: desc.id,
      crewConfigDir: crewDir,
      targetPath,
      presencePath,
      action: `would register ${targetPath} + append ${presencePath}`,
    };
  }

  assertNoAncestorSymlinks(targetPath, 'Crew persona descriptor');
  assertNoAncestorSymlinks(presencePath, 'Crew presence log');
  fs.mkdirSync(personasDir, { recursive: true, mode: 0o700 });
  writeAtomicNoFollow(targetPath, JSON.stringify(manifestObj, null, 2) + '\n', 'Crew persona descriptor', 0o600);

  const presenceRecord = {
    event: alreadyExists ? 'persona_updated' : 'persona_installed',
    id: desc.id,
    kind: desc.kind,
    squad: desc.squad,
    version: desc.version,
    pipelinePriority: desc.pipelinePriority,
    storeFile: desc.storeFile,
    wireEnvelope: desc.wireEnvelope,
    enclaveAware: Boolean(desc.enclaveAware),
    timestamp: new Date().toISOString(),
  };
  const censorErr = checkCrewStoreJson(presenceRecord);
  if (censorErr) throw new Error(`Refusing uncensored presence.jsonl record: ${censorErr}`);
  const presenceLine = JSON.stringify(presenceRecord).replace(/\r/g, '') + '\n';
  if (containsUuid(presenceLine)) throw new Error('Refusing static UUID in presence.jsonl record');
  if (Buffer.byteLength(presenceLine, 'utf8') >= MAX_PRESENCE_LINE_BYTES) {
    throw new Error(`Presence event exceeds ${MAX_PRESENCE_LINE_BYTES} bytes`);
  }
  appendNoFollow(presencePath, presenceLine, 'Crew presence log', 0o600);

  return {
    registered: true,
    dryRun: false,
    id: desc.id,
    crewConfigDir: crewDir,
    targetPath,
    presencePath,
    event: presenceRecord,
    action: `registered ${targetPath}`,
  };
}

function parseHarnessTokens(rawValue, flagName = '--harness') {
  if (typeof rawValue !== 'string' || !rawValue.trim()) {
    throw new Error(`Invalid ${flagName}: expected CSV of (${SUPPORTED_HARNESSES.join(', ')})`);
  }
  const parts = rawValue.split(',');
  if (parts.some((p) => !p.trim())) {
    throw new Error(`Invalid ${flagName}: empty harness ID`);
  }
  const ids = [];
  for (const part of parts) {
    const id = part.trim().toLowerCase();
    if (!HARNESS_ALLOWLIST.has(id)) {
      throw new Error(`Invalid ${flagName} "${id}": allowed harnesses are ${SUPPORTED_HARNESSES.join(', ')}`);
    }
    ids.push(id);
  }
  return ids;
}

function parseCliArgs(argv = []) {
  const opts = { dryRun: false, json: false, help: false, noHooks: false, harnesses: null, antigravityMode: undefined };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = String(argv[i]);
    if (arg === '--dry-run') opts.dryRun = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--no-pull') { /* compatibility flag */ }
    else if (arg === '--no-hooks') opts.noHooks = true;
    else if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--antigravity-mode' || arg.startsWith('--antigravity-mode=')) {
      const rawMode = arg.includes('=') ? arg.slice('--antigravity-mode='.length) : argv[++i];
      if (rawMode === undefined) {
        throw new Error('Invalid --antigravity-mode: expected "skills" or "agents"');
      }
      opts.antigravityMode = normalizeAntigravityMode(rawMode);
    } else if (arg === '--harness' || arg === '--harnesses' || arg.startsWith('--harness=') || arg.startsWith('--harnesses=')) {
      const hasEq = arg.includes('=');
      const flagName = hasEq ? arg.slice(0, arg.indexOf('=')) : arg;
      const rawVal = hasEq ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      const parsedIds = parseHarnessTokens(rawVal, flagName);
      opts.harnesses = opts.harnesses || [];
      for (const id of parsedIds) {
        if (!opts.harnesses.includes(id)) opts.harnesses.push(id);
      }
    } else {
      throw new Error(`Unknown installer option: ${arg.slice(0, 80)}`);
    }
  }
  return opts;
}

function isPathUnderTmpDir(targetPath) {
  try {
    const tmpRaw = path.resolve(os.tmpdir());
    const tmpReal = fs.existsSync(tmpRaw) ? fs.realpathSync(tmpRaw) : tmpRaw;
    const resolved = path.resolve(targetPath);
    const targetReal = fs.existsSync(resolved) ? fs.realpathSync(resolved) : resolved;
    for (const base of [tmpRaw, tmpReal]) {
      for (const cand of [resolved, targetReal]) {
        const rel = path.relative(base, cand);
        if (rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel))) return true;
      }
    }
  } catch { /* ignore */ }
  return false;
}

function resolveDurableCliPath(home, version, env = process.env, rootDir = ROOT) {
  const defaultCli = path.join(rootDir, 'engine', 'cli.js');
  if (!isPathUnderTmpDir(rootDir)) return defaultCli;
  const safeEnv = env || process.env;
  const defaultClaudeRoot = path.join(home, '.claude');
  const explicitClaude = typeof safeEnv.CLAUDE_CONFIG_DIR === 'string' && safeEnv.CLAUDE_CONFIG_DIR.trim()
    ? path.resolve(safeEnv.CLAUDE_CONFIG_DIR.trim())
    : '';
  const claudeRoots = explicitClaude
    ? (explicitClaude !== path.resolve(defaultClaudeRoot) ? [explicitClaude, defaultClaudeRoot] : [explicitClaude])
    : discoverClaudeConfigRoots(home, safeEnv, null);
  const codexRoot = resolveEnvDirOverride(safeEnv, 'CODEX_HOME', path.join(home, '.codex'));
  const cursorRoot = resolveEnvDirOverride(safeEnv, 'CURSOR_CONFIG_DIR', path.join(home, '.cursor'));

  const candidates = [
    { file: path.join(home, '.gemini', 'config', 'plugins', PLUGIN_ID, 'engine', 'cli.js'), stopDir: home },
  ];
  for (const cRoot of claudeRoots) {
    const stopDir = resolveStopDir(cRoot, home);
    candidates.push(
      { file: path.join(cRoot, 'plugins', 'marketplaces', PLUGIN_ID, 'engine', 'cli.js'), stopDir },
      { file: path.join(cRoot, 'plugins', 'cache', PLUGIN_ID, PLUGIN_ID, version, 'engine', 'cli.js'), stopDir }
    );
  }
  candidates.push(
    { file: path.join(codexRoot, 'plugins', 'cache', PLUGIN_ID, PLUGIN_ID, version, 'engine', 'cli.js'), stopDir: resolveStopDir(codexRoot, home) },
    { file: path.join(home, '.grok', 'installed-plugins', `${PLUGIN_ID}-local`, 'engine', 'cli.js'), stopDir: home },
    { file: path.join(home, '.gemini', 'extensions', PLUGIN_ID, 'engine', 'cli.js'), stopDir: home },
    { file: path.join(home, '.pi', 'agent', 'extensions', PLUGIN_ID, 'engine', 'cli.js'), stopDir: home },
    { file: path.join(home, '.config', 'opencode', 'plugins', PLUGIN_ID, 'engine', 'cli.js'), stopDir: home },
    { file: path.join(cursorRoot, 'plugins', PLUGIN_ID, 'engine', 'cli.js'), stopDir: resolveStopDir(cursorRoot, home) }
  );
  for (const cand of candidates) {
    try {
      assertNoAncestorSymlinks(cand.file, 'CLI candidate', cand.stopDir);
      const st = fs.lstatSync(cand.file);
      if (!st.isSymbolicLink() && st.isFile()) return cand.file;
    } catch { /* next */ }
  }
  return null;
}

function syncCliShim(home, version, opts) {
  const binDir = path.join(home, '.local', 'bin');
  const isWin = process.platform === 'win32';
  const shimPath = path.join(binDir, isWin ? 'cipherpunk.cmd' : 'cipherpunk');
  const cliPath = resolveDurableCliPath(home, version, opts && opts.env);
  if (!cliPath) {
    return { targetPath: shimPath, action: `kept existing CLI shim (source is ephemeral temp clone)` };
  }
  const content = isWin
    ? `@echo off\r\nnode "${cliPath}" %*\r\n`
    : `#!/usr/bin/env sh\nexec node "${cliPath}" "$@"\n`;

  if (opts.dryRun) {
    return { targetPath: shimPath, action: `would install CLI shim ${shimPath}` };
  }
  assertNoAncestorSymlinks(binDir, 'CLI shim bin directory', home);
  fs.mkdirSync(binDir, { recursive: true });
  writeAtomicNoFollow(shimPath, content, 'cipherpunk CLI shim', isWin ? 0o644 : 0o755, home);
  if (!isWin) {
    try { fs.chmodSync(shimPath, 0o755); } catch { /* ignore */ }
  }
  return { targetPath: shimPath, action: `installed CLI shim ${shimPath}` };
}

function syncAllHarnesses(options = {}) {
  const env = options.env || process.env;
  const dryRun = Boolean(options.dryRun);
  const home = getHomeDir(env);
  const selectedHarnesses = options.harnesses
    ? (typeof options.harnesses === 'string' ? parseHarnessTokens(options.harnesses) : options.harnesses)
    : null;
  const selectedSet = selectedHarnesses ? new Set(selectedHarnesses) : null;
  const shouldSync = (id) => !selectedSet || selectedSet.has(id);
  const version = readCurrentVersion();

  const bins = {
    claude: shouldSync('claude') ? findBinaryOnPath('claude', env) : null,
    codex: shouldSync('codex') ? findBinaryOnPath('codex', env) : null,
    copilot: shouldSync('copilot') ? findBinaryOnPath('copilot', env) : null,
    grok: shouldSync('grok') ? findBinaryOnPath('grok', env) : null,
    agy: shouldSync('antigravity') ? findBinaryOnPath('agy', env) : null,
    gemini: shouldSync('gemini') ? findBinaryOnPath('gemini', env) : null,
    pi: shouldSync('pi') ? findBinaryOnPath('pi', env) : null,
    omp: shouldSync('pi') ? findBinaryOnPath('omp', env) : null,
    opencode: shouldSync('opencode') ? findBinaryOnPath('opencode', env) : null,
    kilo: shouldSync('opencode') ? findBinaryOnPath('kilo', env) : null,
  };

  const noHooks = Boolean(options.noHooks) || String((env && env.CREW_MANAGED_INSTALL) || '').trim() === '1';
  const opts = { env, dryRun, noHooks, antigravityMode: options.antigravityMode };
  const results = [];
  const errors = [];

  const runHarness = (id, fn) => {
    try {
      const r = fn();
      if (r && r.error) errors.push({ id, error: r.error });
      results.push(r);
    } catch (err) {
      const msg = err && err.message ? err.message : String(err);
      errors.push({ id, error: msg });
      results.push({ id, harness: HARNESS_LABELS[id], detected: true, error: msg, action: `error: ${msg}` });
    }
  };

  if (shouldSync('claude')) runHarness('claude', () => syncClaudeCode(bins.claude, home, version, opts));
  if (shouldSync('codex')) runHarness('codex', () => syncCodex(bins.codex, home, version, opts));
  if (shouldSync('grok')) runHarness('grok', () => syncGrok(bins.grok, home, version, opts));
  if (shouldSync('antigravity')) runHarness('antigravity', () => syncAntigravity(bins.agy, home, version, opts));
  if (shouldSync('gemini')) runHarness('gemini', () => syncGeminiCli(bins.gemini, home, version, opts));
  if (shouldSync('copilot')) runHarness('copilot', () => syncCopilotCli(bins.copilot, version, opts));
  if (shouldSync('pi')) runHarness('pi', () => syncPi(bins, home, version, opts));
  if (shouldSync('opencode')) runHarness('opencode', () => syncOpenCode(bins, home, version, opts));
  if (shouldSync('cursor')) {
    runHarness('cursor', () => syncCursorHarness({ rootDir: ROOT, pluginId: PLUGIN_ID, version, env, home, dryRun, noHooks, syncItems: SYNC_ITEMS }));
  }

  const presence = registerPersonaPresence({ env, dryRun });
  const cliShim = syncCliShim(home, version, opts);

  return {
    persona: PLUGIN_ID,
    version,
    platform: `${process.platform} (${os.arch()})`,
    dryRun,
    selectedHarnesses,
    presence,
    cliShim,
    errors,
    results,
  };
}

if (require.main === module) {
  let cliOpts;
  try {
    cliOpts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  }
  if (cliOpts.help) {
    process.stdout.write(`Usage: node scripts/install-all.js [--harness csv] [--dry-run] [--no-pull] [--no-hooks] [--antigravity-mode=skills|agents] [--json]\n`);
    process.exit(0);
  }
  let report;
  try {
    report = syncAllHarnesses(cliOpts);
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  }
  if (cliOpts.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else {
    process.stdout.write(`CipherPunk 9-Harness Installer (v${report.version}${report.dryRun ? ' · DRY RUN' : ''})\n`);
    for (const r of report.results) {
      process.stdout.write(`  ${r.error ? '✗' : r.detected ? '✓' : '○'} ${r.harness}: ${r.action}\n`);
    }
    process.stdout.write(`  Registry: ${report.presence.action}\n`);
  }
  if (report.errors.length > 0) process.exitCode = 1;
}

module.exports = {
  SUPPORTED_HARNESSES,
  HARNESS_LABELS,
  SYNC_ITEMS,
  isClaudeProfileDirectory,
  discoverClaudeConfigRoots,
  resolveDurableCliPath,
  parseHarnessTokens,
  parseCliArgs,
  registerPersonaPresence,
  syncAllHarnesses,
};
