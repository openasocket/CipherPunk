'use strict';
// Cross-platform Cursor IDE / CLI sync helper for CipherPunk (scripts/cursor-sync.js).

const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  assertNoSymlinksInTree,
  readRegularFileBounded,
  readJsonObjectBounded,
  isPlainObject,
  writeAtomicNoFollow,
  copyTreeSafe,
  filterWindowsPathext,
} = require('../lib/fs-safe');

const MAX_SYNC_FILE_BYTES = 1024 * 1024;
const UNSAFE_ADAPTER_PATH_RE = /["$`\x00-\x1f\x7f;|&<>%^!]/;

const CURSOR_EVENTS = [
  { event: 'sessionStart' },
  { event: 'subagentStart' },
  { event: 'beforeSubmitPrompt' },
  { event: 'preToolUse', matcher: 'Write|Edit|MultiEdit|StrReplace|NotebookEdit|apply_patch|write_file|edit_file' },
];

function resolveCursorRoot(home, env = process.env) {
  if (env && env.CURSOR_CONFIG_DIR && String(env.CURSOR_CONFIG_DIR).trim()) {
    return path.resolve(String(env.CURSOR_CONFIG_DIR).trim());
  }
  return path.join(home || os.homedir(), '.cursor');
}

function findCursorBinary(env = process.env) {
  const isWin = process.platform === 'win32';
  const home = (env && (env.HOME || env.USERPROFILE)) || os.homedir();
  const sep = isWin ? ';' : ':';
  const dirs = [...new Set([
    ...String((env && env.PATH) || '').split(sep).filter(Boolean),
    '/usr/local/bin',
    '/opt/homebrew/bin',
    path.join(home, '.local', 'bin'),
  ])];
  const exts = isWin ? filterWindowsPathext(env && env.PATHEXT) : [''];
  for (const dir of dirs) {
    for (const base of ['cursor', 'cursor-agent']) {
      for (const ext of exts) {
        const candidate = path.join(dir, isWin ? `${base}${ext}` : base);
        try {
          if (!fs.statSync(candidate).isFile()) continue;
          if (!isWin) fs.accessSync(candidate, fs.constants.X_OK);
          return candidate;
        } catch { /* next */ }
      }
    }
  }
  return null;
}

function mergeCursorHooksJson(existing, pluginId, pluginDir) {
  const base = isPlainObject(existing) ? { ...existing } : {};
  base.version = 1;
  const hooks = isPlainObject(base.hooks) ? { ...base.hooks } : {};
  const adapterPath = path.join(pluginDir, 'hooks', 'cursor-adapter.js');
  if (UNSAFE_ADAPTER_PATH_RE.test(adapterPath)) {
    throw new Error('Unsafe Cursor hook adapter path');
  }
  const marker = `/${pluginId}/hooks/cursor-adapter.js`;
  const winMarker = `\\${pluginId}\\hooks\\cursor-adapter.js`;

  for (const spec of CURSOR_EVENTS) {
    const prev = Array.isArray(hooks[spec.event]) ? hooks[spec.event] : [];
    const filtered = prev.filter((item) => {
      if (!item || typeof item !== 'object') return true;
      const cmd = String(item.command || '');
      return !cmd.includes(marker) && !cmd.includes(winMarker);
    });
    const entry = { command: `node "${adapterPath}" ${spec.event}`, timeout: 10 };
    if (spec.matcher) entry.matcher = spec.matcher;
    filtered.push(entry);
    hooks[spec.event] = filtered;
  }

  base.hooks = hooks;
  return base;
}

function syncCursorHarness({ rootDir, pluginId = 'cipherpunk', version, env = process.env, home, dryRun = false, noHooks = false, syncItems = [] }) {
  const resolvedHome = home || (env && (env.HOME || env.USERPROFILE)) || os.homedir();
  const cursorRoot = resolveCursorRoot(resolvedHome, env);
  const binPath = findCursorBinary(env);

  assertNoAncestorSymlinks(cursorRoot, 'cursor config dir');
  const cursorRootStat = assertNotSymlinkIfExists(cursorRoot, 'cursor config dir');
  if (cursorRootStat && !cursorRootStat.isDirectory()) {
    throw new Error(`Expected directory at cursor config dir: ${cursorRoot}`);
  }
  if (!binPath && !cursorRootStat) {
    return { harness: 'Cursor', id: 'cursor', detected: false, status: 'skipped', action: 'skipped (not installed)' };
  }
  if (dryRun) {
    return {
      harness: 'Cursor',
      id: 'cursor',
      detected: true,
      binary: binPath || cursorRoot,
      status: 'would-sync',
      action: noHooks
        ? `would sync plugin, rules & skills (hooks skipped: managed/no-hooks) -> v${version}`
        : `would sync plugin, rules, skills, agents & hooks -> v${version}`,
    };
  }

  fs.mkdirSync(cursorRoot, { recursive: true });
  const pluginDest = path.join(cursorRoot, 'plugins', pluginId);
  assertNoAncestorSymlinks(pluginDest, 'cursor plugin dir', cursorRoot);
  assertNoSymlinksInTree(pluginDest, 'cursor plugin dir');

  copyTreeSafe(rootDir, pluginDest, {
    items: syncItems,
    filter: (p) => {
      if (path.basename(p) === '.DS_Store') return false;
      const rel = path.relative(path.resolve(rootDir), p).split(path.sep).join('/');
      if (rel === '.github/workflows' || rel.startsWith('.github/workflows/')) return false;
      if (rel.startsWith('assets/') && /\.(?:png|ico)$/i.test(rel)) return false;
      return true;
    },
    label: 'cursor plugin dir',
    stopDir: cursorRoot,
  });

  const srcSkills = path.join(rootDir, 'skills');
  if (fs.existsSync(srcSkills)) {
    const destSkills = path.join(cursorRoot, 'skills');
    fs.mkdirSync(destSkills, { recursive: true });
    for (const ent of fs.readdirSync(srcSkills, { withFileTypes: true })) {
      if (!ent.isDirectory()) continue;
      const skillSrc = path.join(srcSkills, ent.name);
      if (!fs.existsSync(path.join(skillSrc, 'SKILL.md'))) continue;
      copyTreeSafe(skillSrc, path.join(destSkills, ent.name), {
        filter: (p) => path.basename(p) !== '.DS_Store',
        label: `cursor skill ${ent.name}`,
        stopDir: cursorRoot,
      });
    }
  }

  const srcRules = path.join(rootDir, 'rules');
  if (fs.existsSync(srcRules)) {
    const destRules = path.join(cursorRoot, 'rules');
    fs.mkdirSync(destRules, { recursive: true });
    for (const ent of fs.readdirSync(srcRules, { withFileTypes: true })) {
      if (!ent.isFile() || !ent.name.endsWith('.mdc')) continue;
      const content = readRegularFileBounded(path.join(srcRules, ent.name), MAX_SYNC_FILE_BYTES, ent.name, rootDir);
      writeAtomicNoFollow(path.join(destRules, ent.name), content, `cursor rule ${ent.name}`, 0o644, cursorRoot);
    }
  }

  if (!noHooks) {
    const hooksFile = path.join(cursorRoot, 'hooks.json');
    const hooksStat = assertNotSymlinkIfExists(hooksFile, 'Cursor hooks.json');
    const existingHooks = hooksStat ? readJsonObjectBounded(hooksFile, MAX_SYNC_FILE_BYTES, 'Cursor hooks.json', cursorRoot) : {};
    const mergedHooks = mergeCursorHooksJson(existingHooks, pluginId, pluginDest);
    writeAtomicNoFollow(hooksFile, JSON.stringify(mergedHooks, null, 2) + '\n', 'Cursor hooks.json', 0o600, cursorRoot);
  }

  return {
    harness: 'Cursor',
    id: 'cursor',
    detected: true,
    binary: binPath || cursorRoot,
    status: 'synced',
    action: noHooks
      ? `synced plugin, rules & skills (hooks skipped: managed/no-hooks) -> v${version}`
      : `synced plugin, rules, skills & hooks -> v${version}`,
  };
}

module.exports = {
  resolveCursorRoot,
  mergeCursorHooksJson,
  syncCursorHarness,
};
