'use strict';
// Antigravity 1x skills bridge vs 4x custom agents switcher (scripts/antigravity-mode.js).

const fs = require('fs');
const path = require('path');
const {
  assertNotSymlinkIfExists,
  assertNoSymlinksInTree,
  readJsonObjectBounded,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');

const MAX_MANIFEST_BYTES = 256 * 1024;
const SKILLS_ALIASES = new Set(['skills', 'skill', '1x', 'off', 'disabled', 'false', '0']);
const AGENTS_ALIASES = new Set(['agents', 'agent', 'custom', '4x', 'on', 'enabled', 'true', '1']);

function normalizeAntigravityMode(raw, flagName = '--antigravity-mode') {
  if (raw === undefined || raw === null || String(raw).trim() === '') return 'skills';
  const norm = String(raw).trim().toLowerCase();
  if (SKILLS_ALIASES.has(norm)) return 'skills';
  if (AGENTS_ALIASES.has(norm)) return 'agents';
  throw new Error(`Invalid ${flagName}: expected "skills" or "agents"`);
}

function syncManifestAgentsField(pluginDir, wantAgents) {
  const candidates = [
    path.join(pluginDir, 'plugin.json'),
    path.join(pluginDir, '.cursor-plugin', 'plugin.json'),
  ];
  let changed = false;

  for (const manifestPath of candidates) {
    const st = assertNotSymlinkIfExists(manifestPath, 'Antigravity plugin manifest');
    if (!st || !st.isFile()) continue;
    const data = readJsonObjectBounded(manifestPath, MAX_MANIFEST_BYTES, 'Antigravity plugin manifest', pluginDir);
    if (!wantAgents) {
      if (Object.prototype.hasOwnProperty.call(data, 'agents')) {
        delete data.agents;
        writeAtomicNoFollow(manifestPath, JSON.stringify(data, null, 2) + '\n', 'Antigravity plugin manifest', 0o644, pluginDir);
        changed = true;
      }
    } else if (data.agents !== './agents') {
      data.agents = './agents';
      writeAtomicNoFollow(manifestPath, JSON.stringify(data, null, 2) + '\n', 'Antigravity plugin manifest', 0o644, pluginDir);
      changed = true;
    }
  }
  return changed;
}

function applyAntigravityPluginMode(pluginDir, mode = 'skills') {
  const normalized = normalizeAntigravityMode(mode);
  const pluginStat = assertNotSymlinkIfExists(pluginDir, 'Antigravity plugin directory');
  if (!pluginStat) return { mode: normalized, changed: false, activeDir: null };
  if (!pluginStat.isDirectory()) {
    throw new Error(`Antigravity plugin path must be a directory: ${pluginDir}`);
  }

  const agentsDir = path.join(pluginDir, 'agents');
  const disabledDir = path.join(pluginDir, 'agents.disabled');
  const agentsStat = assertNotSymlinkIfExists(agentsDir, 'Antigravity plugin agents');
  const disabledStat = assertNotSymlinkIfExists(disabledDir, 'Antigravity plugin agents.disabled');

  assertNoSymlinksInTree(agentsDir, 'Antigravity plugin agents');
  assertNoSymlinksInTree(disabledDir, 'Antigravity plugin agents.disabled');

  let dirChanged = false;
  let activeDir = null;

  if (normalized === 'skills') {
    activeDir = disabledStat && disabledStat.isDirectory() ? disabledDir : null;
    if (agentsStat && agentsStat.isDirectory()) {
      if (disabledStat && disabledStat.isDirectory()) {
        fs.rmSync(disabledDir, { recursive: true, force: true });
      }
      fs.cpSync(agentsDir, disabledDir, { recursive: true, force: true, dereference: false });
      fs.rmSync(agentsDir, { recursive: true, force: true });
      dirChanged = true;
      activeDir = disabledDir;
    }
    const manifestChanged = syncManifestAgentsField(pluginDir, false);
    return { mode: 'skills', changed: dirChanged || manifestChanged, activeDir };
  }

  if (agentsStat && agentsStat.isDirectory() && disabledStat && disabledStat.isDirectory()) {
    fs.rmSync(disabledDir, { recursive: true, force: true });
    dirChanged = true;
    activeDir = agentsDir;
  } else if (disabledStat && disabledStat.isDirectory()) {
    fs.cpSync(disabledDir, agentsDir, { recursive: true, force: true, dereference: false });
    fs.rmSync(disabledDir, { recursive: true, force: true });
    dirChanged = true;
    activeDir = agentsDir;
  } else if (agentsStat && agentsStat.isDirectory()) {
    activeDir = agentsDir;
  }

  const manifestChanged = activeDir === agentsDir ? syncManifestAgentsField(pluginDir, true) : false;
  return { mode: 'agents', changed: dirChanged || manifestChanged, activeDir };
}

module.exports = {
  normalizeAntigravityMode,
  applyAntigravityPluginMode,
};
