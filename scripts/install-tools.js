#!/usr/bin/env node
'use strict';
// Optional External Crypto Tool & Dataset Installer for CipherPunk (scripts/install-tools.js).
// Tools: openssl, oqs-provider, cbomkit, testssl, pqc-nist-catalog.
// Security invariants:
//   - Zero piped remote shell installers (never pipe remote downloads to sh/bash)
//   - shell: false everywhere with strict argument arrays
//   - Supports --check, --dry-run, --enclave, --tools, --json
//   - lstatSync symlink fail-closed on cache/catalog paths

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { inspectDatasets, isEnclaveMode } = require('../engine/datasets');
const { assertNoAncestorSymlinks, filterWindowsPathext, getHomeDir } = require('../lib/fs-safe');

const SCRUBBED_ENV_KEYS = new Set([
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

const TOOL_CATALOG = Object.freeze({
  openssl: {
    id: 'openssl',
    kind: 'binary',
    binaries: ['openssl'],
    description: 'OpenSSL 3.5+ native ML-KEM / ML-DSA / X25519MLKEM768 CLI',
    recipes: {
      darwin: [{ manager: 'brew', args: ['install', 'openssl@3'] }],
      linux: [
        { manager: 'apt-get', args: ['install', '-y', 'openssl'] },
        { manager: 'brew', args: ['install', 'openssl@3'] },
      ],
      win32: [{ manager: 'winget', args: ['install', '--id', 'ShiningLight.OpenSSL', '-e'] }],
    },
  },
  'oqs-provider': {
    id: 'oqs-provider',
    kind: 'provider',
    binaries: ['openssl'],
    description: 'Open Quantum Safe OpenSSL 3 provider (liboqs) for legacy OpenSSL < 3.5',
    recipes: {
      darwin: [{ manager: 'brew', args: ['install', 'liboqs'] }],
      linux: [{ manager: 'brew', args: ['install', 'liboqs'] }],
      win32: [{ manager: 'choco', args: ['install', 'liboqs', '-y'] }],
    },
  },
  cbomkit: {
    id: 'cbomkit',
    kind: 'binary',
    binaries: ['cbomkit', 'cbomkit-theia'],
    description: 'Optional external CBOM scanner complementing CipherPunk built-in CBOM engine',
    recipes: {
      darwin: [{ manager: 'brew', args: ['install', 'cbomkit-theia'] }],
      linux: [{ manager: 'go', args: ['install', 'github.com/PQCA/cbomkit-theia@latest'] }],
      win32: [{ manager: 'go', args: ['install', 'github.com/PQCA/cbomkit-theia@latest'] }],
    },
  },
  testssl: {
    id: 'testssl',
    kind: 'binary',
    binaries: ['testssl', 'testssl.sh'],
    description: 'Optional TLS cipher/group verifier complementing CipherPunk attested TLS probe',
    recipes: {
      darwin: [{ manager: 'brew', args: ['install', 'testssl'] }],
      linux: [
        { manager: 'apt-get', args: ['install', '-y', 'testssl.sh'] },
        { manager: 'brew', args: ['install', 'testssl'] },
      ],
      win32: [],
    },
  },
  'pqc-nist-catalog': {
    id: 'pqc-nist-catalog',
    kind: 'dataset',
    binaries: [],
    description: 'Bundled air-gapped SHA-256 verified NIST FIPS 203/204/205/206 + CNSA 2.0 catalog',
    recipes: { darwin: [], linux: [], win32: [] },
  },
});

function scrubEnv(env = process.env) {
  const out = {};
  for (const [k, v] of Object.entries(env || {})) {
    if (!SCRUBBED_ENV_KEYS.has(k.toUpperCase())) out[k] = v;
  }
  return out;
}

function detectOqsProvider(opensslBin, env = process.env) {
  if (!opensslBin) return false;
  try {
    const res = spawnSync(opensslBin, ['list', '-providers'], {
      env: scrubEnv(env),
      encoding: 'utf8',
      shell: false,
      timeout: 5000,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    if (res.status !== 0) return false;
    return /\boqsprovider\b/i.test(String(res.stdout || ''));
  } catch {
    return false;
  }
}

function findBinary(name, env = process.env) {
  const isWin = process.platform === 'win32';
  const home = getHomeDir(env);
  const sep = isWin ? ';' : ':';
  const dirs = [...new Set([
    ...String((env && env.PATH) || '').split(sep).filter(Boolean),
    '/opt/homebrew/bin',
    '/usr/local/bin',
    path.join(home, '.local', 'bin'),
  ])];
  const exts = isWin ? filterWindowsPathext(env && env.PATHEXT) : [''];
  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${name}${ext}` : name);
      try {
        const st = fs.lstatSync(candidate);
        if (st.isSymbolicLink()) {
          // Resolve PATH symlink carefully only for executables on PATH, still require regular target
          const target = fs.statSync(candidate);
          if (!target.isFile()) continue;
        } else if (!st.isFile()) {
          continue;
        }
        if (!isWin) fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      } catch { /* next */ }
    }
  }
  return null;
}

function parseArgs(argv = []) {
  const opts = {
    check: false,
    dryRun: false,
    enclave: false,
    json: false,
    help: false,
    tools: null,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = String(argv[i]);
    if (arg === '--check' || arg === '--list') opts.check = true;
    else if (arg === '--dry-run') opts.dryRun = true;
    else if (arg === '--enclave') opts.enclave = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--tools' || arg.startsWith('--tools=')) {
      const raw = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      const list = String(raw || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
      for (const id of list) {
        if (!Object.prototype.hasOwnProperty.call(TOOL_CATALOG, id)) {
          throw new Error(`Unknown tool "${id}". Allowed: ${Object.keys(TOOL_CATALOG).join(', ')}`);
        }
      }
      opts.tools = list;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }
  return opts;
}

function runToolInstaller(options = {}) {
  const env = options.env || process.env;
  const enclave = isEnclaveMode(options, env);
  const checkOnly = Boolean(options.check);
  const dryRun = Boolean(options.dryRun);
  const platform = options.platform || process.platform;
  const selectedIds = Array.isArray(options.tools) && options.tools.length > 0
    ? options.tools
    : Object.keys(TOOL_CATALOG);

  const cacheDir = path.join(getHomeDir(env), '.config', 'crew', 'cache', 'cipherpunk');
  assertNoAncestorSymlinks(cacheDir, 'CipherPunk tool cache dir');

  const datasetStatus = inspectDatasets({ enclave, env });
  const results = [];

  for (const id of selectedIds) {
    const spec = TOOL_CATALOG[id];
    if (spec.kind === 'dataset') {
      const ds = datasetStatus.datasets[0];
      results.push({
        id,
        kind: 'dataset',
        installed: Boolean(ds && ds.verified),
        verified: Boolean(ds && ds.verified),
        sha256: ds ? ds.sha256 : null,
        action: 'bundled air-gapped dataset verified',
      });
      continue;
    }

    let foundBin = null;
    for (const b of spec.binaries) {
      foundBin = findBinary(b, env);
      if (foundBin) break;
    }
    if (spec.kind === 'provider' && id === 'oqs-provider') {
      foundBin = detectOqsProvider(foundBin, env) ? foundBin : null;
    }

    const platformRecipes = spec.recipes[platform] || [];
    const availableRecipe = platformRecipes.find((r) => Boolean(findBinary(r.manager, env))) || platformRecipes[0] || null;

    if (checkOnly) {
      results.push({
        id,
        kind: spec.kind,
        installed: Boolean(foundBin),
        binary: foundBin,
        action: foundBin ? `installed (${foundBin})` : 'not installed (optional)',
      });
      continue;
    }

    if (enclave) {
      results.push({
        id,
        kind: spec.kind,
        installed: Boolean(foundBin),
        binary: foundBin,
        blockedByEnclave: !foundBin,
        action: foundBin
          ? `already installed (${foundBin})`
          : 'blocked in --enclave mode (network package installs disabled; built-in CipherPunk engine remains operational)',
      });
      continue;
    }

    if (foundBin) {
      results.push({
        id,
        kind: spec.kind,
        installed: true,
        binary: foundBin,
        action: `already installed (${foundBin})`,
      });
      continue;
    }

    if (!availableRecipe) {
      results.push({
        id,
        kind: spec.kind,
        installed: false,
        action: `no package manager recipe for ${platform}`,
      });
      continue;
    }

    if (dryRun) {
      results.push({
        id,
        kind: spec.kind,
        installed: false,
        dryRun: true,
        command: [availableRecipe.manager, ...availableRecipe.args],
        action: `would execute: ${availableRecipe.manager} ${availableRecipe.args.join(' ')}`,
      });
      continue;
    }

    const mgrBin = findBinary(availableRecipe.manager, env);
    if (!mgrBin) {
      results.push({
        id,
        kind: spec.kind,
        installed: false,
        action: `package manager "${availableRecipe.manager}" not found on PATH`,
      });
      continue;
    }

    const execRes = spawnSync(mgrBin, availableRecipe.args, {
      env: scrubEnv(env),
      encoding: 'utf8',
      shell: false,
      timeout: 120000,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    results.push({
      id,
      kind: spec.kind,
      installed: execRes.status === 0,
      command: [availableRecipe.manager, ...availableRecipe.args],
      action: execRes.status === 0 ? 'installed' : `install failed (exit ${execRes.status})`,
    });
  }

  return {
    persona: 'cipherpunk',
    mode: checkOnly ? 'check' : dryRun ? 'dry-run' : 'install',
    enclave,
    platform,
    shellUsed: false,
    results,
  };
}

if (require.main === module) {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  }
  if (opts.help) {
    process.stdout.write('Usage: node scripts/install-tools.js [--check] [--dry-run] [--enclave] [--tools csv] [--json]\n');
    process.exit(0);
  }
  let report;
  try {
    report = runToolInstaller(opts);
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  }
  if (opts.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else {
    process.stdout.write(`CipherPunk Optional Tool Installer (${report.mode}${report.enclave ? ' · ENCLAVE' : ''})\n`);
    for (const r of report.results) {
      process.stdout.write(`  ${r.installed ? '✓' : '○'} ${r.id}: ${r.action}\n`);
    }
  }
}

module.exports = {
  TOOL_CATALOG,
  parseArgs,
  runToolInstaller,
};
