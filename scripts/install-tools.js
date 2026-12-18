#!/usr/bin/env node
'use strict';
// Optional External Crypto Tool & Dataset Installer for CipherPunk (scripts/install-tools.js).
// Tools: openssl, oqs-provider, cbomkit, testssl, crew-graph, pqc-nist-catalog.
// Security invariants:
//   - Zero piped remote shell installers (never pipe remote downloads to sh/bash)
//   - shell: false everywhere with strict argument arrays
//   - SHA-256 checksum verification (SHA256SUMS.txt) before installing prebuilt crew-graph binaries
//   - Respects CrewFlashMob graph ownership ($CREW_CONFIG_DIR/graph-owner.json)
//   - Supports --check, --dry-run, --enclave, --tools, --json
//   - lstatSync symlink fail-closed on cache/catalog/install paths

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { inspectDatasets, isEnclaveMode } = require('../engine/datasets');
const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  filterWindowsPathext,
  getHomeDir,
  resolveCrewConfigDir,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const {
  CREW_GRAPH_RELEASE_BASE,
  CREW_GRAPH_REPO_URL,
  FLASHMOB_OWNER,
  MIN_CREW_GRAPH_VERSION,
  compareSemver,
  getCrewGraphVersion,
  parseSha256Sums,
  readGraphOwner,
  resolveCrewGraphReleaseAsset,
  verifySha256Buffer,
} = require('../lib/graph-owner');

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
    category: 'crypto',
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
    category: 'crypto',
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
    category: 'crypto',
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
    category: 'tls',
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
  'crew-graph': {
    id: 'crew-graph',
    kind: 'binary',
    category: 'graph',
    binaries: ['crew-graph'],
    minVersion: MIN_CREW_GRAPH_VERSION,
    description: 'Standalone pure-Rust 25-language code-graph builder (AGPL-3.0-only) producing .crew/graph.json',
    homepage: CREW_GRAPH_REPO_URL,
    releaseBaseUrl: CREW_GRAPH_RELEASE_BASE,
    recipes: {
      darwin: [{ manager: 'cargo', args: ['install', '--git', `${CREW_GRAPH_REPO_URL}.git`, '--locked', 'crew-graph'] }],
      linux: [{ manager: 'cargo', args: ['install', '--git', `${CREW_GRAPH_REPO_URL}.git`, '--locked', 'crew-graph'] }],
      win32: [{ manager: 'cargo', args: ['install', '--git', `${CREW_GRAPH_REPO_URL}.git`, '--locked', 'crew-graph'] }],
    },
  },
  'pqc-nist-catalog': {
    id: 'pqc-nist-catalog',
    kind: 'dataset',
    category: 'dataset',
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

function findBinary(name, env = process.env, platform = process.platform) {
  const isWin = platform === 'win32';
  const home = getHomeDir(env);
  const sep = isWin ? ';' : ':';
  let crewBin = null;
  try {
    crewBin = path.join(resolveCrewConfigDir(env), 'bin');
  } catch { /* ignore */ }
  const dirs = [...new Set([
    ...String((env && (env.PATH || env.Path)) || '').split(sep).filter(Boolean),
    '/opt/homebrew/bin',
    '/usr/local/bin',
    path.join(home, '.local', 'bin'),
    path.join(home, '.cargo', 'bin'),
    ...(crewBin ? [crewBin] : []),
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

/**
 * Download and install the SHA-256-verified prebuilt `crew-graph` release binary
 * from `https://github.com/openasocket/crew-graph/releases/latest/download/` into `~/.local/bin`.
 * Uses strict argv arrays (`shell: false`) and fails closed on checksum or symlink violations.
 */
function installCrewGraphPrebuilt(options = {}) {
  const env = options.env || process.env;
  const platform = options.platform || process.platform;
  const arch = options.arch || process.arch;
  const execFn = typeof options.spawnFn === 'function' ? options.spawnFn : spawnSync;
  const assetSpec = resolveCrewGraphReleaseAsset(platform, arch);
  if (!assetSpec) {
    return { installed: false, reason: `no prebuilt crew-graph release asset for ${platform}/${arch}` };
  }

  const curlBin = findBinary('curl', env, platform);
  if (!curlBin) {
    return { installed: false, reason: 'curl not found on PATH for prebuilt release download' };
  }
  const extractorBin = assetSpec.format === 'tar.gz'
    ? findBinary('tar', env, platform)
    : findBinary('powershell', env, platform) || findBinary('pwsh', env, platform);
  if (!extractorBin) {
    return { installed: false, reason: `extractor not found on PATH for ${assetSpec.format}` };
  }

  const home = getHomeDir(env);
  const installDir = path.join(home, '.local', 'bin');
  const destBinPath = path.join(installDir, assetSpec.binaryName);
  assertNoAncestorSymlinks(destBinPath, 'crew-graph install target', home);
  assertNotSymlinkIfExists(destBinPath, 'crew-graph install target');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-crew-graph-'));
  try {
    const sumsPath = path.join(tmpDir, 'SHA256SUMS.txt');
    const archivePath = path.join(tmpDir, assetSpec.asset);
    const extractDir = path.join(tmpDir, 'extract');
    fs.mkdirSync(extractDir, { mode: 0o700 });

    const sumsRes = execFn(
      curlBin,
      ['-fsSL', '--proto', '=https', '--tlsv1.2', '-o', sumsPath, assetSpec.checksumsUrl],
      { env: scrubEnv(env), encoding: 'utf8', shell: false, timeout: 30000, stdio: ['ignore', 'pipe', 'pipe'] }
    );
    if (sumsRes.status !== 0 || !fs.existsSync(sumsPath)) {
      return { installed: false, reason: 'failed to download SHA256SUMS.txt' };
    }

    const expectedSha = parseSha256Sums(fs.readFileSync(sumsPath, 'utf8'), assetSpec.asset);
    if (!expectedSha) {
      return { installed: false, reason: `SHA256SUMS.txt missing checksum entry for ${assetSpec.asset}` };
    }

    const dlRes = execFn(
      curlBin,
      ['-fsSL', '--proto', '=https', '--tlsv1.2', '-o', archivePath, assetSpec.archiveUrl],
      { env: scrubEnv(env), encoding: 'utf8', shell: false, timeout: 60000, stdio: ['ignore', 'pipe', 'pipe'] }
    );
    if (dlRes.status !== 0 || !fs.existsSync(archivePath)) {
      return { installed: false, reason: `failed to download ${assetSpec.asset}` };
    }

    const archiveBuf = fs.readFileSync(archivePath);
    const verify = verifySha256Buffer(archiveBuf, expectedSha);
    if (!verify.ok) {
      return {
        installed: false,
        checksumFailed: true,
        reason: `SHA-256 verification failed for ${assetSpec.asset}`,
      };
    }

    const extractArgs = assetSpec.format === 'tar.gz'
      ? ['-xzf', archivePath, '-C', extractDir]
      : ['-NoProfile', '-Command', `Expand-Archive -LiteralPath '${archivePath.replace(/'/g, "''")}' -DestinationPath '${extractDir.replace(/'/g, "''")}' -Force`];
    const exRes = execFn(extractorBin, extractArgs, {
      env: scrubEnv(env),
      encoding: 'utf8',
      shell: false,
      timeout: 30000,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    if (exRes.status !== 0) {
      return { installed: false, reason: `failed to extract ${assetSpec.asset}` };
    }

    // Locate extracted crew-graph binary without following symlinks
    const stack = [extractDir];
    let extractedBin = null;
    while (stack.length > 0 && !extractedBin) {
      const cur = stack.pop();
      for (const ent of fs.readdirSync(cur, { withFileTypes: true })) {
        const full = path.join(cur, ent.name);
        const st = fs.lstatSync(full);
        if (st.isSymbolicLink()) continue;
        if (st.isDirectory()) stack.push(full);
        else if (st.isFile() && ent.name === assetSpec.binaryName) {
          extractedBin = full;
          break;
        }
      }
    }
    if (!extractedBin) {
      return { installed: false, reason: `extracted archive missing ${assetSpec.binaryName}` };
    }

    const binBuf = fs.readFileSync(extractedBin);
    writeAtomicNoFollow(destBinPath, binBuf, 'crew-graph binary', 0o755, home);
    return {
      installed: true,
      binary: destBinPath,
      asset: assetSpec.asset,
      sha256: verify.actual,
      method: 'prebuilt-release',
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function parseArgs(argv = []) {
  const opts = {
    check: false,
    dryRun: false,
    upgrade: false,
    enclave: false,
    json: false,
    help: false,
    tools: null,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = String(argv[i]);
    if (arg === '--check' || arg === '--list') opts.check = true;
    else if (arg === '--dry-run') opts.dryRun = true;
    else if (arg === '--upgrade') opts.upgrade = true;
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
  const upgrade = Boolean(options.upgrade);
  const platform = options.platform || process.platform;
  const arch = options.arch || process.arch;
  const explicitTools = Array.isArray(options.tools) && options.tools.length > 0;
  const selectedIds = explicitTools ? options.tools : Object.keys(TOOL_CATALOG);

  const cacheDir = path.join(getHomeDir(env), '.config', 'crew', 'cache', 'cipherpunk');
  assertNoAncestorSymlinks(cacheDir, 'CipherPunk tool cache dir');

  // Inspect CrewFlashMob graph ownership fail-closed ($CREW_CONFIG_DIR/graph-owner.json)
  const graphOwner = readGraphOwner({ env });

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
      foundBin = findBinary(b, env, platform);
      if (foundBin) break;
    }
    if (spec.kind === 'provider' && id === 'oqs-provider') {
      foundBin = detectOqsProvider(foundBin, env) ? foundBin : null;
    }

    const isCrewGraph = id === 'crew-graph';
    const releaseAsset = isCrewGraph ? resolveCrewGraphReleaseAsset(platform, arch) : null;
    const platformRecipes = spec.recipes[platform] || [];
    const availableRecipe = platformRecipes.find((r) => Boolean(findBinary(r.manager, env, platform))) || platformRecipes[0] || null;
    const installedVersion = isCrewGraph && foundBin && !options.skipVersionProbe
      ? getCrewGraphVersion(foundBin, { env, spawnFn: options.versionSpawnFn })
      : null;
    const minVersion = spec.minVersion || null;
    const outdated = Boolean(
      installedVersion && minVersion && compareSemver(installedVersion, minVersion) < 0
    );
    const upgradeHint = isCrewGraph
      ? (graphOwner.ownedByFlashmob ? 'crew-flashmob graph upgrade' : 'node scripts/install-tools.js --tools crew-graph --upgrade')
      : null;
    const versionFields = isCrewGraph
      ? {
          version: installedVersion,
          minVersion,
          outdated,
          ...(outdated && upgradeHint ? { upgradeHint } : {}),
        }
      : {};
    const wantsUpgrade = Boolean(isCrewGraph && foundBin && upgrade);
    const effectiveRecipeArgs = availableRecipe
      ? (wantsUpgrade && availableRecipe.manager === 'cargo' && !availableRecipe.args.includes('--force')
          ? [...availableRecipe.args.slice(0, -1), '--force', availableRecipe.args[availableRecipe.args.length - 1]]
          : [...availableRecipe.args])
      : null;
    const outdatedSuffix = outdated
      ? ` (v${installedVersion}, OUTDATED < v${minVersion}; run \`${upgradeHint}\`)`
      : (installedVersion ? ` (v${installedVersion})` : '');

    // Option A ownership handoff: when CrewFlashMob owns the graph, do not fight over installing crew-graph
    if (isCrewGraph && graphOwner.ownedByFlashmob) {
      if (checkOnly || !explicitTools) {
        results.push({
          id,
          kind: spec.kind,
          category: spec.category,
          installed: Boolean(foundBin),
          binary: foundBin,
          ...versionFields,
          managedBy: FLASHMOB_OWNER,
          deferredToFlashmob: true,
          action: foundBin
            ? `managed by ${FLASHMOB_OWNER} (${foundBin})${outdatedSuffix}`
            : `deferred to ${FLASHMOB_OWNER} (graph tooling owned via $CREW_CONFIG_DIR/graph-owner.json; run \`crew-flashmob graph build\` or pass \`--tools crew-graph\` to override)`,
        });
        continue;
      }
    }

    if (checkOnly) {
      results.push({
        id,
        kind: spec.kind,
        ...(spec.category ? { category: spec.category } : {}),
        installed: Boolean(foundBin),
        binary: foundBin,
        ...versionFields,
        action: foundBin ? `installed (${foundBin})${outdatedSuffix}` : 'not installed (optional)',
      });
      continue;
    }

    if (enclave) {
      const blocked = !foundBin || wantsUpgrade;
      results.push({
        id,
        kind: spec.kind,
        ...(spec.category ? { category: spec.category } : {}),
        installed: Boolean(foundBin),
        binary: foundBin,
        ...versionFields,
        blockedByEnclave: blocked,
        action: wantsUpgrade
          ? `upgrade blocked in --enclave mode (network package upgrades disabled; installed ${foundBin}${outdatedSuffix})`
          : foundBin
            ? `already installed (${foundBin})${outdatedSuffix}`
            : 'blocked in --enclave mode (network package installs disabled; built-in CipherPunk engine remains operational)',
      });
      continue;
    }

    if (foundBin && !wantsUpgrade) {
      results.push({
        id,
        kind: spec.kind,
        ...(spec.category ? { category: spec.category } : {}),
        installed: true,
        binary: foundBin,
        ...versionFields,
        ...(isCrewGraph && graphOwner.ownedByFlashmob ? { managedBy: FLASHMOB_OWNER } : {}),
        action: `already installed (${foundBin})${outdatedSuffix}`,
      });
      continue;
    }

    if (!availableRecipe && !releaseAsset) {
      results.push({
        id,
        kind: spec.kind,
        installed: false,
        action: `no package manager recipe for ${platform}`,
      });
      continue;
    }

    if (dryRun) {
      const cargoCmd = availableRecipe ? [availableRecipe.manager, ...effectiveRecipeArgs] : null;
      results.push({
        id,
        kind: spec.kind,
        ...(spec.category ? { category: spec.category } : {}),
        installed: Boolean(foundBin),
        ...(foundBin ? { binary: foundBin } : {}),
        ...versionFields,
        dryRun: true,
        ...(wantsUpgrade ? { upgrade: true } : {}),
        ...(isCrewGraph && graphOwner.ownedByFlashmob ? { managedBy: FLASHMOB_OWNER } : {}),
        ...(releaseAsset ? { prebuiltRelease: releaseAsset } : {}),
        ...(cargoCmd ? { command: cargoCmd } : {}),
        action: releaseAsset
          ? `would ${wantsUpgrade ? 'upgrade via' : 'download'} SHA-256 verified ${releaseAsset.archiveUrl} (fallback: ${cargoCmd ? cargoCmd.join(' ') : 'none'})`
          : `would execute: ${availableRecipe.manager} ${effectiveRecipeArgs.join(' ')}`,
      });
      continue;
    }

    // For crew-graph, prefer SHA-256-verified prebuilt GitHub Release binary before cargo source build
    if (isCrewGraph && releaseAsset && !options.preferCargo) {
      const prebuilt = installCrewGraphPrebuilt({ env, platform, arch, spawnFn: options.spawnFn });
      if (prebuilt.installed) {
        results.push({
          id,
          kind: spec.kind,
          category: spec.category,
          installed: true,
          binary: prebuilt.binary,
          method: prebuilt.method,
          sha256: prebuilt.sha256,
          ...(wantsUpgrade ? { upgraded: true } : {}),
          action: `${wantsUpgrade ? 'upgraded' : 'installed'} SHA-256 verified prebuilt binary (${prebuilt.binary})`,
        });
        continue;
      }
      if (prebuilt.checksumFailed) {
        results.push({
          id,
          kind: spec.kind,
          category: spec.category,
          installed: Boolean(foundBin),
          checksumFailed: true,
          action: prebuilt.reason,
        });
        continue;
      }
    }

    if (!availableRecipe) {
      results.push({
        id,
        kind: spec.kind,
        installed: Boolean(foundBin),
        action: `no package manager recipe for ${platform}`,
      });
      continue;
    }

    const mgrBin = findBinary(availableRecipe.manager, env, platform);
    if (!mgrBin) {
      results.push({
        id,
        kind: spec.kind,
        installed: Boolean(foundBin),
        action: `package manager "${availableRecipe.manager}" not found on PATH`,
      });
      continue;
    }

    const execFn = typeof options.spawnFn === 'function' ? options.spawnFn : spawnSync;
    const execRes = execFn(mgrBin, effectiveRecipeArgs, {
      env: scrubEnv(env),
      encoding: 'utf8',
      shell: false,
      timeout: 120000,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    results.push({
      id,
      kind: spec.kind,
      installed: execRes.status === 0 || Boolean(foundBin),
      ...(wantsUpgrade && execRes.status === 0 ? { upgraded: true } : {}),
      command: [availableRecipe.manager, ...effectiveRecipeArgs],
      action: execRes.status === 0
        ? (wantsUpgrade ? 'upgraded' : 'installed')
        : `${wantsUpgrade ? 'upgrade' : 'install'} failed (exit ${execRes.status})`,
    });
  }

  return {
    persona: 'cipherpunk',
    mode: checkOnly ? 'check' : dryRun ? 'dry-run' : 'install',
    enclave,
    platform,
    shellUsed: false,
    graphOwner: {
      owner: graphOwner.owner,
      ownedByFlashmob: graphOwner.ownedByFlashmob,
    },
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
    process.stdout.write('Usage: node scripts/install-tools.js [--check] [--dry-run] [--upgrade] [--enclave] [--tools csv] [--json]\n');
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
  installCrewGraphPrebuilt,
};
