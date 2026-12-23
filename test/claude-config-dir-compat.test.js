'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const {
  isClaudeProfileDirectory,
  discoverClaudeConfigRoots,
  resolveDurableCliPath,
  parseCliArgs,
  syncAllHarnesses,
} = require('../scripts/install-all');
const {
  resolveClaudePluginRoots,
  scanInstalledHarnessPeers,
  detectCrewEnsemble,
} = require('../hooks/ensemble');

const ROOT = path.resolve(__dirname, '..');
const PKG_VERSION = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;

function makeTempDir(prefix) {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

test('1. multi-profile ~/.claude-* discovery & sync updates all valid non-symlink profiles and skips unmarked or symlinked siblings', () => {
  const tmp = makeTempDir('cp-claude-multi-');
  try {
    const defaultRoot = path.join(tmp, '.claude');
    const fycRoot = path.join(tmp, '.claude-fyc');
    const iquintRoot = path.join(tmp, '.claude-iquint');
    const workRoot = path.join(tmp, '.claude-work');
    const unmarkedRoot = path.join(tmp, '.claude-empty');
    const symlinkTarget = path.join(tmp, 'outside-claude-profile');
    const symlinkSibling = path.join(tmp, '.claude-symlink');

    fs.mkdirSync(defaultRoot, { recursive: true });
    fs.mkdirSync(fycRoot, { recursive: true });
    fs.mkdirSync(iquintRoot, { recursive: true });
    fs.mkdirSync(path.join(workRoot, 'projects'), { recursive: true });
    fs.mkdirSync(unmarkedRoot, { recursive: true });
    fs.mkdirSync(symlinkTarget, { recursive: true });

    fs.writeFileSync(path.join(defaultRoot, 'settings.json'), '{}\n', 'utf8');
    fs.writeFileSync(path.join(fycRoot, 'settings.json'), '{}\n', 'utf8');
    fs.writeFileSync(path.join(iquintRoot, '.claude.json'), '{}\n', 'utf8');
    fs.writeFileSync(path.join(symlinkTarget, 'settings.json'), '{}\n', 'utf8');
    fs.symlinkSync(symlinkTarget, symlinkSibling);

    const env = {
      HOME: tmp,
      USERPROFILE: tmp,
      PATH: '/usr/bin:/bin',
      CREW_CONFIG_DIR: path.join(tmp, '.config', 'crew'),
    };

    assert.equal(isClaudeProfileDirectory(fycRoot), true);
    assert.equal(isClaudeProfileDirectory(iquintRoot), true);
    assert.equal(isClaudeProfileDirectory(workRoot), true);
    assert.equal(isClaudeProfileDirectory(unmarkedRoot), false);
    assert.equal(isClaudeProfileDirectory(symlinkSibling), false);

    const discovered = discoverClaudeConfigRoots(tmp, env, null);
    assert.deepEqual(discovered, [defaultRoot, fycRoot, iquintRoot, workRoot]);

    // Dry-run reports all 4 valid profiles without mutating disk
    const dry = syncAllHarnesses({ env, dryRun: true, harnesses: ['claude'] });
    assert.equal(dry.errors.length, 0);
    const claudeDry = dry.results.find((r) => r.id === 'claude');
    assert.equal(claudeDry.detected, true);
    assert.deepEqual(claudeDry.profiles, ['.claude', '.claude-fyc', '.claude-iquint', '.claude-work']);
    assert.match(claudeDry.action, /across 4 profiles/);
    assert.equal(fs.existsSync(path.join(fycRoot, 'plugins')), false);

    // Real sync writes marketplace + cache into every valid profile and preserves disable-model-invocation: true
    const synced = syncAllHarnesses({ env, dryRun: false, harnesses: ['claude'] });
    assert.equal(synced.errors.length, 0);
    const claudeRes = synced.results.find((r) => r.id === 'claude');
    assert.equal(claudeRes.detected, true);
    assert.deepEqual(claudeRes.profiles, ['.claude', '.claude-fyc', '.claude-iquint', '.claude-work']);

    for (const root of [defaultRoot, fycRoot, iquintRoot, workRoot]) {
      const mpSkill = path.join(root, 'plugins', 'marketplaces', 'cipherpunk', 'skills', 'cipherpunk', 'SKILL.md');
      const cacheSkill = path.join(root, 'plugins', 'cache', 'cipherpunk', 'cipherpunk', PKG_VERSION, 'skills', 'cipherpunk', 'SKILL.md');
      assert.ok(fs.existsSync(mpSkill), `Missing marketplace skill in ${root}`);
      assert.ok(fs.existsSync(cacheSkill), `Missing cache skill in ${root}`);
      assert.match(fs.readFileSync(cacheSkill, 'utf8'), /^disable-model-invocation:\s*true$/m);
    }

    // Unmarked and symlinked sibling directories are completely untouched
    assert.equal(fs.existsSync(path.join(unmarkedRoot, 'plugins')), false);
    assert.equal(fs.existsSync(path.join(symlinkTarget, 'plugins')), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('2. explicit CLAUDE_CONFIG_DIR targets only that root and leaves ~/.claude and sibling profiles untouched', () => {
  const tmp = makeTempDir('cp-claude-explicit-');
  try {
    const defaultRoot = path.join(tmp, '.claude');
    const fycRoot = path.join(tmp, '.claude-fyc');
    const iquintRoot = path.join(tmp, '.claude-iquint');

    for (const r of [defaultRoot, fycRoot, iquintRoot]) {
      fs.mkdirSync(r, { recursive: true });
      fs.writeFileSync(path.join(r, 'settings.json'), '{}\n', 'utf8');
    }

    const env = {
      HOME: tmp,
      USERPROFILE: tmp,
      PATH: '/usr/bin:/bin',
      CLAUDE_CONFIG_DIR: fycRoot,
      CREW_CONFIG_DIR: path.join(tmp, '.config', 'crew'),
    };

    assert.deepEqual(discoverClaudeConfigRoots(tmp, env, null), [fycRoot]);

    const synced = syncAllHarnesses({ env, dryRun: false, harnesses: ['claude'] });
    assert.equal(synced.errors.length, 0);
    const claudeRes = synced.results.find((r) => r.id === 'claude');
    assert.deepEqual(claudeRes.profiles, ['.claude-fyc']);

    assert.ok(fs.existsSync(path.join(fycRoot, 'plugins', 'cache', 'cipherpunk', 'cipherpunk', PKG_VERSION, 'package.json')));
    assert.equal(fs.existsSync(path.join(defaultRoot, 'plugins')), false, 'default ~/.claude must not be modified when CLAUDE_CONFIG_DIR is set');
    assert.equal(fs.existsSync(path.join(iquintRoot, 'plugins')), false, 'sibling ~/.claude-iquint must not be modified when CLAUDE_CONFIG_DIR is set');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('3. fail-closed lstatSync symlink rejection blocks symlinked CLAUDE_CONFIG_DIR, ~/.claude, and nested plugins/', () => {
  const tmp = makeTempDir('cp-claude-symlink-');
  try {
    const outsideDir = path.join(tmp, 'outside');
    fs.mkdirSync(outsideDir, { recursive: true });

    // (a) Explicit CLAUDE_CONFIG_DIR pointing to a symlink must fail closed
    const symExplicit = path.join(tmp, '.claude-sym-explicit');
    fs.symlinkSync(outsideDir, symExplicit);
    const resExplicit = syncAllHarnesses({
      env: {
        HOME: tmp,
        USERPROFILE: tmp,
        PATH: '/usr/bin:/bin',
        CLAUDE_CONFIG_DIR: symExplicit,
        CREW_CONFIG_DIR: path.join(tmp, '.config', 'crew'),
      },
      dryRun: false,
      harnesses: ['claude'],
    });
    assert.equal(resExplicit.errors.length, 1);
    assert.match(resExplicit.errors[0].error, /Refusing symlink/);
    assert.equal(fs.existsSync(path.join(outsideDir, 'plugins')), false);

    // (b) Default ~/.claude symlink must fail closed
    const symDefaultHome = path.join(tmp, 'home-sym-default');
    fs.mkdirSync(symDefaultHome, { recursive: true });
    fs.symlinkSync(outsideDir, path.join(symDefaultHome, '.claude'));
    const resDefault = syncAllHarnesses({
      env: {
        HOME: symDefaultHome,
        USERPROFILE: symDefaultHome,
        PATH: '/usr/bin:/bin',
        CREW_CONFIG_DIR: path.join(symDefaultHome, '.config', 'crew'),
      },
      dryRun: false,
      harnesses: ['claude'],
    });
    assert.equal(resDefault.errors.length, 1);
    assert.match(resDefault.errors[0].error, /Refusing symlink/);

    // (c) Symlinked plugins/ directory inside a secondary profile must fail closed
    const nestedHome = path.join(tmp, 'home-sym-plugins');
    const secRoot = path.join(nestedHome, '.claude-fyc');
    fs.mkdirSync(secRoot, { recursive: true });
    fs.writeFileSync(path.join(secRoot, 'settings.json'), '{}\n', 'utf8');
    fs.symlinkSync(outsideDir, path.join(secRoot, 'plugins'));
    const resPlugins = syncAllHarnesses({
      env: {
        HOME: nestedHome,
        USERPROFILE: nestedHome,
        PATH: '/usr/bin:/bin',
        CREW_CONFIG_DIR: path.join(nestedHome, '.config', 'crew'),
      },
      dryRun: false,
      harnesses: ['claude'],
    });
    assert.equal(resPlugins.errors.length, 1);
    assert.match(resPlugins.errors[0].error, /Refusing symlink/);
    assert.equal(fs.existsSync(path.join(outsideDir, 'marketplaces')), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('4. zero duplicate token bloat in CLAUDE.md and full --no-hooks / CREW_MANAGED_INSTALL=1 compatibility', () => {
  const tmp = makeTempDir('cp-claude-zero-bloat-');
  try {
    const defaultRoot = path.join(tmp, '.claude');
    const fycRoot = path.join(tmp, '.claude-fyc');
    const isoRoot = path.join(tmp, '.claude-iso');
    const cursorRoot = path.join(tmp, '.cursor');
    for (const r of [defaultRoot, fycRoot, isoRoot, cursorRoot]) {
      fs.mkdirSync(r, { recursive: true });
    }
    fs.writeFileSync(path.join(defaultRoot, 'settings.json'), '{}\n', 'utf8');
    fs.writeFileSync(path.join(fycRoot, 'settings.json'), '{}\n', 'utf8');
    fs.writeFileSync(path.join(isoRoot, 'settings.json'), '{}\n', 'utf8');

    const primaryMdContent = '## Global Rule\nKeep diffs small.\n\n<!-- crew-claude-bridge:start -->\nCrew bridge\n<!-- crew-claude-bridge:end -->\n';
    const secondaryMdContent = '@~/.claude/CLAUDE.md\n\nProfile-specific note.\n';
    fs.writeFileSync(path.join(defaultRoot, 'CLAUDE.md'), primaryMdContent, 'utf8');
    fs.writeFileSync(path.join(fycRoot, 'CLAUDE.md'), secondaryMdContent, 'utf8');

    // parseCliArgs accepts --no-hooks alongside --harness, --no-pull, --antigravity-mode, --dry-run
    const parsed = parseCliArgs(['--harness', 'claude,cursor', '--no-pull', '--no-hooks', '--antigravity-mode=skills', '--dry-run']);
    assert.equal(parsed.noHooks, true);
    assert.equal(parsed.dryRun, true);
    assert.deepEqual(parsed.harnesses, ['claude', 'cursor']);

    // Managed install via CREW_MANAGED_INSTALL=1 syncs all Claude profiles cleanly, skips Cursor hooks.json, and adds 0 bytes to CLAUDE.md
    const managedEnv = {
      HOME: tmp,
      USERPROFILE: tmp,
      PATH: '/usr/bin:/bin',
      CREW_CONFIG_DIR: path.join(tmp, '.config', 'crew'),
      CREW_MANAGED_INSTALL: '1',
      CREW_CLAUDE_NO_IMPORT: '1',
    };
    const synced = syncAllHarnesses({ env: managedEnv, dryRun: false, harnesses: ['claude', 'cursor'] });
    assert.equal(synced.errors.length, 0);

    // Zero duplicate tokens or unsolicited edits in primary, secondary, or opted-out profile CLAUDE.md
    assert.equal(fs.readFileSync(path.join(defaultRoot, 'CLAUDE.md'), 'utf8'), primaryMdContent);
    assert.equal(fs.readFileSync(path.join(fycRoot, 'CLAUDE.md'), 'utf8'), secondaryMdContent);
    assert.equal(fs.existsSync(path.join(isoRoot, 'CLAUDE.md')), false, 'must not create unsolicited CLAUDE.md');

    // Cursor plugin synced without writing per-persona hooks.json under CREW_MANAGED_INSTALL=1
    assert.ok(fs.existsSync(path.join(cursorRoot, 'plugins', 'cipherpunk', 'package.json')));
    assert.equal(fs.existsSync(path.join(cursorRoot, 'hooks.json')), false, 'CREW_MANAGED_INSTALL=1 must skip standalone Cursor hooks.json');

    // CLI subprocess with --no-hooks --dry-run --json exits 0
    const cliOut = execFileSync(
      process.execPath,
      [path.join(ROOT, 'scripts', 'install-all.js'), '--harness', 'claude,cursor', '--no-hooks', '--no-pull', '--dry-run', '--json'],
      { env: { ...managedEnv, CREW_MANAGED_INSTALL: '0' }, encoding: 'utf8' }
    );
    const cliJson = JSON.parse(cliOut);
    assert.equal(cliJson.errors.length, 0);
    const cursorDry = cliJson.results.find((r) => r.id === 'cursor');
    assert.match(cursorDry.action, /hooks skipped: managed\/no-hooks/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('5. hooks/ensemble.js and resolveDurableCliPath resolve CLAUDE_CONFIG_DIR first with safe read-only fallback to ~/.claude', () => {
  const tmp = makeTempDir('cp-claude-fallback-');
  try {
    const defaultRoot = path.join(tmp, '.claude');
    const secondaryRoot = path.join(tmp, '.claude-iquint');
    const ws = path.join(tmp, 'workspace');
    const fakeTmpRepo = path.join(tmp, 'ephemeral-clone');
    fs.mkdirSync(ws, { recursive: true });
    fs.mkdirSync(fakeTmpRepo, { recursive: true });

    // Peer `edgelord` is in secondary CLAUDE_CONFIG_DIR/plugins/cache, while `neckbeard` is only in default ~/.claude/plugins/marketplaces
    fs.mkdirSync(path.join(secondaryRoot, 'plugins', 'cache', 'edgelord'), { recursive: true });
    fs.mkdirSync(path.join(defaultRoot, 'plugins', 'marketplaces', 'neckbeard'), { recursive: true });

    // Seed durable CLI only in default ~/.claude to verify fallback, then also in secondaryRoot to verify precedence
    const defaultCli = path.join(defaultRoot, 'plugins', 'cache', 'cipherpunk', 'cipherpunk', PKG_VERSION, 'engine', 'cli.js');
    fs.mkdirSync(path.dirname(defaultCli), { recursive: true });
    fs.writeFileSync(defaultCli, "'use strict';\n", 'utf8');

    const env = {
      HOME: tmp,
      USERPROFILE: tmp,
      PATH: '/usr/bin:/bin',
      XDG_CONFIG_HOME: path.join(tmp, '.config'),
      CREW_CONFIG_DIR: path.join(tmp, '.config', 'crew'),
      CLAUDE_CONFIG_DIR: secondaryRoot,
      CODEX_HOME: path.join(tmp, '.codex'),
      CURSOR_CONFIG_DIR: path.join(tmp, '.cursor'),
    };

    assert.deepEqual(resolveClaudePluginRoots(env, tmp), [secondaryRoot, defaultRoot]);
    const scanned = scanInstalledHarnessPeers(env);
    assert.ok(scanned.detectedHarnesses.includes('claude'));
    assert.ok(scanned.discoveredIds.has('edgelord'), 'must discover peer installed in CLAUDE_CONFIG_DIR');
    assert.ok(scanned.discoveredIds.has('neckbeard'), 'must fall back read-only to ~/.claude for peers absent from CLAUDE_CONFIG_DIR');

    const ens = detectCrewEnsemble('cipherpunk', ws, env);
    assert.equal(ens.isEnsemble, true);
    assert.ok(ens.installedPeers.includes('edgelord'));
    assert.ok(ens.installedPeers.includes('neckbeard'));

    // resolveDurableCliPath falls back to ~/.claude when absent from secondary profile
    assert.equal(resolveDurableCliPath(tmp, PKG_VERSION, env, fakeTmpRepo), defaultCli);

    // Secondary CLAUDE_CONFIG_DIR takes precedence once installed locally
    const secCli = path.join(secondaryRoot, 'plugins', 'marketplaces', 'cipherpunk', 'engine', 'cli.js');
    fs.mkdirSync(path.dirname(secCli), { recursive: true });
    fs.writeFileSync(secCli, "'use strict';\n", 'utf8');
    assert.equal(resolveDurableCliPath(tmp, PKG_VERSION, env, fakeTmpRepo), secCli);

    // Symlinked CLAUDE_CONFIG_DIR is safely ignored (fail-closed) by read-only probes, still falling back to valid ~/.claude
    const evilTarget = path.join(tmp, 'evil-target');
    fs.mkdirSync(path.join(evilTarget, 'plugins', 'marketplaces', 'headhoncho'), { recursive: true });
    const symSecondary = path.join(tmp, '.claude-sym');
    fs.symlinkSync(evilTarget, symSecondary);
    const symScanned = scanInstalledHarnessPeers({ ...env, CLAUDE_CONFIG_DIR: symSecondary });
    assert.equal(symScanned.discoveredIds.has('headhoncho'), false, 'must never traverse symlinked CLAUDE_CONFIG_DIR');
    assert.equal(symScanned.discoveredIds.has('neckbeard'), true, 'safe fallback to non-symlink ~/.claude still works');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('6. .github/workflows/ci.yml targets Node 24 LTS primary job and matrix including 24', () => {
  const ciText = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');
  assert.match(ciText, /node-version:\s*'24'/, 'CI primary job must use Node 24 LTS');
  assert.match(ciText, /node-version:\s*\[\s*'20'\s*,\s*'22'\s*,\s*'24'\s*\]/, 'CI matrix must include Node 24 LTS');
});
