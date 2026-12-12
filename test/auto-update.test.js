'use strict';
// Hermetic unit tests for CipherPunk's solo daily (24-hour) auto-update capability.
// Zero live network calls: all GitHub API / git / spawn boundaries are mocked or air-gapped.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const {
  DEFAULT_INTERVAL_HOURS,
  MAX_AUTO_UPDATE_CLI_BYTES,
  HARDENED_GIT_FLAGS,
  GITHUB_LATEST_RELEASE_URL,
  normalizeSemver,
  compareSemver,
  parseIntervalHours,
  isRunningInCliHarness,
  resolveAutoUpdatePaths,
  shouldDeferToFlashmob,
  readAutoUpdateState,
  writeAutoUpdateState,
  updateAutoUpdateConfig,
  isUpdateCheckDue,
  tryAcquireUpdateLock,
  fetchJsonHttps,
  fetchLatestReleaseVersion,
  applyCipherPunkUpdate,
  checkAndMaybeAutoUpdate,
  maybeSpawnBackgroundUpdateCheck,
  getAutoUpdateStatusSummary,
} = require('../lib/auto-update');
const { runCli } = require('../engine/cli');
const { handleSessionStart } = require('../hooks/session-start');
const { handlePrompt } = require('../hooks/prompt');

const REPO_ROOT = path.resolve(__dirname, '..');

function makeTempDir(prefix = 'cp-auto-upd-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function createCleanEnv(cfgDir, extra = {}) {
  const base = { ...process.env };
  for (const key of [
    'CREW_HARNESS',
    'CREW_APP',
    'CREW_ACTIVE_PERSONA',
    'CREW_SOLO_PERSONA',
    'CREW_ENCLAVE',
    'CIPHERPUNK_ENCLAVE',
    'CREW_NO_NETWORK',
    'CREW_AUTO_UPDATE',
    'CIPHERPUNK_AUTO_UPDATE',
    'CREW_AUTO_UPDATE_PERSONAS',
    'CREW_AUTO_UPDATE_ALLOW_IN_TEST',
    'CREW_STANDBY',
    'CIPHERPUNK_LEVEL',
    'CLAUDE_PLUGIN_ROOT',
    'CLAUDECODE',
    'CLAUDE_CODE_ENTRYPOINT',
    'CODEX_THREAD_ID',
    'CODEX_SANDBOX',
    'CODEX_CI',
    'ANTIGRAVITY_CLI',
    'AGY_SESSION_ID',
    'ANTIGRAVITY_SESSION_ID',
    'ANTIGRAVITY_CONVERSATION_ID',
    'ANTIGRAVITY_AGENT',
    'AGY_CONFIG_DIR',
    'GROK_SESSION_ID',
    'GROK_HOOK_EVENT',
    'GROK_WORKSPACE_ROOT',
    'GROK_LEADER_SOCKET',
    'CURSOR_PLUGIN_ROOT',
    'CURSOR_AGENT',
    'CURSOR_TRACE_ID',
    'GEMINI_CLI',
    'GEMINI_EXTENSION_DIR',
    'COPILOT_CLI',
    'GITHUB_COPILOT_CLI',
    'OPENCODE',
    'OPENCODE_SESSION_ID',
    'PI_CODING_AGENT',
    'OMP_SESSION_ID',
  ]) {
    delete base[key];
  }
  return { ...base, CREW_CONFIG_DIR: cfgDir, ...extra };
}

test('1. semver comparison, 24-hour default interval validation, and due-time math', () => {
  assert.equal(DEFAULT_INTERVAL_HOURS, 24);
  assert.equal(GITHUB_LATEST_RELEASE_URL, 'https://api.github.com/repos/openasocket/CipherPunk/releases/latest');

  assert.equal(normalizeSemver('v0.2.6'), '0.2.6');
  assert.equal(normalizeSemver('0.2.5'), '0.2.5');
  assert.equal(normalizeSemver('not-a-version'), null);
  assert.equal(normalizeSemver('0.2.6; rm -rf /'), null);
  assert.equal(normalizeSemver('v0.2.6\nmalicious'), null);

  assert.equal(compareSemver('0.2.6', '0.2.5'), 1);
  assert.equal(compareSemver('0.2.5', '0.2.5'), 0);
  assert.equal(compareSemver('0.2.4', '0.2.5'), -1);
  assert.equal(compareSemver('1.0.0', '0.99.99'), 1);
  assert.equal(compareSemver('0.2.6', '0.2.6-rc.1'), 1);

  assert.equal(parseIntervalHours(undefined), 24);
  assert.equal(parseIntervalHours(1), 1);
  assert.equal(parseIntervalHours(24), 24);
  assert.equal(parseIntervalHours(168), 168);
  assert.throws(() => parseIntervalHours(0), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours(169), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours(12.5), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours('daily'), /Invalid auto-update interval/i);

  const baseMs = Date.parse('2026-12-12T00:00:00.000Z');
  const dayMs = 24 * 60 * 60 * 1000;

  // Never checked -> due immediately
  assert.equal(isUpdateCheckDue({ enabled: true, intervalHours: 24, lastCheckedAt: null }, baseMs).due, true);

  // Checked 23h 59m ago -> NOT due
  const notYet = isUpdateCheckDue(
    { enabled: true, intervalHours: 24, lastCheckedAt: new Date(baseMs).toISOString() },
    baseMs + dayMs - 60_000
  );
  assert.equal(notYet.due, false);
  assert.equal(notYet.reason, 'not_due');

  // Checked exactly 24h ago -> DUE
  const dueNow = isUpdateCheckDue(
    { enabled: true, intervalHours: 24, lastCheckedAt: new Date(baseMs).toISOString() },
    baseMs + dayMs
  );
  assert.equal(dueNow.due, true);
  assert.equal(dueNow.reason, 'interval_elapsed');

  // Disabled -> NEVER due
  assert.equal(
    isUpdateCheckDue({ enabled: false, intervalHours: 24, lastCheckedAt: null }, baseMs).due,
    false
  );
});

test('2. atomic 0o600 state persistence in $CREW_CONFIG_DIR/auto-update/cipherpunk.json, symlink fail-closed, and wx lockfile stale guard', () => {
  const tmp = makeTempDir('cp-auto-upd-state-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const env = createCleanEnv(cfgDir, { CLAUDECODE: '1' });

  try {
    const paths = resolveAutoUpdatePaths(env);
    assert.equal(paths.statePath, path.join(cfgDir, 'auto-update', 'cipherpunk.json'));
    assert.equal(paths.lockPath, path.join(cfgDir, 'auto-update', 'cipherpunk.lock'));

    const saved = writeAutoUpdateState(
      { enabled: true, intervalHours: 24, lastCheckStatus: 'up_to_date', latestVersion: '0.2.6' },
      { env }
    );
    assert.equal(saved.intervalHours, 24);
    assert.ok(fs.existsSync(paths.statePath));
    if (process.platform !== 'win32') {
      const mode = fs.lstatSync(paths.statePath).mode & 0o777;
      assert.equal(mode, 0o600, `Expected 0o600 permissions, got ${mode.toString(8)}`);
    }

    // Env kill-switches override persisted enabled=true
    assert.equal(readAutoUpdateState({ env: createCleanEnv(cfgDir, { CREW_AUTO_UPDATE: '0' }) }).enabled, false);
    assert.equal(readAutoUpdateState({ env: createCleanEnv(cfgDir, { CIPHERPUNK_AUTO_UPDATE: 'false' }) }).enabled, false);

    // wx lockfile prevents concurrent acquisition and reclaims stale (> 5m) lock
    const t0 = Date.parse('2026-12-12T00:00:00.000Z');
    const rel1 = tryAcquireUpdateLock(paths.lockPath, cfgDir, t0);
    assert.equal(typeof rel1, 'function');
    // Touch mtime to t0 so age is deterministic
    fs.utimesSync(paths.lockPath, new Date(t0), new Date(t0));
    // 2 minutes later -> still locked
    assert.equal(tryAcquireUpdateLock(paths.lockPath, cfgDir, t0 + 2 * 60 * 1000), null);
    // 6 minutes later -> stale lock reclaimed
    const rel2 = tryAcquireUpdateLock(paths.lockPath, cfgDir, t0 + 6 * 60 * 1000);
    assert.equal(typeof rel2, 'function');
    rel2();
    assert.equal(fs.existsSync(paths.lockPath), false);

    // Symlink fail-closed on state file
    const decoy = path.join(tmp, 'decoy.json');
    fs.writeFileSync(decoy, '{"enabled":false}\n', 'utf8');
    fs.unlinkSync(paths.statePath);
    fs.symlinkSync(decoy, paths.statePath);
    assert.throws(() => readAutoUpdateState({ env }), /Refusing symlink/i);
    assert.throws(() => writeAutoUpdateState({ enabled: true }, { env }), /Refusing symlink/i);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('3. CrewFlashMob deferral skips solo self-update when flashmob.json exists with enabled/updatePersonas on, and resumes solo when disabled', async () => {
  const tmp = makeTempDir('cp-auto-upd-fm-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const fakeRoot = path.join(tmp, 'fake-pkg');
  const regDir = path.join(cfgDir, 'registry', 'personas');
  fs.mkdirSync(fakeRoot, { recursive: true });
  fs.mkdirSync(regDir, { recursive: true });
  fs.writeFileSync(path.join(fakeRoot, 'package.json'), JSON.stringify({ name: 'cipherpunk', version: '0.2.5' }), 'utf8');

  const env = createCleanEnv(cfgDir, { ANTIGRAVITY_CLI: '1' });

  try {
    // (a) No flashmob.json -> solo mode (does NOT defer)
    assert.equal(shouldDeferToFlashmob(env).defer, false);
    assert.equal(shouldDeferToFlashmob(env).reason, 'flashmob_absent');

    // (b) flashmob.json present + no auto-update.json (defaults enabled=true, updatePersonas=true) -> DEFERS
    fs.writeFileSync(path.join(regDir, 'flashmob.json'), JSON.stringify({ id: 'flashmob', version: '0.8.9' }), 'utf8');
    const defDefault = shouldDeferToFlashmob(env);
    assert.equal(defDefault.defer, true);
    assert.equal(defDefault.reason, 'deferred_to_flashmob');

    const checkDef = await checkAndMaybeAutoUpdate({
      env,
      rootDir: fakeRoot,
      force: true,
      fetchLatest: async () => {
        throw new Error('fetchLatest MUST NOT run when deferred to CrewFlashMob');
      },
    });
    assert.equal(checkDef.ok, true);
    assert.equal(checkDef.checked, false);
    assert.equal(checkDef.updated, false);
    assert.equal(checkDef.deferredToFlashmob, true);
    assert.equal(checkDef.status, 'deferred_to_flashmob');

    const spawnDef = maybeSpawnBackgroundUpdateCheck({
      env,
      allowInTest: true,
      spawn: () => {
        throw new Error('spawn MUST NOT run when deferred to CrewFlashMob');
      },
    });
    assert.equal(spawnDef.spawned, false);
    assert.equal(spawnDef.reason, 'deferred_to_flashmob');

    // Status summary surfaces deferred_to_flashmob
    const summaryDef = getAutoUpdateStatusSummary({ env, rootDir: fakeRoot });
    assert.equal(summaryDef.deferredToFlashmob, true);
    assert.equal(summaryDef.status, 'deferred_to_flashmob');

    // (c) CrewFlashMob auto-update.json explicitly disables updatePersonas -> CipherPunk resumes solo updates
    fs.writeFileSync(
      path.join(cfgDir, 'auto-update.json'),
      JSON.stringify({ enabled: true, updatePersonas: false }),
      'utf8'
    );
    const defPersonasOff = shouldDeferToFlashmob(env);
    assert.equal(defPersonasOff.defer, false);
    assert.equal(defPersonasOff.reason, 'flashmob_personas_disabled');

    let fetchCalls = 0;
    const soloRes = await checkAndMaybeAutoUpdate({
      env,
      rootDir: fakeRoot,
      fetchLatest: async () => {
        fetchCalls += 1;
        return { ok: true, version: '0.2.5', source: 'mock' };
      },
    });
    assert.equal(soloRes.checked, true);
    assert.equal(soloRes.status, 'up_to_date');
    assert.equal(fetchCalls, 1);

    // (d) CrewFlashMob auto-update.json disables enabled=false -> CipherPunk does NOT defer
    fs.writeFileSync(
      path.join(cfgDir, 'auto-update.json'),
      JSON.stringify({ enabled: false, updatePersonas: true }),
      'utf8'
    );
    assert.equal(shouldDeferToFlashmob(env).defer, false);
    assert.equal(shouldDeferToFlashmob(env).reason, 'flashmob_auto_update_disabled');

    // (e) CrewFlashMob auto-update.json re-enables both -> defers again; env CREW_AUTO_UPDATE_PERSONAS=0 overrides
    fs.writeFileSync(
      path.join(cfgDir, 'auto-update.json'),
      JSON.stringify({ enabled: true, updatePersonas: true }),
      'utf8'
    );
    assert.equal(shouldDeferToFlashmob(env).defer, true);
    assert.equal(
      shouldDeferToFlashmob(createCleanEnv(cfgDir, { ANTIGRAVITY_CLI: '1', CREW_AUTO_UPDATE_PERSONAS: '0' })).defer,
      false
    );

    // (f) Symlinked flashmob.json fails closed
    const outside = path.join(tmp, 'outside.json');
    fs.writeFileSync(outside, '{"id":"flashmob"}\n', 'utf8');
    fs.unlinkSync(path.join(regDir, 'flashmob.json'));
    fs.symlinkSync(outside, path.join(regDir, 'flashmob.json'));
    assert.throws(() => shouldDeferToFlashmob(env), /Refusing symlink/i);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('4. checkAndMaybeAutoUpdate enforces 24h cadence, Crew Desktop (CREW_APP=1), enclave, and disabled guards', async () => {
  const tmp = makeTempDir('cp-auto-upd-guards-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const fakeRoot = path.join(tmp, 'fake-pkg');
  fs.mkdirSync(fakeRoot, { recursive: true });
  fs.writeFileSync(path.join(fakeRoot, 'package.json'), JSON.stringify({ name: 'cipherpunk', version: '0.2.5' }), 'utf8');

  try {
    const t0 = Date.parse('2026-12-12T10:00:00.000Z');
    let applyCalls = 0;

    // (a) Crew Desktop (CREW_APP=1, even if CLAUDECODE is also present) -> non-CLI, MUST NOT apply
    const desktopEnv = createCleanEnv(cfgDir, { CREW_APP: '1', CLAUDECODE: '1' });
    assert.equal(isRunningInCliHarness(desktopEnv).isCliHarness, false);
    assert.equal(isRunningInCliHarness(desktopEnv).harness, 'crew');
    const desktopRes = await checkAndMaybeAutoUpdate({
      env: desktopEnv,
      rootDir: fakeRoot,
      nowMs: t0,
      fetchLatest: async () => ({ ok: true, version: '0.2.6', source: 'mock' }),
      applyUpdate: async () => {
        applyCalls += 1;
        return { ok: true, installedVersion: '0.2.6' };
      },
    });
    assert.equal(desktopRes.ok, true);
    assert.equal(desktopRes.checked, true);
    assert.equal(desktopRes.updated, false);
    assert.equal(desktopRes.updateAvailable, true);
    assert.equal(desktopRes.status, 'skipped_non_cli');
    assert.equal(applyCalls, 0);

    // (b) Claude Code CLI 12 hours later -> throttled (< 24h since t0)
    let fetchCalls = 0;
    const claudeEnv = createCleanEnv(cfgDir, { CLAUDECODE: '1' });
    assert.equal(isRunningInCliHarness(claudeEnv).isCliHarness, true);
    const throttledRes = await checkAndMaybeAutoUpdate({
      env: claudeEnv,
      rootDir: fakeRoot,
      nowMs: t0 + 12 * 60 * 60 * 1000,
      fetchLatest: async () => {
        fetchCalls += 1;
        return { ok: true, version: '0.2.6', source: 'mock' };
      },
      applyUpdate: async () => {
        applyCalls += 1;
        return { ok: true, installedVersion: '0.2.6' };
      },
    });
    assert.equal(throttledRes.checked, false);
    assert.equal(throttledRes.reason, 'not_due');
    assert.equal(fetchCalls, 0);
    assert.equal(applyCalls, 0);

    // (c) Claude Code CLI 24 hours later -> due -> applies update automatically
    const updatedRes = await checkAndMaybeAutoUpdate({
      env: claudeEnv,
      rootDir: fakeRoot,
      nowMs: t0 + 24 * 60 * 60 * 1000,
      fetchLatest: async () => {
        fetchCalls += 1;
        return { ok: true, version: '0.2.6', source: 'mock' };
      },
      applyUpdate: async ({ latestVersion, harness }) => {
        applyCalls += 1;
        assert.equal(latestVersion, '0.2.6');
        assert.equal(harness, 'claude');
        return { ok: true, method: 'mock-install', installedVersion: '0.2.6' };
      },
    });
    assert.equal(updatedRes.ok, true);
    assert.equal(updatedRes.checked, true);
    assert.equal(updatedRes.updated, true);
    assert.equal(updatedRes.status, 'updated');
    assert.equal(updatedRes.previousVersion, '0.2.5');
    assert.equal(updatedRes.installedVersion, '0.2.6');
    assert.equal(fetchCalls, 1);
    assert.equal(applyCalls, 1);

    const persisted = readAutoUpdateState({ env: claudeEnv, rootDir: fakeRoot });
    assert.equal(persisted.lastCheckStatus, 'updated');
    assert.equal(persisted.latestVersion, '0.2.6');
    assert.equal(persisted.lastUpdatedFrom, '0.2.5');

    // (d) CREW_ENCLAVE=1 & CREW_NO_NETWORK=1 hard-block even with force=true
    for (const extra of [{ CREW_ENCLAVE: '1' }, { CREW_NO_NETWORK: '1' }, { CIPHERPUNK_ENCLAVE: '1' }]) {
      const blockedRes = await checkAndMaybeAutoUpdate({
        env: createCleanEnv(cfgDir, { CLAUDECODE: '1', ...extra }),
        rootDir: fakeRoot,
        nowMs: t0 + 72 * 60 * 60 * 1000,
        force: true,
        fetchLatest: async () => {
          throw new Error('fetchLatest MUST NOT be called under enclave/no-network');
        },
      });
      assert.equal(blockedRes.checked, false);
      assert.equal(blockedRes.status, 'skipped_enclave');
    }

    // (e) Disabled via config -> skips without calling network
    updateAutoUpdateConfig({ enabled: false }, { env: claudeEnv, rootDir: fakeRoot });
    const disabledRes = await checkAndMaybeAutoUpdate({
      env: claudeEnv,
      rootDir: fakeRoot,
      nowMs: t0 + 72 * 60 * 60 * 1000,
      fetchLatest: async () => {
        throw new Error('fetchLatest MUST NOT be called when disabled');
      },
    });
    assert.equal(disabledRes.checked, false);
    assert.equal(disabledRes.status, 'skipped_disabled');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('5. HTTPS-only validation, dirty git worktree guard, hardened shallow-clone, and manifest version match verification', async () => {
  const tmp = makeTempDir('cp-auto-upd-git-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const repo = path.join(tmp, 'repo');
  const standaloneDir = path.join(tmp, 'standalone');
  const env = createCleanEnv(cfgDir, { CODEX_THREAD_ID: 'thr-1' });

  try {
    // (a) Non-HTTPS URL rejected fail-closed
    await assert.rejects(
      () => fetchJsonHttps('http://api.github.com/repos/openasocket/CipherPunk/releases/latest'),
      /Refusing non-HTTPS/i
    );

    // (b) Strict semver tag check in fetchLatestReleaseVersion (mocked, zero live network)
    const badTag = await fetchLatestReleaseVersion({
      noGitFallback: true,
      fetchJson: async () => ({ tag_name: 'v0.2.6;curl evil' }),
    });
    assert.equal(badTag.ok, false);

    const preTag = await fetchLatestReleaseVersion({
      noGitFallback: true,
      fetchJson: async () => ({ tag_name: 'v0.3.0-beta.1' }),
    });
    assert.equal(preTag.ok, false);

    const goodTag = await fetchLatestReleaseVersion({
      noGitFallback: true,
      fetchJson: async () => ({ tag_name: 'v0.2.6' }),
    });
    assert.equal(goodTag.ok, true);
    assert.equal(goodTag.version, '0.2.6');

    // (c) Dirty local git worktree -> NEVER overwrites, reports update_available
    fs.mkdirSync(repo, { recursive: true });
    execFileSync('git', ['init', '-b', 'main'], { cwd: repo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: repo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: repo, stdio: 'ignore' });
    execFileSync('git', ['remote', 'add', 'origin', 'https://github.com/openasocket/CipherPunk.git'], { cwd: repo, stdio: 'ignore' });
    fs.writeFileSync(path.join(repo, 'package.json'), JSON.stringify({ name: 'cipherpunk', version: '0.2.5' }), 'utf8');
    execFileSync('git', ['add', 'package.json'], { cwd: repo, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: repo, stdio: 'ignore' });
    fs.writeFileSync(path.join(repo, 'dirty.txt'), 'uncommitted\n', 'utf8');

    const dirtyApply = applyCipherPunkUpdate({ latestVersion: '0.2.6', rootDir: repo, env });
    assert.equal(dirtyApply.ok, false);
    assert.equal(dirtyApply.skippedDirtyWorktree, true);
    assert.match(dirtyApply.error, /uncommitted changes/i);

    const dirtyCheck = await checkAndMaybeAutoUpdate({
      env,
      rootDir: repo,
      force: true,
      fetchLatest: async () => ({ ok: true, version: '0.2.6', source: 'mock' }),
      applyUpdate: (a) => applyCipherPunkUpdate(a),
    });
    assert.equal(dirtyCheck.ok, true);
    assert.equal(dirtyCheck.updated, false);
    assert.equal(dirtyCheck.updateAvailable, true);
    assert.equal(dirtyCheck.status, 'update_available');

    // (d) Hardened git flags contract check
    assert.ok(HARDENED_GIT_FLAGS.includes('core.hooksPath=/dev/null'));
    assert.ok(HARDENED_GIT_FLAGS.includes('core.fsmonitor=false'));
    assert.ok(HARDENED_GIT_FLAGS.includes('core.symlinks=false'));
    assert.ok(HARDENED_GIT_FLAGS.includes('protocol.file.allow=never'));

    // (e) Standalone shallow-clone verifies manifest version matches tag BEFORE running install-all.js
    fs.mkdirSync(standaloneDir, { recursive: true });
    fs.writeFileSync(path.join(standaloneDir, 'package.json'), JSON.stringify({ name: 'cipherpunk', version: '0.2.5' }), 'utf8');

    let installCalls = 0;
    const mismatchRes = applyCipherPunkUpdate({
      latestVersion: '0.2.9',
      rootDir: standaloneDir,
      env,
      runGit: (args) => {
        const cloneDir = args[args.length - 1];
        fs.mkdirSync(path.join(cloneDir, 'scripts'), { recursive: true });
        fs.writeFileSync(path.join(cloneDir, 'package.json'), JSON.stringify({ name: 'cipherpunk', version: '0.2.8' }), 'utf8');
        fs.writeFileSync(path.join(cloneDir, 'crew-persona.json'), JSON.stringify({ id: 'cipherpunk', version: '0.2.8' }), 'utf8');
        fs.writeFileSync(path.join(cloneDir, 'scripts', 'install-all.js'), '// stub\n', 'utf8');
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
      runInstall: () => {
        installCalls += 1;
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
    });
    assert.equal(mismatchRes.ok, false);
    assert.match(mismatchRes.error, /version mismatch/i);
    assert.equal(installCalls, 0);

    // Matching tag & manifest version -> invokes scripts/install-all.js and cleans temp clone
    let clonedTarget = null;
    const matchRes = applyCipherPunkUpdate({
      latestVersion: '0.2.9',
      rootDir: standaloneDir,
      env,
      runGit: (args) => {
        assert.deepEqual(args.slice(0, 5), ['clone', '--depth', '1', '--branch', 'v0.2.9']);
        const cloneDir = args[args.length - 1];
        clonedTarget = cloneDir;
        fs.mkdirSync(path.join(cloneDir, 'scripts'), { recursive: true });
        fs.writeFileSync(path.join(cloneDir, 'package.json'), JSON.stringify({ name: 'cipherpunk', version: '0.2.9' }), 'utf8');
        fs.writeFileSync(path.join(cloneDir, 'crew-persona.json'), JSON.stringify({ id: 'cipherpunk', version: '0.2.9' }), 'utf8');
        fs.writeFileSync(path.join(cloneDir, 'scripts', 'install-all.js'), '// stub\n', 'utf8');
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
      runInstall: (scriptPath) => {
        installCalls += 1;
        assert.ok(scriptPath.endsWith(path.join('scripts', 'install-all.js')));
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
    });
    assert.equal(matchRes.ok, true);
    assert.equal(matchRes.method, 'release-clone-install');
    assert.equal(matchRes.installedVersion, '0.2.9');
    assert.equal(installCalls, 1);
    assert.equal(fs.existsSync(path.dirname(clonedTarget)), false, 'Temp clone dir must be cleaned up');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('6. zero-token non-blocking hook wiring (SessionStart & prompt), test-context guard, and CLI update subcommands', async () => {
  const tmp = makeTempDir('cp-auto-upd-hook-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const ws = path.join(tmp, 'ws');
  fs.mkdirSync(ws, { recursive: true });
  const t0 = Date.parse('2026-12-12T00:00:00.000Z');
  const env = createCleanEnv(cfgDir, {
    HOME: tmp,
    XDG_CONFIG_HOME: path.join(tmp, 'xdg'),
    CLAUDE_CONFIG_DIR: path.join(tmp, 'claude'),
    CODEX_HOME: path.join(tmp, 'codex'),
    CURSOR_CONFIG_DIR: path.join(tmp, 'cursor'),
    ANTIGRAVITY_CLI: '1',
  });

  try {
    // (a) Default test-context guard prevents background spawns during `node --test`
    const blockedInTest = maybeSpawnBackgroundUpdateCheck({
      env,
      nowMs: t0,
      spawn: () => {
        throw new Error('spawn MUST NOT run inside test context without allowInTest');
      },
    });
    assert.equal(blockedInTest.spawned, false);
    assert.equal(blockedInTest.reason, 'test_context');

    // (b) SessionStart triggers detached unref'd background updater ONLY when >=24h elapsed and emits 0 extra bytes
    const spawns = [];
    let unrefCount = 0;
    const mockSpawn = (cmd, args, opts) => {
      spawns.push({ cmd, args, opts });
      return {
        unref() {
          unrefCount += 1;
        },
      };
    };

    const standbyOut = handleSessionStart(
      { session_id: 's1', cwd: ws },
      { ...env, CREW_STANDBY: '1' },
      { autoUpdate: { nowMs: t0, allowInTest: true, spawn: mockSpawn } }
    );
    assert.equal(standbyOut, '', 'Standby SessionStart must emit 0 bytes even when triggering auto-update');
    assert.equal(spawns.length, 1);
    assert.equal(unrefCount, 1);
    assert.deepEqual(spawns[0].args.slice(-5), ['update', 'check', '--background', '--harness', 'antigravity']);
    assert.equal(spawns[0].opts.detached, true);
    assert.equal(spawns[0].opts.stdio, 'ignore');
    assert.equal(spawns[0].opts.shell, false);

    // Record recent check -> 12h later fast-path check is < 1 ms (or sub-millisecond average) and spawns 0 children
    writeAutoUpdateState(
      { enabled: true, intervalHours: 24, lastCheckedAt: new Date(t0).toISOString(), lastCheckStatus: 'up_to_date' },
      { env }
    );
    const tooSoon = maybeSpawnBackgroundUpdateCheck({
      env,
      nowMs: t0 + 12 * 60 * 60 * 1000,
      allowInTest: true,
      spawn: mockSpawn,
    });
    assert.equal(tooSoon.spawned, false);
    assert.equal(tooSoon.reason, 'not_due');
    assert.equal(spawns.length, 1);

    // Ordinary prompt emits 0 bytes and NEVER triggers auto-update spawn
    const normalPromptOut = handlePrompt(
      { prompt: 'explain TLS 1.3 handshake', session_id: 's1' },
      env,
      { autoUpdate: { nowMs: t0 + 48 * 60 * 60 * 1000, allowInTest: true, spawn: mockSpawn } }
    );
    assert.equal(normalPromptOut, '');
    assert.equal(spawns.length, 1);

    // Crew Desktop (CREW_APP=1) never spawns even after 48h
    const desktopSpawn = maybeSpawnBackgroundUpdateCheck({
      env: createCleanEnv(cfgDir, { CREW_APP: '1' }),
      nowMs: t0 + 48 * 60 * 60 * 1000,
      allowInTest: true,
      spawn: mockSpawn,
    });
    assert.equal(desktopSpawn.spawned, false);
    assert.equal(desktopSpawn.reason, 'non_cli_harness');

    // (c) CLI `update status`, `update config`, `update check --enclave`, `update check --background`, `doctor`
    const stRes = await runCli(['update', 'status', '--json'], env);
    assert.equal(stRes.exitCode, 0);
    assert.ok(Buffer.byteLength(stRes.text, 'utf8') <= MAX_AUTO_UPDATE_CLI_BYTES);
    const stData = JSON.parse(stRes.text);
    assert.equal(stData.mode, 'update');
    assert.equal(stData.action, 'status');
    assert.equal(stData.enabled, true);
    assert.equal(stData.intervalHours, 24);
    assert.equal(stData.deferredToFlashmob, false);
    assert.equal(stData.isCliHarness, true);

    const cfgDisable = await runCli(['update', 'config', '--disable', '--json'], env);
    assert.equal(cfgDisable.exitCode, 0);
    assert.equal(JSON.parse(cfgDisable.text).enabled, false);

    const cfgEnable48 = await runCli(['update', 'config', '--enable', '--interval-hours', '48', '--json'], env);
    assert.equal(cfgEnable48.exitCode, 0);
    const cfg48 = JSON.parse(cfgEnable48.text);
    assert.equal(cfg48.enabled, true);
    assert.equal(cfg48.intervalHours, 48);

    // Enclave CLI check blocks network cleanly
    const encRes = await runCli(['update', 'check', '--enclave', '--force', '--json'], env);
    assert.equal(encRes.exitCode, 0);
    assert.equal(JSON.parse(encRes.text).status, 'skipped_enclave');

    // Background CLI check emits 0 stdout bytes
    const bgOut = execFileSync(
      process.execPath,
      [path.join(REPO_ROOT, 'engine', 'cli.js'), 'update', 'check', '--enclave', '--background'],
      { env, encoding: 'utf8' }
    );
    assert.equal(Buffer.byteLength(bgOut, 'utf8'), 0, 'update check --background must emit 0 stdout bytes');

    // Doctor includes compact autoUpdate summary within <= 8 KiB
    const docRes = await runCli(['doctor', ws, '--json'], env);
    assert.equal(docRes.exitCode, 0);
    assert.ok(Buffer.byteLength(docRes.text, 'utf8') <= MAX_AUTO_UPDATE_CLI_BYTES);
    const doc = JSON.parse(docRes.text);
    assert.equal(doc.autoUpdate.enabled, true);
    assert.equal(doc.autoUpdate.intervalHours, 48);
    assert.equal(doc.autoUpdate.deferredToFlashmob, false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
