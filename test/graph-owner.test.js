'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  CREW_GRAPH_RELEASE_BASE,
  CREW_GRAPH_REPO_URL,
  FLASHMOB_OWNER,
  MIN_CREW_GRAPH_VERSION,
  PERSONA_OWNER,
  buildSoloCrewGraphArgs,
  compareSemver,
  ensureRepoGraph,
  findCrewGraphBinary,
  formatGraphAbsentLine,
  getCrewGraphVersion,
  getGraphOwnership,
  parseCrewGraphVersion,
  parseSha256Sums,
  readGraphOwner,
  resolveCrewGraphReleaseAsset,
  runSoloGraphBuild,
  verifySha256Buffer,
} = require('../lib/graph-owner');
const { parseArgs: parseInstallToolsArgs, runToolInstaller, TOOL_CATALOG } = require('../scripts/install-tools');
const { scanRepository } = require('../engine/cbom-scan');
const { runCli } = require('../engine/cli');

const ROOT = path.resolve(__dirname, '..');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('Option A crew-graph release assets, SHA-256 verification, and zero private rustygraphify URLs', () => {
  const matrix = [
    ['darwin', 'arm64', 'crew-graph-aarch64-apple-darwin.tar.gz'],
    ['darwin', 'x64', 'crew-graph-x86_64-apple-darwin.tar.gz'],
    ['linux', 'x64', 'crew-graph-x86_64-unknown-linux-gnu.tar.gz'],
    ['linux', 'arm64', 'crew-graph-aarch64-unknown-linux-gnu.tar.gz'],
    ['win32', 'x64', 'crew-graph-x86_64-pc-windows-msvc.zip'],
  ];
  for (const [plat, arch, expectedAsset] of matrix) {
    const spec = resolveCrewGraphReleaseAsset(plat, arch);
    assert.ok(spec, `Expected release asset for ${plat}/${arch}`);
    assert.equal(spec.asset, expectedAsset);
    assert.equal(spec.archiveUrl, `${CREW_GRAPH_RELEASE_BASE}/${expectedAsset}`);
    assert.equal(spec.checksumsUrl, `${CREW_GRAPH_RELEASE_BASE}/SHA256SUMS.txt`);
  }

  const payload = Buffer.from('synthetic-crew-graph-binary-payload');
  const digest = crypto.createHash('sha256').update(payload).digest('hex');
  const sumsText = [
    '# crew-graph SHA256SUMS',
    `${'0'.repeat(64)}  crew-graph-x86_64-unknown-linux-gnu.tar.gz`,
    `${digest}  *crew-graph-aarch64-apple-darwin.tar.gz`,
  ].join('\n');
  assert.equal(parseSha256Sums(sumsText, 'crew-graph-aarch64-apple-darwin.tar.gz'), digest);
  assert.equal(verifySha256Buffer(payload, digest).ok, true);
  assert.equal(verifySha256Buffer(Buffer.from('tampered'), digest).ok, false);

  // Verify TOOL_CATALOG uses public openasocket/crew-graph and zero private rustygraphify URLs
  const cg = TOOL_CATALOG['crew-graph'];
  assert.ok(cg);
  assert.equal(cg.category, 'graph');
  assert.equal(cg.homepage, CREW_GRAPH_REPO_URL);
  assert.deepEqual(cg.binaries, ['crew-graph']);
  for (const plat of ['darwin', 'linux', 'win32']) {
    assert.deepEqual(cg.recipes[plat][0].args, [
      'install',
      '--git',
      'https://github.com/openasocket/crew-graph.git',
      '--locked',
      'crew-graph',
    ]);
  }

  // Sweep key repo files to guarantee zero private openasocket/rustygraphify URL leaks
  const filesToSweep = [
    'AGENTS.md',
    'README.md',
    'INSTALL.md',
    'scripts/install-tools.js',
    'lib/graph-owner.js',
    'engine/cbom-scan.js',
    'engine/cli.js',
    'agents/cipherpunk-verifier.md',
    'skills/cipherpunk/SKILL.md',
    'skills/cipherpunk-audit/SKILL.md',
  ];
  for (const rel of filesToSweep) {
    const content = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    assert.doesNotMatch(content, /github\.com\/openasocket\/rustygraphify/i, `${rel} must not leak private rustygraphify URL`);
    assert.doesNotMatch(content, /cargo\s+install[^\n]*rustygraphify/i, `${rel} must not reference cargo install rustygraphify`);
  }
});

test('Solo persona mode installs/discovers crew-graph and invokes --owner cipherpunk --respect-owner', async () => {
  const tmp = makeTempDir('cp-solo-graph-');
  const home = path.join(tmp, 'home');
  const crewCfg = path.join(tmp, 'crew-cfg');
  const repo = path.join(tmp, 'repo');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(crewCfg, { recursive: true });
  fs.mkdirSync(repo, { recursive: true });

  const env = { HOME: home, USERPROFILE: home, CREW_CONFIG_DIR: crewCfg, PATH: '' };

  try {
    // 1. Dry-run plans SHA-256 prebuilt release + cargo fallback when CrewFlashMob is absent
    const dry = runToolInstaller({ dryRun: true, tools: ['crew-graph'], env, platform: 'darwin', arch: 'arm64' });
    assert.equal(dry.graphOwner.ownedByFlashmob, false);
    const cgDry = dry.results.find((r) => r.id === 'crew-graph');
    assert.equal(cgDry.dryRun, true);
    assert.equal(cgDry.prebuiltRelease.asset, 'crew-graph-aarch64-apple-darwin.tar.gz');
    assert.deepEqual(cgDry.command, [
      'cargo',
      'install',
      '--git',
      'https://github.com/openasocket/crew-graph.git',
      '--locked',
      'crew-graph',
    ]);

    // 2. Binary placed in ~/.cargo/bin is detected even with empty PATH
    const cargoBinDir = path.join(home, '.cargo', 'bin');
    fs.mkdirSync(cargoBinDir, { recursive: true });
    const fakeBin = path.join(cargoBinDir, process.platform === 'win32' ? 'crew-graph.exe' : 'crew-graph');
    fs.writeFileSync(fakeBin, '#!/bin/sh\necho "{}"\n', { mode: 0o755 });
    const found = findCrewGraphBinary(env);
    assert.equal(found.found, true);
    assert.equal(found.binary, 'crew-graph');

    const check = runToolInstaller({ check: true, tools: ['crew-graph'], env });
    assert.equal(check.results[0].installed, true);

    // 3. runSoloGraphBuild passes --owner cipherpunk --respect-owner with shell: false
    const calls = [];
    const buildRes = runSoloGraphBuild({
      env,
      cwd: repo,
      spawnFn: (binPath, args, opts) => {
        calls.push({ binPath, args, opts });
        return {
          status: 0,
          stdout: JSON.stringify({ ok: true, owner: PERSONA_OWNER, nodeCount: 12, edgeCount: 18 }),
          stderr: '',
        };
      },
    });
    assert.equal(buildRes.ok, true);
    assert.equal(buildRes.deferred, false);
    assert.equal(buildRes.owner, PERSONA_OWNER);
    assert.equal(buildRes.nodeCount, 12);
    assert.equal(buildRes.edgeCount, 18);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].opts.shell, false);
    assert.deepEqual(calls[0].args, buildSoloCrewGraphArgs({ cwd: repo }));
    assert.ok(calls[0].args.includes('--owner'));
    assert.ok(calls[0].args.includes('cipherpunk'));
    assert.ok(calls[0].args.includes('--respect-owner'));

    // 4. doctor --json reports crewGraph available and soloBuildCommand
    const docRes = await runCli(['doctor', repo, '--json'], env);
    assert.equal(docRes.exitCode, 0);
    const doc = JSON.parse(docRes.text);
    assert.equal(doc.optionalAccelerators.crewGraph, true);
    assert.equal(doc.graphOwnership.ownedByFlashmob, false);
    assert.equal(doc.graphOwnership.soloBuildCommand, 'crew-graph build --json --owner cipherpunk --respect-owner');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('CrewFlashMob ownership takeover defers builds, tool installs, and rejects symlinked graph-owner.json', async () => {
  const tmp = makeTempDir('cp-fm-owner-');
  const home = path.join(tmp, 'home');
  const crewCfg = path.join(tmp, 'crew-cfg');
  const repo = path.join(tmp, 'repo');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(crewCfg, { recursive: true });
  fs.mkdirSync(repo, { recursive: true });

  const env = { HOME: home, USERPROFILE: home, CREW_CONFIG_DIR: crewCfg, PATH: '' };

  try {
    // 1. Seed $CREW_CONFIG_DIR/graph-owner.json claimed by crew-flashmob
    fs.writeFileSync(
      path.join(crewCfg, 'graph-owner.json'),
      JSON.stringify({ schemaVersion: 1, owner: FLASHMOB_OWNER, binary: 'crew-graph', storePath: '.crew/graph.json' }),
      'utf8'
    );

    const ownership = getGraphOwnership({ env, cwd: repo });
    assert.equal(ownership.ownedByFlashmob, true);
    assert.equal(ownership.owner, FLASHMOB_OWNER);
    assert.equal(ownership.ownershipSource, 'global-owner-file');
    assert.equal(ownership.delegateCommand, 'crew-flashmob graph refresh');

    // 2. runSoloGraphBuild MUST yield without invoking spawnFn
    let spawned = false;
    const deferredBuild = runSoloGraphBuild({
      env,
      cwd: repo,
      spawnFn: () => {
        spawned = true;
        return { status: 0, stdout: '{}', stderr: '' };
      },
    });
    assert.equal(spawned, false);
    assert.equal(deferredBuild.ok, true);
    assert.equal(deferredBuild.deferred, true);
    assert.equal(deferredBuild.ownedByFlashmob, true);
    assert.equal(deferredBuild.delegateCommand, 'crew-flashmob graph refresh');

    // 3. install-tools.js default run defers crew-graph cleanly to crew-flashmob
    const toolReport = runToolInstaller({ dryRun: true, env, platform: 'darwin', arch: 'arm64' });
    assert.equal(toolReport.graphOwner.ownedByFlashmob, true);
    const cgResult = toolReport.results.find((r) => r.id === 'crew-graph');
    assert.equal(cgResult.deferredToFlashmob, true);
    assert.equal(cgResult.managedBy, FLASHMOB_OWNER);

    // Explicit --tools crew-graph still allows dry-run override while noting managedBy
    const explicitDry = runToolInstaller({ dryRun: true, tools: ['crew-graph'], env, platform: 'darwin', arch: 'arm64' });
    assert.equal(explicitDry.results[0].dryRun, true);
    assert.equal(explicitDry.results[0].managedBy, FLASHMOB_OWNER);

    // 4. doctor --json reflects crew-flashmob ownership + delegateCommand
    const docRes = await runCli(['doctor', repo, '--json'], env);
    assert.equal(docRes.exitCode, 0);
    const doc = JSON.parse(docRes.text);
    assert.equal(doc.graphOwnership.ownedByFlashmob, true);
    assert.equal(doc.graphOwnership.owner, FLASHMOB_OWNER);
    assert.equal(doc.graphOwnership.delegateCommand, 'crew-flashmob graph refresh');

    // 5. Repo-level .crew/graph.json with owner: "crew-flashmob" also triggers deferral even without global file
    fs.unlinkSync(path.join(crewCfg, 'graph-owner.json'));
    fs.mkdirSync(path.join(repo, '.crew'), { recursive: true });
    fs.writeFileSync(
      path.join(repo, '.crew', 'graph.json'),
      JSON.stringify({ schema: 'crew.code-graph.v1', owner: FLASHMOB_OWNER, nodes: [], edges: [] }),
      'utf8'
    );
    const repoOwnership = getGraphOwnership({ env, cwd: repo });
    assert.equal(repoOwnership.ownedByFlashmob, true);
    assert.equal(repoOwnership.ownershipSource, 'repo-graph');

    let repoSpawned = false;
    const repoDeferred = runSoloGraphBuild({
      env,
      cwd: repo,
      spawnFn: () => {
        repoSpawned = true;
        return { status: 0, stdout: '{}', stderr: '' };
      },
    });
    assert.equal(repoSpawned, false);
    assert.equal(repoDeferred.deferred, true);

    // 6. Fail-closed symlink rejection on $CREW_CONFIG_DIR/graph-owner.json
    const outside = path.join(tmp, 'outside-owner.json');
    fs.writeFileSync(outside, JSON.stringify({ owner: FLASHMOB_OWNER }));
    fs.symlinkSync(outside, path.join(crewCfg, 'graph-owner.json'));
    assert.throws(() => readGraphOwner({ env }), /Refusing symlink/);
    assert.throws(() => runToolInstaller({ check: true, env }), /Refusing symlink/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('SKILL.md graph gate bootstraps missing .crew/graph.json (no skip-before-build) and enforces GRAPH-ABSENT disclosure', () => {
  for (const rel of ['skills/cipherpunk/SKILL.md', 'skills/cipherpunk-audit/SKILL.md']) {
    const content = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    assert.ok(Buffer.byteLength(content, 'utf8') <= 24576, `${rel} exceeds 24 KiB budget`);

    const fmMatch = content.match(/^---\n([\s\S]*?)\n---/);
    assert.ok(fmMatch, `${rel} missing frontmatter`);
    assert.match(fmMatch[1], /^disable-model-invocation:\s*true$/m, `${rel} must preserve disable-model-invocation: true`);
    const descMatch = fmMatch[1].match(/^description:\s*"([^"]+)"$/m);
    assert.ok(descMatch, `${rel} missing quoted single-line description`);
    assert.ok(Buffer.byteLength(descMatch[1], 'utf8') <= 140, `${rel} description exceeds 140 UTF-8 B`);

    // Must bootstrap missing .crew/graph.json instead of silently skipping via test -f
    assert.doesNotMatch(content, /\btest\s+-f\s+\.crew\/graph\.json\b/, `${rel} must not contain self-defeating test -f .crew/graph.json skip-before-build`);
    assert.ok(content.includes('CREW_GRAPH_NAVIGATION_MODE!=disabled'), `${rel} missing CREW_GRAPH_NAVIGATION_MODE!=disabled gate`);
    assert.ok(content.includes('command -v crew-graph'), `${rel} missing command -v crew-graph check`);
    assert.ok(content.includes('crew-flashmob graph build'), `${rel} missing crew-flashmob graph build bootstrap command`);
    assert.ok(content.includes('crew-graph build --json --owner cipherpunk --respect-owner'), `${rel} missing solo bootstrap command`);
    assert.ok(
      content.includes('GRAPH-ABSENT: no reachability/sink analysis (reason='),
      `${rel} missing explicit GRAPH-ABSENT disclosure`
    );
  }
});

test('ensureRepoGraph auto-bootstraps solo & FlashMob-owned repos and emits explicit GRAPH-ABSENT when unavailable', () => {
  const tmp = makeTempDir('cp-graph-bootstrap-');
  const home = path.join(tmp, 'home');
  const crewCfg = path.join(tmp, 'crew-cfg');
  const repo = path.join(tmp, 'repo');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(crewCfg, { recursive: true });
  fs.mkdirSync(repo, { recursive: true });
  fs.writeFileSync(path.join(repo, 'app.js'), "const crypto = require('crypto');\nconst c = crypto.createCipheriv('aes-256-ecb', k, null);\n");

  const baseEnv = { HOME: home, USERPROFILE: home, CREW_CONFIG_DIR: crewCfg, PATH: '' };

  try {
    // 1. CREW_GRAPH_NAVIGATION_MODE=disabled -> explicit GRAPH-ABSENT (zero silent fallback)
    const disabled = ensureRepoGraph({ env: { ...baseEnv, CREW_GRAPH_NAVIGATION_MODE: 'disabled' }, cwd: repo });
    assert.equal(disabled.available, false);
    assert.equal(disabled.graphStatus, 'absent');
    assert.equal(disabled.warning, 'GRAPH-ABSENT: no reachability/sink analysis (reason=CREW_GRAPH_NAVIGATION_MODE=disabled)');

    // 2. Binary absent -> explicit GRAPH-ABSENT
    const noBin = ensureRepoGraph({ env: baseEnv, cwd: repo });
    assert.equal(noBin.available, false);
    assert.equal(noBin.graphStatus, 'absent');
    assert.match(noBin.warning, /^GRAPH-ABSENT: no reachability\/sink analysis \(reason=/);

    // 3. CRYPTO.md includes 1-line GRAPH-ABSENT when no graph is present, and 0 GRAPH-ABSENT lines when graph exists
    const scanNoGraph = scanRepository(repo);
    assert.match(scanNoGraph.cryptoMd, /GRAPH-ABSENT: no reachability\/sink analysis \(reason=/);

    // 4. Solo mode with crew-graph binary present bootstraps missing .crew/graph.json
    const binDir = path.join(home, '.local', 'bin');
    fs.mkdirSync(binDir, { recursive: true });
    const fakeCg = path.join(binDir, process.platform === 'win32' ? 'crew-graph.exe' : 'crew-graph');
    fs.writeFileSync(fakeCg, '#!/bin/sh\necho "crew-graph 0.4.0"\n', { mode: 0o755 });

    const soloCalls = [];
    const soloBoot = ensureRepoGraph({
      env: baseEnv,
      cwd: repo,
      versionSpawnFn: () => ({ status: 0, stdout: 'crew-graph 0.4.0\n', stderr: '' }),
      spawnFn: (binPath, args, opts) => {
        soloCalls.push({ binPath, args, opts });
        return { status: 0, stdout: JSON.stringify({ ok: true, owner: PERSONA_OWNER, nodeCount: 4, edgeCount: 5 }), stderr: '' };
      },
    });
    assert.equal(soloBoot.available, true);
    assert.equal(soloBoot.rebuilt, true);
    assert.equal(soloBoot.warning, null);
    assert.equal(soloCalls.length, 1);
    assert.ok(soloCalls[0].args.includes('--owner') && soloCalls[0].args.includes('cipherpunk') && soloCalls[0].args.includes('--respect-owner'));

    // 5. FlashMob ownership ($CREW_CONFIG_DIR/graph-owner.json) bootstraps via `crew-flashmob graph build` instead of silently yielding
    fs.writeFileSync(
      path.join(crewCfg, 'graph-owner.json'),
      JSON.stringify({ schemaVersion: 1, owner: FLASHMOB_OWNER, binary: 'crew-graph', storePath: '.crew/graph.json' }),
      'utf8'
    );
    const fakeFm = path.join(binDir, process.platform === 'win32' ? 'crew-flashmob.exe' : 'crew-flashmob');
    fs.writeFileSync(fakeFm, '#!/bin/sh\necho "{}"\n', { mode: 0o755 });

    const fmCalls = [];
    const fmBoot = ensureRepoGraph({
      env: baseEnv,
      cwd: repo,
      versionSpawnFn: () => ({ status: 0, stdout: 'crew-graph 0.4.0\n', stderr: '' }),
      spawnFn: (binPath, args, opts) => {
        fmCalls.push({ binPath, args, opts });
        return { status: 0, stdout: JSON.stringify({ ok: true }), stderr: '' };
      },
    });
    assert.equal(fmBoot.available, true);
    assert.equal(fmBoot.rebuilt, true);
    assert.equal(fmBoot.ownedByFlashmob, true);
    assert.equal(fmBoot.warning, null);
    assert.equal(fmCalls.length, 1);
    assert.equal(fmCalls[0].opts.shell, false);
    assert.deepEqual(fmCalls[0].args.slice(0, 2), ['graph', 'build']);

    // 6. When .crew/graph.json already exists and is current, ensureRepoGraph returns immediately with 0 rebuild & 0 GRAPH-ABSENT in CRYPTO.md
    fs.mkdirSync(path.join(repo, '.crew'), { recursive: true });
    fs.writeFileSync(
      path.join(repo, '.crew', 'graph.json'),
      JSON.stringify({ schema: 'crew.code-graph.v1', owner: FLASHMOB_OWNER, generatorVersion: '0.4.0', nodes: [{ id: 'n1', file: 'app.js' }], edges: [] }),
      'utf8'
    );
    let cleanSpawns = 0;
    const cleanRes = ensureRepoGraph({
      env: baseEnv,
      cwd: repo,
      versionSpawnFn: () => ({ status: 0, stdout: 'crew-graph 0.4.0\n', stderr: '' }),
      spawnFn: () => {
        cleanSpawns += 1;
        return { status: 0, stdout: '{}', stderr: '' };
      },
    });
    assert.equal(cleanRes.available, true);
    assert.equal(cleanRes.rebuilt, false);
    assert.equal(cleanRes.warning, null);
    assert.equal(cleanSpawns, 0);

    const scanWithGraph = scanRepository(repo);
    assert.doesNotMatch(scanWithGraph.cryptoMd, /GRAPH-ABSENT/);
    assert.equal(formatGraphAbsentLine('test-reason'), 'GRAPH-ABSENT: no reachability/sink analysis (reason=test-reason)');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('offline MIN_CREW_GRAPH_VERSION=0.4.0 version probe, --upgrade hint/plan, and --enclave hard-block', () => {
  assert.equal(MIN_CREW_GRAPH_VERSION, '0.4.0');
  assert.equal(TOOL_CATALOG['crew-graph'].minVersion, '0.4.0');
  assert.equal(parseCrewGraphVersion('crew-graph 0.3.2'), '0.3.2');
  assert.equal(parseCrewGraphVersion('crew-graph v0.4.1-beta.1'), '0.4.1-beta.1');
  assert.equal(compareSemver('0.3.9', '0.4.0'), -1);
  assert.equal(compareSemver('0.4.0', '0.4.0'), 0);
  assert.equal(compareSemver('0.4.2', '0.4.0'), 1);
  assert.equal(parseInstallToolsArgs(['--upgrade', '--dry-run', '--enclave']).upgrade, true);

  const tmp = makeTempDir('cp-cg-ver-');
  const home = path.join(tmp, 'home');
  const crewCfg = path.join(tmp, 'crew-cfg');
  const binDir = path.join(home, '.local', 'bin');
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(crewCfg, { recursive: true });

  const fakeCg = path.join(binDir, process.platform === 'win32' ? 'crew-graph.exe' : 'crew-graph');
  fs.writeFileSync(fakeCg, '#!/bin/sh\necho "crew-graph 0.3.1"\n', { mode: 0o755 });
  const env = { HOME: home, USERPROFILE: home, CREW_CONFIG_DIR: crewCfg, PATH: '' };

  try {
    // Offline version probe detects outdated < 0.4.0 without network
    assert.equal(getCrewGraphVersion(fakeCg, { env, spawnFn: () => ({ status: 0, stdout: 'crew-graph 0.3.1\n', stderr: '' }) }), '0.3.1');

    const checkSolo = runToolInstaller({
      check: true,
      tools: ['crew-graph'],
      env,
      versionSpawnFn: () => ({ status: 0, stdout: 'crew-graph 0.3.1\n', stderr: '' }),
    });
    const cgSolo = checkSolo.results[0];
    assert.equal(cgSolo.installed, true);
    assert.equal(cgSolo.version, '0.3.1');
    assert.equal(cgSolo.minVersion, '0.4.0');
    assert.equal(cgSolo.outdated, true);
    assert.equal(cgSolo.upgradeHint, 'node scripts/install-tools.js --tools crew-graph --upgrade');
    assert.match(cgSolo.action, /OUTDATED < v0\.4\.0/);

    // --upgrade --dry-run plans cargo --force fallback + SHA-256 prebuilt
    const dryUpgrade = runToolInstaller({
      upgrade: true,
      dryRun: true,
      tools: ['crew-graph'],
      env,
      platform: 'darwin',
      arch: 'arm64',
      versionSpawnFn: () => ({ status: 0, stdout: 'crew-graph 0.3.1\n', stderr: '' }),
    });
    assert.equal(dryUpgrade.results[0].dryRun, true);
    assert.equal(dryUpgrade.results[0].upgrade, true);
    assert.ok(dryUpgrade.results[0].command.includes('--force'));

    // --upgrade --enclave hard-blocks network upgrade
    const encUpgrade = runToolInstaller({
      upgrade: true,
      enclave: true,
      tools: ['crew-graph'],
      env,
      versionSpawnFn: () => ({ status: 0, stdout: 'crew-graph 0.3.1\n', stderr: '' }),
    });
    assert.equal(encUpgrade.enclave, true);
    assert.equal(encUpgrade.results[0].blockedByEnclave, true);
    assert.match(encUpgrade.results[0].action, /upgrade blocked in --enclave mode/i);

    // When crew-flashmob owns graph-owner.json, upgrade hint points to `crew-flashmob graph upgrade`
    fs.writeFileSync(
      path.join(crewCfg, 'graph-owner.json'),
      JSON.stringify({ schemaVersion: 1, owner: FLASHMOB_OWNER }),
      'utf8'
    );
    const checkFm = runToolInstaller({
      check: true,
      tools: ['crew-graph'],
      env,
      versionSpawnFn: () => ({ status: 0, stdout: 'crew-graph 0.3.1\n', stderr: '' }),
    });
    assert.equal(checkFm.results[0].outdated, true);
    assert.equal(checkFm.results[0].upgradeHint, 'crew-flashmob graph upgrade');
    assert.match(checkFm.results[0].action, /crew-flashmob graph upgrade/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
