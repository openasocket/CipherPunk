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
  PERSONA_OWNER,
  buildSoloCrewGraphArgs,
  findCrewGraphBinary,
  getGraphOwnership,
  parseSha256Sums,
  readGraphOwner,
  resolveCrewGraphReleaseAsset,
  runSoloGraphBuild,
  verifySha256Buffer,
} = require('../lib/graph-owner');
const { runToolInstaller, TOOL_CATALOG } = require('../scripts/install-tools');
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
