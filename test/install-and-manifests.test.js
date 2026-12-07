'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { syncAllHarnesses, SUPPORTED_HARNESSES, registerPersonaPresence } = require('../scripts/install-all');
const { runToolInstaller, TOOL_CATALOG } = require('../scripts/install-tools');
const { handleSessionStart } = require('../hooks/session-start');
const { handleSubagentStart } = require('../hooks/subagent-start');
const { handlePrompt } = require('../hooks/prompt');
const { evaluateGuard } = require('../hooks/guard');

const ROOT = path.resolve(__dirname, '..');

test('all 11 versioned manifests are in lockstep at 0.1.0 and LICENSE is AGPL-3.0-only', () => {
  const manifestRelPaths = [
    'package.json',
    'plugin.json',
    'crew-persona.json',
    'gemini-extension.json',
    '.claude-plugin/plugin.json',
    '.claude-plugin/marketplace.json',
    '.codex-plugin/plugin.json',
    '.cursor-plugin/plugin.json',
    '.cursor-plugin/marketplace.json',
    '.grok-plugin/marketplace.json',
    '.github/plugin/plugin.json',
  ];
  assert.equal(manifestRelPaths.length, 11);

  for (const rel of manifestRelPaths) {
    const data = JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
    const ver = data.version || (data.metadata && data.metadata.version);
    assert.equal(ver, '0.1.0', `Manifest ${rel} expected version 0.1.0, got ${ver}`);
  }

  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.license, 'AGPL-3.0-only');
  assert.equal(pkg.dependencies, undefined);

  const licenseText = fs.readFileSync(path.join(ROOT, 'LICENSE'), 'utf8');
  assert.match(licenseText, /GNU AFFERO GENERAL PUBLIC LICENSE/);
  assert.match(licenseText, /Version 3, 19 November 2007/);

  const persona = JSON.parse(fs.readFileSync(path.join(ROOT, 'crew-persona.json'), 'utf8'));
  assert.equal(persona.id, 'cipherpunk');
  assert.equal(persona.pipelinePriority, 210);
  assert.equal(persona.wireEnvelope, '[CIPHERPUNK-CRYPTO]');
  assert.equal(persona.storeFile, '.cipherpunk.json');
  assert.equal(persona.enclaveAware, true);
  assert.deepEqual(persona.installerTargets.harnesses, SUPPORTED_HARNESSES);
});

test('all 6 skills enforce disable-model-invocation: true and UTF-8 description <= 140 bytes', () => {
  const expectedSkills = [
    'cipherpunk',
    'cipherpunk-audit',
    'cipherpunk-plan',
    'cipherpunk-implement',
    'cipherpunk-verify',
    'cipherpunk-memory',
  ];

  for (const skill of expectedSkills) {
    const file = path.join(ROOT, 'skills', skill, 'SKILL.md');
    assert.ok(fs.existsSync(file), `Missing ${file}`);
    const content = fs.readFileSync(file, 'utf8');
    const fmMatch = content.match(/^---\n([\s\S]*?)\n---/);
    assert.ok(fmMatch, `Missing YAML frontmatter in ${skill}`);
    const fm = fmMatch[1];
    assert.match(fm, /^disable-model-invocation:\s*true$/m, `${skill} must set disable-model-invocation: true`);
    const descMatch = fm.match(/^description:\s*"([^"]+)"$/m);
    assert.ok(descMatch, `${skill} missing quoted description`);
    const byteLen = Buffer.byteLength(descMatch[1], 'utf8');
    assert.ok(byteLen <= 140, `${skill} description exceeds 140 UTF-8 bytes (${byteLen})`);
  }
});

test('9-harness installer --dry-run, real isolated sync (Antigravity 1x skills mode + Crew Registry), and symlink fail-closed', () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-inst-'));
  try {
    // Seed fake harness dirs so all 9 harnesses are detected cleanly in isolated HOME
    fs.mkdirSync(path.join(tmpHome, '.claude'), { recursive: true });
    fs.mkdirSync(path.join(tmpHome, '.codex'), { recursive: true });
    fs.mkdirSync(path.join(tmpHome, '.cursor'), { recursive: true });
    fs.mkdirSync(path.join(tmpHome, '.grok'), { recursive: true });
    fs.mkdirSync(path.join(tmpHome, '.gemini', 'config', 'plugins'), { recursive: true });
    fs.mkdirSync(path.join(tmpHome, '.gemini', 'extensions'), { recursive: true });
    fs.mkdirSync(path.join(tmpHome, '.pi', 'agent'), { recursive: true });
    fs.mkdirSync(path.join(tmpHome, '.config', 'opencode'), { recursive: true });

    const env = { ...process.env, HOME: tmpHome, PATH: '/usr/bin:/bin', CREW_CONFIG_DIR: path.join(tmpHome, '.config', 'crew') };

    const dry = syncAllHarnesses({ env, dryRun: true });
    assert.equal(dry.results.length, 9);
    assert.equal(dry.errors.length, 0);
    assert.equal(dry.presence.dryRun, true);

    // Real sync into isolated HOME (default Antigravity 1x skills mode)
    const synced = syncAllHarnesses({ env, dryRun: false, harnesses: ['antigravity', 'claude', 'cursor', 'opencode', 'pi'] });
    assert.equal(synced.errors.length, 0);
    assert.equal(synced.presence.registered, true);

    const agyDir = path.join(tmpHome, '.gemini', 'config', 'plugins', 'cipherpunk');
    assert.ok(fs.existsSync(path.join(agyDir, 'agents.disabled')), 'Antigravity default skills mode must move agents/ to agents.disabled/');
    assert.equal(fs.existsSync(path.join(agyDir, 'agents')), false);
    const agyManifest = JSON.parse(fs.readFileSync(path.join(agyDir, 'plugin.json'), 'utf8'));
    assert.equal('agents' in agyManifest, false);

    // Crew registry descriptor stripped installerTargets & tooling
    const regFile = path.join(tmpHome, '.config', 'crew', 'registry', 'personas', 'cipherpunk.json');
    assert.ok(fs.existsSync(regFile));
    const regData = JSON.parse(fs.readFileSync(regFile, 'utf8'));
    assert.equal(regData.id, 'cipherpunk');
    assert.equal('installerTargets' in regData, false);
    assert.equal('tooling' in regData, false);

    // Symlink fail-closed check
    const symlinkHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-sym-'));
    try {
      const target = path.join(symlinkHome, 'real-dir');
      fs.mkdirSync(target, { recursive: true });
      fs.mkdirSync(path.join(symlinkHome, '.config', 'crew', 'registry'), { recursive: true });
      fs.symlinkSync(target, path.join(symlinkHome, '.config', 'crew', 'registry', 'personas'));
      assert.throws(
        () => registerPersonaPresence({ env: { ...process.env, HOME: symlinkHome, CREW_CONFIG_DIR: path.join(symlinkHome, '.config', 'crew') }, dryRun: false }),
        /Refusing symlink/
      );
    } finally {
      fs.rmSync(symlinkHome, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test('install-tools.js enforces zero curl|sh, shell:false, enclave safety, and lstatSync fail-closed', () => {
  const src = fs.readFileSync(path.join(ROOT, 'scripts', 'install-tools.js'), 'utf8');
  assert.doesNotMatch(src, /curl\s+[^|\n]*\|\s*(?:ba)?sh/i);
  assert.doesNotMatch(src, /shell\s*:\s*true/);
  assert.ok(Object.keys(TOOL_CATALOG).includes('pqc-nist-catalog'));
  assert.ok(Object.keys(TOOL_CATALOG).includes('openssl'));
  assert.ok(Object.keys(TOOL_CATALOG).includes('oqs-provider'));
  assert.ok(Object.keys(TOOL_CATALOG).includes('cbomkit'));
  assert.ok(Object.keys(TOOL_CATALOG).includes('testssl'));

  const res = runToolInstaller({ check: true, enclave: true });
  assert.equal(res.enclave, true);
  assert.equal(res.shellUsed, false);
  const catalogEntry = res.results.find((r) => r.id === 'pqc-nist-catalog');
  assert.equal(catalogEntry.verified, true);
});

test('standby hooks emit strictly 0 bytes when dormant', () => {
  const tmpEnv = { ...process.env, HOME: os.tmpdir(), CREW_ACTIVE_PERSONA: '', CREW_SOLO_PERSONA: '' };
  assert.equal(handleSessionStart({ session_id: 'dormant-test-session' }, tmpEnv), '');
  assert.equal(handleSubagentStart({ agent_type: 'explore' }), '');
  assert.equal(handlePrompt({ prompt: 'refactor my CSS buttons', session_id: 'dormant-test-session' }, tmpEnv), '');
});

test('guard hook enforces read-only fence on /cipherpunk-audit & /cipherpunk-verify and protects sibling stores', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-guard-'));
  try {
    const env = { ...process.env, CREW_SESSION_STATE_DIR: tmpDir, CREW_ACTIVE_PERSONA: '', CREW_SOLO_PERSONA: '' };
    const sid = 'guard-posture-session';

    // /cipherpunk-audit sets read-only posture
    handlePrompt({ prompt: '/cipherpunk-audit .', session_id: sid }, env);
    assert.equal(evaluateGuard('Write', { file_path: 'src/app.js' }, { sessionId: sid, env }).allow, false);
    assert.equal(evaluateGuard('Write', { file_path: '.local/cipherpunk/CRYPTO.md' }, { sessionId: sid, env }).allow, true);
    assert.equal(evaluateGuard('Write', { file_path: '.tinfoil.json' }, { sessionId: sid, env }).allow, false);

    // /cipherpunk-implement grants write posture on app code, still protects sibling stores
    handlePrompt({ prompt: '/cipherpunk-implement src/crypto', session_id: sid }, env);
    assert.equal(evaluateGuard('Write', { file_path: 'src/crypto/envelope.js' }, { sessionId: sid, env }).allow, true);
    assert.equal(evaluateGuard('Write', { file_path: '.redline.json' }, { sessionId: sid, env }).allow, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
