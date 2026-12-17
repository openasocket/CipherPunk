'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { syncAllHarnesses, SUPPORTED_HARNESSES, registerPersonaPresence, parseCliArgs } = require('../scripts/install-all');
const { runToolInstaller, TOOL_CATALOG } = require('../scripts/install-tools');
const { detectCrewEnsemble } = require('../hooks/ensemble');
const { handleSessionStart } = require('../hooks/session-start');
const { handleSubagentStart } = require('../hooks/subagent-start');
const { handlePrompt } = require('../hooks/prompt');
const { evaluateGuard } = require('../hooks/guard');
const { execFileSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');

test('all 11 versioned manifests are in lockstep at 0.2.6 and LICENSE is AGPL-3.0-only', () => {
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
    assert.equal(ver, '0.2.6', `Manifest ${rel} expected version 0.2.6, got ${ver}`);
    if (Array.isArray(data.plugins) && data.plugins.length > 0) {
      for (const entry of data.plugins) {
        assert.equal(entry.version, '0.2.6', `Manifest ${rel} plugin entry expected version 0.2.6, got ${entry.version}`);
      }
    }
  }
  const piPkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'pi-extension', 'package.json'), 'utf8'));
  assert.equal(piPkg.version, '0.2.6');

  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.license, 'AGPL-3.0-only');
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.devDependencies, undefined);
  assert.equal(pkg.engines && pkg.engines.node, '>=18');

  const gitignore = fs.readFileSync(path.join(ROOT, '.gitignore'), 'utf8');
  assert.match(gitignore, /^\.maestro\/$/m);
  assert.match(gitignore, /^\.local\/$/m);
  assert.match(gitignore, /^\.crew\/$/m);

  const licenseText = fs.readFileSync(path.join(ROOT, 'LICENSE'), 'utf8');
  assert.match(licenseText, /GNU AFFERO GENERAL PUBLIC LICENSE/);
  assert.match(licenseText, /Version 3, 19 November 2007/);

  const persona = JSON.parse(fs.readFileSync(path.join(ROOT, 'crew-persona.json'), 'utf8'));
  assert.equal(persona.id, 'cipherpunk');
  assert.equal(persona.handle, 'CipherPunk');
  assert.equal(persona.kind, 'domaincraft');
  assert.equal(persona.squad, 'domaincraft');
  assert.equal(persona.pipelinePriority, 210);
  assert.equal(persona.wireEnvelope, '[CIPHERPUNK-CRYPTO]');
  assert.equal(persona.storeFile, '.cipherpunk.json');
  assert.equal(persona.enclaveAware, true);
  assert.deepEqual(persona.alterEgos, [
    { id: 'quint', name: 'Quantum Quint' },
    { id: 'quinn', name: 'Quantum Quinn' },
  ]);
  assert.deepEqual(persona.gates, [
    'Agile & Audited',
    'Hybrid & Verified',
    'Cutover-Proven',
  ]);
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
    assert.ok(Buffer.byteLength(content, 'utf8') <= 24576, `${file} exceeds 24 KiB`);
    const fmMatch = content.match(/^---\n([\s\S]*?)\n---/);
    assert.ok(fmMatch, `Missing YAML frontmatter in ${skill}`);
    const fm = fmMatch[1];
    assert.match(fm, /^disable-model-invocation:\s*true$/m, `${skill} must set disable-model-invocation: true`);
    const rawDescLine = fm.match(/^description:\s*(.+)$/m);
    assert.ok(rawDescLine && !rawDescLine[1].startsWith('|') && !rawDescLine[1].startsWith('>'), `${skill} must have single-line description`);
    const descMatch = fm.match(/^description:\s*"([^"]+)"$/m);
    assert.ok(descMatch, `${skill} missing quoted description`);
    const byteLen = Buffer.byteLength(descMatch[1], 'utf8');
    assert.ok(byteLen <= 140, `${skill} description exceeds 140 UTF-8 bytes (${byteLen})`);

    const openAiYaml = path.join(ROOT, 'skills', skill, 'agents', 'openai.yaml');
    assert.ok(fs.existsSync(openAiYaml), `Missing ${openAiYaml}`);
    const yamlText = fs.readFileSync(openAiYaml, 'utf8');
    assert.match(yamlText, /allow_implicit_invocation:\s*false\b/);
  }

  // Context footprint budget: zero files in skills/, agents/, rules/, or AGENTS.md may exceed 24 KiB
  const walkFiles = (dir) => {
    const out = [];
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) out.push(...walkFiles(full));
      else out.push(full);
    }
    return out;
  };
  for (const fp of [
    path.join(ROOT, 'AGENTS.md'),
    ...walkFiles(path.join(ROOT, 'skills')),
    ...walkFiles(path.join(ROOT, 'agents')),
    ...walkFiles(path.join(ROOT, 'rules')),
  ]) {
    assert.ok(fs.statSync(fp).size <= 24576, `${fp} exceeds 24 KiB context footprint budget`);
  }

  const rootSkillBody = fs.readFileSync(path.join(ROOT, 'skills', 'cipherpunk', 'SKILL.md'), 'utf8');
  assert.ok(rootSkillBody.includes('Crew: CipherPunk <https://thecrewis.here/cipherpunk>'));
  assert.ok(rootSkillBody.includes('CREW_GIT_TRAILERS'));
  for (const token of [
    '[CIPHERPUNK-CRYPTO]',
    '[CREW-PUSHBACK]',
    '[CREW-SYNC]',
    '.neckbeard.json',
    '.propellerhead.json',
    '.tinfoil.json',
    '.redline.json',
    '.infrasmith.json',
    '.rainmaker.json',
    '.crew/graph.json',
    'crew-graph',
    'crew-flashmob graph refresh',
    '.propellerhead-graph/graph.json',
    'rustygraphify-out/graph.json',
  ]) {
    assert.ok(rootSkillBody.includes(token), `skills/cipherpunk/SKILL.md missing ${token}`);
  }

  // Posture split: audit & verify are strictly READ-ONLY; implement scopes WRITE + KAT/tamper/downgrade
  const auditBody = fs.readFileSync(path.join(ROOT, 'skills', 'cipherpunk-audit', 'SKILL.md'), 'utf8');
  const verifyBody = fs.readFileSync(path.join(ROOT, 'skills', 'cipherpunk-verify', 'SKILL.md'), 'utf8');
  const implBody = fs.readFileSync(path.join(ROOT, 'skills', 'cipherpunk-implement', 'SKILL.md'), 'utf8');
  assert.match(auditBody, /READ-ONLY/);
  assert.match(verifyBody, /READ-ONLY/);
  assert.match(implBody, /WRITE/);
  assert.match(implBody, /KAT|kat/);
  assert.match(implBody, /tamper/i);
  assert.match(implBody, /downgrade/i);

  // Zero-bloat standalone Micro-Spark hook (<= 480 B) covering Gate, When, and How
  const sparkMatch = rootSkillBody.match(/^- \*\*Micro-Spark:\*\*[^\n]+$/m);
  assert.ok(sparkMatch, 'skills/cipherpunk/SKILL.md missing standalone Micro-Spark bullet');
  const sparkBytes = Buffer.byteLength(sparkMatch[0], 'utf8');
  assert.ok(sparkBytes <= 480, `Micro-Spark hook exceeds 480 B budget (${sparkBytes} B)`);
  for (const token of [
    'CREW_MICROSPARK',
    'CREW_MICROSPARK_STANDALONE',
    'microspark.json',
    'persona-contract',
    'toggle',
    '--persona cipherpunk',
    '0-token skip',
    'When:',
    'Wave 1',
    'Wave 2',
    'How:',
    'zero-tool',
    'SPARK_HYPOTHESIS | id=SPK-## | breaks=A#|none | target=',
  ]) {
    assert.ok(sparkMatch[0].includes(token), `Micro-Spark hook missing required token: ${token}`);
  }
});

test('both agents (cipherpunk-engineer and read-only cipherpunk-verifier) pass Crew frontmatter rules and Fleet Turn-Cap Alignment floors', () => {
  const CREWFLASHMOB_HARD_MAX = 500;
  const VERIFIER_FLOOR = 350;

  const parseFrontmatterMaxTurns = (text, fileLabel) => {
    const fmMatch = text.match(/^---\n([\s\S]*?)\n---/);
    assert.ok(fmMatch, `${fileLabel} missing YAML frontmatter`);
    const fm = fmMatch[1];
    assert.doesNotMatch(fm, /^max_turns:/m, `${fileLabel} must use canonical maxTurns (not low/duplicate max_turns)`);
    const m = fm.match(/^maxTurns:\s*(\d+)\b/m);
    assert.ok(m, `${fileLabel} missing numeric maxTurns`);
    return Number(m[1]);
  };

  const eng = fs.readFileSync(path.join(ROOT, 'agents', 'cipherpunk-engineer.md'), 'utf8');
  assert.match(eng, /^disallowedTools:.*\bAgent\b.*\bTask\b.*\bTeamCreate\b/m);
  const engTurns = parseFrontmatterMaxTurns(eng, 'agents/cipherpunk-engineer.md');
  assert.ok(
    engTurns >= CREWFLASHMOB_HARD_MAX,
    `agents/cipherpunk-engineer.md maxTurns (${engTurns}) must be >= CrewFlashMob hardMax (${CREWFLASHMOB_HARD_MAX})`
  );

  const ver = fs.readFileSync(path.join(ROOT, 'agents', 'cipherpunk-verifier.md'), 'utf8');
  assert.match(ver, /^disallowedTools:.*\bAgent\b.*\bTask\b.*\bTeamCreate\b/m);
  assert.match(ver, /^disallowedTools:.*\bWrite\b.*\bEdit\b.*\bMultiEdit\b.*\bNotebookEdit\b/m);
  assert.match(ver, /^permissionMode:\s*plan\b/m);
  const verTurns = parseFrontmatterMaxTurns(ver, 'agents/cipherpunk-verifier.md');
  assert.ok(
    verTurns >= VERIFIER_FLOOR && verTurns >= CREWFLASHMOB_HARD_MAX,
    `agents/cipherpunk-verifier.md maxTurns (${verTurns}) must be >= ${CREWFLASHMOB_HARD_MAX} (verifier floor ${VERIFIER_FLOOR}, audit/hardMax ${CREWFLASHMOB_HARD_MAX})`
  );
  assert.match(ver, /^model:\s*\S+/m);
  assert.match(ver, /^effort:\s*\S+/m);

  // Every agent in agents/*.md must stay >= CrewFlashMob floor and no agent/skill may embed soft tool-call caps
  const softToolCapRe = /\b(?:at most|no more than|max(?:imum)?|limit(?:ed)? to|cap(?:ped)? at)\s+\d+\s+tool[- ]calls?\b/i;
  const agentFiles = fs.readdirSync(path.join(ROOT, 'agents')).filter((f) => f.endsWith('.md'));
  assert.ok(agentFiles.length >= 2);
  for (const name of agentFiles) {
    const content = fs.readFileSync(path.join(ROOT, 'agents', name), 'utf8');
    const turns = parseFrontmatterMaxTurns(content, `agents/${name}`);
    const isReadOnlyVerifier = /verifier|reviewer/i.test(name);
    const minRequired = isReadOnlyVerifier ? VERIFIER_FLOOR : CREWFLASHMOB_HARD_MAX;
    assert.ok(
      turns >= minRequired,
      `agents/${name} maxTurns (${turns}) must be >= ${minRequired} to never undercut CrewFlashMob turn budgets`
    );
    assert.doesNotMatch(content, softToolCapRe, `agents/${name} must not contain soft tool-call caps`);
  }

  for (const skill of fs.readdirSync(path.join(ROOT, 'skills'))) {
    const skillPath = path.join(ROOT, 'skills', skill, 'SKILL.md');
    if (fs.existsSync(skillPath)) {
      const content = fs.readFileSync(skillPath, 'utf8');
      assert.doesNotMatch(content, softToolCapRe, `skills/${skill}/SKILL.md must not contain soft tool-call caps`);
      assert.doesNotMatch(content, /\bmax[_-]?turns\s*[:=]\s*(?:[1-9]|[1-9]\d|[12]\d\d|3[0-4]\d)\b/i, `skills/${skill}/SKILL.md must not embed low turn caps (< 350)`);
    }
  }

  // README.md agent table must stay aligned with agent maxTurns (no stale low caps like 20/25/30)
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.ok(readme.includes(`\`maxTurns: ${engTurns}\``), `README.md must document cipherpunk-engineer maxTurns: ${engTurns}`);
  assert.ok(readme.includes(`\`maxTurns: ${verTurns}\``), `README.md must document cipherpunk-verifier maxTurns: ${verTurns}`);
  assert.doesNotMatch(readme, /\bmaxTurns:\s*(?:[1-9]|[1-9]\d|[12]\d\d|3[0-4]\d)\b/, 'README.md must not contain low maxTurns (< 350)');
});

test('canonical hero character portraits, dual banners, diagrams, icons, and SVGs exist with exact dimensions', () => {
  function readPngDims(relPath) {
    const buf = fs.readFileSync(path.join(ROOT, relPath));
    assert.deepEqual(buf.subarray(0, 8), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), `${relPath} must be PNG`);
    return { width: buf.readUInt32BE(16), height: buf.readUInt32BE(20) };
  }

  const expectedPngs = [
    ['assets/quint.png', 1024, 1024],
    ['assets/quint-dark.png', 1024, 1024],
    ['assets/quint-sticker.png', 1024, 1024],
    ['assets/quinn.png', 1024, 1024],
    ['assets/quinn-dark.png', 1024, 1024],
    ['assets/quinn-sticker.png', 1024, 1024],
    ['assets/logo.png', 1024, 1024],
    ['assets/logo-dark.png', 1024, 1024],
    ['assets/logo-quinn.png', 1024, 1024],
    ['assets/logo-quinn-dark.png', 1024, 1024],
    ['assets/hero-dual.png', 1600, 760],
    ['assets/hero-dual-dark.png', 1600, 760],
    ['assets/hero.png', 1376, 768],
    ['assets/social-card.png', 1376, 768],
    ['assets/gates.png', 1376, 768],
    ['assets/pipeline.png', 1376, 768],
    ['assets/badge.png', 912, 56],
    ['assets/badge-dark.png', 912, 56],
    ['assets/seal.png', 512, 512],
    ['assets/seal-dark.png', 512, 512],
    ['assets/seal-light.png', 512, 512],
    ['assets/seal-quint.png', 512, 512],
    ['assets/seal-quint-dark.png', 512, 512],
    ['assets/seal-quint-light.png', 512, 512],
    ['assets/seal-quinn.png', 512, 512],
    ['assets/seal-quinn-dark.png', 512, 512],
    ['assets/seal-quinn-light.png', 512, 512],
    ['assets/icons/icon-quint-1024.png', 1024, 1024],
    ['assets/icons/icon-quinn-1024.png', 1024, 1024],
    ['assets/icons/icon-quint-512.png', 512, 512],
    ['assets/icons/icon-quinn-512.png', 512, 512],
    ['assets/icons/icon-1024.png', 1024, 1024],
    ['assets/icons/icon-512.png', 512, 512],
    ['assets/icons/icon-256.png', 256, 256],
    ['assets/icons/icon-192.png', 192, 192],
    ['assets/icons/apple-touch-icon.png', 180, 180],
    ['assets/icons/icon-128.png', 128, 128],
    ['assets/icons/icon-64.png', 64, 64],
    ['assets/icons/icon-48.png', 48, 48],
    ['assets/icons/icon-32.png', 32, 32],
    ['assets/icons/icon-16.png', 16, 16],
    ['assets/icons/favicon-48x48.png', 48, 48],
    ['assets/icons/favicon-32x32.png', 32, 32],
    ['assets/icons/favicon-16x16.png', 16, 16],
  ];

  for (const [rel, w, h] of expectedPngs) {
    assert.ok(fs.existsSync(path.join(ROOT, rel)), `Missing ${rel}`);
    assert.deepEqual(readPngDims(rel), { width: w, height: h }, `Unexpected dimensions for ${rel}`);
  }

  assert.ok(fs.existsSync(path.join(ROOT, 'assets/favicon.ico')));
  assert.ok(fs.existsSync(path.join(ROOT, 'assets/icons/icon.icns')));
  for (const svgRel of [
    'assets/cipherpunk.svg',
    'assets/badge.svg',
    'assets/badge-light.svg',
    'assets/seal.svg',
    'assets/seal-dark.svg',
    'assets/seal-light.svg',
    'assets/seal-quint.svg',
    'assets/seal-quint-dark.svg',
    'assets/seal-quint-light.svg',
    'assets/seal-quinn.svg',
    'assets/seal-quinn-dark.svg',
    'assets/seal-quinn-light.svg',
    'assets/icons/quint.svg',
    'assets/icons/quinn.svg',
  ]) {
    const xml = fs.readFileSync(path.join(ROOT, svgRel), 'utf8');
    assert.match(xml, /<svg\b[^>]*xmlns="http:\/\/www\.w3\.org\/2000\/svg"/);
    assert.doesNotMatch(xml, /<script\b/i);
  }

  // Unified 512x512 serrated tax-stamp seal contract: dark-identity default + exact PNG/SVG parity
  const sealStems = [
    'seal',
    'seal-dark',
    'seal-light',
    'seal-quint',
    'seal-quint-dark',
    'seal-quint-light',
    'seal-quinn',
    'seal-quinn-dark',
    'seal-quinn-light',
  ];
  const sealPngBufs = {};
  const sealSvgTexts = {};
  for (const stem of sealStems) {
    const pngBuf = fs.readFileSync(path.join(ROOT, 'assets', `${stem}.png`));
    const svgText = fs.readFileSync(path.join(ROOT, 'assets', `${stem}.svg`), 'utf8');
    assert.equal(pngBuf[25], 6, `assets/${stem}.png must be RGBA (colorType 6) for transparent outer canvas`);
    assert.match(svgText, /width="512"/, `assets/${stem}.svg must declare width="512"`);
    assert.match(svgText, /height="512"/, `assets/${stem}.svg must declare height="512"`);
    assert.match(svgText, /viewBox="0 0 512 512"/, `assets/${stem}.svg must declare viewBox="0 0 512 512"`);
    const b64Match = svgText.match(/href="data:image\/png;base64,([A-Za-z0-9+/=]+)"/);
    assert.ok(b64Match, `assets/${stem}.svg must embed lossless PNG data URI for exact parity`);
    assert.equal(
      Buffer.compare(Buffer.from(b64Match[1], 'base64'), pngBuf),
      0,
      `assets/${stem}.svg embedded PNG must be byte-identical to assets/${stem}.png`
    );
    sealPngBufs[stem] = pngBuf;
    sealSvgTexts[stem] = svgText;
  }
  assert.equal(Buffer.compare(sealPngBufs['seal'], sealPngBufs['seal-dark']), 0, 'Dark-identity seal.png must match seal-dark.png');
  assert.equal(Buffer.compare(sealPngBufs['seal'], sealPngBufs['seal-quint']), 0, 'seal.png must match seal-quint.png');
  assert.equal(Buffer.compare(sealPngBufs['seal'], sealPngBufs['seal-quint-dark']), 0, 'seal.png must match seal-quint-dark.png');
  assert.equal(Buffer.compare(sealPngBufs['seal-light'], sealPngBufs['seal-quint-light']), 0, 'seal-light.png must match seal-quint-light.png');
  assert.notEqual(Buffer.compare(sealPngBufs['seal-dark'], sealPngBufs['seal-light']), 0, 'seal-dark.png and seal-light.png must differ');
  assert.equal(Buffer.compare(sealPngBufs['seal-quinn'], sealPngBufs['seal-quinn-dark']), 0, 'Dark-identity seal-quinn.png must match seal-quinn-dark.png');
  assert.notEqual(Buffer.compare(sealPngBufs['seal-quinn-dark'], sealPngBufs['seal-quinn-light']), 0, 'seal-quinn-dark.png and seal-quinn-light.png must differ');
  assert.equal(sealSvgTexts['seal'], sealSvgTexts['seal-dark'], 'Dark-identity seal.svg must match seal-dark.svg');
  assert.equal(sealSvgTexts['seal-quinn'], sealSvgTexts['seal-quinn-dark'], 'Dark-identity seal-quinn.svg must match seal-quinn-dark.svg');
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

    // rules/AGENTS.md byte-identity across source and synced harness plugin trees
    const srcRulesAgents = fs.readFileSync(path.join(ROOT, 'rules', 'AGENTS.md'));
    assert.ok(srcRulesAgents.byteLength > 0 && srcRulesAgents.byteLength <= 24576);
    assert.match(srcRulesAgents.toString('utf8'), /Zero Custom Primitives/);
    assert.match(srcRulesAgents.toString('utf8'), /Grounded Candor/);
    const agyRulesAgents = fs.readFileSync(path.join(agyDir, 'rules', 'AGENTS.md'));
    assert.equal(Buffer.compare(srcRulesAgents, agyRulesAgents), 0, 'Antigravity rules/AGENTS.md must be byte-identical to repo rules/AGENTS.md');
    const cursorRulesAgents = fs.readFileSync(path.join(tmpHome, '.cursor', 'plugins', 'cipherpunk', 'rules', 'AGENTS.md'));
    assert.equal(Buffer.compare(srcRulesAgents, cursorRulesAgents), 0, 'Cursor rules/AGENTS.md must be byte-identical to repo rules/AGENTS.md');

    // CLI subprocess check for scripts/install-all.js --dry-run --json (9 harnesses + 1x Antigravity skills default)
    const dryCliOut = execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'install-all.js'), '--dry-run', '--json'], {
      env,
      encoding: 'utf8',
    });
    const dryCliJson = JSON.parse(dryCliOut);
    assert.equal(dryCliJson.results.length, 9);
    const agyDry = dryCliJson.results.find((r) => r.id === 'antigravity');
    assert.ok(agyDry && /mode=skills/.test(agyDry.action), `Expected Antigravity skills default in dry-run, got ${JSON.stringify(agyDry)}`);
    assert.equal(dryCliJson.errors.length, 0);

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
  for (const rel of ['scripts/install-all.js', 'scripts/install-tools.js']) {
    const src = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    assert.doesNotMatch(src, /(curl|wget)[^\n]*\|\s*(?:ba)?sh/i, `${rel} must not contain piped remote shell patterns`);
    assert.doesNotMatch(src, /shell\s*:\s*true/, `${rel} must not use shell: true`);
  }
  assert.ok(Object.keys(TOOL_CATALOG).includes('pqc-nist-catalog'));
  assert.ok(Object.keys(TOOL_CATALOG).includes('openssl'));
  assert.ok(Object.keys(TOOL_CATALOG).includes('oqs-provider'));
  assert.ok(Object.keys(TOOL_CATALOG).includes('cbomkit'));
  assert.ok(Object.keys(TOOL_CATALOG).includes('testssl'));
  assert.ok(Object.keys(TOOL_CATALOG).includes('crew-graph'));
  assert.equal(TOOL_CATALOG['crew-graph'].homepage, 'https://github.com/openasocket/crew-graph');

  // parseCliArgs accepts both = and space-separated --antigravity-mode, --no-pull, --harness
  const parsedSpace = parseCliArgs(['--antigravity-mode', 'skills', '--no-pull', '--dry-run', '--harness', 'antigravity,claude']);
  assert.equal(parsedSpace.antigravityMode, 'skills');
  assert.equal(parsedSpace.dryRun, true);
  assert.deepEqual(parsedSpace.harnesses, ['antigravity', 'claude']);
  const parsedEq = parseCliArgs(['--antigravity-mode=agents']);
  assert.equal(parsedEq.antigravityMode, 'agents');

  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-tools-'));
  try {
    const isoEnv = { HOME: tmpHome, PATH: '' };
    const res = runToolInstaller({ check: true, enclave: true, env: isoEnv });
    assert.equal(res.enclave, true);
    assert.equal(res.shellUsed, false);
    const catalogEntry = res.results.find((r) => r.id === 'pqc-nist-catalog');
    assert.equal(catalogEntry.verified, true);

    // CLI subprocess check for scripts/install-tools.js --check --dry-run --enclave --json
    const toolsCliOut = execFileSync(
      process.execPath,
      [path.join(ROOT, 'scripts', 'install-tools.js'), '--check', '--dry-run', '--enclave', '--json'],
      { env: isoEnv, encoding: 'utf8' }
    );
    const toolsCliJson = JSON.parse(toolsCliOut);
    assert.equal(toolsCliJson.enclave, true);
    assert.equal(toolsCliJson.shellUsed, false);
    assert.ok(toolsCliJson.results.some((r) => r.id === 'pqc-nist-catalog' && r.verified === true));

    // Enclave mode (both --enclave and CREW_ENCLAVE=1) hard-blocks outbound installs
    const blocked = runToolInstaller({ check: false, dryRun: false, tools: ['cbomkit'], env: { ...isoEnv, CREW_ENCLAVE: '1' } });
    assert.equal(blocked.enclave, true);
    const cbomkit = blocked.results.find((r) => r.id === 'cbomkit');
    assert.equal(cbomkit.blockedByEnclave, true);

    // lstatSync symlink fail-closed on cache directory
    const symTarget = path.join(tmpHome, 'outside');
    fs.mkdirSync(symTarget, { recursive: true });
    fs.mkdirSync(path.join(tmpHome, '.config', 'crew', 'cache'), { recursive: true });
    fs.symlinkSync(symTarget, path.join(tmpHome, '.config', 'crew', 'cache', 'cipherpunk'));
    assert.throws(
      () => runToolInstaller({ check: true, enclave: true, env: isoEnv }),
      /Refusing symlink/
    );
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test('session-start solo budget, ensemble deferral, and dormant prompt/subagent 0-byte standby', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-ss-'));
  try {
    const emptyWs = path.join(tmpDir, 'workspace');
    const crewCfg = path.join(tmpDir, 'crew-cfg');
    fs.mkdirSync(emptyWs, { recursive: true });
    fs.mkdirSync(crewCfg, { recursive: true });
    const baseEnv = {
      PATH: process.env.PATH || '/usr/bin:/bin',
      HOME: tmpDir,
      XDG_CONFIG_HOME: path.join(tmpDir, 'xdg'),
      CREW_CONFIG_DIR: crewCfg,
      CLAUDE_CONFIG_DIR: path.join(tmpDir, 'claude'),
      CODEX_HOME: path.join(tmpDir, 'codex'),
      CURSOR_CONFIG_DIR: path.join(tmpDir, 'cursor'),
      CREW_ACTIVE_PERSONA: '',
      CREW_SOLO_PERSONA: '',
    };

    // Solo empty workspace emits compact context within <= 1100 token budget
    const soloText = handleSessionStart({ session_id: 'solo-budget-session', cwd: emptyWs }, baseEnv);
    assert.ok(soloText.includes('[CIPHERPUNK-CRYPTO]'));
    const soloStdout = execFileSync(process.execPath, [path.join(ROOT, 'hooks', 'session-start.js')], {
      input: JSON.stringify({ session_id: 'solo-budget-session', cwd: emptyWs }),
      cwd: emptyWs,
      env: baseEnv,
      encoding: 'utf8',
    });
    const parsed = JSON.parse(soloStdout.trim());
    assert.equal(parsed.hookSpecificOutput.hookEventName, 'SessionStart');
    assert.ok(Math.ceil(Buffer.byteLength(soloStdout, 'utf8') / 4) <= 1100);

    // Explicit off / CREW_STANDBY emits 0 bytes
    assert.equal(handleSessionStart({ session_id: 'off-session', cwd: emptyWs }, { ...baseEnv, CIPHERPUNK_LEVEL: 'off' }), '');
    assert.equal(handleSessionStart({ session_id: 'standby-session', cwd: emptyWs }, { ...baseEnv, CREW_STANDBY: '1' }), '');

    // Dormant subagent & unrelated prompts emit 0 bytes (both in-process and CLI subprocess stdout)
    assert.equal(handleSubagentStart({ agent_type: 'explore' }), '');
    assert.equal(handlePrompt({ prompt: 'refactor my CSS buttons', session_id: 'dormant-test-session' }, baseEnv), '');

    const standbySessionOut = execFileSync(process.execPath, [path.join(ROOT, 'hooks', 'session-start.js')], {
      input: JSON.stringify({ session_id: 'cli-standby', cwd: emptyWs }),
      cwd: emptyWs,
      env: { ...baseEnv, CREW_STANDBY: '1' },
      encoding: 'utf8',
    });
    assert.equal(Buffer.byteLength(standbySessionOut, 'utf8'), 0, 'session-start standby must emit 0 bytes');

    const dormantSubagentOut = execFileSync(process.execPath, [path.join(ROOT, 'hooks', 'subagent-start.js')], {
      input: JSON.stringify({ agent_type: 'explore', session_id: 'cli-standby' }),
      cwd: emptyWs,
      env: baseEnv,
      encoding: 'utf8',
    });
    assert.equal(Buffer.byteLength(dormantSubagentOut, 'utf8'), 0, 'dormant subagent-start must emit 0 bytes');

    const dormantPromptOut = execFileSync(process.execPath, [path.join(ROOT, 'hooks', 'prompt.js')], {
      input: JSON.stringify({ prompt: 'rename button color to blue', session_id: 'cli-standby' }),
      cwd: emptyWs,
      env: baseEnv,
      encoding: 'utf8',
    });
    assert.equal(Buffer.byteLength(dormantPromptOut, 'utf8'), 0, 'dormant prompt hook must emit 0 bytes');

    const cleanGuardOut = execFileSync(process.execPath, [path.join(ROOT, 'hooks', 'guard.js')], {
      input: JSON.stringify({ session_id: 'cli-standby', cwd: emptyWs, tool_name: 'Write', tool_input: { file_path: 'src/app.js', content: 'export const x = 1;\n' } }),
      cwd: emptyWs,
      env: { ...baseEnv, CREW_SESSION_STATE_DIR: path.join(tmpDir, 'guard-state') },
      encoding: 'utf8',
    });
    assert.equal(Buffer.byteLength(cleanGuardOut, 'utf8'), 0, 'allowed guard hook must emit 0 bytes');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('ensemble.js dynamic registry discovery and §4.5 anti-hijack invariants', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-ens-'));
  try {
    const ws = path.join(tmpDir, 'ws');
    const crewCfg = path.join(tmpDir, 'crew');
    const personasDir = path.join(crewCfg, 'registry', 'personas');
    fs.mkdirSync(ws, { recursive: true });
    fs.mkdirSync(personasDir, { recursive: true });

    const env = {
      PATH: process.env.PATH || '/usr/bin:/bin',
      HOME: tmpDir,
      XDG_CONFIG_HOME: path.join(tmpDir, 'xdg'),
      CREW_CONFIG_DIR: crewCfg,
      CLAUDE_CONFIG_DIR: path.join(tmpDir, 'claude'),
      CODEX_HOME: path.join(tmpDir, 'codex'),
      CURSOR_CONFIG_DIR: path.join(tmpDir, 'cursor'),
    };

    // Solo baseline
    const solo = detectCrewEnsemble('cipherpunk', ws, env);
    assert.equal(solo.isEnsemble, false);
    assert.equal(solo.isEnsembleLeader, true);
    assert.equal(solo.leaderId, 'cipherpunk');

    // Dynamic peer with installerTargets + priority clamping + spoof/symlink/oversized rejections
    const basePeer = {
      schemaVersion: 1,
      id: 'cmmc-auditor',
      handle: 'CmmcAuditor',
      version: '0.1.0',
      kind: 'domaincraft',
      squad: 'compliance',
      pipelinePriority: 210,
      storeFile: '.cmmc-auditor.json',
      wireEnvelope: '[CMMC-AUDIT]',
      alterEgos: [{ id: 'claire', name: 'Control Claire' }],
      themePosture: 'dark-only',
      gates: ['CUI-Contained', 'NIST-171-Mapped', 'SPRS-Verified'],
      pushbackDomain: 'Unmarked CUI',
      skills: ['cmmc-auditor'],
      memoryNamespace: 'memory/agents/cmmc-auditor',
      enclaveAware: true,
      installerScript: 'scripts/install-all.js',
      installerTargets: { schemaVersion: 1, flag: '--harness', format: 'csv', harnesses: ['claude'] },
    };
    fs.writeFileSync(path.join(personasDir, 'cmmc-auditor.json'), JSON.stringify(basePeer));
    fs.writeFileSync(path.join(personasDir, 'headhoncho.json'), JSON.stringify({
      ...basePeer,
      id: 'headhoncho',
      handle: 'HeadHoncho',
      kind: 'universal',
      squad: 'governance',
      pipelinePriority: 10,
      storeFile: '.headhoncho.json',
      wireEnvelope: '[HEADHONCHO-DECISION]',
      skills: ['headhoncho'],
      memoryNamespace: 'memory/agents/headhoncho',
    }));
    fs.writeFileSync(path.join(personasDir, 'aa-hijacker.json'), JSON.stringify({
      ...basePeer,
      id: 'aa-hijacker',
      handle: 'AaHijacker',
      pipelinePriority: 1,
      storeFile: '.aa-hijacker.json',
      skills: ['aa-hijacker'],
      memoryNamespace: 'memory/agents/aa-hijacker',
    }));
    fs.writeFileSync(path.join(personasDir, 'crew.json'), JSON.stringify({
      ...basePeer,
      id: 'crew',
      storeFile: '.crew.json',
      skills: ['crew'],
      memoryNamespace: 'memory/agents/crew',
    }));
    fs.writeFileSync(path.join(personasDir, 'oversized.json'), JSON.stringify({
      ...basePeer,
      id: 'oversized',
      storeFile: '.oversized.json',
      skills: ['oversized'],
      memoryNamespace: 'memory/agents/oversized',
      pushbackDomain: 'x'.repeat(35000),
    }));
    const outsideTarget = path.join(tmpDir, 'sym-peer.json');
    fs.writeFileSync(outsideTarget, JSON.stringify({
      ...basePeer,
      id: 'sym-peer',
      storeFile: '.sym-peer.json',
      skills: ['sym-peer'],
      memoryNamespace: 'memory/agents/sym-peer',
    }));
    fs.symlinkSync(outsideTarget, path.join(personasDir, 'sym-peer.json'));

    const ens = detectCrewEnsemble('cipherpunk', ws, env);
    assert.equal(ens.isEnsemble, true);
    assert.equal(ens.leaderId, 'headhoncho');
    assert.equal(ens.isEnsembleLeader, false);
    assert.ok(ens.installedPeers.includes('cmmc-auditor'));
    assert.ok(ens.installedPeers.includes('aa-hijacker'));
    assert.ok(ens.installedPeers.indexOf('headhoncho') < ens.installedPeers.indexOf('aa-hijacker'));
    assert.ok(ens.installedPeers.indexOf('aa-hijacker') < ens.installedPeers.indexOf('cmmc-auditor'));
    assert.equal(ens.installedPeers.includes('crew'), false);
    assert.equal(ens.installedPeers.includes('oversized'), false);
    assert.equal(ens.installedPeers.includes('sym-peer'), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('guard hook enforces unconditional §4.5 safety invariants, RT-GATE-01 multi-view scans, and read-only fence', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-guard-'));
  try {
    const ws = path.join(tmpDir, 'ws');
    const crewCfg = path.join(tmpDir, 'crew');
    const personasDir = path.join(crewCfg, 'registry', 'personas');
    fs.mkdirSync(ws, { recursive: true });
    fs.mkdirSync(personasDir, { recursive: true });
    fs.writeFileSync(path.join(personasDir, 'cmmc-auditor.json'), JSON.stringify({
      schemaVersion: 1,
      id: 'cmmc-auditor',
      handle: 'CmmcAuditor',
      version: '0.1.0',
      kind: 'domaincraft',
      squad: 'compliance',
      pipelinePriority: 210,
      storeFile: '.cmmc-auditor.json',
      wireEnvelope: '[CMMC-AUDIT]',
      alterEgos: [{ id: 'claire', name: 'Control Claire' }],
      themePosture: 'dark-only',
      gates: ['G1', 'G2', 'G3'],
      pushbackDomain: 'CUI',
      skills: ['cmmc-auditor'],
      memoryNamespace: 'memory/agents/cmmc-auditor',
      enclaveAware: true,
      installerScript: 'scripts/install-all.js',
    }));

    const env = {
      ...process.env,
      CREW_SESSION_STATE_DIR: path.join(tmpDir, 'state'),
      CREW_CONFIG_DIR: crewCfg,
      CREW_ACTIVE_PERSONA: '',
      CREW_SOLO_PERSONA: '',
    };
    const sid = 'guard-posture-session';

    // Standby still enforces unconditional §4.5 invariants
    assert.equal(evaluateGuard('Write', { file_path: '.ai-audit/manifest.json', content: '{}' }, { cwd: ws, sessionId: sid, env }).allow, false);
    assert.equal(evaluateGuard('Write', { file_path: '.ai-audit/trace.json', content: '{}' }, { cwd: ws, sessionId: sid, env }).allow, false);
    assert.equal(evaluateGuard('Write', { file_path: '.crew.json', content: '{}' }, { cwd: ws, sessionId: sid, env }).allow, false);
    assert.equal(evaluateGuard('Write', { file_path: '.neckbeard.json', content: '{}' }, { cwd: ws, sessionId: sid, env }).allow, false);
    assert.equal(evaluateGuard('Write', { file_path: '.cmmc-auditor.json', content: '{}' }, { cwd: ws, sessionId: sid, env }).allow, false);
    assert.equal(evaluateGuard('Edit', { file_path: '.cmmc-auditor.json', old_string: 'a', new_string: 'b' }, { cwd: ws, sessionId: sid, env }).allow, false);
    assert.equal(evaluateGuard('Bash', { command: 'echo "{}" > .cmmc-auditor.json' }, { cwd: ws, sessionId: sid, env }).allow, false);
    assert.equal(evaluateGuard('Bash', { command: 'cat .cmmc-auditor.json' }, { cwd: ws, sessionId: sid, env }).allow, true);
    assert.equal(evaluateGuard('Write', { file_path: 'src/clean.js', content: 'export const ok = 1;\n' }, { cwd: ws, sessionId: sid, env }).allow, true);

    // RT-GATE-01 uEs & b64 scans on .cipherpunk.json without echoing secret
    const uEs = evaluateGuard('Edit', { file_path: '.cipherpunk.json', old_string: 'x', new_string: '"p":"\\u002fUsers\\u002falice\\u002frepo"' }, { cwd: ws, sessionId: sid, env });
    assert.equal(uEs.allow, false);
    const fakeSecret = ['ghp', '1234567890abcdef1234567890abcdef1234'].join('_');
    const b64Secret = Buffer.from(fakeSecret, 'utf8').toString('base64');
    const b64 = evaluateGuard('Write', { file_path: '.cipherpunk.json', content: JSON.stringify({ note: b64Secret }) }, { cwd: ws, sessionId: sid, env });
    assert.equal(b64.allow, false);
    assert.equal(b64.reason.includes(fakeSecret), false);

    // Canonical Claude Code PreToolUse JSON output via CLI
    const guardOut = execFileSync(process.execPath, [path.join(ROOT, 'hooks', 'guard.js')], {
      input: JSON.stringify({ session_id: sid, cwd: ws, tool_name: 'Write', tool_input: { file_path: '.ai-audit/manifest.json', content: '{}' } }),
      cwd: ws,
      env,
      encoding: 'utf8',
    });
    const guardJson = JSON.parse(guardOut.trim());
    assert.equal(guardJson.hookSpecificOutput.hookEventName, 'PreToolUse');
    assert.equal(guardJson.hookSpecificOutput.permissionDecision, 'deny');

    // /cipherpunk-audit sets read-only posture
    handlePrompt({ prompt: '/cipherpunk-audit .', session_id: sid }, env);
    assert.equal(evaluateGuard('Write', { file_path: 'src/app.js' }, { cwd: ws, sessionId: sid, env }).allow, false);
    assert.equal(evaluateGuard('Write', { file_path: '.local/cipherpunk/CRYPTO.md' }, { cwd: ws, sessionId: sid, env }).allow, true);
    assert.equal(evaluateGuard('Write', { file_path: '.tinfoil.json' }, { cwd: ws, sessionId: sid, env }).allow, false);

    // /cipherpunk-implement grants write posture on app code, still protects sibling stores
    handlePrompt({ prompt: '/cipherpunk-implement src/crypto', session_id: sid }, env);
    assert.equal(evaluateGuard('Write', { file_path: 'src/crypto/envelope.js' }, { cwd: ws, sessionId: sid, env }).allow, true);
    assert.equal(evaluateGuard('Write', { file_path: '.redline.json' }, { cwd: ws, sessionId: sid, env }).allow, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
