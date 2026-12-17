'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const ROOT_SKILL_PATH = path.join(ROOT, 'skills', 'cipherpunk', 'SKILL.md');
const ROOT_OPENAI_YAML_PATH = path.join(ROOT, 'skills', 'cipherpunk', 'agents', 'openai.yaml');

function readRootSkill() {
  return fs.readFileSync(ROOT_SKILL_PATH, 'utf8');
}

function extractMicroSparkBullet(skillText) {
  const matches = skillText.match(/^- \*\*Micro-Spark:\*\*[^\n]+$/gm) || [];
  assert.equal(matches.length, 1, `Expected exactly 1 Micro-Spark bullet in skills/cipherpunk/SKILL.md, found ${matches.length}`);
  return matches[0];
}

test('Micro-Spark regression (a): gate & zero-bloat skip conditions', () => {
  const skillText = readRootSkill();
  const bullet = extractMicroSparkBullet(skillText);

  // Explicit env and config gate tokens
  assert.ok(bullet.includes('CREW_MICROSPARK!=off/0'), 'Missing CREW_MICROSPARK!=off/0 gate condition');
  assert.ok(bullet.includes('CREW_MICROSPARK_STANDALONE!=0'), 'Missing CREW_MICROSPARK_STANDALONE!=0 gate condition');
  assert.ok(bullet.includes('microspark.json'), 'Missing microspark.json config gate');

  // Zero-bloat skip behavior when disabled, trivial, or lacking CLI opt-in
  assert.ok(bullet.includes('0-token skip'), 'Missing 0-token skip requirement');
  assert.match(bullet, /0-token skip if off\/trivial\/no CLI opt-in/, 'Missing explicit off/trivial/no CLI opt-in skip clause');

  // Zero-bloat discipline: secondary sub-skills and rules/AGENTS.md must not duplicate the Micro-Spark hook
  for (const subSkill of [
    'cipherpunk-audit',
    'cipherpunk-plan',
    'cipherpunk-implement',
    'cipherpunk-verify',
    'cipherpunk-memory',
  ]) {
    const subContent = fs.readFileSync(path.join(ROOT, 'skills', subSkill, 'SKILL.md'), 'utf8');
    assert.doesNotMatch(
      subContent,
      /Micro-Spark|SPARK_HYPOTHESIS/i,
      `Sub-skill skills/${subSkill}/SKILL.md must not duplicate Micro-Spark hook`
    );
  }
  const rulesAgents = fs.readFileSync(path.join(ROOT, 'rules', 'AGENTS.md'), 'utf8');
  assert.doesNotMatch(rulesAgents, /Micro-Spark|SPARK_HYPOTHESIS/i, 'rules/AGENTS.md must not carry Micro-Spark hook');
});

test('Micro-Spark regression (b): CipherPunk standalone triggers (WHEN to use)', () => {
  const bullet = extractMicroSparkBullet(readRootSkill());
  const whenMatch = bullet.match(/When:\s*([^.]+)\./);
  assert.ok(whenMatch, 'Micro-Spark bullet missing When: trigger clause');
  const whenClause = whenMatch[1];

  for (const trigger of ['crypto boundary', 'attestation/signing', 'PQC']) {
    assert.ok(
      whenClause.includes(trigger),
      `Micro-Spark When: clause missing CipherPunk standalone trigger "${trigger}": ${whenClause}`
    );
  }
});

test('Micro-Spark regression (c): SPARK_HYPOTHESIS | format & toggle command (HOW to use)', () => {
  const bullet = extractMicroSparkBullet(readRootSkill());

  // Exact toggle / persona-contract CLI command
  assert.ok(
    bullet.includes('crew-flashmob microspark persona-contract|toggle --persona cipherpunk'),
    'Micro-Spark bullet missing canonical crew-flashmob microspark persona-contract|toggle --persona cipherpunk command'
  );

  // How: single zero-tool check + bounded 1-3 SPARK_HYPOTHESIS | wire format
  const howMatch = bullet.match(/How:\s*(.+)$/);
  assert.ok(howMatch, 'Micro-Spark bullet missing How: clause');
  const howClause = howMatch[1];

  assert.match(howClause, /\b1 zero-tool check\b/, 'Micro-Spark How: clause must specify 1 zero-tool check');
  assert.match(howClause, /agile envelopes/i, 'Micro-Spark How: clause must anchor on verifiable agile envelopes');
  assert.match(howClause, /\b1-3\b/, 'Micro-Spark How: clause must bound output to 1-3 hypotheses');
  assert.ok(
    howClause.includes('SPARK_HYPOTHESIS | id=SPK-## | breaks=A#|none | target= | hypothesis= | check='),
    `Micro-Spark How: clause missing full SPARK_HYPOTHESIS | format: ${howClause}`
  );
});

test('Micro-Spark regression (d): Wave 1 divergence exclusion (Wave 2 sharpen / standalone only)', () => {
  const bullet = extractMicroSparkBullet(readRootSkill());
  const whenMatch = bullet.match(/When:\s*([^.]+)\./);
  assert.ok(whenMatch, 'Micro-Spark bullet missing When: clause');
  const whenClause = whenMatch[1];

  assert.match(
    whenClause,
    /\bno Wave 1\b/i,
    `Micro-Spark must explicitly exclude Wave 1 divergence: ${whenClause}`
  );
  assert.match(
    whenClause,
    /\bWave 2 sharpen\/standalone\b/i,
    `Micro-Spark must scope usage to Wave 2 sharpen/standalone only: ${whenClause}`
  );
});

test('Micro-Spark regression (e): SKILL.md byte budget, disable-model-invocation: true, and description <= 140 B', () => {
  const skillText = readRootSkill();
  const bullet = extractMicroSparkBullet(skillText);

  // Hook byte budget <= 480 B and full SKILL.md <= 24 KiB
  const bulletBytes = Buffer.byteLength(bullet, 'utf8');
  assert.ok(bulletBytes > 0 && bulletBytes <= 480, `Micro-Spark bullet must be <= 480 B (got ${bulletBytes} B)`);
  const skillBytes = Buffer.byteLength(skillText, 'utf8');
  assert.ok(skillBytes <= 24576, `skills/cipherpunk/SKILL.md must be <= 24576 B (got ${skillBytes} B)`);

  // Frontmatter invariants
  const fmMatch = skillText.match(/^---\n([\s\S]*?)\n---/);
  assert.ok(fmMatch, 'skills/cipherpunk/SKILL.md missing YAML frontmatter');
  const fm = fmMatch[1];
  assert.match(fm, /^disable-model-invocation:\s*true$/m, 'skills/cipherpunk/SKILL.md must set disable-model-invocation: true');

  const rawDescLine = fm.match(/^description:\s*(.+)$/m);
  assert.ok(
    rawDescLine && !rawDescLine[1].startsWith('|') && !rawDescLine[1].startsWith('>'),
    'skills/cipherpunk/SKILL.md description must be a single line (no YAML block scalar)'
  );
  const descMatch = fm.match(/^description:\s*"([^"]+)"$/m);
  assert.ok(descMatch, 'skills/cipherpunk/SKILL.md missing quoted description');
  const descBytes = Buffer.byteLength(descMatch[1], 'utf8');
  assert.ok(descBytes <= 140, `skills/cipherpunk/SKILL.md description exceeds 140 UTF-8 B (got ${descBytes} B)`);

  // OpenAI agent manifest parity
  const openAiYaml = fs.readFileSync(ROOT_OPENAI_YAML_PATH, 'utf8');
  assert.match(openAiYaml, /allow_implicit_invocation:\s*false\b/, 'skills/cipherpunk/agents/openai.yaml must set allow_implicit_invocation: false');
});
