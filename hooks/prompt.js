'use strict';
// UserPromptSubmit hook for CipherPunk (hooks/prompt.js).
// Zero bytes emitted when prompt does not target /cipherpunk*.

const { normalizeLevel, normalizeAlterEgo, writePersonaSessionState } = require('./activation');
const { readInput, emitContext, rules } = require('./lib');

function parseCommand(raw) {
  const text = String(raw || '').trim();
  const m = text.match(/^\/(cipherpunk(?:-(?:audit|plan|implement|verify|memory))?)(?:\s+(.*))?$/i);
  if (!m) return null;
  const cmd = m[1].toLowerCase();
  const rest = (m[2] || '').trim();
  const first = rest.split(/\s+/)[0] ? rest.split(/\s+/)[0].toLowerCase() : '';

  if (cmd === 'cipherpunk-audit' || cmd === 'cipherpunk-verify') {
    return { type: 'skill', skill: cmd, readonly: true };
  }
  if (cmd !== 'cipherpunk') {
    return { type: 'skill', skill: cmd, readonly: false };
  }
  if (first === 'off' || first === 'disable') return { type: 'disable' };
  const ego = normalizeAlterEgo(first);
  if (ego) return { type: 'alter-ego', persona: ego };
  const lvl = normalizeLevel(first);
  if (lvl && lvl !== 'off') return { type: 'enable', level: lvl };
  return { type: 'one-shot', level: 'full', readonly: false };
}

function handlePrompt(input = {}, env = process.env) {
  const prompt = (input && (input.prompt || input.text || input.message)) || '';
  const sid = (input && (input.session_id || input.sessionId)) || '';
  const parsed = parseCommand(prompt);
  if (!parsed) return '';

  if (parsed.type === 'disable') {
    writePersonaSessionState('cipherpunk', sid, { enabled: false, oneShot: false, readonly: false }, env);
    return '[CIPHERPUNK-CRYPTO] CipherPunk returned to zero-byte standby.';
  }
  if (parsed.type === 'alter-ego') {
    writePersonaSessionState('cipherpunk', sid, { persona: parsed.persona }, env);
    return `[CIPHERPUNK-CRYPTO] Alter-ego switched to ${parsed.persona === 'quinn' ? 'Quantum Quinn' : 'Quantum Quint'}.`;
  }
  if (parsed.type === 'enable') {
    writePersonaSessionState('cipherpunk', sid, { enabled: true, level: parsed.level, oneShot: false, readonly: false }, env);
    return rules(parsed.level, 'quint', false);
  }
  writePersonaSessionState('cipherpunk', sid, { oneShot: true, oneShotLevel: 'full', readonly: Boolean(parsed.readonly) }, env);
  return rules('full', 'quint', Boolean(parsed.readonly));
}

module.exports = { parseCommand, handlePrompt };

if (require.main === module) {
  (async () => {
    const input = await readInput();
    const text = handlePrompt(input, process.env);
    if (text) emitContext('UserPromptSubmit', text);
  })().finally(() => process.exit(0));
}
