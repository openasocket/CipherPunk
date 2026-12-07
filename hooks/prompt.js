'use strict';
// UserPromptSubmit hook for CipherPunk (hooks/prompt.js).
// Zero bytes emitted when prompt does not target CipherPunk triggers.

const {
  normalizeLevel,
  normalizeAlterEgo,
  readUnifiedSessionState,
  writePersonaSessionState,
  resolveActivation,
} = require('./activation');
const { readInput, emitContext, rules } = require('./lib');

function parseCommand(raw) {
  const text = String(raw || '').trim();
  const m = text.match(/^[/@$](cipherpunk(?:-(?:audit|plan|implement|verify|memory))?|quint|quinn)(?:\s+(.*))?$/i);
  if (!m) return null;
  const cmd = m[1].toLowerCase();
  const rest = (m[2] || '').trim();
  const tokens = rest ? rest.split(/\s+/) : [];
  const first = tokens[0] ? tokens[0].toLowerCase() : '';

  if (cmd === 'quint' || cmd === 'quinn') {
    return { type: 'alter-ego', persona: cmd, hasPrompt: rest.length > 0 };
  }
  if (cmd === 'cipherpunk-audit' || cmd === 'cipherpunk-verify') {
    return { type: 'skill', skill: cmd, readonly: true };
  }
  if (cmd !== 'cipherpunk') {
    return { type: 'skill', skill: cmd, readonly: false };
  }
  if (first === 'off' || first === 'disable') return { type: 'disable' };
  if (first === 'on' || first === 'enable') return { type: 'enable', level: 'full' };
  if (first === 'status') return { type: 'status' };
  if (first === 'help') return { type: 'help' };
  if (first === 'persona' && tokens[1]) {
    const ego = normalizeAlterEgo(tokens[1]);
    if (ego) return { type: 'alter-ego', persona: ego, hasPrompt: tokens.length > 2 };
  }
  const ego = normalizeAlterEgo(first);
  if (ego) return { type: 'alter-ego', persona: ego, hasPrompt: tokens.length > 1 };
  const lvl = normalizeLevel(first);
  if (lvl && lvl !== 'off') return { type: 'enable', level: lvl };
  return { type: 'one-shot', level: 'full', readonly: false };
}

function handlePrompt(input = {}, env = process.env) {
  const prompt = (input && (input.prompt || input.text || input.message)) || '';
  const sid = (input && (input.session_id || input.sessionId)) || '';
  const parsed = parseCommand(prompt);
  if (!parsed) {
    // Clear expired one-shot state silently on ordinary prompts (0 bytes emitted)
    if (sid) {
      const st = readUnifiedSessionState(sid, env);
      if (st.oneshot && st.oneshot.persona === 'cipherpunk') {
        writePersonaSessionState('cipherpunk', sid, { oneShot: false, readonly: false }, env);
      }
    }
    return '';
  }

  const curAct = resolveActivation('cipherpunk', sid, env);
  const currentPersona = curAct.persona || 'quint';

  if (parsed.type === 'disable') {
    writePersonaSessionState('cipherpunk', sid, { enabled: false, oneShot: false, readonly: false }, env);
    return '[CIPHERPUNK-CRYPTO] CipherPunk returned to zero-byte standby.';
  }
  if (parsed.type === 'status') {
    const egoName = currentPersona === 'quinn' ? 'Quantum Quinn' : 'Quantum Quint';
    return `[CIPHERPUNK-CRYPTO] Status: active=${curAct.active} mode=${curAct.mode} level=${curAct.level} persona=${egoName} readonly=${curAct.readonly}.`;
  }
  if (parsed.type === 'help') {
    return '[CIPHERPUNK-CRYPTO] Triggers: /cipherpunk [on|off|lite|full|paranoid|quint|quinn|status], /cipherpunk-audit (RO), /cipherpunk-plan, /cipherpunk-implement (RW), /cipherpunk-verify (RO), /cipherpunk-memory.';
  }
  if (parsed.type === 'alter-ego') {
    const patch = { persona: parsed.persona };
    if (parsed.hasPrompt) {
      patch.oneShot = true;
      patch.oneShotLevel = curAct.level && curAct.level !== 'off' ? curAct.level : 'full';
      patch.readonly = false;
    }
    writePersonaSessionState('cipherpunk', sid, patch, env);
    if (parsed.hasPrompt) return rules(patch.oneShotLevel, parsed.persona, false);
    return `[CIPHERPUNK-CRYPTO] Alter-ego switched to ${parsed.persona === 'quinn' ? 'Quantum Quinn' : 'Quantum Quint'}.`;
  }
  if (parsed.type === 'enable') {
    writePersonaSessionState('cipherpunk', sid, { enabled: true, level: parsed.level, oneShot: false, readonly: false }, env);
    return rules(parsed.level, currentPersona, false);
  }
  writePersonaSessionState('cipherpunk', sid, { oneShot: true, oneShotLevel: 'full', readonly: Boolean(parsed.readonly) }, env);
  return rules('full', currentPersona, Boolean(parsed.readonly));
}

module.exports = { parseCommand, handlePrompt };

if (require.main === module) {
  (async () => {
    const input = await readInput();
    const text = handlePrompt(input, process.env);
    if (text) emitContext('UserPromptSubmit', text);
  })().finally(() => process.exit(0));
}
