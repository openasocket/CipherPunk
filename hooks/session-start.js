'use strict';
// Zero-byte standby SessionStart hook for CipherPunk (hooks/session-start.js).

const { resolveActivation } = require('./activation');
const { readInput, emitContext, rules } = require('./lib');

function handleSessionStart(input = {}, env = process.env) {
  const sid = (input && (input.session_id || input.sessionId)) || '';
  const act = resolveActivation('cipherpunk', sid, env);
  if (!act.active || act.mode === 'crew') return '';
  return rules(act.level, 'quint', act.readonly);
}

module.exports = { handleSessionStart };

if (require.main === module) {
  (async () => {
    const input = await readInput();
    const text = handleSessionStart(input, process.env);
    if (text) emitContext('SessionStart', text);
  })().finally(() => process.exit(0));
}
