'use strict';
// Zero-byte standby SubagentStart hook for CipherPunk (hooks/subagent-start.js).

const { readInput, emitContext, rules } = require('./lib');

function handleSubagentStart(input = {}) {
  const agentType = String((input && (input.agent_type || input.subagent_type || input.agent_name)) || '').toLowerCase();
  if (!agentType.includes('cipherpunk')) return '';
  return rules('full', 'quint', false);
}

module.exports = { handleSubagentStart };

if (require.main === module) {
  (async () => {
    const input = await readInput();
    const text = handleSubagentStart(input);
    if (text) emitContext('SubagentStart', text);
  })().finally(() => process.exit(0));
}
