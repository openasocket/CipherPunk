'use strict';
// Zero-byte standby SubagentStart hook for CipherPunk (hooks/subagent-start.js).

const { normalizeAlterEgo, resolveReportVerbosity } = require('./activation');
const { readInput, emitContext, rules } = require('./lib');

function handleSubagentStart(input = {}, env = process.env) {
  const safe = env || process.env;
  if (safe.CIPHERPUNK_SUBAGENTS === '0') return '';
  const agentType = String((input && (input.agent_type || input.subagent_type || input.agent_name)) || '').toLowerCase();
  if (!agentType.includes('cipherpunk')) return '';
  const persona = normalizeAlterEgo(safe.CIPHERPUNK_PERSONA) || 'quint';
  const readonly = agentType.includes('verifier') || agentType.includes('audit');
  return rules('full', persona, readonly, resolveReportVerbosity(null, safe));
}

module.exports = { handleSubagentStart };

if (require.main === module) {
  (async () => {
    const input = await readInput();
    const text = handleSubagentStart(input, process.env);
    if (text) emitContext('SubagentStart', text);
  })().finally(() => process.exit(0));
}
