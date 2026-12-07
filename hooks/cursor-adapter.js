'use strict';
// Cursor hook adapter for CipherPunk (hooks/cursor-adapter.js).

const { readInput } = require('./lib');
const { handleSessionStart } = require('./session-start');
const { handleSubagentStart } = require('./subagent-start');
const { handlePrompt } = require('./prompt');
const { evaluateGuard } = require('./guard');

if (require.main === module) {
  const event = String(process.argv[2] || '');
  (async () => {
    const input = await readInput();
    if (event === 'sessionStart') {
      const text = handleSessionStart(input, process.env);
      if (text) process.stdout.write(JSON.stringify({ additional_context: text }) + '\n');
    } else if (event === 'subagentStart') {
      const text = handleSubagentStart(input);
      if (text) process.stdout.write(JSON.stringify({ additional_context: text }) + '\n');
    } else if (event === 'beforeSubmitPrompt') {
      const text = handlePrompt(input, process.env);
      if (text) process.stdout.write(JSON.stringify({ additional_context: text }) + '\n');
    } else if (event === 'preToolUse') {
      const res = evaluateGuard(String(input.tool_name || ''), input.tool_input || {}, {
        sessionId: input.session_id || '',
        env: process.env,
      });
      if (!res.allow) {
        process.stdout.write(JSON.stringify({ permission: 'deny', user_message: res.reason }) + '\n');
      }
    }
  })().finally(() => process.exit(0));
}
