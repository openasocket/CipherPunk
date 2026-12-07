// CipherPunk native extension for Pi / Oh My Pi (pi-extension/index.js).
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { handlePrompt } = require('../hooks/prompt.js');
const { evaluateGuard } = require('../hooks/guard.js');

export default function registerCipherPunkPi(host) {
  for (const cmd of ['cipherpunk', 'cipherpunk-audit', 'cipherpunk-plan', 'cipherpunk-implement', 'cipherpunk-verify', 'cipherpunk-memory']) {
    host.registerCommand(cmd, {
      description: `Run CipherPunk (${cmd})`,
      handler: (args, ctx) => {
        const sid = (ctx && (ctx.session_id || ctx.sessionId)) || 'pi-default';
        const msg = handlePrompt({ prompt: `/${cmd} ${String(args || '').trim()}`.trim(), session_id: sid });
        if (msg) ctx?.ui?.notify?.(msg, 'info');
      },
    });
  }
  host.on('tool_call', async (evt, ctx) => {
    const sid = (evt && evt.session_id) || (ctx && ctx.session_id) || 'pi-default';
    const res = evaluateGuard(String(evt?.toolName || evt?.name || ''), evt?.input || evt?.args || {}, { sessionId: sid });
    if (!res.allow) return { block: true, reason: res.reason };
  });
}
