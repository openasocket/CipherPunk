// CipherPunk native plugin for OpenCode & Kilo (.opencode/plugins/cipherpunk.mjs).
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const pluginDir = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(pluginDir, '../..');
const require = createRequire(import.meta.url);
const { handlePrompt } = require(path.join(pkgRoot, 'hooks', 'prompt.js'));
const { evaluateGuard } = require(path.join(pkgRoot, 'hooks', 'guard.js'));

export default {
  id: 'cipherpunk',
  async setup(hostCtx) {
    if (hostCtx?.command?.transform) {
      await hostCtx.command.transform((registry) => {
        for (const cmd of ['cipherpunk', 'cipherpunk-audit', 'cipherpunk-plan', 'cipherpunk-implement', 'cipherpunk-verify', 'cipherpunk-memory']) {
          registry.add({
            name: cmd,
            description: `Run CipherPunk skill (${cmd})`,
            execute: async (arg) => {
              const raw = typeof arg === 'string' ? arg : (arg?.args || arg?.text || '');
              return handlePrompt({ prompt: `/${cmd} ${raw}`.trim(), session_id: arg?.session_id || 'opencode-default' });
            },
          });
        }
      });
    }
    if (hostCtx?.tool?.hook) {
      await hostCtx.tool.hook('before', (input, output) => {
        const res = evaluateGuard(String(input?.tool || input?.name || ''), output?.args || input?.args || {}, {
          sessionId: input?.session_id || 'opencode-default',
        });
        if (!res.allow) throw new Error(res.reason);
      });
    }
  },
};
