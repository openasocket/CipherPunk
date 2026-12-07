'use strict';
// PreToolUse guard hook for CipherPunk (hooks/guard.js).
// Protects sibling .<peer>.json stores and enforces read-only fence during /cipherpunk-audit & /cipherpunk-verify.

const path = require('path');
const { resolveActivation } = require('./activation');
const { readInput } = require('./lib');

const WRITE_TOOLS = new Set([
  'Write', 'Edit', 'MultiEdit', 'StrReplace', 'NotebookEdit', 'apply_patch',
  'write_file', 'edit_file', 'delete_file', 'remove_file', 'rename_file', 'move_file',
]);
const SIBLING_STORE_RE = /^\.(?:headhoncho|rainmaker|propellerhead|neckbeard|hipster|edgelord|infrasmith|storyteller|cloutchaser|userchamp|redline|measureup|dealmaker|pacemaker|tinfoil|crew)\.json$/i;

function evaluateGuard(toolName, toolInput = {}, options = {}) {
  const act = resolveActivation('cipherpunk', options.sessionId || '', options.env || process.env);
  if (!act.active) return { allow: true };

  const target = String(toolInput.file_path || toolInput.path || toolInput.Path || '');
  const base = target ? path.basename(target) : '';

  if (WRITE_TOOLS.has(toolName) && base && SIBLING_STORE_RE.test(base)) {
    return {
      allow: false,
      reason: `[CIPHERPUNK-CRYPTO] Refusing write to sibling Crew store "${base}" (read-only boundary).`,
    };
  }

  if (act.readonly && WRITE_TOOLS.has(toolName)) {
    const norm = target.replace(/\\/g, '/');
    const isLocalArtifact = norm.includes('/.local/') || norm.startsWith('.local/') || base === '.cipherpunk.json';
    if (!isLocalArtifact) {
      return {
        allow: false,
        reason: '[CIPHERPUNK-CRYPTO] /cipherpunk-audit and /cipherpunk-verify are strictly READ-ONLY on application source code.',
      };
    }
  }

  return { allow: true };
}

module.exports = { evaluateGuard };

if (require.main === module) {
  (async () => {
    const input = await readInput();
    const res = evaluateGuard(
      String(input.tool_name || input.tool || ''),
      input.tool_input || input.input || {},
      { sessionId: input.session_id || input.sessionId || '', env: process.env }
    );
    if (!res.allow) {
      process.stdout.write(JSON.stringify({ decision: 'block', reason: res.reason }) + '\n');
    }
  })().finally(() => process.exit(0));
}
