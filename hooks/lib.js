'use strict';
// Shared CipherPunk hook helpers (hooks/lib.js).

function readInput() {
  return new Promise((resolve) => {
    if (process.stdin.isTTY) return resolve({});
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
      if (data.length < 128 * 1024) data += chunk;
    });
    process.stdin.on('end', () => {
      try {
        resolve(data.trim() ? JSON.parse(data) : {});
      } catch {
        resolve({});
      }
    });
    process.stdin.on('error', () => resolve({}));
  });
}

function emitContext(hookEventName, additionalContext) {
  if (!additionalContext) return;
  const payload = {
    hookSpecificOutput: {
      hookEventName,
      additionalContext,
    },
  };
  process.stdout.write(JSON.stringify(payload) + '\n');
}

function rules(level = 'full', alterEgo = 'quint', readonly = false) {
  const name = alterEgo === 'quinn' ? 'Quantum Quinn' : 'Quantum Quint';
  const posture = readonly ? 'READ-ONLY (audit/verify)' : 'WRITE+READ (implement/migrate)';
  return [
    `[CIPHERPUNK-CRYPTO] Active as ${name} (level=${level}, posture=${posture}).`,
    'Gates: Agile & Audited | Hybrid & Verified | Cutover-Proven.',
    'Rules: Never roll custom crypto primitives; enforce {v,alg,kid} envelopes; keep /cipherpunk-audit & /cipherpunk-verify strictly read-only; never edit sibling .<peer>.json stores.',
  ].join('\n');
}

module.exports = {
  readInput,
  emitContext,
  rules,
};
