'use strict';
// Shared CipherPunk hook helpers (hooks/lib.js).

function readInput(timeoutMs = 1000, opts = {}) {
  const failClosed = Boolean(opts && opts.failClosed);
  return new Promise((resolve) => {
    if (process.stdin.isTTY) return resolve({});
    let data = '';
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(val);
    };
    const timer = setTimeout(() => {
      finish(failClosed ? { _parseError: 'stdin timeout' } : {});
    }, timeoutMs);
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
      if (data.length < 256 * 1024) data += chunk;
    });
    process.stdin.on('end', () => {
      const trimmed = data.trim();
      if (!trimmed) return finish({});
      try {
        const parsed = JSON.parse(trimmed);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return finish(failClosed ? { _parseError: 'JSON payload must be an object' } : {});
        }
        finish(parsed);
      } catch (err) {
        finish(failClosed ? { _parseError: err.message || 'invalid JSON' } : {});
      }
    });
    process.stdin.on('error', (err) => {
      finish(failClosed ? { _parseError: (err && err.message) || 'stdin error' } : {});
    });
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

function emitDeny(reason) {
  const payload = {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: String(reason || '[CIPHERPUNK-CRYPTO] Denied by CipherPunk security guard.'),
    },
  };
  process.stdout.write(JSON.stringify(payload) + '\n');
}

function rules(level = 'full', alterEgo = 'quint', readonly = false, reportVerbosity = 'high-med') {
  const name = alterEgo === 'quinn' ? 'Quantum Quinn' : 'Quantum Quint';
  const posture = readonly ? 'READ-ONLY (audit/verify)' : 'WRITE+READ (implement/migrate)';
  return [
    `[CIPHERPUNK-CRYPTO] Active as ${name} (level=${level}, posture=${posture}, verbosity=${reportVerbosity}).`,
    'Gates: Agile & Audited | Hybrid & Verified | Cutover-Proven.',
    'Rules: Never roll custom crypto primitives; enforce {v,alg,kid} envelopes; keep /cipherpunk-audit & /cipherpunk-verify strictly read-only; never edit .ai-audit/**, .crew.json, or sibling .<peer>.json stores.',
  ].join('\n');
}

module.exports = {
  readInput,
  emitContext,
  emitDeny,
  rules,
};
