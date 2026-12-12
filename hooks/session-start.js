'use strict';
// SessionStart hook for CipherPunk (hooks/session-start.js).
// - Solo workspace: emits compact valid JSON hookSpecificOutput (well under <= 1,100 token budget).
// - Multi-peer Crew Ensemble: leader emits compact roster index; non-leader defers (0 bytes) until invoked.
// - Explicitly disabled (/cipherpunk off, CIPHERPUNK_LEVEL=off, or CREW_STANDBY=1): emits 0 bytes.

const { resolveActivation } = require('./activation');
const { detectCrewEnsemble, shouldDeferSessionStart, formatEnsembleRosterIndex } = require('./ensemble');
const { readInput, emitContext, rules } = require('./lib');
const { maybeSpawnBackgroundUpdateCheck } = require('../lib/auto-update');

function triggerSoloAutoUpdate(env, autoUpdateOpts) {
  try {
    maybeSpawnBackgroundUpdateCheck({
      env,
      ...(autoUpdateOpts && typeof autoUpdateOpts === 'object' ? autoUpdateOpts : {}),
    });
  } catch {
    // Non-blocking, fail-safe: never disrupt SessionStart or emit stdout bytes
  }
}

function handleSessionStart(input = {}, env = process.env, options = {}) {
  const safeInput = input || {};
  const safeEnv = env || process.env;
  const sid = safeInput.session_id || safeInput.sessionId || '';
  const cwd = safeInput.cwd || process.cwd();
  const autoUpdateOpts = options && typeof options === 'object' ? options.autoUpdate : null;

  if (String(safeEnv.CREW_STANDBY || '').trim() === '1') {
    triggerSoloAutoUpdate(safeEnv, autoUpdateOpts);
    return '';
  }

  const act = resolveActivation('cipherpunk', sid, safeEnv);
  if (act.mode === 'off') return '';

  triggerSoloAutoUpdate(safeEnv, autoUpdateOpts);

  const ensembleInfo = detectCrewEnsemble('cipherpunk', cwd, safeEnv);

  if (act.active) {
    if (act.mode === 'crew') {
      if (ensembleInfo.isEnsembleLeader || ensembleInfo.installedPeers.length <= 1) {
        return formatEnsembleRosterIndex(ensembleInfo);
      }
      return '';
    }
    return rules(act.level, act.persona || 'quint', act.readonly, act.reportVerbosity);
  }

  // Multi-peer ensemble default: leader emits compact roster; non-leader defers (0 bytes)
  if (shouldDeferSessionStart(ensembleInfo, safeEnv)) {
    if (ensembleInfo.isEnsembleLeader) {
      return formatEnsembleRosterIndex(ensembleInfo);
    }
    return '';
  }

  // Solo baseline: emit compact context within <= 1,100 token solo budget
  return rules('full', act.persona || 'quint', false, act.reportVerbosity);
}

module.exports = { handleSessionStart };

if (require.main === module) {
  (async () => {
    const input = await readInput();
    const text = handleSessionStart(input, process.env);
    if (text) emitContext('SessionStart', text);
  })().finally(() => process.exit(0));
}
