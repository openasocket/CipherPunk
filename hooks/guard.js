'use strict';
// PreToolUse Security Guard for CipherPunk (hooks/guard.js).
// Unconditionally enforces Crew Universe §4.5 safety invariants (even in standby):
//  1. Fail-closed protection of .ai-audit/** (manifest + arbitrary files).
//  2. Single-owner protection of .crew.json and all static + dynamic sibling .<peer>.json stores
//     loaded from $CREW_CONFIG_DIR/registry/personas/*.json across Write, Edit, MultiEdit, apply_patch,
//     and mutating Bash/shell commands (while allowing read-only shell commands like `cat`).
//  3. Multi-view RT-GATE-01 censorship on .cipherpunk.json and .rainmaker-inbox.jsonl (raw, stripped,
//     JSON \uXXXX/\xXX-unescaped, URL-decoded, NFKC+homoglyph-folded, Base64-decoded) without ever
//     echoing raw decoded secrets or local paths in deny reasons.
//  4. Read-only fence on application source code during /cipherpunk-audit & /cipherpunk-verify.

const fs = require('fs');
const path = require('path');
const { resolveActivation } = require('./activation');
const { getDynamicPeerStoreFiles } = require('./ensemble');
const { readInput, emitDeny } = require('./lib');
const { assertNoAncestorSymlinks, assertNotSymlinkIfExists } = require('../lib/fs-safe');
const { stripControlAndBidi, unescapeJsonAndHex, checkCrewStoreJson, findSensitiveMatch } = require('../lib/censor');

const WRITE_TOOLS = new Set([
  'write', 'edit', 'multiedit', 'multi_edit', 'strreplace', 'notebookedit', 'notebook_edit',
  'apply_patch', 'patch_file', 'patch', 'write_file', 'edit_file', 'create_file',
  'search_replace', 'delete_file', 'remove_file', 'rename_file', 'move_file',
  'write_to_file', 'replace_file_content', 'multi_replace_file_content',
]);

const SHELL_TOOLS = new Set([
  'bash', 'shell', 'run_terminal_cmd', 'run_command', 'run_terminal_command',
  'terminal', 'exec_command', 'shell_command',
]);

const PATH_INPUT_KEYS = [
  'file_path', 'filePath', 'path', 'Path', 'notebook_path', 'notebookPath',
  'target_file', 'TargetFile', 'source_path', 'dest_path', 'destination',
  'old_path', 'new_path', 'from', 'to',
];

const SHELL_WRAPPERS = new Set(['env', 'sudo', 'command', 'nohup', 'time', 'nice']);
const MUTATING_SHELL_BINS = new Set(['rm', 'mv', 'cp', 'touch', 'truncate', 'chmod', 'install', 'rsync']);

function getProtectedSiblingStoreSet(env = process.env) {
  const dyn = getDynamicPeerStoreFiles('cipherpunk', env);
  const set = new Set(['.crew.json', ...Object.values(dyn)]);
  set.delete('.cipherpunk.json');
  return set;
}

function safeDecodePathString(rawPath) {
  let s = stripControlAndBidi(String(rawPath || '')).trim();
  if (!s) return '';
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1);
  }
  if (s.includes('\\u') || s.includes('\\x') || s.includes('\\/')) {
    s = unescapeJsonAndHex(s);
  }
  if (s.includes('%')) {
    try {
      s = decodeURIComponent(s);
    } catch { /* retain raw */ }
  }
  return s;
}

function resolveTargetInfo(rawPath, cwd = process.cwd()) {
  const raw = String(rawPath || '');
  if (!raw.trim() || raw.includes('\0')) {
    return { valid: false, reason: '[CIPHERPUNK-CRYPTO] Refusing empty or NUL-containing target path.' };
  }
  const decoded = safeDecodePathString(raw);
  const canonRoot = fs.existsSync(cwd) ? fs.realpathSync(cwd) : path.resolve(cwd);
  const abs = path.isAbsolute(decoded) ? path.resolve(decoded) : path.resolve(canonRoot, decoded);
  const rel = path.relative(canonRoot, abs).split(path.sep).join('/');
  const relLower = rel.toLowerCase();
  const base = path.posix.basename(decoded.replace(/\\/g, '/'));
  const baseLower = base.toLowerCase();
  const normPosix = decoded.replace(/\\/g, '/').toLowerCase();
  return { valid: true, canonRoot, abs, rel, relLower, base, baseLower, normPosix };
}

function classifyProtectedTarget(rawPath, cwd = process.cwd(), env = process.env) {
  const info = resolveTargetInfo(rawPath, cwd);
  if (!info.valid) {
    return { kind: 'invalid', allowed: false, reason: info.reason, info };
  }

  const { canonRoot, abs, rel, relLower, base, baseLower, normPosix } = info;
  const insideRepo = !rel.startsWith('..') && !path.isAbsolute(rel);

  // 1. Fail-closed .ai-audit/** protection (manifest + arbitrary unlisted files)
  if (
    relLower === '.ai-audit' ||
    relLower.startsWith('.ai-audit/') ||
    /(?:^|\/)\.ai-audit(?:\/|$)/i.test(normPosix)
  ) {
    return {
      kind: 'protected-ai-audit',
      allowed: false,
      reason: '[CIPHERPUNK-CRYPTO] Refusing write to protected .ai-audit provenance path (fail-closed §4.5 invariant).',
      info,
    };
  }

  // 2. Single-owner .crew.json & static + dynamic sibling .<peer>.json store protection
  const siblingStores = getProtectedSiblingStoreSet(env);
  const siblingStoresLower = new Set([...siblingStores].map((s) => s.toLowerCase()));
  if (
    siblingStoresLower.has(relLower) ||
    siblingStoresLower.has(baseLower)
  ) {
    return {
      kind: 'sibling-store',
      allowed: false,
      reason: `[CIPHERPUNK-CRYPTO] Refusing write to protected Crew/sibling store "${base}" (single-owner §4.5 boundary).`,
      info,
    };
  }

  // 3. Symlink escape check for targets inside repo (prevents symlink pointing to .ai-audit or sibling store)
  if (insideRepo) {
    try {
      assertNoAncestorSymlinks(abs, 'write target', canonRoot);
      assertNotSymlinkIfExists(abs, 'write target');
    } catch {
      return {
        kind: 'symlink-escape',
        allowed: false,
        reason: `[CIPHERPUNK-CRYPTO] Refusing symlink write target "${base}" (fail-closed §4.5 invariant).`,
        info,
      };
    }
  }

  // 4. Own Tier-1 store (.cipherpunk.json) and inbox (.rainmaker-inbox.jsonl)
  if (relLower === '.cipherpunk.json' || baseLower === '.cipherpunk.json') {
    return { kind: 'own-store', allowed: true, info };
  }
  if (relLower === '.rainmaker-inbox.jsonl' || baseLower === '.rainmaker-inbox.jsonl') {
    return { kind: 'rainmaker-inbox', allowed: true, info };
  }

  return { kind: 'regular', allowed: true, info };
}

function validateTier1Payload(kind, content) {
  if (typeof content !== 'string') return null;
  if (kind === 'own-store') {
    const err = checkCrewStoreJson(content);
    if (err) return `[CIPHERPUNK-CRYPTO] Blocked .cipherpunk.json write (RT-GATE-01): ${err}.`;
    return null;
  }
  if (kind === 'rainmaker-inbox') {
    if (content.includes('\r')) {
      return '[CIPHERPUNK-CRYPTO] Blocked .rainmaker-inbox.jsonl write: LF-only line endings required.';
    }
    const lines = content.split('\n').filter((l) => l.trim().length > 0);
    for (const line of lines) {
      if (Buffer.byteLength(`${line}\n`, 'utf8') >= 4096) {
        return '[CIPHERPUNK-CRYPTO] Blocked .rainmaker-inbox.jsonl write: line exceeds 4096-byte cap.';
      }
      const hit = findSensitiveMatch(line);
      if (hit) {
        return `[CIPHERPUNK-CRYPTO] Blocked .rainmaker-inbox.jsonl write (RT-GATE-01): detected forbidden ${hit.kind} (${hit.view}).`;
      }
    }
  }
  return null;
}

function extractApplyPatchPaths(patchText) {
  const paths = [];
  const re = /^\*\*\*\s+(?:Update|Add|Delete|Move to)\s+File:\s*(.+)$/gm;
  let m;
  while ((m = re.exec(String(patchText || ''))) !== null) {
    const p = m[1].trim();
    if (p) paths.push(p);
  }
  return paths;
}

function collectWritePayloads(toolInput) {
  const payloads = [];
  if (toolInput.content !== undefined) payloads.push(String(toolInput.content));
  if (toolInput.CodeContent !== undefined) payloads.push(String(toolInput.CodeContent));
  if (toolInput.ReplacementContent !== undefined) payloads.push(String(toolInput.ReplacementContent));
  if (toolInput.new_string !== undefined) payloads.push(String(toolInput.new_string));
  if (toolInput.newString !== undefined) payloads.push(String(toolInput.newString));
  if (toolInput.Replacement !== undefined) payloads.push(String(toolInput.Replacement));
  if (toolInput.patch !== undefined) payloads.push(String(toolInput.patch));
  if (toolInput.input !== undefined) payloads.push(String(toolInput.input));
  if (Array.isArray(toolInput.edits)) {
    for (const e of toolInput.edits) {
      if (!e || typeof e !== 'object') continue;
      if (e.new_string !== undefined) payloads.push(String(e.new_string));
      if (e.newString !== undefined) payloads.push(String(e.newString));
      if (e.Replacement !== undefined) payloads.push(String(e.Replacement));
      if (e.ReplacementContent !== undefined) payloads.push(String(e.ReplacementContent));
    }
  }
  if (Array.isArray(toolInput.ReplacementChunks)) {
    for (const c of toolInput.ReplacementChunks) {
      if (c && c.ReplacementContent !== undefined) payloads.push(String(c.ReplacementContent));
    }
  }
  return payloads;
}

function splitShellSubcommands(cmd) {
  return String(cmd || '').split(/(?:&&|\|\||;|(?<!>)\||\n)/).map((s) => s.trim()).filter(Boolean);
}

function tokenizeShellSegment(segment) {
  const tokens = [];
  const re = /"((?:\\.|[^"\\])*)"|'([^']*)'|([^\s]+)/g;
  let m;
  while ((m = re.exec(segment)) !== null) {
    tokens.push(m[1] !== undefined ? m[1] : (m[2] !== undefined ? m[2] : m[3]));
  }
  return tokens;
}

function dequoteShellCommand(cmd) {
  return String(cmd || '').replace(/\\(?=[/:.@])/g, '').replace(/['"`]/g, '');
}

function findCommandBinaryIndex(tokens) {
  let idx = 0;
  while (idx < tokens.length) {
    const t = tokens[idx];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) {
      idx += 1;
      continue;
    }
    const base = path.posix.basename(t).toLowerCase();
    if (SHELL_WRAPPERS.has(base)) {
      idx += 1;
      while (idx < tokens.length && tokens[idx].startsWith('-')) {
        const flag = tokens[idx];
        idx += 1;
        if (
          (base === 'env' && (flag === '-u' || flag === '--unset' || flag === '-C')) ||
          (base === 'sudo' && (flag === '-u' || flag === '-g')) ||
          (base === 'nice' && flag === '-n')
        ) {
          idx += 1;
        }
      }
      continue;
    }
    break;
  }
  return idx;
}

function mentionsProtectedStore(text, siblingStoresLower) {
  const lower = dequoteShellCommand(text).toLowerCase();
  if (/(?:^|[\s/'"])\.ai-audit(?:\/|[\s'"]|$)/.test(lower)) return '.ai-audit/**';
  for (const st of siblingStoresLower) {
    if (lower.includes(st)) return st;
  }
  return null;
}

function checkShellCommand(command, cwd = process.cwd(), env = process.env, readonly = false) {
  const cmd = String(command || '');
  if (!cmd.trim()) return null;

  const siblingStoresLower = new Set([...getProtectedSiblingStoreSet(env)].map((s) => s.toLowerCase()));
  const subcommands = splitShellSubcommands(cmd);
  let effectiveCwd = cwd;

  const checkTargetAllowed = (target) => {
    if (!target || target === '/dev/null' || target.startsWith('&')) return null;
    const cls = classifyProtectedTarget(target, effectiveCwd, env);
    if (!cls.allowed) return cls.reason;
    if (readonly) {
      const norm = cls.info.relLower;
      const isLocalArtifact = norm === '.local' || norm.startsWith('.local/') || cls.kind === 'own-store';
      if (!isLocalArtifact) {
        return '[CIPHERPUNK-CRYPTO] /cipherpunk-audit and /cipherpunk-verify are strictly READ-ONLY on application source code.';
      }
    }
    return null;
  };

  for (const sub of subcommands) {
    const cdMatch = sub.match(/^cd\s+["']?([^\s"'&;|]+)["']?$/);
    if (cdMatch) {
      effectiveCwd = path.resolve(effectiveCwd, cdMatch[1]);
      continue;
    }

    // 1. Redirections: >, >>, >|, <>, 1>, 2>>, &>
    const redirMatches = [...sub.matchAll(/(?:^|[\s])(?:[0-9&]?(?:>>|>\|?|<>))\s*["']?([^\s"'|;&>]+)["']?/g)];
    for (const m of redirMatches) {
      const target = m[1];
      if (!target || target === '/dev/null' || target.startsWith('&')) continue;
      if (/[$`]/.test(target)) {
        const hit = mentionsProtectedStore(sub, siblingStoresLower);
        if (hit || readonly) {
          return `[CIPHERPUNK-CRYPTO] Refusing dynamic shell redirection targeting protected path (${hit || 'read-only scope'}).`;
        }
        continue;
      }
      const err = checkTargetAllowed(target);
      if (err) return err;
    }

    // 2. In-place editors, symlinks, dd of=, sponge, and inline script writers targeting protected stores
    const protectedHit = mentionsProtectedStore(sub, siblingStoresLower);
    const sedIdx = sub.search(/\bsed\b/);
    const perlIdx = sub.search(/\bperl\b/);
    if (
      (sedIdx >= 0 && /(?:\s-[a-zA-Z]*i|--in-place\b)/.test(sub.slice(sedIdx))) ||
      (perlIdx >= 0 && /\s-[a-zA-Z]*i/.test(sub.slice(perlIdx)))
    ) {
      if (protectedHit) {
        return `[CIPHERPUNK-CRYPTO] Refusing in-place shell edit targeting protected store "${protectedHit}".`;
      }
      if (readonly) {
        return '[CIPHERPUNK-CRYPTO] /cipherpunk-audit and /cipherpunk-verify block in-place shell edits.';
      }
    }
    const ddIdx = sub.search(/\bdd\s/);
    if (/\b(?:ln|sponge)\b/.test(sub) || (ddIdx >= 0 && /\bof=/.test(sub.slice(ddIdx)))) {
      if (protectedHit) {
        return `[CIPHERPUNK-CRYPTO] Refusing shell mutation targeting protected store "${protectedHit}".`;
      }
      if (readonly) {
        return '[CIPHERPUNK-CRYPTO] /cipherpunk-audit and /cipherpunk-verify block shell file mutations.';
      }
    }
    const hasInlineWriteOpen = (() => {
      const lower = sub.toLowerCase();
      let pos = 0;
      while ((pos = lower.indexOf('open(', pos)) !== -1) {
        const closeIdx = lower.indexOf(')', pos + 5);
        const end = closeIdx === -1 ? Math.min(lower.length, pos + 261) : Math.min(closeIdx, pos + 261);
        if (/['"][wa+]/.test(lower.slice(pos + 5, end))) return true;
        pos = closeIdx === -1 ? end : closeIdx + 1;
      }
      return false;
    })();
    if (
      /\b(?:node\s+(?:-e|--eval)\b|python3?\s+-c\b|ruby\s+-e\b|perl\s+-e\b)/.test(sub) &&
      (hasInlineWriteOpen || /(?:writeFile(?:Sync)?|appendFile(?:Sync)?|createWriteStream|copyFile(?:Sync)?|cpSync|truncate(?:Sync)?|fs\.(?:rm|unlink|rename|chmod|mkdir)(?:Sync)?|os\.(?:remove|unlink|rename|chmod)|pathlib\b|shutil\b|write_text\b|write_bytes\b)/i.test(sub))
    ) {
      if (protectedHit) {
        return `[CIPHERPUNK-CRYPTO] Refusing inline script file mutation targeting protected store "${protectedHit}".`;
      }
      if (readonly) {
        return '[CIPHERPUNK-CRYPTO] /cipherpunk-audit and /cipherpunk-verify block inline script file mutations.';
      }
    }

    // 3. Tokenized command operand checks (tee, rm, mv, cp, touch, truncate, chmod, install, rsync)
    const strippedSub = sub.replace(/(?:^|[\s])(?:[0-9&]?(?:>>|>\|?|<>))\s*["']?[^\s"'|;&>]+["']?/g, ' ').trim();
    const rawTokens = tokenizeShellSegment(strippedSub);
    if (rawTokens.length === 0) continue;

    const binIdx = findCommandBinaryIndex(rawTokens);
    if (binIdx >= rawTokens.length) continue;

    const bin = path.posix.basename(rawTokens[binIdx]).toLowerCase();
    const args = rawTokens.slice(binIdx + 1);

    if (bin === 'tee') {
      for (const a of args) {
        if (!a || a === '-' || a.startsWith('-') || a === '/dev/null') continue;
        const err = checkTargetAllowed(a);
        if (err) return err;
      }
      continue;
    }

    if (MUTATING_SHELL_BINS.has(bin)) {
      const operands = [];
      let explicitDestDir = null;
      let skipNext = false;
      for (let i = 0; i < args.length; i += 1) {
        const tok = args[i];
        if (skipNext) {
          skipNext = false;
          continue;
        }
        if (tok === '--') {
          operands.push(...args.slice(i + 1));
          break;
        }
        if ((bin === 'cp' || bin === 'mv' || bin === 'install') && (tok === '-t' || tok === '--target-directory')) {
          if (i + 1 < args.length) {
            explicitDestDir = args[i + 1];
            skipNext = true;
          }
          continue;
        }
        if ((bin === 'cp' || bin === 'mv' || bin === 'install') && tok.startsWith('--target-directory=')) {
          explicitDestDir = tok.slice('--target-directory='.length);
          continue;
        }
        if (bin === 'truncate' && (tok === '-s' || tok === '--size' || tok === '-r' || tok === '--reference')) {
          skipNext = true;
          continue;
        }
        if (bin === 'install' && (tok === '-m' || tok === '-o' || tok === '-g' || tok === '-S')) {
          skipNext = true;
          continue;
        }
        if (bin === 'touch' && (tok === '-t' || tok === '-d' || tok === '-r' || tok === '--date' || tok === '--reference')) {
          skipNext = true;
          continue;
        }
        if (tok.startsWith('-')) continue;
        operands.push(tok);
      }

      let targetsToCheck = [];
      if (bin === 'chmod') {
        targetsToCheck = operands.slice(1);
      } else if (bin === 'cp' || bin === 'install' || bin === 'rsync') {
        if (explicitDestDir) targetsToCheck = [explicitDestDir];
        else if (operands.length >= 2) targetsToCheck = [operands[operands.length - 1]];
        else targetsToCheck = operands;
      } else {
        targetsToCheck = explicitDestDir ? [...operands, explicitDestDir] : operands;
      }

      for (const target of targetsToCheck) {
        const err = checkTargetAllowed(target);
        if (err) return err;
      }
    }
  }

  return null;
}

function evaluateGuard(toolName, toolInput = {}, options = {}) {
  const cwd = options.cwd || process.cwd();
  const env = options.env || process.env;
  const sessionId = options.sessionId || '';
  const act = resolveActivation('cipherpunk', sessionId, env);
  const toolLower = String(toolName || '').trim().toLowerCase();

  if (WRITE_TOOLS.has(toolLower)) {
    const targetPaths = [];
    for (const key of PATH_INPUT_KEYS) {
      if (toolInput && toolInput[key]) targetPaths.push(toolInput[key]);
    }
    if (toolLower === 'apply_patch' || toolLower === 'patch_file' || toolLower === 'patch') {
      const patchText = (toolInput && (toolInput.input || toolInput.patch)) || '';
      targetPaths.push(...extractApplyPatchPaths(patchText));
    }

    const payloads = collectWritePayloads(toolInput || {});

    for (const tp of targetPaths) {
      const cls = classifyProtectedTarget(tp, cwd, env);
      if (!cls.allowed) {
        return { allow: false, kind: cls.kind, reason: cls.reason };
      }

      if (cls.kind === 'own-store' || cls.kind === 'rainmaker-inbox') {
        for (const body of payloads) {
          const censorErr = validateTier1Payload(cls.kind, body);
          if (censorErr) {
            return { allow: false, kind: 'censorship', reason: censorErr };
          }
        }
      }

      if (act.active && act.readonly) {
        const norm = cls.info.relLower;
        const isLocalArtifact =
          norm === '.local' ||
          norm.startsWith('.local/') ||
          norm.includes('/.local/') ||
          cls.kind === 'own-store';
        if (!isLocalArtifact) {
          return {
            allow: false,
            kind: 'readonly-source',
            reason: '[CIPHERPUNK-CRYPTO] /cipherpunk-audit and /cipherpunk-verify are strictly READ-ONLY on application source code.',
          };
        }
      }
    }

    return { allow: true };
  }

  if (SHELL_TOOLS.has(toolLower)) {
    const command = String((toolInput && (toolInput.command || toolInput.cmd)) || '');
    const shellErr = checkShellCommand(command, cwd, env, Boolean(act.active && act.readonly));
    if (shellErr) {
      return { allow: false, kind: 'shell-mutation', reason: shellErr };
    }
    return { allow: true };
  }

  return { allow: true };
}

module.exports = {
  WRITE_TOOLS,
  SHELL_TOOLS,
  getProtectedSiblingStoreSet,
  classifyProtectedTarget,
  validateTier1Payload,
  checkShellCommand,
  evaluateGuard,
};

if (require.main === module) {
  (async () => {
    const input = await readInput(1000, { failClosed: true });
    if (input._parseError) {
      emitDeny(`[CIPHERPUNK-CRYPTO] Fail-closed guard denied malformed PreToolUse payload: ${input._parseError}`);
      return;
    }
    const res = evaluateGuard(
      String(input.tool_name || input.tool || ''),
      input.tool_input || input.input || {},
      {
        cwd: input.cwd || process.cwd(),
        sessionId: input.session_id || input.sessionId || '',
        env: process.env,
      }
    );
    if (!res.allow) {
      emitDeny(res.reason);
    }
  })().finally(() => process.exit(0));
}
