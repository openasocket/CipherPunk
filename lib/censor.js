'use strict';
// Multi-view RT-GATE-01 censorship, control/bidi neutralization, secret redaction,
// and deterministic JSON canonicalization for CipherPunk.

const net = require('net');

const CONTROL_AND_BIDI_RE = /[\x00-\x1f\x7f\u00AD\u034F\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\u2800\u3164\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}]/gu;
const REDACT_CONTROL_AND_BIDI_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u00AD\u034F\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\u2800\u3164\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}]/gu;
const UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;

const HOMOGLYPH_MAP = Object.freeze({
  '\u0430': 'a', '\u0410': 'A', '\u03b1': 'a', '\u0391': 'A',
  '\u0435': 'e', '\u0415': 'E', '\u03b5': 'e', '\u0395': 'E',
  '\u043e': 'o', '\u041e': 'O', '\u03bf': 'o', '\u039f': 'O',
  '\u0440': 'p', '\u0420': 'P', '\u03c1': 'p', '\u03a1': 'P',
  '\u0441': 'c', '\u0421': 'C', '\u0443': 'y', '\u0423': 'Y',
  '\u0445': 'x', '\u0425': 'X', '\u03c7': 'x', '\u03a7': 'X',
  '\u0456': 'i', '\u0406': 'I', '\u03b9': 'i', '\u0399': 'I',
  '\u0455': 's', '\u0405': 'S', '\u04bb': 'h', '\u041d': 'H',
  '\u041c': 'M', '\u0422': 'T', '\u0412': 'B', '\u041a': 'K',
  '\u2044': '/', '\u2215': '/',
});

const SENSITIVE_PATTERNS = Object.freeze([
  { kind: 'url', re: /(?:https?|ftps?|ssh|wss?|file|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?):\/\/[^\s"'<>]+/i },
  { kind: 'localhost-port', re: /\blocalhost:\d{2,5}\b/i },
  { kind: 'ipv4', re: /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/ },
  { kind: 'ipv4-obfuscated', re: /\b(?:0x[0-9a-f]{8}|0[0-7]{1,3}\.(?:[0-9]{1,3}\.){2}[0-9]{1,3}|[0-9]{1,3}\.0[0-7]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|[0-9]{1,3}\.[0-9]{1,3}\.0[0-7]{1,3}\.[0-9]{1,3}|[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.0[0-7]{1,3})\b/i },
  { kind: 'email', re: /(?<![A-Za-z0-9_.+-])[\w.+-]+@[\w-]+\.[\w.-]+\b/ },
  { kind: 'internal-host', re: /(?<![A-Za-z0-9_-])[\w-]+\.(?:internal|corp|local|lan|intranet|amazonaws\.com|rds\.amazonaws\.com|svc\.cluster\.local)\b/i },
  { kind: 'local-path', re: /(?<![A-Za-z0-9_.\-/])(?:\/{1,3}(?:Users|home|private|var|tmp|Volumes|etc|root|opt|srv|mnt|proc|Library|Applications)\/\S+|~\/[^\s"'<>]+)/ },
  { kind: 'win-path', re: /(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s"'<>]+/ },
  { kind: 'unc-path', re: /\\\\[A-Za-z0-9_.-]+\\[A-Za-z0-9_.$ -]+/ },
  { kind: 'private-key', re: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/ },
  { kind: 'secret-aws', re: /\b(?:AKIA|ASIA)(?![A-Z0-9]*EXAMPLE)[A-Z0-9]{16}\b|aws_secret_access_key\s*[:=]\s*["']?[A-Za-z0-9/+=]{20,}/i },
  { kind: 'secret-github', re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
  { kind: 'secret-api', re: /\b(?:sk-(?:ant-|proj-|live-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_-]{20,}|whsec_[0-9A-Za-z_-]{20,}|(?:sk|rk|pk)_live_[0-9A-Za-z]{20,})\b/ },
  { kind: 'secret-jwt', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { kind: 'secret-auth-header', re: /\b(?:Authorization|Cookie|Set-Cookie|X-API-Key|X-Auth-Token)\s*:\s*\S+/i },
]);

const REDACTION_PATTERNS = Object.freeze([
  { re: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]{0,16384}?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/g, rep: '[REDACTED_PRIVATE_KEY]' },
  { re: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[^\r\n]*/g, rep: '[REDACTED_PRIVATE_KEY]' },
  { re: /(Authorization\s*:\s*)(?:Bearer|Basic|Token|Digest)\s+[^\r\n"']+/gi, rep: '$1[REDACTED_AUTH]' },
  { re: /((?:Set-)?Cookie\s*:\s*)[^\r\n]+/gi, rep: '$1[REDACTED_COOKIE]' },
  { re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, rep: '[REDACTED_JWT]' },
  { re: /\b(?:AKIA|ASIA)(?![A-Z0-9]*EXAMPLE)[A-Z0-9]{16}\b/g, rep: '[REDACTED_AWS_KEY]' },
  { re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, rep: '[REDACTED_GH_TOKEN]' },
  { re: /\bsk-(?:ant-|proj-|live-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/g, rep: '[REDACTED_API_KEY]' },
  { re: /\b(password|passwd|secret|private[_-]?key|api[_-]?key)(["']?\s*[:=]\s*)(?!\[REDACTED)(?:["'][^"'\r\n]{6,}["']|[^\s"'&,;}\]]{6,})/gi, rep: '$1$2[REDACTED]' },
]);

const MAX_B64_DECODED_BYTES = 32 * 1024;
const MAX_CENSOR_JSON_DEPTH = 32;
const MAX_CENSOR_STRINGS = 10000;

function stripControlAndBidi(input) {
  return String(input ?? '').replace(CONTROL_AND_BIDI_RE, '');
}

function foldHomoglyphsNfkc(input) {
  const nfkc = String(input ?? '').normalize('NFKC');
  let out = '';
  for (let i = 0; i < nfkc.length; i += 1) {
    const ch = nfkc[i];
    out += HOMOGLYPH_MAP[ch] || ch;
  }
  return out;
}

function unescapeJsonAndHex(input) {
  return String(input ?? '')
    .replace(/\\\//g, '/')
    .replace(/\\u([0-9a-fA-F]{4})/g, (_m, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\x([0-9a-fA-F]{2})/g, (_m, hex) => String.fromCharCode(parseInt(hex, 16)));
}

function safeUrlDecode(str) {
  const s = String(str ?? '');
  try {
    return decodeURIComponent(s);
  } catch {
    return s.replace(/(?:%[0-9a-fA-F]{2})+/g, (run) => {
      try {
        return decodeURIComponent(run);
      } catch {
        return run.replace(/%([0-9a-fA-F]{2})/g, (_m, hex) => String.fromCharCode(parseInt(hex, 16)));
      }
    });
  }
}

function decodeBase64Candidates(input, maxDepth = 2) {
  const decoded = [];
  const seenTokens = new Set();
  const queue = [{ text: String(input ?? ''), depth: 0 }];
  const b64Re = /[A-Za-z0-9+/_-]{16,}={0,2}/g;
  let totalDecodedBytes = 0;

  while (queue.length > 0 && totalDecodedBytes < MAX_B64_DECODED_BYTES) {
    const { text, depth } = queue.shift();
    if (depth >= maxDepth) continue;
    const matches = text.match(b64Re) || [];
    for (let idx = 0; idx < matches.length && totalDecodedBytes < MAX_B64_DECODED_BYTES; idx += 1) {
      const tok = matches[idx];
      if (tok.length > 2048 || tok.length % 4 === 1) continue;
      if (seenTokens.has(tok)) continue;
      seenTokens.add(tok);
      // Skip pure hex strings (commit SHAs, SHA-256 digests)
      if (/^[0-9a-f]+$/i.test(tok)) continue;
      try {
        const norm = tok.replace(/-/g, '+').replace(/_/g, '/');
        const buf = Buffer.from(norm, 'base64');
        if (buf.length < 6) continue;
        const str = buf.toString('utf8');
        let printable = 0;
        for (let i = 0; i < str.length; i += 1) {
          const c = str.charCodeAt(i);
          if (c >= 0x20 && c <= 0x7e) printable += 1;
        }
        if (str.length > 0 && printable / str.length >= 0.85) {
          totalDecodedBytes += buf.length;
          decoded.push(str);
          if (depth + 1 < maxDepth) queue.push({ text: str, depth: depth + 1 });
        }
      } catch { /* ignore */ }
    }
  }
  return decoded;
}

function buildMultiViews(text) {
  const s = String(text ?? '');
  const stripped = stripControlAndBidi(s);
  const unescaped = stripControlAndBidi(unescapeJsonAndHex(stripped));
  const url1 = stripControlAndBidi(safeUrlDecode(unescaped));
  const url2 = stripControlAndBidi(safeUrlDecode(url1));
  const nfkc = foldHomoglyphsNfkc(url2);
  const views = [
    { name: 'raw', text: s },
    { name: 'stripped', text: stripped },
    { name: 'unescaped', text: unescaped },
    { name: 'url-decoded', text: url2 },
    { name: 'nfkc-homoglyph', text: nfkc },
  ];
  const b64Parts = decodeBase64Candidates(url2, 2);
  for (let i = 0; i < b64Parts.length; i += 1) {
    const b64Clean = stripControlAndBidi(safeUrlDecode(unescapeJsonAndHex(stripControlAndBidi(b64Parts[i]))));
    views.push({ name: `base64[${i}]`, text: foldHomoglyphsNfkc(b64Clean) });
  }
  return views;
}

function findIpv6Token(text) {
  const re = /(?:^|[^A-Za-z0-9:_./])(\[?[0-9a-fA-F:.]{2,45}\]?)(?=$|[^A-Za-z0-9:_./])/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const raw = m[1];
    const bracketed = raw.startsWith('[') && raw.endsWith(']');
    const tok = bracketed ? raw.slice(1, -1) : raw.replace(/^\.+|\.+$/g, '');
    if (!tok.includes(':')) continue;
    const colonCount = (tok.match(/:/g) || []).length;
    if (colonCount < 2) continue;
    if (!net.isIPv6(tok)) continue;
    if (!bracketed && tok.includes('::') && !tok.startsWith('::')) {
      const groups = tok.split(':').filter(Boolean);
      if (groups.length <= 2 && !/\d/.test(tok)) continue;
      if (groups.length === 2 && !/^(?:fe[89ab][0-9a-f]|f[cd][0-9a-f]{2}|ff[0-9a-f]{2}|2[0-9a-f]{3}|1[0-9a-f]{3})$/i.test(groups[0])) continue;
    }
    return raw;
  }
  return null;
}

function findSensitiveMatch(text) {
  for (const view of buildMultiViews(text)) {
    for (const pat of SENSITIVE_PATTERNS) {
      if (pat.re.test(view.text)) {
        return { kind: pat.kind, view: view.name };
      }
    }
    if (findIpv6Token(view.text)) {
      return { kind: 'ipv6', view: view.name };
    }
  }
  return null;
}

function collectJsonStrings(value, out = [], depth = 0, state = null) {
  const ctx = state || { depthExceeded: false, limitExceeded: false, seen: new WeakSet() };
  if (!ctx.seen) ctx.seen = new WeakSet();
  if (depth > MAX_CENSOR_JSON_DEPTH) {
    ctx.depthExceeded = true;
    return out;
  }
  if (out.length >= MAX_CENSOR_STRINGS) {
    ctx.limitExceeded = true;
    return out;
  }
  if (value === null || value === undefined) return out;
  if (typeof value === 'string') {
    out.push(value);
    return out;
  }
  if (typeof value === 'object') {
    if (ctx.seen.has(value)) return out;
    ctx.seen.add(value);
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      collectJsonStrings(value[i], out, depth + 1, ctx);
      if (ctx.depthExceeded || ctx.limitExceeded) return out;
    }
    return out;
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      if (out.length >= MAX_CENSOR_STRINGS) {
        ctx.limitExceeded = true;
        return out;
      }
      out.push(k);
      collectJsonStrings(v, out, depth + 1, ctx);
      if (ctx.depthExceeded || ctx.limitExceeded) return out;
    }
  }
  return out;
}

function sanitizeText(input, maxLen = 160) {
  const cleaned = String(input ?? '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(CONTROL_AND_BIDI_RE, '')
    .replace(/\s{2,}/g, ' ')
    .trim();
  if (maxLen > 0 && cleaned.length > maxLen) {
    return cleaned.slice(0, maxLen).trimEnd();
  }
  return cleaned;
}

function redactEvidence(input) {
  let out = String(input ?? '').replace(REDACT_CONTROL_AND_BIDI_RE, '');
  let changed = false;
  for (const { re, rep } of REDACTION_PATTERNS) {
    const next = out.replace(re, rep);
    if (next !== out) {
      changed = true;
      out = next;
    }
  }
  return { text: out, redactionApplied: true, hadSecrets: changed };
}

function containsUuid(input) {
  for (const view of buildMultiViews(input)) {
    if (UUID_RE.test(view.text)) return true;
  }
  return false;
}

function checkCrewStoreJson(rawOrObj) {
  let raw = '';
  let parsed = null;
  if (typeof rawOrObj === 'string') {
    raw = rawOrObj;
    if (raw.includes('\0')) return 'contains NUL byte in Tier-1 store payload';
    const rawHit = findSensitiveMatch(raw);
    if (rawHit) {
      return `detected forbidden ${rawHit.kind} (${rawHit.view}) in Tier-1 store payload`;
    }
    try {
      parsed = JSON.parse(raw);
    } catch {
      return null; // Fragment / non-JSON text already scanned across all multi-views above
    }
  } else if (rawOrObj && typeof rawOrObj === 'object' && !Array.isArray(rawOrObj)) {
    parsed = rawOrObj;
    try {
      raw = JSON.stringify(parsed);
    } catch {
      return 'non-serializable JSON object';
    }
    const rawHit = findSensitiveMatch(raw);
    if (rawHit) {
      return `detected forbidden ${rawHit.kind} (${rawHit.view}) in Tier-1 store payload`;
    }
  } else {
    return 'Tier-1 store payload must be a JSON string or object';
  }

  if (parsed && typeof parsed === 'object') {
    const state = { depthExceeded: false };
    const strings = collectJsonStrings(parsed, [], 0, state);
    if (state.depthExceeded) {
      return `JSON nesting depth exceeds maximum (${MAX_CENSOR_JSON_DEPTH})`;
    }
    for (const val of strings) {
      const hit = findSensitiveMatch(val);
      if (hit) {
        return `detected forbidden ${hit.kind} (${hit.view}) in Tier-1 store payload`;
      }
    }
  }
  return null;
}

function canonicalJsonStringify(value, maxDepth = MAX_CENSOR_JSON_DEPTH, depth = 0, seen = new WeakSet()) {
  if (depth > maxDepth) {
    throw new Error(`JSON nesting depth exceeds maximum (${maxDepth})`);
  }
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (seen.has(value)) {
    throw new Error('Circular reference detected in canonicalJsonStringify');
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return `[${value.map((item) => canonicalJsonStringify(item, maxDepth, depth + 1, seen)).join(',')}]`;
    }
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts = [];
    for (const k of keys) {
      if (value[k] === undefined) continue;
      parts.push(`${JSON.stringify(k)}:${canonicalJsonStringify(value[k], maxDepth, depth + 1, seen)}`);
    }
    return `{${parts.join(',')}}`;
  } finally {
    seen.delete(value);
  }
}

module.exports = {
  stripControlAndBidi,
  foldHomoglyphsNfkc,
  unescapeJsonAndHex,
  decodeBase64Candidates,
  buildMultiViews,
  findSensitiveMatch,
  sanitizeText,
  redactEvidence,
  containsUuid,
  checkCrewStoreJson,
  canonicalJsonStringify,
};
