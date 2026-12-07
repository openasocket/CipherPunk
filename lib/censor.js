'use strict';
// RT-GATE-01 censorship, control/bidi neutralization, secret redaction,
// and deterministic JSON canonicalization for CipherPunk.

const CONTROL_AND_BIDI_RE = /[\x00-\x1f\x7f\u00AD\u034F\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\u2800\u3164\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}]/gu;
const REDACT_CONTROL_AND_BIDI_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u00AD\u034F\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\u2800\u3164\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}]/gu;
const UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;

const SENSITIVE_PATTERNS = Object.freeze([
  { kind: 'url', re: /(?:https?|ftps?|ssh|wss?|file|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?):\/\/[^\s"'<>]+/i },
  { kind: 'localhost-port', re: /\blocalhost:\d{2,5}\b/i },
  { kind: 'ipv4', re: /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/ },
  { kind: 'email', re: /\b[\w.+-]+@[\w-]+\.[\w.-]+\b/ },
  { kind: 'internal-host', re: /\b[\w-]+\.(?:internal|corp|local|lan|intranet|amazonaws\.com|rds\.amazonaws\.com|svc\.cluster\.local)\b/i },
  { kind: 'local-path', re: /(?<![A-Za-z0-9_.-])(?:\/{1,}(?:Users|home|private|var|tmp|Volumes|etc|root|opt|srv|mnt|proc|Library|Applications)\/\S+|~\/[^\s"'<>]+)/ },
  { kind: 'win-path', re: /(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s"'<>]+/ },
  { kind: 'private-key', re: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/ },
  { kind: 'secret-aws', re: /\b(?:AKIA|ASIA)(?![A-Z0-9]*EXAMPLE)[A-Z0-9]{16}\b/ },
  { kind: 'secret-github', re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
  { kind: 'secret-jwt', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
]);

const REDACTION_PATTERNS = Object.freeze([
  { re: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/g, rep: '[REDACTED_PRIVATE_KEY]' },
  { re: /(Authorization\s*:\s*)(?:Bearer|Basic|Token|Digest)\s+[^\r\n"']+/gi, rep: '$1[REDACTED_AUTH]' },
  { re: /((?:Set-)?Cookie\s*:\s*)[^\r\n]+/gi, rep: '$1[REDACTED_COOKIE]' },
  { re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, rep: '[REDACTED_JWT]' },
  { re: /\b(?:AKIA|ASIA)(?![A-Z0-9]*EXAMPLE)[A-Z0-9]{16}\b/g, rep: '[REDACTED_AWS_KEY]' },
  { re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, rep: '[REDACTED_GH_TOKEN]' },
  { re: /\b(password|passwd|secret|private[_-]?key|api[_-]?key)(["']?\s*[:=]\s*)(?!\[REDACTED)(?:["'][^"'\r\n]{6,}["']|[^\s"'&,;}\]]{6,})/gi, rep: '$1$2[REDACTED]' },
]);

function stripControlAndBidi(input) {
  return String(input ?? '').replace(CONTROL_AND_BIDI_RE, '');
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
  return UUID_RE.test(String(input ?? ''));
}

function checkCrewStoreJson(rawOrObj) {
  const text = typeof rawOrObj === 'string' ? rawOrObj : JSON.stringify(rawOrObj ?? {});
  const views = [text, text.normalize('NFKC')];
  for (const view of views) {
    for (const pat of SENSITIVE_PATTERNS) {
      if (pat.re.test(view)) {
        return `detected forbidden ${pat.kind} in Tier-1 store payload`;
      }
    }
  }
  return null;
}

function canonicalJsonStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJsonStringify(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const parts = [];
  for (const k of keys) {
    if (value[k] === undefined) continue;
    parts.push(`${JSON.stringify(k)}:${canonicalJsonStringify(value[k])}`);
  }
  return `{${parts.join(',')}}`;
}

module.exports = {
  stripControlAndBidi,
  sanitizeText,
  redactEvidence,
  containsUuid,
  checkCrewStoreJson,
  canonicalJsonStringify,
};
