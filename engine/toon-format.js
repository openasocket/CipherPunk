'use strict';
// Zero-Dependency Encode-Only TOON (Token-Oriented Object Notation) Serializer
// & Axis A Payload Capper (engine/toon-format.js).
// Mirrors CrewFlashMob/lib/toon-format.js and docs/TOON-FORMAT-CONTRACT.md.
// Pure Node.js >= 18 stdlib only.

const MAX_TOON_OUTPUT_BYTES = 8192;
const DEFAULT_FEED_TOON_MAX_BYTES = 4096;
const MAX_TOON_DEPTH = 16;
const MIN_CAP_TOON_BYTES = 64;
const MAX_INDENT_SPACES = 8;

const VALID_OUTPUT_FORMATS = Object.freeze(['json', 'toon']);
const VALID_OUTPUT_FORMAT_SET = new Set(VALID_OUTPUT_FORMATS);
const VALID_TOON_DELIMITERS = Object.freeze([',', '\t', '|']);
const VALID_DELIMITER_SET = new Set(VALID_TOON_DELIMITERS);
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const RESERVED_SCALAR_LITERALS = new Set([
  'true', 'false', 'null', 'NaN', 'Infinity', '-Infinity', '+Infinity',
]);
const CORE_ENVELOPE_IDENTITY_KEYS = Object.freeze([
  'schema', 'schemaVersion', 'ok', 'name', 'stage', 'slice', 'handle', 'id', 'persona', 'mode',
]);

const MIN_SAFE_BIGINT = BigInt(Number.MIN_SAFE_INTEGER);
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const HTML_COMMENT_OPEN = '<!' + '--';
const HTML_COMMENT_CLOSE = '--' + '>';
const HTML_COMMENT_OPEN_SAFE = '<!- -';
const HTML_COMMENT_CLOSE_SAFE = '- ->';

const DEFAULT_TOON_OPTIONS = Object.freeze({
  indent: 2,
  delimiter: ',',
  safeBoardMarkers: true,
  maxDepth: MAX_TOON_DEPTH,
  minTabularRows: 2,
});

class ToonFormatError extends Error {
  constructor(code, message, details = {}) {
    const msg = String(message || '');
    super(msg.startsWith(`[${code}]`) ? msg : `[${code}] ${msg}`);
    this.name = 'ToonFormatError';
    this.code = code;
    this.details = details;
  }
}

function validateMinTabularRows(raw) {
  const val = raw === undefined ? 2 : raw;
  if (!Number.isInteger(val) || val < 1) {
    throw new ToonFormatError('INVALID_MIN_TABULAR_ROWS', `minTabularRows must be an integer >= 1, got '${String(val)}'`);
  }
  return val;
}

function normalizeToonOptions(raw) {
  if (raw === undefined || raw === null) return DEFAULT_TOON_OPTIONS;
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new ToonFormatError('INVALID_OPTIONS', 'TOON options must be a plain object');
  }
  const indent = raw.indent === undefined ? 2 : raw.indent;
  if (!Number.isInteger(indent) || indent < 1 || indent > MAX_INDENT_SPACES) {
    throw new ToonFormatError('INVALID_INDENT', `indent must be an integer between 1 and ${MAX_INDENT_SPACES}, got '${String(indent)}'`);
  }
  const delimiter = raw.delimiter === undefined ? ',' : raw.delimiter;
  if (typeof delimiter !== 'string' || !VALID_DELIMITER_SET.has(delimiter)) {
    throw new ToonFormatError('INVALID_DELIMITER', `delimiter must be one of ',', '\\t', or '|', got '${String(delimiter)}'`);
  }
  const safeBoardMarkers = raw.safeBoardMarkers === undefined ? true : raw.safeBoardMarkers;
  if (typeof safeBoardMarkers !== 'boolean') {
    throw new ToonFormatError('INVALID_OPTIONS', 'safeBoardMarkers must be a boolean');
  }
  const maxDepth = raw.maxDepth === undefined ? MAX_TOON_DEPTH : raw.maxDepth;
  if (!Number.isInteger(maxDepth) || maxDepth < 1) {
    throw new ToonFormatError('INVALID_MAX_DEPTH', `maxDepth must be a positive integer, got '${String(maxDepth)}'`);
  }
  if (maxDepth > MAX_TOON_DEPTH) {
    throw new ToonFormatError('MAX_DEPTH_EXCEEDED', `maxDepth (${maxDepth}) exceeds hard limit MAX_TOON_DEPTH (${MAX_TOON_DEPTH})`);
  }
  return { indent, delimiter, safeBoardMarkers, maxDepth, minTabularRows: validateMinTabularRows(raw.minTabularRows) };
}

function isWhitespaceCodeUnit(c) {
  if (c <= 0x20 || c === 0xa0) return true;
  if (c < 0x1680) return false;
  return c === 0x1680 || (c >= 0x2000 && c <= 0x200a) || c === 0x2028 || c === 0x2029 || c === 0x202f || c === 0x205f || c === 0x3000 || c === 0xfeff;
}

function isDisallowedControlByte(c) {
  return c !== 0x09 && c !== 0x0a && c !== 0x0d && (c <= 0x1f || c === 0x7f);
}

function stripControlsAndSurrogatesLinear(s) {
  let dirty = false;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) { dirty = true; break; }
      i += 1;
    } else if ((c >= 0xdc00 && c <= 0xdfff) || isDisallowedControlByte(c)) {
      dirty = true;
      break;
    }
  }
  if (!dirty) return s;
  const chunks = [];
  let start = 0;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) { i += 1; continue; }
      if (i > start) chunks.push(s.slice(start, i));
      chunks.push('\ufffd');
      start = i + 1;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      if (i > start) chunks.push(s.slice(start, i));
      chunks.push('\ufffd');
      start = i + 1;
    } else if (isDisallowedControlByte(c)) {
      if (i > start) chunks.push(s.slice(start, i));
      start = i + 1;
    }
  }
  if (start < s.length) chunks.push(s.slice(start));
  return chunks.join('');
}

function sanitizeToonString(raw, safeBoardMarkers = true) {
  let clean = stripControlsAndSurrogatesLinear(String(raw));
  if (safeBoardMarkers) {
    if (clean.indexOf(HTML_COMMENT_OPEN) !== -1) clean = clean.replaceAll(HTML_COMMENT_OPEN, HTML_COMMENT_OPEN_SAFE);
    if (clean.indexOf(HTML_COMMENT_CLOSE) !== -1) clean = clean.replaceAll(HTML_COMMENT_CLOSE, HTML_COMMENT_CLOSE_SAFE);
  }
  return clean;
}

function isNumericLikeStringLinear(s) {
  const len = s.length;
  if (len === 0) return false;
  const first = s.charCodeAt(0);
  const start = first === 43 || first === 45 ? 1 : 0;
  if (start >= len) return false;
  const c0 = s.charCodeAt(start);
  const startsDigit = c0 >= 48 && c0 <= 57;
  const startsDotDigit = c0 === 46 && start + 1 < len && s.charCodeAt(start + 1) >= 48 && s.charCodeAt(start + 1) <= 57;
  if (!startsDigit && !startsDotDigit) return false;
  for (let i = start; i < len; i += 1) {
    const c = s.charCodeAt(i);
    if (!(
      (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102) ||
      c === 46 || c === 95 || c === 120 || c === 88 || c === 111 || c === 79 || c === 98 || c === 66 || c === 43 || c === 45
    )) return false;
  }
  return true;
}

function isUnquotedKeyLinear(s) {
  const len = s.length;
  if (len === 0) return false;
  const c0 = s.charCodeAt(0);
  if (!((c0 >= 65 && c0 <= 90) || (c0 >= 97 && c0 <= 122) || c0 === 95)) return false;
  for (let i = 1; i < len; i += 1) {
    const c = s.charCodeAt(i);
    if (!((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95 || c === 46)) return false;
  }
  return true;
}

function quoteAndEscapeLinear(s) {
  const chunks = ['"'];
  let start = 0;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    const esc = c === 92 ? '\\\\' : c === 34 ? '\\"' : c === 10 ? '\\n' : c === 13 ? '\\r' : c === 9 ? '\\t' : null;
    if (esc !== null) {
      if (i > start) chunks.push(s.slice(start, i));
      chunks.push(esc);
      start = i + 1;
    }
  }
  if (start < s.length) chunks.push(s.slice(start));
  chunks.push('"');
  return chunks.join('');
}

function needsScalarQuotingLinear(s, delimCode) {
  const len = s.length;
  if (len === 0) return true;
  const first = s.charCodeAt(0);
  if (isWhitespaceCodeUnit(first) || isWhitespaceCodeUnit(s.charCodeAt(len - 1))) return true;
  if (first === 45 || first === 35) return true;
  if (RESERVED_SCALAR_LITERALS.has(s) || isNumericLikeStringLinear(s)) return true;
  for (let i = 0; i < len; i += 1) {
    const c = s.charCodeAt(i);
    if (
      c === delimCode || c === 58 || c === 34 || c === 92 ||
      c === 91 || c === 93 || c === 123 || c === 125 ||
      c === 10 || c === 13 || c === 9
    ) return true;
  }
  return false;
}

function formatKey(rawKey, safeBoardMarkers) {
  const clean = sanitizeToonString(rawKey, safeBoardMarkers);
  return isUnquotedKeyLinear(clean) ? clean : quoteAndEscapeLinear(clean);
}

function formatPrimitive(val, delimCode, safeBoardMarkers) {
  if (val === null) return 'null';
  if (typeof val === 'boolean') return val ? 'true' : 'false';
  if (typeof val === 'number') return String(val);
  const clean = sanitizeToonString(val, safeBoardMarkers);
  return needsScalarQuotingLinear(clean, delimCode) ? quoteAndEscapeLinear(clean) : clean;
}

function classifyPrimitive(raw) {
  if (raw === null) return { kind: 'primitive', value: null };
  const t = typeof raw;
  if (t === 'boolean' || t === 'string') return { kind: 'primitive', value: raw };
  if (t === 'number') return { kind: 'primitive', value: !Number.isFinite(raw) ? null : (Object.is(raw, -0) ? 0 : raw) };
  if (t === 'bigint') return { kind: 'primitive', value: raw >= MIN_SAFE_BIGINT && raw <= MAX_SAFE_BIGINT ? Number(raw) : raw.toString() };
  if (t === 'undefined' || t === 'function' || t === 'symbol') return { kind: 'omit', value: null };
  if (raw instanceof String) return { kind: 'primitive', value: String(raw) };
  if (raw instanceof Number) return classifyPrimitive(Number(raw));
  if (raw instanceof Boolean) return { kind: 'primitive', value: raw.valueOf() };
  return null;
}

function isPlainProto(obj) {
  const p = Object.getPrototypeOf(obj);
  return p === null || p === Object.prototype;
}

function classifyValueNode(raw, ancestors) {
  const direct = classifyPrimitive(raw);
  if (direct !== null) return direct;
  if (ancestors && ancestors.has(raw)) {
    throw new ToonFormatError('CIRCULAR_REFERENCE', 'Circular reference detected during TOON encoding');
  }
  let cur = raw;
  let outerRef = null;
  if (typeof cur.toJSON === 'function') {
    let converted;
    if (ancestors) ancestors.add(raw);
    try { converted = cur.toJSON(); } finally { if (ancestors) ancestors.delete(raw); }
    if (converted !== raw) {
      const convDirect = classifyPrimitive(converted);
      if (convDirect !== null) return convDirect;
      if (ancestors && ancestors.has(converted)) {
        throw new ToonFormatError('CIRCULAR_REFERENCE', 'Circular reference detected via toJSON()');
      }
      outerRef = raw;
      cur = converted;
    }
  }
  if (Array.isArray(cur)) return { kind: 'array', value: cur, outerRef };
  return { kind: 'object', value: cur, outerRef, isPlain: isPlainProto(cur) };
}

function extractUniformRows(elementNodes, ancestors) {
  const columns = [];
  const colLookup = Object.create(null);
  const rows = new Array(elementNodes.length);
  for (let i = 0; i < elementNodes.length; i += 1) {
    const elNode = elementNodes[i];
    const obj = elNode.value;
    if (ancestors && (ancestors.has(obj) || (elNode.outerRef && ancestors.has(elNode.outerRef)))) {
      throw new ToonFormatError('CIRCULAR_REFERENCE', 'Circular reference detected inside array row');
    }
    if (ancestors) { ancestors.add(obj); if (elNode.outerRef) ancestors.add(elNode.outerRef); }
    try {
      const keys = Object.keys(obj);
      const rowMap = Object.create(null);
      let count = 0;
      for (let k = 0; k < keys.length; k += 1) {
        const key = keys[k];
        if (FORBIDDEN_PROTO_KEYS.has(key)) continue;
        const fNode = classifyValueNode(obj[key], ancestors);
        if (fNode.kind === 'omit') continue;
        if (fNode.kind !== 'primitive') return null;
        if (i === 0) { columns.push(key); colLookup[key] = true; }
        else if (!Object.hasOwn(colLookup, key)) return null;
        rowMap[key] = fNode.value;
        count += 1;
      }
      if ((i === 0 && columns.length === 0) || (i > 0 && count !== columns.length)) return null;
      rows[i] = rowMap;
    } finally {
      if (ancestors) { if (elNode.outerRef) ancestors.delete(elNode.outerRef); ancestors.delete(obj); }
    }
  }
  return { columns, rows };
}

function isUniformPrimitiveObjectArray(arr, options) {
  if (options !== undefined && options !== null && (typeof options !== 'object' || Array.isArray(options))) {
    throw new ToonFormatError('INVALID_OPTIONS', 'options must be a plain object');
  }
  const minRows = validateMinTabularRows(options && options.minTabularRows);
  if (!Array.isArray(arr) || arr.length < minRows) return { uniform: false, columns: [] };
  const nodes = new Array(arr.length);
  for (let i = 0; i < arr.length; i += 1) {
    const node = classifyValueNode(arr[i], null);
    if (node.kind !== 'object' || !node.isPlain) return { uniform: false, columns: [] };
    nodes[i] = node;
  }
  const extracted = extractUniformRows(nodes, null);
  return extracted ? { uniform: true, columns: extracted.columns } : { uniform: false, columns: [] };
}

function extractObjectEntries(obj, ancestors) {
  const keys = Object.keys(obj);
  const entries = [];
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    if (FORBIDDEN_PROTO_KEYS.has(key)) continue;
    const child = classifyValueNode(obj[key], ancestors);
    if (child.kind !== 'omit') entries.push([key, child]);
  }
  return entries;
}

function withTracked(ctx, node, fn) {
  const ref = node.value;
  if (ctx.ancestors.has(ref) || (node.outerRef && ctx.ancestors.has(node.outerRef))) {
    throw new ToonFormatError('CIRCULAR_REFERENCE', 'Circular reference detected during TOON encoding');
  }
  ctx.ancestors.add(ref);
  if (node.outerRef) ctx.ancestors.add(node.outerRef);
  try { return fn(); } finally {
    if (node.outerRef) ctx.ancestors.delete(node.outerRef);
    ctx.ancestors.delete(ref);
  }
}

function assertDepth(ctx, depth) {
  if (depth > ctx.opts.maxDepth) {
    throw new ToonFormatError('MAX_DEPTH_EXCEEDED', `TOON nesting depth (${depth}) exceeds maxDepth (${ctx.opts.maxDepth})`);
  }
}

function emitArray(ctx, arrNode, prefix, padLevel, depth) {
  assertDepth(ctx, depth);
  withTracked(ctx, arrNode, () => {
    const arr = arrNode.value;
    const lenTag = `[${arr.length}${ctx.delimMarker}]`;
    if (arr.length === 0) { ctx.lines.push(`${prefix}${lenTag}:`); return; }
    assertDepth(ctx, depth + 1);
    const elements = new Array(arr.length);
    let allPrim = true;
    let allPlain = arr.length >= ctx.opts.minTabularRows;
    for (let i = 0; i < arr.length; i += 1) {
      const raw = classifyValueNode(arr[i], ctx.ancestors);
      const node = raw.kind === 'omit' ? { kind: 'primitive', value: null } : raw;
      elements[i] = node;
      if (node.kind !== 'primitive') allPrim = false;
      if (node.kind !== 'object' || !node.isPlain) allPlain = false;
    }
    if (allPrim) {
      const vals = elements.map((el) => formatPrimitive(el.value, ctx.delimCode, ctx.opts.safeBoardMarkers));
      ctx.lines.push(`${prefix}${lenTag}: ${vals.join(ctx.opts.delimiter)}`);
      return;
    }
    if (allPlain) {
      assertDepth(ctx, depth + 2);
      const tab = extractUniformRows(elements, ctx.ancestors);
      if (tab !== null) {
        const colsHeader = tab.columns.map((c) => formatKey(c, ctx.opts.safeBoardMarkers)).join(ctx.opts.delimiter);
        ctx.lines.push(`${prefix}${lenTag}{${colsHeader}}:`);
        const rowPad = ctx.getPad(padLevel + 1);
        for (let r = 0; r < tab.rows.length; r += 1) {
          const cells = tab.columns.map((col) => formatPrimitive(tab.rows[r][col], ctx.delimCode, ctx.opts.safeBoardMarkers));
          ctx.lines.push(`${rowPad}${cells.join(ctx.opts.delimiter)}`);
        }
        return;
      }
    }
    ctx.lines.push(`${prefix}${lenTag}:`);
    for (let i = 0; i < elements.length; i += 1) emitListItem(ctx, elements[i], padLevel + 1, depth + 1);
  });
}

function emitProperty(ctx, key, valNode, prefix, padLevel, depth) {
  assertDepth(ctx, depth);
  const fKey = formatKey(key, ctx.opts.safeBoardMarkers);
  if (valNode.kind === 'primitive') {
    ctx.lines.push(`${prefix}${fKey}: ${formatPrimitive(valNode.value, ctx.delimCode, ctx.opts.safeBoardMarkers)}`);
    return;
  }
  if (valNode.kind === 'array') { emitArray(ctx, valNode, `${prefix}${fKey}`, padLevel, depth); return; }
  withTracked(ctx, valNode, () => {
    const entries = extractObjectEntries(valNode.value, ctx.ancestors);
    ctx.lines.push(`${prefix}${fKey}:`);
    const subPad = ctx.getPad(padLevel + 1);
    for (let i = 0; i < entries.length; i += 1) emitProperty(ctx, entries[i][0], entries[i][1], subPad, padLevel + 1, depth + 1);
  });
}

function emitListItem(ctx, elNode, padLevel, depth) {
  assertDepth(ctx, depth);
  const itemPad = ctx.getPad(padLevel);
  if (elNode.kind === 'primitive') {
    ctx.lines.push(`${itemPad}- ${formatPrimitive(elNode.value, ctx.delimCode, ctx.opts.safeBoardMarkers)}`);
    return;
  }
  if (elNode.kind === 'array') { emitArray(ctx, elNode, `${itemPad}- `, padLevel, depth); return; }
  withTracked(ctx, elNode, () => {
    const entries = extractObjectEntries(elNode.value, ctx.ancestors);
    if (entries.length === 0) { ctx.lines.push(`${itemPad}-`); return; }
    const contPad = ctx.getPad(padLevel + 1);
    emitProperty(ctx, entries[0][0], entries[0][1], `${itemPad}- `, padLevel + 1, depth + 1);
    for (let i = 1; i < entries.length; i += 1) emitProperty(ctx, entries[i][0], entries[i][1], contPad, padLevel + 1, depth + 1);
  });
}

function encodeToon(value, options) {
  const opts = normalizeToonOptions(options);
  const padCache = [''];
  const ctx = {
    opts,
    delimCode: opts.delimiter.charCodeAt(0),
    delimMarker: opts.delimiter === ',' ? '' : opts.delimiter,
    ancestors: new WeakSet(),
    lines: [],
    getPad: (d) => { while (padCache.length <= d) padCache.push(' '.repeat(padCache.length * opts.indent)); return padCache[d]; },
  };
  const root = classifyValueNode(value, ctx.ancestors);
  if (root.kind === 'omit') return 'null';
  if (root.kind === 'primitive') return formatPrimitive(root.value, ctx.delimCode, opts.safeBoardMarkers);
  if (root.kind === 'array') { emitArray(ctx, root, '', 0, 0); return ctx.lines.join('\n'); }
  withTracked(ctx, root, () => {
    const entries = extractObjectEntries(root.value, ctx.ancestors);
    for (let i = 0; i < entries.length; i += 1) emitProperty(ctx, entries[i][0], entries[i][1], '', 0, 1);
  });
  return ctx.lines.join('\n');
}

function sliceUtf8Clean(str, maxBytes) {
  const clean = sanitizeToonString(str, false);
  if (maxBytes <= 0) return '';
  if (Buffer.byteLength(clean, 'utf8') <= maxBytes) return clean;
  let lo = 0;
  let hi = clean.length;
  while (lo < hi) {
    const mid = (lo + hi + 1) >>> 1;
    if (Buffer.byteLength(clean.slice(0, mid), 'utf8') <= maxBytes) lo = mid;
    else hi = mid - 1;
  }
  if (lo > 0 && clean.charCodeAt(lo - 1) >= 0xd800 && clean.charCodeAt(lo - 1) <= 0xdbff) lo -= 1;
  return clean.slice(0, lo);
}

function cloneClassified(node, opts, depth, ancestors) {
  if (depth > opts.maxDepth) {
    throw new ToonFormatError('MAX_DEPTH_EXCEEDED', `TOON nesting depth (${depth}) exceeds maxDepth (${opts.maxDepth})`);
  }
  if (node.kind === 'omit') return null;
  if (node.kind === 'primitive') return node.value;
  const ref = node.value;
  if (ancestors.has(ref) || (node.outerRef && ancestors.has(node.outerRef))) {
    throw new ToonFormatError('CIRCULAR_REFERENCE', 'Circular reference detected during TOON capping');
  }
  ancestors.add(ref);
  if (node.outerRef) ancestors.add(node.outerRef);
  try {
    if (node.kind === 'array') return ref.map((el) => cloneClassified(classifyValueNode(el, ancestors), opts, depth + 1, ancestors));
    const out = {};
    for (const k of Object.keys(ref)) {
      if (FORBIDDEN_PROTO_KEYS.has(k)) continue;
      const child = classifyValueNode(ref[k], ancestors);
      if (child.kind !== 'omit') out[k] = cloneClassified(child, opts, depth + 1, ancestors);
    }
    return out;
  } finally {
    if (node.outerRef) ancestors.delete(node.outerRef);
    ancestors.delete(ref);
  }
}

function cloneNormalized(raw, opts, depth = 0, ancestors = new WeakSet()) {
  return cloneClassified(classifyValueNode(raw, ancestors), opts, depth, ancestors);
}

function collectMutableArrays(node, depth = 0, list = []) {
  if (!node || typeof node !== 'object') return list;
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i += 1) collectMutableArrays(node[i], depth + 1, list);
    return list;
  }
  for (const k of Object.keys(node)) {
    if (FORBIDDEN_PROTO_KEYS.has(k)) continue;
    const v = node[k];
    if (Array.isArray(v)) { list.push({ holder: node, key: k, arr: v, depth }); collectMutableArrays(v, depth + 1, list); }
    else if (v && typeof v === 'object') collectMutableArrays(v, depth + 1, list);
  }
  return list;
}

function collectMutableStrings(node, list = []) {
  if (!node || typeof node !== 'object') return list;
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i += 1) {
      const v = node[i];
      if (typeof v === 'string') list.push({ holder: node, key: i, byteLen: Buffer.byteLength(v, 'utf8') });
      else if (v && typeof v === 'object') collectMutableStrings(v, list);
    }
    return list;
  }
  for (const k of Object.keys(node)) {
    if (FORBIDDEN_PROTO_KEYS.has(k)) continue;
    const v = node[k];
    if (typeof v === 'string') list.push({ holder: node, key: k, byteLen: Buffer.byteLength(v, 'utf8') });
    else if (v && typeof v === 'object') collectMutableStrings(v, list);
  }
  return list;
}

function capToonPayload(value, maxBytes = MAX_TOON_OUTPUT_BYTES, options) {
  if (!Number.isInteger(maxBytes) || maxBytes < MIN_CAP_TOON_BYTES) {
    throw new ToonFormatError('INVALID_MAX_BYTES', `capToonPayload maxBytes must be an integer >= ${MIN_CAP_TOON_BYTES}, got '${String(maxBytes)}'`);
  }
  const opts = normalizeToonOptions(options);
  const fullToon = encodeToon(value, opts);
  const fullBytes = Buffer.byteLength(fullToon, 'utf8');
  if (fullBytes <= maxBytes) return fullToon;

  const cloned = cloneNormalized(value, opts);
  if (cloned === null || typeof cloned !== 'object') {
    const str = String(cloned);
    let lo = 0;
    let hi = Buffer.byteLength(str, 'utf8');
    let best = encodeToon('...', opts);
    if (Buffer.byteLength(best, 'utf8') > maxBytes) best = encodeToon('', opts);
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      const pfx = sliceUtf8Clean(str, mid);
      const cand = encodeToon(pfx.length < str.length ? `${pfx}...` : pfx, opts);
      if (Buffer.byteLength(cand, 'utf8') <= maxBytes) { best = cand; lo = mid + 1; } else { hi = mid - 1; }
    }
    return best;
  }

  const baseOmitted = !Array.isArray(cloned) && Number.isInteger(cloned.omittedRows) && cloned.omittedRows > 0 ? cloned.omittedRows : 0;
  const working = Array.isArray(cloned) ? { items: cloned, truncated: true, omittedRows: 0 } : cloned;

  // Stage A: binary-search whole rows from largest arrays first
  let droppedRows = 0;
  let curBytes = fullBytes;
  while (curBytes > maxBytes) {
    const targets = collectMutableArrays(working).filter((t) => t.arr.length > 0);
    if (targets.length === 0) break;
    targets.sort((a, b) => (b.arr.length !== a.arr.length ? b.arr.length - a.arr.length : b.depth - a.depth));
    const t = targets[0];
    const fullArr = t.arr;
    const priorDropped = droppedRows;
    t.holder[t.key] = [];
    droppedRows += fullArr.length;
    working.truncated = true;
    working.omittedRows = baseOmitted + droppedRows;
    const zeroEncoded = encodeToon(working, opts);
    const zeroBytes = Buffer.byteLength(zeroEncoded, 'utf8');
    if (zeroBytes > maxBytes) { curBytes = zeroBytes; continue; }

    let lo = 0;
    let hi = fullArr.length - 1;
    if (fullArr.length > 512 && curBytes > maxBytes) {
      const est = Math.min(fullArr.length - 1, Math.max(16, Math.ceil(fullArr.length * (maxBytes / curBytes) * 1.5)));
      t.holder[t.key] = fullArr.slice(0, est);
      working.omittedRows = baseOmitted + priorDropped + (fullArr.length - est);
      if (Buffer.byteLength(encodeToon(working, opts), 'utf8') > maxBytes) hi = est - 1;
    }
    let bestEncoded = zeroEncoded;
    let bestKeep = 0;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      t.holder[t.key] = fullArr.slice(0, mid);
      working.truncated = true;
      working.omittedRows = baseOmitted + priorDropped + (fullArr.length - mid);
      const cand = encodeToon(working, opts);
      if (Buffer.byteLength(cand, 'utf8') <= maxBytes) { bestEncoded = cand; bestKeep = mid; lo = mid + 1; }
      else { hi = mid - 1; }
    }
    t.holder[t.key] = fullArr.slice(0, bestKeep);
    working.omittedRows = baseOmitted + priorDropped + (fullArr.length - bestKeep);
    return bestEncoded;
  }

  // Stage B: clamp oversized string scalars on UTF-8 codepoint boundaries
  const totalOmitted = baseOmitted + droppedRows;
  working.truncated = true;
  working.omittedRows = totalOmitted;
  for (const minThreshold of [128, 16]) {
    const strTargets = collectMutableStrings(working).filter((t) => t.byteLen > minThreshold).sort((a, b) => b.byteLen - a.byteLen);
    for (let i = 0; i < strTargets.length; i += 1) {
      const t = strTargets[i];
      const fullStr = t.holder[t.key];
      t.holder[t.key] = '...';
      const minEnc = encodeToon(working, opts);
      if (Buffer.byteLength(minEnc, 'utf8') > maxBytes) continue;
      let lo = 0;
      let hi = t.byteLen;
      let best = minEnc;
      while (lo <= hi) {
        const mid = (lo + hi) >>> 1;
        const pfx = sliceUtf8Clean(fullStr, mid);
        t.holder[t.key] = pfx.length < fullStr.length ? `${pfx}...` : pfx;
        const cand = encodeToon(working, opts);
        if (Buffer.byteLength(cand, 'utf8') <= maxBytes) { best = cand; lo = mid + 1; } else { hi = mid - 1; }
      }
      return best;
    }
  }

  const stageCCheck = encodeToon(working, opts);
  if (Buffer.byteLength(stageCCheck, 'utf8') <= maxBytes) return stageCCheck;

  // Stage C: minimal valid TOON truncation envelope preserving core identity keys
  const preserved = [];
  for (const k of CORE_ENVELOPE_IDENTITY_KEYS) {
    if (!Object.hasOwn(working, k)) continue;
    const v = working[k];
    if (typeof v === 'boolean' || typeof v === 'number' || v === null) preserved.push([k, v]);
    else if (typeof v === 'string') preserved.push([k, v.length > 48 ? `${sliceUtf8Clean(v, 45)}...` : v]);
  }
  for (let keep = preserved.length; keep >= 0; keep -= 1) {
    const envObj = {};
    for (let j = 0; j < keep; j += 1) envObj[preserved[j][0]] = preserved[j][1];
    envObj.truncated = true;
    envObj.omittedRows = totalOmitted;
    const enc = encodeToon(envObj, opts);
    if (Buffer.byteLength(enc, 'utf8') <= maxBytes) return enc;
  }
  return encodeToon({ truncated: true }, opts);
}

function estimateToonSavings(value, options) {
  const toonStr = encodeToon(value, options);
  const rawJson = JSON.stringify(value, (_k, val) => {
    if (typeof val === 'bigint') return val >= MIN_SAFE_BIGINT && val <= MAX_SAFE_BIGINT ? Number(val) : val.toString();
    if (val && typeof val === 'object' && !Array.isArray(val) && isPlainProto(val)) {
      const keys = Object.keys(val);
      if (keys.some((k) => FORBIDDEN_PROTO_KEYS.has(k))) {
        const clean = {};
        for (const k of keys) if (!FORBIDDEN_PROTO_KEYS.has(k)) clean[k] = val[k];
        return clean;
      }
    }
    return val;
  });
  const jsonBytes = Buffer.byteLength(rawJson === undefined ? 'null' : rawJson, 'utf8');
  const toonBytes = Buffer.byteLength(toonStr, 'utf8');
  const savedBytes = jsonBytes - toonBytes;
  const rawPct = jsonBytes > 0 ? Math.round(((savedBytes / jsonBytes) * 100) * 100) / 100 : 0;
  return {
    jsonBytes,
    toonBytes,
    savedBytes,
    savedPct: rawPct === 0 ? 0 : rawPct,
    estJsonTokens: Math.ceil(jsonBytes / 4),
    estToonTokens: Math.ceil(toonBytes / 4),
  };
}

function parseOutputFormatFlag(raw, defaultFmt = 'json') {
  if (typeof defaultFmt !== 'string' || !VALID_OUTPUT_FORMAT_SET.has(defaultFmt)) {
    throw new ToonFormatError('INVALID_OUTPUT_FORMAT', `Invalid default format '${String(defaultFmt)}': expected 'json' or 'toon'`);
  }
  if (raw === undefined || raw === null) return defaultFmt;
  if (typeof raw !== 'string') {
    throw new ToonFormatError('INVALID_OUTPUT_FORMAT', `Invalid --format value '${String(raw)}': expected 'json' or 'toon'`);
  }
  const normalized = raw.trim().toLowerCase();
  if (!VALID_OUTPUT_FORMAT_SET.has(normalized)) {
    throw new ToonFormatError('INVALID_OUTPUT_FORMAT', `Invalid --format value '${raw}': expected 'json' or 'toon'`);
  }
  return normalized;
}

function resolveOutputFormatFlags({ json = false, toon = false, format = null } = {}) {
  const parsedFormat = format !== null && format !== undefined ? parseOutputFormatFlag(format) : null;
  if (json && (toon || parsedFormat === 'toon')) {
    throw new ToonFormatError('CONFLICTING_OUTPUT_FORMAT', 'Cannot combine --json with --format toon or --toon');
  }
  if (toon && parsedFormat === 'json') {
    throw new ToonFormatError('CONFLICTING_OUTPUT_FORMAT', 'Cannot combine --toon with --format json');
  }
  if (toon || parsedFormat === 'toon') return 'toon';
  if (json || parsedFormat === 'json') return 'json';
  return 'default';
}

module.exports = {
  MAX_TOON_OUTPUT_BYTES,
  DEFAULT_FEED_TOON_MAX_BYTES,
  MAX_TOON_DEPTH,
  VALID_OUTPUT_FORMATS,
  VALID_TOON_DELIMITERS,
  ToonFormatError,
  isNumericLikeStringLinear,
  isUniformPrimitiveObjectArray,
  encodeToon,
  capToonPayload,
  estimateToonSavings,
  parseOutputFormatFlag,
  resolveOutputFormatFlags,
};
