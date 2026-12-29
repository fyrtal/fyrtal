// specedit.js — edits an application spec (YAML) as TEXT.
//
// The console lets a user change the spec on the map (add a node, draw a
// line, change a field). Those changes must land in the YAML the user wrote
// without disturbing anything else: comments, blank lines, key order, quoting
// and indentation of every untouched line stay byte for byte the same. So
// nothing here parses YAML into a tree and prints it again. Every function
// finds the few lines it needs, changes or inserts exactly those, and joins
// the lines back together.
//
// THE LINE MODEL
//
// The text is split into lines; each keeps its own line ending. A first pass
// gives every line a kind:
//
//   blank    only whitespace
//   comment  first non-space character is `#`
//   scalar   body of a block scalar (`key: |` or `- >`): every following line
//            indented deeper than the line that opened it. Also the
//            continuation lines of a quoted string or a `[ ]` / `{ }` value
//            left open at the end of a line. Such lines are opaque: a shell
//            script in there may look like keys or comments.
//   marker   `---`, `...` or a `%` directive in column 0
//   content  everything else
//
// Structure is then read from indentation alone. The children of a key are
// the content lines at the indentation of its first content line below it,
// up to the next content line that is not indented deeper than the key. YAML
// requires continuation lines of multi-line values to be indented deeper than
// their key, so a line at a mapping's own child indentation is always a new
// key of that mapping. Whatever sits deeper is skipped unread unless an edit
// needs it. (One exception is honoured: `- item` lines at the same
// indentation as a key with no value belong to that key.)
//
// A block ends after its last content line. Blank lines after it, and
// comment lines that are not indented deeper than the key, do not belong to
// it; comment lines indented deeper than the key do.
//
// WHAT IS REFUSED
//
// Every editing function throws an Error with a short message instead of
// guessing whenever the part it would have to change is written in a way
// this model does not cover. Each refusal is commented where it is thrown;
// search for `refuse`. Lines an edit does not touch may contain anything.
//
// No dependencies, no eval, no build step.

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

const NAME_RE = /^[a-z][a-z0-9-]*$/;
const NAME_MAX = 30;

/** True when `name` may name a service, job or database. */
export function validName(name) {
  return typeof name === 'string' && name.length <= NAME_MAX && NAME_RE.test(name) && !name.endsWith('-');
}

function requireValidName(name) {
  if (!validName(name)) {
    const shown = typeof name === 'string' ? JSON.stringify(name) : String(name);
    throw new Error(
      `${shown} is not a valid name: use lowercase letters, digits and dashes, start with a letter, do not end with a dash, at most ${NAME_MAX} characters`,
    );
  }
}

const KIND_OF = { services: 'service', jobs: 'job', databases: 'database', buckets: 'bucket', functions: 'function' };
const SECTION_OF = { service: 'services', job: 'jobs', database: 'databases', bucket: 'buckets', function: 'functions' };

const EDIT_TEXT = 'edit the text instead';

// ---------------------------------------------------------------------------
// Scalars: reading
// ---------------------------------------------------------------------------

function isSpace(c) {
  return c === ' ' || c === '\t';
}

/** Index of the quote closing the one at `s[i]`, or -1. */
function closeQuote(s, i) {
  return closeFrom(s, i + 1, s[i]);
}

/** Index of the quote `q` that closes a quoted scalar whose text continues at `s[from]`, or -1. */
function closeFrom(s, from, q) {
  for (let j = from; j < s.length; j++) {
    if (q === '"') {
      if (s[j] === '\\') j++;
      else if (s[j] === '"') return j;
    } else if (s[j] === "'") {
      if (s[j + 1] === "'") j++;
      else return j;
    }
  }
  return -1;
}

/** The string a complete quoted scalar stands for, or null if it cannot be decoded. */
function decodeQuoted(raw) {
  if (raw.length < 2) return null;
  if (raw[0] === "'") return raw.slice(1, -1).replace(/''/g, "'");
  try {
    // YAML's double-quoted escapes are a superset of JSON's; the JSON subset
    // is all this editor writes and nearly all anyone types.
    const v = JSON.parse(raw);
    return typeof v === 'string' ? v : null;
  } catch {
    return null;
  }
}

/**
 * Finds where the value starting at `s[start]` ends and its trailing comment begins.
 *
 * A `#` starts a comment only after whitespace (or as the very first thing),
 * and never inside a quoted scalar. A quote opens a quoted scalar only where
 * a scalar may start: at the beginning, after `key: `, after a leading `- `,
 * and inside `[ ]` / `{ }` after `[`, `{` or `,`. Anywhere else it is an
 * ordinary character, as in `echo "a" > b` or `don't`.
 *
 * Returns { end, open, depth, quote }: `end` is the index just past the
 * value (trailing whitespace excluded); `open` is true when a quote or
 * bracket is not closed on this line, meaning the value continues on the
 * next one. `depth` and `quote` describe what is still open; passing them
 * back as `carry` scans the continuation line.
 */
function scanValue(s, start, carry) {
  const n = s.length;
  let i = start;
  let depth = carry ? carry.depth : 0;
  let quote = carry ? carry.quote : null;
  let tokenStart = true;
  let stop = n;
  if (quote) {
    const close = closeFrom(s, i, quote);
    if (close < 0) return { end: n, open: true, depth, quote };
    i = close + 1;
    quote = null;
    tokenStart = false;
  }
  while (i < n) {
    const c = s[i];
    if (c === '#' && (i === start || isSpace(s[i - 1]))) {
      stop = i;
      break;
    }
    if (isSpace(c)) {
      i++;
      continue;
    }
    if (tokenStart) {
      if (c === '"' || c === "'") {
        const close = closeQuote(s, i);
        if (close < 0) {
          quote = c;
          i = n;
          break;
        }
        i = close + 1;
        tokenStart = false;
        continue;
      }
      if (c === '[' || c === '{') {
        depth++;
        i++;
        continue;
      }
      if (c === '!' || c === '&') {
        // A tag or an anchor; the scalar proper starts after it.
        while (i < n && !isSpace(s[i])) i++;
        continue;
      }
      if (c === '-' && depth === 0 && (i + 1 === n || isSpace(s[i + 1]))) {
        i++; // a sequence dash
        continue;
      }
    }
    if (depth > 0) {
      if (c === ',' || c === '[' || c === '{') {
        if (c !== ',') depth++;
        tokenStart = true;
        i++;
        continue;
      }
      if (c === ']' || c === '}') {
        depth--;
        tokenStart = false;
        i++;
        continue;
      }
    }
    if (c === ':' && (depth > 0 || i + 1 === n || isSpace(s[i + 1]))) {
      tokenStart = true;
      i++;
      continue;
    }
    tokenStart = false;
    i++;
  }
  let end = stop;
  while (end > start && isSpace(s[end - 1])) end--;
  return { end, open: quote !== null || depth > 0, depth, quote };
}

/** `key: |`, `- >-` and the like: the last thing on the line opens a block scalar. */
const BLOCK_SCALAR_END = /(?:^(?:-[ \t]+)+|:[ \t]+|^)(?:[!&][^ \t]+[ \t]+)*[|>](?:[+-][1-9]?|[1-9][+-]?)?$/;
const KEY_LIKE = /^(?:[A-Za-z0-9_.-]+|"[^"]*"|'[^']*')[ \t]*:(?:[ \t]|$)/;
const BLOCK_SCALAR_VALUE = /^(?:[!&][^ \t]+[ \t]+)*[|>](?:[+-][1-9]?|[1-9][+-]?)?$/;

// ---------------------------------------------------------------------------
// Scalars: writing
// ---------------------------------------------------------------------------

const RESERVED_WORD = /^(?:~|null|true|false|yes|no|on|off|y|n)$/i;
const LOOKS_NUMERIC = [
  /^[-+]?(?:\d[\d_]*)?\.?[\d_]*(?:[eE][-+]?\d+)?$/, // 1  1.5  .5  1e3  1_000
  /^[-+]?0x[0-9a-fA-F_]+$/,
  /^[-+]?0o[0-7_]+$/,
  /^[-+]?0b[01_]+$/,
  /^[-+]?\.(?:inf|Inf|INF)$/,
  /^\.(?:nan|NaN|NAN)$/,
  /^[-+]?\d[\d_]*(?::[0-5]?\d)+(?:\.[\d_]*)?$/, // 1:30 (base 60 in YAML 1.1)
  /^\d{4}-\d\d?-\d\d?(?:$|[Tt \t])/, // dates and timestamps
];

/** Would a YAML parser read this plain text as something other than a string? */
function looksNonString(s) {
  if (RESERVED_WORD.test(s) || s === '=' || s === '<<') return true;
  if (!/\d/.test(s) && !/^[-+]?\./.test(s)) return false;
  return LOOKS_NUMERIC.some((re) => re.test(s));
}

const UNSAFE_START = '!&*-?[]{}|>@`"\'%#,:';
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\ufeff]/;

function plainSafe(s) {
  if (s === '' || s !== s.trim()) return false;
  if (UNSAFE_START.includes(s[0])) return false;
  if (s.includes(': ') || s.includes(' #') || s.endsWith(':')) return false;
  if (CONTROL.test(s)) return false;
  return !looksNonString(s);
}

/** JSON-style double quoting, which is also valid YAML. */
function quote(s) {
  return JSON.stringify(s).replace(
    /[\u007f-\u009f\u2028\u2029\ufeff]/g,
    (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'),
  );
}

function emitString(s) {
  return plainSafe(s) ? s : quote(s);
}

function emitValue(value, what) {
  if (typeof value === 'string') return emitString(value);
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error(`${what} must be a finite number`);
    return String(value);
  }
  throw new Error(`${what} must be a string, a number or true/false`);
}

// ---------------------------------------------------------------------------
// The document
// ---------------------------------------------------------------------------

/**
 * Splits text into lines. A line is { t, e }: text and its own line ending.
 * Throws nothing but a plain Error for non-text.
 */
function parseDoc(text, strict) {
  if (typeof text !== 'string') throw new Error('the spec must be text');
  let bom = '';
  if (text.charCodeAt(0) === 0xfeff) {
    bom = '\ufeff';
    text = text.slice(1);
  }
  const parts = text.split('\n');
  const finalNewline = parts.length > 1 && parts[parts.length - 1] === '';
  if (parts[parts.length - 1] === '') parts.pop();
  let crlf = 0;
  const lines = parts.map((p, idx) => {
    const terminated = finalNewline || idx < parts.length - 1;
    if (terminated && p.endsWith('\r')) {
      crlf++;
      return { t: p.slice(0, -1), e: '\r\n' };
    }
    return { t: p, e: terminated ? '\n' : '' };
  });
  // The file's newline style: whichever ending most lines have.
  const eol = crlf > 0 && crlf * 2 >= lines.length ? '\r\n' : '\n';
  return { lines, eol, finalNewline, bom, strict, multi: false, model: null };
}

function serialize(doc) {
  classify(doc);
  let out = doc.bom;
  const last = doc.lines.length - 1;
  for (let i = 0; i <= last; i++) {
    const L = doc.lines[i];
    out += L.t;
    // A line that used to be last (no ending) may no longer be; the last
    // line ends the way the file originally ended. One exception: the text
    // of a `|` block includes its final line break, so a block scalar line
    // that had one keeps it even when it becomes the last line of a file
    // that did not end with a newline.
    if (i < last || doc.finalNewline || (L.block && L.e)) out += L.e || doc.eol;
  }
  return out;
}

/** First pass: kind, indentation and tab flag of every line. */
function classify(doc, wayOut) {
  let scalarAbove = -1; // indentation of the line that opened a block scalar
  let inScalar = false;
  let carry = null; // an open quote or bracket: { depth, quote, indent }
  let seenContent = false;
  let seenDash = false;
  let ended = false;
  doc.multi = false;
  let lineNo = 0;
  for (const L of doc.lines) {
    lineNo++;
    const t = L.t;
    let j = 0;
    while (j < t.length && t[j] === ' ') j++;
    let k = j;
    while (k < t.length && (isSpace(t[k]) || t[k] === '\r')) k++;
    L.indent = j;
    L.first = k;
    L.tab = false;
    L.block = false;
    if (k === t.length) {
      L.kind = 'blank';
      continue;
    }
    if (inScalar) {
      if (j > scalarAbove) {
        L.kind = 'scalar';
        L.block = true;
        continue;
      }
      inScalar = false;
    }
    if (carry) {
      // Inside a value left open on an earlier line. Parsers accept such
      // continuation lines at any indentation, so indentation cannot end it;
      // only the closing quote or bracket does. (`wayOut` is the second
      // attempt at merely reading a text in which one never closes: there, a
      // line not indented deeper than the opening line that reads `key:`
      // ends it, so that a half-typed `[` does not hide the rest of the map.)
      if (wayOut && j <= carry.indent && KEY_LIKE.test(t.slice(k))) {
        carry = null;
      } else {
        L.kind = 'scalar';
        const sc = scanValue(t, k, carry);
        carry = sc.open ? { depth: sc.depth, quote: sc.quote, indent: carry.indent, line: carry.line } : null;
        continue;
      }
    }
    if (t[k] === '#') {
      L.kind = 'comment';
      continue;
    }
    if (k === 0) {
      if (/^---(?:[ \t]|$)/.test(t)) {
        L.kind = 'marker';
        if (seenContent || seenDash) doc.multi = true;
        seenDash = true;
        continue;
      }
      if (/^\.\.\.(?:[ \t]|$)/.test(t)) {
        L.kind = 'marker';
        ended = true;
        continue;
      }
      if (t[0] === '%' && !seenContent) {
        L.kind = 'marker';
        continue;
      }
    }
    L.kind = 'content';
    L.tab = t.slice(j, k).includes('\t');
    if (ended) doc.multi = true;
    seenContent = true;
    const sc = scanValue(t, k, null);
    if (sc.open) {
      carry = { depth: sc.depth, quote: sc.quote, indent: j, line: lineNo };
    } else if (BLOCK_SCALAR_END.test(t.slice(k, sc.end))) {
      inScalar = true;
      scalarAbove = j;
    }
  }
  // refuse: a quote or bracket that never closes. Everything after it is
  // part of that value as far as YAML is concerned, so nothing can be found.
  if (carry && doc.strict) {
    throw new Error(`line ${carry.line} opens a quote or bracket that is never closed; fix that in the text first`);
  }
  if (carry && !wayOut) classify(doc, true);
}

/**
 * Reads one content line as an entry of a mapping or a sequence.
 *
 *   key line:  { key, keyEnd, colon, value, valueStart, valueEnd, open }
 *   `- item`:  { key: null, seq: true, value, valueStart, valueEnd, open }
 *   anything else: { key: null, seq: false }
 *
 * `value` is the text of the value without its trailing comment. For an
 * empty value, valueStart === valueEnd === the index just past the colon
 * (or the dash), so `t.slice(valueEnd)` is always the tail to keep.
 */
function parseEntry(t, indent) {
  const other = { key: null, seq: false, value: '', open: false };
  const c = t[indent];
  if (c === '-' && (indent + 1 === t.length || isSpace(t[indent + 1]))) {
    return withValue({ key: null, seq: true }, t, indent + 1);
  }
  let key;
  let keyEnd;
  if (c === '"' || c === "'") {
    const close = closeQuote(t, indent);
    if (close < 0) return other;
    keyEnd = close + 1;
    key = decodeQuoted(t.slice(indent, keyEnd));
    if (key === null) return other;
  } else {
    if ('?[]{}#|>&*!%@`,'.includes(c)) return other;
    let colon = -1;
    for (let j = indent; j < t.length; j++) {
      if (t[j] === '#' && isSpace(t[j - 1])) break;
      if (t[j] === ':' && (j + 1 === t.length || isSpace(t[j + 1]))) {
        colon = j;
        break;
      }
    }
    if (colon < 0) return other;
    keyEnd = colon;
    while (keyEnd > indent && isSpace(t[keyEnd - 1])) keyEnd--;
    key = t.slice(indent, keyEnd);
    if (key === '') return other;
  }
  let j = keyEnd;
  while (j < t.length && isSpace(t[j])) j++;
  if (t[j] !== ':' || !(j + 1 === t.length || isSpace(t[j + 1]))) return other;
  return withValue({ key, keyEnd, colon: j, seq: false }, t, j + 1);
}

function withValue(entry, t, after) {
  let vs = after;
  while (vs < t.length && isSpace(t[vs])) vs++;
  const scan = scanValue(t, vs, null);
  entry.open = scan.open;
  if (scan.end <= vs) {
    entry.value = '';
    entry.valueStart = after;
    entry.valueEnd = after;
  } else {
    entry.value = t.slice(vs, scan.end);
    entry.valueStart = vs;
    entry.valueEnd = scan.end;
  }
  return entry;
}

/**
 * The entries directly inside lines [start, end), which are the body of a
 * key indented `above` spaces. Each entry gets `i` (its line), `indent` and
 * `end` (exclusive end of its block, trimmed as described at the top).
 * The returned array also carries `childIndent` (-1 when the body is empty).
 */
function entriesIn(doc, start, end, above) {
  const lines = doc.lines;
  const out = [];
  let childIndent = -1;
  for (let i = start; i < end; i++) {
    const L = lines[i];
    if (L.kind !== 'content') continue;
    if (L.tab) {
      // refuse: YAML forbids tabs in indentation, and a tab's width is
      // anyone's guess, so the structure cannot be read from it.
      if (doc.strict) throw new Error(`line ${i + 1} is indented with a tab; use spaces, then try again`);
      continue;
    }
    if (L.indent <= above) continue;
    if (childIndent < 0) childIndent = L.indent;
    if (L.indent !== childIndent) continue;
    const e = parseEntry(L.t, L.indent);
    e.i = i;
    e.indent = L.indent;
    const prev = out[out.length - 1];
    // `- item` lines level with a key that has no value are that key's items.
    if (e.seq && prev && prev.key !== null && prev.value === '') continue;
    out.push(e);
  }
  for (let k = 0; k < out.length; k++) {
    const e = out[k];
    let x = k + 1 < out.length ? out[k + 1].i : end;
    while (x > e.i + 1) {
      const P = lines[x - 1];
      if (P.kind === 'blank' || (P.kind === 'comment' && P.indent <= e.indent)) x--;
      else break;
    }
    e.end = x;
  }
  out.childIndent = childIndent;
  return out;
}

/** Second pass: where `spec:`, its sections and their resources are. */
function analyze(doc) {
  const n = doc.lines.length;
  const top = entriesIn(doc, 0, n, -1);
  const specs = top.filter((e) => e.key === 'spec');
  const m = {
    top,
    specs,
    spec: specs[0] || null,
    specKids: null,
    sections: {}, // services / jobs / databases -> entry (+ .resources)
    dupSections: [],
    resources: [], // { kind, section, name, entry }
    step: 2,
  };
  if (m.spec && m.spec.value === '') {
    m.specKids = entriesIn(doc, m.spec.i + 1, m.spec.end, m.spec.indent);
    for (const sec of m.specKids) {
      if (sec.key === null || !Object.hasOwn(KIND_OF, sec.key)) continue;
      if (m.sections[sec.key]) {
        m.dupSections.push(sec.key);
        continue;
      }
      m.sections[sec.key] = sec;
      sec.kids = sec.value === '' ? entriesIn(doc, sec.i + 1, sec.end, sec.indent) : [];
      if (sec.value !== '') sec.kids.childIndent = -1;
      for (const r of sec.kids) {
        if (r.key === null) continue;
        m.resources.push({ kind: KIND_OF[sec.key], section: sec.key, name: r.key, entry: r });
      }
    }
  }
  m.step = detectStep(doc, m);
  doc.model = m;
  return m;
}

/** The document's indentation step: how far `spec:`'s children are indented. */
function detectStep(doc, m) {
  if (m.spec && m.specKids && m.specKids.childIndent > m.spec.indent) {
    return m.specKids.childIndent - m.spec.indent;
  }
  for (const e of m.top) {
    if (e.key === null || e.value !== '') continue;
    for (let i = e.i + 1; i < e.end; i++) {
      const L = doc.lines[i];
      if (L.kind !== 'content') continue;
      if (L.indent > e.indent) return L.indent - e.indent;
      break;
    }
  }
  return 2;
}

function refresh(doc) {
  classify(doc);
  return analyze(doc);
}

function notBlockMessage(label, value) {
  if (value[0] === '{' || value[0] === '[') return `${label} is written on one line; ${EDIT_TEXT}`;
  if (value[0] === '&' || value[0] === '*') return `${label} uses a YAML anchor or alias; ${EDIT_TEXT}`;
  return `${label} is not written as an indented block; ${EDIT_TEXT}`;
}

/** Opens a document for editing; throws for whole-document refusals. */
function load(text) {
  const doc = parseDoc(text, true);
  const m = refresh(doc);
  // refuse: with several documents there is no telling which one is meant.
  if (doc.multi) throw new Error(`the text holds more than one YAML document (---); ${EDIT_TEXT}`);
  if (!m.spec) throw new Error('the spec has no top-level "spec:" key; add it in the text first');
  if (m.specs.length > 1) throw new Error(`"spec:" appears more than once; ${EDIT_TEXT}`);
  // refuse: `spec: {zone: x, ...}` or `spec: *alias` — nowhere to insert lines.
  if (m.spec.value !== '') throw new Error(notBlockMessage('spec', m.spec.value));
  const plain = (label, kids) => {
    for (const k of kids) {
      // refuse: a line among the keys that is not `key:` (a stray scalar,
      // `- item`, `? key`, `&anchor key:`): the mapping is not what it seems.
      if (k.key === null) throw new Error(`${label} is not a plain mapping (line ${k.i + 1}); ${EDIT_TEXT}`);
    }
  };
  plain('spec', m.specKids);
  for (const [key, sec] of Object.entries(m.sections)) plain(`spec.${key}`, sec.kids);
  if (m.dupSections.length) {
    throw new Error(`spec.${m.dupSections[0]} appears more than once; ${EDIT_TEXT}`);
  }
  const seen = new Map();
  for (const r of m.resources) {
    const first = seen.get(r.name);
    // refuse: a name must identify one resource across all three sections.
    if (first) {
      throw new Error(
        `${JSON.stringify(r.name)} is defined more than once (${where(first)} and ${where(r)}); ${EDIT_TEXT}`,
      );
    }
    seen.set(r.name, r);
  }
  return doc;
}

function where(res) {
  return `${res.section}.${res.name}`;
}

function findResource(doc, name) {
  const res = doc.model.resources.find((r) => r.name === name);
  if (res) return res;
  // refuse: a section in `{ }` form may well contain the name, but its
  // resources are not individual lines that could be edited.
  for (const [key, sec] of Object.entries(doc.model.sections)) {
    if (sec.value !== '' && sec.value !== '{}') throw new Error(notBlockMessage(`spec.${key}`, sec.value));
  }
  throw new Error(`there is no service, job or database named ${JSON.stringify(String(name))}`);
}

// ---------------------------------------------------------------------------
// Changing lines
// ---------------------------------------------------------------------------

function pad(n) {
  return ' '.repeat(n);
}

function insertLines(doc, at, texts) {
  const prev = doc.lines[at - 1];
  // refuse: the file ends inside a `|` or `>` block with no final newline.
  // Appending would give that last line a line break, and the line break
  // would become part of the block's text.
  if (at === doc.lines.length && prev && prev.block && prev.e === '') {
    throw new Error('the text ends inside a multi-line block (| or >) without a final newline; add a newline at the end, then try again');
  }
  doc.lines.splice(at, 0, ...texts.map((t) => ({ t, e: doc.eol })));
}

function isBlankLine(L) {
  return /^[ \t\r]*$/.test(L.t);
}

/**
 * Removes lines [a, b) and keeps the file tidy: the removal never leaves two
 * blank-line runs touching, a blank line at the very top, or new blank lines
 * at the end. With `header` set, a blank line left directly under that line
 * is removed too.
 */
function removeRange(doc, a, b, header) {
  const lines = doc.lines;
  lines.splice(a, b - a);
  const blank = (i) => i >= 0 && i < lines.length && isBlankLine(lines[i]);
  if (a >= lines.length) {
    while (lines.length && blank(lines.length - 1)) lines.pop();
  } else if (blank(a) && (a === 0 || blank(a - 1) || a - 1 === header)) {
    let e = a;
    while (blank(e)) e++;
    lines.splice(a, e - a);
  }
}

/** Replaces the value of a key line, keeping the key, spacing and trailing comment. */
function replaceValue(doc, entry, text) {
  const L = doc.lines[entry.i];
  if (entry.value === '') {
    L.t = L.t.slice(0, entry.valueStart) + (text === '' ? '' : ' ' + text) + L.t.slice(entry.valueEnd);
  } else if (text === '') {
    L.t = L.t.slice(0, entry.colon + 1) + L.t.slice(entry.valueEnd);
  } else {
    L.t = L.t.slice(0, entry.valueStart) + text + L.t.slice(entry.valueEnd);
  }
}

/** Comment lines directly above line `i`, at exactly its indentation, with no blank line between. */
function attachedStart(doc, i) {
  let j = i;
  while (j > 0 && doc.lines[j - 1].kind === 'comment' && doc.lines[j - 1].indent === doc.lines[i].indent) j--;
  return j;
}

/** Does any line in [a, b) define an anchor that something elsewhere might refer to? */
function definesAnchor(doc, a, b) {
  for (let i = a; i < b; i++) {
    const L = doc.lines[i];
    if (L.kind !== 'content') continue;
    if (L.t[L.first] === '&') return true;
    if (parseEntry(L.t, L.first).value[0] === '&') return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Inside a resource
// ---------------------------------------------------------------------------

function fieldsOf(doc, entry) {
  return entriesIn(doc, entry.i + 1, entry.end, entry.indent);
}

/** The one field named `key`, or null. Throws when it is written twice. */
function uniqueField(fields, key, label) {
  const hits = fields.filter((f) => f.key === key);
  if (hits.length > 1) throw new Error(`${label}.${key} appears more than once; ${EDIT_TEXT}`);
  return hits[0] || null;
}

/**
 * Checks that the mapping under `entry` can be edited line by line and
 * returns its fields.
 */
function openMapping(doc, entry, label) {
  // refuse: `web: {image: x}` (flow mapping), `web: *base` / `web: &a` (alias, anchor).
  if (entry.value !== '') throw new Error(notBlockMessage(label, entry.value));
  const fields = fieldsOf(doc, entry);
  for (let i = entry.i + 1; i < entry.end; i++) {
    const L = doc.lines[i];
    // refuse: `- item` lines level with the key make it a list, not a mapping.
    if (L.kind === 'content' && L.indent <= entry.indent) {
      throw new Error(`${label} is not a plain mapping (line ${i + 1}); ${EDIT_TEXT}`);
    }
  }
  for (const f of fields) {
    // refuse: with `<<: *base` the keys that count are partly somewhere else.
    if (f.key === '<<') throw new Error(`${label} uses a YAML merge key (<<); ${EDIT_TEXT}`);
    // refuse: `- item`, `? key` or other lines that make this not a plain mapping.
    if (f.key === null) throw new Error(`${label} is not a plain mapping (line ${f.i + 1}); ${EDIT_TEXT}`);
  }
  return fields;
}

function childIndentOf(doc, entry, fields) {
  return fields.childIndent > entry.indent ? fields.childIndent : entry.indent + doc.model.step;
}

// --- uses ------------------------------------------------------------------

function usesMessage(label, why) {
  return `${label}.uses ${why}; ${EDIT_TEXT}`;
}

/** The name a `uses` item stands for; throws for anything but a simple scalar. */
function decodeItem(raw, label) {
  const c = raw[0];
  // refuse: `*alias` or `&anchor name` as an item.
  if (c === '&' || c === '*') throw new Error(usesMessage(label, 'uses a YAML anchor or alias'));
  if (c === '"' || c === "'") {
    const close = closeQuote(raw, 0);
    const v = close === raw.length - 1 ? decodeQuoted(raw) : null;
    if (v === null) throw new Error(usesMessage(label, 'is not a simple list of names'));
    return v;
  }
  // refuse: nested lists or mappings, tags, block scalars, empty items.
  if (raw === '' || '[]{}|>!?%@`,'.includes(c) || /:(?:[ \t]|$)/.test(raw) || /^-(?:[ \t]|$)/.test(raw)) {
    throw new Error(usesMessage(label, 'is not a simple list of names'));
  }
  return raw;
}

/** Splits `[a, "b", c]` into tokens with their positions inside `v`. */
function parseFlowSeq(v, label) {
  const tokens = [];
  let i = 1;
  let ts = -1;
  let te = -1;
  let quoted = false;
  let closed = -1;
  const push = () => {
    tokens.push({ start: ts, end: te });
    ts = -1;
    quoted = false;
  };
  while (i < v.length) {
    const c = v[i];
    if (isSpace(c)) {
      i++;
      continue;
    }
    if (c === ']') {
      closed = i;
      break;
    }
    if (c === ',') {
      if (ts < 0) throw new Error(usesMessage(label, 'is not a simple list of names'));
      push();
      i++;
      continue;
    }
    if (ts < 0) {
      ts = i;
      if (c === '"' || c === "'") {
        const close = closeQuote(v, i);
        if (close < 0) break;
        quoted = true;
        i = close + 1;
        te = i;
        continue;
      }
    } else if (quoted) {
      throw new Error(usesMessage(label, 'is not a simple list of names'));
    }
    if (c === '[' || c === '{' || c === '}') throw new Error(usesMessage(label, 'is not a simple list of names'));
    i++;
    te = i;
  }
  // refuse: `uses: [a,` continued on the next line.
  if (closed < 0) throw new Error(usesMessage(label, 'spans several lines in [ ] form'));
  if (closed !== v.length - 1) throw new Error(usesMessage(label, 'is not a simple list of names'));
  if (ts >= 0) push();
  return tokens;
}

const PORT_MIN = 1;
const PORT_MAX = 65535;
const PORT_AUTO_FIRST = 10000;

/** The port a mapping value stands for; throws for anything but a plain whole number in range. */
function readPort(raw, label) {
  // refuse: `api: *port`, `api: &p 10000`.
  if (raw[0] === '&' || raw[0] === '*') throw new Error(usesMessage(label, 'uses a YAML anchor or alias'));
  const n = /^(?:0|[1-9]\d*)$/.test(raw) ? Number(raw) : NaN;
  // refuse: empty, quoted, tagged, nested or out-of-range values.
  if (!(n >= PORT_MIN && n <= PORT_MAX)) {
    throw new Error(usesMessage(label, `has a port that is not a plain whole number from ${PORT_MIN} to ${PORT_MAX}`));
  }
  return n;
}

const FLOW_PAIR = /^(\s*)(?:("(?:[^"\\]|\\.)*"|'(?:[^']|'')*')(\s*:\s*)|([A-Za-z0-9_][^\s:]*)(\s*:\s+))(\S*)\s*$/;

/** Splits `{a: 1, "b": 2}` into pairs with their positions inside `v`. */
function parseFlowMap(v, label) {
  const bad = () => new Error(usesMessage(label, 'is not a simple mapping of names to ports'));
  const bounds = [];
  let i = 1;
  let segStart = 1;
  let closed = -1;
  while (i < v.length) {
    const c = v[i];
    if (c === '"' || c === "'") {
      const close = closeQuote(v, i);
      if (close < 0) break;
      i = close + 1;
      continue;
    }
    if (c === '}') {
      closed = i;
      break;
    }
    if (c === '{' || c === '[' || c === ']') throw bad();
    if (c === ',') {
      bounds.push([segStart, i]);
      segStart = i + 1;
    }
    i++;
  }
  // refuse: `uses: {a: 1,` continued on the next line.
  if (closed < 0) throw new Error(usesMessage(label, 'spans several lines in { } form'));
  if (closed !== v.length - 1) throw bad();
  // The last piece may be empty: `{}` or a trailing comma.
  if (v.slice(segStart, closed).trim() !== '') bounds.push([segStart, closed]);
  const pairs = [];
  for (const [a, b] of bounds) {
    const m = FLOW_PAIR.exec(v.slice(a, b));
    if (!m) {
      const t = v.slice(a, b).trim();
      if (t[0] === '&' || t[0] === '*') throw new Error(usesMessage(label, 'uses a YAML anchor or alias'));
      throw bad();
    }
    const raw = m[2] !== undefined ? m[2] : m[4];
    const name = m[2] !== undefined ? decodeQuoted(raw) : raw;
    if (name === null || name === '<<') throw bad();
    const start = a + m[1].length;
    const end = start + raw.length;
    const pStart = end + (m[2] !== undefined ? m[3] : m[5]).length;
    pairs.push({ name, start, end, port: readPort(m[6], label), pStart, pEnd: pStart + m[6].length });
  }
  return pairs;
}

/**
 * Reads a `uses` entry.
 *
 *   form 'flow'     uses: [a, b]         items carry columns within the key line
 *   form 'block'    uses: + `- a`        items carry their own line and columns
 *   form 'map'      uses: + `a: 10000`   one line per item, with the port
 *   form 'flowmap'  uses: {a: 10000}     items on the key line, with the port
 *   form 'null'     uses:  /  uses: ~  /  uses: null   (no items)
 *
 * An item is { name, i, start, end } where [start, end) is the name as
 * written on line `i`. Items of the two mapping forms also have `port` and
 * its span [pStart, pEnd).
 */
function parseUses(doc, entry, label) {
  const v = entry.value;
  const items = [];
  const notList = () => new Error(usesMessage(label, 'is not a simple list of names'));
  const notMap = () => new Error(usesMessage(label, 'is not a simple mapping of names to ports'));
  if (v === '') {
    let itemIndent = -1;
    let map = null; // decided by the first line
    for (let i = entry.i + 1; i < entry.end; i++) {
      const L = doc.lines[i];
      if (L.kind === 'blank' || L.kind === 'comment') continue;
      const p = L.kind === 'content' && !L.tab ? parseEntry(L.t, L.indent) : null;
      if (map === null && p) map = !p.seq;
      if (!p || p.open || (itemIndent >= 0 && L.indent !== itemIndent)) throw map ? notMap() : notList();
      itemIndent = L.indent;
      if (!map) {
        if (!p.seq) throw notList();
        items.push({ name: decodeItem(p.value, label), i, start: p.valueStart, end: p.valueEnd });
        continue;
      }
      // refuse: `&a api: 1`, `*a : 1`, `<<: *ports`, `- item` among the keys.
      if (L.t[L.indent] === '&' || L.t[L.indent] === '*') throw new Error(usesMessage(label, 'uses a YAML anchor or alias'));
      if (p.key === '<<') throw new Error(usesMessage(label, 'uses a YAML merge key (<<)'));
      if (p.seq || p.key === null) throw notMap();
      items.push({ name: p.key, i, start: L.indent, end: p.keyEnd, port: readPort(p.value, label), pStart: p.valueStart, pEnd: p.valueEnd });
    }
    return { entry, form: items.length ? (map ? 'map' : 'block') : 'null', items };
  }
  if (v === '~' || /^null$/i.test(v)) {
    if (entry.end !== entry.i + 1) throw notList();
    return { entry, form: 'null', items };
  }
  if (v[0] === '&' || v[0] === '*') throw new Error(usesMessage(label, 'uses a YAML anchor or alias'));
  if (v[0] === '{') {
    if (entry.open || entry.end !== entry.i + 1) throw new Error(usesMessage(label, 'spans several lines in { } form'));
    for (const pair of parseFlowMap(v, label)) {
      items.push({
        name: pair.name,
        i: entry.i,
        start: entry.valueStart + pair.start,
        end: entry.valueStart + pair.end,
        port: pair.port,
        pStart: entry.valueStart + pair.pStart,
        pEnd: entry.valueStart + pair.pEnd,
      });
    }
    return { entry, form: 'flowmap', items };
  }
  if (v[0] !== '[') throw notList();
  if (entry.open || entry.end !== entry.i + 1) throw new Error(usesMessage(label, 'spans several lines in [ ] form'));
  for (const tok of parseFlowSeq(v, label)) {
    items.push({
      name: decodeItem(v.slice(tok.start, tok.end), label),
      i: entry.i,
      start: entry.valueStart + tok.start,
      end: entry.valueStart + tok.end,
    });
  }
  return { entry, form: 'flow', items };
}

function isMapForm(u) {
  return u.form === 'map' || u.form === 'flowmap';
}

/**
 * The port every item is reached on: [{ name, port, explicit }]. An item
 * without a port of its own gets, in order, the lowest port from 10000 up
 * that no item of this `uses` has — the server's rule. Buckets take no local port.
 */
function withPorts(items, buckets) {
  const bucketSet = buckets || new Set();
  const used = new Set();
  for (const it of items) if (it.port !== undefined && !bucketSet.has(it.name)) used.add(it.port);
  let next = PORT_AUTO_FIRST;
  return items.map((it) => {
    if (bucketSet.has(it.name)) return { name: it.name, port: null, explicit: false };
    if (it.port !== undefined) return { name: it.name, port: it.port, explicit: true };
    while (used.has(next)) next++;
    used.add(next);
    return { name: it.name, port: next, explicit: false };
  });
}

function bucketNamesOf(doc) {
  return new Set((doc.model && doc.model.resources || []).filter((r) => r.kind === 'bucket').map((r) => r.name));
}

function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Is `name` written as a whole word anywhere in lines [a, b)? */
function mentions(doc, a, b, name) {
  const re = new RegExp(`(?:^|[^A-Za-z0-9_-])${escapeRe(name)}(?:$|[^A-Za-z0-9_-])`);
  for (let i = a; i < b; i++) if (re.test(doc.lines[i].t)) return true;
  return false;
}

/** A guess at the `uses` of a resource written as `{ ... }`: items ({ name, port? }), or null. */
function guessFlowUses(doc, entry) {
  let text = '';
  for (let i = entry.i; i < entry.end; i++) text += doc.lines[i].t + ' ';
  const unquote = (x) => x.trim().replace(/^(["'])(.*)\1$/, '$2');
  const list = /(?:^|[\s{,])["']?uses["']?\s*:\s*\[([^\]]*)\]/.exec(text);
  if (list) {
    return list[1]
      .split(',')
      .map(unquote)
      .filter((x) => x !== '')
      .map((name) => ({ name }));
  }
  const map = /(?:^|[\s{,])["']?uses["']?\s*:\s*\{([^{}]*)\}/.exec(text);
  if (!map) return null;
  const out = [];
  for (const piece of map[1].split(',')) {
    const m = /^\s*("[^"]*"|'[^']*'|[^\s:"']+)\s*:\s*(\d+)\s*$/.exec(piece);
    if (m && Number(m[2]) >= PORT_MIN && Number(m[2]) <= PORT_MAX) out.push({ name: unquote(m[1]), port: Number(m[2]) });
    else if (piece.trim() !== '') out.push({ name: unquote(piece.split(':')[0]) });
  }
  return out;
}

/**
 * The `uses` of a resource for an edit that must touch it (addUse, removeUse):
 * strict, refuses whatever it cannot edit. Returns { fields, uses } where
 * `uses` is null when the key is absent.
 */
function usesForEdit(doc, res) {
  const label = where(res);
  const fields = openMapping(doc, res.entry, label);
  const entry = uniqueField(fields, 'uses', label);
  return { fields, uses: entry ? parseUses(doc, entry, label) : null };
}

/**
 * The `uses` of a resource for an edit that touches it only if it refers to
 * `target` (removeResource, renameResource). Odd forms that do not mention
 * `target` are left alone; odd forms that do are refused.
 */
function usesIfMentioned(doc, res, target) {
  const label = where(res);
  const e = res.entry;
  if (e.value !== '') {
    const guess = guessFlowUses(doc, e);
    const hit = guess ? guess.some((g) => g.name === target) : /uses["']?\s*:/.test(doc.lines[e.i].t) && mentions(doc, e.i, e.end, target);
    // refuse: `api: {image: x, uses: [target]}` — the reference is inside a one-line mapping.
    if (hit) throw new Error(`${label} is written on one line and refers to ${JSON.stringify(target)}; ${EDIT_TEXT}`);
    return null;
  }
  const fields = fieldsOf(doc, e);
  for (const f of fields) {
    // refuse: a line that is not a plain `key:` (say `!!str uses:` or
    // `&a uses:`) and names the target may be a `uses` in disguise.
    if (f.key === null && mentions(doc, f.i, f.end, target)) {
      throw new Error(`${label} is not a plain mapping (line ${f.i + 1}) and may refer to ${JSON.stringify(target)}; ${EDIT_TEXT}`);
    }
  }
  const all = fields.filter((f) => f.key === 'uses');
  if (all.length > 1) {
    // refuse: with the key written twice there is no telling which one counts.
    if (all.some((f) => mentions(doc, f.i, f.end, target))) throw new Error(`${label}.uses appears more than once; ${EDIT_TEXT}`);
    return null;
  }
  if (all.length === 0) return null;
  try {
    return parseUses(doc, all[0], label);
  } catch (err) {
    if (mentions(doc, all[0].i, all[0].end, target)) throw err;
    return null;
  }
}

/** Removes one occurrence of `target` from a parsed `uses`. Returns whether it did. */
function dropOneUse(doc, res, u, target) {
  const k = u.items.findIndex((it) => it.name === target);
  if (k < 0) return false;
  if (u.items.every((it) => it.name === target)) {
    // The last entry goes, and the key with it.
    removeRange(doc, u.entry.i, u.entry.end, -1);
  } else if (u.form === 'block' || u.form === 'map') {
    removeRange(doc, u.items[k].i, u.items[k].i + 1, -1);
  } else {
    const L = doc.lines[u.entry.i];
    // `[a, b, c]`: drop `, b`; for the first item drop `a, `. In `{a: 1, b: 2}`
    // an item reaches to the end of its port.
    const tail = (it) => (it.pEnd !== undefined ? it.pEnd : it.end);
    const from = k > 0 ? tail(u.items[k - 1]) : u.items[0].start;
    const to = k > 0 ? tail(u.items[k]) : u.items[1].start;
    L.t = L.t.slice(0, from) + L.t.slice(to);
  }
  refresh(doc);
  return true;
}

/** Applies `fn(res, uses)` to a resource's uses until it reports no change. */
function repeatOnUses(doc, name, target, fn) {
  // Bounded: every round removes or rewrites one item on a finite line set.
  for (let guard = 0; guard < 10000; guard++) {
    const res = doc.model.resources.find((r) => r.name === name);
    if (!res || res.kind === 'database' || res.kind === 'bucket') return;
    const u = usesIfMentioned(doc, res, target);
    if (!u || !fn(res, u)) return;
  }
}

// ---------------------------------------------------------------------------
// Adding resources
// ---------------------------------------------------------------------------

function requireText(v, what) {
  if (typeof v !== 'string' || v.trim() === '') throw new Error(`${what} is required`);
  return v;
}

function optionalText(v, what) {
  if (v === undefined || v === null) return undefined;
  if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  if (typeof v !== 'string' || v.trim() === '') throw new Error(`${what} must be text`);
  return v;
}

function optionalInt(v, what, min, max) {
  if (v === undefined || v === null) return undefined;
  if (!Number.isInteger(v) || v < min || v > max) throw new Error(`${what} must be a whole number from ${min} to ${max}`);
  return v;
}

/**
 * Appends a resource to the end of its section, creating the section at the
 * end of `spec:` when it is missing. `fields` is a list of [key, value] where
 * a value is ready-to-write text or a nested list of the same shape.
 */
function addResource(text, kind, name, fields) {
  requireValidName(name);
  const doc = load(text);
  const m = doc.model;
  const existing = m.resources.find((r) => r.name === name);
  if (existing) throw new Error(`${where(existing)} already exists; names are unique across services, jobs and databases`);
  for (const [key, sec] of Object.entries(m.sections)) {
    // refuse: `services: {web: {...}}` or `services: *alias` — the new name
    // cannot be checked against it, nor a block appended to it.
    if (sec.value !== '' && sec.value !== '{}') throw new Error(notBlockMessage(`spec.${key}`, sec.value));
  }
  const secName = SECTION_OF[kind];
  const sec = m.sections[secName];
  const step = m.step;
  const out = [];
  let at;
  let indent;
  if (sec) {
    // `services: {}` is an empty section; make it a block one.
    if (sec.value === '{}') replaceValue(doc, sec, '');
    at = sec.end;
    indent = sec.kids.childIndent > sec.indent ? sec.kids.childIndent : sec.indent + step;
  } else {
    at = m.spec.end;
    const secIndent = m.specKids.childIndent > m.spec.indent ? m.specKids.childIndent : m.spec.indent + step;
    out.push(`${pad(secIndent)}${secName}:`);
    indent = secIndent + step;
  }
  out.push(`${pad(indent)}${emitString(name)}:`);
  const write = (list, depth) => {
    for (const [key, value] of list) {
      if (Array.isArray(value)) {
        out.push(`${pad(depth)}${key}:`);
        write(value, depth + step);
      } else {
        out.push(`${pad(depth)}${key}: ${value}`);
      }
    }
  };
  write(fields, indent + step);
  insertLines(doc, at, out);
  return serialize(doc);
}

/** Adds a service at the end of `spec.services`. */
export function addService(text, name, opts) {
  const o = opts || {};
  const fields = [['image', emitString(requireText(o.image, 'image'))]];
  const port = optionalInt(o.port, 'port', 1, 65535);
  const replicas = optionalInt(o.replicas, 'replicas', 0, 4294967295);
  if (port !== undefined) fields.push(['port', String(port)]);
  if (replicas !== undefined) fields.push(['replicas', String(replicas)]);
  const res = [];
  if (o.cpu !== undefined && o.cpu !== null) {
    if (typeof o.cpu !== 'number' || !Number.isFinite(o.cpu) || o.cpu <= 0) throw new Error('cpu must be a number above 0');
    res.push(['cpu', String(o.cpu)]);
  }
  const memory = optionalText(o.memory, 'memory');
  if (memory !== undefined) res.push(['memory', emitString(memory)]);
  if (res.length) fields.push(['resources', res]);
  return addResource(text, 'service', name, fields);
}

/** Adds a database at the end of `spec.databases`: PostgreSQL unless `opts.engine` says "redis". */
export function addDatabase(text, name, opts) {
  const o = opts || {};
  const storage = requireText(o.storage, 'storage');
  const engine = o.engine === undefined || o.engine === null ? 'postgres' : o.engine;
  if (engine !== 'postgres' && engine !== 'redis' && engine !== 'sqlite') throw new Error('engine must be "postgres", "redis" or "sqlite"');
  const fields = [['engine', engine]];
  const version = optionalText(o.version, 'version');
  // `version` is a string in the schema: "17" must not become the number 17.
  if (version !== undefined) fields.push(['version', emitString(version)]);
  fields.push(['storage', emitString(storage)]);
  const readReplicas = optionalInt(o.readReplicas, 'readReplicas', 0, 10);
  if (readReplicas !== undefined && readReplicas > 0) fields.push(['readReplicas', String(readReplicas)]);
  return addResource(text, 'database', name, fields);
}

/** Adds a job at the end of `spec.jobs`. */
export function addJob(text, name, opts) {
  const o = opts || {};
  const fields = [['image', emitString(requireText(o.image, 'image'))]];
  if (o.command !== undefined && o.command !== null) {
    if (!Array.isArray(o.command) || o.command.some((c) => typeof c !== 'string')) {
      throw new Error('command must be a list of strings');
    }
    // Always quoted: arguments like `-c`, `a, b` or `{}` are common.
    if (o.command.length) fields.push(['command', `[${o.command.map(quote).join(', ')}]`]);
  }
  if (o.run !== undefined && o.run !== null) {
    if (o.run !== 'manual' && o.run !== 'beforeDeploy' && o.run !== 'schedule') throw new Error('run must be "manual", "beforeDeploy" or "schedule"');
    fields.push(['run', o.run]);
  }
  const schedule = optionalText(o.schedule, 'schedule');
  if ((o.run === 'schedule') !== (schedule !== undefined)) throw new Error('a schedule goes with run "schedule", and only with it');
  // Always quoted: a schedule starts with `*` or a digit, and neither is a plain string to YAML.
  if (schedule !== undefined) fields.push(['schedule', quote(schedule)]);
  return addResource(text, 'job', name, fields);
}

/** Ensures `secretName` is listed in top-level `spec.secrets`. */
export function addSpecSecret(text, secretName) {
  const name = requireText(secretName, 'secret name').trim();
  const doc = load(text);
  const m = doc.model;
  const secrets = m.specKids.find((k) => k.key === 'secrets');
  const written = emitString(name);
  if (!secrets) {
    const indent = m.specKids.childIndent > m.spec.indent ? m.specKids.childIndent : m.spec.indent + m.step;
    insertLines(doc, m.spec.i + 1, [`${pad(indent)}secrets: [${written}]`]);
    return serialize(doc);
  }
  const parsed = parseUses(doc, secrets, 'spec');
  if (isMapForm(parsed)) throw new Error(`spec.secrets is not a list; ${EDIT_TEXT}`);
  if (parsed.items.some((it) => it.name === name)) return text;
  if (parsed.form === 'block') {
    const last = parsed.items[parsed.items.length - 1];
    insertLines(doc, last.i + 1, [doc.lines[last.i].t.slice(0, last.start) + written]);
  } else if (parsed.items.length === 0) {
    replaceValue(doc, secrets, `[${written}]`);
  } else {
    const L = doc.lines[secrets.i];
    const last = parsed.items[parsed.items.length - 1];
    L.t = `${L.t.slice(0, last.end)}, ${written}${L.t.slice(last.end)}`;
  }
  return serialize(doc);
}

/**
 * Adds an S3 bucket to `spec.buckets` (either platform-managed or 3rd-party S3).
 * When `accessKeySecret` / `secretKeySecret` are provided, also adds them to `spec.secrets`.
 */
export function addBucket(text, name, opts) {
  const o = opts || {};
  const fields = [];
  const endpoint = optionalText(o.endpoint, 'endpoint');
  let out = text;
  if (endpoint !== undefined) {
    const bucket = requireText(o.bucket, 'bucket');
    const accessKeySecret = requireText(o.accessKeySecret, 'accessKeySecret');
    const secretKeySecret = requireText(o.secretKeySecret, 'secretKeySecret');
    fields.push(['endpoint', emitString(endpoint)]);
    fields.push(['bucket', emitString(bucket)]);
    const region = optionalText(o.region, 'region');
    if (region !== undefined) fields.push(['region', emitString(region)]);
    const prefix = optionalText(o.prefix, 'prefix');
    if (prefix !== undefined) fields.push(['prefix', emitString(prefix)]);
    fields.push(['accessKeySecret', emitString(accessKeySecret)]);
    fields.push(['secretKeySecret', emitString(secretKeySecret)]);
    if (o.forcePathStyle === true) fields.push(['forcePathStyle', 'true']);
    out = addSpecSecret(out, accessKeySecret);
    out = addSpecSecret(out, secretKeySecret);
  } else {
    if (o.public === true) fields.push(['public', 'true']);
    else fields.push(['public', 'false']);
    const maxSize = optionalText(o.maxSize, 'maxSize');
    if (maxSize !== undefined) fields.push(['maxSize', emitString(maxSize)]);
    const retentionDays = optionalInt(o.retentionDays, 'retentionDays', 1, 36500);
    if (retentionDays !== undefined) fields.push(['retentionDays', String(retentionDays)]);
  }
  return addResource(out, 'bucket', name, fields);
}

/** Configures `databases.<dbName>.backup` pointing to `bucketName`. */
export function setDatabaseBackup(text, dbName, opts) {
  const o = opts || {};
  const bucket = requireText(o.bucket, 'bucket');
  let out = setField(text, dbName, 'backup.bucket', bucket);
  const schedule = optionalText(o.schedule, 'schedule');
  out = setField(out, dbName, 'backup.schedule', schedule ?? null);
  const retentionDays = optionalInt(o.retentionDays, 'retentionDays', 1, 36500);
  out = setField(out, dbName, 'backup.retentionDays', retentionDays ?? null);
  out = setField(out, dbName, 'backup.pointInTime', o.pointInTime === true ? true : null);
  return out;
}

/**
 * Sets or removes a path route under `spec.routes.<hostname>.<pathPrefix>`.
 * Pass `serviceName = null` (or `undefined`) to remove the path route (and clean up empty parents).
 */
export function setRoute(text, hostname, pathPrefix, serviceName) {
  const host = requireText(hostname, 'hostname').trim();
  const prefix = requireText(pathPrefix, 'path prefix').trim();
  if (!prefix.startsWith('/') || /\s|[?#]/.test(prefix)) {
    throw new Error('path prefix must start with "/" and contain no spaces, "?" or "#"');
  }
  const remove = serviceName === null || serviceName === undefined;
  const doc = load(text);
  const m = doc.model;
  if (!remove) {
    const target = findResource(doc, String(serviceName));
    if (target.kind !== 'service' && target.kind !== 'function') {
      throw new Error(`${where(target)} is not a service or function; routes must target a service or function`);
    }
  }
  const step = m.step;
  const writtenHost = emitString(host);
  const writtenPrefix = emitString(prefix);
  const writtenSvc = remove ? '' : emitString(String(serviceName));

  const routes = uniqueField(m.specKids, 'routes', 'spec');
  if (!routes) {
    if (remove) return text;
    const secIndent = m.specKids.childIndent > m.spec.indent ? m.specKids.childIndent : m.spec.indent + step;
    insertLines(doc, m.spec.end, [
      `${pad(secIndent)}routes:`,
      `${pad(secIndent + step)}${writtenHost}:`,
      `${pad(secIndent + step * 2)}${writtenPrefix}: ${writtenSvc}`,
    ]);
    return serialize(doc);
  }
  if (routes.value === '{}') {
    if (remove) return text;
    replaceValue(doc, routes, '');
    refresh(doc);
  }
  const hostEntries = openMapping(doc, doc.model.specKids.find((k) => k.key === 'routes'), 'spec.routes');
  const routesEntry = doc.model.specKids.find((k) => k.key === 'routes');
  const hostEntry = uniqueField(hostEntries, host, 'spec.routes');
  if (!hostEntry) {
    if (remove) return text;
    const hIndent = childIndentOf(doc, routesEntry, hostEntries);
    insertLines(doc, routesEntry.end, [
      `${pad(hIndent)}${writtenHost}:`,
      `${pad(hIndent + step)}${writtenPrefix}: ${writtenSvc}`,
    ]);
    return serialize(doc);
  }
  const pathEntries = openMapping(doc, hostEntry, `spec.routes.${host}`);
  const pathEntry = uniqueField(pathEntries, prefix, `spec.routes.${host}`);
  if (remove) {
    if (!pathEntry) return text;
    let target = pathEntry;
    if (pathEntries.length === 1) target = hostEntries.length === 1 ? routesEntry : hostEntry;
    if (definesAnchor(doc, target.i, target.end)) throw new Error(`spec.routes.${host} defines a YAML anchor (&); ${EDIT_TEXT}`);
    removeRange(doc, attachedStart(doc, target.i), target.end, target === routesEntry ? doc.model.spec.i : -1);
    return serialize(doc);
  }
  if (!pathEntry) {
    const pIndent = childIndentOf(doc, hostEntry, pathEntries);
    insertLines(doc, hostEntry.end, [`${pad(pIndent)}${writtenPrefix}: ${writtenSvc}`]);
    return serialize(doc);
  }
  requireScalar(doc, pathEntry, `spec.routes.${host}.${prefix}`);
  if (sameValue(pathEntry.value, String(serviceName))) return text;
  replaceValue(doc, pathEntry, writtenSvc);
  return serialize(doc);
}

// ---------------------------------------------------------------------------
// Removing and renaming resources
// ---------------------------------------------------------------------------

/**
 * Removes a resource and every reference to it in other resources' `uses`.
 *
 * Comment rule (deliberately conservative): comment lines directly above the
 * resource's key, at exactly the key's indentation and with no blank line in
 * between, are taken to describe it and go with it. Comments separated by a
 * blank line, or indented differently, stay. Comment lines inside the block
 * (indented deeper than the key) go with the block. The same rule applies to
 * the section key when the section becomes empty and is removed.
 */
/** Finds `spec.logs.loki` or `spec.logs.victoriaLogs` when `spec.logs` is a block mapping. */
function findLogsService(doc) {
  const logs = doc.model.specKids && doc.model.specKids.find((k) => k.key === 'logs');
  if (!logs || logs.value !== '') return null;
  const kids = entriesIn(doc, logs.i + 1, logs.end, logs.indent);
  const entry = kids.find((k) => k.key === 'loki' || k.key === 'victoriaLogs');
  if (!entry || entry.value === '') return null;
  const quoted = entry.value[0] === '"' || entry.value[0] === "'";
  const value = quoted ? decodeQuoted(entry.value) : entry.value;
  return value === null ? null : { logs, kids, entry, value };
}

/** Finds `databases.<db>.backup.bucket` references to `bucketName`. */
function findBackupRefs(doc, bucketName) {
  const refs = [];
  for (const r of doc.model.resources) {
    if (r.kind !== 'database' || r.entry.value !== '') continue;
    const backup = fieldsOf(doc, r.entry).find((f) => f.key === 'backup');
    if (!backup || backup.value !== '') continue;
    const kids = entriesIn(doc, backup.i + 1, backup.end, backup.indent);
    const b = kids.find((k) => k.key === 'bucket');
    if (!b || b.value === '') continue;
    const quoted = b.value[0] === '"' || b.value[0] === "'";
    const val = quoted ? decodeQuoted(b.value) : b.value;
    if (val === bucketName) refs.push({ db: r, backup, kids, bucketEntry: b });
  }
  return refs;
}

/** Finds `spec.routes.<host>.<path>` entries targeting `serviceName`. */
function findRouteRefs(doc, serviceName) {
  const refs = [];
  const routes = doc.model.specKids && doc.model.specKids.find((k) => k.key === 'routes');
  if (!routes || routes.value !== '') return refs;
  const hosts = entriesIn(doc, routes.i + 1, routes.end, routes.indent);
  for (const h of hosts) {
    if (!h.key || h.value !== '') continue;
    const paths = entriesIn(doc, h.i + 1, h.end, h.indent);
    for (const p of paths) {
      if (!p.key || p.value === '') continue;
      const quoted = p.value[0] === '"' || p.value[0] === "'";
      const val = quoted ? decodeQuoted(p.value) : p.value;
      if (val === serviceName) refs.push({ routes, hosts, hostEntry: h, paths, pathEntry: p });
    }
  }
  return refs;
}

export function removeResource(text, name) {
  const doc = load(text);
  let res = findResource(doc, name);
  // refuse: something elsewhere may refer to an anchor defined in the block.
  if (definesAnchor(doc, res.entry.i, res.entry.end)) {
    throw new Error(`${where(res)} defines a YAML anchor (&); ${EDIT_TEXT}`);
  }
  for (const other of doc.model.resources.map((r) => r.name)) {
    if (other === name) continue;
    repeatOnUses(doc, other, name, (r, u) => dropOneUse(doc, r, u, name));
  }
  if (res.kind === 'bucket') {
    for (let guard = 0; guard < 100; guard++) {
      const hit = findBackupRefs(doc, name)[0];
      if (!hit) break;
      removeRange(doc, attachedStart(doc, hit.backup.i), hit.backup.end, hit.db.entry.i);
      refresh(doc);
    }
  }
  if (res.kind === 'service' || res.kind === 'function') {
    for (let guard = 0; guard < 500; guard++) {
      const hit = findRouteRefs(doc, name)[0];
      if (!hit) break;
      let target = hit.pathEntry;
      if (hit.paths.filter((x) => x.key !== null).length === 1) {
        target = hit.hosts.filter((x) => x.key !== null).length === 1 ? hit.routes : hit.hostEntry;
      }
      removeRange(doc, attachedStart(doc, target.i), target.end, target === hit.routes ? doc.model.spec.i : -1);
      refresh(doc);
    }
  }
  const logsRef = findLogsService(doc);
  if (logsRef && logsRef.value === name) {
    if (logsRef.kids.filter((k) => k.key !== null).length === 1) {
      removeRange(doc, attachedStart(doc, logsRef.logs.i), logsRef.logs.end, doc.model.spec.i);
    } else {
      removeRange(doc, attachedStart(doc, logsRef.entry.i), logsRef.entry.end, logsRef.logs.i);
    }
    refresh(doc);
  }
  res = findResource(doc, name);
  const sec = doc.model.sections[res.section];
  if (sec.kids.filter((k) => k.key !== null).length === 1) {
    removeRange(doc, attachedStart(doc, sec.i), sec.end, doc.model.spec.i);
  } else {
    removeRange(doc, attachedStart(doc, res.entry.i), res.entry.end, sec.i);
  }
  return serialize(doc);
}

/** Renames a resource: its key and every reference to it in `uses` lists. */
export function renameResource(text, oldName, newName) {
  requireValidName(newName);
  const doc = load(text);
  let res = findResource(doc, oldName);
  if (oldName === newName) return text;
  const taken = doc.model.resources.find((r) => r.name === newName);
  if (taken) throw new Error(`${where(taken)} already exists; choose another name`);
  for (const [key, sec] of Object.entries(doc.model.sections)) {
    // refuse: the new name cannot be checked against a section in `{ }` form.
    if (sec.value !== '' && sec.value !== '{}') throw new Error(notBlockMessage(`spec.${key}`, sec.value));
  }
  // refuse: `web: &web` / `web: *base` — the key line carries an anchor or alias.
  if (res.entry.value[0] === '&' || res.entry.value[0] === '*') {
    throw new Error(notBlockMessage(where(res), res.entry.value));
  }
  const written = emitString(newName);
  for (const other of doc.model.resources.map((r) => r.name)) {
    repeatOnUses(doc, other, oldName, (r, u) => {
      const it = u.items.find((x) => x.name === oldName);
      if (!it) return false;
      const L = doc.lines[it.i];
      L.t = L.t.slice(0, it.start) + written + L.t.slice(it.end);
      refresh(doc);
      return true;
    });
  }
  const logsRef = findLogsService(doc);
  if (logsRef && logsRef.value === oldName) {
    replaceValue(doc, logsRef.entry, written);
    refresh(doc);
  }
  if (res.kind === 'bucket') {
    for (const hit of findBackupRefs(doc, oldName)) {
      replaceValue(doc, hit.bucketEntry, written);
      refresh(doc);
    }
  }
  if (res.kind === 'service' || res.kind === 'function') {
    for (const hit of findRouteRefs(doc, oldName)) {
      replaceValue(doc, hit.pathEntry, written);
      refresh(doc);
    }
  }
  res = findResource(doc, oldName);
  const L = doc.lines[res.entry.i];
  L.t = L.t.slice(0, res.entry.indent) + written + L.t.slice(res.entry.keyEnd);
  return serialize(doc);
}

// ---------------------------------------------------------------------------
// uses
// ---------------------------------------------------------------------------

function requireUser(doc, from) {
  const res = findResource(doc, from);
  if (res.kind === 'database' || res.kind === 'bucket') {
    throw new Error(`${where(res)} is a ${res.kind}; only services and jobs can use something`);
  }
  return res;
}

function requirePort(port) {
  if (!Number.isInteger(port) || port < PORT_MIN || port > PORT_MAX) {
    throw new Error(`the port must be a whole number from ${PORT_MIN} to ${PORT_MAX}`);
  }
  return port;
}

function reparseUses(doc, name) {
  return usesForEdit(doc, findResource(doc, name)).uses;
}

/**
 * Rewrites a list-form `uses` (or an empty one) as a block mapping, giving
 * every entry the port it already had by the automatic rule, so nothing
 * changes for the application. A comment after `uses:` stays; a comment
 * after a `- item` stays on that item's line.
 */
function listToBlockMap(doc, u, label) {
  const ports = withPorts(u.items);
  // refuse: a name listed twice would become a duplicated key.
  if (new Set(u.items.map((it) => it.name)).size !== u.items.length) {
    throw new Error(usesMessage(label, 'lists a name twice'));
  }
  const e = u.entry;
  const inner = e.indent + doc.model.step;
  if (u.form === 'block') {
    u.items.forEach((it, k) => {
      const L = doc.lines[it.i];
      // Items level with `uses:` are fine for a list but not for a mapping.
      const indent = L.indent > e.indent ? L.indent : inner;
      L.t = `${pad(indent)}${emitString(it.name)}: ${ports[k].port}${L.t.slice(it.end)}`;
    });
  } else {
    if (e.value !== '') replaceValue(doc, e, '');
    insertLines(doc, e.i + 1, u.items.map((it, k) => `${pad(inner)}${emitString(it.name)}: ${ports[k].port}`));
  }
  refresh(doc);
}

/** Appends `name: port` to a mapping-form (or empty) `uses`, in its own style. */
function addToMap(doc, u, written, port) {
  const last = u.items[u.items.length - 1];
  if (u.form === 'flowmap') {
    if (!last) {
      replaceValue(doc, u.entry, `{${written}: ${port}}`);
    } else {
      const L = doc.lines[u.entry.i];
      L.t = `${L.t.slice(0, last.pEnd)}, ${written}: ${port}${L.t.slice(last.pEnd)}`;
    }
    return;
  }
  const indent = last ? doc.lines[last.i].indent : u.entry.indent + doc.model.step;
  insertLines(doc, last ? last.i + 1 : u.entry.i + 1, [`${pad(indent)}${written}: ${port}`]);
}

/**
 * Adds `to` to the `uses` of service or job `from`.
 *
 * Without `port` the list forms stay as they are (ports are automatic), and
 * a mapping gets `to` with the next free port from 10000. With `port`, the
 * entry is written as `to: port`: a missing `uses` is created as a block
 * mapping, a mapping keeps its style, a list is converted to a block mapping
 * first (see listToBlockMap). No change if `to` is already there on that
 * port, or there at all when no port is asked for.
 */
export function addUse(text, from, to, port) {
  const want = port === undefined || port === null ? null : requirePort(port);
  const doc = load(text);
  const res = requireUser(doc, from);
  const target = findResource(doc, to);
  if (target.kind === 'job') throw new Error(`${where(target)} is a job; only services and databases can be used`);
  if (target.kind === 'bucket' && want !== null) {
    throw new Error(`${where(target)} is a bucket; buckets are reached over HTTPS and do not take a local port`);
  }
  if (from === to) throw new Error(`${where(res)} cannot use itself`);
  const label = where(res);
  const { fields, uses } = usesForEdit(doc, res);
  const buckets = bucketNamesOf(doc);
  const written = emitString(to);
  if (!uses) {
    // New key after the resource's last line: the short form, or a block
    // mapping when a port is asked for.
    const indent = childIndentOf(doc, res.entry, fields);
    insertLines(
      doc,
      res.entry.end,
      want === null ? [`${pad(indent)}uses: [${written}]`] : [`${pad(indent)}uses:`, `${pad(indent + doc.model.step)}${written}: ${want}`],
    );
    return serialize(doc);
  }
  const ports = withPorts(uses.items, buckets);
  const at = uses.items.findIndex((it) => it.name === to);
  if (at >= 0) {
    if (want === null || ports[at].port === want) return text;
    throw new Error(`${label}.uses already has ${JSON.stringify(to)} on port ${ports[at].port}; use setUsePort to change it`);
  }
  if (target.kind === 'bucket' && isMapForm(uses)) {
    throw new Error(`${label}.uses maps names to local ports, and buckets do not take a local port; ${EDIT_TEXT}`);
  }
  if (want !== null && uses.items.some((it) => buckets.has(it.name))) {
    throw new Error(`${label}.uses includes a bucket and cannot be converted to port mappings; ${EDIT_TEXT}`);
  }
  if (want === null && !isMapForm(uses)) {
    if (uses.form === 'block') {
      // One more `- item` line, written like the last one.
      const last = uses.items[uses.items.length - 1];
      insertLines(doc, last.i + 1, [doc.lines[last.i].t.slice(0, last.start) + written]);
    } else if (uses.items.length === 0) {
      // `uses: []`, `uses:` or `uses: null`.
      replaceValue(doc, uses.entry, `[${written}]`);
    } else {
      const L = doc.lines[uses.entry.i];
      const last = uses.items[uses.items.length - 1];
      L.t = `${L.t.slice(0, last.end)}, ${written}${L.t.slice(last.end)}`;
    }
    return serialize(doc);
  }
  let p = want;
  if (p === null) {
    // A mapping, no port asked for: the next free one by the automatic rule.
    const used = new Set(ports.map((x) => x.port));
    p = PORT_AUTO_FIRST;
    while (used.has(p)) p++;
    if (p > PORT_MAX) throw new Error(`${label}.uses has no free port left`);
  }
  const clash = ports.find((x) => x.port === p);
  // refuse: two dependencies cannot share a local port.
  if (clash) throw new Error(`${label}.uses already has port ${p}, for ${JSON.stringify(clash.name)}; choose another port`);
  let u = uses;
  if (!isMapForm(u)) {
    listToBlockMap(doc, u, label);
    u = reparseUses(doc, from);
  }
  addToMap(doc, u, written, p);
  return serialize(doc);
}

/**
 * Sets the local port of an entry already in the `uses` of `from`. A list
 * form is converted to a block mapping first (every other entry keeps the
 * port it had automatically), which also pins this entry's port.
 */
export function setUsePort(text, from, to, port) {
  // refuse: going back to an automatic port is not something a mapping can say.
  if (port === null || port === undefined) throw new Error('a port is required; an entry of a mapping cannot go back to an automatic port');
  const want = requirePort(port);
  const doc = load(text);
  const res = requireUser(doc, from);
  const buckets = bucketNamesOf(doc);
  if (buckets.has(String(to))) throw new Error(`buckets.${to} is a bucket and does not take a local port`);
  const label = where(res);
  let { uses } = usesForEdit(doc, res);
  const at = uses ? uses.items.findIndex((it) => it.name === to) : -1;
  if (at < 0) throw new Error(`${label}.uses does not have ${JSON.stringify(String(to))}; add it first`);
  if (uses.items.some((it) => buckets.has(it.name))) {
    throw new Error(`${label}.uses includes a bucket and cannot be converted to port mappings; ${EDIT_TEXT}`);
  }
  const clash = withPorts(uses.items, buckets).find((x, k) => k !== at && x.port === want);
  if (clash) throw new Error(`${label}.uses already has port ${want}, for ${JSON.stringify(clash.name)}; choose another port`);
  let changed = false;
  if (!isMapForm(uses)) {
    listToBlockMap(doc, uses, label);
    uses = reparseUses(doc, from);
    changed = true;
  }
  const it = uses.items[at];
  if (it.port !== want) {
    const L = doc.lines[it.i];
    L.t = L.t.slice(0, it.pStart) + String(want) + L.t.slice(it.pEnd);
    changed = true;
  }
  return changed ? serialize(doc) : text;
}

/** Removes `to` from the `uses` of `from`. No change if it is not there. */
export function removeUse(text, from, to) {
  const doc = load(text);
  const name = requireUser(doc, from).name;
  let changed = false;
  for (let guard = 0; guard < 10000; guard++) {
    const res = findResource(doc, name);
    const { uses } = usesForEdit(doc, res);
    if (!uses || !dropOneUse(doc, res, uses, String(to))) break;
    changed = true;
  }
  return changed ? serialize(doc) : text;
}

// ---------------------------------------------------------------------------
// Fields
// ---------------------------------------------------------------------------

const PATH_KEY = /^[A-Za-z_][A-Za-z0-9_-]*$/;

/** Throws unless `entry` holds a one-line scalar (or nothing) that may be overwritten. */
function requireScalar(doc, entry, label) {
  const v = entry.value;
  let more = false;
  for (let i = entry.i + 1; i < entry.end; i++) {
    const k = doc.lines[i].kind;
    if (k === 'content' || k === 'scalar') more = true;
  }
  // refuse: `key: |` / `key: >` — the value is the indented text below.
  if (BLOCK_SCALAR_VALUE.test(v)) throw new Error(`${label} is a multi-line block (| or >); ${EDIT_TEXT}`);
  if (v === '') {
    // refuse: a nested mapping or list where a single value is expected.
    if (more) throw new Error(`${label} is a list or mapping, not a single value; ${EDIT_TEXT}`);
    return;
  }
  // refuse: `key: &a value`, `key: *a`.
  if (v[0] === '&' || v[0] === '*') throw new Error(`${label} uses a YAML anchor or alias; ${EDIT_TEXT}`);
  // refuse: `key: [a, b]`, `key: {a: b}`.
  if (v[0] === '[' || v[0] === '{') throw new Error(`${label} is a list or mapping, not a single value; ${EDIT_TEXT}`);
  // refuse: `key: !!str 5`.
  if (v[0] === '!') throw new Error(`${label} has a YAML tag (!); ${EDIT_TEXT}`);
  // refuse: quoted or plain text continued on following lines.
  if (entry.open || more) throw new Error(`${label} spans several lines; ${EDIT_TEXT}`);
  if ((v[0] === '"' || v[0] === "'") && closeQuote(v, 0) !== v.length - 1) {
    throw new Error(`${label} is not a simple value; ${EDIT_TEXT}`);
  }
}

/** Does the value already written mean exactly `value`? Then the line is left as the user wrote it. */
function sameValue(raw, value) {
  if (raw === '') return false;
  const quoted = raw[0] === '"' || raw[0] === "'";
  if (typeof value === 'string') return quoted ? decodeQuoted(raw) === value : raw === value && !looksNonString(raw);
  if (quoted) return false;
  if (typeof value === 'boolean') return raw === String(value);
  return /^[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?$/.test(raw) && Number(raw) === value;
}

/**
 * Sets, creates or removes one field of a resource. `path` is dotted, e.g.
 * `replicas` or `resources.cpu`. A string value is written as a string
 * (quoted when a YAML parser would otherwise read it as something else), a
 * number or boolean as such; null or undefined removes the key, and a parent
 * mapping left without keys is removed with it.
 */
export function setField(text, name, path, value) {
  if (typeof path !== 'string' || path === '') throw new Error('a field path is required');
  const segs = path.split('.');
  for (const s of segs) {
    if (!PATH_KEY.test(s)) throw new Error(`${JSON.stringify(path)} is not a field path this editor can change`);
  }
  const remove = value === null || value === undefined;
  const doc = load(text);
  const res = findResource(doc, name);
  const written = remove ? '' : emitValue(value, path);
  const step = doc.model.step;

  // Walk down to the mapping that holds the last key.
  const chain = []; // { entry, fields } from the resource down
  let label = where(res);
  let parent = res.entry;
  let fields = openMapping(doc, parent, label);
  chain.push({ entry: parent, fields });
  let s = 0;
  for (; s < segs.length - 1; s++) {
    const next = uniqueField(fields, segs[s], label);
    if (!next) break;
    label += `.${segs[s]}`;
    parent = next;
    fields = openMapping(doc, parent, label);
    chain.push({ entry: parent, fields });
  }

  if (s < segs.length - 1) {
    // A parent mapping is missing: nothing to remove, or create the chain.
    if (remove) return text;
    const out = [];
    let indent = childIndentOf(doc, parent, fields);
    for (let k = s; k < segs.length - 1; k++, indent += step) out.push(`${pad(indent)}${emitString(segs[k])}:`);
    out.push(`${pad(indent)}${emitString(segs[segs.length - 1])}: ${written}`);
    insertLines(doc, parent.end, out);
    return serialize(doc);
  }

  const key = segs[segs.length - 1];
  const found = uniqueField(fields, key, label);
  const full = `${label}.${key}`;

  if (remove) {
    if (!found) return text;
    // Remove the key; a parent (never the resource itself) left empty goes too.
    let target = found;
    for (let d = chain.length - 1; d > 0 && chain[d].fields.length === 1; d--) target = chain[d].entry;
    // refuse: something elsewhere may refer to an anchor defined in the removed lines.
    if (definesAnchor(doc, target.i, target.end)) throw new Error(`${full} defines a YAML anchor (&); ${EDIT_TEXT}`);
    removeRange(doc, target.i, target.end, -1);
    return serialize(doc);
  }

  if (!found) {
    insertLines(doc, parent.end, [`${pad(childIndentOf(doc, parent, fields))}${emitString(key)}: ${written}`]);
    return serialize(doc);
  }
  requireScalar(doc, found, full);
  if (sameValue(found.value, value)) return text;
  replaceValue(doc, found, written);
  return serialize(doc);
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/**
 * Where a resource's block is: { kind, start, end } in 0-based line numbers,
 * `end` exclusive, `start` at the key line. null when absent or unreadable.
 */
export function resourceRange(text, name) {
  try {
    const doc = parseDoc(text, false);
    const res = refresh(doc).resources.find((r) => r.name === name);
    return res ? { kind: res.kind, start: res.entry.i, end: res.entry.end } : null;
  } catch {
    return null;
  }
}

/** The items of a resource's `uses`, read leniently: [{ name, port? }]. May throw. */
function readUses(doc, res) {
  if (res.kind === 'database' || res.kind === 'bucket') return [];
  if (res.entry.value !== '') return guessFlowUses(doc, res.entry) || [];
  const entry = fieldsOf(doc, res.entry).find((f) => f.key === 'uses');
  return entry ? parseUses(doc, entry, where(res)).items : [];
}

/**
 * The `uses` of one service or job, in order: [{ name, port, explicit }].
 * `port` is the effective local port: the one written, or the one the
 * automatic rule gives (`explicit` false). Never throws; [] when the
 * resource or its `uses` is absent or cannot be read.
 */
export function usesOf(text, name) {
  try {
    const doc = parseDoc(text, false);
    const m = refresh(doc);
    const res = m.resources.find((r) => r.name === name);
    return res ? withPorts(readUses(doc, res), bucketNamesOf(doc)) : [];
  } catch {
    return [];
  }
}

/**
 * Every service, job, database and bucket in document order, with `uses` (names)
 * and `ports` (name -> effective local port).
 * Best effort: never throws; what cannot be read is left out or has no uses.
 * Resources of a section written in `{ }` form are not listed.
 */
export function listResources(text) {
  const out = [];
  try {
    const doc = parseDoc(text, false);
    const m = refresh(doc);
    const buckets = bucketNamesOf(doc);
    for (const res of m.resources) {
      let items = [];
      try {
        items = withPorts(readUses(doc, res), buckets);
      } catch {
        items = [];
      }
      const ports = {};
      for (const it of items) if (it.port !== null && !Object.hasOwn(ports, it.name)) ports[it.name] = it.port;
      out.push({ kind: res.kind, name: res.name, uses: items.map((it) => it.name), ports });
    }
  } catch {
    // keep what was collected
  }
  return out;
}

/**
 * Computes a compact line-by-line diff between `before` and `after`.
 * Returns `{ changed, hunks }` where each hunk is `{ header, lines: [{ kind: 'ctx'|'add'|'del', oldNo, newNo, text }] }`.
 */
export function diffLines(before, after, context = 3) {
  const split = (s) => {
    if (!s) return [];
    const lines = String(s).replace(/\r\n/g, '\n').split('\n');
    if (lines.length && lines[lines.length - 1] === '') lines.pop();
    return lines;
  };
  const a = split(before);
  const b = split(after);
  if (a.length === b.length && a.every((v, i) => v === b[i])) return { changed: false, hunks: [] };

  // Trim common prefix and suffix before LCS so large specs diff in microseconds.
  let pre = 0;
  while (pre < a.length && pre < b.length && a[pre] === b[pre]) pre++;
  let suf = 0;
  while (suf < a.length - pre && suf < b.length - pre && a[a.length - 1 - suf] === b[b.length - 1 - suf]) suf++;

  const ma = a.slice(pre, a.length - suf);
  const mb = b.slice(pre, b.length - suf);
  const raw = [];
  for (let i = 0; i < pre; i++) raw.push({ kind: 'ctx', oldNo: i + 1, newNo: i + 1, text: a[i] });

  if (ma.length * mb.length <= 250000) {
    const W = mb.length + 1;
    const dp = new Int32Array((ma.length + 1) * W);
    for (let i = ma.length - 1; i >= 0; i--) {
      for (let j = mb.length - 1; j >= 0; j--) {
        dp[i * W + j] = ma[i] === mb[j] ? 1 + dp[(i + 1) * W + (j + 1)] : Math.max(dp[(i + 1) * W + j], dp[i * W + (j + 1)]);
      }
    }
    let i = 0, j = 0;
    while (i < ma.length && j < mb.length) {
      if (ma[i] === mb[j]) {
        raw.push({ kind: 'ctx', oldNo: pre + i + 1, newNo: pre + j + 1, text: ma[i] });
        i++; j++;
      } else if (dp[(i + 1) * W + j] >= dp[i * W + (j + 1)]) {
        raw.push({ kind: 'del', oldNo: pre + i + 1, newNo: null, text: ma[i++] });
      } else {
        raw.push({ kind: 'add', oldNo: null, newNo: pre + j + 1, text: mb[j++] });
      }
    }
    while (i < ma.length) raw.push({ kind: 'del', oldNo: pre + i + 1, newNo: null, text: ma[i++] });
    while (j < mb.length) raw.push({ kind: 'add', oldNo: null, newNo: pre + j + 1, text: mb[j++] });
  } else {
    ma.forEach((t, i) => raw.push({ kind: 'del', oldNo: pre + i + 1, newNo: null, text: t }));
    mb.forEach((t, j) => raw.push({ kind: 'add', oldNo: null, newNo: pre + j + 1, text: t }));
  }

  for (let k = 0; k < suf; k++) {
    raw.push({ kind: 'ctx', oldNo: a.length - suf + k + 1, newNo: b.length - suf + k + 1, text: a[a.length - suf + k] });
  }

  const changedIdx = [];
  raw.forEach((row, idx) => { if (row.kind !== 'ctx') changedIdx.push(idx); });
  if (!changedIdx.length) return { changed: false, hunks: [] };

  const ranges = [];
  for (const idx of changedIdx) {
    const s = Math.max(0, idx - context);
    const e = Math.min(raw.length - 1, idx + context);
    const last = ranges[ranges.length - 1];
    if (last && s <= last[1] + 1) last[1] = Math.max(last[1], e);
    else ranges.push([s, e]);
  }

  const hunks = ranges.map(([s, e]) => {
    const slice = raw.slice(s, e + 1);
    const oldStart = (slice.find((l) => l.oldNo !== null) || { oldNo: 1 }).oldNo;
    const newStart = (slice.find((l) => l.newNo !== null) || { newNo: 1 }).newNo;
    const oldCount = slice.filter((l) => l.oldNo !== null).length;
    const newCount = slice.filter((l) => l.newNo !== null).length;
    return { header: `@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`, lines: slice };
  });
  return { changed: true, hunks };
}
