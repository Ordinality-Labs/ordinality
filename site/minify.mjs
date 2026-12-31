import vm from 'node:vm';

/**
 * Minify CSS while preserving string literals, calc() operator spacing, and media queries.
 */
export function minifyCss(source) {
  let out = '';
  let i = 0;
  const len = source.length;
  let inString = null;

  // Pass 1: strip comments and collapse whitespace outside strings.
  while (i < len) {
    const ch = source[i];
    if (inString) {
      out += ch;
      if (ch === '\\' && i + 1 < len) {
        out += source[i + 1];
        i += 2;
        continue;
      }
      if (ch === inString) inString = null;
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      inString = ch;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === '/' && source[i + 1] === '*') {
      const end = source.indexOf('*/', i + 2);
      if (end === -1) break;
      i = end + 2;
      continue;
    }
    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' || ch === '\f') {
      while (
        i < len &&
        (source[i] === ' ' ||
          source[i] === '\t' ||
          source[i] === '\n' ||
          source[i] === '\r' ||
          source[i] === '\f')
      ) {
        i += 1;
      }
      if (out.length > 0 && out[out.length - 1] !== ' ') {
        out += ' ';
      }
      continue;
    }
    out += ch;
    i += 1;
  }

  // Pass 2: remove spaces around safe CSS structural tokens outside strings.
  let res = '';
  inString = null;
  for (let j = 0; j < out.length; j += 1) {
    const ch = out[j];
    if (inString) {
      res += ch;
      if (ch === '\\' && j + 1 < out.length) {
        res += out[j + 1];
        j += 1;
        continue;
      }
      if (ch === inString) inString = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      inString = ch;
      res += ch;
      continue;
    }
    if (ch === ' ') {
      const prev = res[res.length - 1] || '';
      const next = out[j + 1] || '';
      // Keep space after ':' in selectors/pseudo-classes only when not needed; in CSS declarations
      // removing space around '{', '}', ';', ',', '>' is always safe, and after ':' is safe.
      if (
        prev === '{' ||
        prev === '}' ||
        prev === ';' ||
        prev === ',' ||
        prev === '>' ||
        prev === ':' ||
        next === '{' ||
        next === '}' ||
        next === ';' ||
        next === ',' ||
        next === '>'
      ) {
        continue;
      }
    }
    if (ch === ';' && out[j + 1] === '}') {
      continue;
    }
    res += ch;
  }
  return res.trim();
}

const REGEX_PREV_KEYWORDS = new Set([
  'return',
  'case',
  'throw',
  'in',
  'instanceof',
  'typeof',
  'void',
  'delete',
  'new',
  'do',
  'else',
  'of',
  'yield',
  'await'
]);

function isIdentChar(ch) {
  if (!ch) return false;
  const code = ch.charCodeAt(0);
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 95 ||
    code === 36 ||
    code >= 128
  );
}

function canPrecedeRegex(prevToken) {
  if (!prevToken) return true;
  if (prevToken.type === 'word') {
    return REGEX_PREV_KEYWORDS.has(prevToken.value);
  }
  if (prevToken.type === 'punct') {
    const v = prevToken.value;
    return v !== ')' && v !== ']' && v !== '++' && v !== '--';
  }
  return false;
}

/**
 * Minify JavaScript safely using a lexical scanner that preserves strings,
 * template literals, regex literals, and ASI boundaries, then validates syntax via node:vm.
 */
export function minifyJs(source, filename = 'bundle.js') {
  const len = source.length;
  let i = 0;
  let out = '';
  let prevToken = null; // { type: 'word' | 'string' | 'regex' | 'punct', value: string }
  let pendingSpace = false;
  let pendingNewline = false;

  function emit(text, token) {
    if (pendingNewline) {
      // Preserve newline when ASI could be affected, or emit nothing after safe punctuators.
      const prev = prevToken;
      const safeNoBreak =
        prev &&
        prev.type === 'punct' &&
        (prev.value === '{' ||
          prev.value === ';' ||
          prev.value === ',' ||
          prev.value === '(' ||
          prev.value === '[' ||
          prev.value === ':');
      if (!safeNoBreak && out.length > 0 && out[out.length - 1] !== '\n') {
        out += '\n';
      }
    } else if (pendingSpace) {
      const prev = prevToken;
      const needsSpace =
        prev &&
        ((prev.type === 'word' && token.type === 'word') ||
          (prev.type === 'word' && token.type === 'regex') ||
          (prev.type === 'punct' &&
            token.type === 'punct' &&
            ((prev.value === '+' && (token.value === '+' || token.value === '++')) ||
              (prev.value === '-' && (token.value === '-' || token.value === '--')) ||
              (prev.value === '/' && token.value === '/'))));
      if (needsSpace) {
        out += ' ';
      }
    }
    pendingSpace = false;
    pendingNewline = false;
    out += text;
    prevToken = token;
  }

  function scanTemplateLiteral() {
    let buf = '`';
    i += 1;
    while (i < len) {
      const ch = source[i];
      if (ch === '\\' && i + 1 < len) {
        buf += ch + source[i + 1];
        i += 2;
        continue;
      }
      if (ch === '`') {
        buf += '`';
        i += 1;
        return buf;
      }
      if (ch === '$' && source[i + 1] === '{') {
        buf += '${';
        i += 2;
        let depth = 1;
        while (i < len && depth > 0) {
          const c = source[i];
          if (c === '"' || c === "'") {
            buf += scanQuotedString(c);
            continue;
          }
          if (c === '`') {
            buf += scanTemplateLiteral();
            continue;
          }
          if (c === '{') depth += 1;
          else if (c === '}') depth -= 1;
          buf += c;
          i += 1;
        }
        continue;
      }
      buf += ch;
      i += 1;
    }
    return buf;
  }

  function scanQuotedString(quote) {
    let buf = quote;
    i += 1;
    while (i < len) {
      const ch = source[i];
      if (ch === '\\' && i + 1 < len) {
        buf += ch + source[i + 1];
        i += 2;
        continue;
      }
      buf += ch;
      i += 1;
      if (ch === quote) break;
    }
    return buf;
  }

  function scanRegexLiteral() {
    let buf = '/';
    i += 1;
    let inClass = false;
    while (i < len) {
      const ch = source[i];
      if (ch === '\\' && i + 1 < len) {
        buf += ch + source[i + 1];
        i += 2;
        continue;
      }
      if (ch === '[') inClass = true;
      else if (ch === ']') inClass = false;
      buf += ch;
      i += 1;
      if (ch === '/' && !inClass) break;
    }
    while (i < len && /[a-z]/i.test(source[i])) {
      buf += source[i];
      i += 1;
    }
    return buf;
  }

  while (i < len) {
    const ch = source[i];

    // Whitespace
    if (ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v' || ch === '\r') {
      pendingSpace = true;
      i += 1;
      continue;
    }
    if (ch === '\n') {
      pendingNewline = true;
      i += 1;
      continue;
    }

    // Comments
    if (ch === '/' && source[i + 1] === '/') {
      i += 2;
      while (i < len && source[i] !== '\n') i += 1;
      pendingNewline = true;
      continue;
    }
    if (ch === '/' && source[i + 1] === '*') {
      const end = source.indexOf('*/', i + 2);
      if (end === -1) break;
      if (source.slice(i + 2, end).includes('\n')) {
        pendingNewline = true;
      } else {
        pendingSpace = true;
      }
      i = end + 2;
      continue;
    }

    // Strings & template literals
    if (ch === '"' || ch === "'") {
      const str = scanQuotedString(ch);
      emit(str, { type: 'string', value: str });
      continue;
    }
    if (ch === '`') {
      const tpl = scanTemplateLiteral();
      emit(tpl, { type: 'string', value: tpl });
      continue;
    }

    // Regex literal vs division operator
    if (ch === '/' && canPrecedeRegex(prevToken)) {
      const rx = scanRegexLiteral();
      emit(rx, { type: 'regex', value: rx });
      continue;
    }

    // Identifiers & numbers
    if (isIdentChar(ch)) {
      let start = i;
      i += 1;
      while (i < len && isIdentChar(source[i])) i += 1;
      // Handle scientific notation like 1e-5 or 1e+5
      if (
        source[start] >= '0' &&
        source[start] <= '9' &&
        (source[i - 1] === 'e' || source[i - 1] === 'E') &&
        (source[i] === '+' || source[i] === '-')
      ) {
        i += 1;
        while (i < len && isIdentChar(source[i])) i += 1;
      }
      const word = source.slice(start, i);
      emit(word, { type: 'word', value: word });
      continue;
    }

    // Multi-char punctuators relevant to regex/space disambiguation
    const two = source.slice(i, i + 2);
    if (two === '++' || two === '--') {
      emit(two, { type: 'punct', value: two });
      i += 2;
      continue;
    }

    emit(ch, { type: 'punct', value: ch });
    i += 1;
  }

  const minified = out.trim();
  // Validate syntax at build time so minification can never emit broken JS.
  new vm.Script(minified, { filename });
  return minified;
}

/**
 * Minify HTML by stripping comments and collapsing safe inter-tag whitespace
 * while preserving exact whitespace inside <pre>, <script>, <style>, and <textarea>.
 */
export function minifyHtml(source) {
  const preserved = [];
  const withPlaceholders = source.replace(
    /<(pre|script|style|textarea)\b[^>]*>[\s\S]*?<\/\1>/gi,
    match => {
      const idx = preserved.length;
      preserved.push(match);
      return `\u0000ORD_HTML_PRESERVE_${idx}\u0000`;
    }
  );
  const stripped = withPlaceholders
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/>\s+</g, '><')
    .replace(/\n\s+/g, ' ')
    .trim();
  return stripped.replace(/\u0000ORD_HTML_PRESERVE_(\d+)\u0000/g, (_, idx) => preserved[Number(idx)]);
}
