import vm from 'node:vm';

/**
 * Minify CSS while preserving string literals, calc() operator spacing, and media queries.
 */
export function minifyCss(source) {
  const pass1 = [];
  let lastChar = '';
  let i = 0;
  const len = source.length;
  let inString = null;

  // Pass 1: strip comments and collapse whitespace outside strings.
  while (i < len) {
    const ch = source[i];
    if (inString) {
      pass1.push(ch);
      lastChar = ch;
      if (ch === '\\' && i + 1 < len) {
        const nextCh = source[i + 1];
        pass1.push(nextCh);
        lastChar = nextCh;
        i += 2;
        continue;
      }
      if (ch === inString) inString = null;
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      inString = ch;
      pass1.push(ch);
      lastChar = ch;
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
      if (pass1.length > 0 && lastChar !== ' ') {
        pass1.push(' ');
        lastChar = ' ';
      }
      continue;
    }
    pass1.push(ch);
    lastChar = ch;
    i += 1;
  }

  const out = pass1.join('');

  // Pass 2: remove spaces around safe CSS structural tokens outside strings.
  const pass2 = [];
  let prev = '';
  inString = null;
  for (let j = 0; j < out.length; j += 1) {
    const ch = out[j];
    if (inString) {
      pass2.push(ch);
      prev = ch;
      if (ch === '\\' && j + 1 < out.length) {
        const nextCh = out[j + 1];
        pass2.push(nextCh);
        prev = nextCh;
        j += 1;
        continue;
      }
      if (ch === inString) inString = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      inString = ch;
      pass2.push(ch);
      prev = ch;
      continue;
    }
    if (ch === ' ') {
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
    pass2.push(ch);
    prev = ch;
  }
  return pass2.join('').trim();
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
export function minifyJs(source, filename = 'bundle.js', { isModule = false } = {}) {
  const len = source.length;
  let i = 0;
  const parts = [];
  let lastChar = '';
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
      if (!safeNoBreak && parts.length > 0 && lastChar !== '\n') {
        parts.push('\n');
        lastChar = '\n';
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
        parts.push(' ');
        lastChar = ' ';
      }
    }
    pendingSpace = false;
    pendingNewline = false;
    if (text.length > 0) {
      parts.push(text);
      lastChar = text[text.length - 1];
    }
    prevToken = token;
  }

  function scanTemplateLiteral() {
    const start = i;
    i += 1;
    while (i < len) {
      const ch = source[i];
      if (ch === '\\' && i + 1 < len) {
        i += 2;
        continue;
      }
      if (ch === '`') {
        i += 1;
        return source.slice(start, i);
      }
      if (ch === '$' && source[i + 1] === '{') {
        i += 2;
        let depth = 1;
        while (i < len && depth > 0) {
          const c = source[i];
          if (c === '"' || c === "'") {
            scanQuotedString(c);
            continue;
          }
          if (c === '`') {
            scanTemplateLiteral();
            continue;
          }
          if (c === '{') depth += 1;
          else if (c === '}') depth -= 1;
          i += 1;
        }
        continue;
      }
      i += 1;
    }
    return source.slice(start, i);
  }

  function scanQuotedString(quote) {
    const start = i;
    i += 1;
    while (i < len) {
      const ch = source[i];
      if (ch === '\\' && i + 1 < len) {
        i += 2;
        continue;
      }
      i += 1;
      if (ch === quote) break;
    }
    return source.slice(start, i);
  }

  function scanRegexLiteral() {
    const start = i;
    i += 1;
    let inClass = false;
    while (i < len) {
      const ch = source[i];
      if (ch === '\\' && i + 1 < len) {
        i += 2;
        continue;
      }
      if (ch === '[') inClass = true;
      else if (ch === ']') inClass = false;
      i += 1;
      if (ch === '/' && !inClass) break;
    }
    while (i < len && /[a-z]/i.test(source[i])) {
      i += 1;
    }
    return source.slice(start, i);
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

  const minified = parts.join('').trim();
  // Validate syntax at build time so minification can never emit broken JS.
  const validationSource = isModule
    ? minified.replace(
        /\bexport\s+(?:default\s+|(?=(?:const|let|var|function|async\s+function|class)\b))/g,
        match => (match.includes('default') ? 'void ' : '')
      )
    : minified;
  new vm.Script(validationSource, { filename });
  return minified;
}

const RAW_HTML_TAGS = new Set(['pre', 'code', 'script', 'style', 'textarea']);
const STRUCTURAL_HTML_TAGS = new Set([
  '!doctype',
  'html',
  'head',
  'body',
  'meta',
  'link',
  'title',
  'style',
  'script',
  'header',
  'footer',
  'nav',
  'main',
  'section',
  'article',
  'aside',
  'div',
  'p',
  'h1',
  'h2',
  'h3',
  'h4',
  'h5',
  'h6',
  'ul',
  'ol',
  'li',
  'dl',
  'dt',
  'dd',
  'table',
  'thead',
  'tbody',
  'tfoot',
  'tr',
  'th',
  'td',
  'form',
  'fieldset',
  'legend',
  'figure',
  'figcaption',
  'details',
  'summary',
  'blockquote',
  'hr',
  'br',
  'svg',
  'g',
  'path',
  'rect',
  'circle',
  'line',
  'polyline',
  'polygon',
  'defs',
  'use',
  'template',
  'noscript',
  'option',
  'optgroup',
  'select',
  'caption',
  'colgroup',
  'col'
]);

function peekTagInfo(source, start) {
  if (start >= source.length || source[start] !== '<') return null;
  if (source.startsWith('<!--', start)) return null;
  const match = source.slice(start, start + 32).match(/^<(\/?)([!a-z][a-z0-9-]*)/i);
  if (!match) return null;
  return { isClose: match[1] === '/', name: match[2].toLowerCase() };
}

/**
 * Minify HTML safely by stripping comments and collapsing inter-tag / text whitespace
 * while preserving raw regions (<pre>, <code>, <script>, <style>, <textarea>),
 * quoted attribute values, and inline element spacing.
 */
export function minifyHtml(source) {
  const len = source.length;
  let i = 0;
  const parts = [];
  let rawTag = null;
  let prevTag = null;

  while (i < len) {
    if (rawTag !== null) {
      const closeRe = new RegExp(`</${rawTag}\\s*>`, 'ig');
      closeRe.lastIndex = i;
      const match = closeRe.exec(source);
      if (!match) {
        parts.push(source.slice(i));
        break;
      }
      const end = match.index + match[0].length;
      parts.push(source.slice(i, end));
      prevTag = { name: rawTag, isClose: true };
      rawTag = null;
      i = end;
      continue;
    }

    if (source.startsWith('<!--', i)) {
      const end = source.indexOf('-->', i + 4);
      if (end === -1) break;
      i = end + 3;
      continue;
    }

    if (source[i] === '<') {
      const start = i;
      i += 1;
      let quote = null;
      while (i < len) {
        const ch = source[i];
        if (quote) {
          if (ch === quote) quote = null;
        } else if (ch === '"' || ch === "'") {
          quote = ch;
        } else if (ch === '>') {
          i += 1;
          break;
        }
        i += 1;
      }
      const tagText = source.slice(start, i);
      parts.push(tagText);
      const info = peekTagInfo(tagText, 0);
      if (info) {
        prevTag = info;
        const selfClosing = tagText.endsWith('/>');
        if (!info.isClose && !selfClosing && RAW_HTML_TAGS.has(info.name)) {
          rawTag = info.name;
        }
      }
      continue;
    }

    const textStart = i;
    while (i < len && source[i] !== '<') {
      i += 1;
    }
    const rawText = source.slice(textStart, i);
    const nextTag = peekTagInfo(source, i);
    if (/^\s+$/.test(rawText)) {
      const prevStructural = !prevTag || STRUCTURAL_HTML_TAGS.has(prevTag.name);
      const nextStructural = !nextTag || STRUCTURAL_HTML_TAGS.has(nextTag.name);
      if (!prevStructural && !nextStructural) {
        parts.push(' ');
      }
      continue;
    }

    let collapsed = rawText.replace(/\s+/g, ' ');
    if (!prevTag || (!prevTag.isClose && STRUCTURAL_HTML_TAGS.has(prevTag.name))) {
      collapsed = collapsed.replace(/^ /, '');
    }
    if (!nextTag || (nextTag.isClose && STRUCTURAL_HTML_TAGS.has(nextTag.name))) {
      collapsed = collapsed.replace(/ $/, '');
    }
    if (collapsed.length > 0) {
      parts.push(collapsed);
    }
  }

  return parts.join('').trim();
}
