const htmlEntities = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  middot: '·',
  bull: '•',
  mdash: '—',
  ndash: '–',
  rsquo: '’',
  lsquo: '‘',
  rdquo: '”',
  ldquo: '“',
  rarr: '→',
  larr: '←',
  uarr: '↑',
  darr: '↓',
  harr: '↔',
  times: '×',
  divide: '÷',
  minus: '−',
  plusmn: '±',
  hellip: '…',
  copy: '©',
  reg: '®',
  trade: '™',
  deg: '°',
  sect: '§'
};

const VOID_HTML_ELEMENTS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img',
  'input', 'link', 'meta', 'param', 'source', 'track', 'wbr'
]);

const CHROME_BUTTON_CLASSES = new Set([
  'copy',
  'capability-probe',
  'filter-btn',
  'fixture-run',
  'fixture-format',
  'docs-filter-reset'
]);

function decodeEntities(text) {
  return text.replace(/&(?:#(\d+)|#x([0-9a-fA-F]+)|([a-zA-Z]+));/g, (match, dec, hex, named) => {
    if (dec) return String.fromCodePoint(Number(dec));
    if (hex) return String.fromCodePoint(Number.parseInt(hex, 16));
    return Object.hasOwn(htmlEntities, named) ? htmlEntities[named] : match;
  });
}

function resolveUrl(origin, href, pagePath = '/') {
  if (href.startsWith('#')) return `${origin}${pagePath}${href}`;
  if (href.startsWith('/')) return `${origin}${href}`;
  return href;
}

function findTagEnd(html, start) {
  let quote = null;
  for (let i = start; i < html.length; i += 1) {
    const ch = html[i];
    if (quote) {
      if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '>') {
      return i;
    }
  }
  return -1;
}

function hasHiddenAttribute(attrs) {
  let i = 0;
  const len = attrs.length;
  while (i < len) {
    while (i < len && /[\s/]/.test(attrs[i])) i += 1;
    if (i >= len) break;
    const nameStart = i;
    while (i < len && !/[\s=/>]/.test(attrs[i])) i += 1;
    const name = attrs.slice(nameStart, i).toLowerCase();
    while (i < len && /\s/.test(attrs[i])) i += 1;
    if (i < len && attrs[i] === '=') {
      i += 1;
      while (i < len && /\s/.test(attrs[i])) i += 1;
      if (i < len && (attrs[i] === '"' || attrs[i] === "'")) {
        const quote = attrs[i];
        i += 1;
        while (i < len && attrs[i] !== quote) i += 1;
        if (i < len) i += 1;
      } else {
        while (i < len && !/[\s/>]/.test(attrs[i])) i += 1;
      }
    }
    if (name === 'hidden') return true;
  }
  return false;
}

export function stripHiddenElements(html) {
  let out = '';
  let i = 0;
  let skipTag = null;
  let skipDepth = 0;

  while (i < html.length) {
    const lt = html.indexOf('<', i);
    if (lt === -1) {
      if (skipTag === null) out += html.slice(i);
      break;
    }
    if (skipTag === null) out += html.slice(i, lt);

    if (html.startsWith('<!--', lt)) {
      const commentEnd = html.indexOf('-->', lt + 4);
      const next = commentEnd === -1 ? html.length : commentEnd + 3;
      if (skipTag === null) out += html.slice(lt, next);
      i = next;
      continue;
    }

    const gt = findTagEnd(html, lt + 1);
    if (gt === -1) {
      if (skipTag === null) out += html.slice(lt);
      break;
    }

    const rawTag = html.slice(lt + 1, gt);
    const trimmedTag = rawTag.trim();

    if (trimmedTag.startsWith('/')) {
      const closeMatch = trimmedTag.slice(1).match(/^([a-zA-Z][a-zA-Z0-9-]*)/);
      const closeName = closeMatch ? closeMatch[1].toLowerCase() : '';
      if (skipTag !== null) {
        if (closeName === skipTag) {
          skipDepth -= 1;
          if (skipDepth === 0) skipTag = null;
        }
      } else {
        out += html.slice(lt, gt + 1);
      }
      i = gt + 1;
      continue;
    }

    const openMatch = trimmedTag.match(/^([a-zA-Z][a-zA-Z0-9-]*)([\s\S]*)$/);
    if (!openMatch) {
      if (skipTag === null) out += html.slice(lt, gt + 1);
      i = gt + 1;
      continue;
    }

    const tagName = openMatch[1].toLowerCase();
    const attrsPart = openMatch[2];
    const isSelfClosing = /\/\s*$/.test(attrsPart);
    const isVoid = isSelfClosing || VOID_HTML_ELEMENTS.has(tagName);

    if (skipTag !== null) {
      if (tagName === skipTag && !isVoid) {
        skipDepth += 1;
      }
      i = gt + 1;
      continue;
    }

    if (hasHiddenAttribute(attrsPart)) {
      if (!isVoid) {
        skipTag = tagName;
        skipDepth = 1;
      }
      i = gt + 1;
      continue;
    }

    out += html.slice(lt, gt + 1);
    i = gt + 1;
  }

  return out;
}

function storeInlineCode(inlineCodes, rawCode, { escapePipes = false } = {}) {
  const stripped = rawCode.replace(/<[^>]+>/g, '');
  let decoded = decodeEntities(stripped).replace(/\s+/g, ' ').trim();
  if (escapePipes) decoded = decoded.replace(/\|/g, '\\|');
  const idx = inlineCodes.push(decoded) - 1;
  return `@@INLINECODE_${idx}@@`;
}

function inlineHtmlToMarkdown(origin, html, pagePath = '/', sharedInlineCodes = null, options = {}) {
  const inlineCodes = sharedInlineCodes ?? [];
  const rendered = decodeEntities(
    html
      .replace(/<code\b[^>]*>([\s\S]*?)<\/code>/gi, (_, code) => storeInlineCode(inlineCodes, code, options))
      .replace(/<a\b[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi, (_, href, label) => {
        const cleanLabel = inlineHtmlToMarkdown(origin, label, pagePath, inlineCodes, options);
        const resolved = resolveUrl(origin, href, pagePath);
        return cleanLabel ? `[${cleanLabel}](${resolved})` : resolved;
      })
      .replace(/<(?:strong|b)\b[^>]*>([\s\S]*?)<\/(?:strong|b)>/gi, (_, inner) => `**${inlineHtmlToMarkdown(origin, inner, pagePath, inlineCodes, options)}**`)
      .replace(/<em\b[^>]*>([\s\S]*?)<\/em>/gi, (_, inner) => `*${inlineHtmlToMarkdown(origin, inner, pagePath, inlineCodes, options)}*`)
      .replace(/<[^>]+>/g, ' ')
  ).replace(/\s+/g, ' ').trim();

  if (sharedInlineCodes !== null) return rendered;
  return rendered.replace(/@@INLINECODE_(\d+)@@/g, (_, idx) => `\`${inlineCodes[Number(idx)]}\``);
}

export function htmlToMarkdown(origin, html, pagePath = '/') {
  const codeBlocks = [];
  const inlineCodes = [];
  let text = stripHiddenElements(html)
    .replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, '')
    .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, '')
    .replace(/<button\b([^>]*)>[\s\S]*?<\/button>/gi, (match, attrs) => {
      const classMatch = attrs.match(/\bclass\s*=\s*(?:"([^"]*)"|'([^']*)')/i);
      if (!classMatch) return match;
      const classes = (classMatch[1] ?? classMatch[2] ?? '').trim().split(/\s+/);
      return classes.some(cls => CHROME_BUTTON_CLASSES.has(cls)) ? '' : match;
    })
    .replace(/<span\b[^>]*aria-hidden="true"[^>]*>[\s\S]*?<\/span>/gi, '')
    .replace(/<pre\b[^>]*>\s*<code\b[^>]*>([\s\S]*?)<\/code>\s*<\/pre>/gi, (_, code) => {
      const idx = codeBlocks.push(decodeEntities(code).replace(/\r\n/g, '\n').trimEnd()) - 1;
      return `\n\n@@CODEBLOCK_${idx}@@\n\n`;
    });

  // Convert HTML tables to Markdown tables.
  text = text.replace(/<table\b[^>]*>([\s\S]*?)<\/table>/gi, (_, tableHtml) => {
    const captionMatch = tableHtml.match(/<caption\b[^>]*>([\s\S]*?)<\/caption>/i);
    const rows = [];
    for (const rowMatch of tableHtml.matchAll(/<tr\b[^>]*>([\s\S]*?)<\/tr>/gi)) {
      const cells = [];
      for (const cellMatch of rowMatch[1].matchAll(/<(?:th|td)\b[^>]*>([\s\S]*?)<\/(?:th|td)>/gi)) {
        cells.push(
          inlineHtmlToMarkdown(origin, cellMatch[1], pagePath, inlineCodes, { escapePipes: true })
            .replace(/\|/g, '\\|')
        );
      }
      if (cells.length > 0) rows.push(cells);
    }
    const out = [];
    if (captionMatch) {
      const caption = inlineHtmlToMarkdown(origin, captionMatch[1], pagePath, inlineCodes);
      if (caption) out.push(`**${caption}**`, '');
    }
    if (rows.length > 0) {
      out.push(`| ${rows[0].join(' | ')} |`);
      out.push(`| ${rows[0].map(() => '---').join(' | ')} |`);
      for (const row of rows.slice(1)) {
        out.push(`| ${row.join(' | ')} |`);
      }
    }
    return `\n\n${out.join('\n')}\n\n`;
  });

  // Convert definition list pairs (<dt>/<dd>) to Markdown bullets.
  text = text.replace(
    /<dt\b[^>]*>([\s\S]*?)<\/dt>\s*<dd\b[^>]*>([\s\S]*?)<\/dd>/gi,
    (_, dt, dd) => `\n- **${inlineHtmlToMarkdown(origin, dt, pagePath, inlineCodes)}**: ${inlineHtmlToMarkdown(origin, dd, pagePath, inlineCodes)}\n`
  );

  // Convert headings (shifted by 2 levels inside each page section).
  text = text.replace(/<h([1-4])\b[^>]*>([\s\S]*?)<\/h\1>/gi, (_, level, inner) => {
    const hashes = '#'.repeat(Math.min(6, Number(level) + 2));
    return `\n\n${hashes} ${inlineHtmlToMarkdown(origin, inner, pagePath, inlineCodes)}\n\n`;
  });

  // Convert list items.
  text = text.replace(/<li\b[^>]*>([\s\S]*?)<\/li>/gi, (_, inner) => {
    const item = inlineHtmlToMarkdown(origin, inner, pagePath, inlineCodes);
    return item ? `\n- ${item}` : '';
  });

  // Convert paragraphs and figure captions.
  text = text.replace(/<(?:p|figcaption)\b[^>]*>([\s\S]*?)<\/(?:p|figcaption)>/gi, (_, inner) => {
    const body = inlineHtmlToMarkdown(origin, inner, pagePath, inlineCodes);
    return body ? `\n\n${body}\n\n` : '';
  });

  // Convert remaining inline elements and strip residual block tags.
  text = text
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(?:div|section|article|aside|figure|ul|ol|dl|noscript|button)>/gi, '\n')
    .replace(/<code\b[^>]*>([\s\S]*?)<\/code>/gi, (_, code) => storeInlineCode(inlineCodes, code))
    .replace(/<a\b[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi, (_, href, label) => {
      const cleanLabel = inlineHtmlToMarkdown(origin, label, pagePath, inlineCodes);
      const resolved = resolveUrl(origin, href, pagePath);
      return cleanLabel ? `[${cleanLabel}](${resolved})` : resolved;
    })
    .replace(/<(?:strong|b)\b[^>]*>([\s\S]*?)<\/(?:strong|b)>/gi, (_, inner) => `**${inlineHtmlToMarkdown(origin, inner, pagePath, inlineCodes)}**`)
    .replace(/<em\b[^>]*>([\s\S]*?)<\/em>/gi, (_, inner) => `*${inlineHtmlToMarkdown(origin, inner, pagePath, inlineCodes)}*`)
    .replace(/<[^>]+>/g, ' ');

  text = decodeEntities(text)
    .split('\n')
    .map(line => line.replace(/[ \t]+/g, ' ').trim())
    .join('\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  return text.replace(/@@(CODEBLOCK|INLINECODE)_(\d+)@@/g, (_, kind, idx) => (
    kind === 'CODEBLOCK'
      ? `\`\`\`\n${codeBlocks[Number(idx)]}\n\`\`\``
      : `\`${inlineCodes[Number(idx)]}\``
  ));
}

export function buildLlmsTxt({ origin, pages, repoDocEntries }) {
  const pageLinks = [
    ...pages.map(([path, , title, description]) => `- [${title}](${origin}${path}): ${description}`),
    `- [Ordinality Workbench](${origin}/workbench/): Interactive 12-view browser workbench running on local static fixtures modeled on ord CLI output.`
  ];
  const resourceLinks = [
    ...repoDocEntries.map(([title, url, description]) => `- [${title}](${resolveUrl(origin, url)}): ${description}`),
    `- [Full site content](${origin}/llms-full.txt): Complete plain-text Markdown rendering of all public pages on ordinality.dev.`
  ];
  return [
    '# Ordinality',
    '',
    `> ${pages[0][3]}`,
    '',
    '## Pages',
    '',
    ...pageLinks,
    '',
    '## Documentation & Resources',
    '',
    ...resourceLinks,
    ''
  ].join('\n');
}

function formatWorkbenchSection(origin, workbenchSummary) {
  const lines = [
    '## Ordinality Workbench',
    '',
    `URL: ${origin}/workbench/`,
    '',
    decodeEntities(workbenchSummary.description)
  ];
  if (workbenchSummary.fixtureSummary) {
    lines.push('', decodeEntities(workbenchSummary.fixtureSummary));
  }
  if (Array.isArray(workbenchSummary.views) && workbenchSummary.views.length > 0) {
    lines.push('', '### Workbench views', '');
    for (const view of workbenchSummary.views) {
      lines.push(`- [${decodeEntities(view.label)}](${origin}/workbench/${view.hash})`);
    }
  }
  return lines.join('\n');
}

export function buildLlmsFullTxt({
  origin,
  repo,
  docs,
  docsIndexUrl,
  walkthrough,
  pages,
  renderedPages,
  workbenchSummary = null
}) {
  const sections = renderedPages.map(({ path, title, description, html }) => {
    const mainMatch = html.match(/<main\b[^>]*>([\s\S]*?)<\/main>/i);
    const mainMarkdown = htmlToMarkdown(origin, mainMatch ? mainMatch[1] : '', path);
    return [
      `## ${title}`,
      '',
      `URL: ${origin}${path}`,
      '',
      description,
      '',
      mainMarkdown
    ].join('\n');
  });
  if (workbenchSummary) {
    sections.push(formatWorkbenchSection(origin, workbenchSummary));
  }
  return [
    '# Ordinality',
    '',
    `> ${pages[0][3]}`,
    '',
    `Site: ${origin}/`,
    `Repository: ${repo}`,
    `Documentation: ${docsIndexUrl || `${docs}/index.md`}`,
    `Walkthrough: ${resolveUrl(origin, walkthrough)}`,
    '',
    sections.join('\n\n---\n\n'),
    ''
  ].join('\n');
}
