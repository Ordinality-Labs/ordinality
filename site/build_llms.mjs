const htmlEntities = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  middot: '·',
  mdash: '—',
  ndash: '–',
  rsquo: '’',
  lsquo: '‘',
  rdquo: '”',
  ldquo: '“',
  rarr: '→'
};

function decodeEntities(text) {
  return text.replace(/&(?:#(\d+)|#x([0-9a-fA-F]+)|([a-zA-Z]+));/g, (match, dec, hex, named) => {
    if (dec) return String.fromCodePoint(Number(dec));
    if (hex) return String.fromCodePoint(Number.parseInt(hex, 16));
    return Object.hasOwn(htmlEntities, named) ? htmlEntities[named] : match;
  });
}

function resolveUrl(origin, href) {
  if (href.startsWith('/')) return `${origin}${href}`;
  return href;
}

function inlineHtmlToMarkdown(origin, html) {
  return decodeEntities(
    html
      .replace(/<a\b[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi, (_, href, label) => {
        const cleanLabel = inlineHtmlToMarkdown(origin, label);
        return cleanLabel ? `[${cleanLabel}](${resolveUrl(origin, href)})` : resolveUrl(origin, href);
      })
      .replace(/<code\b[^>]*>([\s\S]*?)<\/code>/gi, (_, code) => `\`${decodeEntities(code).trim()}\``)
      .replace(/<(?:strong|b)\b[^>]*>([\s\S]*?)<\/(?:strong|b)>/gi, (_, inner) => `**${inlineHtmlToMarkdown(origin, inner)}**`)
      .replace(/<em\b[^>]*>([\s\S]*?)<\/em>/gi, (_, inner) => `*${inlineHtmlToMarkdown(origin, inner)}*`)
      .replace(/<[^>]+>/g, ' ')
  ).replace(/\s+/g, ' ').trim();
}

function htmlToMarkdown(origin, html) {
  const codeBlocks = [];
  let text = html
    .replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, '')
    .replace(/<button\b[^>]*class="[^"]*\bcopy\b[^"]*"[^>]*>[\s\S]*?<\/button>/gi, '')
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
        cells.push(inlineHtmlToMarkdown(origin, cellMatch[1]).replace(/\|/g, '\\|'));
      }
      if (cells.length > 0) rows.push(cells);
    }
    const out = [];
    if (captionMatch) {
      const caption = inlineHtmlToMarkdown(origin, captionMatch[1]);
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
    (_, dt, dd) => `\n- **${inlineHtmlToMarkdown(origin, dt)}**: ${inlineHtmlToMarkdown(origin, dd)}\n`
  );

  // Convert headings (shifted by 2 levels inside each page section).
  text = text.replace(/<h([1-4])\b[^>]*>([\s\S]*?)<\/h\1>/gi, (_, level, inner) => {
    const hashes = '#'.repeat(Math.min(6, Number(level) + 2));
    return `\n\n${hashes} ${inlineHtmlToMarkdown(origin, inner)}\n\n`;
  });

  // Convert list items.
  text = text.replace(/<li\b[^>]*>([\s\S]*?)<\/li>/gi, (_, inner) => {
    const item = inlineHtmlToMarkdown(origin, inner);
    return item ? `\n- ${item}` : '';
  });

  // Convert paragraphs and figure captions.
  text = text.replace(/<(?:p|figcaption)\b[^>]*>([\s\S]*?)<\/(?:p|figcaption)>/gi, (_, inner) => {
    const body = inlineHtmlToMarkdown(origin, inner);
    return body ? `\n\n${body}\n\n` : '';
  });

  // Convert remaining inline elements and strip residual block tags.
  text = text
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(?:div|section|article|aside|figure|ul|ol|dl|noscript|button)>/gi, '\n')
    .replace(/<a\b[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi, (_, href, label) => {
      const cleanLabel = inlineHtmlToMarkdown(origin, label);
      return cleanLabel ? `[${cleanLabel}](${resolveUrl(origin, href)})` : resolveUrl(origin, href);
    })
    .replace(/<code\b[^>]*>([\s\S]*?)<\/code>/gi, (_, code) => `\`${decodeEntities(code).trim()}\``)
    .replace(/<(?:strong|b)\b[^>]*>([\s\S]*?)<\/(?:strong|b)>/gi, (_, inner) => `**${inlineHtmlToMarkdown(origin, inner)}**`)
    .replace(/<em\b[^>]*>([\s\S]*?)<\/em>/gi, (_, inner) => `*${inlineHtmlToMarkdown(origin, inner)}*`)
    .replace(/<[^>]+>/g, ' ');

  text = decodeEntities(text)
    .split('\n')
    .map(line => line.replace(/[ \t]+/g, ' ').trim())
    .join('\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  return text.replace(/@@CODEBLOCK_(\d+)@@/g, (_, idx) => `\`\`\`\n${codeBlocks[Number(idx)]}\n\`\`\``);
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

export function buildLlmsFullTxt({ origin, repo, docs, walkthrough, pages, renderedPages }) {
  const sections = renderedPages.map(({ path, title, description, html }) => {
    const mainMatch = html.match(/<main\b[^>]*>([\s\S]*?)<\/main>/i);
    const mainMarkdown = htmlToMarkdown(origin, mainMatch ? mainMatch[1] : '');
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
  return [
    '# Ordinality',
    '',
    `> ${pages[0][3]}`,
    '',
    `Site: ${origin}/`,
    `Repository: ${repo}`,
    `Documentation: ${docs}/index.md`,
    `Walkthrough: ${resolveUrl(origin, walkthrough)}`,
    '',
    sections.join('\n\n---\n\n'),
    ''
  ].join('\n');
}
