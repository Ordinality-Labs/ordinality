import assert from 'node:assert/strict';

export const expectedJsonLdTypes = {
  '/': ['Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/how-it-works/': ['HowTo', 'BreadcrumbList'],
  '/try/': ['HowTo', 'BreadcrumbList'],
  '/pricing/': ['OfferCatalog', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/portal/': ['WebPage', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/docs/': ['TechArticle', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/status/': ['FAQPage', 'BreadcrumbList'],
  '/workbench/': ['WebApplication', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
};

function jsonLdNodeTypes(node) {
  if (!node || typeof node !== 'object') return [];
  const raw = node['@type'];
  if (typeof raw === 'string') return [raw];
  if (Array.isArray(raw)) return raw.filter(t => typeof t === 'string');
  return [];
}

function hasJsonLdType(node, typeName) {
  return jsonLdNodeTypes(node).includes(typeName);
}

function extractJsonLdLogoUrl(logo) {
  if (typeof logo === 'string') return logo;
  if (logo && typeof logo === 'object' && typeof logo.url === 'string') return logo.url;
  return '';
}

function collectJsonLdIdRefs(value, out) {
  if (Array.isArray(value)) {
    for (const item of value) collectJsonLdIdRefs(item, out);
    return;
  }
  if (!value || typeof value !== 'object') return;
  const keys = Object.keys(value);
  if (keys.length === 1 && keys[0] === '@id' && typeof value['@id'] === 'string') {
    out.push(value['@id']);
    return;
  }
  for (const val of Object.values(value)) {
    collectJsonLdIdRefs(val, out);
  }
}

export function extractJsonLdBlocks(html) {
  return [...html.matchAll(/<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)].map(
    match => match[1]
  );
}

const PREVIEW_AVAILABILITIES = new Set([
  'https://schema.org/PreOrder',
  'https://schema.org/LimitedAvailability',
]);
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))?$/;

function decodeJsonLdHtmlEntities(text) {
  return text
    .replaceAll('&mdash;', '\u2014')
    .replaceAll('&ndash;', '\u2013')
    .replaceAll('&rsquo;', '\u2019')
    .replaceAll('&lsquo;', '\u2018')
    .replaceAll('&middot;', '\u00b7')
    .replaceAll('&nbsp;', ' ')
    .replaceAll('&amp;', '&')
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&#39;', "'");
}

function extractDocsHeadingsFromHtml(html) {
  const headings = [];
  for (const match of html.matchAll(/<h2\b[^>]*>([\s\S]*?)<\/h2>/gi)) {
    const cleaned = decodeJsonLdHtmlEntities(match[1].replace(/<[^>]+>/g, ''))
      .replace(/\s+/g, ' ')
      .trim()
      .replace(/\.+$/, '')
      .trim();
    if (cleaned) headings.push(cleaned);
  }
  return headings;
}

function classifyPricingTier(name) {
  const lower = String(name || '').toLowerCase();
  if (lower.startsWith('community')) return 'community';
  if (lower.startsWith('pilot')) return 'pilot';
  if (lower.startsWith('team')) return 'team';
  if (lower.startsWith('enterprise')) return 'enterprise';
  return 'unknown';
}

export function assertRouteJsonLd(path, html, origin, { billingMode = 'preview' } = {}) {
  const blocks = extractJsonLdBlocks(html);
  assert.equal(blocks.length, 1, `GET ${path}: expected exactly 1 JSON-LD script block, got ${blocks.length}`);
  assert.ok(!blocks[0].includes('<'), `GET ${path}: JSON-LD payload must escape '<' characters`);
  const doc = JSON.parse(blocks[0]);
  assert.equal(doc['@context'], 'https://schema.org', `GET ${path}: unexpected JSON-LD @context`);
  assert.ok(Array.isArray(doc['@graph']), `GET ${path}: JSON-LD @graph must be an array`);
  const types = new Set(doc['@graph'].flatMap(node => jsonLdNodeTypes(node)));
  for (const expectedNodeType of expectedJsonLdTypes[path]) {
    assert.ok(
      types.has(expectedNodeType),
      `GET ${path}: missing expected JSON-LD @type ${expectedNodeType}`
    );
  }
  const definedIds = new Set(
    doc['@graph']
      .map(node => (node && typeof node['@id'] === 'string' ? node['@id'] : ''))
      .filter(Boolean)
  );
  const idRefs = [];
  collectJsonLdIdRefs(doc['@graph'], idRefs);
  for (const refId of idRefs) {
    assert.ok(
      definedIds.has(refId),
      `GET ${path}: unresolved JSON-LD @id reference ${refId}`
    );
  }
  for (const node of doc['@graph']) {
    if (node && Object.hasOwn(node, 'codeRepository')) {
      assert.ok(
        hasJsonLdType(node, 'SoftwareSourceCode'),
        `GET ${path}: JSON-LD node with codeRepository must include SoftwareSourceCode in @type`
      );
    }
    if (hasJsonLdType(node, 'Organization')) {
      const logoUrl = extractJsonLdLogoUrl(node.logo);
      assert.ok(logoUrl, `GET ${path}: Organization missing logo URL`);
      assert.ok(
        !/\.svg(?:$|[?#])/i.test(logoUrl),
        `GET ${path}: Organization.logo must not use SVG URL (${logoUrl})`
      );
      assert.match(
        logoUrl,
        new RegExp(`^${origin}/assets/ordinality-logo\\.[0-9a-f]{16}\\.png$`),
        `GET ${path}: Organization.logo must use fingerprinted PNG URL`
      );
    }
    if (hasJsonLdType(node, 'WebApplication')) {
      assert.ok(
        node.offers &&
          typeof node.offers === 'object' &&
          node.offers['@type'] === 'Offer' &&
          node.offers.price !== undefined &&
          Boolean(node.offers.priceCurrency),
        `GET ${path}: WebApplication missing valid Offer in offers`
      );
    }
    if (hasJsonLdType(node, 'OfferCatalog')) {
      assert.ok(
        Array.isArray(node.itemListElement) && node.itemListElement.length > 0,
        `GET ${path}: OfferCatalog missing non-empty itemListElement array`
      );
      const seenTiers = new Set();
      for (const offer of node.itemListElement) {
        assert.ok(
          offer && typeof offer === 'object' && hasJsonLdType(offer, 'Offer'),
          `GET ${path}: OfferCatalog.itemListElement entries must be Offer objects`
        );
        assert.ok(
          typeof offer.url === 'string' && offer.url.startsWith('https://'),
          `GET ${path}: OfferCatalog Offer "${offer.name || ''}" url must start with https://, got ${JSON.stringify(offer.url)}`
        );
        const tier = classifyPricingTier(offer.name);
        seenTiers.add(tier);
        const expectedItemId = tier === 'community' ? `${origin}/#software` : `${origin}/#appliance`;
        assert.equal(
          offer.itemOffered?.['@id'],
          expectedItemId,
          `GET ${path}: OfferCatalog Offer "${offer.name || ''}" missing itemOffered @id ${expectedItemId}`
        );
        assert.equal(
          offer.seller?.['@id'],
          `${origin}/#organization`,
          `GET ${path}: OfferCatalog Offer "${offer.name || ''}" missing seller @id ${origin}/#organization`
        );
        if (tier === 'community') {
          assert.equal(
            offer.availability,
            'https://schema.org/InStock',
            `GET ${path}: Community Offer availability must be InStock`
          );
        } else {
          if (billingMode === 'live') {
            assert.equal(
              offer.availability,
              'https://schema.org/InStock',
              `GET ${path}: Offer "${offer.name || ''}" live-mode availability must be InStock`
            );
          } else {
            assert.ok(
              PREVIEW_AVAILABILITIES.has(offer.availability),
              `GET ${path}: Offer "${offer.name || ''}" preview-mode availability must be PreOrder or LimitedAvailability`
            );
          }
          if (tier === 'team' || tier === 'enterprise') {
            assert.ok(
              !Object.hasOwn(offer, 'price'),
              `GET ${path}: Offer "${offer.name || ''}" must not emit flat top-level price`
            );
          }
          const expectedPrice = tier === 'pilot' ? '0' : tier === 'team' ? '49' : '99';
          const spec = offer.priceSpecification;
          assert.ok(
            spec &&
              typeof spec === 'object' &&
              hasJsonLdType(spec, 'UnitPriceSpecification') &&
              String(spec.price) === expectedPrice &&
              spec.priceCurrency === 'USD' &&
              spec.unitText === 'seat' &&
              spec.billingDuration &&
              hasJsonLdType(spec.billingDuration, 'QuantitativeValue'),
            `GET ${path}: Offer "${offer.name || ''}" missing valid UnitPriceSpecification`
          );
          const eq = offer.eligibleQuantity;
          assert.ok(
            eq &&
              typeof eq === 'object' &&
              hasJsonLdType(eq, 'QuantitativeValue') &&
              eq.unitText === 'seat',
            `GET ${path}: Offer "${offer.name || ''}" missing valid eligibleQuantity`
          );
          if (tier === 'pilot') {
            assert.equal(eq.minValue, 1);
            assert.equal(eq.maxValue, 25);
          } else if (tier === 'team') {
            assert.equal(eq.minValue, 1);
            assert.equal(eq.maxValue, 50);
          } else if (tier === 'enterprise') {
            assert.equal(eq.minValue, 50);
            assert.ok(!Object.hasOwn(eq, 'maxValue'));
          }
        }
      }
      for (const requiredTier of ['community', 'pilot', 'team', 'enterprise']) {
        assert.ok(seenTiers.has(requiredTier), `GET ${path}: OfferCatalog missing ${requiredTier} offer`);
      }
    }
  }
  if (path === '/pricing/') {
    const appliance = doc['@graph'].find(node => node && node['@id'] === `${origin}/#appliance`);
    assert.ok(
      appliance && hasJsonLdType(appliance, 'SoftwareApplication'),
      `GET ${path}: missing commercial SoftwareApplication entity ${origin}/#appliance`
    );
    assert.ok(
      String(appliance.license || '').includes('LICENSE-COMMERCIAL'),
      `GET ${path}: #appliance must reference LICENSE-COMMERCIAL`
    );
    assert.ok(
      String(appliance.softwareHelp || '').includes('deploy/appliance/README.md'),
      `GET ${path}: #appliance must reference deploy/appliance/README.md`
    );
  }
  if (path === '/docs/') {
    const article = doc['@graph'].find(node => hasJsonLdType(node, 'TechArticle'));
    assert.ok(article, 'GET /docs/: missing TechArticle node');
    const meop = article.mainEntityOfPage;
    assert.ok(
      meop === `${origin}/docs/` ||
        (meop && typeof meop === 'object' && hasJsonLdType(meop, 'WebPage') && meop['@id'] === `${origin}/docs/`),
      'GET /docs/: TechArticle missing valid mainEntityOfPage'
    );
    assert.ok(
      article.image &&
        typeof article.image === 'object' &&
        hasJsonLdType(article.image, 'ImageObject') &&
        article.image.width === 1200 &&
        article.image.height === 630 &&
        new RegExp(`^${origin}/assets/social-docs\\.[0-9a-f]{16}\\.jpg$`).test(String(article.image.url || '')),
      'GET /docs/: TechArticle missing valid 1200x630 fingerprinted social-docs ImageObject'
    );
    assert.match(String(article.dateModified || ''), ISO_DATE_RE, 'GET /docs/: TechArticle missing valid ISO dateModified');
    const expectedSections = extractDocsHeadingsFromHtml(html);
    assert.deepEqual(
      article.articleSection,
      expectedSections,
      'GET /docs/: TechArticle.articleSection must match visible <h2> headings'
    );
    assert.ok(
      article.articleSection.some(section => String(section).includes('MCP')),
      'GET /docs/: TechArticle.articleSection must include MCP'
    );
    return { dateModified: article.dateModified };
  }
  return {};
}
