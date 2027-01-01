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

export function assertRouteJsonLd(path, html, origin) {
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
      for (const offer of node.itemListElement) {
        assert.ok(
          offer && typeof offer === 'object' && hasJsonLdType(offer, 'Offer'),
          `GET ${path}: OfferCatalog.itemListElement entries must be Offer objects`
        );
        assert.ok(
          typeof offer.url === 'string' && offer.url.startsWith('https://'),
          `GET ${path}: OfferCatalog Offer "${offer.name || ''}" url must start with https://, got ${JSON.stringify(offer.url)}`
        );
        assert.equal(
          offer.itemOffered?.['@id'],
          `${origin}/#software`,
          `GET ${path}: OfferCatalog Offer "${offer.name || ''}" missing itemOffered @id ${origin}/#software`
        );
        assert.equal(
          offer.seller?.['@id'],
          `${origin}/#organization`,
          `GET ${path}: OfferCatalog Offer "${offer.name || ''}" missing seller @id ${origin}/#organization`
        );
      }
    }
  }
}
