import assert from 'node:assert/strict';

export const expectedJsonLdTypes = {
  '/': ['Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/how-it-works/': ['HowTo', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/try/': ['HowTo', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/pricing/': ['OfferCatalog', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/portal/': ['WebPage', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/docs/': ['TechArticle', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/status/': ['FAQPage', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/workbench/': ['WebApplication', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
};

const primaryPageNodeTypeByRoute = {
  '/': 'WebSite',
  '/how-it-works/': 'HowTo',
  '/try/': 'HowTo',
  '/pricing/': 'OfferCatalog',
  '/portal/': 'WebPage',
  '/docs/': 'TechArticle',
  '/status/': 'FAQPage',
  '/workbench/': 'WebApplication',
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

function collectJsonLdDefinedIds(value, out) {
  if (Array.isArray(value)) {
    for (const item of value) collectJsonLdDefinedIds(item, out);
    return;
  }
  if (!value || typeof value !== 'object') return;
  if (typeof value['@id'] === 'string' && value['@id'] && jsonLdNodeTypes(value).length > 0) {
    out.add(value['@id']);
  }
  for (const val of Object.values(value)) {
    collectJsonLdDefinedIds(val, out);
  }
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

export function assertRouteJsonLd(path, html, origin, { billingMode = 'preview', socialAssetPath = '' } = {}) {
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
  const definedIds = new Set();
  collectJsonLdDefinedIds(doc['@graph'], definedIds);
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
          assert.equal(
            offer['@id'],
            `${origin}/pricing/#offer-${tier}`,
            `GET ${path}: Offer "${offer.name || ''}" missing expected @id ${origin}/pricing/#offer-${tier}`
          );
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
  const sw = doc['@graph'].find(node => node && node['@id'] === `${origin}/#software`);
  assert.ok(
    sw && hasJsonLdType(sw, 'SoftwareApplication') && hasJsonLdType(sw, 'SoftwareSourceCode'),
    `GET ${path}: missing canonical #software SoftwareApplication/SoftwareSourceCode entity`
  );
  assert.equal(sw.softwareVersion, '0.1.0', `GET ${path}: unexpected #software softwareVersion`);
  assert.equal(sw.operatingSystem, 'macOS, Linux, Windows', `GET ${path}: unexpected #software operatingSystem`);
  assert.equal(sw.codeRepository, 'https://github.com/Ordinality-Labs/ordinality', `GET ${path}: unexpected #software codeRepository`);
  assert.ok(String(sw.license || '').includes('LICENSE'), `GET ${path}: #software missing license URL`);
  assert.equal(sw.programmingLanguage, 'Rust', `GET ${path}: #software missing programmingLanguage "Rust"`);
  assert.equal(sw.installUrl, `${origin}/try/`, `GET ${path}: #software missing installUrl ${origin}/try/`);
  assert.equal(sw.softwareHelp, `${origin}/docs/`, `GET ${path}: #software missing softwareHelp ${origin}/docs/`);
  assert.equal(sw.isAccessibleForFree, true, `GET ${path}: #software missing isAccessibleForFree true`);

  const primaryType = primaryPageNodeTypeByRoute[path];
  const primaryNode = path === '/'
    ? doc['@graph'].find(node => node && node['@id'] === `${origin}/#website`)
    : doc['@graph'].find(node => hasJsonLdType(node, primaryType));
  assert.ok(primaryNode, `GET ${path}: missing ${primaryType} node`);
  const socialStem = socialAssetPath.replace(/^\/assets\//, '').replace(/\.jpg$/, '');
  const socialStemEscaped = socialStem.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  assert.ok(
    primaryNode.image &&
      typeof primaryNode.image === 'object' &&
      hasJsonLdType(primaryNode.image, 'ImageObject') &&
      primaryNode.image.width === 1200 &&
      primaryNode.image.height === 630 &&
      new RegExp(`^${origin}/assets/${socialStemEscaped}\\.[0-9a-f]{16}\\.jpg$`).test(String(primaryNode.image.url || '')),
    `GET ${path}: ${primaryType} missing valid 1200x630 fingerprinted ${socialStem} ImageObject`
  );
  assert.match(String(primaryNode.dateModified || ''), ISO_DATE_RE, `GET ${path}: ${primaryType} missing valid ISO dateModified`);
  if (path !== '/') {
    assert.equal(primaryNode.isPartOf?.['@id'], `${origin}/#website`, `GET ${path}: ${primaryType} missing isPartOf @id`);
    assert.equal(primaryNode.publisher?.['@id'], `${origin}/#organization`, `GET ${path}: ${primaryType} missing publisher @id`);
    assert.equal(primaryNode.about?.['@id'], `${origin}/#software`, `GET ${path}: ${primaryType} missing about @id`);
  }
  if (path === '/how-it-works/' || path === '/try/') {
    assert.ok(Array.isArray(primaryNode.step) && primaryNode.step.length > 0, `GET ${path}: HowTo missing non-empty step array`);
    primaryNode.step.forEach((step, idx) => {
      assert.ok(
        step &&
          typeof step === 'object' &&
          hasJsonLdType(step, 'HowToStep') &&
          step.position === idx + 1 &&
          typeof step.name === 'string' &&
          step.name.trim().length > 0 &&
          typeof step.text === 'string' &&
          step.text.trim().length > 0,
        `GET ${path}: HowTo step ${idx + 1} must be a valid HowToStep`
      );
    });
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
    const actualOfferIds = Array.isArray(appliance.offers)
      ? appliance.offers.map(o => (o && typeof o === 'object' ? o['@id'] : ''))
      : [];
    assert.deepEqual(
      actualOfferIds,
      ['pilot', 'team', 'enterprise'].map(tier => `${origin}/pricing/#offer-${tier}`),
      `GET ${path}: #appliance.offers must reference Pilot, Team, and Enterprise offer @ids`
    );
  }
  if (path === '/docs/') {
    const meop = primaryNode.mainEntityOfPage;
    assert.ok(
      meop === `${origin}/docs/` ||
        (meop && typeof meop === 'object' && hasJsonLdType(meop, 'WebPage') && meop['@id'] === `${origin}/docs/`),
      'GET /docs/: TechArticle missing valid mainEntityOfPage'
    );
    const expectedSections = extractDocsHeadingsFromHtml(html);
    assert.deepEqual(
      primaryNode.articleSection,
      expectedSections,
      'GET /docs/: TechArticle.articleSection must match visible <h2> headings'
    );
    assert.ok(
      primaryNode.articleSection.some(section => String(section).includes('MCP')),
      'GET /docs/: TechArticle.articleSection must include MCP'
    );
  }
  return { dateModified: primaryNode.dateModified };
}
