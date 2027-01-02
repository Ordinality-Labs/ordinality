"""JSON-LD runtime probe fragment for site/site_audit_worker.py."""

from __future__ import annotations

WORKER_JSONLD_PROBE_JS = r"""
function extractJsonLd(html) {
  return [...html.matchAll(/<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)].map(
    m => m[1]
  );
}

const expectedJsonLdTypes = {
  '/': ['Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/how-it-works/': ['HowTo', 'BreadcrumbList'],
  '/try/': ['HowTo', 'BreadcrumbList'],
  '/pricing/': ['OfferCatalog', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/portal/': ['WebPage', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/docs/': ['TechArticle', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/status/': ['FAQPage', 'BreadcrumbList'],
  '/workbench/': ['WebApplication', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode']
};

function nodeTypes(node) {
  if (!node || typeof node !== 'object') return [];
  const raw = node['@type'];
  if (typeof raw === 'string') return [raw];
  if (Array.isArray(raw)) return raw.filter(t => typeof t === 'string');
  return [];
}

function hasType(node, typeName) {
  return nodeTypes(node).includes(typeName);
}

function extractLogoUrl(logo) {
  if (typeof logo === 'string') return logo;
  if (logo && typeof logo === 'object' && typeof logo.url === 'string') return logo.url;
  return '';
}

function collectIdRefs(value, out) {
  if (Array.isArray(value)) {
    for (const item of value) collectIdRefs(item, out);
    return;
  }
  if (!value || typeof value !== 'object') return;
  const keys = Object.keys(value);
  if (keys.length === 1 && keys[0] === '@id' && typeof value['@id'] === 'string') {
    out.push(value['@id']);
    return;
  }
  for (const val of Object.values(value)) {
    collectIdRefs(val, out);
  }
}

const PREVIEW_AVAILABILITIES = new Set([
  'https://schema.org/PreOrder',
  'https://schema.org/LimitedAvailability'
]);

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

function validatePricingOffer(route, offer, billingMode) {
  const name = offer.name || '';
  const tier = classifyPricingTier(name);
  const expectedItemId = tier === 'community'
    ? 'https://ordinality.dev/#software'
    : 'https://ordinality.dev/#appliance';
  if (!offer.itemOffered || typeof offer.itemOffered !== 'object' || offer.itemOffered['@id'] !== expectedItemId) {
    errors.push(`${route}: OfferCatalog Offer "${name}" missing itemOffered @id ${expectedItemId}`);
  }
  if (!offer.seller || typeof offer.seller !== 'object' || offer.seller['@id'] !== 'https://ordinality.dev/#organization') {
    errors.push(`${route}: OfferCatalog Offer "${name}" missing seller @id https://ordinality.dev/#organization`);
  }
  if (tier === 'community') {
    if (offer.availability !== 'https://schema.org/InStock') {
      errors.push(`${route}: OfferCatalog Offer "${name}" availability must be https://schema.org/InStock, got ${JSON.stringify(offer.availability)}`);
    }
    return tier;
  }
  if (billingMode === 'live') {
    if (offer.availability !== 'https://schema.org/InStock') {
      errors.push(`${route}: OfferCatalog Offer "${name}" live-mode availability must be https://schema.org/InStock, got ${JSON.stringify(offer.availability)}`);
    }
  } else if (!PREVIEW_AVAILABILITIES.has(offer.availability)) {
    errors.push(`${route}: OfferCatalog Offer "${name}" preview-mode availability must be PreOrder or LimitedAvailability, got ${JSON.stringify(offer.availability)}`);
  }
  if ((tier === 'team' || tier === 'enterprise') && Object.hasOwn(offer, 'price')) {
    errors.push(`${route}: OfferCatalog Offer "${name}" must not emit flat top-level price on paid per-seat tier`);
  }
  const spec = offer.priceSpecification;
  const expectedPrice = tier === 'pilot' ? '0' : tier === 'team' ? '49' : tier === 'enterprise' ? '99' : '';
  if (
    !spec ||
    typeof spec !== 'object' ||
    !hasType(spec, 'UnitPriceSpecification') ||
    String(spec.price) !== expectedPrice ||
    spec.priceCurrency !== 'USD' ||
    spec.unitText !== 'seat' ||
    !spec.billingDuration ||
    typeof spec.billingDuration !== 'object' ||
    !hasType(spec.billingDuration, 'QuantitativeValue')
  ) {
    errors.push(`${route}: OfferCatalog Offer "${name}" missing valid UnitPriceSpecification (expected USD ${expectedPrice} per seat)`);
  }
  const eq = offer.eligibleQuantity;
  const validEq =
    eq &&
    typeof eq === 'object' &&
    hasType(eq, 'QuantitativeValue') &&
    eq.unitText === 'seat' &&
    (
      (tier === 'pilot' && eq.minValue === 1 && eq.maxValue === 25) ||
      (tier === 'team' && eq.minValue === 1 && eq.maxValue === 50) ||
      (tier === 'enterprise' && eq.minValue === 50 && !Object.hasOwn(eq, 'maxValue'))
    );
  if (!validEq) {
    errors.push(`${route}: OfferCatalog Offer "${name}" missing valid eligibleQuantity QuantitativeValue for ${tier}`);
  }
  return tier;
}

function validateRouteJsonLd(route, html, billingMode = 'preview') {
  const blocks = extractJsonLd(html);
  if (blocks.length !== 1) {
    errors.push(`${route}: expected 1 JSON-LD script block, got ${blocks.length}`);
    return;
  }
  if (blocks[0].includes('<')) {
    errors.push(`${route}: JSON-LD script block contains unescaped '<'`);
  }
  let doc;
  try {
    doc = JSON.parse(blocks[0]);
  } catch (err) {
    errors.push(`${route}: invalid JSON-LD (${err.message})`);
    return;
  }
  if (doc['@context'] !== 'https://schema.org') {
    errors.push(`${route}: unexpected JSON-LD @context ${JSON.stringify(doc['@context'])}`);
  }
  if (!Array.isArray(doc['@graph']) || doc['@graph'].length === 0) {
    errors.push(`${route}: JSON-LD @graph must be a non-empty array`);
    return;
  }
  const types = new Set(doc['@graph'].flatMap(node => nodeTypes(node)));
  for (const expectedType of expectedJsonLdTypes[route]) {
    if (!types.has(expectedType)) {
      errors.push(`${route}: JSON-LD @graph missing @type ${expectedType}`);
    }
  }
  const definedIds = new Set(
    doc['@graph']
      .map(node => (node && typeof node['@id'] === 'string' ? node['@id'] : ''))
      .filter(Boolean)
  );
  const idRefs = [];
  collectIdRefs(doc['@graph'], idRefs);
  for (const refId of idRefs) {
    if (!definedIds.has(refId)) {
      errors.push(`${route}: unresolved JSON-LD @id reference ${refId}`);
    }
  }
  for (const node of doc['@graph']) {
    if (node && Object.hasOwn(node, 'codeRepository') && !hasType(node, 'SoftwareSourceCode')) {
      errors.push(`${route}: JSON-LD node with codeRepository must include SoftwareSourceCode in @type`);
    }
    if (hasType(node, 'Organization')) {
      const logoUrl = extractLogoUrl(node.logo);
      if (!logoUrl) {
        errors.push(`${route}: Organization missing logo URL`);
      } else if (/\.svg(?:$|[?#])/i.test(logoUrl)) {
        errors.push(`${route}: Organization.logo must not use SVG URL (${logoUrl})`);
      } else if (!/^https:\/\/ordinality\.dev\/assets\/ordinality-logo\.[0-9a-f]{16}\.png$/.test(logoUrl)) {
        errors.push(`${route}: Organization.logo must use fingerprinted PNG URL, got ${logoUrl}`);
      }
    }
    if (hasType(node, 'WebApplication')) {
      const offers = node.offers;
      if (
        !offers ||
        typeof offers !== 'object' ||
        offers['@type'] !== 'Offer' ||
        offers.price === undefined ||
        !offers.priceCurrency
      ) {
        errors.push(`${route}: WebApplication missing valid Offer in offers`);
      }
    }
    if (hasType(node, 'OfferCatalog')) {
      if (!Array.isArray(node.itemListElement) || node.itemListElement.length === 0) {
        errors.push(`${route}: OfferCatalog missing non-empty itemListElement array`);
      } else {
        const seenTiers = new Set();
        for (const offer of node.itemListElement) {
          if (!offer || typeof offer !== 'object' || !hasType(offer, 'Offer')) {
            errors.push(`${route}: OfferCatalog.itemListElement entries must be Offer objects`);
            continue;
          }
          if (typeof offer.url !== 'string' || !offer.url.startsWith('https://')) {
            errors.push(`${route}: OfferCatalog Offer "${offer.name || ''}" url must start with https://, got ${JSON.stringify(offer.url)}`);
          }
          seenTiers.add(validatePricingOffer(route, offer, billingMode));
        }
        for (const requiredTier of ['community', 'pilot', 'team', 'enterprise']) {
          if (!seenTiers.has(requiredTier)) {
            errors.push(`${route}: OfferCatalog missing required ${requiredTier} offer`);
          }
        }
      }
    }
  }
  if (route === '/') {
    const sw = doc['@graph'].find(node => hasType(node, 'SoftwareApplication'));
    if (sw) {
      if (sw['@id'] !== 'https://ordinality.dev/#software') {
        errors.push(`/: unexpected SoftwareApplication @id ${sw['@id']}`);
      }
      if (sw.softwareVersion !== '0.1.0') {
        errors.push(`/: unexpected SoftwareApplication softwareVersion ${sw.softwareVersion}`);
      }
      if (sw.operatingSystem !== 'macOS, Linux, Windows') {
        errors.push(`/: unexpected SoftwareApplication operatingSystem ${sw.operatingSystem}`);
      }
      if (sw.codeRepository !== 'https://github.com/Ordinality-Labs/ordinality') {
        errors.push(`/: unexpected SoftwareApplication codeRepository ${sw.codeRepository}`);
      }
      if (!String(sw.license || '').includes('LICENSE')) {
        errors.push(`/: SoftwareApplication missing license URL`);
      }
    }
  }
  if (route === '/pricing/') {
    const appliance = doc['@graph'].find(node => node && node['@id'] === 'https://ordinality.dev/#appliance');
    if (!appliance || !hasType(appliance, 'SoftwareApplication')) {
      errors.push('/pricing/: missing commercial SoftwareApplication entity https://ordinality.dev/#appliance');
    } else {
      if (!String(appliance.license || '').includes('LICENSE-COMMERCIAL')) {
        errors.push('/pricing/: #appliance entity must reference LICENSE-COMMERCIAL');
      }
      if (!String(appliance.softwareHelp || '').includes('deploy/appliance/README.md')) {
        errors.push('/pricing/: #appliance entity must reference deploy/appliance/README.md');
      }
    }
  }
  if (route === '/docs/') {
    const article = doc['@graph'].find(node => hasType(node, 'TechArticle'));
    if (!article) {
      errors.push('/docs/: missing TechArticle node');
    } else {
      const meop = article.mainEntityOfPage;
      const validMeop =
        meop === 'https://ordinality.dev/docs/' ||
        (meop && typeof meop === 'object' && hasType(meop, 'WebPage') && meop['@id'] === 'https://ordinality.dev/docs/');
      if (!validMeop) {
        errors.push(`/docs/: TechArticle missing valid mainEntityOfPage targeting https://ordinality.dev/docs/`);
      }
      const img = article.image;
      if (
        !img ||
        typeof img !== 'object' ||
        !hasType(img, 'ImageObject') ||
        img.width !== 1200 ||
        img.height !== 630 ||
        !/^https:\/\/ordinality\.dev\/assets\/social-docs\.[0-9a-f]{16}\.jpg$/.test(String(img.url || ''))
      ) {
        errors.push(`/docs/: TechArticle missing valid 1200x630 fingerprinted social-docs ImageObject`);
      }
      if (typeof article.dateModified !== 'string' || !ISO_LASTMOD_RE.test(article.dateModified)) {
        errors.push(`/docs/: TechArticle missing valid ISO dateModified, got ${JSON.stringify(article.dateModified)}`);
      } else {
        docsDateModified = article.dateModified;
      }
      const expectedSections = extractDocsHeadingsFromHtml(html);
      const actualSections = Array.isArray(article.articleSection) ? article.articleSection : [];
      if (JSON.stringify(actualSections) !== JSON.stringify(expectedSections)) {
        errors.push(`/docs/: TechArticle.articleSection ${JSON.stringify(actualSections)} does not match visible <h2> headings ${JSON.stringify(expectedSections)}`);
      }
      if (!actualSections.some(s => String(s).includes('MCP'))) {
        errors.push('/docs/: TechArticle.articleSection must include MCP');
      }
    }
  }
  if (route === '/status/') {
    const faq = doc['@graph'].find(node => hasType(node, 'FAQPage'));
    if (faq && Array.isArray(faq.mainEntity)) {
      statusFaq = faq.mainEntity.map(item => [
        String(item?.name || ''),
        String(item?.acceptedAnswer?.text || '')
      ]);
    } else {
      errors.push('/status/: FAQPage missing mainEntity array');
    }
  }
}
"""
