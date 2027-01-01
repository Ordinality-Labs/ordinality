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

function validateRouteJsonLd(route, html) {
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
        for (const offer of node.itemListElement) {
          if (!offer || typeof offer !== 'object' || !hasType(offer, 'Offer')) {
            errors.push(`${route}: OfferCatalog.itemListElement entries must be Offer objects`);
            continue;
          }
          if (typeof offer.url !== 'string' || !offer.url.startsWith('https://')) {
            errors.push(`${route}: OfferCatalog Offer "${offer.name || ''}" url must start with https://, got ${JSON.stringify(offer.url)}`);
          }
          if (!offer.itemOffered || typeof offer.itemOffered !== 'object' || offer.itemOffered['@id'] !== 'https://ordinality.dev/#software') {
            errors.push(`${route}: OfferCatalog Offer "${offer.name || ''}" missing itemOffered @id https://ordinality.dev/#software`);
          }
          if (!offer.seller || typeof offer.seller !== 'object' || offer.seller['@id'] !== 'https://ordinality.dev/#organization') {
            errors.push(`${route}: OfferCatalog Offer "${offer.name || ''}" missing seller @id https://ordinality.dev/#organization`);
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
