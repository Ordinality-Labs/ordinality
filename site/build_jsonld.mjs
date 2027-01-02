const ENTITIES = { mdash: '\u2014', ndash: '\u2013', rsquo: '\u2019', lsquo: '\u2018', middot: '\u00b7', nbsp: ' ', amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'" };
const stripHtml = html => html.replace(/<[^>]+>/g, '').replace(/&(#39|[a-z]+);/g, (m, k) => ENTITIES[k] ?? m).replace(/\s+/g, ' ').trim();

export function extractStatusLimitationsFaq(statusHtml) {
  const aside = statusHtml.match(/<aside\b[^>]*class="[^"]*\blimitations\b[^"]*"[^>]*>([\s\S]*?)<\/aside>/i);
  if (!aside) throw new Error('Could not find limitations aside in site/status.html');
  const entries = [...aside[1].matchAll(/<dt>([\s\S]*?)<\/dt>\s*<dd>([\s\S]*?)<\/dd>/gi)].map(m => ({
    '@type': 'Question', name: stripHtml(m[1]), acceptedAnswer: { '@type': 'Answer', text: stripHtml(m[2]) }
  }));
  if (entries.length !== 6) throw new Error(`Expected 6 status limitation FAQ entries, found ${entries.length}`);
  return entries;
}

export function extractDocsArticleSections(docsHtml) {
  const sections = [...docsHtml.matchAll(/<h2\b[^>]*>([\s\S]*?)<\/h2>/gi)]
    .map(m => stripHtml(m[1]).replace(/\.+$/, '').trim()).filter(Boolean);
  if (!sections.length) throw new Error('Could not find docs section <h2> headings in site/docs.html');
  return sections;
}

export function renderJsonLd(graph) {
  if (!graph?.length) return '';
  return `  <script type="application/ld+json">${JSON.stringify({ '@context': 'https://schema.org', '@graph': graph }).replaceAll('<', '\\u003c')}</script>\n`;
}

export function createJsonLdBuilders({ origin, repo, blob, homeDescription }) {
  const orgRef = { '@id': `${origin}/#organization` };
  const webRef = { '@id': `${origin}/#website` };
  const swRef = { '@id': `${origin}/#software` };
  const applianceRef = { '@id': `${origin}/#appliance` };
  const commercialOfferIds = {
    pilot: `${origin}/pricing/#offer-pilot`,
    team: `${origin}/pricing/#offer-team`,
    enterprise: `${origin}/pricing/#offer-enterprise`
  };
  const freeOffer = { '@type': 'Offer', price: '0', priceCurrency: 'USD' };
  const qv = props => ({ '@type': 'QuantitativeValue', ...props });
  const seatRef = qv({ value: 1, unitText: 'seat' });
  const howToStep = (position, name, text) => ({ '@type': 'HowToStep', position, name, text });
  const socialImage = socialImagePath => (
    socialImagePath ? { '@type': 'ImageObject', url: `${origin}${socialImagePath}`, width: 1200, height: 630 } : null
  );
  const breadcrumb = (name, url) => ({
    '@type': 'BreadcrumbList', '@id': `${url}#breadcrumb`,
    itemListElement: [
      { '@type': 'ListItem', position: 1, name: 'Home', item: `${origin}/` },
      { '@type': 'ListItem', position: 2, name, item: url }
    ]
  });

  const canonicalSiteEntities = (description = homeDescription, { socialImagePath = '', dateModified = '' } = {}) => {
    const image = socialImage(socialImagePath);
    return [
      {
        '@type': 'Organization', '@id': orgRef['@id'], name: 'Ordinality Labs', url: `${origin}/`,
        logo: { '@type': 'ImageObject', url: `${origin}/assets/ordinality-logo.png`, width: 512, height: 512 }, sameAs: [repo]
      },
      {
        '@type': 'WebSite', '@id': webRef['@id'], url: `${origin}/`, name: 'Ordinality', description,
        publisher: orgRef, inLanguage: 'en',
        ...(image ? { image } : {}),
        ...(dateModified ? { dateModified } : {})
      },
      {
        '@type': ['SoftwareApplication', 'SoftwareSourceCode'], '@id': swRef['@id'], name: 'Ordinality',
        applicationCategory: 'DeveloperApplication', operatingSystem: 'macOS, Linux, Windows', softwareVersion: '0.1.0',
        programmingLanguage: 'Rust', isAccessibleForFree: true,
        url: `${origin}/`, installUrl: `${origin}/try/`, softwareHelp: `${origin}/docs/`,
        downloadUrl: `${repo}/releases`, codeRepository: repo, license: `${blob}/LICENSE`,
        description: 'Local-first 0.1.0 early developer preview version control for humans and coding agents with signed history, selective undo, Git colocation, and offline proof verification.',
        author: orgRef, publisher: orgRef, offers: freeOffer
      }
    ];
  };

  const commercialApplianceEntity = () => ({
    '@type': 'SoftwareApplication', '@id': applianceRef['@id'], name: 'Ordinality Self-Hosted Governance Appliance',
    applicationCategory: 'DeveloperApplication', operatingSystem: 'Linux', softwareVersion: '0.1.0',
    url: `${origin}/pricing/`, softwareHelp: `${blob}/deploy/appliance/README.md`, license: `${blob}/LICENSE-COMMERCIAL`,
    description: 'Early developer preview self-hosted single-tenant governance appliance licensed via offline ML-DSA-87 signed license.txt artifacts with OIDC/SAML, SIEM export, and zero phone-home.',
    author: orgRef, publisher: orgRef,
    offers: Object.values(commercialOfferIds).map(id => ({ '@id': id }))
  });

  const commercialOffer = (id, name, url, availability, price, minValue, maxValue, durVal, unitCode, unitText, description, extra = {}) => ({
    '@type': 'Offer', '@id': id, name, priceCurrency: 'USD', url, availability, itemOffered: applianceRef, seller: orgRef,
    eligibleQuantity: qv({ minValue, ...(maxValue ? { maxValue } : {}), unitText: 'seat' }),
    priceSpecification: {
      '@type': 'UnitPriceSpecification', price, priceCurrency: 'USD', unitText: 'seat', referenceQuantity: seatRef,
      billingDuration: qv({ value: durVal, unitCode, unitText }), description
    },
    ...extra
  });

  function buildPricingOffers(url, billingMode) {
    const avail = `https://schema.org/${billingMode === 'live' ? 'InStock' : 'LimitedAvailability'}`;
    return [
      { '@type': 'Offer', '@id': `${url}#offer-community`, name: 'Community', price: '0', priceCurrency: 'USD', url: `${origin}/try/`, availability: 'https://schema.org/InStock', itemOffered: swRef, seller: orgRef },
      commercialOffer(commercialOfferIds.pilot, 'Pilot (30-day evaluation)', `${url}#pilot-trial`, avail, '0', 1, 25, 30, 'DAY', 'day', '30-day single-tenant appliance evaluation for 1 to 25 seats and up to 25 repositories.', { price: '0' }),
      commercialOffer(commercialOfferIds.team, 'Team (per seat / month, billed annually)', `${url}#pricing-configurator`, avail, '49', 1, 50, 1, 'MON', 'month', '$49 USD per seat per month, billed annually ($588 USD per seat per year) for 1 to 50 seats.'),
      commercialOffer(commercialOfferIds.enterprise, 'Enterprise (per seat / month, custom annual)', url, avail, '99', 50, 0, 1, 'MON', 'month', '$99 USD per seat per month on custom annual terms for 50 or more seats.')
    ];
  }

  function renderPageGraph({ primaryNode, crumb, url, socialImagePath = '', dateModified = '', extraNodes = [] }) {
    const image = socialImage(socialImagePath);
    return renderJsonLd([
      ...canonicalSiteEntities(),
      ...extraNodes,
      {
        ...primaryNode,
        ...(image ? { image } : {}),
        ...(dateModified ? { dateModified } : {}),
        isPartOf: webRef,
        publisher: orgRef,
        about: swRef
      },
      breadcrumb(crumb, url)
    ]);
  }

  function buildRouteJsonLd({ path, title, description, mainHtml, billingMode = 'preview', socialImagePath = '', dateModified = '' }) {
    if (path === '/404.html') return '';
    const url = `${origin}${path}`;
    if (path === '/') return renderJsonLd(canonicalSiteEntities(description, { socialImagePath, dateModified }));
    const howTo = (name, crumb, step) => renderPageGraph({
      primaryNode: { '@type': 'HowTo', '@id': `${url}#howto`, name, description, url, inLanguage: 'en', step },
      crumb, url, socialImagePath, dateModified
    });
    if (path === '/how-it-works/') {
      return howTo('Follow edits from snapshot to selective undo and offline proof verification', 'How it works', [
        howToStep(1, 'Save dashboard', 'Save the initial sales dashboard bar chart as your signed baseline.'),
        howToStep(2, 'Try line chart (Agent run 8f2a)', 'Let coding agent run 8f2a edit charts/Sales.tsx to try a line chart while Ordinality records its work under that run.'),
        howToStep(3, 'Add CSV export', 'Add a CSV export feature in toolbar/Export.tsx as a separate human-authored change.'),
        howToStep(4, 'Undo run 8f2a (dry-run and selective undo)', 'Run ord undo --run 8f2a --dry-run and apply selective undo to revert charts/Sales.tsx while preserving toolbar/Export.tsx.'),
        howToStep(5, 'Verify change.ocp offline', 'Verify the offline proof file change.ocp to check its ML-DSA-87 + ECDSA P-384 signature profile, intact SHA-384 record, and allowed file scope.')
      ]);
    }
    if (path === '/try/') {
      return howTo('Install Ordinality, record a signed change, and verify a proof offline', 'Try it', [
        howToStep(1, 'Choose your install path', 'Install the 0.1.0 early developer preview on macOS, Linux, or Windows using prebuilt v0.1.0-preview.N archives, collision-aware installer scripts (scripts/install-ord.sh or scripts/install-ord.ps1), the GHCR container (ghcr.io/ordinality-labs/ordinality:preview), or a native Cargo source build.'),
        howToStep(2, 'Record your first signed change in a Git-colocated repository', 'Create a temporary Git repository, initialize Git-colocated Ordinality with ord init, save a file with ord save -m "first signed change", verify the signed history with ord verify, and inspect ord git mapping --json.'),
        howToStep(3, 'Create and verify an offline proof bundle', 'Produce change.ocp with ord proof create -m "signed change" --output change.ocp, copy change.ocp and .ord/signers into a clean folder, and verify offline with ord proof verify change.ocp --trust-anchors signers --json.')
      ]);
    }
    if (path === '/docs/') {
      return renderPageGraph({
        primaryNode: {
          '@type': 'TechArticle', '@id': `${url}#article`, headline: title, description, url,
          mainEntityOfPage: { '@type': 'WebPage', '@id': url },
          inLanguage: 'en', author: orgRef,
          articleSection: extractDocsArticleSections(mainHtml)
        },
        crumb: 'Docs', url, socialImagePath, dateModified
      });
    }
    if (path === '/pricing/') {
      return renderPageGraph({
        extraNodes: [commercialApplianceEntity()],
        primaryNode: { '@type': 'OfferCatalog', '@id': `${url}#catalog`, name: title, description, url, inLanguage: 'en', itemListElement: buildPricingOffers(url, billingMode) },
        crumb: 'Pricing', url, socialImagePath, dateModified
      });
    }
    if (path === '/portal/') {
      return renderPageGraph({
        primaryNode: { '@type': 'WebPage', '@id': `${url}#webpage`, name: title, description, url, inLanguage: 'en' },
        crumb: 'License portal', url, socialImagePath, dateModified
      });
    }
    if (path === '/status/') {
      return renderPageGraph({
        primaryNode: { '@type': 'FAQPage', '@id': `${url}#faq`, name: title, description, url, inLanguage: 'en', mainEntity: extractStatusLimitationsFaq(mainHtml) },
        crumb: 'Project status', url, socialImagePath, dateModified
      });
    }
    return '';
  }

  function buildWorkbenchJsonLd({ socialImagePath = '', dateModified = '' } = {}) {
    const url = `${origin}/workbench/`;
    return renderPageGraph({
      primaryNode: {
        '@type': 'WebApplication', '@id': `${url}#app`, name: 'Ordinality Interactive Desktop Workbench', url,
        applicationCategory: 'DeveloperApplication', operatingSystem: 'Any (Web Browser)',
        browserRequirements: 'Requires JavaScript', isAccessibleForFree: true,
        offers: freeOffer,
        description: 'Interactive 12-view client-side Ordinality workbench backed by local static fixtures modeled on ord CLI output, with no daemon or server required.'
      },
      crumb: 'Workbench', url, socialImagePath, dateModified
    });
  }

  return { buildRouteJsonLd, buildWorkbenchJsonLd };
}
