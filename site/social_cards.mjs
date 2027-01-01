import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

export function loadSocialCards(baseUrl) {
  const manifest = JSON.parse(readFileSync(new URL('./social-cards.json', baseUrl), 'utf8'));
  const cards = manifest.cards;
  if (!Array.isArray(cards) || cards.length === 0) {
    throw new Error('site/social-cards.json must declare a non-empty cards array.');
  }
  const byRoute = new Map(cards.map(card => [card.route, card]));
  const assetAliases = cards.map(card => card.assetPath);
  function getSocialCard(route) {
    const card = byRoute.get(route);
    if (!card) {
      throw new Error(`site/social-cards.json is missing a social card entry for route ${route}`);
    }
    return card;
  }
  return { cards, byRoute, assetAliases, getSocialCard };
}

export function buildSocialFingerprintedMap(cards, assetRedirects, baseUrl) {
  return new Map(
    cards.map(card => [
      assetRedirects[card.assetPath],
      {
        card,
        expectedBytes: readFileSync(new URL(`./${card.file}`, baseUrl))
      }
    ])
  );
}

export function assertSocialCardBytes({ path, bytes, decompressCount, socialFingerprintedByPath }) {
  if (!socialFingerprintedByPath.has(path)) return;
  const { card, expectedBytes } = socialFingerprintedByPath.get(path);
  assert.ok(
    bytes.equals(expectedBytes),
    `GET ${path}: response bytes must match site/${card.file}`
  );
  assert.equal(
    decompressCount,
    0,
    `GET ${path}: binary asset must not invoke DecompressionStream`
  );
}

export function assertSocialCardMetaTags({ html, path, origin, assetRedirects, socialCardByRoute }) {
  const routeSocialCard = socialCardByRoute.get(path);
  assert.ok(routeSocialCard, `GET ${path}: missing social card entry in site/social-cards.json`);
  const expectedSocialUrl = `${origin}${assetRedirects[routeSocialCard.assetPath]}`;
  assert.ok(
    html.includes(`<meta property="og:image" content="${expectedSocialUrl}">`),
    `GET ${path}: missing route-matched fingerprinted og:image (${expectedSocialUrl})`
  );
  assert.ok(
    html.includes(`<meta name="twitter:image" content="${expectedSocialUrl}">`),
    `GET ${path}: missing route-matched fingerprinted twitter:image (${expectedSocialUrl})`
  );
  assert.ok(
    html.includes(`<meta property="og:image:alt" content="${routeSocialCard.alt}">`),
    `GET ${path}: missing manifest-matched og:image:alt`
  );
  assert.ok(
    html.includes(`<meta name="twitter:image:alt" content="${routeSocialCard.alt}">`),
    `GET ${path}: missing manifest-matched twitter:image:alt`
  );
}
