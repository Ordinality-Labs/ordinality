// build.mjs passes the deduplicated gzip blobs and route metadata into createHandler(data).
const redirects = {
  '/Home.html': '/workbench/#working-copy',
  '/HowItWorks.html': '/how-it-works/',
  '/TryIt.html': '/try/',
  '/workbench/Home.html': '/workbench/#working-copy',
  '/workbench/HowItWorks.html': '/how-it-works/',
  '/workbench/TryIt.html': '/try/'
};

function withSearch(target, search) {
  if (!search) return target;
  const hash = target.indexOf('#');
  return hash === -1 ? target + search : target.slice(0, hash) + search + target.slice(hash);
}

const STRICT_TRANSPORT_SECURITY = 'max-age=31536000; includeSubDomains';
const PERMISSIONS_POLICY = 'camera=(), microphone=(), geolocation=(), payment=(), usb=()';
const DEFAULT_CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";
const WORKBENCH_CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";

function matchesIfNoneMatch(headerValue, etag) {
  if (!headerValue) return false;
  const trimmed = headerValue.trim();
  if (trimmed === '*') return true;
  for (const part of trimmed.split(',')) {
    const token = part.trim();
    if (token === etag || token === `W/${etag}`) return true;
  }
  return false;
}

export function createHandler(data) {
  const { blobs, routes } = data;
  const decodedCache = new Map();
  const pendingDecodes = new Map();

  async function decodeBlob(hash) {
    const cached = decodedCache.get(hash);
    if (cached) return cached;
    let pending = pendingDecodes.get(hash);
    if (!pending) {
      pending = (async () => {
        const compressed = Uint8Array.from(atob(blobs[hash]), ch => ch.charCodeAt(0));
        const stream = new Response(compressed).body.pipeThrough(new DecompressionStream('gzip'));
        const bytes = new Uint8Array(await new Response(stream).arrayBuffer());
        decodedCache.set(hash, bytes);
        return bytes;
      })().finally(() => {
        pendingDecodes.delete(hash);
      });
      pendingDecodes.set(hash, pending);
    }
    return pending;
  }

  return {
    async fetch(request) {
      const { protocol, hostname, pathname, search } = new URL(request.url);
      const isWorkbench = pathname === '/workbench' || pathname.startsWith('/workbench/');
      const headers = new Headers({
        'Content-Security-Policy': isWorkbench ? WORKBENCH_CSP : DEFAULT_CSP,
        'Permissions-Policy': PERMISSIONS_POLICY,
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer'
      });
      if (protocol === 'https:') {
        headers.set('Strict-Transport-Security', STRICT_TRANSPORT_SECURITY);
      }
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        headers.set('Allow', 'GET, HEAD');
        headers.set('Cache-Control', 'no-store');
        return new Response(null, { status: 405, headers });
      }
      if (
        (protocol === 'http:' && (hostname === 'ordinality.dev' || hostname === 'www.ordinality.dev')) ||
        (protocol === 'https:' && hostname === 'www.ordinality.dev')
      ) {
        headers.set('Location', `https://ordinality.dev${pathname}${search}`);
        headers.set('Cache-Control', 'public, max-age=3600');
        return new Response(null, { status: 308, headers });
      }
      if (Object.hasOwn(redirects, pathname) || Object.hasOwn(routes, pathname + '/')) {
        headers.set('Location', withSearch(redirects[pathname] ?? pathname + '/', search));
        headers.set('Cache-Control', 'public, max-age=3600');
        return new Response(null, { status: 308, headers });
      }
      const head = request.method === 'HEAD';
      const assetKey = pathname === '/workbench/index.html' ? '/workbench/' : pathname;
      const found = assetKey !== '/404.html' && Object.hasOwn(routes, assetKey);
      if (!found) headers.set('X-Robots-Tag', 'noindex');
      if (!found) {
        const [type, hash, byteLength] = routes['/404.html'];
        headers.set('Content-Type', type);
        headers.set('Content-Length', String(byteLength));
        headers.set('Cache-Control', 'no-store');
        const body = head ? null : await decodeBlob(hash);
        return new Response(body, { status: 404, headers });
      }
      const [type, hash, byteLength, immutable] = routes[assetKey];
      const etag = `"${hash}"`;
      const cacheControl = immutable ? 'public, max-age=31536000, immutable' : 'no-cache';
      headers.set('ETag', etag);
      headers.set('Cache-Control', cacheControl);
      if (matchesIfNoneMatch(request.headers.get('If-None-Match'), etag)) {
        return new Response(null, { status: 304, headers });
      }
      headers.set('Content-Type', type);
      headers.set('Content-Length', String(byteLength));
      const body = head ? null : await decodeBlob(hash);
      return new Response(body, { status: 200, headers });
    }
  };
}
