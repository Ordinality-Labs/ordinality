// build.mjs passes route manifest { [route]: [type, byteLength, hash, immutable] }, cspHashes, and assetRedirects into createHandler(manifest, cspHashes, assetRedirects).
export const redirects = {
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

export const STRICT_TRANSPORT_SECURITY = 'max-age=31536000; includeSubDomains';
export const PERMISSIONS_POLICY = 'camera=(), microphone=(), geolocation=(), payment=(), usb=()';
export const X_FRAME_OPTIONS = 'DENY';
export const X_CONTENT_TYPE_OPTIONS = 'nosniff';
export const REFERRER_POLICY = 'strict-origin-when-cross-origin';
export const SECURITY_HEADERS = Object.freeze({
  strictTransportSecurity: STRICT_TRANSPORT_SECURITY,
  permissionsPolicy: PERMISSIONS_POLICY,
  xFrameOptions: X_FRAME_OPTIONS,
  xContentTypeOptions: X_CONTENT_TYPE_OPTIONS,
  referrerPolicy: REFERRER_POLICY,
});
function buildWorkbenchCsp(styleHash) {
  const styleSrc = styleHash ? `'self' ${styleHash}` : "'self'";
  return `default-src 'self'; script-src 'self'; style-src ${styleSrc}; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`;
}

function isBillingPath(pathname) {
  return (
    pathname === '/pricing' ||
    pathname.startsWith('/pricing/') ||
    pathname === '/portal' ||
    pathname.startsWith('/portal/')
  );
}

function buildDefaultCsp(cspHashes = {}, connectSrc = "'self'", styleHash = cspHashes.styleHash) {
  const scriptSrc = cspHashes.scriptHash ? `'self' ${cspHashes.scriptHash}` : "'self'";
  const styleSrc = styleHash ? `'self' ${styleHash}` : "'self'";
  return `default-src 'self'; script-src ${scriptSrc}; style-src ${styleSrc}; img-src 'self'; font-src 'self'; connect-src ${connectSrc}; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`;
}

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

export function normalizeBillingOrigin(value = '') {
  if (value == null) return '';
  if (typeof value !== 'string') {
    throw new Error('Invalid billingOrigin: expected a string');
  }
  if (!value.trim()) return '';
  if (/\s/.test(value)) {
    throw new Error(`Invalid billingOrigin ${JSON.stringify(value)}: must not contain whitespace`);
  }
  const candidate = value.endsWith('/') ? value.slice(0, -1) : value;
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error(`Invalid billingOrigin ${JSON.stringify(value)}: must be a valid HTTPS origin`);
  }
  if (
    parsed.protocol !== 'https:' ||
    parsed.username ||
    parsed.password ||
    parsed.pathname !== '/' ||
    parsed.search ||
    parsed.hash ||
    parsed.origin !== candidate
  ) {
    throw new Error(
      `Invalid billingOrigin ${JSON.stringify(value)}: must be a strict HTTPS origin without credentials, path, query, or fragment`
    );
  }
  return parsed.origin;
}

function hasAssetsBinding(env) {
  return Boolean(env && env.ASSETS && typeof env.ASSETS.fetch === 'function');
}

function assetUnavailableResponse(headers, head) {
  headers.delete('ETag');
  headers.delete('Content-Length');
  headers.set('Cache-Control', 'no-store');
  headers.set('X-Robots-Tag', 'noindex');
  headers.set('Content-Type', 'text/plain; charset=utf-8');
  return new Response(head ? null : 'Service Unavailable', { status: 503, headers });
}

async function fetchStaticAsset(env, requestUrl, assetPath) {
  if (!hasAssetsBinding(env)) {
    throw new Error('Missing env.ASSETS binding for Cloudflare Workers Static Assets');
  }
  const assetRes = await env.ASSETS.fetch(new Request(new URL(assetPath, requestUrl), { method: 'GET' }));
  if (!assetRes.ok) {
    throw new Error(`Static asset fetch failed for ${assetPath}: HTTP ${assetRes.status}`);
  }
  return assetRes.body;
}

export function createCspResolver(cspHashes = {}, billingOrigin = '') {
  const WORKBENCH_CSP = buildWorkbenchCsp(cspHashes.workbenchStyleHash);
  const fallbackCsp = buildDefaultCsp(cspHashes);
  const normalizedBillingOrigin = normalizeBillingOrigin(billingOrigin);
  const billingConnectSrc = normalizedBillingOrigin ? `'self' ${normalizedBillingOrigin}` : "'self'";
  const billingCsp = buildDefaultCsp(
    cspHashes,
    billingConnectSrc,
    cspHashes.billingStyleHash || cspHashes.styleHash
  );
  const routeCsps = new Map(
    Object.entries(cspHashes.routeStyleHashes ?? {}).map(([routePath, hash]) => [
      routePath,
      buildDefaultCsp(cspHashes, "'self'", hash)
    ])
  );
  return function resolveCsp(pathname) {
    const path = String(pathname || '/').split('?', 1)[0];
    if (path === '/workbench' || path.startsWith('/workbench/')) return WORKBENCH_CSP;
    if (isBillingPath(path)) return billingCsp;
    return routeCsps.get(path) ?? fallbackCsp;
  };
}

export function createHandler(manifest, cspHashes = {}, assetRedirects = {}, billingOrigin = '') {
  const routes = manifest ?? {};
  const fallbackCsp = buildDefaultCsp(cspHashes);
  const resolveCsp = createCspResolver(cspHashes, billingOrigin);
  const dataRedirects = assetRedirects ?? {};
  return {
    async fetch(request, env) {
      const { protocol, hostname, pathname, search } = new URL(request.url);
      const headers = new Headers({
        'Content-Security-Policy': resolveCsp(pathname),
        'Permissions-Policy': PERMISSIONS_POLICY,
        'X-Frame-Options': X_FRAME_OPTIONS,
        'X-Content-Type-Options': X_CONTENT_TYPE_OPTIONS,
        'Referrer-Policy': REFERRER_POLICY
      });
      if (protocol === 'https:') {
        headers.set('Strict-Transport-Security', STRICT_TRANSPORT_SECURITY);
      }
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        headers.set('Allow', 'GET, HEAD');
        headers.set('Cache-Control', 'no-store');
        return new Response(null, { status: 405, headers });
      }
      const indexTarget = pathname.endsWith('/index.html')
        ? pathname.slice(0, -'index.html'.length)
        : null;
      const hasRoute = routePath => Object.hasOwn(routes, routePath);
      const redirectTarget = Object.hasOwn(redirects, pathname)
        ? redirects[pathname]
        : Object.hasOwn(dataRedirects, pathname)
          ? dataRedirects[pathname]
          : indexTarget && hasRoute(indexTarget)
            ? indexTarget
            : hasRoute(pathname + '/')
              ? pathname + '/'
              : null;
      if (
        (protocol === 'http:' && (hostname === 'ordinality.dev' || hostname === 'www.ordinality.dev')) ||
        (protocol === 'https:' && hostname === 'www.ordinality.dev')
      ) {
        headers.set('Location', `https://ordinality.dev${withSearch(redirectTarget ?? pathname, search)}`);
        headers.set('Cache-Control', 'public, max-age=3600');
        return new Response(null, { status: 308, headers });
      }
      if (redirectTarget) {
        headers.set('Location', withSearch(redirectTarget, search));
        headers.set('Cache-Control', 'public, max-age=3600');
        return new Response(null, { status: 308, headers });
      }
      const head = request.method === 'HEAD';
      const found = pathname !== '/404.html' && hasRoute(pathname);
      if (!found) headers.set('X-Robots-Tag', 'noindex');
      if (!found) {
        headers.set('Content-Security-Policy', fallbackCsp);
        if (!hasAssetsBinding(env) || !routes['/404.html']) {
          return assetUnavailableResponse(headers, head);
        }
        const [type, byteLength] = routes['/404.html'];
        headers.set('Content-Type', type);
        headers.set('Cache-Control', 'no-store');
        headers.set('Content-Length', String(byteLength));
        try {
          const body = head ? null : await fetchStaticAsset(env, request.url, '/404.html');
          return new Response(body, { status: 404, headers });
        } catch {
          return assetUnavailableResponse(headers, head);
        }
      }
      const [type, byteLength, hash, immutable] = routes[pathname];
      const etag = `"${hash}"`;
      const cacheControl = immutable ? 'public, max-age=31536000, immutable' : 'no-cache';
      headers.set('ETag', etag);
      headers.set('Cache-Control', cacheControl);
      if (matchesIfNoneMatch(request.headers.get('If-None-Match'), etag)) {
        return new Response(null, { status: 304, headers });
      }
      if (!hasAssetsBinding(env)) {
        return assetUnavailableResponse(headers, head);
      }
      headers.set('Content-Type', type);
      headers.set('Content-Length', String(byteLength));
      const assetPath = pathname.endsWith('/') ? `${pathname}index.html` : pathname;
      try {
        const body = head ? null : await fetchStaticAsset(env, request.url, assetPath);
        return new Response(body, { status: 200, headers });
      } catch {
        return assetUnavailableResponse(headers, head);
      }
    }
  };
}
