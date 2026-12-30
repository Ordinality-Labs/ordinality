// build.mjs passes the gzip-compressed data map into createHandler(data).
const redirects = {
  '/Home.html': '/workbench/#working-copy', '/HowItWorks.html': '/how-it-works/', '/TryIt.html': '/try/'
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

export function createHandler(data) {
  return {
    fetch(request) {
      const { pathname, search } = new URL(request.url);
      const isWorkbench = pathname === '/workbench' || pathname.startsWith('/workbench/');
      const headers = new Headers({
        'Strict-Transport-Security': STRICT_TRANSPORT_SECURITY,
        'Content-Security-Policy': isWorkbench ? WORKBENCH_CSP : DEFAULT_CSP,
        'Permissions-Policy': PERMISSIONS_POLICY,
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer'
      });
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        headers.set('Allow', 'GET, HEAD');
        return new Response(null, { status: 405, headers });
      }
      if (Object.hasOwn(redirects, pathname) || Object.hasOwn(data, pathname + '/')) {
        headers.set('Location', withSearch(redirects[pathname] ?? pathname + '/', search));
        return new Response(null, { status: 308, headers });
      }
      const head = request.method === 'HEAD';
      const assetKey = pathname === '/workbench/index.html' ? '/workbench/' : pathname;
      const found = assetKey !== '/404.html' && Object.hasOwn(data, assetKey);
      const [type, payload] = found ? data[assetKey] : data['/404.html'];
      headers.set('Content-Type', type);
      headers.set('Cache-Control', 'no-cache');
      const body = head ? null : new Response(Uint8Array.from(atob(payload), ch => ch.charCodeAt(0)))
        .body.pipeThrough(new DecompressionStream('gzip'));
      return new Response(body, { status: found ? 200 : 404, headers });
    }
  };
}
