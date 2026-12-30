// build.mjs passes the gzip-compressed data map into createHandler(data).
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

export function createHandler(data) {
  return {
    fetch(request) {
      const { protocol, hostname, pathname, search } = new URL(request.url);
      const headers = new Headers({
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer'
      });
      if (protocol === 'https:') {
        headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
      }
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        headers.set('Allow', 'GET, HEAD');
        return new Response(null, { status: 405, headers });
      }
      if (
        (protocol === 'http:' && (hostname === 'ordinality.dev' || hostname === 'www.ordinality.dev')) ||
        (protocol === 'https:' && hostname === 'www.ordinality.dev')
      ) {
        headers.set('Location', `https://ordinality.dev${pathname}${search}`);
        return new Response(null, { status: 308, headers });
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
      if (!found) headers.set('X-Robots-Tag', 'noindex');
      const body = head ? null : new Response(Uint8Array.from(atob(payload), ch => ch.charCodeAt(0)))
        .body.pipeThrough(new DecompressionStream('gzip'));
      return new Response(body, { status: found ? 200 : 404, headers });
    }
  };
}
