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

function matchesIfNoneMatch(header, etag) {
  if (!header) return false;
  const trimmed = header.trim();
  if (trimmed === '*') return true;
  for (const part of trimmed.split(',')) {
    if (part.trim().replace(/^W\//, '') === etag) return true;
  }
  return false;
}

function acceptsGzip(header) {
  if (!header) return false;
  for (const part of header.split(',')) {
    const [encoding, ...params] = part.trim().toLowerCase().split(';');
    if (encoding.trim() !== 'gzip') continue;
    const qParam = params.map(p => p.trim()).find(p => p.startsWith('q='));
    if (!qParam) return true;
    const q = Number.parseFloat(qParam.slice(2));
    return !Number.isNaN(q) && q > 0;
  }
  return false;
}

function decodeBase64(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function createHandler(data) {
  const { blobs, routes } = data;
  const gzipCache = new Map();
  const plainCache = new Map();

  function getGzipBytes(blobKey, payload) {
    let bytes = gzipCache.get(blobKey);
    if (!bytes) {
      bytes = decodeBase64(payload);
      gzipCache.set(blobKey, bytes);
    }
    return bytes;
  }

  function getPlainBytes(blobKey, payload) {
    let pending = plainCache.get(blobKey);
    if (!pending) {
      const gz = getGzipBytes(blobKey, payload);
      const stream = new Response(gz).body.pipeThrough(new DecompressionStream('gzip'));
      pending = new Response(stream).arrayBuffer()
        .then(buf => new Uint8Array(buf))
        .catch(err => {
          plainCache.delete(blobKey);
          throw err;
        });
      plainCache.set(blobKey, pending);
    }
    return pending;
  }

  return {
    async fetch(request) {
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
      if (Object.hasOwn(redirects, pathname) || Object.hasOwn(routes, pathname + '/')) {
        headers.set('Location', withSearch(redirects[pathname] ?? pathname + '/', search));
        return new Response(null, { status: 308, headers });
      }
      const head = request.method === 'HEAD';
      const assetKey = pathname === '/workbench/index.html' ? '/workbench/' : pathname;
      const found = assetKey !== '/404.html' && Object.hasOwn(routes, assetKey);
      const [type, blobKey, immutable] = found ? routes[assetKey] : routes['/404.html'];
      const [payload, etag] = blobs[blobKey];
      headers.set('Content-Type', type);
      headers.set('Cache-Control', found && immutable ? 'public, max-age=31536000, immutable' : 'no-cache');
      headers.set('Vary', 'Accept-Encoding');
      if (!found) headers.set('X-Robots-Tag', 'noindex');
      if (found) {
        headers.set('ETag', etag);
        if (matchesIfNoneMatch(request.headers.get('If-None-Match'), etag)) {
          return new Response(null, { status: 304, headers });
        }
      }
      const gzip = acceptsGzip(request.headers.get('Accept-Encoding'));
      if (gzip) {
        headers.set('Content-Encoding', 'gzip');
        const body = head ? null : getGzipBytes(blobKey, payload);
        return new Response(body, { status: found ? 200 : 404, headers });
      }
      const body = head ? null : await getPlainBytes(blobKey, payload);
      return new Response(body, { status: found ? 200 : 404, headers });
    }
  };
}
