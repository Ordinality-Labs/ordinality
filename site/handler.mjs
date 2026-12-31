// build.mjs passes { archive, inlineStyle, text, blobs, binary } into createHandler(data).
export const redirects = {
  '/Home.html': '/workbench/#working-copy',
  '/HowItWorks.html': '/how-it-works/',
  '/TryIt.html': '/try/',
  '/workbench/Home.html': '/workbench/#working-copy',
  '/workbench/HowItWorks.html': '/how-it-works/',
  '/workbench/TryIt.html': '/try/'
};

let cachedArchiveKey = null;
let cachedArchiveBytes = null;
let cachedArchivePromise = null;
const cachedBinaryAssets = new Map();

function decodeBase64(payload) {
  const raw = atob(payload);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) {
    bytes[i] = raw.charCodeAt(i);
  }
  return bytes;
}

async function getTextArchive(archive) {
  if (cachedArchiveKey === archive && cachedArchiveBytes !== null) {
    return cachedArchiveBytes;
  }
  if (cachedArchiveKey === archive && cachedArchivePromise !== null) {
    return cachedArchivePromise;
  }
  cachedArchiveKey = archive;
  cachedArchiveBytes = null;
  if (!archive) {
    cachedArchiveBytes = new Uint8Array(0);
    cachedArchivePromise = null;
    return cachedArchiveBytes;
  }
  const promise = (async () => {
    const stream = new Response(decodeBase64(archive)).body.pipeThrough(new DecompressionStream('gzip'));
    const decoded = new Uint8Array(await new Response(stream).arrayBuffer());
    if (cachedArchiveKey === archive) {
      cachedArchiveBytes = decoded;
      cachedArchivePromise = null;
    }
    return decoded;
  })();
  cachedArchivePromise = promise;
  try {
    return await promise;
  } catch (err) {
    if (cachedArchivePromise === promise) {
      cachedArchivePromise = null;
    }
    throw err;
  }
}

function getBinaryAsset(key, payload) {
  let cached = cachedBinaryAssets.get(key);
  if (cached && cached.payload === payload) {
    return cached.bytes;
  }
  const bytes = decodeBase64(payload);
  cachedBinaryAssets.set(key, { payload, bytes });
  return bytes;
}

function withSearch(target, search) {
  if (!search) return target;
  const hash = target.indexOf('#');
  return hash === -1 ? target + search : target.slice(0, hash) + search + target.slice(hash);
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

function sliceTextRoute(archive, entry, inlineStyle) {
  const [, offset, byteLength, , , styleSplit] = entry;
  if (styleSplit === undefined) {
    return archive.subarray(offset, offset + byteLength);
  }
  const [styleOffset, styleLength] = inlineStyle;
  const body = new Uint8Array(byteLength);
  body.set(archive.subarray(offset, offset + styleSplit), 0);
  body.set(archive.subarray(styleOffset, styleOffset + styleLength), styleSplit);
  body.set(
    archive.subarray(offset + styleSplit, offset + byteLength - styleLength),
    styleSplit + styleLength
  );
  return body;
}

export function createHandler(data) {
  const textRoutes = data.text ?? {};
  const binaryBlobs = data.blobs ?? {};
  const binaryRoutes = data.binary ?? {};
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
      const indexTarget = pathname.endsWith('/index.html')
        ? pathname.slice(0, -'index.html'.length)
        : null;
      const hasRoute = routePath =>
        Object.hasOwn(textRoutes, routePath) || Object.hasOwn(binaryRoutes, routePath);
      const redirectTarget = Object.hasOwn(redirects, pathname)
        ? redirects[pathname]
        : indexTarget && hasRoute(indexTarget)
          ? indexTarget
          : hasRoute(pathname + '/')
            ? pathname + '/'
            : null;
      if (redirectTarget) {
        headers.set('Location', withSearch(redirectTarget, search));
        headers.set('Cache-Control', 'public, max-age=3600');
        return new Response(null, { status: 308, headers });
      }
      const head = request.method === 'HEAD';
      const assetKey = pathname;
      if (assetKey !== '/404.html' && Object.hasOwn(binaryRoutes, assetKey)) {
        const [type, hash, byteLength, immutable] = binaryRoutes[assetKey];
        const etag = `"${hash}"`;
        const cacheControl = immutable ? 'public, max-age=31536000, immutable' : 'no-cache';
        headers.set('ETag', etag);
        headers.set('Cache-Control', cacheControl);
        if (matchesIfNoneMatch(request.headers.get('If-None-Match'), etag)) {
          return new Response(null, { status: 304, headers });
        }
        headers.set('Content-Type', type);
        headers.set('Content-Length', String(byteLength));
        const body = head ? null : getBinaryAsset(hash, binaryBlobs[hash]);
        return new Response(body, { status: 200, headers });
      }

      const found = assetKey !== '/404.html' && Object.hasOwn(textRoutes, assetKey);
      if (!found) headers.set('X-Robots-Tag', 'noindex');
      if (!found) {
        const notFoundEntry = textRoutes['/404.html'];
        const [type, , byteLength] = notFoundEntry;
        headers.set('Content-Type', type);
        headers.set('Cache-Control', 'no-store');
        headers.set('Content-Length', String(byteLength));
        const body = head ? null : sliceTextRoute(await getTextArchive(data.archive), notFoundEntry, data.inlineStyle);
        return new Response(body, { status: 404, headers });
      }
      const entry = textRoutes[assetKey];
      const [type, , byteLength, hash, immutable] = entry;
      const etag = `"${hash}"`;
      const cacheControl = immutable ? 'public, max-age=31536000, immutable' : 'no-cache';
      headers.set('ETag', etag);
      headers.set('Cache-Control', cacheControl);
      if (matchesIfNoneMatch(request.headers.get('If-None-Match'), etag)) {
        return new Response(null, { status: 304, headers });
      }
      headers.set('Content-Type', type);
      headers.set('Content-Length', String(byteLength));
      const body = head ? null : sliceTextRoute(await getTextArchive(data.archive), entry, data.inlineStyle);
      return new Response(body, { status: 200, headers });
    }
  };
}
