// build.mjs passes { archive, text, binary } into createHandler(data).
const redirects = {
  '/Home.html': '/workbench/#working-copy',
  '/HowItWorks.html': '/how-it-works/',
  '/TryIt.html': '/try/',
  '/workbench/Home.html': '/workbench/#working-copy',
  '/workbench/HowItWorks.html': '/how-it-works/',
  '/workbench/TryIt.html': '/try/'
};
const aliases = {
  '/workbench/index.html': '/workbench/',
  '/workbench/tokens.css': '/assets/tokens.css'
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

export function createHandler(data) {
  const textRoutes = data.text ?? {};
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
        return new Response(null, { status: 405, headers });
      }
      if (
        (protocol === 'http:' && (hostname === 'ordinality.dev' || hostname === 'www.ordinality.dev')) ||
        (protocol === 'https:' && hostname === 'www.ordinality.dev')
      ) {
        headers.set('Location', `https://ordinality.dev${pathname}${search}`);
        return new Response(null, { status: 308, headers });
      }
      if (
        Object.hasOwn(redirects, pathname) ||
        Object.hasOwn(textRoutes, pathname + '/') ||
        Object.hasOwn(binaryRoutes, pathname + '/')
      ) {
        headers.set('Location', withSearch(redirects[pathname] ?? pathname + '/', search));
        return new Response(null, { status: 308, headers });
      }
      const head = request.method === 'HEAD';
      const assetKey = Object.hasOwn(aliases, pathname) ? aliases[pathname] : pathname;
      headers.set('Cache-Control', 'no-cache');
      if (assetKey !== '/404.html' && Object.hasOwn(binaryRoutes, assetKey)) {
        const [type, payload] = binaryRoutes[assetKey];
        headers.set('Content-Type', type);
        const body = head ? null : getBinaryAsset(assetKey, payload);
        return new Response(body, { status: 200, headers });
      }

      const found = assetKey !== '/404.html' && Object.hasOwn(textRoutes, assetKey);
      const [type, offset, length] = found ? textRoutes[assetKey] : textRoutes['/404.html'];
      headers.set('Content-Type', type);
      if (!found) headers.set('X-Robots-Tag', 'noindex');
      const body = head ? null : (await getTextArchive(data.archive)).subarray(offset, offset + length);
      return new Response(body, { status: found ? 200 : 404, headers });
    }
  };
}
