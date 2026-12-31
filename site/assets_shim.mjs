import { existsSync, readFileSync, statSync } from 'node:fs';
import { resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Map a canonical Worker route path to its relative file path inside site/dist/public/.
 */
export function routeToPublicPath(route) {
  const normalized = route.startsWith('/') ? route.slice(1) : route;
  if (!normalized) return 'index.html';
  return normalized.endsWith('/') ? `${normalized}index.html` : normalized;
}

/**
 * Create a local filesystem-backed Cloudflare Workers `env.ASSETS` shim.
 * Mirrors `html_handling: "none"` by resolving exact file paths only.
 */
export function createLocalAssetsEnv(publicDir) {
  const rootDir = resolve(
    publicDir instanceof URL ? fileURLToPath(publicDir) : String(publicDir)
  );
  const rootPrefix = rootDir.endsWith(sep) ? rootDir : `${rootDir}${sep}`;

  return {
    ASSETS: {
      async fetch(requestOrUrl) {
        const rawUrl = typeof requestOrUrl === 'string' ? requestOrUrl : requestOrUrl.url;
        const { pathname } = new URL(rawUrl);
        let decodedPath;
        try {
          decodedPath = decodeURIComponent(pathname);
        } catch {
          return new Response('Bad Request', { status: 400 });
        }
        const relPath = decodedPath.replace(/^\/+/, '');
        const fullPath = resolve(rootDir, relPath);
        if (fullPath !== rootDir && !fullPath.startsWith(rootPrefix)) {
          return new Response('Forbidden', { status: 403 });
        }
        if (!existsSync(fullPath) || !statSync(fullPath).isFile()) {
          return new Response('Not Found', { status: 404 });
        }
        const bytes = readFileSync(fullPath);
        return new Response(bytes, { status: 200 });
      }
    }
  };
}
