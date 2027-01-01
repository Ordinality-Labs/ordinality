"""Hardening runtime probe fragment for site/site_audit_worker.py."""

from __future__ import annotations

WORKER_HARDENING_PROBE_JS = r"""
for (const badOrigin of [
  "https://billing.ordinality.dev; script-src 'unsafe-inline'",
  'http://billing.ordinality.dev',
  'https://billing.ordinality.dev/path',
]) {
  let resolverThrew = false;
  try {
    workerMod.createCspResolver(cspHashes, badOrigin);
  } catch {
    resolverThrew = true;
  }
  if (!resolverThrew) {
    errors.push(`createCspResolver must reject invalid billingOrigin ${JSON.stringify(badOrigin)}`);
  }
  let handlerThrew = false;
  try {
    workerMod.createHandler({}, cspHashes, {}, badOrigin);
  } catch {
    handlerThrew = true;
  }
  if (!handlerThrew) {
    errors.push(`createHandler must reject invalid billingOrigin ${JSON.stringify(badOrigin)}`);
  }
}

const badAssetEnvs = [
  ['missing env.ASSETS', {}, ['GET', 'HEAD']],
  ['rejected fetch', { ASSETS: { fetch: async () => { throw new Error('boom'); } } }, ['GET']],
  ['HTTP 503 asset', { ASSETS: { fetch: async () => new Response('down', { status: 503 }) } }, ['GET']],
];
const failClosedRoutes = [
  ['/', false, false, '/'],
  ['/pricing/', false, true, '/pricing/'],
  ['/workbench/', true, false, '/workbench/'],
  ['/definitely-not-a-route', false, false, ''],
  ['/pricing/definitely-not-a-route', false, false, ''],
  ['/workbench/definitely-not-a-route', false, false, ''],
];
for (const [label, badEnv, methods] of badAssetEnvs) {
  for (const method of methods) {
    for (const [path, isWorkbench, isBilling, route] of failClosedRoutes) {
      const res = await worker.fetch(new Request('https://ordinality.dev' + path, { method }), badEnv);
      const body = await res.text();
      if (res.status !== 503) {
        errors.push(`${method} ${path} (${label}): expected 503, got ${res.status}`);
      }
      if (res.headers.get('content-type') !== 'text/plain; charset=utf-8') {
        errors.push(`${method} ${path} (${label}): bad content-type`);
      }
      if (res.headers.get('cache-control') !== NO_STORE || res.headers.get('x-robots-tag') !== 'noindex') {
        errors.push(`${method} ${path} (${label}): missing no-store/noindex`);
      }
      if (res.headers.get('etag') !== null || res.headers.get('content-length') !== null) {
        errors.push(`${method} ${path} (${label}): must omit ETag and Content-Length`);
      }
      if (body !== (method === 'HEAD' ? '' : 'Service Unavailable')) {
        errors.push(`${method} ${path} (${label}): unexpected body ${JSON.stringify(body)}`);
      }
      checkSecurityHeaders({
        hsts: res.headers.get('strict-transport-security') || '',
        csp: res.headers.get('content-security-policy') || '',
        permissionsPolicy: res.headers.get('permissions-policy') || '',
        xfo: res.headers.get('x-frame-options') || '',
        xcto: res.headers.get('x-content-type-options') || '',
        rp: res.headers.get('referrer-policy') || '',
      }, `${method} ${path} (${label})`, isWorkbench, isBilling, route);
    }
  }
}
"""
