/**
 * Cloudflare Worker entry.
 *
 * - Static UI (dist/) is served by the platform's asset layer.
 * - Anything under /api/ is forwarded to the FastAPI backend (BACKEND_URL).
 *
 * Because the browser only ever talks to this one origin, auth cookies stay
 * first-party (no third-party-cookie blocking in Safari/Brave) and the backend's
 * CSRF Origin check sees your real site address.
 */
interface Env {
  ASSETS: { fetch(request: Request): Promise<Response> };
  BACKEND_URL: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (!url.pathname.startsWith('/api/')) {
      return env.ASSETS.fetch(request);
    }

    const target = new URL(url.pathname + url.search, env.BACKEND_URL);
    const headers = new Headers(request.headers);
    const clientIp = request.headers.get('CF-Connecting-IP');
    if (clientIp) headers.set('X-Forwarded-For', clientIp);
    headers.set('X-Forwarded-Host', url.host);
    headers.set('X-Forwarded-Proto', 'https');

    try {
      return await fetch(new Request(target.toString(), {
        method: request.method,
        headers,
        body: ['GET', 'HEAD'].includes(request.method) ? undefined : request.body,
        redirect: 'manual',
      }));
    } catch {
      return Response.json(
        { detail: 'The CIPHER AI API is unreachable right now. It may be waking up; try again in a minute.' },
        { status: 502 },
      );
    }
  },
};
