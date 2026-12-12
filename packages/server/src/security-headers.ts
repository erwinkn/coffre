export function cspNonce(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return btoa(String.fromCharCode(...bytes));
}

export type SecurityHeaderOptions = {
  nonce: string;
  publicUrl: string;
  formOrigins?: readonly string[];
};

export function contentSecurityPolicy({ nonce, formOrigins = [] }: Pick<SecurityHeaderOptions, 'nonce' | 'formOrigins'>): string {
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}'`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    ["form-action 'self'", ...formOrigins].join(' '),
    "frame-ancestors 'none'",
  ].join('; ');
}

export const IMMUTABLE =
  'a route answered with a Response whose headers cannot change, as Response.redirect() and fetch() make them, ' +
  "and coffre sets its security headers on the response in place: return new Response(null, { status: 302, headers: { location } }) " +
  'for a redirect, or new Response(upstream.body, upstream) for a fetched response (docs/deploy.md, "Your own routes")';

export function setSecurityHeaders(response: Response, options: SecurityHeaderOptions): Response {
  const headers = response.headers;
  try {
    if (!/^sandbox(;|$)/.test(headers.get('content-security-policy') ?? '')) headers.set('content-security-policy', contentSecurityPolicy(options));
  } catch (error) {
    throw new Error(IMMUTABLE, { cause: error });
  }

  headers.set('x-frame-options', 'DENY');
  headers.set('x-content-type-options', 'nosniff');
  headers.set('referrer-policy', 'same-origin');
  headers.set('cross-origin-opener-policy', 'same-origin');
  headers.set('cross-origin-resource-policy', 'same-origin');
  if (options.publicUrl.startsWith('https:')) {
    headers.set('strict-transport-security', 'max-age=31536000; includeSubDomains');
  }
  if (!headers.has('cache-control')) headers.set('cache-control', 'no-store');

  return response;
}
