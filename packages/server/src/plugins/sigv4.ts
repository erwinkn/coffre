import { urlComponent } from '@coffre/client';
export type AwsKeys = { accessKeyId: string; secretAccessKey: string; sessionToken?: string };

const encoder = new TextEncoder();
const hex = (bytes: ArrayBuffer) => [...new Uint8Array(bytes)].map((byte) => byte.toString(16).padStart(2, '0')).join('');

async function hmac(key: BufferSource, data: string): Promise<ArrayBuffer> {
  const imported = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return crypto.subtle.sign('HMAC', imported, encoder.encode(data));
}

function strict(text: string): string {
  return encodeURIComponent(text).replace(/[!'()*]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`);
}

function canonicalPath(pathname: string, service: string): string {
  if (service === 's3') return pathname.split('/').map((segment) => strict(urlComponent(segment))).join('/');
  const segments: string[] = [];
  for (const segment of pathname.split('/')) {
    if (segment === '' || segment === '.') continue;
    if (segment === '..') segments.pop();
    else segments.push(segment);
  }
  const normalized = `/${segments.map(strict).join('/')}`;
  return segments.length > 0 && pathname.endsWith('/') ? `${normalized}/` : normalized;
}

const canonicalValue = (value: string) => value.replace(/^[ \t]+|[ \t]+$/g, '').replace(/[ \t]+/g, ' ');

function canonicalQuery(params: URLSearchParams): string {
  return [...params]
    .map(([name, value]) => [strict(name), strict(value)] as const)
    .sort(([a, x], [b, y]) => (a < b ? -1 : a > b ? 1 : x < y ? -1 : x > y ? 1 : 0))
    .map(([name, value]) => `${name}=${value}`)
    .join('&');
}

function signed(headers: Headers, host: string): [string, string][] {
  const covered = [...headers].filter(([name]) => name.startsWith('x-amz-') || name === 'content-type' || name === 'content-md5');
  const entries: [string, string][] = [['host', host], ...covered];
  return entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
}

async function signingKey(secretAccessKey: string, day: string, region: string, service: string): Promise<ArrayBuffer> {
  const kDate = await hmac(encoder.encode(`AWS4${secretAccessKey}`), day);
  const kRegion = await hmac(kDate, region);
  const kService = await hmac(kRegion, service);
  return hmac(kService, 'aws4_request');
}

export async function signV4(
  method: string,
  url: URL,
  headers: Headers,
  payloadHash: string,
  keys: AwsKeys,
  scope: { region: string; service: string },
  now: Date = new Date(),
): Promise<void> {
  const stamp = now.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
  const day = stamp.slice(0, 8);
  headers.delete('host');
  headers.set('x-amz-date', stamp);
  headers.set('x-amz-content-sha256', payloadHash);
  if (keys.sessionToken !== undefined) headers.set('x-amz-security-token', keys.sessionToken);
  else headers.delete('x-amz-security-token');
  const covered = signed(headers, url.host);
  const names = covered.map(([name]) => name);
  const canonical = [
    method,
    canonicalPath(url.pathname, scope.service),
    canonicalQuery(url.searchParams),
    ...covered.map(([name, value]) => `${name}:${canonicalValue(value)}`),
    '',
    names.join(';'),
    payloadHash,
  ].join('\n');
  const credentialScope = `${day}/${scope.region}/${scope.service}/aws4_request`;
  const toSign = ['AWS4-HMAC-SHA256', stamp, credentialScope, hex(await crypto.subtle.digest('SHA-256', encoder.encode(canonical)))].join('\n');
  const key = await signingKey(keys.secretAccessKey, day, scope.region, scope.service);
  const signature = hex(await hmac(key, toSign));
  headers.set('authorization', `AWS4-HMAC-SHA256 Credential=${keys.accessKeyId}/${credentialScope}, SignedHeaders=${names.join(';')}, Signature=${signature}`);
}
export async function presignV4(
  method: string,
  url: URL,
  keys: AwsKeys,
  scope: { region: string; service: string },
  expiresInSeconds: number,
  now: Date = new Date(),
): Promise<URL> {
  const stamp = now.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
  const day = stamp.slice(0, 8);
  const credentialScope = `${day}/${scope.region}/${scope.service}/aws4_request`;
  const signed = new URL(url);
  for (const name of Array.from(signed.searchParams.keys())) if (name.toLowerCase().startsWith('x-amz-')) signed.searchParams.delete(name);
  signed.searchParams.set('X-Amz-Algorithm', 'AWS4-HMAC-SHA256');
  signed.searchParams.set('X-Amz-Credential', `${keys.accessKeyId}/${credentialScope}`);
  signed.searchParams.set('X-Amz-Date', stamp);
  signed.searchParams.set('X-Amz-Expires', String(expiresInSeconds));
  if (keys.sessionToken !== undefined) signed.searchParams.set('X-Amz-Security-Token', keys.sessionToken);
  signed.searchParams.set('X-Amz-SignedHeaders', 'host');
  const payload = scope.service === 's3' ? 'UNSIGNED-PAYLOAD' : hex(await crypto.subtle.digest('SHA-256', new Uint8Array(0)));
  const canonical = [method, canonicalPath(signed.pathname, scope.service), canonicalQuery(signed.searchParams), `host:${signed.host}`, '', 'host', payload].join('\n');
  const toSign = ['AWS4-HMAC-SHA256', stamp, credentialScope, hex(await crypto.subtle.digest('SHA-256', encoder.encode(canonical)))].join('\n');
  const key = await signingKey(keys.secretAccessKey, day, scope.region, scope.service);
  signed.searchParams.set('X-Amz-Signature', hex(await hmac(key, toSign)));
  return signed;
}
