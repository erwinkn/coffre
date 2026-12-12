import type { JsonObject } from './json.ts';
export type PlatformProof = { oidc: string } | { aws: { url: string; headers: Record<string, string>; body: string } } | { enrollment: string };

type Fetch = (input: string, init?: RequestInit) => Promise<Response>;

export type ProofContext = {
  audience: string;
  jkt: string;
  fetch: Fetch;
  log: (line: string) => void;
  signal?: AbortSignal;
};

export interface Proof {
  readonly name: string;
  readonly kind: 'oidc' | 'aws' | 'enrollment';
  readonly singleUse?: boolean;
  readonly fixedCode?: boolean;
  prove(context: ProofContext): Promise<PlatformProof>;
  spent?(context: ProofContext): Promise<boolean>;
  accepted?(): void;
}

export function keyAudience(context: ProofContext): string {
  return `${context.audience}#jkt=${context.jkt}`;
}

type Env = Record<string, string | undefined>;
const env = (): Env => (globalThis as { process?: { env: Env } }).process?.env ?? {};

async function json(response: Response, what: string): Promise<JsonObject> {
  const body = (await response.json().catch(() => null)) as JsonObject | null;
  if (!response.ok || body === null || typeof body !== 'object') throw new Error(`${what} answered ${response.status}`);
  return body;
}

function tokenOf(body: JsonObject, field: string, what: string): string {
  const token = body[field];
  if (typeof token !== 'string' || token === '') throw new Error(`${what} gave no token`);
  return token;
}

export const KUBERNETES_TOKEN = '/var/run/secrets/coffre/token';

export function kubernetes(path: string = KUBERNETES_TOKEN): Proof {
  let sent: string | null = null;
  let last: string | null = null;
  const read = async () => (await (await import('node:fs/promises')).readFile(path, 'utf8')).trim();
  const next = async ({ log, signal }: ProofContext): Promise<string | null> => {
    log(`coffre: the token at ${path} is already used; waiting for the next one (up to 10 minutes)`);
    for (const end = Date.now() + 10 * 60_000; Date.now() < end; ) {
      await sleep(1000, signal);
      const now = await read().catch(() => last);
      if (now !== last && now !== '') return now;
    }
    return null;
  };
  return {
    name: 'kubernetes',
    kind: 'oidc',
    prove: async (context) => {
      const token = await read().catch((error: Error & { code?: string }) => {
        throw new Error(`no projected service account token at ${path} (${error.code ?? error.message}): mount one whose audience is coffre's URL`);
      });
      const fresh = token === last || token === '' ? await next(context) : token;
      if (fresh === null) throw new Error(`the kubelet wrote no new token at ${path} in 10 minutes: check the projected volume and its expirationSeconds`);
      return { oidc: (sent = fresh) };
    },
    accepted: () => void (last = sent),
    spent: async (context) => {
      last = sent;
      return (await next(context)) !== null;
    },
  };
}

export type AwsCredentials = { accessKeyId: string; secretAccessKey: string; sessionToken?: string };

const REGION = /^[a-z]{2}(-[a-z]+)+-\d$/;

export function aws(options: { credentials?: AwsCredentials | (() => Promise<AwsCredentials>); region?: string } = {}): Proof {
  return {
    name: 'aws',
    kind: 'aws',
    prove: async (context) => {
      const given = options.credentials;
      const credentials = given === undefined ? await awsCredentials(context.fetch) : typeof given === 'function' ? await given() : given;
      const region = options.region ?? env().AWS_REGION ?? env().AWS_DEFAULT_REGION;
      if (region !== undefined && (!REGION.test(region) || /^cn-|-gov-|-iso/.test(region))) throw new Error(`aws(): ${region} is no commercial AWS region`);
      const url = region === undefined ? 'https://sts.amazonaws.com/' : `https://sts.${region}.amazonaws.com/`;
      const body = 'Action=GetCallerIdentity&Version=2011-06-15';
      const headers: Record<string, string> = {
        'content-type': 'application/x-www-form-urlencoded; charset=utf-8',
        host: new URL(url).host,
        'x-amz-date': amzDate(new Date()),
        'x-coffre-audience': context.audience,
        'x-coffre-key': context.jkt,
      };
      if (credentials.sessionToken) headers['x-amz-security-token'] = credentials.sessionToken;
      headers.authorization = await sigv4({ method: 'POST', url, headers, body, region: region ?? 'us-east-1', service: 'sts', credentials });
      return { aws: { url, headers, body } };
    },
  };
}

async function awsCredentials(fetchImpl: Fetch): Promise<AwsCredentials> {
  const vars = env();
  if (vars.AWS_ACCESS_KEY_ID && vars.AWS_SECRET_ACCESS_KEY) {
    return { accessKeyId: vars.AWS_ACCESS_KEY_ID, secretAccessKey: vars.AWS_SECRET_ACCESS_KEY, sessionToken: vars.AWS_SESSION_TOKEN || undefined };
  }
  const container = vars.AWS_CONTAINER_CREDENTIALS_FULL_URI ?? (vars.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI ? `http://169.254.170.2${vars.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI}` : undefined);
  if (container !== undefined) {
    const at = new URL(container);
    if (at.protocol !== 'https:' && !/^(127(\.\d{1,3}){3}|localhost|\[::1\]|169\.254\.170\.(2|23)|\[fd00:ec2::23\])$/.test(at.hostname)) {
      throw new Error(`aws(): AWS_CONTAINER_CREDENTIALS_FULL_URI names ${at.host}, which is neither https nor this machine nor the container agent's`);
    }
    const file = vars.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE;
    const authorization = file ? (await (await import('node:fs/promises')).readFile(file, 'utf8')).trim() : vars.AWS_CONTAINER_AUTHORIZATION_TOKEN;
    const body = await json(await fetchImpl(container, { headers: authorization ? { authorization } : {} }), 'the ECS credentials endpoint');
    return { accessKeyId: tokenOf(body, 'AccessKeyId', 'ECS'), secretAccessKey: tokenOf(body, 'SecretAccessKey', 'ECS'), sessionToken: body.Token as string | undefined };
  }
  const imds = 'http://169.254.169.254/latest';
  const session = await fetchImpl(`${imds}/api/token`, { method: 'PUT', headers: { 'x-aws-ec2-metadata-token-ttl-seconds': '300' }, signal: AbortSignal.timeout(2000) }).catch(() => null);
  if (session === null || !session.ok) {
    throw new Error('aws(): no role credentials here: none in the environment, no ECS credentials endpoint, and no EC2 instance metadata');
  }
  const headers = { 'x-aws-ec2-metadata-token': await session.text() };
  const role = (await (await fetchImpl(`${imds}/meta-data/iam/security-credentials/`, { headers })).text()).trim().split('\n')[0];
  if (!role) throw new Error('aws(): this instance has no instance profile: give it a role');
  const body = await json(await fetchImpl(`${imds}/meta-data/iam/security-credentials/${role}`, { headers }), 'EC2 instance metadata');
  return { accessKeyId: tokenOf(body, 'AccessKeyId', 'IMDS'), secretAccessKey: tokenOf(body, 'SecretAccessKey', 'IMDS'), sessionToken: body.Token as string | undefined };
}

function amzDate(date: Date): string {
  return date.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
}

const ENCODER = new TextEncoder();

async function hmac(key: Uint8Array, data: string): Promise<Uint8Array> {
  const imported = await crypto.subtle.importKey('raw', key as Uint8Array<ArrayBuffer>, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', imported, ENCODER.encode(data)));
}

async function sha256Hex(data: string): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', ENCODER.encode(data))));
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

const awsEncode = (text: string) => encodeURIComponent(text).replace(/[!'()*]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`);

export async function sigv4(request: {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string;
  region: string;
  service: string;
  credentials: AwsCredentials;
}): Promise<string> {
  const url = new URL(request.url);
  const names = Object.keys(request.headers).map((name) => name.toLowerCase()).sort();
  const value = (name: string) => Object.entries(request.headers).find(([given]) => given.toLowerCase() === name)![1].trim().replace(/\s+/g, ' ');
  const query = [...url.searchParams].map(([name, v]) => `${awsEncode(name)}=${awsEncode(v)}`).sort().join('&');
  const canonical = [request.method, url.pathname, query, ...names.map((name) => `${name}:${value(name)}`), '', names.join(';'), await sha256Hex(request.body)].join('\n');
  const time = value('x-amz-date');
  const scope = `${time.slice(0, 8)}/${request.region}/${request.service}/aws4_request`;
  const toSign = ['AWS4-HMAC-SHA256', time, scope, await sha256Hex(canonical)].join('\n');
  let key: Uint8Array = ENCODER.encode(`AWS4${request.credentials.secretAccessKey}`);
  for (const part of [time.slice(0, 8), request.region, request.service, 'aws4_request']) key = await hmac(key, part);
  return `AWS4-HMAC-SHA256 Credential=${request.credentials.accessKeyId}/${scope}, SignedHeaders=${names.join(';')}, Signature=${hex(await hmac(key, toSign))}`;
}

export function gcp(): Proof {
  return {
    name: 'gcp',
    kind: 'oidc',
    prove: async (context) => {
      const url = new URL('http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity');
      url.searchParams.set('audience', keyAudience(context));
      url.searchParams.set('format', 'full');
      const response = await context.fetch(url.href, { headers: { 'metadata-flavor': 'Google' } });
      if (!response.ok) throw new Error(`Google's metadata server gave no ID token (status ${response.status})`);
      return { oidc: (await response.text()).trim() };
    },
  };
}

export function azure(options: { audience: string; clientId?: string }): Proof {
  return {
    name: 'azure',
    kind: 'oidc',
    prove: async ({ fetch: fetchImpl }) => {
      const vars = env();
      const service = vars.IDENTITY_ENDPOINT && vars.IDENTITY_HEADER;
      const url = new URL(service ? vars.IDENTITY_ENDPOINT! : 'http://169.254.169.254/metadata/identity/oauth2/token');
      url.searchParams.set('api-version', service ? '2019-08-01' : '2018-02-01');
      url.searchParams.set('resource', options.audience);
      if (options.clientId !== undefined) url.searchParams.set('client_id', options.clientId);
      const headers: Record<string, string> = service ? { 'x-identity-header': vars.IDENTITY_HEADER! } : { metadata: 'true' };
      return { oidc: tokenOf(await json(await fetchImpl(url.href, { headers }), 'Azure\'s identity endpoint'), 'access_token', 'Azure') };
    },
  };
}

export function fly(socketPath = '/.fly/api'): Proof {
  return {
    name: 'fly',
    kind: 'oidc',
    prove: async (context) => {
      const { request } = await import('node:http');
      const body = JSON.stringify({ aud: keyAudience(context) });
      const token = await new Promise<string>((resolve, reject) => {
        const asked = request({ socketPath, path: '/v1/tokens/oidc', method: 'POST', signal: context.signal, headers: { 'content-type': 'application/json', 'content-length': ENCODER.encode(body).length } }, (answer) => {
          let text = '';
          answer.setEncoding('utf8');
          answer.on('data', (chunk: string) => (text += chunk));
          answer.on('end', () => (answer.statusCode === 200 ? resolve(text.trim()) : reject(new Error(`Fly's API gave no OIDC token (status ${answer.statusCode})`))));
        });
        asked.on('error', (error) => reject(new Error(`no Fly API at ${socketPath}: ${error.message}`)));
        asked.end(body);
      });
      return { oidc: token };
    },
  };
}

export function vercel(token?: string | (() => string | Promise<string>)): Proof {
  return {
    name: 'vercel',
    kind: 'oidc',
    prove: async (context) => {
      const file = env().VERCEL_OIDC_TOKEN_FILE;
      const own = typeof token === 'function' ? await token() : (token ?? (file ? (await (await import('node:fs/promises')).readFile(file, 'utf8')).trim() : env().VERCEL_OIDC_TOKEN));
      if (!own) throw new Error('vercel(): no OIDC token: turn on OIDC federation for the project, or pass the request\'s x-vercel-oidc-token');
      const response = await context.fetch('https://oidc.vercel.com/~token', {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ token: own, aud: keyAudience(context) }),
      });
      return { oidc: tokenOf(await json(response, 'Vercel\'s token exchange'), 'token', 'Vercel') };
    },
  };
}

export function github(): Proof {
  return {
    name: 'github',
    kind: 'oidc',
    prove: async (context) => {
      const vars = env();
      const [url, bearer] = [vars.ACTIONS_ID_TOKEN_REQUEST_URL?.trim(), vars.ACTIONS_ID_TOKEN_REQUEST_TOKEN?.trim()];
      if (!url || !bearer) throw new Error('github(): this job has no ID token: give it `permissions: id-token: write`');
      const request = new URL(url);
      request.searchParams.set('audience', keyAudience(context));
      const response = await context.fetch(request.href, { headers: { authorization: `bearer ${bearer}`, accept: 'application/json' } });
      return { oidc: tokenOf(await json(response, 'GitHub\'s runner'), 'value', 'GitHub') };
    },
  };
}

export function oidc(token: string | (() => string | Promise<string>), name = 'oidc'): Proof {
  return { name, kind: 'oidc', singleUse: typeof token === 'string', prove: async () => ({ oidc: typeof token === 'function' ? await token() : token }) };
}

export function enrollment(code: string | undefined): Proof {
  if (code === undefined || !code.startsWith('coffre_enr_')) throw new Error('enrollment(): no enrollment code supplied from coffre enroll');
  const vars = (globalThis as { process?: { env: Env } }).process?.env;
  for (const [name, value] of Object.entries(vars ?? {})) if (value === code) delete vars![name];
  return { name: 'enrollment', kind: 'enrollment', fixedCode: true, prove: async () => ({ enrollment: code }) };
}

export const sleep = (ms: number, signal?: AbortSignal) =>
  new Promise<void>((resolve, reject) => {
    signal?.throwIfAborted();
    const timer = setTimeout(() => (signal?.removeEventListener('abort', stop), resolve()), ms);
    const stop = () => (clearTimeout(timer), reject(signal?.reason as Error));
    signal?.addEventListener('abort', stop, { once: true });
  });
