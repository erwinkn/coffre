import { CoffreError, type Me } from '@coffre/client';

import type { CoffrePlugin, PluginContext } from '../plugins.ts';
import { UNAVAILABLE_RETRY_AFTER } from '../api/errors.ts';

export type VaultKvOptions = {
  mount?: string;
};

const MOUNT = /^[a-z0-9][a-z0-9_-]{0,63}$/;

export function vaultKv(options: VaultKvOptions = {}): CoffrePlugin {
  const mount = options.mount ?? 'secret';
  if (!MOUNT.test(mount)) throw new Error(`vaultKv: a mount is one path segment, such as secret; got ${JSON.stringify(mount)}`);
  if (mount === 'auth' || mount === 'sys') throw new Error(`vaultKv: ${mount} is Vault's own path, where no secrets mount; name another, such as secret`);
  return {
    name: 'vault-kv',
    routes: { prefix: '/v1', fetch: (request, coffre) => serve(request, coffre, mount) },
  };
}

async function serve(request: Request, coffre: PluginContext, mount: string): Promise<Response> {
  const url = new URL(request.url);
  let path: string;
  try {
    path = url.pathname.slice('/v1/'.length).split('/').filter(Boolean).map(decodeURIComponent).join('/');
  } catch {
    return failure(400, 'the path is not valid percent-encoding');
  }
  const writes = request.method === 'PUT' || request.method === 'POST';
  const signing = (/^auth\/.+\/login$/.test(path) && path !== 'auth/token/login') || path === 'auth/token/revoke-self';
  if (signing && !writes) return failure(405, 'sign in and out with PUT or POST');
  if (request.method !== 'GET' && request.method !== 'HEAD' && !signing) return failure(405, "coffre's Vault API is read only");
  const login = signing && path !== 'auth/token/revoke-self';
  const revoke = signing && !login;
  if (url.searchParams.has('list')) return failure(405, 'coffre does not list environments through its Vault API');
  if ((request.headers.get('x-vault-namespace') ?? '') !== '') return failure(400, 'coffre has no Vault namespaces');
  if ((request.headers.get('x-vault-wrap-ttl') ?? '') !== '') return failure(400, 'coffre does not wrap responses: leave out -wrap-ttl');

  const mounts = 'sys/internal/ui/mounts/';
  if (path.startsWith(mounts)) {
    const asked = path.slice(mounts.length);
    return asked === mount || asked.startsWith(`${mount}/`) ? success(mountInfo(mount)) : failure(403, 'permission denied');
  }

  if (login) return logIn(coffre);
  const token = request.headers.get('x-vault-token') ?? '';
  if (token === '') return failure(403, 'permission denied: send a coffre token as X-Vault-Token');
  const api = coffre.api(token);
  try {
    if (revoke) {
      await coffre.signOut(token);
      return new Response(null, { status: 204, headers: { 'cache-control': 'no-store' } });
    }
    if (path === 'auth/token/lookup-self') return success(lookupSelf(await api.me()));
    const data = `${mount}/data/`;
    if (path.startsWith(data)) {
      if (url.search !== '') return failure(400, 'coffre serves current values only, and takes no query: leave out version and the like');
      const place = path.slice(data.length);
      const depth = place.split('/').length;
      if (depth < 2 || depth > 3) return failure(400, `name ${data}<project>/<environment>, or ${data}<project>/<environment>/<KEY> for one value`);
      const { values, sensitive, version } = await api.secrets.reveal(place);
      const warnings = sensitive.length === 0 ? null : [`left out, sensitive, which no person is handed: ${sensitive.join(', ')}`];
      return success({ data: values, metadata: metadata(version) }, null, warnings);
    }
    return failure(400, `coffre's Vault API serves ${data}<project>/<environment>[/<KEY>], auth/token/lookup-self, auth/<mount>/login and auth/token/revoke-self`);
  } catch (error) {
    if (!(error instanceof CoffreError)) throw error;
    return refused(error);
  }
}

async function logIn(coffre: PluginContext): Promise<Response> {
  let role: unknown;
  try {
    const issued = await coffre.exchange((body) => {
      const obj = typeof body === 'object' && body !== null ? body : {};
      role = 'role' in obj ? obj.role : undefined;
      const jwt = 'jwt' in obj ? obj.jwt : undefined;
      return { service: typeof role === 'string' ? `token:${role}` : role, token: jwt };
    });
    const left = Math.max(0, Math.floor((Date.parse(issued.expiresAt) - Date.now()) / 1000));
    return success(null, {
      client_token: issued.token,
      accessor: '',
      policies: ['default'],
      token_policies: ['default'],
      metadata: { role },
      lease_duration: left,
      renewable: false,
      entity_id: '',
      token_type: 'service',
      orphan: true,
      num_uses: 0,
    });
  } catch (error) {
    if (!(error instanceof CoffreError)) throw error;
    if (error.status === 400) return failure(400, `a login's body is JSON, { "role", "jwt" }: ${error.message}`);
    return error.status === 404 ? failure(400, error.message) : refused(error);
  }
}

function metadata(version: string | null) {
  return {
    created_time: '1970-01-01T00:00:00Z',
    custom_metadata: version === null ? null : { coffre_version: version },
    deletion_time: '',
    destroyed: false,
    version: 0,
  };
}

function mountInfo(mount: string) {
  return {
    path: `${mount}/`,
    type: 'kv',
    description: 'coffre',
    options: { version: '2' },
    accessor: '',
    local: false,
    seal_wrap: false,
    external_entropy_access: false,
    uuid: '',
    plugin_version: '',
    running_plugin_version: '',
    running_sha256: '',
    config: { default_lease_ttl: 0, max_lease_ttl: 0, force_no_cache: false },
  };
}

function lookupSelf(me: Me, now = Date.now()) {
  if (!me.registered) throw new CoffreError(403, 'registration_required', 'you are signed in, but not a member here');
  return {
    accessor: '',
    creation_time: 0,
    creation_ttl: 0,
    display_name: `${me.principal.type === 'service' ? 'token' : 'user'}:${me.principal.id}`,
    entity_id: '',
    expire_time: me.credentialExpiresAt,
    explicit_max_ttl: 0,
    id: '',
    meta: null,
    num_uses: 0,
    orphan: true,
    path: 'auth/token/create',
    policies: ['default'],
    renewable: false,
    ttl: me.credentialExpiresAt === null ? 0 : Math.max(0, Math.floor((Date.parse(me.credentialExpiresAt) - now) / 1000)),
    type: 'service',
  };
}

function success(data: unknown, auth: object | null = null, warnings: string[] | null = null): Response {
  return Response.json(
    { request_id: crypto.randomUUID(), lease_id: '', renewable: false, lease_duration: 0, data, wrap_info: null, warnings, auth, mount_type: 'kv' },
    { headers: { 'cache-control': 'no-store' } },
  );
}

function failure(status: number, message = '', retryAfter?: string): Response {
  return Response.json({ errors: status === 404 ? [] : [message] }, { status, headers: { 'cache-control': 'no-store', ...(retryAfter === undefined ? {} : { 'retry-after': retryAfter }) } });
}

function refused(error: CoffreError): Response {
  if (error.status === 401 || error.status === 403) return failure(403, `permission denied: ${error.message}`);
  return failure(error.status, error.message, error.status === 503 && error.code === 'unavailable' && error.reason === undefined ? UNAVAILABLE_RETRY_AFTER : undefined);
}
