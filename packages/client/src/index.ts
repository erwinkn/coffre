import type { JsonValue } from './json.ts';
export { fromBase64, urlComponent, decodeJson, isJsonObject, parseJson, parseJsonObject, type JsonObject, type JsonValue } from './json.ts';
import type { Api, AuthInfo, PendingPasskeyInfo, BindingPlan, DeletionResult, DryRunOutcome, DryRunResult, KeysPlan, RoleImpact, SetResult, TokenPlan } from './api.ts';
import { Unreachable } from './reach.ts';

export type { SignBatchItem, VerifyBatchItem } from './credential.ts';
export type {
  AccessValue, Api, ApprovalView, AuditEntryView, AuthInfo, PendingPasskeyInfo, AuthorizationView, BindingPlan,
  BindingView, ConnectedApp, Decision, Deletion, DeletionResult, DismissedKey, DryRunOutcome, DryRunResult,
  EnvironmentView, IdentityRow, ImpactLine, InheritResult, KeysPlan, ListedReference, Me, Member, MemberAccess,
  MissingKey, OffboardingReport, PersonalConfig, ProjectSummary, ReferenceView, RemovedMember, RoleImpact,
  RolesView, RoleView, SecretKey, SecretVersion, SessionRow, SetResult, SettingsView, TokenPlan, TokenRow, WorkloadIds,
} from './api.ts';

export { ageInDays, olderThan } from './age.ts';
export { byFolder, foldersOf } from './folders.ts';
export { apiMember, serviceName, shownMember } from './members.ts';
export { judgeProofs, type ProofJudgment } from './proofs.ts';
export { unreachable, Unreachable } from './reach.ts';

export type RouteKey = keyof Api;
export type RouteInput<K extends RouteKey> = Api[K]['input'];
export type RouteOutput<K extends RouteKey> = Api[K]['output'];

type ParamNames<Pattern> = Pattern extends `${string}:${infer Name}/${infer Rest}`
  ? Name | ParamNames<`/${Rest}`>
  : Pattern extends `${string}:${infer Name}` ? Name : never;

export type Params<Key> = { [Name in ParamNames<Key>]: string };
export type Transport = (request: Request) => Promise<Response>;
export type ClientOptions = { url: string; headers?: () => HeadersInit | Promise<HeadersInit>; transport?: Transport };

export class CoffreError extends Error {
  readonly status: number;
  readonly code: string;
  readonly reason: string | undefined;

  constructor(status: number, code: string, message: string, reason?: string) {
    super(message);
    this.name = 'CoffreError';
    this.status = status;
    this.code = code;
    this.reason = reason;
  }
}

type Args<K extends RouteKey> =
  RouteInput<K> extends undefined ? [params: Params<K>, input?: undefined]
    : Partial<RouteInput<K>> extends RouteInput<K> ? [params: Params<K>, input?: RouteInput<K>]
      : [params: Params<K>, input: RouteInput<K>];

function place(path: string): { project: string; environment: string; key: string } {
  const [project = '', environment = '', key = ''] = path.replace(/^\/+|\/+$/g, '').split('/');
  return { project, environment, key };
}

type Confirmed = { instance?: boolean; revision?: string };
type RoleSaved = { role: RouteOutput<'GET /roles'>['roles'][number] | null };
const asPreviewed = (revision: string | undefined) => (revision === undefined ? '' : `?revision=${encodeURIComponent(revision)}`);

export function createClient(options: ClientOptions) {
  const origin = options.url.replace(/\/+$/, '');
  const transport = options.transport ?? (async (request: Request) => {
    try {
      return await fetch(request);
    } catch (error) {
      throw new Unreachable(origin, error);
    }
  });

  async function send(method: string, path: string, input: unknown): Promise<JsonValue> {
    const url = new URL(`${origin}/api${path}`);
    const headers = new Headers(await options.headers?.());
    let body: string | undefined;
    if (method === 'GET') {
      for (const [name, value] of Object.entries(input ?? {})) {
        if (value !== undefined && value !== null) url.searchParams.set(name, String(value));
      }
    } else if (input !== undefined) {
      headers.set('content-type', 'application/json');
      body = JSON.stringify(input);
    }
    const response = await transport(new Request(url, { method, headers, ...(body === undefined ? {} : { body }) }));
    const payload = await response.json().catch(() => null);
    if (!response.ok) {
      const error = payload as { error?: unknown; message?: unknown; reason?: unknown } | null;
      throw new CoffreError(
        response.status,
        typeof error?.error === 'string' ? error.error : 'http_error',
        typeof error?.message === 'string' ? error.message : `request failed with status ${response.status}`,
        typeof error?.reason === 'string' ? error.reason : undefined,
      );
    }
    return payload;
  }

  function address<K extends RouteKey>(key: K, params: Params<K>): [method: string, path: string] {
    const [method, pattern] = key.split(' ') as [string, string];
    const entries = new Map<string, string>(Object.entries(params).map(([k, v]) => [k, String(v)]));
    const path = pattern.replace(/:(\w+)/g, (_, name: string) => encodeURIComponent(entries.get(name) ?? ''));
    return [method, path];
  }

  async function call<K extends RouteKey>(key: K, ...[params, input]: Args<K>): Promise<RouteOutput<K>> {
    const [method, path] = address(key, params);
    return (await send(method, path, input)) as RouteOutput<K>;
  }

  const withQuery = <K extends RouteKey, O>(key: K, params: Params<K>, suffix: string, input?: unknown) => {
    const [method, route] = address(key, params);
    return send(method, `${route}${suffix}`, input) as Promise<O>;
  };
  const dryRun = <K extends RouteKey, O>(key: K, params: Params<K>, input?: unknown) => withQuery<K, O>(key, params, '?dryRun=1', input);
  const noArg = <K extends RouteKey>(key: K) => () => send(...address(key, {} as Params<K>), undefined) as Promise<RouteOutput<K>>;
  const atPlace = <K extends RouteKey>(key: K) => (path: string) => send(...address(key, place(path) as Params<K>), undefined) as Promise<RouteOutput<K>>;
  const byMember = <K extends RouteKey>(key: K) => (member: string) => send(...address(key, { member } as Params<K>), undefined) as Promise<RouteOutput<K>>;
  const byId = <K extends RouteKey>(key: K) => (id: string) => send(...address(key, { id } as Params<K>), undefined) as Promise<RouteOutput<K>>;
  const roleCall = <O>(method: 'PUT' | 'DELETE', role: string, instance: boolean, suffix: string, body?: unknown) =>
    withQuery(method === 'PUT' ? (instance ? 'PUT /instance-roles/:role' : 'PUT /roles/:role') : (instance ? 'DELETE /instance-roles/:role' : 'DELETE /roles/:role'), { role }, suffix, body) as Promise<O>;

  return {
    call,
    auth: () => send('GET', '/auth', undefined) as Promise<AuthInfo>,
    me: noArg('GET /me'),
    projects: {
      list: noArg('GET /projects'),
      create: (project: string, input: RouteInput<'PUT /projects/:project'> = {}) => call('PUT /projects/:project', { project }, input),
      update: (project: string, patch: RouteInput<'PATCH /projects/:project'>) => call('PATCH /projects/:project', { project }, patch),
      previewDelete: (project: string) => dryRun<'DELETE /projects/:project', DeletionResult>('DELETE /projects/:project', { project }),
      delete: (project: string) => call('DELETE /projects/:project', { project }),
    },
    environments: {
      create: (path: string, input: RouteInput<'PUT /projects/:project/:environment'> = {}) => call('PUT /projects/:project/:environment', place(path), input),
      update: (path: string, patch: RouteInput<'PATCH /projects/:project/:environment'>) => call('PATCH /projects/:project/:environment', place(path), patch),
      protect: (path: string, on = true) => call('PATCH /projects/:project/:environment', place(path), { protected: on }),
      previewDelete: (path: string) => dryRun<'DELETE /projects/:project/:environment', DeletionResult>('DELETE /projects/:project/:environment', place(path)),
      delete: atPlace('DELETE /projects/:project/:environment'),
      missing: atPlace('GET /projects/:project/:environment/missing'),
      personal: (project: string) => call('GET /personal/:project', place(project)),
      version: atPlace('GET /projects/:project/:environment/version'),
      dismiss: (path: string, patch: RouteInput<'PATCH /projects/:project/:environment/dismissals'>) => call('PATCH /projects/:project/:environment/dismissals', place(path), patch),
    },
    secrets: {
      list: atPlace('GET /secrets/:project/:environment'),
      reveal: (path: string, keys?: string[]) => call('POST /reveals', {}, keys === undefined ? { path } : { path, keys }),
      set: (path: string, values: RouteInput<'PATCH /secrets/:project/:environment'>) => call('PATCH /secrets/:project/:environment', place(path), values) as Promise<SetResult>,
      dryRun: (path: string, values: RouteInput<'PATCH /secrets/:project/:environment'>) => dryRun<'PATCH /secrets/:project/:environment', DryRunResult>('PATCH /secrets/:project/:environment', place(path), values),
      history: atPlace('GET /secrets/:project/:environment/:key/versions'),
      restore: (path: string, version: number) => call('POST /secrets/:project/:environment/:key/restore', place(path), { version }),
      prune: (path: string, minVersion: number) => call('POST /secrets/:project/:environment/:key/prune', place(path), { minVersion }),
      rename: (path: string, key: string) => call('PATCH /secrets/:project/:environment/:key', place(path), { key }),
      update: (path: string, patch: RouteInput<'PATCH /secrets/:project/:environment/:key'>) => call('PATCH /secrets/:project/:environment/:key', place(path), patch),
      inherit: (path: string, inherit: boolean) => call('PATCH /secrets/:project/:environment/:key', place(path), { inherit }),
    },
    references: {
      list: (path: string) => call('GET /references', {}, { path }),
      break: atPlace('DELETE /secrets/:project/:environment/:key/reference'),
    },
    members: {
      list: (path?: string) => call('GET /members', {}, path === undefined ? {} : { path }),
      get: byMember('GET /members/:member'),
      access: (member: string, path?: string) => call('GET /members/:member/access', { member }, path === undefined ? {} : { path }),
      add: (member: string, input: RouteInput<'PUT /members/:member'> = {}) => call('PUT /members/:member', { member }, input),
      remove: byMember('DELETE /members/:member'),
    },
    tokens: {
      list: byMember('GET /members/:member/tokens'),
      preview: (member: string, input: RouteInput<'POST /members/:member/tokens'>) => dryRun<'POST /members/:member/tokens', TokenPlan>('POST /members/:member/tokens', { member }, input),
      issue: (member: string, input: RouteInput<'POST /members/:member/tokens'>) => call('POST /members/:member/tokens', { member }, input) as Promise<Extract<RouteOutput<'POST /members/:member/tokens'>, { token: string }>>,
      revoke: (member: string, id: string) => call('DELETE /members/:member/tokens/:id', { member, id }),
    },
    handles: {
      create: (input: RouteInput<'POST /handles'>) => call('POST /handles', {}, input),
      revoke: byId('DELETE /handles/:id'),
    },
    bindings: {
      list: byMember('GET /members/:member/bindings'),
      preview: (member: string, input: RouteInput<'POST /members/:member/bindings'>) => dryRun<'POST /members/:member/bindings', BindingPlan>('POST /members/:member/bindings', { member }, input),
      create: (member: string, input: RouteInput<'POST /members/:member/bindings'>) => call('POST /members/:member/bindings', { member }, input) as Promise<Extract<RouteOutput<'POST /members/:member/bindings'>, { binding: unknown }>>,
      previewKeys: (member: string, input: RouteInput<'POST /members/:member/bindings/keys'>) => dryRun<'POST /members/:member/bindings/keys', KeysPlan>('POST /members/:member/bindings/keys', { member }, input),
      replaceKeys: (member: string, input: RouteInput<'POST /members/:member/bindings/keys'>) => call('POST /members/:member/bindings/keys', { member }, input) as Promise<Extract<RouteOutput<'POST /members/:member/bindings/keys'>, { bindings: unknown }>>,
      remove: (member: string, id: string) => call('DELETE /members/:member/bindings/:id', { member, id }),
      lookup: (input: RouteInput<'GET /workloads/lookup'>) => call('GET /workloads/lookup', {}, input),
      repositories: noArg('GET /workloads/repositories'),
    },
    enrollments: {
      list: (member: string, id: string) => call('GET /members/:member/bindings/:id/enrollments', { member, id }),
      mint: (member: string, id: string, input: RouteInput<'POST /members/:member/bindings/:id/enrollments'> = {}) => call('POST /members/:member/bindings/:id/enrollments', { member, id }, input),
      promote: (member: string, id: string, enrollment: string) => call('POST /members/:member/bindings/:id/enrollments/:enrollment/promote', { member, id, enrollment }, {}),
    },
    freezes: {
      list: noArg('GET /freezes'),
      freeze: (target: string, reason: string) => call('POST /freezes', {}, { target, reason }),
      unfreeze: (target: string) => call('DELETE /freezes/:target', { target }),
    },
    access: {
      set: (member: string, access: RouteInput<'PATCH /access/:member'>) => call('PATCH /access/:member', { member }, access),
    },
    passkeys: {
      pending: () => send('GET', '/auth/passkey', undefined) as Promise<PendingPasskeyInfo>,
      signin: (input: RouteInput<'POST /passkeys'> | RouteInput<'POST /auth/confirm'>) => send('POST', '/auth/passkey', input) as Promise<{ next: string }>,
      challenge: (act: 'add' | 'confirm') => call('POST /auth/challenge', {}, { act }),
      confirm: (touch: RouteInput<'POST /auth/confirm'>['touch']) => call('POST /auth/confirm', {}, { touch }),
      list: noArg('GET /passkeys'),
      add: (passkey: RouteInput<'POST /passkeys'>['passkey']) => call('POST /passkeys', {}, { passkey }),
      rename: (id: string, name: string) => call('PATCH /passkeys/:id', { id }, { name }),
      remove: byId('DELETE /passkeys/:id'),
      reset: byMember('DELETE /members/:member/passkeys'),
    },
    sessions: { list: noArg('GET /sessions'), revoke: byId('DELETE /sessions/:id') },
    identities: { list: noArg('GET /identities'), unlink: byId('DELETE /identities/:id') },
    deviceLogins: {
      get: (code: string) => call('GET /device-logins/:code', { code }),
      decide: (code: string, approve: boolean) => call('POST /device-logins/:code', { code }, { approve }),
    },
    folders: {
      rename: (folder: string, name: string) => call('PATCH /folders/:folder', { folder }, { name }),
      remove: (folder: string) => call('DELETE /folders/:folder', { folder }),
      renameKeys: (environment: string, folder: string, name: string) => call('PATCH /folders/:project/:environment/:folder', { ...place(environment), folder }, { name }),
      removeKeys: (environment: string, folder: string) => call('DELETE /folders/:project/:environment/:folder', { ...place(environment), folder }),
    },
    oauth: {
      describe: (request: RouteInput<'GET /oauth/authorizations'>) => call('GET /oauth/authorizations', {}, request),
      decide: (input: RouteInput<'POST /oauth/authorizations'>) => call('POST /oauth/authorizations', {}, input),
    },
    approvals: {
      get: byId('GET /approvals/:id'),
      decide: (id: string, input: RouteInput<'POST /approvals/:id'>) => call('POST /approvals/:id', { id }, input),
    },
    apps: { list: noArg('GET /apps'), disconnect: byId('DELETE /apps/:id') },
    roles: {
      list: noArg('GET /roles'),
      preview: (role: string, definition: RouteInput<'PUT /roles/:role'>, { instance = false } = {}) => roleCall<RoleImpact>('PUT', role, instance, '?dryRun=1', definition),
      set: (role: string, definition: RouteInput<'PUT /roles/:role'>, { instance = false, revision }: Confirmed = {}) => roleCall<RoleSaved>('PUT', role, instance, asPreviewed(revision), definition),
      previewReset: (role: string, { instance = false } = {}) => roleCall<RoleImpact>('DELETE', role, instance, '?dryRun=1'),
      reset: (role: string, { instance = false, revision }: Confirmed = {}) => roleCall<RoleSaved>('DELETE', role, instance, asPreviewed(revision)),
    },
    settings: {
      get: noArg('GET /settings'),
      set: (input: RouteInput<'PUT /settings'>) => call('PUT /settings', {}, input),
    },
    proxy: {
      list: noArg('GET /proxy'),
      save: (name: string, input: RouteInput<'PUT /proxy/:name'>) => call('PUT /proxy/:name', { name }, input),
      remove: (name: string, input: RouteInput<'DELETE /proxy/:name'>) => call('DELETE /proxy/:name', { name }, input),
    },
    audit: {
      list: (query: RouteInput<'GET /audit'> = {}) => call('GET /audit', {}, query),
      keys: noArg('GET /audit/keys'),
    },
  };
}

export type CoffreClient = ReturnType<typeof createClient>;
export type ImportAction = Exclude<DryRunOutcome, 'archived'>;

export async function planImport(
  coffre: CoffreClient,
  path: string,
  entries: readonly { key: string; value: string }[],
): Promise<{ plan: { key: string; action: ImportAction; version: number | null }[]; changes: Record<string, string> }> {
  const values: Record<string, string> = Object.create(null);
  for (const { key, value } of entries) values[key] = value;
  const [listed, compared] = await Promise.allSettled([coffre.secrets.list(path), coffre.secrets.dryRun(path, { ...values })]);
  if (listed.status === 'rejected') throw listed.reason;
  if (compared.status === 'rejected') throw compared.reason;
  const [{ keys }, dryRun] = [listed.value, compared.value];
  const versions = new Map(keys.map((entry) => [entry.key, entry.version]));
  const plan: { key: string; action: ImportAction; version: number | null }[] = [];
  const changes: Record<string, string> = Object.create(null);
  for (const [key, value] of Object.entries(values)) {
    const action = dryRun.keys[key] as ImportAction;
    plan.push({ key, action, version: versions.get(key) ?? null });
    if (action !== 'unchanged') changes[key] = value;
  }
  return { plan, changes: { ...changes } };
}
