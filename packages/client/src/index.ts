import type { JsonValue } from './json.ts';
export { fromBase64, urlComponent, decodeJson, isJsonObject, parseJson, parseJsonObject, type JsonObject, type JsonValue } from './json.ts';
import type { Api, AuthInfo, PendingPasskeyInfo, BindingPlan, DeletionResult, DryRunOutcome, DryRunResult, KeysPlan, RoleImpact, SetResult, TokenPlan } from './api.ts';
import { Unreachable } from './reach.ts';

export type { SignBatchItem, VerifyBatchItem } from './credential.ts';

export type {
  AccessValue,
  Api,
  ApprovalView,
  AuditEntryView,
  AuthInfo,
  PendingPasskeyInfo,
  AuthorizationView,
  BindingPlan,
  BindingView,
  ConnectedApp,
  Decision,
  Deletion,
  DeletionResult,
  DismissedKey,
  DryRunOutcome,
  DryRunResult,
  EnvironmentView,
  IdentityRow,
  ImpactLine,
  InheritResult,
  KeysPlan,
  ListedReference,
  Me,
  Member,
  MemberAccess,
  MissingKey,
  OffboardingReport,
  PersonalConfig,
  ProjectSummary,
  ReferenceView,
  RemovedMember,
  RoleImpact,
  RolesView,
  RoleView,
  SecretKey,
  SecretVersion,
  SessionRow,
  SetResult,
  SettingsView,
  TokenPlan,
  TokenRow,
  WorkloadIds,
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
  : Pattern extends `${string}:${infer Name}`
    ? Name
    : never;

export type Params<Key> = { [Name in ParamNames<Key>]: string };

export type Transport = (request: Request) => Promise<Response>;

export type ClientOptions = {
  url: string;
  headers?: () => HeadersInit | Promise<HeadersInit>;
  transport?: Transport;
};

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
  RouteInput<K> extends undefined
    ? [params: Params<K>, input?: undefined]
    : Partial<RouteInput<K>> extends RouteInput<K>
      ? [params: Params<K>, input?: RouteInput<K>]
      : [params: Params<K>, input: RouteInput<K>];

function place(path: string): { project: string; environment: string; key: string } {
  const [project = '', environment = '', key = ''] = path.replace(/^\/+|\/+$/g, '').split('/');
  return { project, environment, key };
}

type Confirmed = { instance?: boolean; revision?: string };

function asPreviewed(revision: string | undefined): string {
  return revision === undefined ? '' : `?revision=${encodeURIComponent(revision)}`;
}

export function createClient(options: ClientOptions) {
  const origin = options.url.replace(/\/+$/, '');
  const transport =
    options.transport ??
    (async (request: Request) => {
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

    const response = await transport(new Request(url, { method, headers, body }));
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
    const path = pattern.replace(/:(\w+)/g, (_, name: string) =>
      encodeURIComponent((params as Record<string, string>)[name]),
    );
    return [method, path];
  }

  async function call<K extends RouteKey>(key: K, ...[params, input]: Args<K>): Promise<RouteOutput<K>> {
    const [method, path] = address(key, params);
    return (await send(method, path, input)) as RouteOutput<K>;
  }

  return {
    call,

    auth: () => send('GET', '/auth', undefined) as Promise<AuthInfo>,

    me: () => call('GET /me', {}),

    projects: {
      list: () => call('GET /projects', {}),
      create: (project: string, input: RouteInput<'PUT /projects/:project'> = {}) =>
        call('PUT /projects/:project', { project }, input),
      update: (project: string, patch: RouteInput<'PATCH /projects/:project'>) =>
        call('PATCH /projects/:project', { project }, patch),
      previewDelete: (project: string) => {
        const [method, route] = address('DELETE /projects/:project', { project });
        return send(method, `${route}?dryRun=1`, undefined) as Promise<DeletionResult>;
      },
      delete: (project: string) => call('DELETE /projects/:project', { project }),
    },

    environments: {
      create: (path: string, input: RouteInput<'PUT /projects/:project/:environment'> = {}) =>
        call('PUT /projects/:project/:environment', place(path), input),
      update: (path: string, patch: RouteInput<'PATCH /projects/:project/:environment'>) =>
        call('PATCH /projects/:project/:environment', place(path), patch),
      protect: (path: string, on = true) => call('PATCH /projects/:project/:environment', place(path), { protected: on }),
      previewDelete: (path: string) => {
        const [method, route] = address('DELETE /projects/:project/:environment', place(path));
        return send(method, `${route}?dryRun=1`, undefined) as Promise<DeletionResult>;
      },
      delete: (path: string) => call('DELETE /projects/:project/:environment', place(path)),
      missing: (path: string) => call('GET /projects/:project/:environment/missing', place(path)),
      personal: (project: string) => call('GET /personal/:project', place(project)),
      version: (path: string) => call('GET /projects/:project/:environment/version', place(path)),
      dismiss: (path: string, patch: RouteInput<'PATCH /projects/:project/:environment/dismissals'>) =>
        call('PATCH /projects/:project/:environment/dismissals', place(path), patch),
    },

    secrets: {
      list: (path: string) => call('GET /secrets/:project/:environment', place(path)),
      reveal: (path: string, keys?: string[]) => call('POST /reveals', {}, keys === undefined ? { path } : { path, keys }),
      set: (path: string, values: RouteInput<'PATCH /secrets/:project/:environment'>) =>
        call('PATCH /secrets/:project/:environment', place(path), values) as Promise<SetResult>,
      dryRun: (path: string, values: RouteInput<'PATCH /secrets/:project/:environment'>) => {
        const [method, route] = address('PATCH /secrets/:project/:environment', place(path));
        return send(method, `${route}?dryRun=1`, values) as Promise<DryRunResult>;
      },
      history: (path: string) => call('GET /secrets/:project/:environment/:key/versions', place(path)),
      restore: (path: string, version: number) =>
        call('POST /secrets/:project/:environment/:key/restore', place(path), { version }),
      prune: (path: string, minVersion: number) =>
        call('POST /secrets/:project/:environment/:key/prune', place(path), { minVersion }),
      rename: (path: string, key: string) =>
        call('PATCH /secrets/:project/:environment/:key', place(path), { key }),
      update: (path: string, patch: RouteInput<'PATCH /secrets/:project/:environment/:key'>) =>
        call('PATCH /secrets/:project/:environment/:key', place(path), patch),
      inherit: (path: string, inherit: boolean) =>
        call('PATCH /secrets/:project/:environment/:key', place(path), { inherit }),
    },

    references: {
      list: (path: string) => call('GET /references', {}, { path }),
      break: (path: string) => call('DELETE /secrets/:project/:environment/:key/reference', place(path)),
    },

    members: {
      list: (path?: string) => call('GET /members', {}, { path }),
      get: (member: string) => call('GET /members/:member', { member }),
      access: (member: string, path?: string) => call('GET /members/:member/access', { member }, { path }),
      add: (member: string, input: RouteInput<'PUT /members/:member'> = {}) =>
        call('PUT /members/:member', { member }, input),
      remove: (member: string) => call('DELETE /members/:member', { member }),
    },

    tokens: {
      list: (member: string) => call('GET /members/:member/tokens', { member }),
      preview: (member: string, input: RouteInput<'POST /members/:member/tokens'>) => {
        const [method, route] = address('POST /members/:member/tokens', { member });
        return send(method, `${route}?dryRun=1`, input) as Promise<TokenPlan>;
      },
      issue: (member: string, input: RouteInput<'POST /members/:member/tokens'>) =>
        call('POST /members/:member/tokens', { member }, input) as Promise<Extract<RouteOutput<'POST /members/:member/tokens'>, { token: string }>>,
      revoke: (member: string, id: string) => call('DELETE /members/:member/tokens/:id', { member, id }),
    },

    handles: {
      create: (input: RouteInput<'POST /handles'>) => call('POST /handles', {}, input),
      revoke: (id: string) => call('DELETE /handles/:id', { id }),
    },

    bindings: {
      list: (member: string) => call('GET /members/:member/bindings', { member }),
      preview: (member: string, input: RouteInput<'POST /members/:member/bindings'>) => {
        const [method, route] = address('POST /members/:member/bindings', { member });
        return send(method, `${route}?dryRun=1`, input) as Promise<BindingPlan>;
      },
      create: (member: string, input: RouteInput<'POST /members/:member/bindings'>) =>
        call('POST /members/:member/bindings', { member }, input) as Promise<Extract<RouteOutput<'POST /members/:member/bindings'>, { binding: unknown }>>,
      previewKeys: (member: string, input: RouteInput<'POST /members/:member/bindings/keys'>) => {
        const [method, route] = address('POST /members/:member/bindings/keys', { member });
        return send(method, `${route}?dryRun=1`, input) as Promise<KeysPlan>;
      },
      replaceKeys: (member: string, input: RouteInput<'POST /members/:member/bindings/keys'>) =>
        call('POST /members/:member/bindings/keys', { member }, input) as Promise<Extract<RouteOutput<'POST /members/:member/bindings/keys'>, { bindings: unknown }>>,
      remove: (member: string, id: string) => call('DELETE /members/:member/bindings/:id', { member, id }),
      lookup: (input: RouteInput<'GET /workloads/lookup'>) => call('GET /workloads/lookup', {}, input),
      repositories: () => call('GET /workloads/repositories', {}),
    },

    enrollments: {
      list: (member: string, id: string) => call('GET /members/:member/bindings/:id/enrollments', { member, id }),
      mint: (member: string, id: string, input: RouteInput<'POST /members/:member/bindings/:id/enrollments'> = {}) =>
        call('POST /members/:member/bindings/:id/enrollments', { member, id }, input),
      promote: (member: string, id: string, enrollment: string) =>
        call('POST /members/:member/bindings/:id/enrollments/:enrollment/promote', { member, id, enrollment }, {}),
    },

    freezes: {
      list: () => call('GET /freezes', {}),
      freeze: (target: string, reason: string) => call('POST /freezes', {}, { target, reason }),
      unfreeze: (target: string) => call('DELETE /freezes/:target', { target }),
    },

    access: {
      set: (member: string, access: RouteInput<'PATCH /access/:member'>) =>
        call('PATCH /access/:member', { member }, access),
    },

    passkeys: {
      pending: () => send('GET', '/auth/passkey', undefined) as Promise<PendingPasskeyInfo>,
      signin: (input: RouteInput<'POST /passkeys'> | RouteInput<'POST /auth/confirm'>) => send('POST', '/auth/passkey', input) as Promise<{ next: string }>,
      challenge: (act: 'add' | 'confirm') => call('POST /auth/challenge', {}, { act }),
      confirm: (touch: RouteInput<'POST /auth/confirm'>['touch']) => call('POST /auth/confirm', {}, { touch }),
      list: () => call('GET /passkeys', {}),
      add: (passkey: RouteInput<'POST /passkeys'>['passkey']) => call('POST /passkeys', {}, { passkey }),
      rename: (id: string, name: string) => call('PATCH /passkeys/:id', { id }, { name }),
      remove: (id: string) => call('DELETE /passkeys/:id', { id }),
      reset: (member: string) => call('DELETE /members/:member/passkeys', { member }),
    },

    sessions: {
      list: () => call('GET /sessions', {}),
      revoke: (id: string) => call('DELETE /sessions/:id', { id }),
    },

    identities: {
      list: () => call('GET /identities', {}),
      unlink: (id: string) => call('DELETE /identities/:id', { id }),
    },

    deviceLogins: {
      get: (code: string) => call('GET /device-logins/:code', { code }),
      decide: (code: string, approve: boolean) => call('POST /device-logins/:code', { code }, { approve }),
    },

    folders: {
      rename: (folder: string, name: string) => call('PATCH /folders/:folder', { folder }, { name }),
      remove: (folder: string) => call('DELETE /folders/:folder', { folder }),
      renameKeys: (environment: string, folder: string, name: string) => {
        const { project, environment: slug } = place(environment);
        return call('PATCH /folders/:project/:environment/:folder', { project, environment: slug, folder }, { name });
      },
      removeKeys: (environment: string, folder: string) => {
        const { project, environment: slug } = place(environment);
        return call('DELETE /folders/:project/:environment/:folder', { project, environment: slug, folder });
      },
    },

    oauth: {
      describe: (request: RouteInput<'GET /oauth/authorizations'>) => call('GET /oauth/authorizations', {}, request),
      decide: (input: RouteInput<'POST /oauth/authorizations'>) => call('POST /oauth/authorizations', {}, input),
    },

    approvals: {
      get: (id: string) => call('GET /approvals/:id', { id }),
      decide: (id: string, input: RouteInput<'POST /approvals/:id'>) => call('POST /approvals/:id', { id }, input),
    },

    apps: {
      list: () => call('GET /apps', {}),
      disconnect: (id: string) => call('DELETE /apps/:id', { id }),
    },

    roles: {
      list: () => call('GET /roles', {}),
      preview: (role: string, definition: RouteInput<'PUT /roles/:role'>, { instance = false } = {}) => {
        const [method, route] = instance ? address('PUT /instance-roles/:role', { role }) : address('PUT /roles/:role', { role });
        return send(method, `${route}?dryRun=1`, definition) as Promise<RoleImpact>;
      },
      set: (role: string, definition: RouteInput<'PUT /roles/:role'>, { instance = false, revision }: Confirmed = {}) => {
        const [method, route] = instance ? address('PUT /instance-roles/:role', { role }) : address('PUT /roles/:role', { role });
        return send(method, `${route}${asPreviewed(revision)}`, definition) as Promise<{ role: RouteOutput<'GET /roles'>['roles'][number] | null }>;
      },
      previewReset: (role: string, { instance = false } = {}) => {
        const [method, route] = instance ? address('DELETE /instance-roles/:role', { role }) : address('DELETE /roles/:role', { role });
        return send(method, `${route}?dryRun=1`, undefined) as Promise<RoleImpact>;
      },
      reset: (role: string, { instance = false, revision }: Confirmed = {}) => {
        const [method, route] = instance ? address('DELETE /instance-roles/:role', { role }) : address('DELETE /roles/:role', { role });
        return send(method, `${route}${asPreviewed(revision)}`, undefined) as Promise<{ role: RouteOutput<'GET /roles'>['roles'][number] | null }>;
      },
    },

    settings: {
      get: () => call('GET /settings', {}),
      set: (input: RouteInput<'PUT /settings'>) => call('PUT /settings', {}, input),
    },

    proxy: {
      list: () => call('GET /proxy', {}),
      save: (name: string, input: RouteInput<'PUT /proxy/:name'>) => call('PUT /proxy/:name', { name }, input),
      remove: (name: string, input: RouteInput<'DELETE /proxy/:name'>) => call('DELETE /proxy/:name', { name }, input),
    },

    audit: {
      list: (query: RouteInput<'GET /audit'> = {}) => call('GET /audit', {}, query),
      keys: () => call('GET /audit/keys', {}),
    },
  };
}

export type CoffreClient = ReturnType<typeof createClient>;

export type ImportAction = Exclude<DryRunOutcome, 'archived'>;

export async function planImport(
  coffre: CoffreClient,
  path: string,
  entries: readonly { key: string; value: string }[],
): Promise<{
  plan: { key: string; action: ImportAction; version: number | null }[];
  changes: Record<string, string>;
}> {
  const values: Record<string, string> = Object.create(null);
  for (const { key, value } of entries) values[key] = value;
  const [listed, compared] = await Promise.allSettled([
    coffre.secrets.list(path),
    coffre.secrets.dryRun(path, { ...values }),
  ]);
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
