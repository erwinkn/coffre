import { shownMember, type AuditEntryView, type JsonObject } from '@coffre/client';
import { INSTANCE_ROLES, isBuiltinRole, isInstanceRole, isScope, normalDefinition, ROLES, scopeInWords, type Scope } from '@coffre/core/access';
import { isRefusalCode, type LogAction, type RefusalCode } from '@coffre/core/vault';
import { isBearerProfile } from '@coffre/core/workloads';

export type AuditEntry = Pick<
  AuditEntryView,
  | 'seq' | 'author' | 'actorType' | 'actorId' | 'action' | 'decision' | 'reason' | 'detail'
  | 'subject' | 'project' | 'environment' | 'key' | 'version' | 'secrets' | 'operationId' | 'metadata'
>;

export type Part = string | { place: string } | { member: string };
export type Sentence = { parts: Part[]; refused: boolean };

type Facts = { entry: AuditEntry; batch: AuditEntry[]; count: number };
type Template = {
  did: string | ((facts: Facts) => string);
  what: (facts: Facts) => Part[];
  then?: (facts: Facts) => Part[];
  unchanged?: (facts: Facts) => boolean;
};
type ActionTemplate = Template & { tried: string };

const text = (value: unknown): string | null => (typeof value === 'string' && value !== '' ? value : null);
const number = (value: unknown): number | null => (typeof value === 'number' ? value : null);
const list = (value: unknown): string[] => (Array.isArray(value) ? value.filter((item): item is string => text(item) !== null) : []);
const record = (value: unknown): JsonObject => (typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as JsonObject) : {});
const plural = (count: number, one: string, many = `${one}s`): string => `${count} ${count === 1 ? one : many}`;
const article = (name: string): string => `${/^[AEIOU]/.test(name) ? 'an' : 'a'} ${name}`;
const roleName = (role: string): string | null => (isInstanceRole(role) ? INSTANCE_ROLES[role].name : null);
const changesOf = ({ metadata }: AuditEntry) => (Array.isArray(metadata.changes) ? metadata.changes.map(record) : []);
const sameFolder = ({ entry }: Facts) => entry.metadata.folder === entry.metadata.to;
const emptyKeys = ({ metadata }: AuditEntry) => Array.isArray(metadata.keys) && metadata.keys.length === 0;
const intoFolder = (folder: unknown): Part[] => [text(folder) === null ? ' out of its folder' : ` to the folder ${text(folder)}`];

function place(entry: Pick<AuditEntry, 'project' | 'environment' | 'key'>): Part[] {
  const path = [entry.project, entry.environment, entry.key].filter((part): part is string => part !== null);
  return path.length === 0 ? ['coffre'] : [{ place: path.join('/') }];
}

const environmentOf = (entry: AuditEntry): Part[] => place({ ...entry, key: null });

function asPersonal(entry: AuditEntry): [AuditEntry, Part[]] {
  const of = text(entry.metadata.personal);
  return of === null || entry.project === null ? [entry, []] : [{ ...entry, environment: of }, [', in their personal config']];
}

function subject(entry: AuditEntry): Part[] {
  const member = entry.subject ?? text(entry.metadata.member) ?? text(entry.metadata.principal);
  return member === null ? ['someone'] : [{ member }];
}

function own(entry: AuditEntry): boolean {
  const actor = who(entry);
  return typeof actor !== 'string' && text(entry.metadata.principal) === actor.member;
}

const app = (entry: AuditEntry): Part[] => [text(entry.metadata.host) ?? 'an MCP client'];
const tool = (entry: AuditEntry): Part[] => {
  const names = list(entry.metadata.names);
  return [text(entry.metadata.tool) ?? 'a tool', ...(names.length === 0 ? [] : [` on ${names.join(', ')}`])];
};
const labelled = ({ entry }: Facts): Part[] => (text(entry.metadata.label) === null ? [] : [`, “${text(entry.metadata.label)}”`]);
const scoped = (entry: AuditEntry): Part[] => {
  const scope = entry.metadata.scope as { projects?: unknown; environments?: unknown } | null | undefined;
  return scope == null || (scope.projects === 'all' && scope.environments === 'all') ? [] : [', with a scope'];
};
const asRole = (entry: AuditEntry): Part[] => {
  const role = roleName(text(entry.metadata.role) ?? '');
  return role === null || role === 'Member' ? [] : [` as ${article(role)}`, ...scoped(entry)];
};
const membership = (entry: AuditEntry): Part[] => [...subject(entry), ...asRole(entry)];
const upstream = (entry: AuditEntry): Part[] => [`${text(entry.metadata.upstream) ?? ''} in `, ...environmentOf(entry)];
const provider = (entry: AuditEntry): Part[] => [`a ${text(entry.metadata.provider) ?? 'sign-in'} account`];

function secrets(facts: Facts): Part[] {
  const [entry, mine] = asPersonal(facts.entry);
  const referred = (other: AuditEntry) => text(other.metadata.through) !== null;
  if (facts.count === 1) return [...place(entry), ...(facts.batch.some(referred) ? [' through a reference'] : []), ...mine];
  const held = new Set(facts.batch.filter(referred).map((other) => `${other.project}/${other.environment}/${other.key}`)).size;
  return [...environmentOf(entry), ': ', plural(facts.count, 'secret'), ...(held === 0 ? [] : [`, ${held} through ${held === 1 ? 'a reference' : 'references'}`]), ...mine];
}

function keysIn(entry: AuditEntry, keys: string[]): Part[] {
  const [here, mine] = asPersonal(entry);
  if (keys.length === 0) return [...environmentOf(here), ...mine];
  const named = keys.length > 3 ? plural(keys.length, 'key') : keys.length === 1 ? keys[0]! : `${keys.slice(0, -1).join(', ')} and ${keys.at(-1)!}`;
  return [named, ' in ', ...environmentOf(here), ...mine];
}

const READ_VERBS: Record<string, string> = { reveal: 'revealed', run: 'ran', compare: 'compared', copy: 'copied', use: 'used', expose: 'was given' };
const WRITTEN = {
  reference: 'made', restore: 'restored', add: 'added', own: 'gave a value of its own to', mark: 'marked',
  change: 'changed', reset: 'reset', archive: 'archived', unarchive: 'brought back', move: 'moved',
} as const;
type Written = keyof typeof WRITTEN;

function written({ metadata: line }: AuditEntry): Written {
  if (text(line.refers) !== null) return 'reference';
  if (number(line.restored) !== null) return 'restore';
  if (text(line.was) !== null && number(line.kept) !== null) return 'mark';
  if (number(line.version) !== null) return line.made === true ? 'add' : text(line.source) !== null ? 'own' : 'change';
  if (line.reset === true) return 'reset';
  if (typeof line.archived === 'boolean') return line.archived ? 'archive' : 'unarchive';
  return 'folder' in line ? 'move' : 'change';
}

const nature = (entry: AuditEntry): Part[] =>
  entry.metadata.nature === 'plain' ? [', as a plain value, no secret']
    : entry.metadata.nature === 'sensitive' ? [', as a sensitive value, shown to nobody'] : [];

const writeSentence: Template = {
  did: ({ entry, batch }) => {
    if (emptyKeys(entry)) return 'wrote to';
    const kinds = new Set(batch.map(written));
    if (batch.length === 1 || (kinds.size === 1 && !kinds.has('reference') && !kinds.has('own'))) return WRITTEN[written(entry)];
    return [...kinds].every((kind) => kind === 'add' || kind === 'change') ? 'wrote' : 'changed';
  },
  what: (facts) => (emptyKeys(facts.entry) ? keysIn(facts.entry, []) : [...secrets(facts), ...(facts.batch.length === 1 && written(facts.entry) === 'reference' ? [' a reference'] : [])]),
  then: ({ entry, batch }) => {
    if (emptyKeys(entry)) return [];
    const kind = written(entry);
    const folder = entry.metadata.folder;
    if (kind === 'move' && batch.every((other) => written(other) === 'move' && other.metadata.folder === folder)) return intoFolder(folder);
    if (batch.length > 1) return [];
    if (kind === 'restore') return [` to version ${number(entry.metadata.restored)}`, ...(entry.version === null ? [] : [`, now ${entry.version}`])];
    if (kind === 'mark') return [` ${text(entry.metadata.nature) ?? ''}, from ${text(entry.metadata.was) ?? ''}, its value kept`];
    return kind === 'add' || kind === 'change' || kind === 'own' ? [...((entry.version ?? 1) === 1 ? [] : [`, now version ${entry.version}`]), ...nature(entry)] : [];
  },
  unchanged: ({ entry }) => emptyKeys(entry),
};

const accessSentence: Template = {
  did: ({ entry }) => {
    const [first] = changesOf(entry);
    return first === undefined ? 'set' : first.role === null ? 'took' : 'gave';
  },
  what: ({ entry }) => {
    const [first] = changesOf(entry);
    if (first === undefined) return ['the access of ', ...subject(entry), ' on ', ...environmentOf(entry)];
    if (first.role !== null) return [...subject(entry), ` ${text(first.role) ?? 'a role'} on `, ...environmentOf(entry)];
    const role = text(first.was);
    return [...(role === null ? ['access to '] : [`${role} on `]), ...environmentOf(entry), ' from ', ...subject(entry)];
  },
  then: ({ entry }) => {
    const [first, ...rest] = changesOf(entry);
    if (first === undefined) return [];
    const more = rest.length === 0 ? [] : [
      rest.every((line) => (['role', 'was', 'expiresAt'] as const).every((field) => text(line[field]) === text(first[field])))
        ? `, and on ${plural(rest.length, 'other place')}`
        : `, and ${plural(rest.length, 'other change')}`,
    ];
    return [
      ...(first.role === null ? [] : [
        ...(text(first.was) === null ? [] : [`, was ${text(first.was)}`]),
        ...(text(first.expiresAt) === null ? [] : [`, until ${text(first.expiresAt)!.slice(0, 10)}`]),
      ]),
      ...more,
      ...(entry.metadata.admitted === 'member.add' ? [', added to coffre with it'] : entry.metadata.admitted === 'member.restore' ? [', brought back with it'] : []),
    ];
  },
  unchanged: ({ entry }) => changesOf(entry).length === 0,
};

function placeWhat(kind: 'project' | 'environment') {
  return ({ entry }: Facts): Part[] => {
    if (kind === 'project') return ['project ', ...place({ ...entry, environment: null, key: null })];
    const of = text(entry.metadata.personal);
    if (of !== null && entry.project !== null) return ['a personal config of ', { place: `${entry.project}/${of}` }];
    if (entry.metadata.personal === true) return [`a personal config, ${text(entry.metadata.path) ?? ''}`];
    return ['environment ', ...environmentOf(entry)];
  };
}

function action(tried: string, template: Template): ActionTemplate {
  return { tried, ...template };
}

function phrase(tried: string, did: string, object?: string | ((entry: AuditEntry) => Part[]), then?: Template['then']): ActionTemplate {
  return {
    tried,
    did,
    what: ({ entry }) => (typeof object === 'string' ? [object] : object?.(entry) ?? []),
    ...(then === undefined ? {} : { then }),
  };
}

function onPlace<K extends 'project' | 'environment'>(kind: K) {
  const a = kind === 'project' ? 'a project' : 'an environment';
  const what = placeWhat(kind);
  const renamed = ({ metadata }: AuditEntry) => text(metadata.from) !== null && metadata.from !== metadata.slug;
  return {
    [`${kind}.create`]: action(`create ${a}`, {
      did: 'created', what,
      then: ({ entry }) => text(entry.metadata.inherits) !== null ? [`, inheriting from ${text(entry.metadata.inherits)}`]
        : text(entry.metadata.from) === null ? [] : [`, a copy of ${text(entry.metadata.from)}`],
    }),
    [`${kind}.update`]: action(`change ${a}`, {
      did: ({ entry }) => (renamed(entry) ? 'renamed' : 'changed'), what,
      then: ({ entry }) => (renamed(entry) ? [`, was ${text(entry.metadata.from)}`] : []),
    }),
    [`${kind}.archive`]: action(`archive ${a}`, { did: 'archived', what }),
    [`${kind}.restore`]: action(`restore ${a}`, { did: 'restored', what }),
    [`${kind}.delete`]: action(`delete ${a}`, { did: 'deleted', what }),
  } as Record<`${K}.${'create' | 'update' | 'archive' | 'restore' | 'delete'}`, ActionTemplate>;
}

const onPasskey = {
  'passkey.confirm': phrase('confirm a browser session with a passkey', 'confirmed', 'a browser session with a passkey'),
  'passkey.extend': phrase('extend a browser session’s passkey confirmation', 'extended', 'a browser session’s passkey confirmation'),
  'passkey.add': phrase('add a passkey', 'added', 'a passkey'),
  'passkey.remove': phrase('remove a passkey', 'removed', 'a passkey'),
  'passkey.rename': phrase('rename a passkey', 'renamed', 'a passkey'),
  'passkey.reset': phrase('reset a member’s passkeys', 'reset', 'a member’s passkeys'),
} satisfies Record<`passkey.${'confirm' | 'extend' | 'add' | 'remove' | 'rename' | 'reset'}`, ActionTemplate>;

const DISCONNECTED: Record<string, string> = {
  code_reused: ': its sign-in code was used twice',
  refresh_reused: ': a refresh token it had replaced was used again',
};

const onMcp = {
  'mcp.connect': phrase('connect an MCP client', 'connected', app),
  'mcp.ask': phrase('ask for a change through MCP', 'was asked by an MCP client for', tool),
  'mcp.approve': phrase('approve a change asked through MCP', 'approved', tool),
  'mcp.deny': phrase('turn down a change asked through MCP', 'turned down', tool),
  'mcp.disconnect': action('disconnect an MCP client', {
    did: 'disconnected',
    what: ({ entry }) => [...app(entry), ...(entry.actorType === 'system' && text(entry.metadata.principal) !== null ? [' of ', ...subject(entry)] : [])],
    then: ({ entry }) => [DISCONNECTED[text(entry.metadata.reason) ?? ''] ?? ''],
  }),
  'oauth.register': phrase('register an MCP client', 'registered an MCP client'),
  'mcp.token': action('get tokens for an MCP client', {
    did: ({ entry }) => (entry.metadata.grant === 'refresh_token' ? 'refreshed the tokens of' : 'gave its first tokens to'),
    what: ({ entry }) => app(entry),
  }),
} satisfies Record<'mcp.connect' | 'mcp.ask' | 'mcp.approve' | 'mcp.deny' | 'mcp.disconnect' | 'oauth.register' | 'mcp.token', ActionTemplate>;

const onMember = {
  'member.add': phrase('change a membership', 'added', membership),
  'member.restore': phrase('change a membership', 'brought back', membership),
  'member.remove': action('remove a member', {
    did: 'removed', what: ({ entry }) => subject(entry),
    then: ({ entry }) => (Array.isArray(entry.metadata.revoked) && entry.metadata.revoked.length > 0 ? [`, who held ${plural(entry.metadata.revoked.length, 'grant')}`] : []),
  }),
  'member.role': action("change a member's instance role", {
    did: 'made',
    what: ({ entry }) => [...subject(entry), ` ${article(roleName(text(entry.metadata.role) ?? 'member') ?? 'Member')}`, ...scoped(entry)],
  }),
} satisfies Record<`member.${'add' | 'restore' | 'remove' | 'role'}`, ActionTemplate>;

const REVOKED: Record<string, string> = {
  personal: 'revoked a personal token of',
  service: 'revoked a bearer token of',
  handle: 'ended a handle of',
  cli: 'ended a CLI session of',
  browser: 'ended a browser session of',
  mcp: 'disconnected an MCP app of',
};

const rekeyed = ({ entry }: Facts) => entry.metadata.reason === 'keys_replaced';

function trusted({ metadata }: AuditEntry): string {
  const profile = text(metadata.profile) ?? 'custom';
  if (profile !== 'custom' && isBearerProfile(profile)) return 'CI runs';
  return profile === 'custom' ? `tokens from ${text(metadata.issuer) ?? 'an issuer'}` : `${profile} workloads`;
}

function frozen({ entry }: Facts): Part[] {
  const target = text(entry.metadata.target);
  if (target === null) return ['workloads'];
  if (target === 'instance') return ['every workload'];
  if (target.startsWith('token:')) return ['the workloads of ', { member: target }];
  return [target.startsWith('binding:') ? 'the workloads of a trust binding of ' : 'a workload session of ', ...subject(entry)];
}

const onCredential = {
  sign_in: action('sign in', {
    did: ({ entry }) => (entry.metadata.kind === 'cli' ? 'signed in to the CLI' : 'signed in'),
    what: ({ entry }) => (text(entry.metadata.provider) === null ? [] : [`with ${text(entry.metadata.provider)}`]),
    then: ({ entry }) => (entry.metadata.owner === 'made' ? [', made an Owner: the deployment names them one'] : entry.metadata.owner === 'restored' ? [', brought back as an Owner: the deployment names them one'] : []),
  }),
  sign_out: phrase('sign out', 'signed out'),
  'token.create': action('issue a credential', {
    did: ({ entry }) => (entry.metadata.kind === 'handle' ? 'made a handle' : entry.metadata.kind === 'personal' ? 'made a personal token' : 'issued a bearer token to'),
    what: ({ entry }) => (entry.metadata.kind === 'handle' || entry.metadata.kind === 'personal' ? [] : subject(entry)),
    then: ({ entry }) => reaching(entry),
  }),
  'token.revoke': action('end a credential', {
    did: ({ entry }) => REVOKED[text(entry.metadata.kind) ?? ''] ?? 'revoked a token of',
    what: ({ entry }) => (own(entry) ? ['their own'] : subject(entry)),
  }),
  'device.start': phrase('start a CLI sign-in', 'was asked for a CLI sign-in', undefined, labelled),
  'device.approve': phrase('approve a CLI sign-in', 'approved a CLI sign-in', undefined, labelled),
  'device.deny': phrase('turn down a CLI sign-in', 'turned down a CLI sign-in', undefined, labelled),
  'token.exchange': action('start a session from a CI run or a workload', {
    did: ({ entry }) => (entry.metadata.kind === 'workload' ? 'started a workload session' : 'signed in for a CI run'),
    what: () => [],
  }),
  'workload.renew': phrase('renew a workload session', 'renewed its workload session'),
  'account.link': phrase('link a sign-in account', 'linked', provider),
  'account.unlink': phrase('unlink a sign-in account', 'unlinked', provider),
  'token.bind': action('change a trust binding', {
    did: (facts) => (rekeyed(facts) ? 'replaced the keys of' : `trusted ${trusted(facts.entry)} to sign in as`),
    what: (facts) => [...(rekeyed(facts) ? [`${plural(Array.isArray(facts.entry.metadata.bindings) ? facts.entry.metadata.bindings.length : 0, 'trust binding')} of `] : []), ...subject(facts.entry)],
    then: (facts) => (rekeyed(facts) ? [] : [...inGitHubEnvironment(facts.entry), ...reaching(facts.entry)]),
  }),
  'token.unbind': phrase('remove a trust binding', 'removed a trust binding of', subject),
  'enrollment.mint': phrase('mint an enrollment code', 'minted an enrollment code for', subject),
  'enrollment.promote': phrase('promote an enrollment code', 'promoted an enrollment code for', subject),
  'workload.freeze': action('freeze workloads', { did: 'froze', what: frozen, then: ({ entry }) => (text(entry.metadata.reason) === null ? [] : [`: ${text(entry.metadata.reason)}`]) }),
  'workload.unfreeze': action('unfreeze workloads', { did: 'unfroze', what: frozen }),
} satisfies Record<
  | 'sign_in' | 'sign_out' | 'token.create' | 'token.revoke' | 'device.start' | 'device.approve' | 'device.deny'
  | 'token.exchange' | 'workload.renew' | 'account.link' | 'account.unlink' | 'token.bind' | 'token.unbind'
  | 'enrollment.mint' | 'enrollment.promote' | 'workload.freeze' | 'workload.unfreeze',
  ActionTemplate
>;

const TEMPLATES: Record<LogAction, ActionTemplate> = {
  ...onPlace('project'),
  ...onPlace('environment'),
  ...onPasskey,
  ...onMcp,
  ...onMember,
  ...onCredential,
  'secret.read': action('read secrets', { did: ({ entry }) => READ_VERBS[text(entry.metadata.purpose) ?? 'reveal'] ?? READ_VERBS.reveal!, what: secrets }),
  'secret.write': action('write secrets', writeSentence),
  'secret.loosen': action('make a sensitive value secret in place', writeSentence),
  'secret.prune': action('prune older versions of a key', {
    did: 'pruned older versions of',
    what: ({ entry }) => {
      const [here, mine] = asPersonal(entry);
      return [...place({ ...here, key: text(entry.metadata.key) ?? entry.key }), ...mine];
    },
    then: ({ entry }) => (number(entry.metadata.minVersion) === null ? [] : [`, minimum version now ${number(entry.metadata.minVersion)}`]),
    unchanged: ({ entry }) => number(entry.metadata.from) !== null && number(entry.metadata.from) === number(entry.metadata.minVersion),
  }),
  'secret.rename': action('rename a key', {
    did: 'renamed',
    what: ({ entry }) => {
      const [here, mine] = asPersonal(entry);
      return [...place({ ...here, key: text(entry.metadata.key) ?? entry.key }), ...(text(entry.metadata.to) === null ? [] : [` to ${text(entry.metadata.to)}`]), ...mine];
    },
    then: ({ entry }) => {
      if (changesOf(entry).some((line) => line.replaced === true)) return [', in place of its reference'];
      const [ownEnv, ...rest] = changesOf(entry).map((line) => text(line.environment));
      const forks = new Set(rest.filter((environment) => environment !== null && environment !== ownEnv)).size;
      return forks === 0 ? [] : [`, and in ${plural(forks, 'fork')}`];
    },
    unchanged: ({ entry }) => text(entry.metadata.to) === text(entry.metadata.key),
  }),
  'secret.refile': action('move keys between folders', { did: 'moved', what: ({ entry }) => keysIn(entry, list(entry.metadata.keys)), then: ({ entry }) => intoFolder(entry.metadata.to), unchanged: sameFolder }),
  'reference.break': phrase('break a reference', 'broke', (entry) => ['the reference ', ...place(entry)]),
  'missing.dismiss': action('change which missing keys are dismissed', {
    did: ({ entry }) => (list(entry.metadata.dismissed).length > 0 ? 'dismissed' : list(entry.metadata.restored).length > 0 ? 'restored' : 'set which missing keys are dismissed in'),
    what: ({ entry }) => {
      const dismissed = list(entry.metadata.dismissed);
      const restored = list(entry.metadata.restored);
      return keysIn(entry, dismissed.length > 0 ? dismissed : restored);
    },
    then: ({ entry }) => {
      const dismissed = list(entry.metadata.dismissed);
      const restored = list(entry.metadata.restored);
      if (dismissed.length === 0) return restored.length === 0 ? [] : [' to the missing keys'];
      return [' as not needed', ...(restored.length === 0 ? [] : [`, and restored ${restored.length > 3 ? plural(restored.length, 'key') : restored.join(', ')} to the missing keys`])];
    },
    unchanged: ({ entry }) => list(entry.metadata.dismissed).length === 0 && list(entry.metadata.restored).length === 0,
  }),
  'proxy.save': action('edit a proxy route', {
    did: ({ entry }) => (entry.metadata.definition === null ? 'deleted' : 'saved'),
    what: ({ entry }) => [`proxy route ${text(entry.metadata.name) ?? ''}`],
  }),
  'project.move': action('move a project between folders', { did: 'moved', what: placeWhat('project'), then: ({ entry }) => intoFolder(entry.metadata.to), unchanged: ({ entry }) => entry.metadata.from === entry.metadata.to }),
  'folder.refile': action('change a folder', {
    did: ({ entry }) => (text(entry.metadata.to) === null ? 'emptied' : 'renamed'),
    what: ({ entry }) => [text(entry.metadata.folder) === null ? 'a folder' : `the folder ${text(entry.metadata.folder)}`],
    then: ({ entry }) => [...(text(entry.metadata.to) === null ? [] : [` to ${text(entry.metadata.to)}`]), `, ${plural(list(entry.metadata.projects).length, 'project')}`],
    unchanged: sameFolder,
  }),
  'environment.protect': phrase('protect an environment', 'protected', environmentOf),
  'environment.unprotect': phrase('unprotect an environment', 'unprotected', environmentOf),
  'upstream.freeze': phrase('freeze an upstream credential', 'froze the upstream credential', upstream),
  'upstream.thaw': phrase('unfreeze an upstream credential', 'unfroze the upstream credential', upstream),
  'access.grant': action('change access', accessSentence),
  'access.revoke': action('take away access', accessSentence),
  'settings.change': action('change where people set up service accounts', {
    did: 'set',
    what: ({ entry }) => ['where people set up service accounts', ...setting(entry.metadata.serviceAccounts).map((words) => `: ${words}`)],
    then: ({ entry }) => setting(entry.metadata.was).map((words) => `, was ${words}`),
  }),
  'policy.change': action('change a role', { did: ({ entry }) => policyOf(entry).verb, what: ({ entry }) => policyOf(entry).what }),
  'upkeep.expire': phrase('remove what had lapsed', 'removed what had lapsed'),
  'vault.adopt': action('take over the database', {
    did: ({ entry }) => (entry.metadata.archive == null ? 'started the log' : 'took over the 0.14 database'),
    what: () => [],
    then: ({ entry }) => (number(record(entry.metadata.archive).seq) === null ? [] : [`, its log archived through entry ${number(record(entry.metadata.archive).seq)}`]),
  }),
};

const templateFor = (name: string) => (Object.hasOwn(TEMPLATES, name) ? TEMPLATES[name as LogAction] : undefined);

function policyOf(entry: AuditEntry): { verb: 'edited' | 'reset' | 'made' | 'deleted'; what: Part[] } {
  const instance = entry.metadata.instance === true;
  const id = text(entry.metadata.role);
  const shipped = id === null ? null : instance ? (isInstanceRole(id) ? INSTANCE_ROLES[id] : null) : isBuiltinRole(id) ? ROLES[id] : null;
  const definition = entry.metadata.definition === null ? null : record(entry.metadata.definition);
  const name = text(definition?.name) ?? text(record(entry.metadata.was).name) ?? shipped?.name ?? id;
  const verb = definition === null ? 'deleted'
    : shipped !== null && JSON.stringify(definition) === JSON.stringify(normalDefinition(shipped)) ? 'reset'
      : entry.metadata.was === null ? 'made' : 'edited';
  return { verb, what: [name === null ? 'a role' : `the ${name} ${instance ? 'instance role' : 'role'}`] };
}

function reaching(entry: AuditEntry, none = ''): Part[] {
  const scope = entry.metadata.scope;
  if (!Array.isArray(scope)) return [];
  if (scope.length === 0) return none === '' ? [] : [none];
  const byRole = new Map<string, number>();
  for (const grant of scope as { role?: unknown }[]) {
    const role = text(grant.role);
    if (role !== null) byRole.set(role, (byRole.get(role) ?? 0) + 1);
  }
  return [`, reaching ${[...byRole].map(([role, count]) => `${role} on ${plural(count, 'place')}`).join(', ')}`];
}

function inGitHubEnvironment(entry: AuditEntry): Part[] {
  const environment = text((entry.metadata.claims as JsonObject | undefined)?.environment);
  return environment === null || !String(entry.metadata.profile).startsWith('github') ? [] : [`, in GitHub environment ${environment}`];
}

function setting(scope: unknown): string[] {
  if (!isScope(scope)) return [];
  const { projects } = scope;
  const counted: Scope = projects === 'all'
    ? scope
    : { ...scope, projects: 'only' in projects ? { only: [plural(projects.only.length, 'project')] } : { except: [plural(projects.except.length, 'project')] } };
  return [scopeInWords(counted)];
}

function refusal(entry: AuditEntry): Part[] {
  const kind = templateFor(entry.action)?.tried ?? entry.action;
  const at = entry.project === null ? [] : [' at ', { place: [entry.project, entry.environment].filter((part) => part !== null).join('/') }];
  const why = entry.action === 'secret.prune' && entry.reason === 'looser' ? 'minimum version cannot be lowered' : reasonInWords(entry.reason);
  return ['tried to ', kind, ...at, `: ${why}`];
}

function vaultReasonInWords(code: RefusalCode): string {
  switch (code) {
    case 'unauthenticated': return 'unauthenticated';
    case 'fresh_check_required': return 'fresh passkey confirmation required';
    case 'add_passkey': return 'no passkey enrolled';
    case 'touch_required': return 'passkey required to sign in';
    case 'passkey_needed': return 'passkey enrollment required';
    case 'touch_failed': return 'passkey check failed';
    case 'last_passkey': return 'last passkey cannot be removed';
    case 'no_passkeys': return 'no passkeys enrolled';
    case 'too_many_passkeys': return 'already has ten passkeys';
    case 'not_registered': return 'not invited';
    case 'already_linked': return 'account already linked';
    case 'taken': return 'account linked to another member';
    case 'account_mismatch': return 'account does not match membership';
    case 'denied': return 'request was denied';
    case 'none': return 'nothing to change';
    case 'unknown_identity': return 'unknown identity';
    case 'unknown_code': return 'unknown code';
    case 'unknown_credential': return 'unknown credential';
    case 'no_access': return 'no access';
    case 'personal_token': return 'only its person can, signed in as themselves';
    case 'workload_cannot_issue': return 'workload session cannot issue credentials or change access';
    case 'not_a_person': return 'service accounts have no personal config';
    case 'not_a_member': return 'not a member';
    case 'removed': return 'removed from coffre';
    case 'last_owner': return 'they are the last Owner of the whole instance';
    case 'configured_owner': return 'configured as Owner by the deployment';
    case 'not_allowed': return 'not allowed';
    case 'invalid': return 'invalid role or expiry';
    case 'role_granted': return 'grants still name it';
    case 'policy_changed': return 'role changed since it was weighed';
    case 'unknown_principal': return 'no such service account';
    case 'no_grants': return 'service account holds no grants';
    case 'bulk_limit': return 'bulk limit';
    case 'sensitive': return 'the value is sensitive';
    case 'not_owner_issued': return 'credential was not issued by a project Owner';
    case 'use_only': return 'value is use-only for this workload';
    case 'parent_unreadable': return 'inherited from an unreadable environment';
    case 'unknown_key': return 'no such secret';
    case 'no_value': return 'it holds no value';
    case 'unknown_version': return 'no such version';
    case 'unreadable': return 'reference source cannot be read';
    case 'archived': return 'secret is archived';
    case 'is_reference': return 'key is a reference';
    case 'inherited_key': return 'key is inherited';
    case 'looser': return 'making it visible takes a new value';
    case 'not_owner': return 'only an Owner of the project does it in place';
    case 'duplicate_key': return 'key already exists in that environment';
    case 'duplicate_key_below': return 'a child environment already holds that key';
    case 'no_folder': return 'no key is filed in that folder';
    case 'not_inherited': return 'key is not inherited';
    case 'held_here': return 'environment holds its own key';
    case 'too_many_dismissals': return 'too many dismissals in one request';
    case 'mcp_no_reveal': return 'connected apps cannot reveal values';
    case 'broken_chain': return 'environment inherits from one that is gone';
    case 'exists': return 'slug is already taken';
    case 'referenced': return 'references read it';
    case 'reference_to_itself': return 'key cannot reference itself';
    case 'reference_to_reference': return 'reference cannot point at another reference';
    case 'reference_not_owner': return 'only an Owner of the source project can reference a sensitive value across projects';
    case 'no_reference': return 'key is not a reference';
    case 'stale': return 'changed since it was listed';
    case 'inherited': return 'it is inherited';
    case 'not_archived': return 'it was not archived';
    case 'no_config': return 'no personal config for that environment';
    case 'too_much_to_copy': return 'too much data to copy in one change';
    case 'too_many_keys': return 'too many keys to copy in one fork';
    case 'too_large': return 'too many versions to delete in one change';
    case 'parent_archived': return 'parent environment is archived';
    case 'too_deep': return 'environment inheritance depth limit reached';
    case 'route_changed': return 'proxy routes changed';
    case 'route_limit': return 'proxy route limit reached';
    case 'unknown_route': return 'unknown proxy route';
    case 'expired': return 'grant expired';
    case 'full': return 'all enrollment slots are in use';
    case 'superseded': return 'enrollment code was superseded';
    case 'unknown_binding': return 'unknown binding';
    case 'keys_differ': return 'other bindings on that issuer use different keys';
    case 'same_keys': return 'bindings already carry those keys';
    case 'too_many_codes': return 'too many active enrollment codes';
    case 'too_many_bindings': return 'too many trust bindings';
    case 'no_reads': return 'binding lists no readable secrets';
    case 'frozen': return 'workload or binding is frozen';
    case 'narrowed': return 'workload session scope narrowed';
    case 'pending': return 'waiting for approval';
    case 'source': return 'source address not allowed by binding';
    case 'no_match': return 'no binding matched the credential';
    case 'audience': return 'workload token audience did not match';
    case 'too_old': return 'workload token is too old';
    case 'not_yet_valid': return 'workload token is not valid yet';
    case 'too_long': return 'workload token lifetime is too long';
    case 'malformed': return 'workload proof is malformed';
    case 'unknown_signer': return 'workload token signed by an unknown key';
    case 'replayed': return 'proof was already used';
    case 'unknown_approval': return 'approval already decided or expired';
    case 'disconnected': return 'the app was disconnected';
    case 'invalid_scope': return 'invalid OAuth scope';
    case 'too_many_connections': return 'too many connected apps';
    case 'unknown_client': return 'unknown client';
    case 'unknown_grant': return 'unknown or expired OAuth grant';
    case 'deactivated': return 'member is no longer active';
    case 'wrong_client': return 'grant belongs to another OAuth client';
    case 'wrong_redirect': return 'redirect URI did not match';
    case 'wrong_verifier': return 'PKCE verifier did not match';
    case 'tampered': return 'their record was tampered with';
    case 'adopting': return 'vault is still adopting the database';
  }
}

const EXTRA_REASONS: Record<string, string> = {
  no_grant: 'no grant', stand_ins: 'people get placeholders',
  bad_claim: 'the key did not match the secret', deleted: 'the place was deleted',
  root_admin: 'root admins are set by the deployment',
  requires_instance_admin: 'requires an admin or owner of the whole instance',
  requires_instance_owner: 'requires an instance owner', own_role: 'nobody changes their own role',
  own_grant: 'nobody grants themselves a role', service_cannot_hold_role: 'service accounts hold project grants only',
  not_service_manager: 'they hold less than the service account, or than they gave it',
  unknown_environment: 'no such environment', unknown_secret: 'no such secret',
  unknown_project: 'no such project',
  kms_unavailable: 'KMS did not answer', wrong_kek: "the vault's key is not the one that wrapped the data",
  person_denied: 'they said no',
  unknown_connection: 'no such connected app', not_yours: "it was someone else's",
  too_many_approvals: 'too many changes waiting for approval', request_state: 'its retry did not match its call',
  changed: 'the change was not the one shown', replaced: 'what it replaces changed since it was shown',
  unconfirmed: 'what it replaces could not be read', beyond_holder: 'more than they hold',
};

const MISSING: Record<string, string> = {
  secret_read: 'no grant to read it', secret_write: 'no grant to write', secret_archive: 'no grant to archive',
  audit_read: 'no grant to read the audit log', environment_manage: 'no grant to manage environments',
  grant_manage: 'no grant to manage access', project_manage: 'no grant to manage the project',
};

export function reasonInWords(reason: string | null): string {
  if (reason === null) return 'refused';
  if (reason.startsWith('missing_')) return MISSING[reason.slice('missing_'.length)] ?? 'no grant';
  if (isRefusalCode(reason)) return vaultReasonInWords(reason);
  return EXTRA_REASONS[reason] ?? reason.replace(/_/g, ' ');
}

const LEAD = ['secret.write', 'secret.loosen', 'secret.read'];

export function leadOf(batch: AuditEntry[]): AuditEntry {
  return LEAD.map((name) => batch.find((entry) => entry.action === name)).find((found) => found !== undefined) ?? batch[0]!;
}

export function perSecret<T extends AuditEntry>(entry: T): T[] {
  const listed = entry.metadata.keys;
  const released = entry.secrets ?? [{ key: entry.key, version: entry.version }];
  if (!LEAD.includes(entry.action) || !Array.isArray(listed) || released.length === 0 || listed.length !== released.length) return [entry];
  return released.map(({ key, version }, i) => {
    const ownMeta = listed[i];
    return {
      ...entry, key, version, secrets: null,
      metadata: { ...entry.metadata, keys: undefined, ...(typeof ownMeta === 'object' && ownMeta !== null && !Array.isArray(ownMeta) ? ownMeta : {}) },
    };
  });
}

export function describe(batch: AuditEntry[]): Sentence {
  const actions = [...new Set([leadOf(batch).action, ...batch.map((entry) => entry.action)])];
  const said = actions.map((name) => describeAction(batch.filter((entry) => entry.action === name)));
  return { parts: said.flatMap((one, i) => (i === 0 ? one.parts : ['; ', ...one.parts])), refused: said.every((one) => one.refused) };
}

function describeAction(batch: AuditEntry[]): Sentence {
  const lead = perSecret(batch[0]!)[0]!;
  const same = batch.flatMap(perSecret);
  const allowed = same.filter((other) => other.decision !== 'deny');
  const denied = same.filter((other) => other.decision === 'deny');
  if (allowed.length === 0) return { parts: refusal(lead), refused: true };
  const entry = allowed[0]!;
  const facts: Facts = { entry, batch: allowed, count: new Set(allowed.map((other) => `${other.project}/${other.environment}/${other.key}`)).size };
  const template = templateFor(entry.action);
  if (template === undefined) return { parts: [entry.action, ' ', ...place(entry)], refused: false };
  const what = template.what(facts);
  return {
    parts: [
      typeof template.did === 'string' ? template.did : template.did(facts),
      ...(what.length === 0 ? [] : [' ']),
      ...what,
      ...(template.then?.(facts) ?? []),
      ...(entry.metadata.unchanged === true || template.unchanged?.(facts) === true ? [', unchanged'] : []),
      ...(text(entry.metadata.via) === null ? [] : [', approved through MCP']),
      ...(denied.length === 0 ? [] : [`, ${denied.length} refused: ${reasonInWords(denied[0]!.reason)}`]),
    ],
    refused: false,
  };
}

const SYSTEM: Record<string, string> = {
  scheduler: 'the scheduler', cron: 'the scheduler', vault: 'the vault', app: 'coffre', 'coffre-key-rotation': 'coffre',
};

export function who(entry: Pick<AuditEntry, 'actorType' | 'actorId'>): string | { member: string } {
  if (entry.actorType === 'user') return { member: `user:${entry.actorId}` };
  if (entry.actorType === 'service') return { member: `token:${entry.actorId}` };
  return SYSTEM[entry.actorId] ?? entry.actorId;
}

export function decidedBy(batch: Pick<AuditEntry, 'author'>[]): string {
  return (['vault', 'app'] as const).filter((author) => batch.some((entry) => entry.author === author)).join(', ');
}

export function lines<T extends AuditEntry>(entries: T[]): T[][] {
  const shown: T[][] = [];
  const batches = new Map<string, T[]>();
  for (const entry of entries) {
    const batch = entry.operationId === null ? undefined : batches.get(entry.operationId);
    if (batch !== undefined) {
      batch.push(entry);
      continue;
    }
    const fresh = [entry];
    if (entry.operationId !== null) batches.set(entry.operationId, fresh);
    shown.push(fresh);
  }
  return shown;
}

export function plain(parts: Part[]): string {
  return parts
    .map((part) => (typeof part === 'string' ? part : 'place' in part ? part.place : part.member.startsWith('user:') ? part.member.slice(5) : shownMember(part.member)))
    .join('');
}

export function runLabel(run: { claims: Record<string, string | number> } | null): string | null {
  if (run === null) return null;
  const { claims } = run;
  const field = (name: string) => (typeof claims[name] === 'string' || typeof claims[name] === 'number' ? String(claims[name]) : null);
  const at = field('sha') === null ? '' : ` at ${field('sha')!.slice(0, 7)}`;
  if (field('repository') !== null && field('run_id') !== null) return `${field('repository')} run ${field('run_id')}${at}`;
  if (field('project_path') !== null && field('pipeline_id') !== null) return `${field('project_path')} pipeline ${field('pipeline_id')}${at}`;
  return field('sub') === null ? 'a CI run' : `CI run ${field('sub')}`;
}
