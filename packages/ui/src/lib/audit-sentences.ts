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
const isJsonObject = (value: unknown): value is JsonObject => typeof value === 'object' && value !== null && !Array.isArray(value);
const record = (value: unknown): JsonObject => (isJsonObject(value) ? value : {});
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
  if (entry.metadata.scope == null) return [];
  const scope = record(entry.metadata.scope);
  return scope.projects === 'all' && scope.environments === 'all' ? [] : [', with a scope'];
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
  const [first] = keys;
  if (first === undefined) return [...environmentOf(here), ...mine];
  const last = keys.at(-1) ?? first;
  const named = keys.length > 3 ? plural(keys.length, 'key') : keys.length === 1 ? first : `${keys.slice(0, -1).join(', ')} and ${last}`;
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
    const until = text(first.expiresAt);
    return [
      ...(first.role === null ? [] : [
        ...(text(first.was) === null ? [] : [`, was ${text(first.was)}`]),
        ...(until === null ? [] : [`, until ${until.slice(0, 10)}`]),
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

function placeTemplates(kind: 'project' | 'environment') {
  const a = kind === 'project' ? 'a project' : 'an environment';
  const what = placeWhat(kind);
  const renamed = ({ metadata }: AuditEntry) => text(metadata.from) !== null && metadata.from !== metadata.slug;
  return {
    create: action(`create ${a}`, {
      did: 'created', what,
      then: ({ entry }) => text(entry.metadata.inherits) !== null ? [`, inheriting from ${text(entry.metadata.inherits)}`]
        : text(entry.metadata.from) === null ? [] : [`, a copy of ${text(entry.metadata.from)}`],
    }),
    update: action(`change ${a}`, {
      did: ({ entry }) => (renamed(entry) ? 'renamed' : 'changed'), what,
      then: ({ entry }) => (renamed(entry) ? [`, was ${text(entry.metadata.from)}`] : []),
    }),
    archive: action(`archive ${a}`, { did: 'archived', what }),
    restore: action(`restore ${a}`, { did: 'restored', what }),
    delete: action(`delete ${a}`, { did: 'deleted', what }),
  };
}

const onProject = (() => {
  const t = placeTemplates('project');
  return { 'project.create': t.create, 'project.update': t.update, 'project.archive': t.archive, 'project.restore': t.restore, 'project.delete': t.delete };
})();

const onEnvironment = (() => {
  const t = placeTemplates('environment');
  return { 'environment.create': t.create, 'environment.update': t.update, 'environment.archive': t.archive, 'environment.restore': t.restore, 'environment.delete': t.delete };
})();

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
  ...onProject,
  ...onEnvironment,
  ...onPasskey,
  ...onMcp,
  ...onMember,
  ...onCredential,
  'secret.read': action('read secrets', { did: ({ entry }) => READ_VERBS[text(entry.metadata.purpose) ?? 'reveal'] ?? 'revealed', what: secrets }),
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

const TEMPLATE_BY_ACTION = new Map<string, ActionTemplate>(Object.entries(TEMPLATES));
const templateFor = (name: string) => TEMPLATE_BY_ACTION.get(name);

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
  for (const grant of scope) {
    const role = text(record(grant).role);
    if (role !== null) byRole.set(role, (byRole.get(role) ?? 0) + 1);
  }
  return [`, reaching ${[...byRole].map(([role, count]) => `${role} on ${plural(count, 'place')}`).join(', ')}`];
}

function inGitHubEnvironment(entry: AuditEntry): Part[] {
  const environment = text(record(entry.metadata.claims).environment);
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

const VAULT_REASONS: Record<RefusalCode, string> = {
  unauthenticated: 'unauthenticated', fresh_check_required: 'fresh passkey confirmation required',
  add_passkey: 'no passkey enrolled', touch_required: 'passkey required to sign in',
  passkey_needed: 'passkey enrollment required', touch_failed: 'passkey check failed',
  last_passkey: 'last passkey cannot be removed', no_passkeys: 'no passkeys enrolled',
  too_many_passkeys: 'already has ten passkeys', not_registered: 'not invited',
  already_linked: 'account already linked', taken: 'account linked to another member',
  account_mismatch: 'account does not match membership', denied: 'request was denied',
  none: 'nothing to change', unknown_identity: 'unknown identity',
  unknown_code: 'unknown code', unknown_credential: 'unknown credential', no_access: 'no access',
  personal_token: 'only its person can, signed in as themselves',
  workload_cannot_issue: 'workload session cannot issue credentials or change access',
  not_a_person: 'service accounts have no personal config', not_a_member: 'not a member',
  removed: 'removed from coffre', last_owner: 'they are the last Owner of the whole instance',
  configured_owner: 'configured as Owner by the deployment', not_allowed: 'not allowed',
  invalid: 'invalid role or expiry', role_granted: 'grants still name it',
  policy_changed: 'role changed since it was weighed', unknown_principal: 'no such service account',
  no_grants: 'service account holds no grants', bulk_limit: 'bulk limit',
  sensitive: 'the value is sensitive', not_owner_issued: 'credential was not issued by a project Owner',
  use_only: 'value is use-only for this workload', parent_unreadable: 'inherited from an unreadable environment',
  unknown_key: 'no such secret', no_value: 'it holds no value', unknown_version: 'no such version',
  unreadable: 'reference source cannot be read', archived: 'secret is archived',
  is_reference: 'key is a reference', inherited_key: 'key is inherited',
  looser: 'making it visible takes a new value', not_owner: 'only an Owner of the project does it in place',
  duplicate_key: 'key already exists in that environment', duplicate_key_below: 'a child environment already holds that key',
  no_folder: 'no key is filed in that folder', not_inherited: 'key is not inherited',
  held_here: 'environment holds its own key', too_many_dismissals: 'too many dismissals in one request',
  mcp_no_reveal: 'connected apps cannot reveal values', broken_chain: 'environment inherits from one that is gone',
  exists: 'slug is already taken', referenced: 'references read it',
  reference_to_itself: 'key cannot reference itself', reference_to_reference: 'reference cannot point at another reference',
  reference_not_owner: 'only an Owner of the source project can reference a sensitive value across projects',
  no_reference: 'key is not a reference', stale: 'changed since it was listed',
  inherited: 'it is inherited', not_archived: 'it was not archived',
  no_config: 'no personal config for that environment', too_much_to_copy: 'too much data to copy in one change',
  too_many_keys: 'too many keys to copy in one fork', too_large: 'too many versions to delete in one change',
  parent_archived: 'parent environment is archived', too_deep: 'environment inheritance depth limit reached',
  route_changed: 'proxy routes changed', route_limit: 'proxy route limit reached',
  unknown_route: 'unknown proxy route', expired: 'grant expired',
  full: 'all enrollment slots are in use', superseded: 'enrollment code was superseded',
  unknown_binding: 'unknown binding', keys_differ: 'other bindings on that issuer use different keys',
  same_keys: 'bindings already carry those keys', too_many_codes: 'too many active enrollment codes',
  too_many_bindings: 'too many trust bindings', no_reads: 'binding lists no readable secrets',
  frozen: 'workload or binding is frozen', narrowed: 'workload session scope narrowed',
  pending: 'waiting for approval', source: 'source address not allowed by binding',
  no_match: 'no binding matched the credential', audience: 'workload token audience did not match',
  too_old: 'workload token is too old', not_yet_valid: 'workload token is not valid yet',
  too_long: 'workload token lifetime is too long', malformed: 'workload proof is malformed',
  unknown_signer: 'workload token signed by an unknown key', replayed: 'proof was already used',
  unknown_approval: 'approval already decided or expired', disconnected: 'the app was disconnected',
  invalid_scope: 'invalid OAuth scope', too_many_connections: 'too many connected apps',
  unknown_client: 'unknown client', unknown_grant: 'unknown or expired OAuth grant',
  deactivated: 'member is no longer active', wrong_client: 'grant belongs to another OAuth client',
  wrong_redirect: 'redirect URI did not match', wrong_verifier: 'PKCE verifier did not match',
  tampered: 'their record was tampered with', adopting: 'vault is still adopting the database',
};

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
  if (isRefusalCode(reason)) return VAULT_REASONS[reason];
  return EXTRA_REASONS[reason] ?? reason.replace(/_/g, ' ');
}

const LEAD = ['secret.write', 'secret.loosen', 'secret.read'];

export function leadOf(batch: AuditEntry[]): AuditEntry {
  const found = LEAD.map((name) => batch.find((entry) => entry.action === name)).find((entry) => entry !== undefined) ?? batch[0];
  if (found === undefined) throw new Error('empty audit batch');
  return found;
}

export function perSecret<T extends AuditEntry>(entry: T): T[] {
  const listed: unknown = entry.metadata.keys;
  const released = entry.secrets ?? [{ key: entry.key, version: entry.version }];
  if (!LEAD.includes(entry.action) || !Array.isArray(listed) || released.length === 0 || listed.length !== released.length) return [entry];
  return released.map(({ key, version }, i) => {
    const ownMeta: unknown = listed[i];
    return {
      ...entry, key, version, secrets: null,
      metadata: { ...entry.metadata, keys: undefined, ...record(ownMeta) },
    };
  });
}

export function describe(batch: AuditEntry[]): Sentence {
  const actions = [...new Set([leadOf(batch).action, ...batch.map((entry) => entry.action)])];
  const said = actions.map((name) => describeAction(batch.filter((entry) => entry.action === name)));
  return { parts: said.flatMap((one, i) => (i === 0 ? one.parts : ['; ', ...one.parts])), refused: said.every((one) => one.refused) };
}

function describeAction(batch: AuditEntry[]): Sentence {
  const [first] = batch;
  if (first === undefined) return { parts: [], refused: false };
  const same = batch.flatMap(perSecret);
  const lead = same[0] ?? first;
  const allowed = same.filter((other) => other.decision !== 'deny');
  const denied = same.filter((other) => other.decision === 'deny');
  const [entry] = allowed;
  if (entry === undefined) return { parts: refusal(lead), refused: true };
  const facts: Facts = { entry, batch: allowed, count: new Set(allowed.map((other) => `${other.project}/${other.environment}/${other.key}`)).size };
  const template = templateFor(entry.action);
  if (template === undefined) return { parts: [entry.action, ' ', ...place(entry)], refused: false };
  const what = template.what(facts);
  const [firstDenied] = denied;
  return {
    parts: [
      typeof template.did === 'string' ? template.did : template.did(facts),
      ...(what.length === 0 ? [] : [' ']),
      ...what,
      ...(template.then?.(facts) ?? []),
      ...(entry.metadata.unchanged === true || template.unchanged?.(facts) === true ? [', unchanged'] : []),
      ...(text(entry.metadata.via) === null ? [] : [', approved through MCP']),
      ...(firstDenied === undefined ? [] : [`, ${denied.length} refused: ${reasonInWords(firstDenied.reason)}`]),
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

export function lines<T extends AuditEntry>(entries: T[]): [T, ...T[]][] {
  const shown: [T, ...T[]][] = [];
  const batches = new Map<string, [T, ...T[]]>();
  for (const entry of entries) {
    const batch = entry.operationId === null ? undefined : batches.get(entry.operationId);
    if (batch !== undefined) {
      batch.push(entry);
      continue;
    }
    const fresh: [T, ...T[]] = [entry];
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
  const sha = field('sha');
  const at = sha === null ? '' : ` at ${sha.slice(0, 7)}`;
  if (field('repository') !== null && field('run_id') !== null) return `${field('repository')} run ${field('run_id')}${at}`;
  if (field('project_path') !== null && field('pipeline_id') !== null) return `${field('project_path')} pipeline ${field('pipeline_id')}${at}`;
  return field('sub') === null ? 'a CI run' : `CI run ${field('sub')}`;
}
