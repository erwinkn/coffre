import type { JsonObject } from '@coffre/client';
import { shownMember, type AuditEntryView } from '@coffre/client';
import { INSTANCE_ROLES, isBuiltinRole, isInstanceRole, isScope, normalDefinition, ROLES, scopeInWords, type Scope } from '@coffre/core/access';
import type { LogAction } from '@coffre/core/vault';

export type AuditEntry = Pick<
  AuditEntryView,
  | 'seq'
  | 'author'
  | 'actorType'
  | 'actorId'
  | 'action'
  | 'decision'
  | 'reason'
  | 'detail'
  | 'subject'
  | 'project'
  | 'environment'
  | 'key'
  | 'version'
  | 'secrets'
  | 'operationId'
  | 'metadata'
>;

export type Part = string | { place: string } | { member: string };

export type Sentence = { parts: Part[]; refused: boolean };

type Facts = {
  entry: AuditEntry;
  batch: AuditEntry[];
  count: number;
};

type Template = {
  did: string | ((facts: Facts) => string);
  what: (facts: Facts) => Part[];
  then?: (facts: Facts) => Part[];
  unchanged?: (facts: Facts) => boolean;
};

const text = (value: unknown): string | null => (typeof value === 'string' && value !== '' ? value : null);
const number = (value: unknown): number | null => (typeof value === 'number' ? value : null);
const list = (value: unknown): string[] => (Array.isArray(value) ? value.filter((item): item is string => text(item) !== null) : []);

function record(value: unknown): JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as JsonObject) : {};
}

function place(entry: Pick<AuditEntry, 'project' | 'environment' | 'key'>): Part[] {
  const path = [entry.project, entry.environment, entry.key].filter((part): part is string => part !== null);
  return path.length === 0 ? ['coffre'] : [{ place: path.join('/') }];
}

function environmentOf(entry: AuditEntry): Part[] {
  return place({ ...entry, key: null });
}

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

function app(entry: AuditEntry): Part[] {
  return [text(entry.metadata.host) ?? 'an MCP client'];
}

function tool(entry: AuditEntry): Part[] {
  const names = list(entry.metadata.names);
  return [text(entry.metadata.tool) ?? 'a tool', ...(names.length === 0 ? [] : [` on ${names.join(', ')}`])];
}

const DISCONNECTED: Record<string, string> = {
  code_reused: ': its sign-in code was used twice',
  refresh_reused: ': a refresh token it had replaced was used again',
};

function plural(count: number, one: string, many = `${one}s`): string {
  return `${count} ${count === 1 ? one : many}`;
}

function secrets(facts: Facts): Part[] {
  const [entry, mine] = asPersonal(facts.entry);
  const referred = (entry: AuditEntry) => text(entry.metadata.through) !== null;
  if (facts.count === 1) return [...place(entry), ...(facts.batch.some(referred) ? [' through a reference'] : []), ...mine];
  const held = new Set(facts.batch.filter(referred).map((other) => `${other.project}/${other.environment}/${other.key}`)).size;
  return [
    ...environmentOf(entry),
    ': ',
    plural(facts.count, 'secret'),
    ...(held === 0 ? [] : [`, ${held} through ${held === 1 ? 'a reference' : 'references'}`]),
    ...mine,
  ];
}

function keysIn(entry: AuditEntry, keys: string[]): Part[] {
  const [here, mine] = asPersonal(entry);
  if (keys.length === 0) return [...environmentOf(here), ...mine];
  const named = keys.length > 3 ? plural(keys.length, 'key') : keys.length === 1 ? keys[0]! : `${keys.slice(0, -1).join(', ')} and ${keys.at(-1)!}`;
  return [named, ' in ', ...environmentOf(here), ...mine];
}

const sameFolder = ({ entry }: Facts) => entry.metadata.folder === entry.metadata.to;

function intoFolder(folder: unknown): Part[] {
  return [text(folder) === null ? ' out of its folder' : ` to the folder ${text(folder)}`];
}

const READ_VERBS: Record<string, string> = {
  reveal: 'revealed',
  run: 'ran',
  compare: 'compared',
  copy: 'copied',
  use: 'used',
  expose: 'was given',
};

type Written = 'reference' | 'restore' | 'add' | 'own' | 'mark' | 'change' | 'reset' | 'archive' | 'unarchive' | 'move';

function written({ metadata: line }: AuditEntry): Written {
  if (text(line.refers) !== null) return 'reference';
  if (number(line.restored) !== null) return 'restore';
  if (text(line.was) !== null && number(line.kept) !== null) return 'mark';
  if (number(line.version) !== null) return line.made === true ? 'add' : text(line.source) !== null ? 'own' : 'change';
  if (line.reset === true) return 'reset';
  if (typeof line.archived === 'boolean') return line.archived ? 'archive' : 'unarchive';
  return 'folder' in line ? 'move' : 'change';
}

const WRITTEN: Record<Written, string> = {
  reference: 'made',
  restore: 'restored',
  add: 'added',
  own: 'gave a value of its own to',
  mark: 'marked',
  change: 'changed',
  reset: 'reset',
  archive: 'archived',
  unarchive: 'brought back',
  move: 'moved',
};

function nature(entry: AuditEntry): Part[] {
  return entry.metadata.nature === 'plain' ? [', as a plain value, no secret'] : entry.metadata.nature === 'sensitive' ? [', as a sensitive value, shown to nobody'] : [];
}

function placeWhat(kind: 'project' | 'environment') {
  return ({ entry }: Facts): Part[] => {
    if (kind === 'project') return ['project ', ...place({ ...entry, environment: null, key: null })];
    const of = text(entry.metadata.personal);
    if (of !== null && entry.project !== null) return ['a personal config of ', { place: `${entry.project}/${of}` }];
    if (entry.metadata.personal === true) return [`a personal config, ${text(entry.metadata.path) ?? ''}`];
    return ['environment ', ...environmentOf(entry)];
  };
}

function updated(kind: 'project' | 'environment'): Template {
  const renamed = ({ metadata }: AuditEntry) => text(metadata.from) !== null && metadata.from !== metadata.slug;
  return {
    did: ({ entry }) => (renamed(entry) ? 'renamed' : 'changed'),
    what: placeWhat(kind),
    then: ({ entry }) => (renamed(entry) ? [`, was ${text(entry.metadata.from)}`] : []),
  };
}

const plainly = (kind: 'project' | 'environment', did: string): Template => ({ did, what: placeWhat(kind) });

function created(kind: 'project' | 'environment'): Template {
  return {
    ...plainly(kind, 'created'),
    then: ({ entry }) =>
      text(entry.metadata.inherits) !== null
        ? [`, inheriting from ${text(entry.metadata.inherits)}`]
        : text(entry.metadata.from) === null ? [] : [`, a copy of ${text(entry.metadata.from)}`],
  };
}

const changesOf = ({ metadata }: AuditEntry) => (Array.isArray(metadata.changes) ? metadata.changes.map(record) : []);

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
    const [first] = changesOf(entry);
    if (first === undefined) return [];
    return [
      ...(first.role === null ? [] : [
        ...(text(first.was) === null ? [] : [`, was ${text(first.was)}`]),
        ...(text(first.expiresAt) === null ? [] : [`, until ${text(first.expiresAt)!.slice(0, 10)}`]),
      ]),
      ...others(entry),
      ...(entry.metadata.admitted === 'member.add' ? [', added to coffre with it'] : entry.metadata.admitted === 'member.restore' ? [', brought back with it'] : []),
    ];
  },
  unchanged: ({ entry }) => changesOf(entry).length === 0,
};

function others(entry: AuditEntry): Part[] {
  const [first, ...rest] = changesOf(entry);
  if (first === undefined || rest.length === 0) return [];
  const same = rest.every((line) => (['role', 'was', 'expiresAt'] as const).every((field) => text(line[field]) === text(first[field])));
  return [same ? `, and on ${plural(rest.length, 'other place')}` : `, and ${plural(rest.length, 'other change')}`];
}

const REVOKED: Record<string, string> = {
  personal: 'revoked a personal token of',
  service: 'revoked a bearer token of',
  handle: 'ended a handle of',
  cli: 'ended a CLI session of',
  browser: 'ended a browser session of',
  mcp: 'disconnected an MCP app of',
};

const labelled = ({ entry }: Facts): Part[] => (text(entry.metadata.label) === null ? [] : [`, “${text(entry.metadata.label)}”`]);

const rekeyed = ({ entry }: Facts) => entry.metadata.reason === 'keys_replaced';

const CI_PROFILES = ['github', 'github-reusable', 'github-reusable-organization', 'gitlab'];

function trusted({ metadata }: AuditEntry): string {
  const profile = text(metadata.profile) ?? 'custom';
  if (CI_PROFILES.includes(profile)) return 'CI runs';
  return profile === 'custom' ? `tokens from ${text(metadata.issuer) ?? 'an issuer'}` : `${profile} workloads`;
}

function frozen({ entry }: Facts): Part[] {
  const target = text(entry.metadata.target);
  if (target === null) return ['workloads'];
  if (target === 'instance') return ['every workload'];
  if (target.startsWith('token:')) return ['the workloads of ', { member: target }];
  return [target.startsWith('binding:') ? 'the workloads of a trust binding of ' : 'a workload session of ', ...subject(entry)];
}

const empty = ({ metadata }: AuditEntry) => Array.isArray(metadata.keys) && metadata.keys.length === 0;

const writeSentence: Template = {
  did: ({ entry, batch }) => {
    if (empty(entry)) return 'wrote to';
    const kinds = new Set(batch.map(written));
    if (batch.length === 1 || (kinds.size === 1 && !kinds.has('reference') && !kinds.has('own'))) return WRITTEN[written(entry)];
    return [...kinds].every((kind) => kind === 'add' || kind === 'change') ? 'wrote' : 'changed';
  },
  what: (facts) => (empty(facts.entry) ? keysIn(facts.entry, []) : [...secrets(facts), ...(facts.batch.length === 1 && written(facts.entry) === 'reference' ? [' a reference'] : [])]),
  then: ({ entry, batch }) => {
    if (empty(entry)) return [];
    const kind = written(entry);
    const folder = entry.metadata.folder;
    if (kind === 'move' && batch.every((other) => written(other) === 'move' && other.metadata.folder === folder)) return intoFolder(folder);
    if (batch.length > 1) return [];
    if (kind === 'restore') return [` to version ${number(entry.metadata.restored)}`, ...(entry.version === null ? [] : [`, now ${entry.version}`])];
    if (kind === 'mark') return [` ${text(entry.metadata.nature) ?? ''}, from ${text(entry.metadata.was) ?? ''}, its value kept`];
    return kind === 'add' || kind === 'change' || kind === 'own' ? [...((entry.version ?? 1) === 1 ? [] : [`, now version ${entry.version}`]), ...nature(entry)] : [];
  },
  unchanged: ({ entry }) => empty(entry),
};

const TEMPLATES: Record<LogAction, Template> = {
  'secret.read': { did: ({ entry }) => READ_VERBS[text(entry.metadata.purpose) ?? 'reveal'] ?? READ_VERBS.reveal!, what: secrets },
  'secret.write': writeSentence,
  'secret.loosen': writeSentence,
  'secret.prune': {
    did: 'pruned older versions of',
    what: ({ entry }) => {
      const [here, mine] = asPersonal(entry);
      return [...place({ ...here, key: text(entry.metadata.key) ?? entry.key }), ...mine];
    },
    then: ({ entry }) => (number(entry.metadata.minVersion) === null ? [] : [`, minimum version now ${number(entry.metadata.minVersion)}`]),
    unchanged: ({ entry }) => number(entry.metadata.from) !== null && number(entry.metadata.from) === number(entry.metadata.minVersion),
  },
  'secret.rename': {
    did: 'renamed',
    what: ({ entry }) => {
      const [here, mine] = asPersonal(entry);
      return [...place({ ...here, key: text(entry.metadata.key) ?? entry.key }), ...(text(entry.metadata.to) === null ? [] : [` to ${text(entry.metadata.to)}`]), ...mine];
    },
    then: ({ entry }) => {
      if (changesOf(entry).some((line) => line.replaced === true)) return [', in place of its reference'];
      const [own, ...rest] = changesOf(entry).map((line) => text(line.environment));
      const forks = new Set(rest.filter((environment) => environment !== null && environment !== own)).size;
      return forks === 0 ? [] : [`, and in ${plural(forks, 'fork')}`];
    },
    unchanged: ({ entry }) => text(entry.metadata.to) === text(entry.metadata.key),
  },
  'secret.refile': { did: 'moved', what: ({ entry }) => keysIn(entry, list(entry.metadata.keys)), then: ({ entry }) => intoFolder(entry.metadata.to), unchanged: sameFolder },
  'reference.break': { did: 'broke', what: ({ entry }) => ['the reference ', ...place(entry)] },
  'missing.dismiss': {
    did: ({ entry }) => (list(entry.metadata.dismissed).length > 0 ? 'dismissed' : list(entry.metadata.restored).length > 0 ? 'restored' : 'set which missing keys are dismissed in'),
    what: ({ entry }) => {
      const dismissed = list(entry.metadata.dismissed);
      const restored = list(entry.metadata.restored);
      if (dismissed.length === 0 && restored.length === 0) return keysIn(entry, []);
      return keysIn(entry, dismissed.length > 0 ? dismissed : restored);
    },
    then: ({ entry }) => {
      const dismissed = list(entry.metadata.dismissed);
      const restored = list(entry.metadata.restored);
      if (dismissed.length === 0) return restored.length === 0 ? [] : [' to the missing keys'];
      return [' as not needed', ...(restored.length === 0 ? [] : [`, and restored ${restored.length > 3 ? plural(restored.length, 'key') : restored.join(', ')} to the missing keys`])];
    },
    unchanged: ({ entry }) => list(entry.metadata.dismissed).length === 0 && list(entry.metadata.restored).length === 0,
  },
  'passkey.confirm': { did: () => 'confirmed', what: () => ['a browser session with a passkey'] },
  'passkey.extend': { did: () => 'extended', what: () => ['a browser session’s passkey confirmation'] },
  'passkey.add': { did: () => 'added', what: () => ['a passkey'] },
  'passkey.remove': { did: () => 'removed', what: () => ['a passkey'] },
  'passkey.rename': { did: () => 'renamed', what: () => ['a passkey'] },
  'passkey.reset': { did: () => 'reset', what: () => ['a member’s passkeys'] },
  'proxy.save': {
    did: ({ entry }) => entry.metadata.definition === null ? 'deleted' : 'saved',
    what: ({ entry }) => [`proxy route ${text(entry.metadata.name) ?? ''}`],
  },
  'project.create': created('project'),
  'project.update': updated('project'),
  'project.archive': plainly('project', 'archived'),
  'project.restore': plainly('project', 'restored'),
  'project.delete': plainly('project', 'deleted'),
  'project.move': { ...plainly('project', 'moved'), then: ({ entry }) => intoFolder(entry.metadata.to), unchanged: ({ entry }) => entry.metadata.from === entry.metadata.to },
  'folder.refile': {
    did: ({ entry }) => (text(entry.metadata.to) === null ? 'emptied' : 'renamed'),
    what: ({ entry }) => [text(entry.metadata.folder) === null ? 'a folder' : `the folder ${text(entry.metadata.folder)}`],
    then: ({ entry }) => [...(text(entry.metadata.to) === null ? [] : [` to ${text(entry.metadata.to)}`]), `, ${plural(list(entry.metadata.projects).length, 'project')}`],
    unchanged: sameFolder,
  },
  'environment.create': created('environment'),
  'environment.update': updated('environment'),
  'environment.archive': plainly('environment', 'archived'),
  'environment.restore': plainly('environment', 'restored'),
  'environment.delete': plainly('environment', 'deleted'),
  'environment.protect': { did: 'protected', what: ({ entry }) => environmentOf(entry) },
  'environment.unprotect': { did: 'unprotected', what: ({ entry }) => environmentOf(entry) },
  'upstream.freeze': { did: 'froze the upstream credential', what: ({ entry }) => [`${text(entry.metadata.upstream) ?? ''} in `, ...environmentOf(entry)] },
  'upstream.thaw': { did: 'unfroze the upstream credential', what: ({ entry }) => [`${text(entry.metadata.upstream) ?? ''} in `, ...environmentOf(entry)] },
  'access.grant': accessSentence,
  'access.revoke': accessSentence,
  'member.add': { did: 'added', what: ({ entry }) => [...subject(entry), ...asRole(entry)] },
  'member.restore': { did: 'brought back', what: ({ entry }) => [...subject(entry), ...asRole(entry)] },
  'member.remove': {
    did: 'removed',
    what: (facts) => subject(facts.entry),
    then: ({ entry }) => (Array.isArray(entry.metadata.revoked) && entry.metadata.revoked.length > 0 ? [`, who held ${plural(entry.metadata.revoked.length, 'grant')}`] : []),
  },
  'member.role': {
    did: 'made',
    what: ({ entry }) => [...subject(entry), ` ${article(roleName(text(entry.metadata.role) ?? 'member') ?? 'Member')}`, ...scoped(entry)],
  },
  'settings.change': {
    did: 'set',
    what: ({ entry }) => ['where people set up service accounts', ...setting(entry.metadata.serviceAccounts).map((words) => `: ${words}`)],
    then: ({ entry }) => setting(entry.metadata.was).map((words) => `, was ${words}`),
  },
  'policy.change': {
    did: ({ entry }) => policyOf(entry).verb,
    what: ({ entry }) => policyOf(entry).what,
  },
  'token.bind': {
    did: (facts) => (rekeyed(facts) ? 'replaced the keys of' : `trusted ${trusted(facts.entry)} to sign in as`),
    what: (facts) => [...(rekeyed(facts) ? [`${plural(Array.isArray(facts.entry.metadata.bindings) ? facts.entry.metadata.bindings.length : 0, 'trust binding')} of `] : []), ...subject(facts.entry)],
    then: (facts) => (rekeyed(facts) ? [] : [...inGitHubEnvironment(facts.entry), ...reaching(facts.entry)]),
  },
  'token.unbind': { did: 'removed a trust binding of', what: (facts) => subject(facts.entry) },
  'enrollment.mint': { did: 'minted an enrollment code for', what: (facts) => subject(facts.entry) },
  'enrollment.promote': { did: 'promoted an enrollment code for', what: (facts) => subject(facts.entry) },
  'workload.freeze': { did: 'froze', what: frozen, then: ({ entry }) => (text(entry.metadata.reason) === null ? [] : [`: ${text(entry.metadata.reason)}`]) },
  'workload.unfreeze': { did: 'unfroze', what: frozen },
  'mcp.connect': { did: 'connected', what: ({ entry }) => app(entry) },
  'mcp.ask': { did: 'was asked by an MCP client for', what: ({ entry }) => tool(entry) },
  'mcp.approve': { did: 'approved', what: ({ entry }) => tool(entry) },
  'mcp.deny': { did: 'turned down', what: ({ entry }) => tool(entry) },
  'mcp.disconnect': {
    did: 'disconnected',
    what: ({ entry }) => [...app(entry), ...(entry.actorType === 'system' && text(entry.metadata.principal) !== null ? [' of ', ...subject(entry)] : [])],
    then: ({ entry }) => [DISCONNECTED[text(entry.metadata.reason) ?? ''] ?? ''],
  },
  'upkeep.expire': { did: 'removed what had lapsed', what: () => [] },
  'vault.adopt': {
    did: ({ entry }) => (entry.metadata.archive == null ? 'started the log' : 'took over the 0.14 database'),
    what: () => [],
    then: ({ entry }) => (number(record(entry.metadata.archive).seq) === null ? [] : [`, its log archived through entry ${number(record(entry.metadata.archive).seq)}`]),
  },

  sign_in: {
    did: ({ entry }) => (entry.metadata.kind === 'cli' ? 'signed in to the CLI' : 'signed in'),
    what: ({ entry }) => (text(entry.metadata.provider) === null ? [] : [`with ${text(entry.metadata.provider)}`]),
    then: ({ entry }) => (entry.metadata.owner === 'made' ? [', made an Owner: the deployment names them one'] : entry.metadata.owner === 'restored' ? [', brought back as an Owner: the deployment names them one'] : []),
  },
  sign_out: { did: 'signed out', what: () => [] },
  'token.create': {
    did: ({ entry }) => (entry.metadata.kind === 'handle' ? 'made a handle' : entry.metadata.kind === 'personal' ? 'made a personal token' : 'issued a bearer token to'),
    what: ({ entry }) => (entry.metadata.kind === 'handle' || entry.metadata.kind === 'personal' ? [] : subject(entry)),
    then: ({ entry }) => reaching(entry),
  },
  'token.revoke': { did: ({ entry }) => REVOKED[text(entry.metadata.kind) ?? ''] ?? 'revoked a token of', what: ({ entry }) => (own(entry) ? ['their own'] : subject(entry)) },
  'device.start': { did: 'was asked for a CLI sign-in', what: () => [], then: labelled },
  'device.approve': { did: 'approved a CLI sign-in', what: () => [], then: labelled },
  'device.deny': { did: 'turned down a CLI sign-in', what: () => [], then: labelled },
  'token.exchange': {
    did: ({ entry }) => (entry.metadata.kind === 'workload' ? 'started a workload session' : 'signed in for a CI run'),
    what: () => [],
  },
  'workload.renew': { did: 'renewed its workload session', what: () => [] },
  'oauth.register': { did: 'registered an MCP client', what: () => [] },
  'mcp.token': {
    did: ({ entry }) => (entry.metadata.grant === 'refresh_token' ? 'refreshed the tokens of' : 'gave its first tokens to'),
    what: ({ entry }) => app(entry),
  },
  'account.link': { did: 'linked', what: ({ entry }) => [`a ${text(entry.metadata.provider) ?? 'sign-in'} account`] },
  'account.unlink': { did: 'unlinked', what: ({ entry }) => [`a ${text(entry.metadata.provider) ?? 'sign-in'} account`] },
};

function roleName(role: string): string | null {
  return isInstanceRole(role) ? INSTANCE_ROLES[role].name : null;
}

function policyOf(entry: AuditEntry): { verb: 'edited' | 'reset' | 'made' | 'deleted'; what: Part[] } {
  const instance = entry.metadata.instance === true;
  const id = text(entry.metadata.role);
  const shipped = id === null ? null : instance ? (isInstanceRole(id) ? INSTANCE_ROLES[id] : null) : isBuiltinRole(id) ? ROLES[id] : null;
  const definition = entry.metadata.definition === null ? null : record(entry.metadata.definition);
  const name = text(definition?.name) ?? text(record(entry.metadata.was).name) ?? shipped?.name ?? id;
  const verb = definition === null
    ? 'deleted'
    : shipped !== null && JSON.stringify(definition) === JSON.stringify(normalDefinition(shipped))
      ? 'reset'
      : entry.metadata.was === null ? 'made' : 'edited';
  return { verb, what: [name === null ? 'a role' : `the ${name} ${instance ? 'instance role' : 'role'}`] };
}

function article(name: string): string {
  return `${/^[AEIOU]/.test(name) ? 'an' : 'a'} ${name}`;
}

function scoped(entry: AuditEntry): Part[] {
  const scope = entry.metadata.scope as { projects?: unknown; environments?: unknown } | null | undefined;
  return scope == null || (scope.projects === 'all' && scope.environments === 'all') ? [] : [', with a scope'];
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

function asRole(entry: AuditEntry): Part[] {
  const role = roleName(text(entry.metadata.role) ?? '');
  return role === null || role === 'Member' ? [] : [` as ${article(role)}`, ...scoped(entry)];
}

const TRIED: Record<LogAction, string> = {
  'secret.read': 'read secrets',
  'secret.write': 'write secrets',
  'secret.loosen': 'make a sensitive value secret in place',
  'secret.prune': 'prune older versions of a key',
  'secret.rename': 'rename a key',
  'secret.refile': 'move keys between folders',
  'reference.break': 'break a reference',
  'missing.dismiss': 'change which missing keys are dismissed',
  'passkey.confirm': 'confirm a browser session with a passkey',
  'passkey.extend': 'extend a browser session’s passkey confirmation',
  'passkey.add': 'add a passkey',
  'passkey.remove': 'remove a passkey',
  'passkey.rename': 'rename a passkey',
  'passkey.reset': 'reset a member’s passkeys',
  'proxy.save': 'edit a proxy route',
  'project.create': 'create a project',
  'project.update': 'change a project',
  'project.archive': 'archive a project',
  'project.restore': 'restore a project',
  'project.move': 'move a project between folders',
  'project.delete': 'delete a project',
  'folder.refile': 'change a folder',
  'environment.create': 'create an environment',
  'environment.update': 'change an environment',
  'environment.archive': 'archive an environment',
  'environment.restore': 'restore an environment',
  'environment.delete': 'delete an environment',
  'environment.protect': 'protect an environment',
  'environment.unprotect': 'unprotect an environment',
  'upstream.freeze': 'freeze an upstream credential',
  'upstream.thaw': 'unfreeze an upstream credential',
  'member.add': 'change a membership',
  'member.restore': 'change a membership',
  'member.role': "change a member's instance role",
  'member.remove': 'remove a member',
  'access.grant': 'change access',
  'access.revoke': 'take away access',
  'policy.change': 'change a role',
  'settings.change': 'change where people set up service accounts',
  sign_in: 'sign in',
  sign_out: 'sign out',
  'token.create': 'issue a credential',
  'token.revoke': 'end a credential',
  'account.link': 'link a sign-in account',
  'account.unlink': 'unlink a sign-in account',
  'device.start': 'start a CLI sign-in',
  'device.approve': 'approve a CLI sign-in',
  'device.deny': 'turn down a CLI sign-in',
  'token.exchange': 'start a session from a CI run or a workload',
  'workload.renew': 'renew a workload session',
  'token.bind': 'change a trust binding',
  'token.unbind': 'remove a trust binding',
  'enrollment.mint': 'mint an enrollment code',
  'enrollment.promote': 'promote an enrollment code',
  'workload.freeze': 'freeze workloads',
  'workload.unfreeze': 'unfreeze workloads',
  'mcp.connect': 'connect an MCP client',
  'mcp.token': 'get tokens for an MCP client',
  'mcp.disconnect': 'disconnect an MCP client',
  'oauth.register': 'register an MCP client',
  'mcp.ask': 'ask for a change through MCP',
  'mcp.approve': 'approve a change asked through MCP',
  'mcp.deny': 'turn down a change asked through MCP',
  'upkeep.expire': 'remove what had lapsed',
  'vault.adopt': 'take over the database',
};

function refusal(entry: AuditEntry): Part[] {
  const kind = Object.hasOwn(TRIED, entry.action) ? TRIED[entry.action as LogAction] : entry.action;
  const at = entry.project === null ? [] : [' at ', { place: [entry.project, entry.environment].filter((part) => part !== null).join('/') }];
  const why = entry.action === 'secret.prune' && entry.reason === 'looser' ? 'minimum version cannot be lowered' : reasonInWords(entry.reason);
  return ['tried to ', kind, ...at, `: ${why}`];
}

const REASONS: Record<string, string> = {
  no_grant: 'no grant',
  bulk_limit: 'bulk limit',
  stand_ins: 'people get placeholders',
  sensitive: 'the value is sensitive',
  looser: 'making it visible takes a new value',
  not_owner: 'only an Owner of the project does it in place',
  reference_not_owner: 'only an Owner of the source project can reference a sensitive value across projects',
  inherited: 'it is inherited',
  expired: 'grant expired',
  removed: 'removed from coffre',
  not_a_member: 'not a member',
  not_registered: 'not invited',
  tampered: 'their record was tampered with',
  bad_claim: 'the key did not match the secret',
  deleted: 'the place was deleted',
  not_allowed: 'not allowed',
  root_admin: 'root admins are set by the deployment',
  last_owner: 'they are the last Owner of the whole instance',
  requires_instance_admin: 'requires an admin or owner of the whole instance',
  requires_instance_owner: 'requires an instance owner',
  own_role: 'nobody changes their own role',
  own_grant: 'nobody grants themselves a role',
  service_cannot_hold_role: 'service accounts hold project grants only',
  not_service_manager: 'they hold less than the service account, or than they gave it',
  unknown_environment: 'no such environment',
  unknown_secret: 'no such secret',
  no_value: 'it holds no value',
  unknown_project: 'no such project',
  not_archived: 'it was not archived',
  referenced: 'references read it',
  kms_unavailable: 'KMS did not answer',
  wrong_kek: "the vault's key is not the one that wrapped the data",
  person_denied: 'they said no',
  too_many_connections: 'too many connected apps',
  unknown_connection: 'no such connected app',
  not_yours: "it was someone else's",
  too_many_approvals: 'too many changes waiting for approval',
  request_state: 'its retry did not match its call',
  changed: 'the change was not the one shown',
  replaced: 'what it replaces changed since it was shown',
  unconfirmed: 'what it replaces could not be read',
  disconnected: 'the app was disconnected',
  personal_token: 'only its person can, signed in as themselves',
  beyond_holder: 'more than they hold',
  role_granted: 'grants still name it',
};

const MISSING: Record<string, string> = {
  secret_read: 'no grant to read it',
  secret_write: 'no grant to write',
  secret_archive: 'no grant to archive',
  audit_read: 'no grant to read the audit log',
  environment_manage: 'no grant to manage environments',
  grant_manage: 'no grant to manage access',
  project_manage: 'no grant to manage the project',
};

export function reasonInWords(reason: string | null): string {
  if (reason === null) return 'refused';
  if (reason.startsWith('missing_')) return MISSING[reason.slice('missing_'.length)] ?? 'no grant';
  return REASONS[reason] ?? reason.replace(/_/g, ' ');
}

const LEAD = ['secret.write', 'secret.loosen', 'secret.read'];

export function leadOf(batch: AuditEntry[]): AuditEntry {
  for (const action of LEAD) {
    const found = batch.find((entry) => entry.action === action);
    if (found !== undefined) return found;
  }
  return batch[0]!;
}

export function perSecret<T extends AuditEntry>(entry: T): T[] {
  const listed = entry.metadata.keys;
  const released = entry.secrets ?? [{ key: entry.key, version: entry.version }];
  if (!['secret.read', 'secret.write', 'secret.loosen'].includes(entry.action) || !Array.isArray(listed) || released.length === 0 || listed.length !== released.length) return [entry];
  return released.map(({ key, version }, i) => {
    const own = listed[i];
    return {
      ...entry,
      key,
      version,
      secrets: null,
      metadata: { ...entry.metadata, keys: undefined, ...(typeof own === 'object' && own !== null && !Array.isArray(own) ? own : {}) },
    };
  });
}

export function describe(batch: AuditEntry[]): Sentence {
  const actions = [...new Set([leadOf(batch).action, ...batch.map((entry) => entry.action)])];
  const said = actions.map((action) => describeAction(batch.filter((entry) => entry.action === action)));
  return { parts: said.flatMap((one, i) => (i === 0 ? one.parts : ['; ', ...one.parts])), refused: said.every((one) => one.refused) };
}

function describeAction(batch: AuditEntry[]): Sentence {
  const lead = perSecret(batch[0]!)[0]!;
  const same = batch.flatMap(perSecret);
  const allowed = same.filter((other) => other.decision !== 'deny');
  const denied = same.filter((other) => other.decision === 'deny');
  const refused = allowed.length === 0;
  if (refused) return { parts: refusal(lead), refused };
  const entry = allowed[0]!;
  const facts: Facts = { entry, batch: allowed, count: new Set(allowed.map((other) => `${other.project}/${other.environment}/${other.key}`)).size };
  const template = Object.hasOwn(TEMPLATES, entry.action) ? TEMPLATES[entry.action as LogAction] : undefined;
  if (template === undefined) return { parts: [entry.action, ' ', ...place(entry)], refused };
  const what = template.what(facts);
  const gap = what.length === 0 ? [] : [' '];
  const partly = denied.length === 0 ? [] : [`, ${denied.length} refused: ${reasonInWords(denied[0]!.reason)}`];
  const unchanged = entry.metadata.unchanged === true || template.unchanged?.(facts) === true ? [', unchanged'] : [];
  const approved = text(entry.metadata.via) === null ? [] : [', approved through MCP'];
  return { parts: [typeof template.did === 'string' ? template.did : template.did(facts), ...gap, ...what, ...(template.then?.(facts) ?? []), ...unchanged, ...approved, ...partly], refused };
}

export function who(entry: Pick<AuditEntry, 'actorType' | 'actorId'>): string | { member: string } {
  if (entry.actorType === 'user') return { member: `user:${entry.actorId}` };
  if (entry.actorType === 'service') return { member: `token:${entry.actorId}` };
  return SYSTEM[entry.actorId] ?? entry.actorId;
}

const SYSTEM: Record<string, string> = {
  scheduler: 'the scheduler',
  cron: 'the scheduler',
  vault: 'the vault',
  app: 'coffre',
  'coffre-key-rotation': 'coffre',
};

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
    .map((part) =>
      typeof part === 'string' ? part : 'place' in part ? part.place : part.member.startsWith('user:') ? part.member.slice(5) : shownMember(part.member),
    )
    .join('');
}

export function runLabel(run: { claims: Record<string, string | number> } | null): string | null {
  if (run === null) return null;
  const { claims } = run;
  const text = (name: string) => (typeof claims[name] === 'string' || typeof claims[name] === 'number' ? String(claims[name]) : null);
  const at = text('sha') === null ? '' : ` at ${text('sha')!.slice(0, 7)}`;
  if (text('repository') !== null && text('run_id') !== null) return `${text('repository')} run ${text('run_id')}${at}`;
  if (text('project_path') !== null && text('pipeline_id') !== null) return `${text('project_path')} pipeline ${text('pipeline_id')}${at}`;
  return text('sub') === null ? 'a CI run' : `CI run ${text('sub')}`;
}
