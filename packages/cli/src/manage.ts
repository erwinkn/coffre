import { openSync, closeSync, writeSync, rmSync } from 'node:fs';

import { CoffreError, serviceName, shownMember, type CoffreClient, type Deletion, type RoleView, type RouteInput } from '@coffre/client';
import { INSTANCE_ROLES, isInstanceRole, MAX_PERSONAL_TOKEN_MINUTES, PROJECT_ONLY_PERMISSIONS, scopeInWords, unscoped, type Filter, type InstanceRole, type Scope } from '@coffre/core/access';
import { asUserPrincipalId, type PrincipalId } from '@coffre/core/brands';

import { errorCode } from './boundary.ts';
import { ENVIRONMENT, PROJECT, SECRET, place, secret } from './environments.ts';
import { apply, flag, json, many, text, UsageError, type Values } from './flags.ts';
import { CheckFailed, command, type Io } from './registry.ts';
import { describeRemoval, reaches, scopeFrom, serviceMember } from './trust.ts';

export { CheckFailed, UsageError, type Io };

export const shownUser = (member: string): string => shownMember(member).replace(/^user:/, '');
export const plural = (count: number, word: string): string => `${count} ${word}${count === 1 ? '' : 's'}`;
const day = (iso: string | null) => (iso === null ? 'never' : iso.slice(0, 10));

export function grantTarget(project: string, name: string, service: boolean, env?: string) {
  if (project === '*') {
    throw new UsageError("grants are on a project or an environment: a person reaches every project by their instance role, `coffre admit <email> --role <role>`");
  }
  return { scope: env === undefined ? project : `${project}/${env}`, who: memberOf(name, service) };
}

export function roleInWords(member: { instanceRole: InstanceRole; scope: Scope | null }): string {
  const known: { name: string } | undefined = INSTANCE_ROLES[member.instanceRole];
  if (known === undefined) return String(member.instanceRole);
  const { name } = known;
  return member.scope === null || unscoped(member.scope) ? name : `${name}, ${scopeInWords(member.scope)}`;
}

export const projects = command({ flags: json, args: [], async run(_values, _args, connect, io) {
  const { projects: list } = await connect().projects.list();
  io.grouped(list, (project, indent) => {
    io.line(`${indent}${project.slug}${project.archivedAt === null ? '' : ' (archived)'}`);
    for (const environment of project.environments) {
      if (environment.details?.archivedAt) continue;
      const count = environment.details?.secretCount;
      io.line(`${indent}  ${environment.slug.padEnd(16)} ${count == null ? '' : `${count} secrets`}${environment.protected === true ? '  protected' : ''}`);
    }
  });
} });

const undo = { undo: flag } as const;
const naming = { name: text } as const;
const renaming = { ...naming, slug: text };

function nameIgnored(values: { name?: string }, what: 'project' | 'environment', io: Io): void {
  if (values.name !== undefined) io.err.write(`coffre: --name is ignored: ${what === 'project' ? 'a' : 'an'} ${what} goes by its slug\n`);
}

const isThere = (error: unknown) => error instanceof CoffreError && error.status === 409 && error.reason === 'exists';

function createPlace(kind: 'project' | 'environment') {
  return command({ flags: naming, args: [kind === 'project' ? PROJECT : ENVIRONMENT], auth: 'create', async run(values, [path], connect, io) {
    const { project, environment } = place(path, kind === 'environment');
    nameIgnored(values, kind, io);
    const api = connect();
    const creating = environment === undefined ? api.projects.create(path, { name: project }) : api.environments.create(path, { name: environment });
    const created = await creating.then(({ created }) => created, (error: unknown) => {
      if (isThere(error)) return false;
      throw error;
    });
    io.out.write(created ? `created ${path}\n` : `${path} exists already: nothing changed\n`);
  } });
}

export const projectsCreate = createPlace('project');
export const environmentsCreate = createPlace('environment');

export const fork = command({ flags: { ...naming, reference: flag, inherit: flag }, args: [ENVIRONMENT, '<new-environment>'], auth: 'create', async run(values, [source, slug], connect, io) {
  const { project, environment: from } = place(source, true);
  if (slug.includes('/')) throw new UsageError(`name the new environment alone, as in staging, not "${slug}": it goes in ${project}`);
  if (values.reference && values.inherit) throw new UsageError('--reference or --inherit, not both: a fork holds references to its parent, or inherits from it');
  nameIgnored(values, 'environment', io);
  const api = connect();
  if (values.inherit && (await api.secrets.list(`${project}/${from}`)).parents === undefined) {
    throw new UsageError('this instance is older than forks that inherit (coffre 0.7): it would copy instead. Upgrade it, or fork without --inherit');
  }
  const made = await api.environments.create(`${project}/${slug}`, {
    name: slug,
    from,
    ...(values.reference ? { references: true } : {}),
    ...(values.inherit ? { inherit: true } : {}),
  }).catch((error: unknown) => {
    throw isThere(error) ? new Error(`${project}/${slug} is there already: a fork makes a new environment. Nothing was copied`) : error;
  });
  if (values.inherit) {
    if (made.forked?.inherits !== true) {
      throw new UsageError(`${project}/${made.environment.slug} was ${made.created ? 'made' : 'there already'}, but does not inherit from ${project}/${from}: check it with \`coffre list ${project}/${made.environment.slug}\``);
    }
    io.line(`created ${project}/${made.environment.slug}, inheriting ${project}/${from}: nothing copied`);
    io.line(`  it reads ${from}'s keys as they change, but for those it sets or removes; its readers need read on ${from} for those`);
    return;
  }
  const { keys = 0, references = 0, copied = [] } = made.forked ?? {};
  const what = values.reference
    ? `${plural(references, 'reference')}${copied.length === 0 ? '' : `, and ${copied.length} copied: ${copied.join(', ')}, whose source you read only through ${from}`}`
    : 'values copied, no history';
  io.line(`${made.created ? 'created' : 'filled'} ${project}/${made.environment.slug} from ${project}/${from}: ${plural(keys, 'key')}, ${what}`);
  if (values.reference && references > 0) io.line(`  whoever reads ${project}/${made.environment.slug} reads those values through them, as they change`);
} });

export const personal = command({ flags: json, args: [PROJECT], async run(_values, [target], connect, io) {
  const { project } = place(target, false);
  const { configs } = await connect().environments.personal(project);
  io.table(configs, (config) => {
    const keys = config.keys.length === 0 ? 'no keys' : config.keys.join(', ');
    return `${project}/${config.of}@${shownUser(config.owner)}\t${project}/${config.slug}${config.archived ? '\t(archived)' : ''}\n  ${keys}`;
  }, `no personal config in ${project}`);
} });

function renamePlace(kind: 'project' | 'environment') {
  const isEnv = kind === 'environment';
  return command({ flags: renaming, args: [isEnv ? ENVIRONMENT : PROJECT], async run(values, [target], connect, io) {
    const { project, environment } = place(target, isEnv);
    nameIgnored(values, kind, io);
    if (values.slug === undefined) {
      if (values.name !== undefined) return;
      throw new UsageError('give it a new --slug');
    }
    const patch = { slug: values.slug };
    if (environment === undefined) {
      const { project: now } = await connect().projects.update(project, patch);
      io.line(`${project} is now ${now.slug}`);
      return;
    }
    const { environment: now } = await connect().environments.update(target, patch);
    io.line(`${project}/${environment} is now ${project}/${now.slug}`);
    if (now.slug !== environment) io.line(`  instance roles scoped to ${environment} no longer reach it; those scoped to ${now.slug} do`);
  } });
}

export const projectsRename = renamePlace('project');
export const environmentsRename = renamePlace('environment');

function archive(kind: 'projects' | 'environments' | 'secrets', name: string) {
  return (archived: boolean) => command({ flags: {}, args: [name], async run(_values, [path], connect, io) {
    if (kind === 'secrets') secret(path);
    else place(path, kind === 'environments');
    await connect()[kind].update(path, { archived });
    const prefix = kind === 'secrets' ? '' : `${kind} `;
    io.out.write(archived ? `archived ${path}: \`coffre ${prefix}unarchive ${path}\` brings it back\n` : `unarchived ${path}\n`);
  } });
}

export const projectsArchive = archive('projects', PROJECT);
export const environmentsArchive = archive('environments', ENVIRONMENT);
export const archiveSecret = archive('secrets', SECRET);

export const placeDelete = (environment: boolean) => command({ flags: apply, args: [environment ? ENVIRONMENT : PROJECT], async run(values, [path], connect, io) {
  place(path, environment);
  const places = connect()[environment ? 'environments' : 'projects'];
  const { deletion } = await (values.apply ? places.delete(path) : places.previewDelete(path));
  io.out.write(describeDeletion(deletion, values.apply));
} });

export function describeDeletion(deletion: Deletion, done: boolean): string {
  const { path, tombstone, environments, keys, versions, grants, stranded } = deletion;
  const where = environments.length === 0 ? '' : `, in ${environments.join(', ')}`;
  const revoked = grants.map((grant) => `${shownMember(grant.member)} (${grant.role} on ${grant.place})`);
  const lines = [
    done ? `deleted ${path}, for good:` : `would delete ${path}, for good:`,
    `  erased: ${plural(versions, 'version')}${where}`,
    `  revoked: ${plural(grants.length, 'grant')}${revoked.length === 0 ? '' : `, ${revoked.join(', ')}`}`,
    ...(deletion.references.length === 0
      ? []
      : [`  ended: ${plural(deletion.references.length, 'reference')}, ${deletion.references.map((reference) => `${reference.holder} → ${reference.source}`).join(', ')}`]),
    `  kept, names only: ${tombstone} and its ${plural(keys, 'key')}, for the audit log`,
    `  ${path.split('/').at(-1)} ${done ? 'is' : 'would be'} free to use again`,
  ];
  for (const member of stranded) {
    const offboard = member.startsWith('token:') ? `coffre offboard ${serviceName(member)} --service` : `coffre offboard ${member.slice('user:'.length)}`;
    lines.push(`  ${shownMember(member)} ${done ? 'holds' : 'would hold'} nothing anywhere: \`${offboard}\` removes them`);
  }
  if (!done) lines.push('Backups taken before the deletion still hold the encrypted values.', 'Nothing changed. Re-run with --apply to delete it.');
  return `${lines.join('\n')}\n`;
}

export const renameSecret = command({ flags: {}, args: [SECRET, '<NEW_KEY>'], async run(_values, [raw, next], connect, io) {
  const path = secret(raw);
  const { key } = await connect().secrets.rename(path, next);
  io.line(`${path} is now ${path.slice(0, path.lastIndexOf('/'))}/${key}, its versions with it`);
} });

export const resetSecret = command({ flags: undo, args: [SECRET], async run(values, [target], connect, io) {
  const path = secret(target);
  await connect().secrets.inherit(path, !values.undo);
  io.out.write(values.undo
    ? `${path} overrides its parent again, with the value it had\n`
    : `${path} reads its parent's value again; its own is kept: \`coffre reset ${path} --undo\` serves it again\n`);
} });

export const removeSecret = command({ flags: undo, args: [SECRET], async run(values, [target], connect, io) {
  const path = secret(target);
  const environment = path.slice(0, path.lastIndexOf('/'));
  const key = path.slice(path.lastIndexOf('/') + 1);
  const api = connect();
  const { parents } = await api.secrets.list(environment);
  if (parents === undefined || parents.length === 0) {
    throw new UsageError(`${environment} inherits from no environment: \`coffre archive ${path}\` takes a key out of it`);
  }
  const { keys } = await api.environments.dismiss(environment, { [key]: values.undo ? null : true });
  if (keys[key] === 'unchanged') {
    io.line(`${path} was ${values.undo ? 'not removed' : 'removed'} already`);
    return;
  }
  io.out.write(values.undo
    ? `${environment} inherits ${key} again, unless it holds its own\n`
    : `${environment} does without its parent's ${key}: \`coffre remove ${path} --undo\` inherits it again\n`);
} });

export const references = command({ flags: json, args: ['<project>[/<environment>[/<KEY>]]'], async run(_values, [target], connect, io) {
  const { references: list } = await connect().references.list(target);
  io.table(list, (reference) => {
    const state = reference.state === 'live' ? '' : `  (${reference.state.replace('_', ' ')})`;
    const lines = [`${reference.holder} → ${reference.source}${state}`];
    if (reference.createdBy !== null && reference.createdAt !== null) lines.push(`  made by ${shownUser(reference.createdBy)} on ${reference.createdAt.slice(0, 10)}`);
    if (reference.readers !== null) lines.push(`  read through by ${reference.readers.length === 0 ? 'no one by a grant' : reference.readers.map(shownUser).join(', ')}`);
    return lines.join('\n');
  }, `no reference into or out of ${target}`);
} });

export const referencesBreak = command({ flags: apply, args: [SECRET], async run(values, [target], connect, io) {
  const path = secret(target);
  const api = connect();
  if (!values.apply) {
    const reference = (await api.references.list(path)).references.find((each) => each.holder === path);
    if (reference === undefined) {
      io.line(`${path} is no reference you can see`);
      return;
    }
    const readers = reference.readers === null ? 'whoever reads its environment' : reference.readers.map(shownUser).join(', ') || 'no one by a grant';
    const made = reference.createdBy === null || reference.createdAt === null ? '' : `, made by ${shownUser(reference.createdBy)} on ${reference.createdAt.slice(0, 10)}`;
    io.line(`${path} reads ${reference.source}${made}\nbreaking it stops ${readers} reading it there, and a run of its environment refuses until ${path.split('/')[2]} gets a value\nNothing changed. Re-run with --apply to break it.`);
    return;
  }
  const { reference } = await api.references.break(path);
  io.line(`broke ${reference.holder}: it no longer reads ${reference.source}`);
} });

export const missing = command({ flags: { ...json, dismissed: flag, check: flag }, args: [ENVIRONMENT], auth: 'read', async run(values, [path], connect, io) {
  if (values.check && values.dismissed) throw new UsageError('--check fails on the missing keys, --dismissed lists the others: one or the other');
  place(path, true);
  const { missing, dismissed } = await connect().environments.missing(path);
  const hint = `\`coffre set ${path}/<KEY>\` adds one; \`coffre missing dismiss ${path}/<KEY>\`, or --all, says it is not needed`;
  const item = (key: { key: string; in: string[] }) => `${key.key.padEnd(28)} in ${key.in.join(', ')}`;
  if (values.dismissed) return io.table(dismissed, (key) => `${item(key)}; dismissed by ${key.dismissedBy} on ${key.dismissedAt.slice(0, 10)}`, `nothing dismissed in ${path}`);
  io.table(missing, item, () => `${path} has every key of its sibling environments${dismissed.length === 0 ? '' : `, but ${dismissed.length} dismissed: --dismissed lists them`}`);
  if (missing.length === 0) return;
  if (values.check) throw new CheckFailed(`${path} lacks ${missing.length === 1 ? 'a key' : `${missing.length} keys`} its sibling environments have: ${hint}`);
  if (!values.json) io.line(`\n${hint}`);
} });

export const missingDismiss = (dismiss: boolean) => command({ flags: dismiss ? { all: flag } : {}, args: ['<project>/<environment>[/<KEY>]'], async run(values, [raw], connect, io) {
  const parts = raw.split('/');
  const all = 'all' in values && values.all === true;
  if (parts.length !== (all ? 2 : 3) || parts.some((part) => part === '')) {
    throw new UsageError(all ? `--all takes <project>/<environment>, not "${raw}"` : `expected <project>/<environment>/<KEY>, not "${raw}"`);
  }
  const path = parts.slice(0, 2).join('/');
  const api = connect();
  const keys = all ? (await api.environments.missing(path)).missing.map((key) => key.key) : parts.slice(2);
  if (keys.length === 0) {
    io.line(`nothing missing from ${path} to dismiss`);
    return;
  }
  const { keys: outcomes } = await api.environments.dismiss(path, Object.fromEntries(keys.map((key) => [key, dismiss ? true : null])));
  for (const key of keys) {
    const outcome = outcomes[key];
    io.out.write(outcome === 'unchanged' ? `${key} was ${dismiss ? 'dismissed' : 'not dismissed'} already\n` : `${outcome} ${key} in ${path}\n`);
  }
} });

export const version = command({ flags: json, args: [ENVIRONMENT], run(_flags, [path], connect) {
  place(path, true);
  return connect().environments.version(path);
}, render: (result) => result.version });

export const move = command({ flags: { none: flag }, args: { min: 1, names: ['<project> | <project>/<environment>/<KEY>', '<folder>'] }, async run(values, [target, given], connect, io) {
  if (values.none === (given !== undefined)) throw new UsageError(values.none ? 'a folder, or --none, not both' : 'name a folder, or --none for out of its folder');
  const folder = given ?? null;
  const api = connect();
  if (target.includes('/')) await api.secrets.update(secret(target), { folder });
  else await api.projects.update(place(target, false).project, { folder });
  io.out.write(folder === null ? `${target} is in no folder now\n` : `${target} is in ${folder}/ now\n`);
} });

function folderScope(environment: string | null, ...names: string[]) {
  if (environment !== null) place(environment, true);
  for (const name of names) {
    if (name.includes('/')) {
      throw new UsageError(`a folder's name has no /, so "${name}" is none: an environment's key folders are \`coffre folders <project>/<environment> …\``);
    }
  }
  return environment;
}

async function foldersIn(api: CoffreClient, environment: string | null): Promise<{ folder: string; items: string[] }[]> {
  const filed = environment === null
    ? (await api.projects.list()).projects.map((project) => ({ name: project.slug, folder: project.folder }))
    : (await api.secrets.list(environment)).keys.map((key) => ({ name: key.key, folder: key.folder }));
  const grouped = new Map<string, string[]>();
  for (const { name, folder } of filed) if (folder !== null) grouped.set(folder, [...(grouped.get(folder) ?? []), name]);
  return [...grouped].sort(([a], [b]) => a.localeCompare(b)).map(([folder, items]) => ({ folder, items }));
}

export const folders = command({ flags: json, args: { min: 0, names: [ENVIRONMENT] }, async run(values, positionals, connect, io) {
  const environment = folderScope(positionals[0] ?? null);
  const listed = await foldersIn(connect(), environment);
  if (values.json) return io.asJson(listed.map(({ folder, items }) => (environment === null ? { folder, projects: items } : { folder, keys: items })));
  if (listed.length === 0) {
    io.out.write(environment === null
      ? 'No project is in a folder. `coffre move <project> <folder>` files one, and makes the folder.\n'
      : `No key of ${environment} is in a folder. \`coffre move ${environment}/<KEY> <folder>\` files one, and makes the folder.\n`);
    return;
  }
  const width = Math.max(...listed.map(({ folder }) => folder.length)) + 1;
  for (const { folder, items } of listed) io.line(`${`${folder}/`.padEnd(width)}  ${items.join(', ')}`);
} });

export const foldersRename = command({ flags: {}, args: { min: 2, names: [ENVIRONMENT, '<folder>', '<new-folder>'] }, async run(_values, positionals, connect, io) {
  const [first, second, third] = positionals;
  const folder = third === undefined ? first : second;
  const name = third ?? second;
  const environment = folderScope(third === undefined ? null : first, folder, name);
  const api = connect();
  const { moved } = environment === null ? await api.folders.rename(folder, name) : await api.folders.renameKeys(environment, folder, name);
  io.line(`${folder}/ is ${name}/ now${environment === null ? '' : ` in ${environment}`}: ${moved.join(', ')}`);
} });

export const foldersRemove = command({ flags: apply, args: { min: 1, names: [ENVIRONMENT, '<folder>'] }, async run(values, positionals, connect, io) {
  const [first, second] = positionals;
  const folder = second ?? first;
  const environment = folderScope(second === undefined ? null : first, folder);
  const api = connect();
  const items = (await foldersIn(api, environment)).find((each) => each.folder === folder)?.items ?? [];
  const what = environment === null ? 'project' : 'key';
  if (items.length > 1 && !values.apply) {
    io.line(`would take ${items.length} ${what}s out of ${folder}/${environment === null ? '' : ` in ${environment}`}: ${items.join(', ')}. Each stays where it is, in no folder.\nNothing changed. Re-run with --apply to remove it.`);
    return;
  }
  const { moved } = environment === null ? await api.folders.remove(folder) : await api.folders.removeKeys(environment, folder);
  io.line(`${moved.join(', ')} ${moved.length === 1 ? 'is' : 'are'} in no folder now; ${folder}/ is gone`);
} });

const SERVICE = /^(?:service|token):/;

export function memberOf(name: string, service: boolean): PrincipalId {
  if (service || SERVICE.test(name)) return serviceMember(name);
  return asUserPrincipalId(name.startsWith('user:') ? name : `user:${name}`);
}

function filterOf(values: Values<typeof SCOPE_FLAGS>, what: 'projects' | 'environments'): Filter | undefined {
  const [only, except] = [values[what], values[`except-${what}`]];
  if (only !== undefined && except !== undefined) throw new UsageError(`--${what} or --except-${what}, not both`);
  const list = (raw: string) => raw.split(',').map((name) => name.trim()).filter((name) => name !== '');
  return only !== undefined ? { only: list(only) } : except !== undefined ? { except: list(except) } : undefined;
}

const SCOPE_FLAGS = { projects: text, 'except-projects': text, environments: text, 'except-environments': text } as const;

export const admit = command({ flags: { service: flag, role: text, grant: many, ...SCOPE_FLAGS }, args: ['<principal>'], async run(values, [name], connect, io) {
  const service = values.service || SERVICE.test(name);
  const role = values.role;
  const access = scopeFrom(values.grant, '--grant');
  if (access !== undefined && (!service || role !== undefined)) throw new UsageError('--grant comes with a service account, and no --role: a person is granted once a member, coffre grant');
  if (role !== undefined && !isInstanceRole(role)) throw new UsageError(`no instance role "${role}": member, auditor, developer, admin or owner`);
  const [projects, environments] = [filterOf(values, 'projects'), filterOf(values, 'environments')];
  const scoped = projects !== undefined || environments !== undefined;
  if (scoped && role === undefined) throw new UsageError('a scope goes with a role: add --role');
  if (scoped && service) throw new UsageError('a service account holds project grants only: drop the scope flags, then coffre grant');
  if (service && role !== undefined && role !== 'member') throw new UsageError('a service account holds project grants only: drop --role, then coffre grant');
  const asked = service ? undefined : role;
  const who = memberOf(name, service);
  const result = await connect().members.add(
    who,
    access !== undefined ? { access } : asked === undefined ? {} : { role: asked, ...(scoped ? { scope: { ...(projects && { projects }), ...(environments && { environments }) } } : {}) },
  );
  const as = result.instanceRole === 'member' ? '' : ` as ${roleInWords(result)}`;
  const shown = shownMember(result.member);
  const granted = access === undefined ? '' : `, holding ${Object.entries(access).map(([where, held]) => `${held} on ${where}`).join(', ')}`;
  io.out.write(result.created ? `admitted ${shown}${as}${granted}\n` : `${shown} is a member${as}${asked === undefined && access === undefined ? ' already' : ' now'}${granted}\n`);
  if (service && result.created && access === undefined) {
    const bare = serviceName(who);
    io.out.write(
      `  next: coffre grant <project> ${bare} --role viewer [--env <env>] --service,\n` +
        `        then let its CI sign in by OIDC, coffre trust ${bare} --github … --apply,\n` +
        `        or, for CI without OIDC, give it a bearer token, coffre tokens issue ${bare}\n`,
    );
  }
} });

export const settings = command({ flags: { ...json, ...SCOPE_FLAGS }, args: { min: 0, names: ['service-accounts'] }, async run(values, [target], connect) {
  const api = connect();
  const [projects, environments] = [filterOf(values, 'projects'), filterOf(values, 'environments')];
  if (target === undefined && (projects !== undefined || environments !== undefined)) {
    throw new UsageError('the scope flags set one setting: coffre settings service-accounts --except-environments prod');
  }
  if (target !== undefined && target !== 'service-accounts') throw new UsageError(`no setting "${target}": service-accounts`);
  return target === undefined
    ? api.settings.get()
    : api.settings.set({ serviceAccounts: { ...(projects && { projects }), ...(environments && { environments }) } });
}, render: (result) => `service accounts, set up by anyone who holds access in: ${scopeInWords(result.serviceAccounts)}` });

export const revoke = command({ flags: { env: text, service: flag }, args: [PROJECT, '<principal>'], async run(values, [project, name], connect, io) {
  const { scope, who } = grantTarget(project, name, values.service, values.env);
  const { changes } = await connect().access.set(who, { [scope]: null });
  io.out.write(changes[scope] === 'revoked' ? `revoked ${shownMember(who)}'s grant on ${scope}\n` : `${shownMember(who)} held no grant on ${scope}: nothing changed\n`);
} });

function marks(role: RoleView): string {
  return role.fixed ? '  [fixed]' : !role.builtin ? '  [custom]' : role.edited ? '  [edited]' : '';
}

function column(permissions: readonly string[]): string {
  return permissions.length === 0 ? 'nothing' : permissions.map((permission) => permission.replace(/^secret\./, '')).join(', ');
}

function roleNamed(listed: { roles: RoleView[]; instanceRoles: RoleView[] }, id: string, instance: boolean): RoleView {
  const found = (instance ? listed.instanceRoles : listed.roles).find((role) => role.id === id);
  if (found === undefined) throw new UsageError(`no ${instance ? 'instance ' : ''}role "${id}": \`coffre roles\` lists them`);
  return found;
}

export const roles = command({ flags: { ...json, instance: flag }, args: { min: 0, names: ['<role>'] }, async run(values, [target], connect, io) {
  const listed = await connect().roles.list();
  if (values.json) return io.asJson(target === undefined ? listed : roleNamed(listed, target, values.instance));
  if (target !== undefined) {
    const role = roleNamed(listed, target, values.instance);
    io.line(`${role.id}  ${role.name}${marks(role)}${role.description === '' ? '' : `  ${role.description}`}`);
    const width = Math.max(...role.permissions.map((permission) => permission.length), 0) + 2;
    for (const permission of role.permissions) {
      const wide = PROJECT_ONLY_PERMISSIONS.includes(permission);
      io.line(`  ${permission.padEnd(width)}yes${wide ? '   on the project' : `   protected: ${role.protected.includes(permission) ? 'yes' : 'no'}`}`);
    }
    if (role.permissions.length === 0) io.line('  nothing');
    return;
  }
  const width = Math.max(...[...listed.instanceRoles, ...listed.roles].map((role) => column(role.permissions).length));
  const line = (role: RoleView, project: boolean) => {
    const where = project ? (role.assignableToEnvironment ? 'project or env' : 'project only') : '';
    return `  ${role.id.padEnd(16)} ${(project ? `[${where}]` : '').padEnd(project ? 17 : 0)}${column(role.permissions).padEnd(width)}  protected: ${column(role.protected)}${marks(role)}\n`;
  };
  io.line("Instance roles, a person's across every project in their scope (coffre admit --role):");
  for (const role of listed.instanceRoles) io.out.write(line(role, false));
  io.line('\nProject roles, a grant on a project or an environment (coffre grant --role):');
  for (const role of listed.roles) io.out.write(line(role, true));
  io.line('\nIn a protected environment a person holds the protected column; a service account, the other.');
  if (listed.editable) io.line('You edit them: coffre roles set <role> …, coffre roles reset <role>.');
} });

function permissionsFrom(raw: string, flagName: string): string[] {
  if (raw.trim() === '' || raw.trim() === 'none') return [];
  return [...new Set(raw.split(',').map((word) => word.trim()).filter((word) => word !== '').map((word) => (word.includes('.') ? word : `secret.${word}`)))].map((permission) => {
    if (!/^[a-z]+\.[a-z]+$/.test(permission)) throw new UsageError(`${flagName} takes permissions, as secret.read,secret.use or read,use; not "${permission}"`);
    return permission;
  });
}

type Permissions = RouteInput<'PUT /roles/:role'>['permissions'];
const roleFlags = { name: text, description: text, permissions: text, protected: text, instance: flag, apply: flag } as const;

export const rolesSet = command({ flags: roleFlags, args: ['<role>'], async run(values, [id], connect, io) {
  if (values.name === undefined && values.description === undefined && values.permissions === undefined && values.protected === undefined) {
    throw new UsageError('say what changes: --name, --description, --permissions or --protected');
  }
  const api = connect();
  const listed = await api.roles.list();
  const current = (values.instance ? listed.instanceRoles : listed.roles).find((role) => role.id === id);
  if (current === undefined && values.instance) throw new UsageError(`no instance role "${id}": an Owner makes project roles`);
  const permissions = (values.permissions === undefined ? current?.permissions ?? [] : permissionsFrom(values.permissions, '--permissions')) as Permissions;
  const definition = {
    name: values.name ?? current?.name ?? id,
    description: values.description ?? current?.description ?? '',
    permissions,
    protected: (values.protected === undefined ? (current?.protected ?? []).filter((permission) => permissions.includes(permission)) : permissionsFrom(values.protected, '--protected')) as Permissions,
  };
  const which = { instance: values.instance };
  const { sentence, revision } = await api.roles.preview(id, definition, which);
  const what = `${current === undefined ? 'a new role' : id}: ${column(definition.permissions)}, protected: ${column(definition.protected)}`;
  await io.confirm(`${what}\n  ${sentence}`, 'save it',
    () => api.roles.set(id, definition, { ...which, revision }), `saved ${what}\n  ${sentence}`);
} });

export const rolesReset = command({ flags: { instance: roleFlags.instance, apply: roleFlags.apply }, args: ['<role>'], async run(values, [id], connect, io) {
  const api = connect();
  const role = roleNamed(await api.roles.list(), id, values.instance);
  if (!role.builtin) throw new UsageError(`${id} is one an Owner made: \`coffre roles remove ${id}\` deletes it`);
  if (!role.edited) {
    io.line(`${id} is as it ships: nothing to reset`);
    return;
  }
  const which = { instance: values.instance };
  const { sentence, revision } = await api.roles.previewReset(id, which);
  await io.confirm(`${id} back as it ships: ${column(role.default?.permissions ?? [])}, protected: ${column(role.default?.protected ?? [])}\n  ${sentence}`, 'reset it',
    () => api.roles.reset(id, { ...which, revision }), `reset ${id}, as it ships\n  ${sentence}`);
} });

export const rolesRemove = command({ flags: {}, args: ['<role>'], async run(_values, [id], connect, io) {
  const api = connect();
  const role = roleNamed(await api.roles.list(), id, false);
  if (role.builtin) throw new UsageError(`${id} ships with coffre, and stays: \`coffre roles reset ${id}\` puts it back as it ships`);
  await api.roles.reset(id);
  io.line(`removed ${id}`);
} });

export const environmentsProtect = (on: boolean) => command({ flags: {}, args: [ENVIRONMENT], async run(_values, [path], connect, io) {
  place(path, true);
  const { environment: now } = await connect().environments.protect(path, on);
  io.out.write(now.protected
    ? `${path} is protected: each role holds there what its protected column says, for people; service accounts as before\n`
    : `${path} is not protected: each role holds there what it holds anywhere\n`);
} });

async function tokenHolder(api: CoffreClient, named: string | undefined): Promise<{ member: string; personal: boolean }> {
  if (named !== undefined) return { member: serviceMember(named), personal: false };
  const { principal } = await api.me();
  if (principal.type !== 'user') throw new UsageError('a service account holds no personal token: name the service, coffre tokens <service>');
  return { member: `user:${principal.id}`, personal: true };
}

const ends = (iso: string, personal: boolean) => (personal ? `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC` : day(iso));

export const tokens = command({ flags: json, args: { min: 0, names: ['<service>'] }, async run(_values, [target], connect, io) {
  const api = connect();
  const { member, personal } = await tokenHolder(api, target);
  const { tokens: list } = await api.tokens.list(member);
  io.table(list, (token) =>
    `${token.id}  …${token.hint}  ${(token.label ?? '-').padEnd(16)}  expires ${ends(token.expiresAt, personal)}  last used ${day(token.lastUsedAt)}  reaches ${reaches(token.scope)}`,
    personal ? 'you hold no personal token: coffre tokens issue --label <label> --scope <project>/<environment>=<role>'
      : `${shownMember(member)} holds no bearer token: coffre tokens issue ${serviceName(member)}`);
} });

export function lifetime(raw: string | undefined, personal: boolean): number {
  if (raw === undefined) return personal ? 60 : 90;
  const match = /^(\d+)([mhd]?)$/.exec(raw.trim());
  const count = match === null ? NaN : Number(match[1]);
  const unit = match?.[2] || 'd';
  if (!personal) {
    if (unit !== 'd' || !Number.isInteger(count) || count < 1 || count > 366) throw new UsageError(`--expires-in takes days for a service token, 1 to 366, as 90 or 90d; not "${raw}"`);
    return count;
  }
  const minutes = count * (unit === 'm' ? 1 : unit === 'h' ? 60 : 1440);
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > MAX_PERSONAL_TOKEN_MINUTES) {
    throw new UsageError(`--expires-in takes a personal token's lifetime, a minute to ${MAX_PERSONAL_TOKEN_MINUTES / 1440} days, as 30m, 4h or 2d; not "${raw}"`);
  }
  return minutes;
}

export const tokensIssue = command({ flags: { 'expires-in': text, label: text, scope: many, 'output-file': text }, args: { min: 0, names: ['<service>'] }, async run(values, [target], connect, io) {
  const personal = target === undefined;
  const expiresIn = lifetime(values['expires-in'], personal);
  const scope = scopeFrom(values.scope);
  if (personal && (values.label === undefined || values.label.trim() === '')) {
    throw new UsageError('a personal token needs --label, which every entry it makes names: --label cursor-agent');
  }
  if (personal && scope === undefined) {
    throw new UsageError('a personal token needs --scope, what it reaches of what you hold: --scope market/dev=viewer');
  }
  const path = values['output-file'];
  const api = connect();
  const { member } = await tokenHolder(api, target);
  let fd: number | null = null;
  if (path !== undefined) {
    try {
      fd = openSync(path, 'wx', 0o600);
    } catch (error) {
      const code = errorCode(error);
      throw new Error(code === 'EEXIST' ? `${path} exists already: the token goes only into a new file` : `cannot make ${path}: ${code ?? String(error)}`);
    }
  }
  const unmake = () => {
    if (fd === null || path === undefined) return;
    closeSync(fd);
    rmSync(path, { force: true });
    fd = null;
  };
  process.once('exit', unmake);
  let issued: Awaited<ReturnType<CoffreClient['tokens']['issue']>>;
  try {
    issued = await api.tokens.issue(
      member,
      personal
        ? { label: (values.label ?? '').trim(), expiresInMinutes: expiresIn, ...(scope === undefined ? {} : { scope }) }
        : { expiresInDays: expiresIn, label: values.label ?? null, ...(scope === undefined ? {} : { scope }) },
    );
  } catch (error) {
    unmake();
    throw error;
  } finally {
    process.off('exit', unmake);
  }
  const about = personal
    ? `your personal token ${issued.id} "${values.label?.trim()}", acting as you on ${reaches(issued.scope)}, until ${ends(issued.expiresAt, true)}`
    : `${shownMember(member)}'s bearer token ${issued.id}, reaching ${reaches(issued.scope)}, until ${day(issued.expiresAt)}`;
  if (fd !== null) {
    writeSync(fd, `${issued.token}\n`);
    closeSync(fd);
    io.line(`wrote ${about}, to ${path}, readable by you alone`);
  } else {
    io.line(`${issued.token}`);
    if (io.err.isTTY) io.err.write(`coffre: ${about}. It is shown this once\n`);
  }
} });

function findOrThrow<T extends { id: string }>(items: readonly T[], id: string, missing: string): T {
  const found = items.find((entry) => entry.id === id);
  if (found === undefined) throw new Error(missing);
  return found;
}

export const tokensRevoke = command({ flags: apply, args: { min: 1, names: ['<service>', '<id>'] }, async run(_values, positionals, connect, io) {
  const [first, second] = positionals;
  const named = second === undefined ? undefined : first;
  const id = second ?? first;
  const api = connect();
  const { member, personal } = await tokenHolder(api, named);
  const token = findOrThrow(
    (await api.tokens.list(member)).tokens, id,
    personal ? `you hold no personal token ${id}: \`coffre tokens\` lists them` : `${shownMember(member)} holds no bearer token ${id}: \`coffre tokens ${serviceName(member)}\` lists them`,
  );
  const what = `${personal ? 'your personal token' : `${shownMember(member)}'s bearer token`} ${id}, …${token.hint}${token.label === null ? '' : ` "${token.label}"`}, last used ${day(token.lastUsedAt)}`;
  await io.confirm(`would revoke ${what}: whatever uses it stops at once.`, 'revoke it',
    () => api.tokens.revoke(member, id), `revoked ${what}`);
} });

export const untrust = command({ flags: apply, args: ['<service>', '<binding-id>'], async run(_values, [rawService, id], connect, io) {
  const service = serviceMember(rawService);
  const api = connect();
  const binding = findOrThrow((await api.bindings.list(service)).bindings, id, `${shownMember(service)} has no trust binding ${id}: \`coffre trust ${serviceName(service)}\` lists them`);
  await io.review(() => api.bindings.remove(service, id),
    () => describeRemoval(service, binding, false), () => describeRemoval(service, binding, true));
} });

export const sessions = command({ flags: json, args: [], async run(_values, _args, connect, io) {
  const { sessions: list } = await connect().sessions.list();
  io.table(list, (session) =>
    `${session.current ? '*' : ' '} ${session.id}  ${session.kind.padEnd(7)}  …${session.hint}  ${(session.label ?? session.provider ?? '').padEnd(24)}  last used ${day(session.lastUsedAt)}  ends ${day(session.expiresAt)}`);
} });

export const sessionsRevoke = command({ flags: apply, args: ['<id>'], async run(_values, [id], connect, io) {
  const api = connect();
  const session = findOrThrow((await api.sessions.list()).sessions, id, `you have no session ${id}: \`coffre sessions\` lists them`);
  const what = `your ${session.kind} session ${id}${session.label === null ? '' : `, "${session.label}"`}, last used ${day(session.lastUsedAt)}`;
  const current = session.current ? ': the one this command runs with, so this CLI signs out too' : '';
  await io.confirm(`would sign out ${what}${current}.`, 'sign it out',
    () => api.sessions.revoke(id), `signed out ${what}${current}`);
} });

const MCP_OFF = "MCP is off on this instance: no app connects here. Its deployment's signin({ mcp }) turns it on (docs/mcp.md)";

export const apps = command({ flags: json, args: [], async run(_values, _args, connect, io) {
  const api = connect();
  if (!(await api.me()).features.mcp) return io.show([], () => io.line(MCP_OFF));
  const { apps: list } = await api.apps.list();
  io.table(list, (app) =>
    `${app.id}  ${(app.name + (app.registration === 'dcr' ? ' (unverified)' : '')).padEnd(28)}  ${(app.host ?? '-').padEnd(24)}  ${app.scopes.join(' ').padEnd(16)}  last used ${day(app.lastUsedAt)}  ends ${day(app.expiresAt)}`);
} });

export const appsRevoke = command({ flags: apply, args: ['<id>'], async run(_values, [id], connect, io) {
  const api = connect();
  if (!(await api.me()).features.mcp) throw new Error(MCP_OFF);
  const app = findOrThrow((await api.apps.list()).apps, id, `you have no connected app ${id}: \`coffre apps\` lists them`);
  const what = `${app.name}${app.host === null ? '' : ` (${app.host})`}, connected ${day(app.createdAt)}, last used ${day(app.lastUsedAt)}`;
  await io.confirm(`would disconnect ${what}: it would stop working at once.`, 'disconnect it',
    () => api.apps.disconnect(id), `disconnected ${what}`);
} });

export const identities = command({ flags: json, args: [], async run(_values, _args, connect, io) {
  const { identities: list } = await connect().identities.list();
  io.table(list, (identity) =>
    `${identity.id}  ${identity.provider.padEnd(10)}  ${(identity.email ?? '-').padEnd(32)}  last sign-in ${day(identity.lastSignInAt)}`);
} });

export const identitiesUnlink = command({ flags: apply, args: ['<id>'], async run(_values, [id], connect, io) {
  const api = connect();
  const identity = findOrThrow((await api.identities.list()).identities, id, `you have no linked account ${id}: \`coffre identities\` lists them`);
  const what = `your ${identity.provider} account${identity.email === null ? '' : ` ${identity.email}`} (${id})`;
  await io.confirm(`would unlink ${what}: it would no longer sign you in, and its sessions would end.`, 'unlink it',
    () => api.identities.unlink(id), `unlinked ${what}, and ended its sessions`);
} });
