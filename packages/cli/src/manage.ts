import { openSync, closeSync, writeSync, rmSync } from 'node:fs';
import { apply, flag, json, many, parse, text, UsageError, withArgs, type Arity, type Options, type Values } from './flags.ts';

import { INSTANCE_ROLES, isInstanceRole, MAX_PERSONAL_TOKEN_MINUTES, PROJECT_ONLY_PERMISSIONS, scopeInWords, unscoped, type Filter, type InstanceRole, type Scope } from '@coffre/core/access';
import { apiMember, byFolder, CoffreError, serviceName, shownMember, type CoffreClient, type Deletion, type JsonObject, type RoleView, type RouteInput } from '@coffre/client';

import { describeRemoval, reaches, scopeFrom, serviceMember } from './trust.ts';

export type Io = {
  out: { write(text: string): void };
  err: { write(text: string): void; isTTY?: boolean };
};

const STDIO: Io = { out: process.stdout, err: process.stderr };

export { UsageError };

export class CheckFailed extends Error {}

type Connect = () => CoffreClient;

function managed<O extends Options>(
  options: O, arity: Arity, run: (connect: Connect, io: Io, values: Values<O>, args: string[]) => Promise<void>,
) {
  const execute = withArgs(options, arity, (values, args, connect: Connect, io: Io) => run(connect, io, values, args));
  return (connect: Connect, args: string[], io = STDIO) => execute(args, connect, io);
}

export function asJson(value: unknown, io = STDIO): void {
  io.out.write(`${JSON.stringify(value, null, 2)}\n`);
}

export async function review<T>(apply: boolean, save: () => Promise<T>, preview: () => string, done: (saved: T) => string, io = STDIO): Promise<void> {
  io.out.write(apply ? done(await save()) : preview());
}

function confirm<T>(io: Io, apply: boolean, preview: string, action: string, save: () => Promise<T>, done: string): Promise<void> {
  return review(apply, save, () => `${preview}\nNothing changed. Re-run with --apply to ${action}.\n`, () => `${done}\n`, io);
}

function table<T>(io: Io, json: boolean, rows: readonly T[], line: (row: T) => string, empty?: string): void {
  if (json) return asJson(rows, io);
  if (!rows.length && empty !== undefined) io.out.write(`${empty}\n`);
  for (const row of rows) io.out.write(`${line(row)}\n`);
}

function place(text: string, environment: boolean): { project: string; environment?: string } {
  const parts = text.split('/');
  if (parts.length !== (environment ? 2 : 1) || parts.some((part) => part === '')) {
    throw new UsageError(environment ? `expected <project>/<environment>, not "${text}"` : `expected a project, not "${text}"`);
  }
  return { project: parts[0]!, environment: parts[1] };
}

function secret(text: string): string {
  const parts = text.split('/');
  if (parts.length !== 3 || parts.some((part) => part === '')) throw new UsageError(`expected <project>/<environment>/<KEY>, not "${text}"`);
  return text;
}

const day = (iso: string | null) => (iso === null ? 'never' : iso.slice(0, 10));

export function onAProject(project: string): void {
  if (project === '*') {
    throw new UsageError("grants are on a project or an environment: a person reaches every project by their instance role, `coffre admit <email> --role <role>`");
  }
}

export function roleInWords(member: { instanceRole: InstanceRole; scope: Scope | null }): string {
  const known: { name: string } | undefined = INSTANCE_ROLES[member.instanceRole];
  if (known === undefined) return String(member.instanceRole);
  const { name } = known;
  return member.scope === null || unscoped(member.scope) ? name : `${name}, ${scopeInWords(member.scope)}`;
}

export const projects = managed(json, [], async (connect, io, values) => {
  const api = connect();
  const { projects: list } = await api.projects.list();
  if (values.json) return asJson(list, io);
  for (const [folder, inFolder] of byFolder(list)) {
    const indent = folder === null ? '' : '  ';
    if (folder !== null) io.out.write(`${folder}/\n`);
    for (const project of inFolder) {
      const archived = project.archivedAt === null ? '' : ' (archived)';
      io.out.write(`${indent}${project.slug}${archived}\n`);
      for (const environment of project.environments) {
        if (environment.details?.archivedAt) continue;
        const count = environment.details?.secretCount;
        const guarded = environment.protected === true ? '  protected' : '';
        io.out.write(`${indent}  ${environment.slug.padEnd(16)} ${count === null || count === undefined ? '' : `${count} secrets`}${guarded}\n`);
      }
    }
  }
});

const undo = { undo: flag } as const;

const naming = { name: text } as const;
const renaming = { ...naming, slug: text };

function nameIgnored(values: { name?: string }, what: 'project' | 'environment', io: Io): void {
  if (values.name !== undefined) io.err.write(`coffre: --name is ignored: ${what === 'project' ? 'a' : 'an'} ${what} goes by its slug\n`);
}

function createPlace(kind: 'project' | 'environment') {
  return managed(naming, [kind === 'project' ? '<project>' : '<project>/<environment>'], async (connect, io, values, [path]) => {
    const { project, environment } = place(path, kind === 'environment');
    nameIgnored(values, kind, io);
    const api = connect();
    const creating = environment === undefined ? api.projects.create(path, { name: project }) : api.environments.create(path, { name: environment });
    const created = await creating.then(({ created }) => created, unlessThere);
    io.out.write(created ? `created ${path}\n` : `${path} exists already: nothing changed\n`);
  });
}

export const projectsCreate = createPlace('project');
export const environmentsCreate = createPlace('environment');

function isThere(error: unknown): boolean {
  return error instanceof CoffreError && error.status === 409 && error.reason === 'exists';
}

function unlessThere(error: unknown): false {
  if (isThere(error)) return false;
  throw error;
}

export const fork = managed({ ...naming, reference: flag, inherit: flag }, ['<project>/<environment>', '<new-environment>'], async (connect, io, values, positionals) => {
  const { project, environment: from } = place(positionals[0]!, true);
  const slug = positionals[1]!;
  if (slug.includes('/')) throw new UsageError(`name the new environment alone, as in staging, not "${slug}": it goes in ${project}`);
  if (values.reference && values.inherit) throw new UsageError('--reference or --inherit, not both: a fork holds references to its parent, or inherits from it');
  nameIgnored(values, 'environment', io);
  const api = connect();
  if (values.inherit && (await api.secrets.list(`${project}/${from}`)).parents === undefined) {
    throw new UsageError('this instance is older than forks that inherit (coffre 0.7): it would copy instead. Upgrade it, or fork without --inherit');
  }
  const made = await api.environments.create(`${project}/${slug}`, {
    name: slug,
    from: from!,
    ...(values.reference ? { references: true } : {}),
    ...(values.inherit ? { inherit: true } : {}),
  }).catch((error: unknown) => {
    throw isThere(error) ? new Error(`${project}/${slug} is there already: a fork makes a new environment. Nothing was copied`) : error;
  });
  if (values.inherit) {
    if (made.forked?.inherits !== true) {
      throw new UsageError(`${project}/${made.environment.slug} was ${made.created ? 'made' : 'there already'}, but does not inherit from ${project}/${from}: check it with \`coffre list ${project}/${made.environment.slug}\``);
    }
    io.out.write(`created ${project}/${made.environment.slug}, inheriting ${project}/${from}: nothing copied\n`);
    io.out.write(`  it reads ${from}'s keys as they change, but for those it sets or removes; its readers need read on ${from} for those\n`);
    return;
  }
  const { keys = 0, references = 0, copied = [] } = made.forked ?? {};
  const what = values.reference
    ? `${references} reference${references === 1 ? '' : 's'}${copied.length === 0 ? '' : `, and ${copied.length} copied: ${copied.join(', ')}, whose source you read only through ${from}`}`
    : 'values copied, no history';
  io.out.write(`${made.created ? 'created' : 'filled'} ${project}/${made.environment.slug} from ${project}/${from}: ${keys} key${keys === 1 ? '' : 's'}, ${what}\n`);
  if (values.reference && references > 0) io.out.write(`  whoever reads ${project}/${made.environment.slug} reads those values through them, as they change\n`);
});

export const personal = managed(json, ['<project>'], async (connect, io, values, [target]) => {
  const { project } = place(target, false);
  const { configs } = await connect().environments.personal(project);
  table(io, values.json, configs, (config) => {
    const keys = config.keys.length === 0 ? 'no keys' : config.keys.join(', ');
    return `${project}/${config.of}@${shownMember(config.owner).replace(/^user:/, '')}\t${project}/${config.slug}${config.archived ? '\t(archived)' : ''}\n  ${keys}`;
  }, `no personal config in ${project}`);
});

function renamed(values: { name?: string; slug?: string }, what: 'project' | 'environment', io: Io): { slug: string } | null {
  nameIgnored(values, what, io);
  if (values.slug !== undefined) return { slug: values.slug };
  if (values.name !== undefined) return null;
  throw new UsageError('give it a new --slug');
}

export const projectsRename = managed(renaming, ['<project>'], async (connect, io, values, [target]) => {
  const { project } = place(target, false);
  const patch = renamed(values, 'project', io);
  if (patch === null) return;
  const api = connect();
  const { project: now } = await api.projects.update(project, patch);
  io.out.write(`${project} is now ${now.slug}\n`);
});

export const environmentsRename = managed(renaming, ['<project>/<environment>'], async (connect, io, values, [target]) => {
  const { project, environment } = place(target, true);
  const patch = renamed(values, 'environment', io);
  if (patch === null) return;
  const api = connect();
  const { environment: now } = await api.environments.update(`${project}/${environment}`, patch);
  io.out.write(`${project}/${environment} is now ${project}/${now.slug}\n`);
  if (now.slug !== environment) io.out.write(`  instance roles scoped to ${environment} no longer reach it; those scoped to ${now.slug} do\n`);
});

function archive(kind: 'projects' | 'environments' | 'secrets', name: string) {
  return async (connect: Connect, args: string[], archived: boolean, io = STDIO): Promise<void> => {
    const { positionals: [path] } = parse(args, {}, [name]);
    if (kind === 'secrets') secret(path);
    else place(path, kind === 'environments');
    await connect()[kind].update(path, { archived });
    const prefix = kind === 'secrets' ? '' : `${kind} `;
    io.out.write(archived ? `archived ${path}: \`coffre ${prefix}unarchive ${path}\` brings it back\n` : `unarchived ${path}\n`);
  };
}

export const projectsArchive = archive('projects', '<project>');
export const environmentsArchive = archive('environments', '<project>/<environment>');
export const archiveSecret = archive('secrets', '<project>/<environment>/<KEY>');

export async function placeDelete(connect: () => CoffreClient, args: string[], environment: boolean, io: Io = STDIO): Promise<void> {
  const { values, positionals } = parse(args, apply, [environment ? '<project>/<environment>' : '<project>']);
  const [path] = positionals;
  place(path, environment);
  const places = connect()[environment ? 'environments' : 'projects'];
  const { deletion } = await (values.apply ? places.delete(path) : places.previewDelete(path));
  io.out.write(describeDeletion(deletion, values.apply));
}

export function describeDeletion(deletion: Deletion, done: boolean): string {
  const { path, tombstone, environments, keys, versions, grants, stranded } = deletion;
  const count = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`;
  const where = environments.length === 0 ? '' : `, in ${environments.join(', ')}`;
  const revoked = grants.map((grant) => `${shownMember(grant.member)} (${grant.role} on ${grant.place})`);
  const lines = [
    done ? `deleted ${path}, for good:` : `would delete ${path}, for good:`,
    `  erased: ${count(versions, 'version')}${where}`,
    `  revoked: ${count(grants.length, 'grant')}${revoked.length === 0 ? '' : `, ${revoked.join(', ')}`}`,
    ...(deletion.references.length === 0
      ? []
      : [`  ended: ${count(deletion.references.length, 'reference')}, ${deletion.references.map((reference) => `${reference.holder} → ${reference.source}`).join(', ')}`]),
    `  kept, names only: ${tombstone} and its ${count(keys, 'key')}, for the audit log`,
    `  ${path.split('/').at(-1)} ${done ? 'is' : 'would be'} free to use again`,
  ];
  for (const member of stranded) {
    const offboard = member.startsWith('token:') ? `coffre offboard ${serviceName(member)} --service` : `coffre offboard ${member.slice('user:'.length)}`;
    lines.push(`  ${shownMember(member)} ${done ? 'holds' : 'would hold'} nothing anywhere: \`${offboard}\` removes them`);
  }
  if (!done) lines.push('Backups taken before the deletion still hold the encrypted values.', 'Nothing changed. Re-run with --apply to delete it.');
  return `${lines.join('\n')}\n`;
}

export const renameSecret = managed({}, ['<project>/<environment>/<KEY>', '<NEW_KEY>'], async (connect, io, _values, positionals) => {
  const path = secret(positionals[0]!);
  const api = connect();
  const { key } = await api.secrets.rename(path, positionals[1]!);
  io.out.write(`${path} is now ${path.slice(0, path.lastIndexOf('/'))}/${key}, its versions with it\n`);
});

export const resetSecret = managed(undo, ['<project>/<environment>/<KEY>'], async (connect, io, values, [target]) => {
  const path = secret(target);
  const api = connect();
  await api.secrets.inherit(path, !values.undo);
  io.out.write(values.undo
    ? `${path} overrides its parent again, with the value it had\n`
    : `${path} reads its parent's value again; its own is kept: \`coffre reset ${path} --undo\` serves it again\n`);
});

export const removeSecret = managed(undo, ['<project>/<environment>/<KEY>'], async (connect, io, values, [target]) => {
  const path = secret(target);
  const environment = path.slice(0, path.lastIndexOf('/'));
  const key = path.slice(path.lastIndexOf('/') + 1);
  const api = connect();
  const { parents } = await api.secrets.list(environment);
  if (parents === undefined || parents.length === 0) {
    throw new UsageError(`${environment} inherits from no environment: \`coffre archive ${path}\` takes a key out of it`);
  }
  const { keys } = await api.environments.dismiss(environment, { [key]: values.undo ? null : true });
  if (keys[key] === 'unchanged') return void io.out.write(`${path} was ${values.undo ? 'not removed' : 'removed'} already\n`);
  io.out.write(values.undo
    ? `${environment} inherits ${key} again, unless it holds its own\n`
    : `${environment} does without its parent's ${key}: \`coffre remove ${path} --undo\` inherits it again\n`);
});

export const references = managed(json, ['<project>[/<environment>[/<KEY>]]'], async (connect, io, values, [target]) => {
  const api = connect();
  const { references: list } = await api.references.list(target);
  if (values.json) return asJson(list, io);
  if (list.length === 0) return void io.out.write(`no reference into or out of ${target}\n`);
  for (const reference of list) {
    const state = reference.state === 'live' ? '' : `  (${reference.state.replace('_', ' ')})`;
    io.out.write(`${reference.holder} → ${reference.source}${state}\n`);
    if (reference.createdBy !== null && reference.createdAt !== null) io.out.write(`  made by ${shownMember(reference.createdBy).replace(/^user:/, '')} on ${reference.createdAt.slice(0, 10)}\n`);
    if (reference.readers !== null) {
      io.out.write(`  read through by ${reference.readers.length === 0 ? 'no one by a grant' : reference.readers.map((reader) => shownMember(reader).replace(/^user:/, '')).join(', ')}\n`);
    }
  }
});

export const referencesBreak = managed(apply, ['<project>/<environment>/<KEY>'], async (connect, io, values, [target]) => {
  const path = secret(target);
  const api = connect();
  if (!values.apply) {
    const [reference] = (await api.references.list(path)).references.filter((each) => each.holder === path);
    if (reference === undefined) return void io.out.write(`${path} is no reference you can see\n`);
    const readers = reference.readers === null ? 'whoever reads its environment' : reference.readers.map((reader) => shownMember(reader).replace(/^user:/, '')).join(', ') || 'no one by a grant';
    const made = reference.createdBy === null || reference.createdAt === null ? '' : `, made by ${shownMember(reference.createdBy).replace(/^user:/, '')} on ${reference.createdAt.slice(0, 10)}`;
    io.out.write(`${path} reads ${reference.source}${made}\n`);
    io.out.write(`breaking it stops ${readers} reading it there, and a run of its environment refuses until ${path.split('/')[2]} gets a value\n`);
    io.out.write('Nothing changed. Re-run with --apply to break it.\n');
    return;
  }
  const { reference } = await api.references.break(path);
  io.out.write(`broke ${reference.holder}: it no longer reads ${reference.source}\n`);
});

export const missing = managed({ ...json, dismissed: flag, check: flag }, ['<project>/<environment>'], async (connect, io, values, [target]) => {
  if (values.check && values.dismissed) throw new UsageError('--check fails on the missing keys, --dismissed lists the others: one or the other');
  const { project, environment } = place(target, true);
  const path = `${project}/${environment}`;
  const api = connect();
  const result = await api.environments.missing(path);
  const hint = `\`coffre set ${path}/<KEY>\` adds one; \`coffre missing dismiss ${path}/<KEY>\`, or --all, says it is not needed`;
  const incomplete = () => {
    const count = result.missing.length;
    return new CheckFailed(`${path} lacks ${count === 1 ? 'a key' : `${count} keys`} its sibling environments have: ${hint}`);
  };
  if (values.json) {
    asJson(values.dismissed ? result.dismissed : result.missing, io);
    if (values.check && result.missing.length > 0) throw incomplete();
    return;
  }
  if (values.dismissed) {
    if (result.dismissed.length === 0) return void io.out.write(`nothing dismissed in ${path}\n`);
    for (const key of result.dismissed) {
      io.out.write(`${key.key.padEnd(28)} in ${key.in.join(', ')}; dismissed by ${key.dismissedBy} on ${key.dismissedAt.slice(0, 10)}\n`);
    }
    return;
  }
  if (result.missing.length === 0) {
    io.out.write(`${path} has every key of its sibling environments${result.dismissed.length === 0 ? '' : `, but ${result.dismissed.length} dismissed: --dismissed lists them`}\n`);
    return;
  }
  for (const key of result.missing) io.out.write(`${key.key.padEnd(28)} in ${key.in.join(', ')}\n`);
  if (values.check) throw incomplete();
  io.out.write(`\n${hint}\n`);
});

export async function missingDismiss(connect: () => CoffreClient, args: string[], dismiss: boolean, io: Io = STDIO): Promise<void> {
  const { values, positionals } = parse(args, dismiss ? { all: flag } : {}, ['<project>/<environment>[/<KEY>]']);
  const parts = positionals[0]!.split('/');
  const all = (values as { all?: boolean }).all === true;
  if (parts.length !== (all ? 2 : 3) || parts.some((part) => part === '')) {
    throw new UsageError(all ? `--all takes <project>/<environment>, not "${positionals[0]}"` : `expected <project>/<environment>/<KEY>, not "${positionals[0]}"`);
  }
  const path = parts.slice(0, 2).join('/');
  const api = connect();
  const keys = all ? (await api.environments.missing(path)).missing.map((key) => key.key) : [parts[2]!];
  if (keys.length === 0) return void io.out.write(`nothing missing from ${path} to dismiss\n`);
  const { keys: outcomes } = await api.environments.dismiss(path, Object.fromEntries(keys.map((key) => [key, dismiss ? true : null])));
  for (const key of keys) {
    const outcome = outcomes[key];
    io.out.write(outcome === 'unchanged' ? `${key} was ${dismiss ? 'dismissed' : 'not dismissed'} already\n` : `${outcome} ${key} in ${path}\n`);
  }
}

export const version = managed(json, ['<project>/<environment>'], async (connect, io, values, [target]) => {
  const { project, environment } = place(target, true);
  const result = await connect().environments.version(`${project}/${environment}`);
  if (values.json) return asJson(result, io);
  io.out.write(`${result.version}\n`);
});

export const move = managed({ none: flag }, { min: 1, names: ['<project> | <project>/<environment>/<KEY>', '<folder>'] }, async (connect, io, values, [target, given]) => {
  if (values.none === (given !== undefined)) throw new UsageError(values.none ? 'a folder, or --none, not both' : 'name a folder, or --none for out of its folder');
  const folder = given ?? null;
  const api = connect();
  if (target.includes('/')) await api.secrets.update(secret(target), { folder });
  else await api.projects.update(place(target, false).project, { folder });
  io.out.write(folder === null ? `${target} is in no folder now\n` : `${target} is in ${folder}/ now\n`);
});

function folderScope(positionals: string[], folders: number): { environment: string | null; names: string[] } {
  const environment = positionals.length > folders ? positionals[0]! : null;
  if (environment !== null) place(environment, true);
  const names = positionals.slice(environment === null ? 0 : 1);
  for (const name of names) {
    if (name.includes('/')) {
      throw new UsageError(`a folder's name has no /, so "${name}" is none: an environment's key folders are \`coffre folders <project>/<environment> …\``);
    }
  }
  return { environment, names };
}

async function foldersIn(api: CoffreClient, environment: string | null): Promise<{ folder: string; items: string[] }[]> {
  const filed = environment === null
    ? (await api.projects.list()).projects.map((project) => ({ name: project.slug, folder: project.folder }))
    : (await api.secrets.list(environment)).keys.map((key) => ({ name: key.key, folder: key.folder }));
  const folders = new Map<string, string[]>();
  for (const { name, folder } of filed) if (folder !== null) folders.set(folder, [...(folders.get(folder) ?? []), name]);
  return [...folders].sort(([a], [b]) => a.localeCompare(b)).map(([folder, items]) => ({ folder, items }));
}

export const folders = managed(json, { min: 0, names: ['<project>/<environment>'] }, async (connect, io, values, positionals) => {
  const { environment } = folderScope(positionals, 0);
  const listed = await foldersIn(connect(), environment);
  if (values.json) return asJson(listed.map(({ folder, items }) => (environment === null ? { folder, projects: items } : { folder, keys: items })), io);
  if (listed.length === 0) {
    io.out.write(environment === null
      ? 'No project is in a folder. `coffre move <project> <folder>` files one, and makes the folder.\n'
      : `No key of ${environment} is in a folder. \`coffre move ${environment}/<KEY> <folder>\` files one, and makes the folder.\n`);
    return;
  }
  const width = Math.max(...listed.map(({ folder }) => folder.length)) + 1;
  for (const { folder, items } of listed) io.out.write(`${`${folder}/`.padEnd(width)}  ${items.join(', ')}\n`);
});

export const foldersRename = managed({}, { min: 2, names: ['<project>/<environment>', '<folder>', '<new-folder>'] }, async (connect, io, _values, positionals) => {
  const { environment, names } = folderScope(positionals, 2);
  const [folder, name] = names as [string, string];
  const api = connect();
  const { moved } = environment === null ? await api.folders.rename(folder, name) : await api.folders.renameKeys(environment, folder, name);
  io.out.write(`${folder}/ is ${name}/ now${environment === null ? '' : ` in ${environment}`}: ${moved.join(', ')}\n`);
});

export const foldersRemove = managed(apply, { min: 1, names: ['<project>/<environment>', '<folder>'] }, async (connect, io, values, positionals) => {
  const { environment, names } = folderScope(positionals, 1);
  const folder = names[0]!;
  const api = connect();
  const items = (await foldersIn(api, environment)).find((each) => each.folder === folder)?.items ?? [];
  const what = environment === null ? 'project' : 'key';
  if (items.length > 1 && !values.apply) {
    io.out.write(`would take ${items.length} ${what}s out of ${folder}/${environment === null ? '' : ` in ${environment}`}: ${items.join(', ')}. Each stays where it is, in no folder.\nNothing changed. Re-run with --apply to remove it.\n`);
    return;
  }
  const { moved } = environment === null ? await api.folders.remove(folder) : await api.folders.removeKeys(environment, folder);
  io.out.write(`${moved.join(', ')} ${moved.length === 1 ? 'is' : 'are'} in no folder now; ${folder}/ is gone\n`);
});

const SERVICE = /^(?:service|token):/;

export function memberOf(name: string, service: boolean): string {
  if (SERVICE.test(name)) return apiMember(name);
  return service ? serviceMember(name) : name.startsWith('user:') ? name : `user:${name}`;
}

function filterOf(values: JsonObject, what: 'projects' | 'environments'): Filter | undefined {
  const [only, except] = [values[what], values[`except-${what}`]] as (string | undefined)[];
  if (only !== undefined && except !== undefined) throw new UsageError(`--${what} or --except-${what}, not both`);
  const list = (text: string) => text.split(',').map((name) => name.trim()).filter((name) => name !== '');
  if (only !== undefined) return { only: list(only) };
  if (except !== undefined) return { except: list(except) };
  return undefined;
}

const SCOPE_FLAGS = {
  projects: text,
  'except-projects': text,
  environments: text,
  'except-environments': text,
} as const;

export const admit = managed({ service: flag, role: text, grant: many, ...SCOPE_FLAGS }, ['<principal>'], async (connect, io, values, [name]) => {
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
  const api = connect();
  const result = await api.members.add(
    who,
    access !== undefined ? { access } : asked === undefined ? {} : { role: asked, ...(scoped ? { scope: { ...(projects && { projects }), ...(environments && { environments }) } } : {}) },
  );
  const as = result.instanceRole === 'member' ? '' : ` as ${roleInWords(result)}`;
  const shown = shownMember(result.member);
  const granted = access === undefined ? '' : `, holding ${Object.entries(access).map(([place, held]) => `${held} on ${place}`).join(', ')}`;
  io.out.write(result.created ? `admitted ${shown}${as}${granted}\n` : `${shown} is a member${as}${asked === undefined && access === undefined ? ' already' : ' now'}${granted}\n`);
  if (service && result.created && access === undefined) {
    const bare = serviceName(who);
    io.out.write(
      `  next: coffre grant <project> ${bare} --role viewer [--env <env>] --service,\n` +
        `        then let its CI sign in by OIDC, coffre trust ${bare} --github … --apply,\n` +
        `        or, for CI without OIDC, give it a bearer token, coffre tokens issue ${bare}\n`,
    );
  }
});

export const settings = managed({ ...json, ...SCOPE_FLAGS }, { min: 0, names: ['service-accounts'] }, async (connect, io, values, [target]) => {
  const api = connect();
  const [projects, environments] = [filterOf(values, 'projects'), filterOf(values, 'environments')];
  if (target === undefined && (projects !== undefined || environments !== undefined)) {
    throw new UsageError('the scope flags set one setting: coffre settings service-accounts --except-environments prod');
  }
  if (target !== undefined && target !== 'service-accounts') throw new UsageError(`no setting "${target}": service-accounts`);
  const result = target === undefined
    ? await api.settings.get()
    : await api.settings.set({ serviceAccounts: { ...(projects && { projects }), ...(environments && { environments }) } });
  if (values.json) return asJson(result, io);
  io.out.write(`service accounts, set up by anyone who holds access in: ${scopeInWords(result.serviceAccounts)}\n`);
});

export const revoke = managed({ env: text, service: flag }, ['<project>', '<principal>'], async (connect, io, values, [project, name]) => {
  onAProject(project);
  const scope = values.env === undefined ? project : `${project}/${values.env}`;
  const who = memberOf(name, values.service);
  const api = connect();
  const { changes } = await api.access.set(who, { [scope]: null });
  io.out.write(changes[scope] === 'revoked' ? `revoked ${shownMember(who)}'s grant on ${scope}\n` : `${shownMember(who)} held no grant on ${scope}: nothing changed\n`);
});

type RoleShown = RoleView;

function marks(role: RoleShown): string {
  const said = [role.fixed ? 'fixed' : role.builtin ? (role.edited ? 'edited' : '') : 'custom'].filter((mark) => mark !== '');
  return said.length === 0 ? '' : `  [${said.join(', ')}]`;
}

function column(permissions: readonly string[]): string {
  return permissions.length === 0 ? 'nothing' : permissions.map((permission) => permission.replace(/^secret\./, '')).join(', ');
}

export const roles = managed({ ...json, instance: flag }, { min: 0, names: ['<role>'] }, async (connect, io, values, [target]) => {
  const listed = await connect().roles.list();
  if (values.json) return asJson(target === undefined ? listed : roleNamed(listed, target, values.instance), io);
  if (target !== undefined) {
    const role = roleNamed(listed, target, values.instance);
    io.out.write(`${role.id}  ${role.name}${marks(role)}${role.description === '' ? '' : `  ${role.description}`}\n`);
    const width = Math.max(...role.permissions.map((permission) => permission.length), 0) + 2;
    for (const permission of role.permissions) {
      const wide = (PROJECT_ONLY_PERMISSIONS as readonly string[]).includes(permission);
      io.out.write(`  ${permission.padEnd(width)}yes${wide ? '   on the project' : `   protected: ${role.protected.includes(permission) ? 'yes' : 'no'}`}\n`);
    }
    if (role.permissions.length === 0) io.out.write('  nothing\n');
    return;
  }
  const width = Math.max(...[...listed.instanceRoles, ...listed.roles].map((role) => column(role.permissions).length));
  const line = (role: RoleShown, project: boolean) => {
    const where = project ? (role.assignableToEnvironment ? 'project or env' : 'project only') : '';
    return `  ${role.id.padEnd(16)} ${(project ? `[${where}]` : '').padEnd(project ? 17 : 0)}${column(role.permissions).padEnd(width)}  protected: ${column(role.protected)}${marks(role)}\n`;
  };
  io.out.write('Instance roles, a person\'s across every project in their scope (coffre admit --role):\n');
  for (const role of listed.instanceRoles) io.out.write(line(role, false));
  io.out.write('\nProject roles, a grant on a project or an environment (coffre grant --role):\n');
  for (const role of listed.roles) io.out.write(line(role, true));
  io.out.write('\nIn a protected environment a person holds the protected column; a service account, the other.\n');
  if (listed.editable) io.out.write('You edit them: coffre roles set <role> …, coffre roles reset <role>.\n');
});

function roleNamed(listed: { roles: RoleShown[]; instanceRoles: RoleShown[] }, id: string, instance: boolean): RoleShown {
  const found = (instance ? listed.instanceRoles : listed.roles).find((role) => role.id === id);
  if (found === undefined) throw new UsageError(`no ${instance ? 'instance ' : ''}role "${id}": \`coffre roles\` lists them`);
  return found;
}

function permissionsFrom(text: string, flag: string): string[] {
  if (text.trim() === '' || text.trim() === 'none') return [];
  return [...new Set(text.split(',').map((word) => word.trim()).filter((word) => word !== '').map((word) => (word.includes('.') ? word : `secret.${word}`)))].map((permission) => {
    if (!/^[a-z]+\.[a-z]+$/.test(permission)) throw new UsageError(`${flag} takes permissions, as secret.read,secret.use or read,use; not "${permission}"`);
    return permission;
  });
}

const roleFlags = {
  name: text,
  description: text,
  permissions: text,
  protected: text,
  instance: flag,
  apply: flag,
} as const;

export const rolesSet = managed(roleFlags, ['<role>'], async (connect, io, values, [id]) => {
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
  await confirm(io, values.apply, `${what}\n  ${sentence}`, 'save it',
    () => api.roles.set(id, definition, { ...which, revision }), `saved ${what}\n  ${sentence}`);
});

type Permissions = RouteInput<'PUT /roles/:role'>['permissions'];

export const rolesReset = managed({ instance: roleFlags.instance, apply: roleFlags.apply }, ['<role>'], async (connect, io, values, [id]) => {
  const api = connect();
  const listed = await api.roles.list();
  const role = roleNamed(listed, id, values.instance);
  if (!role.builtin) throw new UsageError(`${id} is one an Owner made: \`coffre roles remove ${id}\` deletes it`);
  if (!role.edited) return void io.out.write(`${id} is as it ships: nothing to reset\n`);
  const which = { instance: values.instance };
  const { sentence, revision } = await api.roles.previewReset(id, which);
  await confirm(io, values.apply, `${id} back as it ships: ${column(role.default?.permissions ?? [])}, protected: ${column(role.default?.protected ?? [])}\n  ${sentence}`, 'reset it',
    () => api.roles.reset(id, { ...which, revision }), `reset ${id}, as it ships\n  ${sentence}`);
});

export const rolesRemove = managed({}, ['<role>'], async (connect, io, _values, [id]) => {
  const api = connect();
  const role = roleNamed(await api.roles.list(), id, false);
  if (role.builtin) throw new UsageError(`${id} ships with coffre, and stays: \`coffre roles reset ${id}\` puts it back as it ships`);
  await api.roles.reset(id);
  io.out.write(`removed ${id}\n`);
});

export async function environmentsProtect(connect: () => CoffreClient, args: string[], on: boolean, io: Io = STDIO): Promise<void> {
  const { positionals } = parse(args, {}, ['<project>/<environment>']);
  const { project, environment } = place(positionals[0]!, true);
  const path = `${project}/${environment}`;
  const { environment: now } = await connect().environments.protect(path, on);
  io.out.write(now.protected
    ? `${path} is protected: each role holds there what its protected column says, for people; service accounts as before\n`
    : `${path} is not protected: each role holds there what it holds anywhere\n`);
}

async function tokenHolder(api: CoffreClient, named: string | undefined): Promise<{ member: string; personal: boolean }> {
  if (named !== undefined) return { member: serviceMember(named), personal: false };
  const { principal } = await api.me();
  if (principal.type !== 'user') throw new UsageError('a service account holds no personal token: name the service, coffre tokens <service>');
  return { member: `user:${principal.id}`, personal: true };
}

function ends(iso: string, personal: boolean): string {
  return personal ? `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC` : day(iso);
}

export const tokens = managed(json, { min: 0, names: ['<service>'] }, async (connect, io, values, [target]) => {
  const api = connect();
  const { member, personal } = await tokenHolder(api, target);
  const { tokens: list } = await api.tokens.list(member);
  table(io, values.json, list, (token) =>
    `${token.id}  …${token.hint}  ${(token.label ?? '-').padEnd(16)}  expires ${ends(token.expiresAt, personal)}  last used ${day(token.lastUsedAt)}  reaches ${reaches(token.scope)}`,
    personal ? 'you hold no personal token: coffre tokens issue --label <label> --scope <project>/<environment>=<role>'
      : `${shownMember(member)} holds no bearer token: coffre tokens issue ${serviceName(member)}`);
});

const PERSONAL_MINUTES = 60;

export function lifetime(text: string | undefined, personal: boolean): number {
  if (text === undefined) return personal ? PERSONAL_MINUTES : 90;
  const match = /^(\d+)([mhd]?)$/.exec(text.trim());
  const count = match === null ? NaN : Number(match[1]);
  const unit = match?.[2] || 'd';
  if (!personal) {
    if (unit !== 'd' || !Number.isInteger(count) || count < 1 || count > 366) throw new UsageError(`--expires-in takes days for a service token, 1 to 366, as 90 or 90d; not "${text}"`);
    return count;
  }
  const minutes = count * { m: 1, h: 60, d: 1440 }[unit as 'm' | 'h' | 'd'];
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > MAX_PERSONAL_TOKEN_MINUTES) {
    throw new UsageError(`--expires-in takes a personal token's lifetime, a minute to ${MAX_PERSONAL_TOKEN_MINUTES / 1440} days, as 30m, 4h or 2d; not "${text}"`);
  }
  return minutes;
}

export const tokensIssue = managed({ 'expires-in': text, label: text, scope: many, 'output-file': text }, { min: 0, names: ['<service>'] }, async (connect, io, values, [target]) => {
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
      const code = (error as NodeJS.ErrnoException).code;
      throw new Error(code === 'EEXIST' ? `${path} exists already: the token goes only into a new file` : `cannot make ${path}: ${code ?? String(error)}`);
    }
  }
  const unmake = () => {
    if (fd === null) return;
    closeSync(fd);
    rmSync(path!, { force: true });
    fd = null;
  };
  process.once('exit', unmake);
  let issued: Awaited<ReturnType<CoffreClient['tokens']['issue']>>;
  try {
    issued = await api.tokens.issue(
      member,
      personal
        ? { label: values.label!.trim(), expiresInMinutes: expiresIn, scope }
        : { expiresInDays: expiresIn, label: values.label ?? null, ...(scope === undefined ? {} : { scope }) },
    );
  } catch (error) {
    unmake();
    throw error;
  } finally {
    process.off('exit', unmake);
  }
  const about = personal
    ? `your personal token ${issued.id} "${values.label!.trim()}", acting as you on ${reaches(issued.scope)}, until ${ends(issued.expiresAt, true)}`
    : `${shownMember(member)}'s bearer token ${issued.id}, reaching ${reaches(issued.scope)}, until ${day(issued.expiresAt)}`;
  if (fd !== null) {
    writeSync(fd, `${issued.token}\n`);
    closeSync(fd);
    io.out.write(`wrote ${about}, to ${path}, readable by you alone\n`);
  } else {
    io.out.write(`${issued.token}\n`);
    if (io.err.isTTY) io.err.write(`coffre: ${about}. It is shown this once\n`);
  }
});

export const tokensRevoke = managed(apply, { min: 1, names: ['<service>', '<id>'] }, async (connect, io, values, positionals) => {
  const [named, id] = positionals.length === 1 ? [undefined, positionals[0]!] : [positionals[0]!, positionals[1]!];
  const api = connect();
  const { member, personal } = await tokenHolder(api, named);
  const token = (await api.tokens.list(member)).tokens.find((entry) => entry.id === id);
  if (token === undefined) {
    throw new Error(personal
      ? `you hold no personal token ${id}: \`coffre tokens\` lists them`
      : `${shownMember(member)} holds no bearer token ${id}: \`coffre tokens ${serviceName(member)}\` lists them`);
  }
  const whose = personal ? 'your personal token' : `${shownMember(member)}'s bearer token`;
  const what = `${whose} ${id}, …${token.hint}${token.label === null ? '' : ` "${token.label}"`}, last used ${day(token.lastUsedAt)}`;
  await confirm(io, values.apply, `would revoke ${what}: whatever uses it stops at once.`, 'revoke it',
    () => api.tokens.revoke(member, id), `revoked ${what}`);
});

export const untrust = managed(apply, ['<service>', '<binding-id>'], async (connect, io, values, positionals) => {
  const service = serviceMember(positionals[0]!);
  const id = positionals[1]!;
  const api = connect();
  const binding = (await api.bindings.list(service)).bindings.find((entry) => entry.id === id);
  if (binding === undefined) throw new Error(`${shownMember(service)} has no trust binding ${id}: \`coffre trust ${serviceName(service)}\` lists them`);
  await review(values.apply, () => api.bindings.remove(service, id),
    () => describeRemoval(service, binding, false), () => describeRemoval(service, binding, true), io);
});

export const sessions = managed(json, [], async (connect, io, values) => {
  const api = connect();
  const { sessions: list } = await api.sessions.list();
  table(io, values.json, list, (session) =>
    `${session.current ? '*' : ' '} ${session.id}  ${session.kind.padEnd(7)}  …${session.hint}  ${(session.label ?? session.provider ?? '').padEnd(24)}  last used ${day(session.lastUsedAt)}  ends ${day(session.expiresAt)}`);
});

export const sessionsRevoke = managed(apply, ['<id>'], async (connect, io, values, [id]) => {
  const api = connect();
  const session = (await api.sessions.list()).sessions.find((entry) => entry.id === id);
  if (session === undefined) throw new Error(`you have no session ${id}: \`coffre sessions\` lists them`);
  const what = `your ${session.kind} session ${id}${session.label === null ? '' : `, "${session.label}"`}, last used ${day(session.lastUsedAt)}`;
  const current = session.current ? ': the one this command runs with, so this CLI signs out too' : '';
  await confirm(io, values.apply, `would sign out ${what}${current}.`, 'sign it out',
    () => api.sessions.revoke(id), `signed out ${what}${current}`);
});

const MCP_OFF = "MCP is off on this instance: no app connects here. Its deployment's signin({ mcp }) turns it on (docs/mcp.md)";

export const apps = managed(json, [], async (connect, io, values) => {
  const api = connect();
  if (!(await api.me()).features.mcp) {
    if (values.json) return asJson([], io);
    io.out.write(`${MCP_OFF}\n`);
    return;
  }
  const { apps: list } = await api.apps.list();
  table(io, values.json, list, (app) =>
    `${app.id}  ${(app.name + (app.registration === 'dcr' ? ' (unverified)' : '')).padEnd(28)}  ${(app.host ?? '-').padEnd(24)}  ${app.scopes.join(' ').padEnd(16)}  last used ${day(app.lastUsedAt)}  ends ${day(app.expiresAt)}`);
});

export const appsRevoke = managed(apply, ['<id>'], async (connect, io, values, [id]) => {
  const api = connect();
  if (!(await api.me()).features.mcp) throw new Error(MCP_OFF);
  const app = (await api.apps.list()).apps.find((entry) => entry.id === id);
  if (app === undefined) throw new Error(`you have no connected app ${id}: \`coffre apps\` lists them`);
  const what = `${app.name}${app.host === null ? '' : ` (${app.host})`}, connected ${day(app.createdAt)}, last used ${day(app.lastUsedAt)}`;
  await confirm(io, values.apply, `would disconnect ${what}: it would stop working at once.`, 'disconnect it',
    () => api.apps.disconnect(id), `disconnected ${what}`);
});

export const identities = managed(json, [], async (connect, io, values) => {
  const api = connect();
  const { identities: list } = await api.identities.list();
  table(io, values.json, list, (identity) =>
    `${identity.id}  ${identity.provider.padEnd(10)}  ${(identity.email ?? '-').padEnd(32)}  last sign-in ${day(identity.lastSignInAt)}`);
});

export const identitiesUnlink = managed(apply, ['<id>'], async (connect, io, values, [id]) => {
  const api = connect();
  const identity = (await api.identities.list()).identities.find((entry) => entry.id === id);
  if (identity === undefined) throw new Error(`you have no linked account ${id}: \`coffre identities\` lists them`);
  const what = `your ${identity.provider} account${identity.email === null ? '' : ` ${identity.email}`} (${id})`;
  await confirm(io, values.apply, `would unlink ${what}: it would no longer sign you in, and its sessions would end.`, 'unlink it',
    () => api.identities.unlink(id), `unlinked ${what}, and ended its sessions`);
});
